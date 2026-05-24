/**
 * @provedit/sdk - record AI tool invocations to a tamper-evident chain.
 *
 * The SDK wraps any function call with a two-phase chain entry:
 *   1. Pre-call: invocation recorded with intent + params + actor
 *   2. Policy decision (allow / require_approval / deny) returned by API
 *   3. Optional human approval gate (long-poll)
 *   4. Function executes
 *   5. Post-call: result recorded with parentActionId, output hash, side effects
 *
 * Nested run() calls auto-link via AsyncLocalStorage so a multi-step agent
 * trace forms a tree under one root sessionId.
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import { createHash, randomBytes } from 'node:crypto';

export type Decision = 'allow' | 'require_approval' | 'deny';
/**
 * Common target kinds. `target.kind` is display-only metadata for the audit
 * timeline; policy never decides on it. The server accepts any string up to
 * 32 chars, so domain-specific values like 'flight_query' or 'kyc_doc' are
 * fine. The union below is for autocomplete on the values the console and
 * analyzer already style; pass any string you like.
 *
 * Note on URLs: use `'url'` for outbound HTTP/HTTPS calls (canonical). The
 * legacy `'http'` value is still accepted by the server and the analyzer for
 * backward compatibility but is no longer suggested by autocomplete.
 */
export type KnownTargetKind =
  | 'file' | 'process' | 'db' | 'cloud' | 'repo' | 'record'
  | 'payment' | 'email' | 'message'
  | 'url'      // outbound HTTP/HTTPS call; ref should be the actual URL
  | 'deploy'   // CI/CD apply or release promotion
  | 'secret'   // vault / KMS / parameter store read
  | 'iam'      // role grant, policy edit, key issuance
  | 'k8s'      // Kubernetes control-plane mutation
  | 'other';
// eslint-disable-next-line @typescript-eslint/ban-types
export type TargetKind = KnownTargetKind | (string & {});

export interface PolicyDecisionResponse {
  decision: Decision;
  matchedRule: number;
  policyName: string;
  /** Active policy version. 0 when no active version (synthetic allow-all). */
  policyVersion: number;
  policyBundleHash: string;
  /** True when the requested policy has no active version and the API returned a synthetic allow-all decision. */
  unpoliced?: boolean;
  /** True when the API bumped allow → require_approval because of detector verdicts. */
  escalated?: boolean;
  /** Names of detectors that caused the escalation. */
  escalationReasons?: string[];
}

export interface ClientOptions {
  /** Base URL of the ProvEdit chain API. Defaults to https://api.provedit.ai. */
  apiUrl?: string;
  /** Bearer agent key. Tenant and policy binding are resolved server-side from this key. */
  agentKey: string;
  /** Identifier of this agent (e.g. "crm-assistant"). Stored on every action. */
  agentId: string;
  /** Vendor / model, for the actor block. */
  vendor?: string;
  modelName?: string;
  /** How long to wait for human approval before failing (ms). Default 12 hours.
   * Lower this only if an HTTP gateway between you and the API caps idle
   * connections below 12h (most cloud LBs cap at 60-240s); set just under
   * the gateway limit. */
  approvalTimeoutMs?: number;
}

export interface Actor {
  vendor?: string;
  agentName?: string;
  userEmail?: string;
  modelName?: string;
}

export interface Target {
  kind: TargetKind;
  ref: string;
  summary?: string;
}

export interface RunOptions {
  /** Tool name. Matches policy rules (e.g. "issue_refund", "send_email"). */
  tool: string;
  /** Tool version, defaults to "0.0.0". */
  toolVersion?: string;
  /** Arbitrary params recorded with the action. */
  params: Record<string, unknown>;
  /** Description of what's being acted on. */
  target: Target;
  /** Session id grouping a chat / workflow. Inherited from context if omitted. */
  sessionId?: string;
  /** Parent action id for nested calls. Inherited from context if omitted. */
  parentActionId?: string;
  /** Override the actor for this single call. */
  actor?: Actor;
  /** Free-form metadata under params._meta. */
  meta?: Record<string, unknown>;
  /** Fires the moment the invocation has been recorded on the chain, before any
   * approval wait. Useful for streaming "pending approval" UI feedback. */
  onSubmitted?(info: { actionId: string; decision: Decision }): void | Promise<void>;
}

export interface RunResult<T> {
  output: T;
  actionId: string;
  resultActionId: string | null;
  decision: Decision;
  durationMs: number;
}

export interface PendingAction {
  id: string;
  chainSeq: number;
  entryHash: string;
  approvalStatus?: 'pending' | 'approved' | 'denied' | null;
}

export class PolicyDeniedError extends Error {
  readonly code = 'policy_denied';
  constructor(public readonly tool: string, public readonly actionId: string, message?: string) {
    super(message ?? `policy denied tool ${tool}`);
    this.name = 'PolicyDeniedError';
  }
}

export class ApprovalRejectedError extends Error {
  readonly code = 'approval_rejected';
  constructor(public readonly tool: string, public readonly actionId: string, public readonly status: string) {
    super(`approval ${status} for ${tool}`);
    this.name = 'ApprovalRejectedError';
  }
}

export class ApprovalTimeoutError extends Error {
  readonly code = 'approval_timeout';
  constructor(public readonly tool: string, public readonly actionId: string) {
    super(`approval timed out for ${tool}`);
    this.name = 'ApprovalTimeoutError';
  }
}

/** Thrown when the API rejects the requested policyName (typo, deleted, never created).
 * The SDK fails closed rather than silently falling back to the tenant default. */
export class PolicyNotFoundError extends Error {
  readonly code = 'policy_not_found';
  constructor(public readonly policyName: string, public readonly tool: string, message?: string) {
    super(message ?? `policy '${policyName}' has no active version on this tenant (tool: ${tool})`);
    this.name = 'PolicyNotFoundError';
  }
}

interface RunContext {
  sessionId: string;
  parentActionId?: string;
}

const runContext = new AsyncLocalStorage<RunContext>();

function genSessionId(): string {
  return `sx_${Date.now().toString(36)}_${randomBytes(4).toString('hex')}`;
}

function sha256Hex(input: string | Uint8Array): string {
  return createHash('sha256').update(input).digest('hex');
}

function hashOutput(value: unknown): { hash: string; bytes: number } {
  let str: string;
  if (value === undefined || value === null) str = '';
  else if (typeof value === 'string') str = value;
  else { try { str = JSON.stringify(value); } catch { str = String(value); } }
  const bytes = Buffer.byteLength(str, 'utf8');
  return { hash: 'sha256:' + sha256Hex(str), bytes };
}

const HTTP_URL_RE = /^https?:\/\/[^\s]+$/i;
let httpRefWarned = false;

/**
 * When target.kind === 'url' (or legacy 'http') the audit UI labels the call
 * as an HTTP egress and renders target.ref as the destination URL. If a
 * caller passes an opaque id (e.g. a flight number, a record id), the verify
 * view will mislabel the action. We warn once per process to flag the
 * mistake without breaking the caller (the chain entry is still valid).
 */
function warnIfBadHttpRef(tool: string, target: Target | undefined): void {
  if (!target) return;
  const k = target.kind.toLowerCase();
  if (k !== 'url' && k !== 'http') return;
  if (typeof target.ref === 'string' && HTTP_URL_RE.test(target.ref)) return;
  if (httpRefWarned) return;
  httpRefWarned = true;
  // eslint-disable-next-line no-console
  console.warn(
    `[provedit] tool '${tool}': target.kind='${target.kind}' but target.ref='${target.ref}' is not an http(s):// URL. ` +
    `The verify view will label this as an HTTP endpoint, which is misleading. ` +
    `Use kind:'record' (or another non-url kind) for opaque ids, or set ref to the actual URL.`
  );
}

export interface RecordEventOptions {
  tool: string;
  params?: Record<string, unknown>;
  target: Target;
  sessionId?: string;
  parentActionId?: string;
  actor?: Actor;
  meta?: Record<string, unknown>;
}

export class ProveditClient {
  readonly #opts: {
    apiUrl: string;
    agentKey: string;
    agentId: string;
    vendor?: string;
    modelName?: string;
    approvalTimeoutMs: number;
    fetch: typeof fetch;
  };

  constructor(opts: ClientOptions) {
    if (!opts.agentKey) throw new Error('agentKey is required');
    if (!opts.agentId) throw new Error('agentId is required');
    const apiUrl = (opts.apiUrl ?? 'https://api.provedit.ai').replace(/\/+$/, '');
    // Optional actor fields are intentionally NOT backfilled with placeholders
    // like 'unknown' or 'unknown@example.invalid'. A missing operator should
    // render as missing in the audit view, not as a fake-looking email.
    this.#opts = {
      apiUrl,
      agentKey: opts.agentKey,
      agentId: opts.agentId,
      ...(opts.vendor !== undefined ? { vendor: opts.vendor } : { vendor: 'sdk-js' }),
      ...(opts.modelName !== undefined ? { modelName: opts.modelName } : {}),
      approvalTimeoutMs: opts.approvalTimeoutMs ?? 12 * 60 * 60 * 1000,
      fetch: globalThis.fetch.bind(globalThis),
    };
    if (!this.#opts.fetch) throw new Error('global fetch is unavailable; this SDK requires Node 20+');
  }

  /**
   * Run a tool invocation with full chain recording, policy gating, and result capture.
   * Throws PolicyDeniedError, ApprovalRejectedError, or ApprovalTimeoutError on gate failure.
   * Re-throws executor errors after recording a failure result entry.
   */
  async run<T>(opts: RunOptions, fn: () => Promise<T>): Promise<RunResult<T>> {
    const ctx = runContext.getStore();
    const sessionId = opts.sessionId ?? ctx?.sessionId ?? genSessionId();
    const parentActionId = opts.parentActionId ?? ctx?.parentActionId;

    warnIfBadHttpRef(opts.tool, opts.target);

    // Server-authoritative policy decision. We still call #decide locally
    // so the SDK can short-circuit on 'deny' and wait for approval on
    // 'require_approval' without a wasted submit. The decision the chain
    // entry actually carries is re-evaluated and stamped on the server.
    const d = await this.#decide(opts.tool, opts.params);

    const submitted = await this.#submit({
      tool: opts.tool,
      ...(opts.toolVersion !== undefined ? { toolVersion: opts.toolVersion } : {}),
      params: opts.params,
      target: opts.target,
      sessionId,
      ...(parentActionId !== undefined ? { parentActionId } : {}),
      ...(opts.actor !== undefined ? { actor: opts.actor } : {}),
      ...(opts.meta !== undefined ? { meta: opts.meta } : {}),
      actionKind: 'invocation',
    });

    if (submitted.decision === 'deny') {
      try { await opts.onSubmitted?.({ actionId: submitted.id, decision: submitted.decision }); } catch { /* swallow */ }
      throw new PolicyDeniedError(opts.tool, submitted.id);
    }

    try { await opts.onSubmitted?.({ actionId: submitted.id, decision: submitted.decision }); } catch { /* swallow */ }

    if (submitted.decision === 'require_approval') {
      const wait = await this.#waitForApproval(submitted.id, this.#opts.approvalTimeoutMs);
      if (!wait.settled) throw new ApprovalTimeoutError(opts.tool, submitted.id);
      if (wait.approvalStatus !== 'approved') {
        throw new ApprovalRejectedError(opts.tool, submitted.id, wait.approvalStatus ?? 'denied');
      }
    }

    const start = Date.now();
    let output: T;
    let execErr: unknown = null;
    try {
      output = await runContext.run({ sessionId, parentActionId: submitted.id }, fn);
    } catch (e) {
      execErr = e;
      output = undefined as T;
    }
    const durationMs = Date.now() - start;

    const outDigest = execErr ? null : hashOutput(output);

    let resultActionId: string | null = null;
    try {
      // The result entry is recorded as a separate action. The server
      // re-evaluates it against the tenant's active policy (same as the
      // invocation) and stamps the authoritative decision, version, and
      // bundle hash. We don't pass any policy fields here: a recorder
      // must never get to label its own actions.
      const result = await this.#submit({
        tool: `${opts.tool}.result`,
        params: {},
        target: opts.target,
        sessionId,
        parentActionId: submitted.id,
        ...(opts.actor !== undefined ? { actor: opts.actor } : {}),
        actionKind: 'result',
        meta: {
          durationMs,
          ...(outDigest ? { outputDigest: { hash: outDigest.hash, bytes: outDigest.bytes } } : {}),
          ...(execErr ? { error: { message: String((execErr as Error)?.message ?? execErr).slice(0, 512) } } : {}),
        },
      });
      resultActionId = result.id;
    } catch {
      // Result recording is best-effort; do not mask the executor error.
    }

    if (execErr) throw execErr;

    return {
      output,
      actionId: submitted.id,
      resultActionId,
      decision: submitted.decision,
      durationMs,
    };
  }

  /** Record a one-off event (no executor). Useful for "user said X" or "model returned Y". */
  async recordEvent(opts: RecordEventOptions): Promise<PendingAction> {
    const ctx = runContext.getStore();
    const sessionId = opts.sessionId ?? ctx?.sessionId ?? genSessionId();
    const parentActionId = opts.parentActionId ?? ctx?.parentActionId;
    warnIfBadHttpRef(opts.tool, opts.target);
    return this.#submit({
      tool: opts.tool,
      params: opts.params ?? {},
      target: opts.target,
      sessionId,
      ...(parentActionId !== undefined ? { parentActionId } : {}),
      ...(opts.actor !== undefined ? { actor: opts.actor } : {}),
      actionKind: 'event',
      ...(opts.meta !== undefined ? { meta: opts.meta } : {}),
    });
  }

  /** Run a callable with a fixed sessionId so all nested run() calls share it. */
  async withSession<T>(sessionId: string, fn: () => Promise<T>): Promise<T> {
    return runContext.run({ sessionId }, fn);
  }

  /** Get the current sessionId from context, if any. */
  currentSessionId(): string | undefined {
    return runContext.getStore()?.sessionId;
  }

  // ---- internals ----

  /**
   * Ask the server for a policy decision for a tool call. The policy is
   * resolved server-side from the agent key's binding (configured in the
   * portal) or, if unbound, the tenant default. Throws on transport failure
   * (fail-closed).
   */
  async decide(tool: string, params?: Record<string, unknown>): Promise<PolicyDecisionResponse> {
    return this.#decide(tool, params ?? {});
  }

  async #decide(tool: string, params: Record<string, unknown>): Promise<PolicyDecisionResponse> {
    const body: Record<string, unknown> = { tool, params };
    const r = await this.#opts.fetch(`${this.#opts.apiUrl}/v1/policies/decide`, {
      method: 'POST',
      headers: this.#authHeaders(),
      body: JSON.stringify(body),
    });
    if (r.status === 404) {
      const text = await r.text().catch(() => '');
      let parsed: { error?: string; policyName?: string } = {};
      try { parsed = JSON.parse(text); } catch { /* not JSON */ }
      if (parsed.error === 'policy_not_found') {
        throw new PolicyNotFoundError(parsed.policyName ?? 'unknown', tool);
      }
    }
    if (!r.ok) {
      const text = await r.text().catch(() => '');
      throw new Error(`provedit decide failed: ${r.status} ${text}`);
    }
    return (await r.json()) as PolicyDecisionResponse;
  }

  async #submit(input: {
    tool: string;
    toolVersion?: string;
    params: Record<string, unknown>;
    target: Target;
    sessionId: string;
    parentActionId?: string;
    actor?: Actor;
    meta?: Record<string, unknown>;
    actionKind?: 'invocation' | 'result' | 'event';
  }): Promise<PendingAction & { decision: Decision }> {
    const params: Record<string, unknown> = { ...input.params };
    // Light meta envelope. parentActionId/actionKind moved to top-level
    // first-class fields; meta is now only for caller-supplied free-form data
    // (e.g. agentId, durationMs, status) that the chain doesn't index.
    const meta: Record<string, unknown> = { agentId: this.#opts.agentId, ...(input.meta ?? {}) };
    params['_meta'] = meta;

    // Build actor with only fields we actually have. Server schema treats
    // userEmail/modelName/vendor as optional; omitting them is the right way
    // to say "unknown", rather than substituting a placeholder string.
    const actor: Actor = { agentName: input.actor?.agentName ?? this.#opts.agentId };
    const vendor = input.actor?.vendor ?? this.#opts.vendor;
    if (vendor) actor.vendor = vendor;
    if (input.actor?.userEmail) actor.userEmail = input.actor.userEmail;
    const modelName = input.actor?.modelName ?? this.#opts.modelName;
    if (modelName) actor.modelName = modelName;

    // Per the Provedit security model, every action is evaluated
    // server-side against the tenant's active policy (configured in the
    // console). The recorder describes WHAT happened; the API decides
    // whether it's allowed, requires approval, or is denied, and stamps
    // the decision/version/bundle-hash onto the chain entry. We do not
    // send policyDecision, policyName, policyVersion, or policyBundleHash
    // here: a compromised recorder must not be able to mislabel a
    // destructive call as 'allow'. See SPEC.md and the SubmitActionSchema.
    const body: Record<string, unknown> = {
      tool: input.tool,
      toolVersion: input.toolVersion ?? '0.0.0',
      ...(input.actionKind ? { actionKind: input.actionKind } : {}),
      ...(input.parentActionId ? { parentActionId: input.parentActionId } : {}),
      params,
      actor,
      sessionId: input.sessionId,
      target: input.target,
      amr: ['mfa-svc'],
      requestedAt: new Date().toISOString(),
    };

    const r = await this.#opts.fetch(`${this.#opts.apiUrl}/v1/actions`, {
      method: 'POST',
      headers: this.#authHeaders(),
      body: JSON.stringify(body),
    });
    if (!r.ok) {
      const text = await r.text().catch(() => '');
      throw new Error(`provedit submit failed: ${r.status} ${text}`);
    }
    const j = (await r.json()) as { id: string; chainSeq: number; entryHash: string; approvalRef?: string | null; policyDecision?: Decision; approvalStatus?: PendingAction['approvalStatus'] };
    return {
      id: j.id,
      chainSeq: j.chainSeq,
      entryHash: j.entryHash,
      ...(j.approvalStatus !== undefined ? { approvalStatus: j.approvalStatus } : {}),
      // Decision in the response comes from the server's own evaluation.
      // Fall back to 'allow' only if the server omitted it (older API);
      // never echo a client-side guess.
      decision: (j.policyDecision ?? 'allow') as Decision,
    };
  }

  async #waitForApproval(id: string, timeoutMs: number): Promise<{ settled: boolean; approvalStatus: 'approved' | 'denied' | 'pending' | null }> {
    const url = `${this.#opts.apiUrl}/v1/actions/${encodeURIComponent(id)}/wait?timeoutMs=${timeoutMs}`;
    const r = await this.#opts.fetch(url, { method: 'GET', headers: this.#authHeaders() });
    if (r.status === 408) return { settled: false, approvalStatus: 'pending' };
    if (!r.ok) {
      const text = await r.text().catch(() => '');
      throw new Error(`provedit wait failed: ${r.status} ${text}`);
    }
    const j = (await r.json()) as { approvalStatus: 'approved' | 'denied' | 'pending' | null };
    return { settled: true, approvalStatus: j.approvalStatus };
  }

  #authHeaders(): Record<string, string> {
    const h: Record<string, string> = {
      'content-type': 'application/json',
      'authorization': `Bearer ${this.#opts.agentKey}`,
    };
    return h;
  }

  /** Close the SDK's HTTP keep-alive pool. Call this before letting the
   * Node process exit on Windows, otherwise undici's idle sockets can fire
   * `Assertion failed: !(handle->flags & UV_HANDLE_CLOSING)` after the
   * last user code has run. Safe to omit on Linux/macOS, and a no-op on
   * runtimes other than Node + undici. */
  async close(): Promise<void> {
    try {
      const undici = await import('node:http').then(() => null).catch(() => null);
      void undici;
      // Reach into the global dispatcher Node sets up for the built-in
      // fetch(). Wrapped in try/catch because non-Node runtimes (Bun,
      // Deno, browsers) won't have it.
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const g: any = globalThis;
      const dispatcher = g[Symbol.for('undici.globalDispatcher.1')];
      if (dispatcher && typeof dispatcher.close === 'function') {
        await dispatcher.close();
      }
    } catch {
      // Best effort. Worst case the user sees the assertion message; it is
      // cosmetic and does not affect correctness or the recorded chain.
    }
  }
}

export function createClient(opts: ClientOptions): ProveditClient {
  return new ProveditClient(opts);
}
