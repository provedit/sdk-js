/**
 * OpenAI tool-calling helper for @provedit/sdk.
 *
 * Wrap your tool dispatcher so every function call the model invokes is
 * recorded, policy-gated, and result-hashed automatically. Works with any
 * OpenAI-compatible chat completions API (gpt-4o, gpt-4o-mini, etc.).
 */

import { ProveditClient, type Actor, type Target, type TargetKind, PolicyDeniedError, ApprovalRejectedError, ApprovalTimeoutError } from './index.js';

export interface OpenAIToolDefinition {
  name: string;
  description?: string;
  parameters?: Record<string, unknown>;
}

export interface ToolHandlerSpec {
  /** Tool name, must match the OpenAI function schema name. */
  name: string;
  /** What kind of object this tool affects. Drives the verify timeline summary. */
  targetKind: TargetKind;
  /** Returns a target.ref/summary for a given args object. */
  describe?(args: Record<string, unknown>): { ref: string; summary?: string };
  /** Optional version label stored on the action. */
  version?: string;
  /** The actual implementation. */
  handler(args: Record<string, unknown>, ctx: ToolCallContext): Promise<unknown>;
}

export interface ToolCallContext {
  sessionId: string;
  actor?: Actor;
}

export interface DispatchResult {
  toolCallId: string;
  name: string;
  ok: boolean;
  output?: unknown;
  /** Provedit chain action id of the invocation (always set if recording succeeded). */
  actionId?: string;
  /** Set when the call was blocked by policy or denied/timed out in approval. */
  blocked?: { reason: 'policy_denied' | 'approval_rejected' | 'approval_timeout'; message: string };
  /** Set when the handler threw. */
  error?: { message: string };
}

export interface OpenAIToolCall {
  id: string;
  type?: 'function';
  function: { name: string; arguments: string };
}

export interface DispatchOptions {
  sessionId: string;
  actor?: Actor;
  /** If true, swallow blocks/errors and return them in DispatchResult instead of throwing. Default true. */
  reportErrors?: boolean;
  /** Fires when each tool's invocation is recorded, before any approval wait.
   * Use this to stream "pending approval" UI events while the SDK long-polls. */
  onSubmitted?(info: { toolCallId: string; tool: string; actionId: string; decision: 'allow' | 'require_approval' | 'deny' }): void | Promise<void>;
}

/**
 * Wrap a registry of tool handlers so every invocation is recorded via the SDK.
 * Returns a `dispatch(toolCall)` function suitable for handing OpenAI tool_calls
 * straight from `chat.completions.create`.
 */
export function wrapOpenAITools(
  client: ProveditClient,
  specs: ToolHandlerSpec[],
): {
  /** OpenAI tool definitions you should pass to chat.completions.create. */
  toolMap: Map<string, ToolHandlerSpec>;
  dispatch(call: OpenAIToolCall, opts: DispatchOptions): Promise<DispatchResult>;
  dispatchAll(calls: OpenAIToolCall[], opts: DispatchOptions): Promise<DispatchResult[]>;
} {
  // OpenAI's function-calling API rejects any name that doesn't match this
  // regex. We fail at registration so the mistake surfaces synchronously
  // rather than as an opaque 400 from chat.completions.create on the first
  // call. Common gotcha: dotted names like 'flight.locate' are valid in
  // ProvEdit policies but not in OpenAI tool specs.
  const OPENAI_NAME_RE = /^[a-zA-Z0-9_-]{1,64}$/;
  for (const s of specs) {
    if (!OPENAI_NAME_RE.test(s.name)) {
      throw new Error(
        `wrapOpenAITools: tool name '${s.name}' is not a valid OpenAI function name. ` +
        `Allowed: letters, digits, underscore, hyphen; 1-64 chars. ` +
        `Replace dots/spaces with '_' (e.g. 'flight_locate').`
      );
    }
  }
  const toolMap = new Map(specs.map(s => [s.name, s] as const));

  async function dispatch(call: OpenAIToolCall, opts: DispatchOptions): Promise<DispatchResult> {
    const reportErrors = opts.reportErrors !== false;
    const spec = toolMap.get(call.function.name);
    if (!spec) {
      const r: DispatchResult = {
        toolCallId: call.id,
        name: call.function.name,
        ok: false,
        error: { message: `unknown tool: ${call.function.name}` },
      };
      if (!reportErrors) throw new Error(r.error!.message);
      return r;
    }

    let args: Record<string, unknown> = {};
    try {
      args = call.function.arguments ? JSON.parse(call.function.arguments) : {};
    } catch (e) {
      const r: DispatchResult = {
        toolCallId: call.id,
        name: call.function.name,
        ok: false,
        error: { message: `invalid JSON arguments: ${(e as Error).message}` },
      };
      if (!reportErrors) throw new Error(r.error!.message);
      return r;
    }

    const described = spec.describe?.(args);
    const target: Target = {
      kind: spec.targetKind,
      ref: described?.ref ?? `${spec.name}:${call.id}`,
      ...(described?.summary !== undefined ? { summary: described.summary } : {}),
    };

    try {
      const runOpts: Parameters<typeof client.run>[0] = {
        tool: spec.name,
        params: args,
        target,
        sessionId: opts.sessionId,
      };
      if (spec.version !== undefined) runOpts.toolVersion = spec.version;
      if (opts.actor !== undefined) runOpts.actor = opts.actor;
      if (opts.onSubmitted) {
        runOpts.onSubmitted = (info) => opts.onSubmitted!({ toolCallId: call.id, tool: spec.name, actionId: info.actionId, decision: info.decision });
      }

      const result = await client.run(runOpts, async () => {
        return await spec.handler(args, { sessionId: opts.sessionId, ...(opts.actor !== undefined ? { actor: opts.actor } : {}) });
      });
      return {
        toolCallId: call.id,
        name: spec.name,
        ok: true,
        output: result.output,
        actionId: result.actionId,
      };
    } catch (e) {
      if (e instanceof PolicyDeniedError) {
        const r: DispatchResult = {
          toolCallId: call.id,
          name: spec.name,
          ok: false,
          actionId: e.actionId,
          blocked: { reason: 'policy_denied', message: e.message },
        };
        if (!reportErrors) throw e;
        return r;
      }
      if (e instanceof ApprovalRejectedError) {
        const r: DispatchResult = {
          toolCallId: call.id,
          name: spec.name,
          ok: false,
          actionId: e.actionId,
          blocked: { reason: 'approval_rejected', message: e.message },
        };
        if (!reportErrors) throw e;
        return r;
      }
      if (e instanceof ApprovalTimeoutError) {
        const r: DispatchResult = {
          toolCallId: call.id,
          name: spec.name,
          ok: false,
          actionId: e.actionId,
          blocked: { reason: 'approval_timeout', message: e.message },
        };
        if (!reportErrors) throw e;
        return r;
      }
      const r: DispatchResult = {
        toolCallId: call.id,
        name: spec.name,
        ok: false,
        error: { message: (e as Error).message ?? String(e) },
      };
      if (!reportErrors) throw e;
      return r;
    }
  }

  async function dispatchAll(calls: OpenAIToolCall[], opts: DispatchOptions): Promise<DispatchResult[]> {
    // Sequential by default so a denied/blocked call halts the chain naturally.
    const out: DispatchResult[] = [];
    for (const c of calls) out.push(await dispatch(c, opts));
    return out;
  }

  return { toolMap, dispatch, dispatchAll };
}

/**
 * Convert a DispatchResult into the OpenAI `tool` message you'd append to the
 * conversation before the next chat.completions.create call.
 */
export function toToolMessage(result: DispatchResult): { role: 'tool'; tool_call_id: string; content: string } {
  let content: string;
  if (result.ok) {
    content = typeof result.output === 'string' ? result.output : JSON.stringify(result.output);
  } else if (result.blocked) {
    content = JSON.stringify({ blocked: true, reason: result.blocked.reason, message: result.blocked.message, actionId: result.actionId });
  } else {
    content = JSON.stringify({ error: true, message: result.error?.message ?? 'unknown error' });
  }
  return { role: 'tool', tool_call_id: result.toolCallId, content };
}
