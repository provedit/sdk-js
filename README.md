# @provedit/sdk

Record AI tool invocations to a tamper-evident chain. Three lines of code around your OpenAI tool dispatcher gives you signed, policy-gated, optionally on-chain-anchored audit trails.

## Install

```bash
npm install @provedit/sdk
```

## Quick start

```ts
import { createClient } from '@provedit/sdk';

const provedit = createClient({
  apiUrl: 'https://api.provedit.ai',
  agentKey: process.env.PROVEDIT_AGENT_KEY!,
  agentId: 'my-app',
});

const result = await provedit.run({
  tool: 'issue_refund',
  params: { customerId: 'c_123', amountCents: 4800 },
  target: { kind: 'payment', ref: 'c_123', summary: 'refund $48.00 to ACME Corp' },
}, async () => {
  return await stripe.refunds.create({ charge: 'ch_xxx', amount: 4800 });
});
```

If the tenant policy says `issue_refund` requires approval, `provedit.run` blocks until a human approves in the ProvEdit console (or rejects, in which case it throws).

## Choosing `target.kind` and `target.ref`

`target.kind` drives how the verify view labels the action; `target.ref` is the identifier rendered next to that label. Match them:

| `kind`      | What `ref` should be                              | Example                                |
| ----------- | ------------------------------------------------- | -------------------------------------- |
| `'url'`     | The actual outbound URL (must start `http(s)://`) | `https://api.example.com/v1/flights`   |
| `'record'`  | An opaque id (row, doc, ticket, flight code)      | `LX1223`, `ord_4711`                   |
| `'file'`    | An absolute or repo-relative path                 | `/srv/api/config.json`                 |
| `'payment'` | The customer / charge id                          | `c_123`                                |
| `'email'`   | The recipient address                             | `bob@acme.com`                         |
| `'db'`      | `table` or `table#pk`                             | `customers#c_123`                      |
| `'repo'`    | `owner/repo@ref`                                  | `acme/api@main`                        |

Mismatch (e.g. `kind:'url'` with `ref:'LX1223'`) makes the audit page render `HTTP endpoint: LX1223`, which is misleading. The SDK warns once per process when it spots a `url` target whose `ref` is not a URL. (Legacy `kind:'http'` is still accepted by the server and triggers the same warning.)

```ts
// Outbound HTTP call (real URL):
await provedit.run({
  tool: 'http_get',
  params: { q: 'LX1223' },
  target: { kind: 'url', ref: 'https://opensky-network.org/api/states/all?icao24=LX1223' },
}, () => fetch('https://opensky-network.org/api/states/all?icao24=LX1223').then(r => r.json()));

// Internal lookup of an opaque id (NOT a URL):
await provedit.run({
  tool: 'flight_locate',
  params: { code: 'LX1223' },
  target: { kind: 'record', ref: 'LX1223', summary: 'flight LX1223' },
}, () => locate('LX1223'));
```

## Identity defaults

`vendor`, `modelName`, and the per-call `actor` overrides are all optional. Anything you omit is omitted from the chain entry and renders as missing in the audit view; the SDK never substitutes placeholder strings like `unknown@example.invalid`. Most SDK integrations are system-to-system (CRMs, billing, deploy jobs) and have no end-user in scope: leave `actor.userEmail` unset and let the agent (`agentId`) be the accountable principal. If a user is in scope (a logged-in session, an authenticated request, an OAuth context), pass their email through on the per-call `actor`.

## Policy binding

Policy is **not** configured in code. Bind a policy to the agent key in [app.provedit.ai/account/agent-keys](https://app.provedit.ai/account/agent-keys) and the next call from that key is decided against it - no deploy, no restart. Putting the policy name in code defeats that workflow and hides the real policy from operators.

## OpenAI tool calling

> Tool names must match OpenAI's function-name regex `^[a-zA-Z0-9_-]{1,64}$`. Dotted names like `flight.locate` are valid in ProvEdit policies but not in OpenAI tool specs - use `flight_locate`. `wrapOpenAITools` throws at registration if any spec name is invalid.

```ts
import { wrapOpenAITools, toToolMessage } from '@provedit/sdk/openai';

const { dispatchAll } = wrapOpenAITools(provedit, [
  {
    name: 'issue_refund',
    targetKind: 'payment',
    describe: (a) => ({ ref: a.customerId as string, summary: `refund ${(a.amountCents as number) / 100} to ${a.customerName}` }),
    handler: async (a) => stripe.refunds.create({ /* ... */ }),
  },
  // ...other tools
]);

const completion = await openai.chat.completions.create({ model: 'gpt-4o', messages, tools });
const toolCalls = completion.choices[0].message.tool_calls ?? [];
const results = await dispatchAll(toolCalls, { sessionId: conversationId });
messages.push(...results.map(toToolMessage));
```

Every tool call the model makes is now recorded twice (intent + result), policy-checked, and visible on the verify page.

## Concepts

- **Two-phase recording**: every `run()` records an `invocation` action before executing and a `.result` action after, linked by `parentActionId`.
- **Policy gates**: the chain API returns one of `allow | require_approval | deny` per call. The SDK enforces it.
- **Context propagation**: nested `run()` calls auto-link via AsyncLocalStorage, so an LLM-driven sub-tool inherits the parent action id.
- **Result hashing**: outputs are SHA-256 hashed and stored on the result entry so tampering is detectable later.

## Errors

- `PolicyDeniedError` - the API said `deny`. Action recorded, executor never ran.
- `ApprovalRejectedError` - approval flow ended in `denied`.
- `ApprovalTimeoutError` - no human responded within `approvalTimeoutMs` (default 12 hours; pass a smaller number on `createClient` to fail faster).
- `PolicyNotFoundError` - the agent key is bound to a policy that has no active version on this tenant (deleted, or never created). The SDK fails closed rather than silently falling back to the tenant default; rebind the key in the portal or re-activate the policy.

> **Caveat for long approval timeouts**: `run()` long-polls `/v1/actions/:id/wait`. Cloud load balancers and API gateways often cap a single inbound HTTP connection well below 12 hours (commonly 60-240 seconds), so the request may return early with a timeout even when `approvalTimeoutMs` is set higher. SDK 0.3.x does not auto-reconnect; it just throws `ApprovalTimeoutError`. If you hit this, set `approvalTimeoutMs` on `createClient` to match your gateway's idle limit and poll again from caller code, or pin to a future SDK release that adds a reconnect loop.

All three carry the `actionId` so you can link the user to the timeline entry.

## License

MIT.
