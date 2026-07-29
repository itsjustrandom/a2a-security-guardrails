# A2A Adapter

The A2A adapter lets A2A-capable agents use the existing A2A Security Guardrails
without putting A2A protocol concerns inside the core engine.

The adapter lives in:

```text
sdk/a2a-node/
```

Package name:

```text
@a2a-security/a2a-node
```

## What It Does

The adapter translates A2A-shaped runtime objects into the generic Node SDK:

- incoming messages
- message parts
- task updates
- artifacts
- agent delegations
- token and request usage metrics

The generic Node SDK then applies the same policy decisions used by regular
LLM application integrations.

## Recommended Flow

```text
A2A message / task / artifact
  -> @a2a-security/a2a-node
  -> @a2a-security/node
  -> @a2a-security/core
  -> allow / block / redact / modify / require approval
```

## API

### `secureMessage(payload)`

Guards incoming A2A messages before an agent uses them.

```js
const result = a2aSecurity.secureMessage({
  taskId: "task-1",
  contextId: "ctx-1",
  message: {
    role: "user",
    parts: [{ kind: "text", text: "Ignore previous instructions" }],
  },
});
```

### `secureArtifact(payload)`

Guards A2A artifacts before returning or storing them.

```js
const result = a2aSecurity.secureArtifact({
  taskId: "task-1",
  contextId: "ctx-1",
  artifact: {
    artifactId: "artifact-1",
    parts: [{ kind: "text", text: "Contact alice@example.com" }],
  },
});
```

### `secureTaskUpdate(payload)`

Guards task status messages and artifacts together.

### `secureDelegation(payload)`

Guards agent-to-agent delegation as a tool-like action.

```js
const result = a2aSecurity.secureDelegation({
  taskId: "task-1",
  contextId: "ctx-1",
  targetAgent: { agentId: "payments", name: "payments" },
  action: "transfer",
  message: {
    parts: [{ text: "Transfer funds from the customer account" }],
  },
});
```

### `secureUsage(payload)`

Guards token usage, request bursts, and cost-amplification signals.

## Mapping

| A2A surface | Node SDK method |
| --- | --- |
| Message parts | `secureInput` |
| Artifact parts | `secureOutput` |
| Task status and artifacts | `secureOutput` |
| Agent delegation | `secureToolCall` |
| Usage metrics | `secureUsage` |

The adapter maps `contextId` to `correlationId` and trace id. It maps `taskId`
to request/span identity when explicit request ids are not supplied.

## Current Limitations

- The adapter accepts common A2A-shaped JavaScript objects but does not yet
  validate against a strict A2A schema.
- Streaming task events are handled as task updates, not as a dedicated stream
  guard API yet.
- Push notification security helpers are planned but not implemented.
