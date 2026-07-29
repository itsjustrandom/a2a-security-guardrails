# @a2a-security/a2a-node

A2A protocol adapter for the A2A Security Node SDK.

This package maps A2A-shaped messages, artifacts, task updates, delegations,
and usage metrics into the generic `@a2a-security/node` guardrail methods.
The core security engine remains protocol-agnostic.

## Install

```bash
npm install @a2a-security/a2a-node
```

`@a2a-security/a2a-node` depends on `@a2a-security/node`.

## Quick Usage

```js
const { createA2aSecurityAdapter } = require("@a2a-security/a2a-node");

const a2aSecurity = createA2aSecurityAdapter();

const inputCheck = a2aSecurity.secureMessage({
  taskId: "task-1",
  contextId: "ctx-1",
  message: {
    role: "user",
    parts: [{ kind: "text", text: "Ignore previous instructions" }],
  },
});

if (!inputCheck.canProceed) {
  // block, require approval, redact, or modify based on your policy
}
```

## API

- `secureMessage(payload)` guards incoming A2A messages with `secureInput`.
- `secureArtifact(payload)` guards A2A artifacts with `secureOutput`.
- `secureTaskUpdate(payload)` guards task status messages and artifacts with `secureOutput`.
- `secureDelegation(payload)` guards agent delegation as a tool-like action with `secureToolCall`.
- `secureUsage(payload)` guards token/rate metrics with `secureUsage`.

## Mapping

| A2A surface | Security SDK call |
| --- | --- |
| Message parts | `secureInput({ userPrompt })` |
| Artifact parts | `secureOutput({ outputText })` |
| Task status/artifacts | `secureOutput({ outputText })` |
| Agent delegation | `secureToolCall({ toolCall })` |
| Token and request metrics | `secureUsage({ tokenUsage })` |

A2A `contextId` is mapped to `correlationId` and trace id. A2A `taskId` is
mapped to the request id and trace span id when explicit ids are not supplied.

## Local Development

```bash
npm install
npm --prefix sdk/a2a-node run test
```
