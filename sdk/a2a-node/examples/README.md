# A2A Adapter Examples

These examples show how to use `@a2a-security/a2a-node` as a guardrail layer
around A2A messages, artifacts, task updates, delegations, and usage events.

Examples:

- `basic-message-guard.example.js`
- `artifact-guard.example.js`
- `delegation-guard.example.js`

Run from the repository root after installing dependencies and building the
generic Node SDK:

```bash
npm --prefix security-engine ci
npm --prefix sdk/node ci
npm --prefix sdk/a2a-node ci
npm --prefix sdk/a2a-node run test
```
