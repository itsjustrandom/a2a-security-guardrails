# SDK Integration Examples

These examples show how to wire `@a2a-security/node` into real application
flows.

## Files

- `express-chat-server.example.js`
  - input guard middleware before LLM call
  - output guard before returning response
  - maps `BLOCK` / `REQUIRE_APPROVAL` / `REDACT` / `MODIFY` decisions

- `nextjs-route.example.js`
  - Next.js App Router `POST` route protection pattern
  - same request + response security stages

- `tool-execution-guard.example.js`
  - secures agent/tool invocations before execution
  - blocks dangerous tools and risky argument patterns

- `gateway-hooks.example.js`
  - request/response/tool/usage hook set for proxy/gateway-style integrations
  - standardized short-circuit decision contract (`allowForward`, `statusCode`)

## Notes

- These are intentionally lightweight reference snippets.
- Replace placeholder `callYourLlmProvider(...)` / `executeActualTool(...)`
  functions with your production integrations.
