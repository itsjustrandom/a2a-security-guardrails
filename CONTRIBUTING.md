# Contributing

Thanks for your interest in contributing to the A2A Security Guardrails.

## Scope

This repository currently accepts contributions focused on published open-source components:

- core security engine
- Node SDK
- A2A adapter
- tests, examples, and public OSS docs

Platform/Gateway enterprise features are out of scope unless explicitly opened.

## Development setup

```bash
npm install
```

## Validation before PR

```bash
npm --prefix security-engine run test:all
npm --prefix sdk/node run test
npm --prefix sdk/a2a-node run test
```

## Contribution types

We welcome:

- analyzer improvements
- policy-rule improvements
- SDK ergonomics improvements
- bug fixes
- test coverage improvements
- docs/examples improvements

## Pull request guidelines

1. Keep PRs focused and reasonably small.
2. Add or update tests for behavior changes.
3. Update relevant docs (README / oss-docs) when behavior changes.
4. Explain security impact in the PR description.

## Commit message suggestion

Use clear prefixes where possible, for example:

- `feat:` new functionality
- `fix:` bug fix
- `docs:` documentation change
- `test:` test change
- `refactor:` structural change without behavior change
