# Changelog

All notable changes to this project will be documented in this file.

## Unreleased

### Added

- Added `@a2a-security/a2a-node` adapter package scaffold under `sdk/a2a-node/`.
- Added A2A guards for messages, artifacts, task updates, delegations, and usage.
- Added A2A adapter examples, runtime mapping test, and public documentation.

## [0.1.1] - 2026-03-19

### Added

- Public open-source documentation set under `oss-docs/`.
- Community governance files:
  - `LICENSE`
  - `CONTRIBUTING.md`
  - `SECURITY.md`
  - `CODE_OF_CONDUCT.md`
- GitHub community templates:
  - PR template
  - bug report and feature request issue templates
- Neutral CI workflow at `.github/workflows/ci.yml`.

### Changed

- Cleaned public/open-source docs to remove phase-specific terminology.
- Updated package metadata for open-source readiness:
  - `@a2a-security/core` version `0.1.1` + MIT license field
  - `@a2a-security/node` version `0.1.1` + MIT license field
- Replaced SDK build script absolute local path with repo-safe relative path.

## [0.1.0] - Initial

- Initial modular security engine and Node SDK scaffold.
