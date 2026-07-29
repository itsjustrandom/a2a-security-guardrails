# Release Instructions (No Publish)

This file provides release artifact steps without publishing packages.

## Current target version

- `@a2a-security/core`: `0.1.2`
- `@a2a-security/node`: `0.1.2`
- `@a2a-security/a2a-node`: `0.1.2`

## Validate before tagging

```bash
npm install
npm run test
```

## Create release commit

```bash
git add .
git commit -m "chore(release): prepare 0.1.2 artifacts"
```

## Create git tags (artifact only)

```bash
git tag core-v0.1.2
git tag node-v0.1.2
git tag a2a-node-v0.1.2
```

## Push commit + tags

```bash
git push origin HEAD
git push origin core-v0.1.2 node-v0.1.2 a2a-node-v0.1.2
```

> This workflow prepares release metadata and tags only. It does not publish to npm.
