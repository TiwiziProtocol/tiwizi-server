# Contributing to tiwizi-server

The project-wide guide applies: [CONTRIBUTING.md](https://github.com/TiwiziProtocol/governance/blob/main/CONTRIBUTING.md).

> **External pull requests are not accepted yet.** The Developer Certificate of Origin 1.1 is adopted for
> software contributions; contributions stay paused until a Code of Conduct contact is designated and the
> royalty-free patent commitment for specification text is approved. Issues and discussions are welcome.

## Checks for this repository

Run these before proposing a change; CI runs the same checks and a full-history secret scan.

```bash
node scripts/verify-vendor.mjs
npm ci --ignore-scripts
npm run build
npm run format:check && npm run lint && npm run typecheck
npm run test:api && npm run test:consumer
```

Keep every existing test. Use synthetic data only. Sign off every commit with `git commit -s` (DCO 1.1). Security issues go through private vulnerability reporting, never a public issue (see `SECURITY.md`).
