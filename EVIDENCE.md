# Engineering evidence — tiwizi-server

Share of the **507** internal engineering test executions recorded at the accepted source commit
(`d174bb5`):

| Suite                                   | Command / CI job                                 | Executions |
| --------------------------------------- | ------------------------------------------------ | ---------: |
| HTTP API                                | `npm run test:api` (`validate`)                  |         92 |
| Isolated API consumer                   | `npm run test:consumer` (`validate`)             |          1 |
| Real-HTTPS verification                 | `run-online-acceptance.sh` (`online-acceptance`) |         18 |
| Real-HTTPS lifecycle                    | `run-online-acceptance.sh` (`online-acceptance`) |         16 |
| Reference-server operational acceptance | `run-online-acceptance.sh` (`online-acceptance`) |         12 |
| **Total here**                          |                                                  |    **139** |

Separately (as before, not part of the 507): the reference image check and the **24-check** reference
deployment quickstart (`reference-deployment` job). The 31-check integrated web quickstart runs in
`tiwizi-verifier`.

## Changes made for the split

| File                                                 | Change                                                                                                                                                                                          |
| ---------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `package.json`, `package-lock.json`, `tsconfig.json` | New per-repository root. Lock derived from the accepted monorepo lock: no third-party version changed                                                                                           |
| `packages/api/tsconfig.json`                         | Dropped the `../sdk` project reference (the SDK is installed from vendored tarballs)                                                                                                            |
| `packages/api/tests/installed-package.test.mjs`      | Setup only: packs the API here and copies the vendored SDK tarballs instead of packing SDK workspaces. Assertions unchanged                                                                     |
| `scripts/api-consumer-test.sh`                       | New: the API half of the monorepo's `consumer-test.sh` (same lockfile, same test)                                                                                                               |
| `tests/fixtures/api-lifecycle-crash.mjs`             | Test-only crash wrapper loads the issuer module from `node_modules/@volunteer-protocol/issuer` (where the API now resolves it) so it still wraps the exact module instance the API process uses |
| `scripts/run-online-acceptance.sh`                   | Runs only the HTTP API online suites (the CLI suites run in `tiwizi-cli`)                                                                                                                       |
| `Dockerfile`                                         | Copies `vendor/` before `npm ci`                                                                                                                                                                |
| `deploy/compose.yaml`                                | Web verifier build context is `TIWIZI_WEB_VERIFIER_CONTEXT` (default: sibling `tiwizi-verifier` checkout)                                                                                       |
| `docs/REFERENCE_SERVER.md`                           | Three links retargeted (files that moved repositories or stayed in the private archive)                                                                                                         |

No test assertion was changed and nothing was replaced by a mock.

Limits: synthetic data only; Node 24 only; not production ready; no independent security audit.
