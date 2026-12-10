# Tiwizi Reference Server v0.1

**Scope:** synthetic engineering reference only. Private repository, synthetic data, no production
deployment, no public release. The protocol identifiers and proof format are unchanged from the
frozen v0.1 profile; this work only makes the existing issuer and verifier runtimes operable.

The reference server is one Node 24 program, `packages/api/bin/tiwizi-api.js` (the image entrypoint),
that runs in one of three roles chosen by its configuration file:

| Role       | What it serves                                                                                                                    | Persistent state it owns                                                                                                                              |
| ---------- | --------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `issuer`   | HTTPS issuance API (issue, retrieve, revoke, correct), public controller document, public signed status list, `/health`, `/ready` | Signing key, controller document, key history, issuance store, publication store, publication checkpoints, idempotency/lifecycle records, writer lock |
| `verifier` | Verification API that resolves issuers over HTTPS under an explicit trust policy                                                  | Trusted key history per issuer, status rollback store                                                                                                 |
| `combined` | Both, in one process (synthetic demonstration only)                                                                               | Both sets, in separate directories                                                                                                                    |

There is no central Tiwizi service: every issuer publishes its own controller document and status
list, and every verifier decides independently which issuers it trusts.

## Commands

| Command                                                                                                       | Purpose                                                                                                            | Needs writer ownership                                    |
| ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------- |
| `tiwizi-api --config <file>`                                                                                  | Start the server                                                                                                   | Yes (each issuer tenant, and the idempotency store)       |
| `tiwizi-api provision --config <file> --tenant <id>`                                                          | Create a new issuer identity, key history and initial status list (checkpoint seq 1). Refuses if any state exists. | Yes                                                       |
| `tiwizi-api refresh-status --config <file> --tenant <id>`                                                     | Re-sign the current status list with a new `validFrom`, keeping every bit                                          | Yes                                                       |
| `tiwizi-api checkpoint --config <file> --tenant <id>`                                                         | Print the latest durable publication checkpoint (read-only)                                                        | No                                                        |
| `tiwizi-api backup --config <file> --out <dir>`                                                               | Consistent backup of all configured issuer and verifier state                                                      | Yes for issuer tenants; verifier stores are copied online |
| `tiwizi-api restore --config <file> --from <dir> [--manifest-sha256 <hex>] [--external-checkpoint <file>]...` | Fail-closed restore into empty targets                                                                             | Yes (of the new target)                                   |
| `tiwizi-api trust-issuer --config <verifier.json> --tenant <id> --issuer <url> [--expect-key <multibase>]`    | Verifier onboarding: fetch the issuer's controller document over HTTPS and record its key                          | No (verifier)                                             |
| `tiwizi-api probe --config <file> [--path /ready\|/health]`                                                   | Container health/readiness probe over loopback                                                                     | No                                                        |

Every command prints one JSON event per line on stdout (`PROVISIONED`, `LISTENING`,
`PUBLICATION_CHECKPOINTS`, `LIFECYCLE_RECOVERY`, `STATUS_REFRESHED`, `CHECKPOINT`, `BACKUP_COMPLETED`,
`RESTORED`, `ISSUER_TRUSTED`, `PROBE`, `STOPPING`, `STOPPED`). Failures print
`{"event":"<COMMAND>_FAILED","code":"<STABLE_CODE>"}` on stderr and exit 1. No stack traces, keys,
tokens or credential subjects are printed.

## Operational guarantees added in v0.1

1. **Single writer per issuer storage directory** — see [OPERATOR_GUIDE.md](OPERATOR_GUIDE.md#single-writer-ownership).
2. **Checkpointed, monotonic status publication** — every published status list is recorded in an
   append-only checkpoint store before and after publication; older, equivocating or bit-clearing
   documents are refused; startup refuses rolled-back or unrecorded publication storage and completes
   an interrupted publication.
3. **Backup and fail-closed restore** — see [BACKUP_AND_RECOVERY.md](BACKUP_AND_RECOVERY.md).
4. **Reproducible deployment** — pinned Dockerfile and Compose project, non-root, read-only root
   filesystem, health/readiness checks, graceful shutdown — see [DEPLOYMENT_SECURITY.md](DEPLOYMENT_SECURITY.md).
5. **Quickstart** — `deploy/quickstart.sh` runs all ten operator steps against real containers.
6. **Operational acceptance** — `packages/api/tests/operations.test.mjs` (in-process, 7 tests) and
   `packages/api/tests/operations-online.test.mjs` (real processes, separate UIDs, HTTPS, 12 scenarios),
   both in mandatory CI. Evidence: [EVIDENCE.md](../EVIDENCE.md) (the historical assurance report stayed in the private archive).

## Files

| Path                                          | Content                                                        |
| --------------------------------------------- | -------------------------------------------------------------- |
| `Dockerfile`, `.dockerignore`                 | Pinned multi-stage image `tiwizi-reference:0.1.0-synthetic`    |
| `deploy/compose.yaml`                         | Issuer, verifier, setup, tools and disaster-recovery services  |
| `deploy/quickstart.sh`                        | The ten-step quickstart                                        |
| `deploy/config/*.example.json`                | Issuer-only, verifier-only and combined example configurations |
| `deploy/scripts/synthetic-init.sh`            | Generates a synthetic CA, TLS certificates, tokens and configs |
| `deploy/scripts/image-check.sh`               | Image hygiene check used by CI                                 |
| `deploy/client/tiwizi-client.mjs`             | Synthetic operator/relying-party client used by the quickstart |
| `packages/api/src/writer-lock.ts`             | Writer ownership                                               |
| `packages/api/src/publication-checkpoints.ts` | Publication checkpoints                                        |
| `packages/api/src/backup.ts`                  | Backup and restore                                             |
| `packages/api/src/onboarding.ts`              | Verifier onboarding                                            |

## Not supported (production capabilities)

The v0.1 reference server is **not production ready**. Not implemented:

- multi-writer or high-availability issuers, replication, failover or shared/network filesystems;
- hardware-backed or KMS key custody, key rotation through the operator CLI, compromise response;
- an externally anchored checkpoint or transparency log (external checkpoints are operator files);
- online (hot) issuer backup — the issuer must be stopped to back it up;
- encrypted backups, off-site retention, or automated backup scheduling;
- a public timestamp or evidence authority (the evidence authority is synthetic);
- operator identity, audit log shipping, metrics, alerting, rate limiting beyond the built-in per-key limits;
- certificate issuance/renewal (ACME), secret managers, or an issuer-side web frontend. (A separate, verifier-only web application exists: see [tiwizi-verifier](https://github.com/TiwiziProtocol/tiwizi-verifier).)

Independent interoperability, legal, independent security audit and production release gates remain
**BLOCKED** (see the release gates in the [governance repository](https://github.com/TiwiziProtocol/governance)).
