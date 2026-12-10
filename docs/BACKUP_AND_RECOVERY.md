# Reference Server v0.1 — Backup and Recovery

Synthetic engineering reference. Implementation: `packages/api/src/backup.ts`; commands
`tiwizi-api backup` and `tiwizi-api restore`. Tested by `packages/api/tests/operations.test.mjs`
(tests 5–7), `packages/api/tests/operations-online.test.mjs` (scenarios 7–10) and steps 10a–10c of
`deploy/quickstart.sh`.

## What a backup contains

One backup covers everything the configuration file names:

| Backup path                                 | Source                                                                                             | Notes                           |
| ------------------------------------------- | -------------------------------------------------------------------------------------------------- | ------------------------------- |
| `issuer-<n>/signing-key.json`               | Issuer signing key                                                                                 | **Secret.** 0600                |
| `issuer-<n>/controller.json`                | Public controller document key                                                                     |                                 |
| `issuer-<n>/key-history.sqlite`             | Hash-chained key history                                                                           | SQLite online-backup copy       |
| `issuer-<n>/issuer.sqlite`                  | Issuance store (credentials, lifecycle)                                                            | SQLite online-backup copy       |
| `issuer-<n>/publisher.sqlite`               | Published status lists                                                                             | SQLite online-backup copy       |
| `issuer-<n>/publication-checkpoints.sqlite` | Append-only publication checkpoints                                                                | SQLite online-backup copy       |
| `issuer-<n>/authorization.json`             | Trusted authorization registry                                                                     | Copied from `authorizationPath` |
| `idempotency.sqlite`                        | Idempotency and lifecycle operation records                                                        | SQLite online-backup copy       |
| `verifier-<n>/history-<i>.sqlite`           | Verifier's trusted key history per issuer                                                          |                                 |
| `verifier-<n>/rollback.sqlite`              | Verifier status rollback store (if present)                                                        |                                 |
| `manifest.json`                             | Format, version, tenants, identifiers, file sizes and SHA-256, latest checkpoint, credential count |                                 |

TLS keys, API token digests and the configuration file itself are **not** in the backup: they are
deployment secrets/config, managed separately (in the Compose project, by `synthetic-init`).

## Consistency

- Issuer storage is backed up only while the backup command holds **writer ownership** of every issuer
  tenant and the idempotency lock. Stop the issuer first; a backup against a running issuer fails with
  `STORAGE_WRITER_LOCKED` and writes nothing.
- Each database is copied with the SQLite online-backup API, switched to `journal_mode=DELETE` (no
  `-wal`/`-shm` sidecars) and checked with `PRAGMA integrity_check` (`BACKUP_INTEGRITY_CHECK_FAILED`).
- Verifier databases are copied online with the same API while the verifier keeps running.
- Output goes to `<out>.partial-<uuid>` and is renamed to `<out>` only when complete. An existing
  `<out>` is refused (`BACKUP_TARGET_EXISTS`). Directories are 0700, files 0600, owned by the service UID.

The command prints `manifestSha256`. **Record it outside the backup**, together with the output of
`tiwizi-api checkpoint`.

## Restore

```bash
tiwizi-api restore --config <target-config.json> --from <backup-dir> \
  --manifest-sha256 <hex> --external-checkpoint <checkpoint.json>
```

Restore writes into the storage paths of the **target** configuration and never overwrites. It fails
closed, leaving no files in the target, on any of:

| Code                                                  | Condition                                                                               |
| ----------------------------------------------------- | --------------------------------------------------------------------------------------- |
| `BACKUP_MANIFEST_INVALID`                             | Manifest missing, malformed, unknown format/version, bad file names                     |
| `BACKUP_MANIFEST_DIGEST_MISMATCH`                     | `--manifest-sha256` does not match                                                      |
| `BACKUP_PERMISSIONS_UNSAFE`                           | Symlink, group/other-accessible file or directory, wrong owner                          |
| `BACKUP_COMPONENT_MISSING` / `BACKUP_UNEXPECTED_FILE` | File set differs from the manifest                                                      |
| `BACKUP_COMPONENT_CORRUPT`                            | Size/SHA-256 mismatch or SQLite integrity failure                                       |
| `BACKUP_TENANT_MISMATCH`                              | Tenant, issuer, status list or policy differs from the target configuration             |
| `RESTORE_TARGET_NOT_EMPTY`                            | Any target path already exists                                                          |
| `RESTORE_TARGET_PARENT_MISSING`                       | Target parent directory missing                                                         |
| `RESTORE_INCONSISTENT`                                | Staged state disagrees with the manifest (checkpoint seq/digest, key, credential count) |
| `RESTORE_OLDER_THAN_EXTERNAL_CHECKPOINT`              | Backup is older than an external checkpoint you supplied                                |
| `EXTERNAL_CHECKPOINT_MISMATCH`                        | Backup's history at that sequence differs from the external checkpoint (fork)           |
| `RESTORE_COMMIT_FAILED`                               | Final rename/link failed                                                                |

Issuer state is staged at `<baseDir>.restore-<uuid>` and opened by the real issuer runtime (signing
key, controller document, key history, checkpoint reconciliation, published status list) before it is
renamed into place. Shared files are committed with `link()`, which cannot replace an existing file.

## Demonstrated restoration into a separate environment

`operations-online` scenario 9 and quickstart step 10b restore into **separate** storage (new
directories / new Compose volumes `issuer-data-dr`, `issuer-registry-dr`) and start the restored issuer
on the same public identity. Both check that:

- the restored issuer serves byte-identical credentials (`cmp` in the quickstart, string equality in the test);
- credential identifiers, proofs, controller document and signing key are unchanged — the independent
  verifier accepts the original credentials;
- status is retained — revoked credentials stay revoked, active stay active;
- a complete new lifecycle (issue, revoke, correct) works on the restored issuer and is verified by the
  independent verifier (scenario 10, step 10c).

## External checkpoints

`tiwizi-api checkpoint` prints `{statusListId, seq, validFrom, digest}` of the latest published status
list. The issuer cannot protect itself against an attacker or mistake that replaces **all** of its
storage at once with an older, internally consistent copy. Only a record kept **outside** the issuer
storage can detect that. Operators must:

1. Save the checkpoint after every backup and every status refresh, somewhere the issuer host cannot
   rewrite (another system, write-once storage, a signed log).
2. Pass the most recent one to every restore with `--external-checkpoint`.

## Whole-storage rollback limitations

- Restoring an older backup **rolls back the issuer**: credentials issued and revocations/corrections
  published after the backup are lost from the issuer's records. Without an external checkpoint the
  restore cannot know this.
- Verifiers that already observed a newer status list will reject the restored, older list
  (`STATUS_ROLLBACK`) until the issuer publishes a list newer than what they saw. That is intended:
  verifier rollback protection is not weakened by issuer restore.
- Revocations lost by restoring an older backup must be re-applied by the operator from their own
  records; the reference has no other source for them.
- Running a restored copy **and** the original at the same time forks the issuer (two histories under one
  identity). Writer ownership is per storage directory and cannot prevent this across copies; external
  checkpoints detect it at the next restore (`EXTERNAL_CHECKPOINT_MISMATCH`).
- Restoring an older **verifier** rollback store weakens that verifier's rollback protection to what
  the backup had observed.
- Backups are not encrypted. They contain the signing key; store them with the same protection as the
  live key.
