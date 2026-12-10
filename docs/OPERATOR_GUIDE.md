# Reference Server v0.1 — Operator Guide

Synthetic engineering reference. Every command below is the one `deploy/quickstart.sh` runs; the
quickstart is the executable version of this guide. Run it with:

```bash
bash deploy/quickstart.sh
```

`KEEP=1 bash deploy/quickstart.sh` leaves the containers and volumes running for inspection. Without
`KEEP=1` the script removes its containers and volumes when it exits.

Inside the repository, the examples use `compose` as shorthand for
`docker compose -f deploy/compose.yaml -p tiwizi-quickstart`.

## 1. Provision

```bash
compose build issuer
compose run --rm synthetic-init        # synthetic CA, TLS certs, random tokens, configs (refuses to overwrite)
compose run --rm issuer-provision      # tiwizi-api provision --config /etc/tiwizi/config.json --tenant tenant-a
```

`synthetic-init` writes only SHA-256 digests of the bearer tokens into the server configs; the tokens
themselves go to the client volume. The CA private key is discarded after signing. Provisioning
creates the signing key, controller document, key history, issuance store, publication store and
publication checkpoints (seq 1) under `/var/lib/tiwizi/tenant-a`, all mode 0600 in a 0700 directory
owned by UID 10001. Provisioning refuses with `ISSUER_STATE_ALREADY_EXISTS` if any of these exist; it
never overwrites an identity.

For a non-Compose deployment, start from `deploy/config/issuer.example.json` and replace the
`REPLACE_WITH_SHA256_HEX_OF_*` placeholders (the server refuses to start until you do).

## 2. Configure approvals

Issuance, revocation and correction are authorized only by the operator's **trusted authorization
registry** (`authorizationPath`), never by request fields. The registry must be a regular file, not
writable by group or others. The quickstart edits it with:

```bash
compose run --rm registry-admin approve-contribution "$REGISTRY" "$SUBJECT" qs-1 /examples/contribution-1.json "$OPERATOR"
compose run --rm registry-admin allow-correction   "$REGISTRY" "$ORIGINAL" qs-1-fixed "$OPERATOR"
compose run --rm registry-admin allow-revocation   "$REGISTRY" "$SECOND" issued_in_error "$OPERATOR"
```

If the registry is missing or has unsafe permissions, `/ready` returns 503
`TRUSTED_AUTHORIZATION_NOT_READY` and mutating requests are refused.

## 3. Start the issuer

```bash
compose up -d --wait issuer
```

On start the server acquires writer ownership, reconciles the publication checkpoints
(`PUBLICATION_CHECKPOINTS` event: `consistent` or `intent_completed`), resumes recorded lifecycle
operations (`LIFECYCLE_RECOVERY`), then listens. The container healthcheck runs
`tiwizi-api probe` against `/ready`.

## 4. Start the verifier

```bash
compose run --rm verifier-onboard      # tiwizi-api trust-issuer ... over HTTPS
compose up -d --wait verifier
```

Onboarding fetches the issuer's controller document over HTTPS (trusting only the configured CA and
allowlisted URL), checks it has exactly one Multikey assertion method, records that key in the
verifier's own key history, and prints its fingerprint. Use `--expect-key <multibase>` to pin the
key you obtained out of band; a different key is refused with `TRUST_KEY_MISMATCH`. The verifier
service mounts no issuer volume.

## 5–9. Issue, retrieve, verify, correct/revoke, verify again

```bash
compose run --rm client issue qs-1 /examples/contribution-1.json --key qs-issue-1
compose run --rm client retrieve "$ORIGINAL" --out "$WORK/original.json"
compose run --rm client verify "$WORK/original.json"
compose run --rm client correct "$ORIGINAL" qs-1-fixed /examples/contribution-1-corrected.json --key qs-correct-1
compose run --rm client revoke "$SECOND" issued_in_error --key qs-revoke-2
compose run --rm client verify "$WORK/original.json"     # revoked
compose run --rm client status "$STATUS_LIST" 0 1 2
```

`--key` is the `Idempotency-Key`; repeating a request with the same key returns the recorded result.

## 10. Backup and restore

See [BACKUP_AND_RECOVERY.md](BACKUP_AND_RECOVERY.md). In short:

```bash
compose stop issuer
compose run --rm issuer-admin backup --config /etc/tiwizi/config.json --out /var/backups/tiwizi/backup-1
compose run --rm issuer-admin checkpoint --config /etc/tiwizi/config.json --tenant tenant-a
compose run --rm issuer-restore restore --config /etc/tiwizi/config.json --from /var/backups/tiwizi/backup-1 --manifest-sha256 "$MANIFEST_SHA256"
compose up -d --wait issuer-dr
```

## Single-writer ownership

Each issuer tenant directory has exactly one owner at a time. Ownership is an SQLite `BEGIN EXCLUSIVE`
transaction on `<baseDir>/writer.lock`, held for the whole life of the owning process; the idempotency
store has its own `<idempotencyPath>.lock`. Starting a second server, or running `provision`,
`refresh-status`, `backup` or `restore` against storage that is owned, fails immediately with
`STORAGE_WRITER_LOCKED` and changes nothing. `checkpoint` is read-only and always allowed.

- **Clean shutdown** (SIGTERM/SIGINT): the server stops accepting connections, lets in-flight requests
  finish for up to 10 s, closes the remaining connections, closes stores and releases ownership, then
  prints `STOPPED` and exits 0. Compose gives it 20 s (`stop_grace_period`).
- **Crash** (SIGKILL, OOM, power loss): the kernel releases the lock with the process. The next start
  acquires it, reconciles checkpoints and completes or reports interrupted lifecycle operations.
  `writer.lock.owner.json` is diagnostic only (PID, purpose, start time); it is never used to decide
  ownership and a stale copy is never a reason to delete anything.
- **Never** delete `writer.lock` to "unlock" storage. If a command reports `STORAGE_WRITER_LOCKED`, find
  and stop the owning process.

### Filesystem and deployment assumptions

- Issuer storage is on a **local** POSIX filesystem with working `fcntl` byte-range locks (ext4, xfs,
  APFS, Docker named volumes on a local driver). NFS, SMB, FUSE/object-store mounts and host
  bind-mounts shared between machines are **not supported**: locks may be advisory-only or silently
  ignored there.
- One host mounts a given issuer volume at a time. Ownership does not protect against two hosts each
  mounting a copy of the same volume (that is a fork of the issuer; see whole-storage rollback in
  BACKUP_AND_RECOVERY.md).
- All processes that touch the storage are the reference server itself; manual SQLite edits while the
  server runs are outside the model.

## Status refresh

A status list has a validity window (one hour in the reference). Refresh it before it expires:

```bash
compose stop issuer
compose run --rm issuer-admin refresh-status --config /etc/tiwizi/config.json --tenant tenant-a
compose up -d --wait issuer
```

Refresh requires ownership, refuses if the published list does not match the latest checkpoint
(`STATUS_PUBLICATION_ROLLBACK_DETECTED`), keeps every revocation bit, and records a new checkpoint.
Record the `checkpoint` output outside the issuer's storage after each refresh and each backup.

## Stable error codes (operator-facing)

| Code                                   | Meaning                                                   | Action                                                       |
| -------------------------------------- | --------------------------------------------------------- | ------------------------------------------------------------ |
| `STORAGE_WRITER_LOCKED`                | Another live process owns the storage                     | Stop that process first                                      |
| `ISSUER_STATE_ALREADY_EXISTS`          | Provision on existing state                               | Use the existing identity, or restore                        |
| `ISSUER_PERSISTENT_STATE_MISSING`      | A required state file is absent                           | Restore from backup; never re-provision over a lost identity |
| `ISSUER_PERSISTENT_STATE_CORRUPT`      | A state file is unreadable                                | Restore from backup                                          |
| `PUBLICATION_CHECKPOINTS_CORRUPT`      | Checkpoint store failed integrity check                   | Restore from backup                                          |
| `STATUS_PUBLICATION_ROLLBACK_DETECTED` | Published status list is older than the latest checkpoint | Investigate; restore the publication store                   |
| `STATUS_PUBLICATION_UNCHECKPOINTED`    | Published list was never recorded                         | Investigate tampering                                        |
| `TRUSTED_AUTHORIZATION_NOT_READY`      | Registry missing or unsafe                                | Fix the registry file                                        |
| `BACKUP_*`, `RESTORE_*`                | See BACKUP_AND_RECOVERY.md                                |                                                              |
