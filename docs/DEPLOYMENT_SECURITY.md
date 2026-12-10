# Reference Server v0.1 — Deployment Security

Synthetic engineering reference. This describes what the shipped `Dockerfile` and
`deploy/compose.yaml` enforce, and what remains the operator's responsibility. It is **not** a
production hardening guide; production deployment is out of scope and blocked (RELEASE_GATES.md H).

## Image

| Control             | How                                                                                                                                                        |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Pinned base         | `node:24-bookworm-slim@sha256:f3690d9d…` (Node v24.23.0), by index digest                                                                                  |
| Pinned dependencies | `npm ci --ignore-scripts` from the committed `package-lock.json`; dev dependencies pruned; sources and tests removed                                       |
| Non-root            | `USER 10001:10001` (`tiwizi`, nologin, no home); it owns nothing under `/app`                                                                              |
| No secrets          | `.dockerignore` excludes keys, PEMs, tokens, SQLite files, `signing-key.json`, `deploy/.local`, docs and tests. Runtime directories are empty in the image |
| Fail closed         | Without a configuration file the container exits non-zero                                                                                                  |
| Signals             | `STOPSIGNAL SIGTERM`; the server drains for up to 10 s, then exits 0                                                                                       |
| Health              | `HEALTHCHECK` runs `tiwizi-api probe` (loopback `/ready`)                                                                                                  |

`deploy/scripts/image-check.sh` verifies the user, Node major version, absence of key/token/state
files, empty runtime directories and fail-closed startup. It runs in CI (`reference-deployment` job).

The one-shot `synthetic-init` service uses the pinned full `node:24-bookworm` image only because it
needs OpenSSL; it runs as root with **no network**, writes configs owned by UID 10001 with mode 0600,
and exits.

## Containers (Compose)

Every long-running and operator service uses:

- `read_only: true` root filesystem, `/tmp` as a 16 MiB tmpfs;
- `cap_drop: [ALL]`, `no-new-privileges:true`, `init: true`;
- `stop_grace_period: 20s`;
- the issuer additionally sets the namespaced sysctl `net.ipv4.ip_unprivileged_port_start=0` so the
  unprivileged process can bind 443 inside its own network namespace (no `NET_BIND_SERVICE` capability).

Provisioning and restore run with `network_mode: none`.

## Isolation between issuer and verifier

| Volume                                                      | Mounted by                                         |
| ----------------------------------------------------------- | -------------------------------------------------- |
| `issuer-data` (signing key, all issuer SQLite, writer lock) | `issuer`, `issuer-provision`, `issuer-admin`       |
| `issuer-config` (issuer TLS key, token digests)             | issuer services only, read-only                    |
| `issuer-registry` (trusted authorization registry)          | issuer services (read-only), `registry-admin`      |
| `issuer-backups`                                            | `issuer-admin`, `issuer-restore` (read-only)       |
| `issuer-data-dr`, `issuer-registry-dr`                      | `issuer-restore`, `issuer-dr`, `registry-admin-dr` |
| `verifier-data`, `verifier-config`                          | `verifier`, `verifier-onboard` only                |
| `client-config`, `client-work`                              | `client` only (tokens and exported credentials)    |

The verifier **never** mounts an issuer volume. It learns the issuer's key only over HTTPS during
`trust-issuer` onboarding and status only from the public status list. `operations-online` scenario 11
additionally shows, with real UIDs, that the verifier process cannot read the issuer's signing key,
databases, idempotency store, TLS key or backups (`EACCES`).

## Network

The verifier's resolver refuses private, loopback, link-local and other special-purpose addresses
and non-default ports (SSRF and DNS-rebinding protection; unchanged from API 04). To keep that
protection on in the demo, the Compose `protocol` network is `internal: true` (no route off the host)
and uses `11.0.0.0/24` as a synthetic stand-in for public addresses; the issuer listens on 443 at
`issuer.tiwizi.test`. Do not attach this network to anything else, and never relax the resolver
policy to make a deployment work.

TLS: the synthetic CA's private key is discarded after it signs the issuer and verifier
certificates; verifiers trust only the CA file named in their tenant policy.

## Secrets handling

- Bearer tokens: only SHA-256 digests are in server configs; tokens live in the client volume and are
  read from files, never passed on command lines or printed.
- Signing key: created at provisioning inside the issuer volume (0600 in a 0700 directory). It leaves
  that volume only inside a backup (also 0600/0700). Backups are not encrypted.
- Process umask is `077`; every state file is tightened to 0600 at startup.
- Logs and error responses carry stable codes only — `operations-online` scenario 12 and API 05
  scenario 16 scan all process output and public responses for keys, tokens, subjects and stack traces.

## Operator responsibilities (not provided)

Real CA-issued certificates and renewal; secret storage (KMS/HSM, secret manager); encrypted and
off-site backups; host hardening and patching; image rebuilds for base-image security updates; log
retention; monitoring and alerting; network policy in front of the issuer; keeping issuer storage on a
local filesystem with a single mounting host (OPERATOR_GUIDE.md).
