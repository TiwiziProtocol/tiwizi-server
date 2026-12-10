# HTTP API security model — private synthetic implementation

The API contains a reference security foundation and synthetic issuance, retrieval, revocation, correction, public issuer resource and online verification routes. It is not a production release and has not passed independent security review. Do not use real personal data or production keys.

## Authentication and authorization

Authentication is pluggable through the `Authenticator` interface. The included API-key authenticator/store is in-memory; it is not durable across process restarts. Protected routes and readiness fail closed when authentication is not configured.

Authenticated principals provide the server-controlled subject, tenant, and permissions. Issuance and retrieval require their respective permissions and authorization for the issuer derived from the configured tenant runtime. Caller-supplied tenant, issuer, approval, or permission values are never trusted.

Issuance also requires a separately configured `TrustedContributionApproval` policy. Authentication, possession of an API key, and the `credentials:issue` permission do not themselves approve an individual contribution. The policy receives the authenticated principal, tenant, server-selected issuer, subject, source version, and protocol-validated contribution. Missing policy or a denial fails closed.

Issue, read, verify, revoke and correct permissions each have a corresponding route.

## Credential revocation and correction

- **Authorization layers.** `credentials:revoke` / `credentials:correct`; the server-configured issuer must be in the principal's `allowedIssuers`; the credential must belong to that tenant's issuer (others are `404`, indistinguishable from unknown IDs); and a `TrustedLifecycleAuthorization` decision must allow this principal to revoke this credential for this reason, or to correct it to this source version. A correction additionally needs a `TrustedContributionApproval` of the corrected contribution. Request bodies are strict; caller-supplied approvals are rejected.
- **No authorize-all defaults.** The reference adapter reads an operator-managed registry on every decision. If it is missing, unreadable, malformed, writable by group/others, or bound to another tenant/issuer, every decision is denied and `/ready` fails with `TRUSTED_AUTHORIZATION_NOT_READY`. An adapter that throws yields `503`, never an approval.
- **Immutability.** Signed credentials are never deleted or modified. Revocation is a status-list bit; correction adds a new signed replacement and revokes the original. Original request digests are rebuilt from the stored signed credential, so the SDK's digest binding prevents request substitution.
- **Completion semantics.** Success is reported only after compare-and-swap publication, readback, SDK verification of the read-back list, and re-verification of the original (`revoked`) and, for corrections, the replacement (`active`). Anything less is `202` pending with a fixed reason code.
- **Durability.** Authorized decisions, validated SDK requests, replacement associations and status-list digests are recorded in SQLite before and during the SDK calls; recovery never re-decides authorization and never creates a second replacement. Timeouts never imply cancellation.
- **Conflicts.** One operation per credential (`lifecycle_operations` primary key), SDK-level conflict checks, in-process serialization per issuer, and SDK outbox ordering prevent concurrent correction/revocation races.

## Public protocol resources

Public controller documents and signed status lists are served only from an exact (host, path) table derived from trusted configuration, for `GET`/`HEAD`, without authentication, with query strings rejected. Identifiers must be HTTPS, unique across tenants and outside API paths. Only public verification methods and the published signed list are reachable. Private signing material, the issuance and idempotency databases, subject identities and credentials are never served. No request value maps to a filesystem path.

## Status-list refresh

Refresh is an explicit operator command (`tiwizi-api refresh-status`), not a background task. It verifies the current list against the issuer's active key, refuses while publications are pending or if any recorded revocation bit is missing, keeps the encoded list byte-for-byte, publishes with a strictly later `validFrom` by compare-and-swap, and verifies the readback. It signs under the key history's `withActiveAsync` guard, so a deactivated key cannot sign. It runs only with exclusive writer ownership and only when the published list equals the latest publication checkpoint.

## Writer ownership and publication checkpoints (Reference Server v0.1)

One process owns an issuer storage directory at a time (SQLite exclusive transaction on `writer.lock`; kernel-released on crash; never inferred from the diagnostic owner file). Every status-list publication passes through an append-only checkpoint store: the candidate is cryptographically verified, must be strictly newer than the last checkpoint, must not equivocate at the same `validFrom`, and must not clear any bit; an intent is recorded before compare-and-swap and completed after readback. Startup refuses rolled-back or unrecorded publication storage. Reads pass through unchanged, and verifier rollback protection is not modified. Whole-storage rollback can only be detected with external checkpoints (BACKUP_AND_RECOVERY.md).

## Issuer and credential data

Issuer startup loads durable signing key, key history, issuance, and publication state; startup does not provision an issuer or generate a replacement signing key. Provisioning is explicit and tenant-authorized. Missing, corrupt, or inconsistent required state prevents readiness. Runtime shutdown closes database handles without deleting issuer data.

The issuance route validates strict request fields and reuses the protocol schema and semantic validator. Durable idempotency records are bound to tenant, principal, action, issuer, key, and request digest, and associate the operation with the SDK's issuance reservation. Recovery uses SDK lifecycle semantics to avoid issuing a second credential for an uncertain operation.

Credential retrieval is tenant/issuer scoped and requires an active record. It exports through the SDK operation, which enforces SDK export eligibility; the API does not return the stored JSON as an unvalidated substitute. Credential-bearing responses use `Cache-Control: no-store`.

## Independent credential verification

### Trust configuration is server-controlled

`POST /v1/credentials/verify` requires `credentials:verify`. The authenticated principal's tenant selects exactly one `VerifierRuntime`; the request contains only `credential`, and any other field is rejected. Each runtime is constructed from an immutable, strictly validated policy:

- **Authorized issuer identities** — exact HTTPS issuer identifiers. A credential from any other issuer completes with `issuerTrust: "untrusted"` and no network activity. Reachability never establishes trust.
- **Trusted public-key history** — an operator-provisioned SQLite key history per issuer. The runtime opens it with a deny-all mutation callback; a signing key must be active in this history in addition to appearing in the issuer's controller document.
- **Exact HTTPS URL and origin allowlists** — per issuer. The resolver for a verification is built only from the matched issuer's URLs, so a credential cannot steer requests toward another issuer's endpoints, other hosts, IP literals, ports or fragments.
- **Trusted certificate authorities** — a PEM bundle in which every block must parse as an X.509 CA certificate; it replaces the system trust store for issuer retrieval. Bundles containing private keys are rejected.
- **Immutable protocol contexts** — the VC 2.0, DID, Multikey and protocol contexts are bundled and pinned; documents referencing other contexts are rejected.
- **Status freshness** — `maxStatusAgeMs`, plus the list's own `validFrom`/`validUntil`.
- **Persistent rollback observation** — a SQLite store per (tenant, policy).

Policies containing private-key, seed, idempotency, issuance or publisher storage fields are rejected (`VERIFIER_POLICY_PRIVATE_MATERIAL`). Missing histories, histories with no active key, unreadable CA bundles and unwritable rollback directories fail startup; runtime loss of a dependency makes `/ready` and the route return `503 VERIFIER_NOT_READY`.

### Network and SSRF protections

All retrieval uses the accepted HTTPS resolver: exact-URL and origin allowlists, DNS answers restricted to public unicast addresses and pinned for the connection, TLS validation against the configured CAs with SNI, redirects treated as failures (never followed), `application/json`/`application/ld+json` only, identity encoding only, a 1.5 MB response bound, per-document DNS/connect/response timeouts, a concurrency bound, and cancellation through the request's abort signal. Outbound requests are `GET` with only `host`, `accept`, `accept-encoding` and `connection` headers and no body: credential contents, volunteer identifiers, proof values and API tokens are never transmitted. Fragment identifiers of verification methods are resolved locally and never sent.

API 04 acceptance found and fixed a crash in the transport: an immediate connect failure (for example `ENETUNREACH` toward an unroutable allowlisted host) was emitted before the request attached its error listener, terminating the process. The pinned DNS answer is now delivered asynchronously, so such failures become an ordinary `CONNECTION_FAILED` outcome.

### Logging and errors

Verification never logs credential bodies, identifiers, proof values or tokens. Request logs contain method, route template, status, request ID and duration. Issue codes and messages are drawn from a fixed table; raw resolver, TLS or socket text (which can contain hostnames or addresses) is mapped to fixed codes. Unexpected errors log only `VERIFY_ERROR` with the request ID and return `500 INTERNAL_ERROR`.

### Rollback storage: isolation and limitations

Observations are atomically persisted in `rollback-<sha256(tenant, policy)>.sqlite` inside the policy's rollback directory, so tenants and policies never share rollback state and observations survive process restarts. A list with a lower `validFrom` than one previously observed, or equal `validFrom` with different content, is reported as `status: "unknown"` with `STATUS_ROLLBACK`.

Limitations:

- **First observation is trusted.** A verifier with no prior observation for a list (new deployment, new tenant or policy, or deleted store) accepts any validly signed, fresh list, including one older than lists other verifiers have seen. Isolation therefore also means one tenant's observations do not protect another.
- **Trusted storage.** Rollback detection is only as strong as the integrity of the rollback directory. Restoring an older backup, deleting the file or giving another principal write access can defeat it. Keep it on durable, verifier-controlled storage.
- **Freshness window.** Within `maxStatusAgeMs` an issuer (or attacker replaying signed lists) can still serve the newest list the verifier has not yet seen; rollback protection is relative to what this verifier observed.
- **No automatic refresh.** Status lists are fetched per verification. When they become stale, outcomes become `unknown`; nothing is refreshed in the background.

### Outcome semantics

Proof validity, current issuer-key authorization, status, configured issuer trust, presenter identity and claim accuracy are reported separately; there is no universal verified flag. `presenterIdentity` and `claimAccuracy` are always `not_checked`. A `200` response means the verification completed, never that the credential is trustworthy or that the contribution happened.

## HTTP protections

- Bounded streamed request bodies and strict JSON content-type enforcement. The verification route additionally reads its body through its own bounded stream reader (66,560 bytes) and rejects declared or streamed oversize bodies with `413`.
- Issuance, revocation and correction timeouts are response limits, not cancellation of in-flight mutations; clients must retry with the same idempotency key. Verification deadlines cancel resolver work.
- Sanitized errors, request IDs, and route-template logging; sensitive request bodies, credentials, identities, and keys are not logged.
- Pre-authentication rate limiting does not trust forwarded client-address headers. Authenticated limits are keyed by principal. Active rate-limit buckets are not evicted to admit new identities; a full limiter denies new buckets until existing buckets expire.
- Limiter window, request maximum, and bucket maximum must be positive safe integers.
- Verification has a dedicated per-principal limiter (default 60/min, `429` with `Retry-After`) and a process-wide concurrency bound (default 8) in addition to each policy's own concurrency bound (default 4); saturation returns `503 VERIFIER_BUSY`.
- `/ready` reports failure when authentication or any configured runtime is missing or not ready. Idempotency storage is required when issuer routes are enabled; verifier-only deployments do not require issuer storage.

Test-only security harness routes are available only when explicitly enabled. Request-controlled publication or storage fault injection is not supported; acceptance fault injection lives only in test fixtures.

## Remaining deployment limitations

The API-key store and rate limits are process-local. SQLite is reference persistence, not distributed coordination; lifecycle serialization is per process plus SQLite transactions, and multiple writer processes per issuer are refused by writer ownership on a local filesystem (network filesystems are unsupported). The file-based authorization registry is a synthetic stand-in for a real system of record. Status-list refresh is manual. The reference TLS listener is for synthetic acceptance only. Production authentication and approval providers, operational key management, deployment hardening, and independent security review remain outside this private synthetic implementation.
