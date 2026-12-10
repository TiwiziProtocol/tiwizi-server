# HTTP API reference

The private API provides synthetic credential issuance, retrieval, revocation, correction, minimal public issuer resources, and independent verification. It is not a public service or production deployment.

## Routes

### `GET /health`

Liveness only. Returns `200` while the HTTP process is running.

### `GET /ready`

Role-aware and fail-closed. Returns `200` (with `role` when a service role is configured) only when authentication and every dependency of the configured role are ready; otherwise `503` with a machine-readable `code`.

| Role       | Required dependencies                                                                                                            | Not required                                     |
| ---------- | -------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| `issuer`   | authenticator, issuer runtimes, durable idempotency store, trusted contribution approval and lifecycle authorization (available) | verifier policies                                |
| `verifier` | authenticator, at least one verifier policy, each policy's trusted key histories and rollback store                              | issuer runtimes, signing keys, idempotency store |
| `combined` | all of the above                                                                                                                 | —                                                |

Codes: `RUNTIME_NOT_CONFIGURED`, `ISSUER_NOT_CONFIGURED`, `ISSUER_NOT_READY`, `IDEMPOTENCY_NOT_CONFIGURED`, `IDEMPOTENCY_NOT_READY`, `CONTRIBUTION_APPROVAL_NOT_CONFIGURED`, `LIFECYCLE_AUTHORIZATION_NOT_CONFIGURED`, `TRUSTED_AUTHORIZATION_NOT_READY`, `VERIFIER_NOT_CONFIGURED`, `VERIFIER_NOT_READY`. A verifier-only process never requires issuer infrastructure or authorization adapters. Wiring issuer infrastructure into a `verifier` role (or verifier policies into an `issuer` role) is rejected at startup with `SERVICE_ROLE_MISMATCH`.

### `POST /v1/credentials/issue`

Requires authentication, the `credentials:issue` permission, and authorization for the server-configured issuer. The body is a strict object containing only the protocol contribution fields. Unknown fields, including caller-supplied tenant, issuer, approval, and fault-injection fields, are rejected.

The contribution is checked using the protocol's existing schema and semantic validation. No API authentication or permission check by itself approves a contribution. A separately configured trusted contribution-approval policy must approve the authenticated tenant and principal, server-selected issuer, subject, source version, and contribution. If the policy is absent or denies the request, issuance is not authorized.

The request must include an `Idempotency-Key` containing 1–128 ASCII letters, digits, underscores, or hyphens. The key is scoped to tenant, principal, action, and issuer; reusing it with a different request digest returns `409 CONFLICT`.

Responses:

- `201 Created` only when the SDK explicitly confirms that the credential is active. The response contains the credential ID, status index, and active state, plus a `Location` header. Retrieve the signed credential through the retrieval route.
- `202 Accepted` when another live owner is processing the same operation or recovery is still pending. This response is not stored as a completed issuance result.
- `400 Bad Request` for malformed JSON, unsupported fields, invalid idempotency keys, or protocol schema/semantic validation failures.
- `401 Unauthorized` for failed authentication; `403 Forbidden` when the required permission, issuer authorization, or trusted contribution approval is absent.
- `409 Conflict` when an idempotency key is reused with a different request digest.
- `500`/`503` for an issuance or dependency failure; incomplete issuance is never represented as a successful `201`.

Idempotency ownership and the SDK issuance reservation are durably associated. A retry can recover an expired operation using the SDK's existing source-version reservation and lifecycle semantics; it must not create another credential because the earlier outcome is uncertain. A completed retry replays the original response, including `Location` and `Cache-Control`.

### `GET /v1/credentials/{id}`

Requires authentication, `credentials:read`, tenant isolation, and authorization for the owning issuer. The credential must be eligible for export under the SDK lifecycle and validation rules. The API uses the SDK export operation and returns its validated output; it does not substitute stored `credential_json` for SDK export. An ineligible or unknown credential is not exported.

### `POST /v1/credentials/{id}/revoke`

Requires authentication, `credentials:revoke`, authorization for the server-configured issuer, a credential issued by that tenant's issuer (otherwise `404`), and an explicit decision from the trusted lifecycle-authorization source for this principal, credential and reason. Body: `{"reason": "issued_in_error" | "contribution_withdrawn" | "subject_request" | "superseded"}`; unknown fields (including `approved`, `tenantId`, `issuer`) are rejected. `Idempotency-Key` is required.

The API rebuilds the credential's original issuance request from the stored signed credential, then calls the SDK `requestRevocation` and `publishRevocation`. The signed credential is never deleted or modified. Responses:

- `200` `{credentialId, state: "revoked", statusListCredential, statusListIndex, statusListDigest}` only after the updated signed status list has been published by compare-and-swap, read back, verified by the SDK, and the credential re-verified as `revoked` against the read-back list. `statusListDigest` is the SHA-256 of that list. No `Location` header.
- Repeating a completed revocation (same or different key) returns `200` with the same final state and does not republish.
- `202` `{status: "pending", code: "REVOCATION_PENDING", reason, phase, credentialId}` with `Retry-After` when the decision is recorded but publication is incomplete (for example the publisher database is unavailable). Nothing is reported as revoked. Retry with the same key, or let restart recovery finish it.

### `POST /v1/credentials/{id}/correct`

Requires authentication, `credentials:correct`, issuer authorization, ownership as above, a trusted correction authorization for (principal, credential, new `sourceVersion`) and a trusted contribution approval of the corrected contribution. Body: `{"sourceVersion": string, "contribution": {...}}`; the subject is always taken from the original credential.

The SDK correction lifecycle runs in order: the original signed credential is preserved; one replacement is reserved and its proof created (`requestCorrection`); the original is revoked by publishing and verifying the updated status list; the replacement is activated in the same SDK confirmation (`publishRevocation`). Responses:

- `201` with `Location` of the replacement and `{credentialId (replacement), state: "active", replacesCredentialId, originalState: "revoked", statusListIndex, originalStatusListIndex, statusListDigest}` only when the original is revoked and the replacement is active and verifies as active against the read-back list.
- `202` `{status: "pending", code: "CORRECTION_PENDING", phase, replacementCredentialId?}` when publication or activation is incomplete. The replacement is not exportable until the correction completes.

### Lifecycle errors

| Status | Code                                                                                                                                       | Meaning                                                                                                                                                                     |
| ------ | ------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `400`  | `BAD_REQUEST`                                                                                                                              | Malformed JSON, unknown field, invalid reason/contribution, missing or invalid key                                                                                          |
| `401`  | `UNAUTHORIZED`                                                                                                                             | Authentication failed                                                                                                                                                       |
| `403`  | `FORBIDDEN`                                                                                                                                | Missing permission, issuer not allowed, or not authorized/approved by the trusted source                                                                                    |
| `404`  | `NOT_FOUND`                                                                                                                                | Unknown, malformed, other-tenant or other-issuer credential                                                                                                                 |
| `409`  | `CONFLICT` · `LIFECYCLE_CONFLICT` · `LIFECYCLE_IN_PROGRESS` · `CREDENTIAL_NOT_ACTIVE` · `SOURCE_VERSION_CONFLICT` · `CONTRIBUTION_OVERLAP` | Key reused for another request or target; another operation owns this credential or key; credential already revoked/corrected; corrected source version or period conflicts |
| `503`  | `SERVICE_UNAVAILABLE`                                                                                                                      | Issuer or trusted authorization source unavailable; nothing was decided                                                                                                     |
| `504`  | `TIMEOUT`                                                                                                                                  | Deadline reached; **the operation is not cancelled** — retry with the same key                                                                                              |

### Lifecycle idempotency, concurrency and recovery

- Idempotency rows for `revoke`/`correct` are keyed by tenant, principal, action, issuer and key, and bound to the target credential and the digest of the validated request; a replay naming another target or body returns `409 CONFLICT`. Completed responses (including `409` rejections decided by the SDK) are replayed verbatim.
- Before any SDK call the authorized decision is recorded in `lifecycle_operations` (same SQLite database): tenant, issuer, target, action, principal, key, request digest and the validated server-built SDK request. At most one operation per target exists; a second, different operation on the same credential gets `409 LIFECYCLE_CONFLICT` while the first is incomplete, and `409 CREDENTIAL_NOT_ACTIVE` (or `200` for a repeated revocation) after it completes. The SDK store independently rejects conflicting corrections and revocations.
- Phases move forward only: `authorized` → `revocation_requested` | `replacement_reserved` (the replacement ID is stored and can never change) → `completed` (with the verified status-list digest).
- Operations for one issuer are serialized in process and published in SDK outbox order; an older recorded operation blocking the outbox is driven first.
- On startup the reference server resumes every incomplete operation before listening and prints `{"event":"LIFECYCLE_RECOVERY","completed":n,"pending":m,"codes":[...]}`. Recovery after interruption before replacement reservation, after replacement signing, before publication, after publication but before verified readback, and after lifecycle completion but before HTTP completion is covered by separate-process acceptance tests. The SDK never creates a second replacement for a target: an interrupted correction always resumes the reserved replacement.
- A resumed operation was already authorized; it is not re-decided. A new decision (different key) is always re-authorized.

### Public protocol resources

With `issuer.publicResources: true`, the reference issuer serves, unauthenticated, `GET`/`HEAD` only:

- at each tenant's `issuerId` URL: the controller document (`@context`, `id`, `assertionMethod` with public Multikey verification methods only);
- at each tenant's `statusListId` URL: the currently published signed Bitstring Status List read from the durable publisher.

Resources are matched by exact `Host` and path against a table built from trusted configuration; query strings, unknown hosts and other paths return `404`. No request value selects a file, database or tenant. Identifiers must be `https` URLs without query or fragment, must not use reserved API paths, and must be unique across tenants (validated at startup). Responses are `application/ld+json` with `Cache-Control: no-store`. Private keys, issuance records, subject identities and credential documents are never served. Verification-method fragments resolve to the controller document, as the secure HTTPS verifier expects. Serving them over TLS uses `listen.tls`.

### Status-list expiry and operator refresh

Every published list has `validUntil = validFrom + 1 h`. After that, verifiers report `STATUS_STALE` and issuance activation fails closed until a fresh list is published. A revocation or correction publishes a fresh list. Otherwise the operator runs:

```
tiwizi-api refresh-status --config <reference-config.json> --tenant <tenantId>
```

It verifies the currently published list (issuer, list ID, purpose, signature by the currently active key in the key history), refuses while any revocation is still unpublished (`STATUS_REFRESH_BLOCKED_PENDING_PUBLICATION`), refuses if any recorded revocation bit is missing (`STATUS_REFRESH_ROLLBACK_DETECTED`), re-signs the same encoded list byte-for-byte with a strictly later `validFrom`, publishes it by compare-and-swap against the exact current digest, and verifies the readback. It prints `STATUS_REFRESHED` with the previous and new digests. There is **no automatic background refresh**; schedule this command externally if needed.

Since Reference Server v0.1, refresh also requires writer ownership of the issuer storage (stop the issuer first; otherwise `STORAGE_WRITER_LOCKED`), refuses if the published list is not the latest publication checkpoint (`STATUS_PUBLICATION_ROLLBACK_DETECTED`), and records the refreshed list as a new checkpoint (`STATUS_REFRESHED.checkpoint`). See [OPERATOR_GUIDE.md](OPERATOR_GUIDE.md).

### `POST /v1/credentials/verify`

Online verification of one credential under the authenticated tenant's server-side verifier policy. Requires authentication and the `credentials:verify` permission.

Request (`Content-Type: application/json`, strict schema, at most 66,560 bytes; the credential at most 65,536 bytes serialized):

```json
{ "credential": { "...": "credential JSON object" } }
```

The body must contain exactly one field, `credential`. Any other field — for example `tenantId`, `policyId`, `allowedUrls`, `trustedCertificateAuthorities`, `keyHistory` or `rollbackStore` — is rejected with `400`. Callers cannot select or override the policy, resolver allowlists, certificate authorities, trusted key history, trust decisions or rollback storage. A principal's `allowedIssuers` (an issuance restriction) does not widen or narrow verification; issuer trust comes only from the tenant policy.

What the server does:

1. Selects the verifier policy for the authenticated tenant (`503 VERIFIER_POLICY_UNAVAILABLE` if none).
2. If `credential.issuer` is not an authorized issuer in that policy, completes immediately with `issuerTrust: "untrusted"` and makes **no** network request. Reachability of an issuer endpoint never establishes trust.
3. Otherwise resolves, through the secure HTTPS resolver restricted to that issuer's exact allowed URLs, the issuer controller document, the fragment-based verification method (the fragment selects a key inside the controller document and is never sent) and the signed status list. Local status documents are never substituted.
4. Verifies the Data Integrity proof, checks that the signing key is authorized by the controller **and** active in the tenant's trusted public-key history, verifies the status list signature against the trusted history, enforces freshness, and records the observation in persistent per-tenant/per-policy rollback storage.

#### Completed verification vs. unprocessed request

- **`200 OK` — the verification completed.** Read each outcome independently; any of them may be `invalid`, `unknown`, `untrusted` or `not_checked`. A `200` never means the credential is trustworthy, that the presenter is the subject, or that the contribution claims are true.
- **Any non-2xx — the request was not processed.** No verification result exists; do not interpret the response as an outcome.

`200` response body:

| Field                   | Values                                                   | Meaning                                                                                                                                                                                |
| ----------------------- | -------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `proof`                 | `valid` · `unknown` · `not_checked` (`invalid` reserved) | Data Integrity proof over the credential with a remotely resolved key. A signature that does not verify is reported as `unknown` with issue `PROOF_INVALID` (accepted core semantics). |
| `issuerAuthorization`   | `valid` · `invalid` · `unknown` · `not_checked`          | Key authorized by the issuer controller and active in trusted history.                                                                                                                 |
| `status`                | `active` · `revoked` · `unknown`                         | From a remotely retrieved, signed, fresh, non-rolled-back status list. `unknown` is never `active`.                                                                                    |
| `issuerTrust`           | `trusted` · `untrusted`                                  | Whether the issuer identity is on the tenant's authorized list — nothing more.                                                                                                         |
| `presenterIdentity`     | `not_checked`                                            | Holder/presenter is not authenticated by this API.                                                                                                                                     |
| `claimAccuracy`         | `not_checked`                                            | Claims are never asserted to be true.                                                                                                                                                  |
| `issues`                | `[{ code, message }]`                                    | Fixed codes and messages; raw transport, TLS or resolver text is never returned.                                                                                                       |
| `policyId`, `checkedAt` | string                                                   | Policy applied and evaluation time.                                                                                                                                                    |

There is no universal `verified` boolean.

Example (authentic, active):

```json
{
  "proof": "valid",
  "issuerAuthorization": "valid",
  "status": "active",
  "issuerTrust": "trusted",
  "presenterIdentity": "not_checked",
  "claimAccuracy": "not_checked",
  "issues": [],
  "policyId": "tenant-a-policy",
  "checkedAt": "2026-12-08T22:42:58.411Z"
}
```

Selected issue codes: `PROOF_INVALID`, `KEY_NOT_ACTIVE`, `ISSUER_NOT_TRUSTED`, `STATUS_STALE`, `STATUS_ROLLBACK`, `STATUS_RESOLUTION_FAILED`, `HTTP_STATUS_DENIED` (non-200 including redirects, which are never followed), `RESOLUTION_DENIED` (destination outside the policy), `TLS_VALIDATION_FAILED`, `CONNECTION_FAILED`, `DNS_RESOLUTION_FAILED`, `CONNECT_TIMEOUT`, `RESPONSE_TIMEOUT`, `CONTEXT_NOT_PINNED`, `CREDENTIAL_INVALID`.

Errors (all with `Cache-Control: no-store` and body `{ "error": { "code", "message"?, "requestId" } }`):

| Status | Code                                                                   | When                                                                                                   |
| ------ | ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `400`  | `BAD_REQUEST`                                                          | Malformed JSON, unreadable body, or not exactly `{ "credential": object }`                             |
| `401`  | `UNAUTHORIZED`                                                         | Missing or invalid bearer token                                                                        |
| `403`  | `FORBIDDEN`                                                            | Principal lacks `credentials:verify`                                                                   |
| `413`  | `PAYLOAD_TOO_LARGE`                                                    | Request over the envelope limit (declared or streamed), or credential over 65,536 bytes                |
| `415`  | `UNSUPPORTED_MEDIA_TYPE`                                               | Content-Type is not `application/json`                                                                 |
| `429`  | `RATE_LIMITED`                                                         | Per-principal verification limit (default 60/min) with `Retry-After`                                   |
| `503`  | `VERIFIER_POLICY_UNAVAILABLE` · `VERIFIER_NOT_READY` · `VERIFIER_BUSY` | No policy for the tenant; trust dependencies unavailable; concurrency bound reached (`Retry-After: 1`) |
| `504`  | `TIMEOUT`                                                              | Deadline reached; in-flight HTTPS resolution is cancelled                                              |

#### Status-list expiry and refresh limitations

The verifier fetches the status list for every verification; it does not cache lists across requests and does not refresh them in the background. A list is accepted only while `validFrom <= now < validUntil` and `now - validFrom <= maxStatusAgeMs`. If the issuer stops publishing fresh lists, verifications report `status: "unknown"` with `STATUS_STALE`; there is no automatic refresh, grace period or fallback to a previously observed list.

## Reference process configurations

`tiwizi-api --config <file>` (package bin `packages/api/bin/tiwizi-api.js`) starts one reference process with `role` `issuer`, `verifier` or `combined`. Configuration is strictly validated (unknown fields rejected). API keys are given as SHA-256 hashes, never plaintext. A `verifier` configuration must not contain an `issuer` section, and verifier policies reject private-key, idempotency and issuer-storage fields. Startup fails closed (exit code `1`, a fixed error code on stderr, never listening) when a trust history, CA bundle or rollback directory is unavailable.

```json
{
  "version": 1,
  "role": "verifier",
  "listen": { "host": "127.0.0.1", "port": 8080 },
  "apiKeys": [
    {
      "id": "k1",
      "sha256": "<hex sha-256 of token>",
      "tenantId": "tenant-a",
      "principalId": "verifier-a",
      "permissions": ["credentials:verify"]
    }
  ],
  "verifier": {
    "tenants": [
      {
        "tenantId": "tenant-a",
        "policyId": "tenant-a-policy",
        "issuers": [
          {
            "issuer": "https://issuer.example.org/issuer",
            "historyPath": "/var/lib/verifier/tenant-a-history.sqlite",
            "allowedUrls": [
              "https://issuer.example.org/issuer",
              "https://issuer.example.org/status/1"
            ]
          }
        ],
        "allowedOrigins": ["https://issuer.example.org"],
        "trustedCertificateAuthoritiesPath": "/etc/verifier/issuer-ca.pem",
        "rollbackDirectory": "/var/lib/verifier/rollback",
        "maxStatusAgeMs": 600000
      }
    ]
  }
}
```

### Reference issuer configuration

```json
{
  "version": 1,
  "role": "issuer",
  "listen": {
    "host": "0.0.0.0",
    "port": 443,
    "tls": {
      "certificatePath": "/etc/issuer/cert.pem",
      "keyPath": "/etc/issuer/key.pem"
    }
  },
  "apiKeys": [
    {
      "id": "operator",
      "sha256": "<hex sha-256 of token>",
      "tenantId": "tenant-a",
      "principalId": "operator-a",
      "permissions": [
        "credentials:issue",
        "credentials:read",
        "credentials:revoke",
        "credentials:correct"
      ],
      "allowedIssuers": ["https://issuer.example.org/issuers/a"]
    }
  ],
  "issuer": {
    "idempotencyPath": "/var/lib/issuer/idempotency.sqlite",
    "idempotencyLeaseMs": 30000,
    "publicResources": true,
    "tenants": [
      {
        "tenantId": "tenant-a",
        "issuerId": "https://issuer.example.org/issuers/a",
        "statusListId": "https://issuer.example.org/status/a",
        "baseDir": "/var/lib/issuer/tenant-a",
        "authorizationPath": "/etc/issuer/authorization-tenant-a.json"
      }
    ]
  }
}
```

`authorizationPath` is required for every issuer tenant. It names an operator-managed registry (a synthetic stand-in for a volunteer-management system of record), re-read on every decision:

```json
{
  "version": 1,
  "tenantId": "tenant-a",
  "issuerId": "https://issuer.example.org/issuers/a",
  "contributionApprovals": [
    {
      "subject": "urn:uuid:…",
      "sourceVersion": "v1",
      "contributionSha256": "<sha-256 of canonical contribution JSON>",
      "principals": ["operator-a"]
    }
  ],
  "revocations": [
    {
      "credentialId": "urn:uuid:…",
      "reasons": ["issued_in_error"],
      "principals": ["operator-a"]
    }
  ],
  "corrections": [
    {
      "credentialId": "urn:uuid:…",
      "sourceVersion": "v1-corrected",
      "principals": ["operator-a"]
    }
  ]
}
```

There is no authorize-all mode. A missing, unreadable, malformed, group/other-writable or tenant/issuer-mismatched registry denies every issuance and lifecycle decision and makes `/ready` report `TRUSTED_AUTHORIZATION_NOT_READY`. Callers can never supply an approval decision.

## Persistent issuer runtime

Issuer runtime startup requires configured persistent storage and does not provision issuers or generate replacement signing keys. Provisioning is an explicit, tenant-authorized operation. Existing signing keys, key history, issuance records, and publication records are reloaded from durable storage; missing, corrupt, or inconsistent required state fails closed. The initially signed status list is published through the durable publication store, and current status is read from that store.

Each issuer storage directory has a single writer: the server, `provision`, `refresh-status`, `backup` and `restore` each take exclusive ownership (`<baseDir>/writer.lock`, released by the kernel on crash) and refuse with `STORAGE_WRITER_LOCKED` while another process holds it. Every status-list publication is recorded in `publication-checkpoints.sqlite` (append-only); startup refuses rolled-back (`STATUS_PUBLICATION_ROLLBACK_DETECTED`) or unrecorded (`STATUS_PUBLICATION_UNCHECKPOINTED`) publication storage and completes a publication interrupted before its checkpoint. Unreadable state fails with `ISSUER_PERSISTENT_STATE_CORRUPT`. See [REFERENCE_SERVER.md](REFERENCE_SERVER.md) for the operator commands (`provision`, `checkpoint`, `backup`, `restore`, `trust-issuer`, `probe`).

Closing the runtime closes its database handles but never deletes issuer data. Temporary-directory removal belongs only to test-fixture cleanup.

## Operational notes

- Responses containing credentials use `Cache-Control: no-store`.
- Readiness is role-aware: issuer roles require an idempotency store; verifier-only roles never do.
- Verification responses (including all error responses on that route) use `Cache-Control: no-store`.
- Request-controlled fault injection is not supported. Acceptance tests inject faults only through test fixtures (SQLite write locks held by another connection, rolled-back publisher storage, and a test-only process wrapper that sends SIGKILL at a named lifecycle point).
- API keys and approval policy configuration are deployment concerns; this private synthetic implementation is not production-ready.
