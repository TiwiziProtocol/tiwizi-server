# HTTP API architecture — private synthetic foundation

This document records design decisions for the private synthetic foundation. Credential issuance and retrieval routes are implemented with durable issuer state and recoverable idempotency, and online verification is implemented by an independent verifier runtime; acceptance results are tracked separately in `API_ASSURANCE_REPORT.md`. This is not a public release or production deployment.

## Dependency evaluation

- **Hono with its Node adapter:** preferred for a compact TypeScript routing layer on Node 24. Its [Node adapter](https://hono.dev/docs/getting-started/nodejs) provides the HTTP integration and its [body-limit middleware](https://hono.dev/docs/middleware/builtin/body-limit) bounds streamed request bodies. Limits must also be configured at the HTTP server and ingress; a `Content-Length` check alone is insufficient. Hono's [timeout middleware](https://hono.dev/docs/middleware/builtin/timeout) limits response latency but cannot be treated as transaction cancellation; mutating operations need durable idempotency and explicit recovery.
- **Node's built-in HTTP server:** avoids an external framework dependency but puts routing, request parsing, and middleware composition on this project. It remains a fallback if the adapter cannot meet the streaming and shutdown requirements.
- **OpenAPI 3.1:** document the implemented contract and align schemas with JSON Schema as specified by [OpenAPI 3.1.2](https://spec.openapis.org/oas/v3.1). A document alone is not runtime validation; enforce strict schemas at the boundary.
- **Existing SDK and SQLite:** keep cryptographic, lifecycle, publication, and verification behavior in the existing SDK; use SQLite as reference persistence with atomic tenant-scoped idempotency and persistent rollback observations. SQLite is not a distributed coordination service.

Dependencies must be pinned in the lockfile and audited before acceptance. No additional cryptographic implementation is planned.

## Trust boundaries

Issuer and verifier runtimes must be independently configured and deployable. Issuer operations need a signer, authenticated principal, tenant-scoped authorization and publisher; public issuer and status documents may contain public data only. Verification needs trusted public-key history, a trusted operator-configured HTTPS allowlist, and durable rollback storage, but never issuer private keys or issuer databases. Request bodies and `approved` values are untrusted input, not authorization evidence.

The boundary must deny requests unless real authentication and authorization providers are explicitly configured. Idempotency records must be bound to tenant, actor, route, key and request digest, with crash-safe transitions and conflicts for mismatched retries. A request timeout cannot imply an in-flight write was cancelled; callers must be able to retry safely. Logs must exclude identities, credential bodies and keys. Network exposure, TLS termination, and independent security review remain deployment responsibilities and acceptance gates.

## Independent verifier runtime (API 04)

```
HTTP request ──► auth ─► credentials:verify ─► per-principal limit ─► tenant ─► VerifierRuntime(policy)
                                                                                    │
                       bounded body reader ─► strict schema { credential }          │
                                                                                    ▼
                 sdk.verifyCredentialOnline ◄── per-verification HTTPS resolver (issuer-scoped allowlist,
                         │                       pinned contexts, tenant CA bundle, abort signal)
                         ├─ proof + current key authorization (trusted SQLite key history, read-only)
                         └─ signed status list ─► freshness ─► rollback store (SQLite per tenant+policy)
```

- **Shared code path.** `verifyCredentialOnline` in `@volunteer-protocol/sdk` resolves the status list through the HTTPS resolver and calls the accepted `verifyCredentialWrapper` with a current authorization policy and persistent rollback store. The CLI online verifier (`packages/cli/src/verifier-runtime.ts`) now calls the same function with unchanged inputs and output. The API never spawns the CLI and adds no cryptography.
- **Runtime.** `packages/api/src/verifier-runtime.ts` validates the policy, opens trusted key histories with a deny-all mutation callback, opens the rollback store, and creates a fresh resolver per verification (document cache scoped to that verification only). It exposes `isReady()` and `close()`; `close()` releases every SQLite handle.
- **Route.** `packages/api/src/verification.ts` implements the bounded streaming reader, strict schema, rate limit, concurrency bound and deadline (`AbortSignal.any` of client disconnect and timeout), and maps runtime failures to fixed HTTP errors.
- **Roles.** `createSecuredApp({ serviceRole })` accepts `issuer`, `verifier` or `combined`; readiness, mounted routes and the OpenAPI document (`packages/api/src/openapi.ts`) follow the role. A verifier-only process constructs no issuer runtime and no idempotency store.
- **Reference processes.** `packages/api/src/reference-server.ts` and the `tiwizi-api` bin build issuer-only, verifier-only or combined processes from a strict JSON configuration. They are synthetic engineering references, not a production deployment surface.

The verifier is independent of issuer infrastructure: it needs only public key histories, a CA bundle, network reachability to the allowlisted issuer documents, and its own rollback directory. There is no central Tiwizi service in the path.

## Credential lifecycle (API 05)

```
POST /v1/credentials/{id}/revoke|correct
  auth ─► permission ─► allowedIssuers ─► ownership (tenant runtime + issuer) ─► strict body
     ─► TrustedLifecycleAuthorization (+ TrustedContributionApproval for corrections)
     ─► idempotency reserve (tenant, principal, action, issuer, key; bound to target + digest)
     ─► lifecycle_operations: record decision + validated SDK request   [authorized]
     ─► LifecycleCoordinator (serialized per issuer, SDK outbox order)
           revoke:  sdk.requestRevocation                               [revocation_requested]
           correct: sdk.requestCorrection (reserve + sign replacement)  [replacement_reserved + replacement id]
           sdk.publishRevocation: sign list ─► CAS publish ─► readback ─► SDK confirm (activates replacement)
           re-verify original=revoked, replacement=active on read-back list   [completed + list digest]
     ─► idempotency complete ─► 200/201        (any incomplete step ─► 202 pending, durable)
```

- **SDK reuse.** All state changes go through `requestRevocation`, `requestCorrection` and `publishRevocation` from `@volunteer-protocol/sdk`. The API adds no cryptography and never mutates `credential_json`. The original issuance request is rebuilt from the stored signed credential because the SDK binds revocation to the original request digest.
- **Durable operation log.** `lifecycle_operations` lives in the idempotency SQLite database. It records the authorized decision and request before any SDK call, keeps the replacement association (immutable once written) and the verified status-list digest, and allows one operation per target. Because the issuer store and the idempotency store are separate SQLite files, every step is idempotent in the SDK (`reserveCorrection` returns the existing replacement; `requestRevocation` and `publishRevocation` are repeatable). Recovery therefore replays steps rather than relying on cross-database atomicity.
- **Recovery.** `LifecycleCoordinator.recover` runs at reference-server startup before listening. HTTP retries with the same key resume the recorded operation without re-authorizing it. An older recorded operation at the head of the SDK publication outbox is completed first.
- **Public resources.** `packages/api/src/public-resources.ts` serves the controller document and the published signed status list at the exact configured identifiers, so credentials resolve against the issuer process itself. `listen.tls` lets the reference server terminate TLS for synthetic acceptance.
- **Refresh.** `IssuerRuntime.refreshStatusList` / `tiwizi-api refresh-status` is an explicit operator action that re-signs the verified current list with identical bits and later validity. Nothing refreshes automatically.
- **Trusted authorization.** `packages/api/src/trusted-authorization.ts` defines `TrustedLifecycleAuthorization` and a file-registry reference adapter (`FileTrustedAuthorization`, routed per tenant). Issuer readiness requires both adapters to be configured and available.
