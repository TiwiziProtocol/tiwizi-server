/** Security contracts for the private API foundation. */

export type { Principal, Permission, ALL_PERMISSIONS } from "./principal.js";
export { permissionForAction } from "./principal.js";
export type ApiAction = "issue" | "verify" | "read" | "correct" | "revoke";

/** The implementation must validate credentials and return null when authentication fails. */
export interface Authenticator {
  authenticate(
    request: Request,
    signal: AbortSignal,
  ): Promise<import("./principal.js").Principal | null>;
}

/** Authorization is separate from authentication and must include the tenant and resource. */
export interface Authorizer {
  authorize(input: {
    principal: import("./principal.js").Principal;
    tenantId: string;
    action: ApiAction;
    credentialId?: string;
    signal: AbortSignal;
  }): Promise<boolean>;
}

/** Timeout does not prove a state-changing operation was cancelled. */
export interface IdempotencyScope {
  tenantId: string;
  principalId: string;
  action: Exclude<ApiAction, "verify" | "read">;
  issuer: string;
  key: string;
  requestDigest: string;
}

/** Adapter must atomically persist reservations and completed results across restarts. */
export interface DurableIdempotencyStore {
  reserve(
    scope: IdempotencyScope,
    ownerId: string,
  ): Promise<
    | {
        state: "reserved";
        ownerId: string;
        recovered: boolean;
        credentialId: string | null;
      }
    | { state: "in_progress"; retryAfterMs: number }
    | { state: "conflict" }
    | {
        state: "complete";
        status: number;
        response: unknown;
        headers: { location: string | null; cacheControl: string };
      }
  >;
  complete(
    scope: IdempotencyScope,
    status: number,
    response: unknown,
    ownerId: string,
  ): Promise<void>;
  close(): Promise<void>;
}

/** Independent verification dimensions; none imply the truth of the others. */
export interface VerificationOutcomes {
  proof: string;
  issuerAuthorization: string;
  status: string;
  issuerTrust: string;
  presenterIdentity: string;
  claimAccuracy: string;
  issues: readonly { code: string; message: string }[];
}

export {
  generateApiKey,
  hashApiKey,
  InMemoryApiKeyStore,
  safeEqual,
} from "./auth.js";
export type { ApiKeyRecord, GeneratedApiKey } from "./auth.js";
export { Authorizer as ConcreteAuthorizer } from "./authorizer.js";
export { RateLimiter } from "./rate-limit.js";
export { ApiKeyAuthenticator } from "./middleware.js";
export { createSecuredApp, createTestStore } from "./app.js";
export type { SecuredAppOptions } from "./app.js";
export { IssuerRuntime } from "./issuer-runtime.js";
export {
  VerifierRuntime,
  validateVerifierPolicy,
  rollbackStoreFileName,
  MAX_CREDENTIAL_BYTES,
} from "./verifier-runtime.js";
export type {
  VerifierRuntimeConfig,
  VerifierRuntimePort,
  TrustedVerifierIssuer,
  VerificationOutcome,
  VerificationIssue,
} from "./verifier-runtime.js";
export { buildOpenApiDocument } from "./openapi.js";
export type { ServiceRole } from "./openapi.js";
export { SqliteIdempotencyStore } from "./idempotency-sqlite.js";

/**
 * Incomplete, fail-closed foundation: only process liveness is exposed.
 * Readiness remains unavailable until authenticated issuer or verifier adapters exist.
 */
export async function createFoundationApp() {
  const { Hono } = await import("hono");
  const app = new Hono();
  app.get("/health", (context) => context.json({ status: "alive" }, 200));
  app.get("/openapi.json", (context) =>
    context.json({
      openapi: "3.1.0",
      info: { title: "Tiwizi API Foundation (incomplete)", version: "0.1.0" },
      paths: {
        "/health": {
          get: { responses: { "200": { description: "Process is alive" } } },
        },
        "/ready": {
          get: {
            responses: {
              "503": { description: "Operational runtime is not configured" },
            },
          },
        },
        "/openapi.json": {
          get: {
            responses: {
              "200": { description: "Implemented foundation routes" },
            },
          },
        },
      },
    }),
  );
  app.get("/ready", (context) =>
    context.json({ status: "not_ready", code: "RUNTIME_NOT_CONFIGURED" }, 503),
  );
  app.notFound((context) =>
    context.json({ error: { code: "NOT_FOUND" } }, 404),
  );
  app.onError((_error, context) =>
    context.json({ error: { code: "INTERNAL_ERROR" } }, 500),
  );
  return app;
}

export {
  exportReferenceCheckpoint,
  loadReferenceConfig,
  provisionReferenceIssuer,
  refreshReferenceStatusList,
  startReferenceServer,
  validateReferenceConfig,
} from "./reference-server.js";
export {
  BACKUP_FORMAT,
  backupReference,
  parseExternalCheckpoint,
  restoreReference,
} from "./backup.js";
export type {
  BackupFile,
  BackupManifest,
  BackupResult,
  RestoreOptions,
  RestoreResult,
} from "./backup.js";
export { trustReferenceIssuer } from "./onboarding.js";
export type { TrustIssuerResult } from "./onboarding.js";
export { acquireWriterLock } from "./writer-lock.js";
export type { WriterLock, WriterPurpose } from "./writer-lock.js";
export {
  CheckpointedPublisher,
  PublicationCheckpointStore,
  publicationDigest,
  readLatestCheckpoint,
} from "./publication-checkpoints.js";
export type {
  ExternalCheckpoint,
  PublicationCheckpoint,
} from "./publication-checkpoints.js";
export {
  LifecycleCoordinator,
  mountLifecycleRoutes,
  originalRequest,
} from "./lifecycle.js";
export type { LifecycleDeps } from "./lifecycle.js";
export {
  buildPublicResourceTable,
  mountPublicResources,
  publicResourceLocation,
} from "./public-resources.js";
export {
  FileTrustedAuthorization,
  TenantTrustedAuthorization,
  REVOCATION_REASONS,
  contributionDigest,
  parseAuthorizationRegistry,
} from "./trusted-authorization.js";
export type {
  RevocationReason,
  TrustedLifecycleAuthorization,
} from "./trusted-authorization.js";
export type {
  LifecycleAction,
  LifecycleOperation,
  LifecyclePhase,
} from "./idempotency-sqlite.js";
export type {
  IssuerLifecycleView,
  StatusRefreshResult,
} from "./issuer-runtime.js";
export type {
  ReferenceConfig,
  ReferenceServer,
  ReferenceApiKey,
  ReferenceVerifierTenant,
  ReferenceIssuerTenant,
} from "./reference-server.js";
