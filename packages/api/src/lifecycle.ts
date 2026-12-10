/**
 * Credential revocation and correction over HTTP.
 *
 * Every state change goes through the SDK lifecycle (requestRevocation, requestCorrection,
 * publishRevocation). The API never deletes or edits a signed credential. An operation is
 * reported complete only after the signed status list has been published by compare-and-swap,
 * read back and verified, and (for a correction) the replacement is active.
 *
 * Durability: each authorized decision is recorded in the SQLite idempotency database before any
 * SDK call, together with the validated server-built request, so it can be resumed after a crash
 * or a dependency failure without re-deciding, without a second replacement and without assuming
 * that a timeout cancelled anything.
 */
import { createHash, randomUUID } from "node:crypto";
import type { Context } from "hono";
import {
  publishRevocation,
  requestCorrection,
  requestRevocation,
  type IssuanceRequest,
} from "@volunteer-protocol/sdk";
import type { Principal } from "./principal.js";
import type { Authorizer } from "./authorizer.js";
import { documentDigest, type IssuerRuntimePort } from "./issuer-runtime.js";
import type {
  IdempotencyScopeWithIssuer,
  LifecycleAction,
  LifecycleOperation,
  SqliteIdempotencyStore,
} from "./idempotency-sqlite.js";
import {
  parseContribution,
  type TrustedContributionApproval,
} from "./credentials.js";
import {
  REVOCATION_REASONS,
  type RevocationReason,
  type TrustedLifecycleAuthorization,
} from "./trusted-authorization.js";

export interface LifecycleDeps {
  issuerRuntimes: Map<string, IssuerRuntimePort>;
  idempotencyStore: SqliteIdempotencyStore;
  authorizer: Authorizer;
  contributionApproval?: TrustedContributionApproval;
  lifecycleAuthorization?: TrustedLifecycleAuthorization;
  coordinator?: LifecycleCoordinator;
}

const CREDENTIAL_ID =
  /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The operation is durable and will be completed by a retry or by restart recovery. */
class LifecyclePending extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

/** The operation can never succeed as requested; nothing was changed in the SDK. */
class LifecycleRejected extends Error {
  constructor(
    readonly code: string,
    readonly status: 400 | 409,
  ) {
    super(code);
  }
}

const PERMANENT: Record<string, { code: string; status: 400 | 409 }> = {
  INVALID_STATE: { code: "CREDENTIAL_NOT_ACTIVE", status: 409 },
  NOT_ACTIVE: { code: "CREDENTIAL_NOT_ACTIVE", status: 409 },
  CORRECTION_CONFLICT: { code: "LIFECYCLE_CONFLICT", status: 409 },
  IDEMPOTENCY_CONFLICT: { code: "SOURCE_VERSION_CONFLICT", status: 409 },
  OVERLAP: { code: "CONTRIBUTION_OVERLAP", status: 409 },
  INVALID_CONTRIBUTION: { code: "BAD_REQUEST", status: 400 },
};

function errorCode(error: unknown): string {
  if (error instanceof LifecyclePending || error instanceof LifecycleRejected)
    return error.code;
  if (!(error instanceof Error)) return "INTERNAL_ERROR";
  if (/database is locked|SQLITE_BUSY/i.test(error.message))
    return "DEPENDENCY_UNAVAILABLE";
  const code = error.message.split(":")[0]?.trim() ?? "INTERNAL_ERROR";
  return /^[A-Z][A-Z0-9_]{2,63}$/.test(code) ? code : "INTERNAL_ERROR";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (isRecord(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

function digestOf(value: unknown): string {
  return createHash("sha256").update(canonicalJson(value)).digest("hex");
}

/**
 * Rebuilds the exact issuance request of a stored, signed credential. The SDK binds revocation to
 * the original request digest, so a caller can never substitute different request data.
 */
export function originalRequest(
  record: Record<string, unknown>,
  tenantId: string,
  issuerId: string,
): IssuanceRequest | null {
  if (typeof record.credential_json !== "string") return null;
  let credential: unknown;
  try {
    credential = JSON.parse(record.credential_json);
  } catch {
    return null;
  }
  if (!isRecord(credential) || credential.issuer !== issuerId) return null;
  const subject = credential.credentialSubject;
  if (!isRecord(subject) || typeof subject.id !== "string") return null;
  const contribution = parseContribution(subject.contribution);
  if (!contribution || typeof record.source_version !== "string") return null;
  return {
    tenantId,
    issuer: issuerId,
    subject: subject.id,
    sourceVersion: record.source_version,
    approved: true,
    contribution,
  };
}

interface VerificationOutcome {
  proof?: string;
  issuerAuthorization?: string;
  status?: string;
}

/** Drives authorized lifecycle operations to completion, serialized per issuer runtime. */
export class LifecycleCoordinator {
  private readonly queues = new Map<string, Promise<unknown>>();

  constructor(private readonly store: SqliteIdempotencyStore) {}

  private exclusive<T>(key: string, action: () => Promise<T>): Promise<T> {
    const prior = this.queues.get(key) ?? Promise.resolve();
    const next = prior.then(action, action);
    const settled = next.catch(() => undefined);
    this.queues.set(key, settled);
    void settled.then(() => {
      if (this.queues.get(key) === settled) this.queues.delete(key);
    });
    return next;
  }

  drive(
    runtime: IssuerRuntimePort,
    operation: LifecycleOperation,
  ): Promise<LifecycleOperation> {
    return this.exclusive(
      `${operation.tenantId}\u0000${operation.issuer}`,
      () => this.driveUnlocked(runtime, operation, 0),
    );
  }

  private async driveUnlocked(
    runtime: IssuerRuntimePort,
    initial: LifecycleOperation,
    depth: number,
  ): Promise<LifecycleOperation> {
    const view = runtime.getLifecycleView?.();
    if (!view) throw new LifecyclePending("ISSUER_NOT_READY");
    let operation =
      this.store.getLifecycle(
        initial.tenantId,
        initial.issuer,
        initial.targetId,
      ) ?? initial;
    if (operation.phase === "completed") return operation;

    // The SDK publishes in authorization order. Finish an older recorded operation first.
    const head = view.pendingPublicationHead();
    if (head && head.oldId !== operation.targetId) {
      const blocking =
        depth === 0
          ? this.store.getLifecycle(
              operation.tenantId,
              operation.issuer,
              head.oldId,
            )
          : null;
      if (!blocking || blocking.phase === "completed") {
        throw new LifecyclePending("LIFECYCLE_QUEUE_BLOCKED");
      }
      await this.driveUnlocked(runtime, blocking, depth + 1);
    }

    const issuer = runtime.getIssuer();
    const request = operation.request as IssuanceRequest;
    const target = operation.targetId;
    try {
      if (operation.action === "revoke") {
        if (view.credentialState(target) !== "revoked") {
          requestRevocation(issuer, request, target);
        }
        operation = this.store.advanceLifecycle(
          operation.tenantId,
          operation.issuer,
          target,
          "revocation_requested",
        );
      } else {
        // Idempotent in the SDK: an existing replacement for this target is returned, never a new one.
        const replacement = await requestCorrection(issuer, request, target);
        operation = this.store.advanceLifecycle(
          operation.tenantId,
          operation.issuer,
          target,
          "replacement_reserved",
          { replacementId: replacement.credentialId },
        );
      }
    } catch (error) {
      const code = errorCode(error);
      const permanent = PERMANENT[code];
      if (permanent && operation.phase === "authorized") {
        throw new LifecycleRejected(permanent.code, permanent.status);
      }
      throw error;
    }

    if (view.credentialState(target) !== "revoked") {
      const published = await publishRevocation(issuer, request, target);
      if (published.state !== "published") {
        throw new LifecyclePending("PUBLICATION_PENDING");
      }
    }

    // Completion is confirmed from durable state and the verified, read-back status list.
    if (view.credentialState(target) !== "revoked") {
      throw new LifecyclePending("PUBLICATION_PENDING");
    }
    const statusDocument = await runtime.getStatusDocument();
    const store = runtime.getStore();
    const verify = runtime.verifyCredential?.bind(runtime);
    if (!verify) throw new LifecyclePending("ISSUER_NOT_READY");
    const original = store.get(target);
    if (typeof original?.credential_json !== "string")
      throw new LifecyclePending("LIFECYCLE_STATE_INCONSISTENT");
    const originalOutcome = (await verify(
      JSON.parse(original.credential_json),
    )) as VerificationOutcome;
    if (
      originalOutcome.proof !== "valid" ||
      originalOutcome.status !== "revoked"
    ) {
      throw new LifecyclePending("STATUS_READBACK_UNVERIFIED");
    }
    if (operation.action === "correct") {
      const replacementId = operation.replacementId;
      if (
        !replacementId ||
        view.replacementFor(target) !== replacementId ||
        view.credentialState(replacementId) !== "active"
      ) {
        throw new LifecyclePending("REPLACEMENT_NOT_ACTIVE");
      }
      const replacement = store.get(replacementId);
      if (typeof replacement?.credential_json !== "string")
        throw new LifecyclePending("REPLACEMENT_NOT_ACTIVE");
      const replacementOutcome = (await verify(
        JSON.parse(replacement.credential_json),
      )) as VerificationOutcome;
      if (
        replacementOutcome.proof !== "valid" ||
        replacementOutcome.issuerAuthorization !== "valid" ||
        replacementOutcome.status !== "active"
      ) {
        throw new LifecyclePending("REPLACEMENT_NOT_ACTIVE");
      }
    }
    return this.store.advanceLifecycle(
      operation.tenantId,
      operation.issuer,
      target,
      "completed",
      { statusListDigest: documentDigest(statusDocument) },
    );
  }

  /** Resumes every recorded, incomplete operation (restart recovery). Errors leave them pending. */
  async recover(issuerRuntimes: Map<string, IssuerRuntimePort>): Promise<{
    completed: number;
    pending: number;
    codes: string[];
  }> {
    let completed = 0;
    let pending = 0;
    const codes: string[] = [];
    for (const runtime of issuerRuntimes.values()) {
      if (!runtime.isReady()) continue;
      const operations = this.store.listIncompleteLifecycle(
        runtime.getTenantId(),
        runtime.getIssuerId(),
      );
      for (const operation of operations) {
        try {
          const result = await this.drive(runtime, operation);
          if (result.phase === "completed") completed += 1;
          else pending += 1;
        } catch (error) {
          pending += 1;
          codes.push(errorCode(error));
        }
      }
    }
    return { completed, pending, codes };
  }
}

function respond(
  context: Context,
  body: unknown,
  status: number,
  headers: Record<string, string> = {},
): Response {
  return context.newResponse(JSON.stringify(body), status as never, {
    "content-type": "application/json",
    "cache-control": "no-store",
    ...headers,
  });
}

function fail(
  context: Context,
  code: string,
  status: number,
  message?: string,
  headers?: Record<string, string>,
): Response {
  return respond(
    context,
    {
      error: {
        code,
        ...(message ? { message } : {}),
        requestId: context.get("requestId" as never),
      },
    },
    status,
    headers,
  );
}

type Parsed =
  | { action: "revoke"; reason: RevocationReason }
  | {
      action: "correct";
      sourceVersion: string;
      contribution: NonNullable<ReturnType<typeof parseContribution>>;
    };

function parseBody(action: LifecycleAction, body: unknown): Parsed | string {
  if (!isRecord(body)) return "Body must be a JSON object";
  const allowed =
    action === "revoke" ? ["reason"] : ["sourceVersion", "contribution"];
  const unexpected = Object.keys(body).find((key) => !allowed.includes(key));
  if (unexpected) return `Unknown field: ${unexpected}`;
  if (action === "revoke") {
    if (
      typeof body.reason !== "string" ||
      !(REVOCATION_REASONS as readonly string[]).includes(body.reason)
    ) {
      return "reason must be one of the documented revocation reasons";
    }
    return { action, reason: body.reason as RevocationReason };
  }
  if (
    typeof body.sourceVersion !== "string" ||
    body.sourceVersion.length === 0 ||
    body.sourceVersion.length > 256
  ) {
    return "sourceVersion required";
  }
  const contribution = parseContribution(body.contribution);
  if (!contribution) {
    return "Contribution does not match the protocol schema and semantic rules";
  }
  return { action, sourceVersion: body.sourceVersion, contribution };
}

function completedBody(
  runtime: IssuerRuntimePort,
  operation: LifecycleOperation,
): {
  status: 200 | 201;
  body: Record<string, unknown>;
  location: string | null;
} {
  const store = runtime.getStore();
  const statusListCredential = runtime.getStatusListId?.() ?? null;
  const original = store.get(operation.targetId);
  if (operation.action === "revoke") {
    return {
      status: 200,
      location: null,
      body: {
        credentialId: operation.targetId,
        state: "revoked",
        statusListCredential,
        statusListIndex: String(original?.status_index),
        statusListDigest: operation.statusListDigest,
      },
    };
  }
  const replacementId = String(operation.replacementId);
  const replacement = store.get(replacementId);
  return {
    status: 201,
    location: `/v1/credentials/${encodeURIComponent(replacementId)}`,
    body: {
      credentialId: replacementId,
      state: "active",
      replacesCredentialId: operation.targetId,
      originalState: "revoked",
      statusListCredential,
      statusListIndex: String(replacement?.status_index),
      originalStatusListIndex: String(original?.status_index),
      statusListDigest: operation.statusListDigest,
    },
  };
}

export function mountLifecycleRoutes(
  app: {
    post: (
      path: string,
      handler: (context: Context) => Promise<Response>,
    ) => unknown;
  },
  deps: LifecycleDeps,
): LifecycleCoordinator {
  const { issuerRuntimes, idempotencyStore, authorizer } = deps;
  const coordinator =
    deps.coordinator ?? new LifecycleCoordinator(idempotencyStore);

  const handle = (action: LifecycleAction) => async (c: Context) => {
    const principal = c.get("principal" as never) as Principal | undefined;
    if (!principal) return fail(c, "UNAUTHORIZED", 401);
    if (
      !authorizer.authorize({
        principal,
        tenantId: principal.tenantId,
        action,
      })
    ) {
      return fail(c, "FORBIDDEN", 403);
    }
    const runtime = issuerRuntimes.get(principal.tenantId);
    if (!runtime || !runtime.isReady() || !runtime.getLifecycleView) {
      return fail(c, "SERVICE_UNAVAILABLE", 503);
    }
    const issuerId = runtime.getIssuerId();
    if (
      !authorizer.authorize({
        principal,
        tenantId: principal.tenantId,
        action,
        issuerId,
      })
    ) {
      return fail(c, "FORBIDDEN", 403, "Issuer not allowed");
    }

    const credentialId = c.req.param("id") ?? "";
    if (!CREDENTIAL_ID.test(credentialId)) return fail(c, "NOT_FOUND", 404);

    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      return fail(c, "BAD_REQUEST", 400, "Malformed JSON");
    }
    const parsed = parseBody(action, body);
    if (typeof parsed === "string") return fail(c, "BAD_REQUEST", 400, parsed);

    const idempotencyKey = c.req.header("Idempotency-Key");
    if (
      !idempotencyKey ||
      idempotencyKey.length > 128 ||
      !/^[A-Za-z0-9_-]+$/.test(idempotencyKey)
    ) {
      return fail(c, "BAD_REQUEST", 400, "Valid Idempotency-Key required");
    }

    // Ownership: the credential must have been issued by this tenant's configured issuer.
    const record = runtime.getStore().get(credentialId);
    const issued =
      record && record.issuer === issuerId
        ? originalRequest(record, principal.tenantId, issuerId)
        : null;
    if (!record || !issued) return fail(c, "NOT_FOUND", 404);

    const requestDigest = digestOf({
      targetId: credentialId,
      ...(parsed.action === "revoke"
        ? { reason: parsed.reason }
        : {
            sourceVersion: parsed.sourceVersion,
            contribution: parsed.contribution,
          }),
    });
    const recorded = idempotencyStore.getLifecycle(
      principal.tenantId,
      issuerId,
      credentialId,
    );
    const resuming =
      recorded !== null &&
      recorded.action === action &&
      recorded.principalId === principal.subject &&
      recorded.idempotencyKey === idempotencyKey &&
      recorded.requestDigest === requestDigest;

    // A new decision needs fresh trusted authorization. A recorded decision is only resumed.
    if (!resuming) {
      try {
        if (!deps.lifecycleAuthorization) {
          return fail(
            c,
            "SERVICE_UNAVAILABLE",
            503,
            "Lifecycle authorization unavailable",
          );
        }
        if (parsed.action === "revoke") {
          const allowed = await deps.lifecycleAuthorization.authorizeRevocation(
            {
              principal,
              tenantId: principal.tenantId,
              issuerId,
              credentialId,
              subject: issued.subject,
              reason: parsed.reason,
            },
          );
          if (!allowed)
            return fail(c, "FORBIDDEN", 403, "Revocation not authorized");
        } else {
          if (!deps.contributionApproval) {
            return fail(
              c,
              "SERVICE_UNAVAILABLE",
              503,
              "Contribution approval unavailable",
            );
          }
          const allowed = await deps.lifecycleAuthorization.authorizeCorrection(
            {
              principal,
              tenantId: principal.tenantId,
              issuerId,
              credentialId,
              subject: issued.subject,
              sourceVersion: parsed.sourceVersion,
            },
          );
          const approved =
            allowed &&
            (await deps.contributionApproval.authorize({
              principal,
              tenantId: principal.tenantId,
              issuerId,
              subject: issued.subject,
              sourceVersion: parsed.sourceVersion,
              contribution: parsed.contribution,
            }));
          if (!approved)
            return fail(c, "FORBIDDEN", 403, "Correction not approved");
        }
      } catch {
        return fail(
          c,
          "SERVICE_UNAVAILABLE",
          503,
          "Trusted authorization unavailable",
        );
      }
    }

    const scope: IdempotencyScopeWithIssuer = {
      tenantId: principal.tenantId,
      principalId: principal.subject,
      action,
      issuer: issuerId,
      key: idempotencyKey,
      requestDigest,
      targetId: credentialId,
    };
    const ownerId = randomUUID();
    let reservation: Awaited<ReturnType<typeof idempotencyStore.reserve>>;
    try {
      reservation = await idempotencyStore.reserve(scope, ownerId);
    } catch {
      return fail(c, "INTERNAL_ERROR", 500);
    }
    if (reservation.state === "conflict") {
      return fail(c, "CONFLICT", 409, "Idempotency conflict");
    }
    if (reservation.state === "complete") {
      return respond(c, reservation.response, reservation.status, {
        ...(reservation.headers.location
          ? { location: reservation.headers.location }
          : {}),
      });
    }
    if (reservation.state === "in_progress") {
      return fail(
        c,
        "LIFECYCLE_IN_PROGRESS",
        409,
        "Another request owns this operation",
        {
          "retry-after": String(
            Math.max(1, Math.ceil(reservation.retryAfterMs / 1000)),
          ),
        },
      );
    }

    let heartbeatFailure: unknown;
    const heartbeat = setInterval(() => {
      void idempotencyStore
        .heartbeat(scope, ownerId)
        .catch((error: unknown) => {
          heartbeatFailure = error;
        });
    }, idempotencyStore.heartbeatIntervalMs);
    heartbeat.unref();
    let completed = false;
    const finish = async (
      status: number,
      responseBody: unknown,
      location: string | null,
    ) => {
      await idempotencyStore.complete(scope, status, responseBody, ownerId, {
        location,
      });
      completed = true;
      return respond(c, responseBody, status, location ? { location } : {});
    };
    try {
      const begun = idempotencyStore.beginLifecycle({
        tenantId: principal.tenantId,
        issuer: issuerId,
        targetId: credentialId,
        action,
        principalId: principal.subject,
        idempotencyKey,
        requestDigest,
        request:
          parsed.action === "revoke"
            ? issued
            : {
                tenantId: principal.tenantId,
                issuer: issuerId,
                subject: issued.subject,
                sourceVersion: parsed.sourceVersion,
                approved: true,
                contribution: parsed.contribution,
              },
        reason: parsed.action === "revoke" ? parsed.reason : null,
      });
      if (begun.state === "conflict") {
        return fail(
          c,
          "LIFECYCLE_CONFLICT",
          409,
          "Another lifecycle operation is in progress for this credential",
        );
      }
      if (begun.state === "completed_other") {
        // Revoking an already revoked credential is safe and reports the same final state.
        const state = runtime.getLifecycleView().credentialState(credentialId);
        if (action === "revoke" && state === "revoked") {
          const done = completedBody(runtime, {
            ...begun.operation,
            action: "revoke",
          });
          return await finish(done.status, done.body, done.location);
        }
        return await finish(
          409,
          {
            error: {
              code: "CREDENTIAL_NOT_ACTIVE",
              message: "The credential has already been revoked or corrected",
            },
          },
          null,
        );
      }

      const result = await coordinator.drive(runtime, begun.operation);
      if (heartbeatFailure || result.phase !== "completed") {
        throw new LifecyclePending("PUBLICATION_PENDING");
      }
      const done = completedBody(runtime, result);
      return await finish(done.status, done.body, done.location);
    } catch (error) {
      if (error instanceof LifecycleRejected) {
        idempotencyStore.abandonLifecycle(
          principal.tenantId,
          issuerId,
          credentialId,
          idempotencyKey,
        );
        return await finish(
          error.status,
          { error: { code: error.code } },
          null,
        ).catch(() => fail(c, error.code, error.status));
      }
      const code = errorCode(error);
      const operation = idempotencyStore.getLifecycle(
        principal.tenantId,
        issuerId,
        credentialId,
      );
      if (!operation || operation.idempotencyKey !== idempotencyKey) {
        console.error(JSON.stringify({ event: "LIFECYCLE_ERROR", code }));
        return fail(c, "INTERNAL_ERROR", 500);
      }
      console.error(
        JSON.stringify({ event: "LIFECYCLE_PENDING", action, code }),
      );
      return respond(
        c,
        {
          status: "pending",
          code:
            action === "revoke" ? "REVOCATION_PENDING" : "CORRECTION_PENDING",
          reason: code,
          credentialId,
          ...(operation.replacementId
            ? { replacementCredentialId: operation.replacementId }
            : {}),
          phase: operation.phase,
          requestId: c.get("requestId" as never),
        },
        202,
        { "retry-after": "2" },
      );
    } finally {
      clearInterval(heartbeat);
      if (!completed)
        await idempotencyStore.release(scope, ownerId).catch(() => {});
    }
  };

  app.post("/v1/credentials/:id/revoke", handle("revoke"));
  app.post("/v1/credentials/:id/correct", handle("correct"));
  return coordinator;
}
