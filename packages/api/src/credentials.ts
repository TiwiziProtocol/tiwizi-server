import { createHash, randomUUID } from "node:crypto";
import type { Context } from "hono";
import {
  createCoreValidator,
  isRfc3986Uri,
  validateSemantics,
  type Contribution,
  type Credential,
  type IssuanceRequest,
} from "@volunteer-protocol/sdk";
import type { Principal } from "./principal.js";
import type { Authorizer } from "./authorizer.js";
import type { IssuerRuntimePort } from "./issuer-runtime.js";
import type { SqliteIdempotencyStore } from "./idempotency-sqlite.js";
import schemaResource from "./resources/credential.schema.json" with { type: "json" };

export interface TrustedContributionApproval {
  authorize(input: {
    principal: Principal;
    tenantId: string;
    issuerId: string;
    subject: string;
    sourceVersion: string;
    contribution: Contribution;
  }): boolean | Promise<boolean>;
}

export interface CredentialDeps {
  issuerRuntimes: Map<string, IssuerRuntimePort>;
  idempotencyStore: SqliteIdempotencyStore;
  authorizer: Authorizer;
  contributionApproval?: TrustedContributionApproval;
}

const validateCredentialShape = createCoreValidator(schemaResource);

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  if (isRecord(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

function requestDigest(value: unknown): string {
  return createHash("sha256").update(canonicalJson(value)).digest("hex");
}

export function parseContribution(value: unknown): Contribution | null {
  if (!isRecord(value)) return null;
  const expectedKeys = [
    "activityId",
    "start",
    "end",
    "approvedMinutes",
    "role",
    "approvalMethod",
  ];
  if (
    Object.keys(value).length !== expectedKeys.length ||
    expectedKeys.some((key) => !Object.hasOwn(value, key)) ||
    typeof value.activityId !== "string" ||
    typeof value.start !== "string" ||
    typeof value.end !== "string" ||
    typeof value.approvedMinutes !== "number" ||
    typeof value.role !== "string" ||
    (value.approvalMethod !== "manual_review" &&
      value.approvalMethod !== "reviewed_attendance")
  ) {
    return null;
  }

  const contribution: Contribution = {
    activityId: value.activityId,
    start: value.start,
    end: value.end,
    approvedMinutes: value.approvedMinutes,
    role: value.role,
    approvalMethod: value.approvalMethod,
  };
  const probe: Credential = {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "urn:volunteer-protocol:v0.1:context",
    ],
    id: "urn:uuid:00000000-0000-4000-8000-000000000000",
    type: ["VerifiableCredential", "VolunteerContributionCredential"],
    issuer: "https://issuer.example/validation",
    validFrom: new Date().toISOString(),
    validUntil: new Date(Date.now() + 60_000).toISOString(),
    credentialSubject: {
      id: "urn:uuid:00000000-0000-4000-8000-000000000001",
      contribution,
    },
    credentialStatus: {
      id: "https://issuer.example/validation/status#0",
      type: "BitstringStatusListEntry",
      statusPurpose: "revocation",
      statusListIndex: "0",
      statusListCredential: "https://issuer.example/validation/status",
    },
    proof: {
      type: "DataIntegrityProof",
      cryptosuite: "eddsa-rdfc-2022",
      proofPurpose: "assertionMethod",
      verificationMethod: "https://issuer.example/validation#key-1",
      proofValue: "z",
    },
  };
  if (
    validateCredentialShape(probe).length > 0 ||
    validateSemantics(probe).length > 0
  ) {
    return null;
  }
  return contribution;
}

function jsonResponse(
  context: Context,
  body: unknown,
  status: number,
  headers: Record<string, string> = {},
): Response {
  return context.newResponse(JSON.stringify(body), status as never, {
    "content-type": "application/json",
    ...headers,
  });
}

function errorResponse(
  context: Context,
  code: string,
  status: number,
  message?: string,
  headers?: Record<string, string>,
): Response {
  return jsonResponse(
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

function getPrincipal(context: Context): Principal | undefined {
  return context.get("principal" as never) as Principal | undefined;
}

export function mountCredentialRoutes(
  app: {
    post: (
      path: string,
      handler: (context: Context) => Promise<Response>,
    ) => unknown;
    get: (
      path: string,
      handler: (context: Context) => Promise<Response>,
    ) => unknown;
  },
  deps: CredentialDeps,
): void {
  const { issuerRuntimes, idempotencyStore, authorizer, contributionApproval } =
    deps;

  app.post("/v1/credentials/issue", async (c) => {
    const principal = getPrincipal(c);
    if (!principal) return errorResponse(c, "UNAUTHORIZED", 401);

    if (
      !authorizer.authorize({
        principal,
        tenantId: principal.tenantId,
        action: "issue",
      })
    ) {
      return errorResponse(c, "FORBIDDEN", 403);
    }

    const runtime = issuerRuntimes.get(principal.tenantId);
    if (!runtime || !runtime.isReady()) {
      return errorResponse(c, "SERVICE_UNAVAILABLE", 503);
    }
    const issuerId = runtime.getIssuerId();
    if (
      !authorizer.authorize({
        principal,
        tenantId: principal.tenantId,
        action: "issue",
        issuerId,
      })
    ) {
      return errorResponse(c, "FORBIDDEN", 403, "Issuer not allowed");
    }

    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      return errorResponse(c, "BAD_REQUEST", 400, "Malformed JSON");
    }
    if (!isRecord(body)) return errorResponse(c, "BAD_REQUEST", 400);
    const allowedKeys = new Set(["subject", "sourceVersion", "contribution"]);
    const unexpectedKey = Object.keys(body).find(
      (key) => !allowedKeys.has(key),
    );
    if (unexpectedKey) {
      return errorResponse(
        c,
        "BAD_REQUEST",
        400,
        `Unknown field: ${unexpectedKey}`,
      );
    }
    if (typeof body.subject !== "string" || body.subject.length === 0) {
      return errorResponse(c, "BAD_REQUEST", 400, "subject required");
    }
    // The subject becomes credentialSubject.id (format uri, SPEC-003/SPEC-008). Validate it BEFORE a status
    // index is reserved: otherwise an invalid subject burns an index and permanently binds the sourceVersion.
    if (!isRfc3986Uri(body.subject)) {
      return errorResponse(
        c,
        "BAD_REQUEST",
        400,
        "subject must be a valid URI",
      );
    }
    if (
      typeof body.sourceVersion !== "string" ||
      body.sourceVersion.length === 0
    ) {
      return errorResponse(c, "BAD_REQUEST", 400, "sourceVersion required");
    }
    const contribution = parseContribution(body.contribution);
    if (!contribution) {
      return errorResponse(
        c,
        "BAD_REQUEST",
        400,
        "Contribution does not match the protocol schema and semantic rules",
      );
    }

    const idempotencyKey = c.req.header("Idempotency-Key");
    if (!idempotencyKey) {
      return errorResponse(c, "BAD_REQUEST", 400, "Idempotency-Key required");
    }
    if (
      idempotencyKey.length < 1 ||
      idempotencyKey.length > 128 ||
      !/^[A-Za-z0-9_-]+$/.test(idempotencyKey)
    ) {
      return errorResponse(c, "BAD_REQUEST", 400, "Invalid Idempotency-Key");
    }

    if (!contributionApproval) {
      return errorResponse(
        c,
        "FORBIDDEN",
        403,
        "Contribution approval unavailable",
      );
    }
    let approved: boolean;
    try {
      approved = await contributionApproval.authorize({
        principal,
        tenantId: principal.tenantId,
        issuerId,
        subject: body.subject,
        sourceVersion: body.sourceVersion,
        contribution,
      });
    } catch {
      return errorResponse(c, "SERVICE_UNAVAILABLE", 503);
    }
    if (!approved) {
      return errorResponse(c, "FORBIDDEN", 403, "Contribution not approved");
    }

    const request: IssuanceRequest = {
      tenantId: principal.tenantId,
      issuer: issuerId,
      subject: body.subject,
      sourceVersion: body.sourceVersion,
      approved: true,
      contribution,
    };
    const scope = {
      tenantId: principal.tenantId,
      principalId: principal.subject,
      action: "issue" as const,
      issuer: issuerId,
      key: idempotencyKey,
      requestDigest: requestDigest({
        subject: body.subject,
        sourceVersion: body.sourceVersion,
        contribution,
      }),
    };
    const ownerId = randomUUID();

    let reservation: Awaited<ReturnType<typeof idempotencyStore.reserve>>;
    try {
      reservation = await idempotencyStore.reserve(scope, ownerId);
    } catch {
      return errorResponse(c, "INTERNAL_ERROR", 500);
    }
    if (reservation.state === "conflict") {
      return errorResponse(c, "CONFLICT", 409, "Idempotency conflict");
    }
    if (reservation.state === "complete") {
      return jsonResponse(c, reservation.response, reservation.status, {
        ...(reservation.headers.location
          ? { location: reservation.headers.location }
          : {}),
        "cache-control": reservation.headers.cacheControl,
      });
    }
    if (reservation.state === "in_progress") {
      const retryAfter = Math.max(
        1,
        Math.ceil(reservation.retryAfterMs / 1000),
      );
      return errorResponse(
        c,
        "ISSUANCE_PENDING",
        202,
        "An issuance operation is still owned by another request",
        { "retry-after": String(retryAfter), "cache-control": "no-store" },
      );
    }

    let heartbeatFailure: unknown;
    const heartbeatInterval = setInterval(() => {
      void idempotencyStore
        .heartbeat(scope, ownerId)
        .catch((error: unknown) => {
          heartbeatFailure = error;
        });
    }, idempotencyStore.heartbeatIntervalMs);
    heartbeatInterval.unref();
    let completed = false;
    try {
      if (c.req.raw.signal.aborted) {
        return errorResponse(c, "TIMEOUT", 504);
      }

      const store = runtime.getStore();
      const sdkReservation = store.reserve(
        request,
        reservation.credentialId ?? `urn:uuid:${randomUUID()}`,
      );
      await idempotencyStore.associateReservation(
        scope,
        ownerId,
        sdkReservation.credentialId,
      );

      const statusDocument = await runtime.getStatusDocument();
      const result: unknown = await runtime
        .getIssuer()
        .issue(request, statusDocument);
      if (heartbeatFailure) {
        return errorResponse(c, "ISSUANCE_PENDING", 202, "Ownership was lost");
      }
      if (
        !isRecord(result) ||
        typeof result.credentialId !== "string" ||
        result.credentialId !== sdkReservation.credentialId
      ) {
        return errorResponse(
          c,
          "ISSUANCE_PENDING",
          202,
          "Issuance is incomplete",
        );
      }
      if (result.state !== "active") {
        return errorResponse(
          c,
          "ISSUANCE_PENDING",
          202,
          "Issuance is incomplete",
          {
            "retry-after": "1",
            "cache-control": "no-store",
          },
        );
      }

      const response = {
        credentialId: result.credentialId,
        statusIndex: result.statusIndex,
        state: "active",
      };
      await idempotencyStore.complete(scope, 201, response, ownerId);
      completed = true;
      return jsonResponse(c, response, 201, {
        location: `/v1/credentials/${encodeURIComponent(result.credentialId)}`,
        "cache-control": "no-store",
      });
    } catch (error) {
      const code =
        error instanceof Error ? error.message.split(":")[0] : "INTERNAL_ERROR";
      if (
        code === "UNAUTHORIZED" ||
        code === "ISSUER_NOT_AUTHORIZED" ||
        code === "IDEMPOTENCY_RESERVATION_CONFLICT"
      ) {
        return errorResponse(c, "FORBIDDEN", 403);
      }
      if (
        code === "INVALID_CONTRIBUTION" ||
        code === "REQUEST_INVALID" ||
        code === "VALIDATION_FAILED"
      ) {
        return errorResponse(c, "BAD_REQUEST", 400);
      }
      if (
        code === "IDEMPOTENCY_CONFLICT" ||
        code === "IDEMPOTENCY_COMPLETE_CONFLICT"
      ) {
        return errorResponse(c, "CONFLICT", 409);
      }
      console.error("ISSUE_ERROR", code);
      return errorResponse(c, "INTERNAL_ERROR", 500);
    } finally {
      clearInterval(heartbeatInterval);
      if (!completed) await idempotencyStore.release(scope, ownerId);
    }
  });

  app.get("/v1/credentials/:id", async (c) => {
    const principal = getPrincipal(c);
    if (!principal) return errorResponse(c, "UNAUTHORIZED", 401);
    if (
      !authorizer.authorize({
        principal,
        tenantId: principal.tenantId,
        action: "read",
      })
    ) {
      return errorResponse(c, "FORBIDDEN", 403);
    }

    const runtime = issuerRuntimes.get(principal.tenantId);
    if (!runtime || !runtime.isReady()) {
      return errorResponse(c, "SERVICE_UNAVAILABLE", 503);
    }
    const issuerId = runtime.getIssuerId();
    if (
      !authorizer.authorize({
        principal,
        tenantId: principal.tenantId,
        action: "read",
        issuerId,
      })
    ) {
      return errorResponse(c, "FORBIDDEN", 403);
    }
    if (c.req.raw.signal.aborted) {
      return errorResponse(c, "TIMEOUT", 504);
    }

    const credentialId = c.req.param("id") ?? "";
    try {
      const store = runtime.getStore();
      const record = store.get(credentialId);
      if (
        !record ||
        record.issuer !== issuerId ||
        record.state !== "active" ||
        typeof record.credential_json !== "string"
      ) {
        return errorResponse(c, "NOT_FOUND", 404);
      }

      const signedCredential: unknown = JSON.parse(record.credential_json);
      if (!isRecord(signedCredential)) {
        return errorResponse(c, "NOT_FOUND", 404);
      }
      const subject = signedCredential.credentialSubject;
      if (!isRecord(subject) || typeof subject.id !== "string") {
        return errorResponse(c, "NOT_FOUND", 404);
      }
      const contribution = parseContribution(subject.contribution);
      if (!contribution || signedCredential.issuer !== issuerId) {
        return errorResponse(c, "NOT_FOUND", 404);
      }

      const request: IssuanceRequest = {
        tenantId: principal.tenantId,
        issuer: issuerId,
        subject: subject.id,
        sourceVersion: record.source_version,
        approved: true,
        contribution,
      };
      const exported = await store.exportCredential(
        request,
        credentialId,
        await runtime.getStatusDocument(),
      );
      return c.newResponse(exported, 200, {
        "content-type": "application/json",
        "cache-control": "no-store",
      });
    } catch (error) {
      const code =
        error instanceof Error ? error.message.split(":")[0] : "INTERNAL_ERROR";
      if (
        code === "NOT_FOUND" ||
        code === "CREDENTIAL_NOT_FOUND" ||
        code === "NOT_ACTIVE"
      ) {
        return errorResponse(c, "NOT_FOUND", 404);
      }
      if (code === "UNAUTHORIZED") return errorResponse(c, "FORBIDDEN", 403);
      return errorResponse(c, "INTERNAL_ERROR", 500);
    }
  });
}
