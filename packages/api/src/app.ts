import { Hono, type Context } from "hono";
import { bodyLimit } from "hono/body-limit";
import { InMemoryApiKeyStore } from "./auth.js";
import { mountCredentialRoutes } from "./credentials.js";
import { mountVerificationRoute } from "./verification.js";
import { buildOpenApiDocument, type ServiceRole } from "./openapi.js";
import { Authorizer } from "./authorizer.js";
import { RateLimiter } from "./rate-limit.js";
import {
  authenticateMiddleware,
  authenticatedRateLimitMiddleware,
  preAuthRateLimitMiddleware,
  requestIdMiddleware,
  safeLoggerMiddleware,
  strictJsonContentTypeMiddleware,
} from "./middleware.js";
import type { Authenticator } from "./middleware.js";
import type { Principal } from "./principal.js";
import type { IssuerRuntimePort } from "./issuer-runtime.js";
import type { VerifierRuntimePort } from "./verifier-runtime.js";
import type { SqliteIdempotencyStore } from "./idempotency-sqlite.js";
import type { TrustedContributionApproval } from "./credentials.js";
import {
  mountLifecycleRoutes,
  type LifecycleCoordinator,
} from "./lifecycle.js";
import { mountPublicResources } from "./public-resources.js";
import type { TrustedLifecycleAuthorization } from "./trusted-authorization.js";

type Variables = {
  requestId: string;
  /** Aborted when the request-wide deadline sends its 504, so in-flight work is cancelled too. */
  deadlineSignal: AbortSignal;
  principal: Principal;
  parsedBody: unknown;
};

export interface SecuredAppOptions {
  readonly authenticator?: Authenticator | null;
  readonly authorizer?: Authorizer | null;
  readonly rateLimiter?: RateLimiter | null;
  readonly preAuthLimiter?: RateLimiter | null;
  readonly bodyLimitMaxSize?: number;
  readonly requestTimeoutMs?: number;
  readonly failClosedReadiness?: boolean;
  readonly issuerRuntime?: IssuerRuntimePort | null;
  readonly issuerRuntimes?: Map<string, IssuerRuntimePort> | null;
  readonly verifierRuntimes?: ReadonlyMap<string, VerifierRuntimePort> | null;
  /** Explicit deployment role; readiness then requires exactly that role's dependencies. */
  readonly serviceRole?: ServiceRole | null;
  /** Per-principal limiter dedicated to verification (default 60/min). */
  readonly verifyRateLimiter?: RateLimiter | null;
  /** Process-wide bound on concurrent verifications (default 8). */
  readonly maxConcurrentVerifications?: number;
  /** Deadline for one verification including remote resolution (default requestTimeoutMs). */
  readonly verifyTimeoutMs?: number;
  readonly idempotencyStore?: SqliteIdempotencyStore | null;
  readonly contributionApproval?: TrustedContributionApproval | null;
  /** Trusted revocation/correction authorization. Issuer readiness requires it. */
  readonly lifecycleAuthorization?: TrustedLifecycleAuthorization | null;
  /** Shared coordinator so restart recovery and HTTP requests serialize on the same queue. */
  readonly lifecycleCoordinator?: LifecycleCoordinator | null;
  /** Serve public controller documents and signed status lists at their configured URLs. */
  readonly publicResources?: boolean;
  readonly includeTestRoutes?: boolean;
}

export async function createSecuredApp(options: SecuredAppOptions = {}) {
  const app = new Hono<{ Variables: Variables }>();

  app.use("*", requestIdMiddleware());
  app.use("*", safeLoggerMiddleware());
  // Every verification response, including auth, limit and timeout failures, is non-cacheable.
  app.use("/v1/credentials/verify", async (c, next) => {
    await next();
    c.res.headers.set("cache-control", "no-store");
  });

  const maxSize = options.bodyLimitMaxSize ?? 100 * 1024;
  app.use(
    "*",
    bodyLimit({
      maxSize,
      onError: (c) =>
        c.json(
          {
            error: { code: "PAYLOAD_TOO_LARGE", requestId: c.get("requestId") },
          },
          413,
        ),
    }),
  );

  app.use("*", strictJsonContentTypeMiddleware());

  // Bounded pre-auth abuse limiter (global, not per-IP, never trusts X-Forwarded-For)
  const preLimiter =
    options.preAuthLimiter ??
    new RateLimiter({ windowMs: 60_000, max: 30, maxKeys: 100 });
  app.use("*", preAuthRateLimitMiddleware(preLimiter));

  // Authenticated limiter after auth (per-principal)
  const authLimiter =
    options.rateLimiter ??
    new RateLimiter({ windowMs: 60_000, max: 100, maxKeys: 1000 });

  const timeoutMs = options.requestTimeoutMs ?? 5000;
  app.use("*", async (c, next) => {
    let timeoutId: ReturnType<typeof setTimeout> | undefined;
    const deadline = new AbortController();
    c.set("deadlineSignal", deadline.signal);
    const timeoutPromise = new Promise<Response>((resolve) => {
      timeoutId = setTimeout(() => {
        deadline.abort();
        resolve(
          new Response(
            JSON.stringify({
              error: { code: "TIMEOUT", requestId: c.get("requestId") },
            }),
            {
              status: 504,
              headers: { "content-type": "application/json" },
            },
          ),
        );
      }, timeoutMs);
    });
    const nextPromise = (async () => {
      await next();
      return null as unknown as Response;
    })();
    const result = await Promise.race([nextPromise, timeoutPromise]);
    if (timeoutId) clearTimeout(timeoutId);
    if (result) return result;
  });

  app.get("/health", (c) => c.json({ status: "alive" }, 200));

  const issuerRuntimeMap: Map<string, IssuerRuntimePort> =
    options.issuerRuntimes ??
    (options.issuerRuntime
      ? new Map([[options.issuerRuntime.tenantId, options.issuerRuntime]])
      : new Map());
  const verifierRuntimeMap: ReadonlyMap<string, VerifierRuntimePort> =
    options.verifierRuntimes ?? new Map();
  const role = options.serviceRole ?? null;
  if (role !== null && !["issuer", "verifier", "combined"].includes(role)) {
    throw new Error("SERVICE_ROLE_INVALID");
  }
  // A verifier-only deployment must not be wired to issuer infrastructure, and vice versa.
  if (
    role === "verifier" &&
    (issuerRuntimeMap.size > 0 || options.idempotencyStore)
  ) {
    throw new Error("SERVICE_ROLE_MISMATCH");
  }
  if (role === "issuer" && verifierRuntimeMap.size > 0) {
    throw new Error("SERVICE_ROLE_MISMATCH");
  }
  const issuerEnabled =
    role === null ? issuerRuntimeMap.size > 0 : role !== "verifier";
  const verifierEnabled =
    role === null ? verifierRuntimeMap.size > 0 : role !== "issuer";

  const notReady = (c: Context, code: string) =>
    c.json(
      {
        status: "not_ready",
        code,
        ...(role ? { role } : {}),
        requestId: c.get("requestId"),
      },
      503,
    );

  app.get("/ready", (c) => {
    if (options.failClosedReadiness !== false) {
      if (!options.authenticator) return notReady(c, "RUNTIME_NOT_CONFIGURED");
      if (!issuerEnabled && !verifierEnabled)
        return notReady(c, "ISSUER_NOT_CONFIGURED");
      if (issuerEnabled) {
        if (issuerRuntimeMap.size === 0)
          return notReady(c, "ISSUER_NOT_CONFIGURED");
        if (
          !options.idempotencyStore ||
          typeof options.idempotencyStore.isReady !== "function"
        ) {
          return notReady(c, "IDEMPOTENCY_NOT_CONFIGURED");
        }
        for (const runtime of issuerRuntimeMap.values()) {
          if (!runtime.isReady()) return notReady(c, "ISSUER_NOT_READY");
        }
        let idempotencyReady = false;
        try {
          idempotencyReady = options.idempotencyStore.isReady();
        } catch {
          idempotencyReady = false;
        }
        if (!idempotencyReady) return notReady(c, "IDEMPOTENCY_NOT_READY");
        // Issuance and lifecycle changes require trusted, server-side decision sources.
        if (!options.contributionApproval)
          return notReady(c, "CONTRIBUTION_APPROVAL_NOT_CONFIGURED");
        if (!options.lifecycleAuthorization)
          return notReady(c, "LIFECYCLE_AUTHORIZATION_NOT_CONFIGURED");
        for (const adapter of [
          options.contributionApproval as { isReady?: () => boolean },
          options.lifecycleAuthorization,
        ]) {
          let adapterReady = true;
          try {
            adapterReady =
              typeof adapter.isReady === "function" ? adapter.isReady() : true;
          } catch {
            adapterReady = false;
          }
          if (!adapterReady)
            return notReady(c, "TRUSTED_AUTHORIZATION_NOT_READY");
        }
      }
      if (verifierEnabled) {
        if (verifierRuntimeMap.size === 0)
          return notReady(c, "VERIFIER_NOT_CONFIGURED");
        for (const runtime of verifierRuntimeMap.values()) {
          let ready = false;
          try {
            ready = runtime.isReady();
          } catch {
            ready = false;
          }
          if (!ready) return notReady(c, "VERIFIER_NOT_READY");
        }
      }
    }
    return c.json(
      {
        status: "ready",
        ...(role ? { role } : {}),
        requestId: c.get("requestId"),
      },
      200,
    );
  });

  const openApiDocument = buildOpenApiDocument({
    role,
    includeTestRoutes: Boolean(options.includeTestRoutes),
  });
  app.get("/openapi.json", (c) => c.json(openApiDocument, 200));

  const authenticator = options.authenticator ?? null;
  const authorizer = options.authorizer ?? new Authorizer();

  // Protected test harness — only when explicitly included
  if (options.includeTestRoutes) {
    if (authenticator) {
      app.use("/v1/test/*", authenticateMiddleware(authenticator));
      app.use("/v1/test/*", authenticatedRateLimitMiddleware(authLimiter));
      app.use("/v1/credentials/verify", authenticateMiddleware(authenticator));
      app.use(
        "/v1/credentials/verify",
        authenticatedRateLimitMiddleware(authLimiter),
      );
    } else {
      app.use("/v1/test/*", async (c) =>
        c.json(
          {
            error: {
              code: "SERVICE_UNAVAILABLE",
              requestId: c.get("requestId"),
            },
          },
          503,
        ),
      );
    }

    app.get(
      "/v1/test/secure",
      async (c, next) => {
        if (!authenticator) return;
        const principal = c.get("principal") as Principal | undefined;
        if (!principal)
          return c.json(
            { error: { code: "UNAUTHORIZED", requestId: c.get("requestId") } },
            401,
          );
        const allowed = authorizer.authorize({
          principal,
          tenantId: principal.tenantId,
          action: "read",
        });
        if (!allowed)
          return c.json(
            { error: { code: "FORBIDDEN", requestId: c.get("requestId") } },
            403,
          );
        await next();
      },
      (c) => {
        const principal = c.get("principal") as Principal;
        return c.json(
          {
            ok: true,
            principal: {
              subject: principal.subject,
              tenantId: principal.tenantId,
            },
            requestId: c.get("requestId"),
          },
          200,
        );
      },
    );

    app.get("/v1/test/tenants/:tenantId/resource", async (c) => {
      const principal = c.get("principal") as Principal | undefined;
      if (!principal)
        return c.json(
          { error: { code: "UNAUTHORIZED", requestId: c.get("requestId") } },
          401,
        );
      const requestedTenant = c.req.param("tenantId");
      if (requestedTenant !== principal.tenantId) {
        return c.json(
          { error: { code: "FORBIDDEN", requestId: c.get("requestId") } },
          403,
        );
      }
      const allowed = authorizer.authorize({
        principal,
        tenantId: principal.tenantId,
        action: "read",
        resourceTenantId: requestedTenant,
      });
      if (!allowed)
        return c.json(
          { error: { code: "FORBIDDEN", requestId: c.get("requestId") } },
          403,
        );
      return c.json(
        { ok: true, tenantId: requestedTenant, requestId: c.get("requestId") },
        200,
      );
    });

    app.post("/v1/test/echo", async (c) => {
      const principal = c.get("principal") as Principal | undefined;
      if (!principal)
        return c.json(
          { error: { code: "UNAUTHORIZED", requestId: c.get("requestId") } },
          401,
        );

      let body: unknown;
      try {
        body = await c.req.json();
        c.set("parsedBody", body as never);
      } catch {
        return c.json(
          {
            error: {
              code: "BAD_REQUEST",
              message: "Malformed JSON",
              requestId: c.get("requestId"),
            },
          },
          400,
        );
      }

      if (body && typeof body === "object" && body !== null) {
        const b = body as Record<string, unknown>;
        if (
          typeof b.tenantId === "string" &&
          b.tenantId !== principal.tenantId
        ) {
          return c.json(
            {
              error: {
                code: "FORBIDDEN",
                message: "Tenant override rejected",
                requestId: c.get("requestId"),
              },
            },
            403,
          );
        }
        if ("permissions" in b || "approved" in b || "issuerId" in b) {
          return c.json(
            {
              error: {
                code: "FORBIDDEN",
                message: "Caller-supplied authorization fields rejected",
                requestId: c.get("requestId"),
              },
            },
            403,
          );
        }
      }

      const neededAction =
        typeof (body as Record<string, unknown>)?.action === "string"
          ? ((body as Record<string, unknown>).action as string)
          : "issue";

      // Reject unknown actions
      const { permissionForAction } = await import("./principal.js");
      const { isValidPermission } = await import("./principal.js");
      if (
        !permissionForAction(neededAction) &&
        !isValidPermission(neededAction)
      ) {
        return c.json(
          {
            error: {
              code: "BAD_REQUEST",
              message: "Unknown action",
              requestId: c.get("requestId"),
            },
          },
          400,
        );
      }

      const allowed = authorizer.authorize({
        principal,
        tenantId: principal.tenantId,
        action: neededAction,
      });
      if (!allowed)
        return c.json(
          { error: { code: "FORBIDDEN", requestId: c.get("requestId") } },
          403,
        );

      return c.json(
        {
          ok: true,
          echo: body,
          tenantId: principal.tenantId,
          requestId: c.get("requestId"),
        },
        200,
      );
    });
  } else {
    // Normal runtime: no test routes, authenticated rate limit still applies to /v1/*
    if (authenticator) {
      app.use("/v1/*", authenticateMiddleware(authenticator));
      app.use("/v1/*", authenticatedRateLimitMiddleware(authLimiter));
    }
  }

  // Credential routes. The verify route is mounted first so that it is never shadowed.
  if (verifierEnabled) {
    mountVerificationRoute(app as never, {
      verifierRuntimes: verifierRuntimeMap,
      authorizer,
      requestTimeoutMs: Math.min(
        options.verifyTimeoutMs ?? timeoutMs,
        timeoutMs,
      ),
      rateLimiter:
        options.verifyRateLimiter ??
        new RateLimiter({ windowMs: 60_000, max: 60, maxKeys: 1000 }),
      maxConcurrent: options.maxConcurrentVerifications ?? 8,
    });
  }
  if (issuerEnabled && issuerRuntimeMap.size > 0 && options.idempotencyStore) {
    mountLifecycleRoutes(app as never, {
      issuerRuntimes: issuerRuntimeMap,
      idempotencyStore: options.idempotencyStore,
      authorizer,
      contributionApproval: options.contributionApproval ?? undefined,
      lifecycleAuthorization: options.lifecycleAuthorization ?? undefined,
      coordinator: options.lifecycleCoordinator ?? undefined,
    });
    mountCredentialRoutes(app as never, {
      issuerRuntimes: issuerRuntimeMap,
      idempotencyStore: options.idempotencyStore,
      authorizer,
      contributionApproval: options.contributionApproval ?? undefined,
    });
  } else {
    app.all("/v1/credentials/*", (c) =>
      c.json(
        { error: { code: "NOT_FOUND", requestId: c.get("requestId") } },
        404,
      ),
    );
  }

  if (issuerEnabled && options.publicResources) {
    mountPublicResources(app as never, issuerRuntimeMap.values());
  }

  app.notFound((c) =>
    c.json(
      { error: { code: "NOT_FOUND", requestId: c.get("requestId") } },
      404,
    ),
  );

  app.onError((err, c) => {
    const requestId = c.get("requestId") as string | undefined;
    console.error(
      JSON.stringify({
        error: "INTERNAL_ERROR",
        requestId,
        message: "internal",
      }),
    );
    void err;
    return c.json({ error: { code: "INTERNAL_ERROR", requestId } }, 500);
  });

  return app;
}

export function createTestStore() {
  return new InMemoryApiKeyStore();
}

export { InMemoryApiKeyStore, generateApiKey, hashApiKey } from "./auth.js";
export { Authorizer } from "./authorizer.js";
export { RateLimiter } from "./rate-limit.js";
