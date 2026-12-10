import { randomUUID } from "node:crypto";
import type { Context, Next } from "hono";
import type { Principal } from "./principal.js";
import type { InMemoryApiKeyStore } from "./auth.js";

export interface Authenticator {
  authenticate(
    request: Request,
    signal: AbortSignal,
  ): Promise<Principal | null>;
}

export class ApiKeyAuthenticator implements Authenticator {
  constructor(private readonly store: InMemoryApiKeyStore | null) {}

  async authenticate(
    request: Request,
    signal: AbortSignal,
  ): Promise<Principal | null> {
    void signal;
    if (!this.store) return null;
    const header = request.headers.get("authorization");
    if (!header || !header.startsWith("Bearer ")) return null;
    const token = header.slice(7).trim();
    if (!token) return null;
    const rec = this.store.verify(token);
    if (!rec) return null;
    return {
      subject: rec.principalId,
      tenantId: rec.tenantId,
      permissions: rec.permissions as Principal["permissions"],
      allowedIssuers: rec.allowedIssuers as string[] | undefined,
    };
  }
}

export const PRINCIPAL_KEY = "principal";

export function requestIdMiddleware() {
  return async (c: Context, next: Next) => {
    const id = randomUUID();
    c.set("requestId" as never, id as never);
    c.header("X-Request-Id", id);
    await next();
  };
}

export function safeLoggerMiddleware() {
  return async (c: Context, next: Next) => {
    const start = Date.now();
    await next();
    const duration = Date.now() - start;
    const requestId = c.get("requestId" as never) as string | undefined;
    // Use route template, not concrete path, to avoid high-cardinality and PII leakage
    const rawReq = c.req as unknown as { routePath?: string; path: string };
    const route = rawReq.routePath ?? c.req.path;
    const log = {
      method: c.req.method,
      route,
      status: c.res.status,
      requestId,
      duration,
    };
    console.log(JSON.stringify(log));
  };
}

export function strictJsonContentTypeMiddleware() {
  return async (c: Context, next: Next) => {
    const method = c.req.method;
    if (method === "POST" || method === "PUT" || method === "PATCH") {
      const ct = c.req.header("content-type");
      // Enforce exact application/json (allow charset suffix only)
      const isJson = (() => {
        if (!ct) return false;
        const base = ct.split(";")[0]?.trim().toLowerCase();
        return base === "application/json";
      })();
      // Require JSON for these methods regardless of Content-Length presence
      if (!isJson) {
        const requestId = c.get("requestId" as never) as string | undefined;
        return c.json(
          { error: { code: "UNSUPPORTED_MEDIA_TYPE", requestId } },
          415,
        );
      }
    }
    await next();
  };
}

export function preAuthRateLimitMiddleware(
  limiter: import("./rate-limit.js").RateLimiter,
) {
  return async (c: Context, next: Next) => {
    // Never trust X-Forwarded-For / X-Real-IP; use single global bucket for pre-auth
    const key = "preauth:global";
    const result = limiter.consume(key);
    c.header("X-RateLimit-Remaining", String(result.remaining));
    c.header("X-RateLimit-Reset", String(result.resetAt));
    if (!result.allowed) {
      const requestId = c.get("requestId" as never) as string | undefined;
      return c.json({ error: { code: "RATE_LIMITED", requestId } }, 429);
    }
    await next();
  };
}

export function authenticatedRateLimitMiddleware(
  limiter: import("./rate-limit.js").RateLimiter,
) {
  return async (c: Context, next: Next) => {
    const principal = c.get(PRINCIPAL_KEY as never) as Principal | undefined;
    if (!principal) {
      await next();
      return;
    }
    const key = `principal:${principal.tenantId}:${principal.subject}`;
    const result = limiter.consume(key);
    c.header("X-RateLimit-Remaining", String(result.remaining));
    c.header("X-RateLimit-Reset", String(result.resetAt));
    if (!result.allowed) {
      const requestId = c.get("requestId" as never) as string | undefined;
      return c.json({ error: { code: "RATE_LIMITED", requestId } }, 429);
    }
    await next();
  };
}

export function authenticateMiddleware(authenticator: Authenticator) {
  return async (c: Context, next: Next) => {
    const path = c.req.path;
    if (path === "/health" || path === "/ready" || path === "/openapi.json") {
      await next();
      return;
    }
    const principal = await authenticator.authenticate(
      c.req.raw,
      c.req.raw.signal,
    );
    if (!principal) {
      const requestId = c.get("requestId" as never) as string | undefined;
      return c.json({ error: { code: "UNAUTHORIZED", requestId } }, 401);
    }
    if (c.req.raw.signal.aborted) {
      const requestId = c.get("requestId" as never) as string | undefined;
      return c.json({ error: { code: "REQUEST_CANCELLED", requestId } }, 400);
    }
    c.set(PRINCIPAL_KEY as never, principal as never);
    await next();
  };
}
