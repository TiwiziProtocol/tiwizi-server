import type { Context } from "hono";
import type { Authorizer } from "./authorizer.js";
import type { Principal } from "./principal.js";
import type { RateLimiter } from "./rate-limit.js";
import {
  MAX_CREDENTIAL_BYTES,
  type VerifierRuntimePort,
} from "./verifier-runtime.js";

/** Request envelope limit: the credential limit plus room for the `{"credential":…}` wrapper. */
export const MAX_VERIFY_REQUEST_BYTES = MAX_CREDENTIAL_BYTES + 1024;

export interface VerificationDeps {
  readonly verifierRuntimes: ReadonlyMap<string, VerifierRuntimePort>;
  readonly authorizer: Authorizer;
  readonly requestTimeoutMs: number;
  readonly rateLimiter: RateLimiter;
  readonly maxConcurrent: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function errorResponse(
  context: Context,
  code: string,
  status: number,
  message?: string,
  headers: Record<string, string> = {},
): Response {
  return context.json(
    {
      error: {
        code,
        ...(message ? { message } : {}),
        requestId: context.get("requestId" as never),
      },
    },
    status as never,
    { "cache-control": "no-store", ...headers },
  );
}

class BodyError extends Error {}

/** Reads at most `limit` bytes from the request stream, aborting as soon as the limit is crossed. */
async function readBoundedBody(
  request: Request,
  limit: number,
  signal: AbortSignal,
): Promise<string> {
  const declared = request.headers.get("content-length");
  if (declared !== null) {
    if (!/^\d{1,12}$/.test(declared)) throw new BodyError("BAD_REQUEST");
    if (Number(declared) > limit) throw new BodyError("PAYLOAD_TOO_LARGE");
  }
  if (!request.body) throw new BodyError("BAD_REQUEST");
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  const onAbort = () => {
    reader.cancel().catch(() => {});
  };
  signal.addEventListener("abort", onAbort, { once: true });
  try {
    for (;;) {
      if (signal.aborted) throw new BodyError("REQUEST_CANCELLED");
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        await reader.cancel().catch(() => {});
        throw new BodyError("PAYLOAD_TOO_LARGE");
      }
      chunks.push(value);
    }
  } catch (error) {
    if (error instanceof BodyError) throw error;
    // Hono's outer body limit surfaces as a stream error.
    if (
      error instanceof Error &&
      /body ?limit|too large/i.test(`${error.name} ${error.message}`)
    )
      throw new BodyError("PAYLOAD_TOO_LARGE");
    throw new BodyError(signal.aborted ? "REQUEST_CANCELLED" : "BAD_REQUEST");
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(
      Buffer.concat(chunks),
    );
  } catch {
    throw new BodyError("BAD_REQUEST");
  }
}

export function mountVerificationRoute(
  app: {
    post: (
      path: string,
      handler: (context: Context) => Promise<Response>,
    ) => unknown;
  },
  deps: VerificationDeps,
): void {
  let inFlight = 0;
  app.post("/v1/credentials/verify", async (context) => {
    const principal = context.get("principal" as never) as
      | Principal
      | undefined;
    if (!principal) return errorResponse(context, "UNAUTHORIZED", 401);
    if (
      !deps.authorizer.authorize({
        principal,
        tenantId: principal.tenantId,
        action: "verify",
      })
    )
      return errorResponse(context, "FORBIDDEN", 403);

    const limit = deps.rateLimiter.consume(
      `verify:${principal.tenantId}:${principal.subject}`,
    );
    if (!limit.allowed) {
      const retryAfter = Math.max(
        1,
        Math.ceil((limit.resetAt - Date.now()) / 1000),
      );
      return errorResponse(context, "RATE_LIMITED", 429, undefined, {
        "retry-after": String(retryAfter),
      });
    }

    // Policy comes only from the authenticated tenant; callers cannot select or override it.
    const runtime = deps.verifierRuntimes.get(principal.tenantId);
    if (!runtime || runtime.tenantId !== principal.tenantId)
      return errorResponse(
        context,
        "VERIFIER_POLICY_UNAVAILABLE",
        503,
        "No trusted verifier policy is configured for this tenant",
      );
    if (!runtime.isReady())
      return errorResponse(context, "VERIFIER_NOT_READY", 503);

    if (inFlight >= deps.maxConcurrent)
      return errorResponse(context, "VERIFIER_BUSY", 503, undefined, {
        "retry-after": "1",
      });
    inFlight++;
    const timeoutSignal = AbortSignal.timeout(deps.requestTimeoutMs);
    const deadlineSignal = context.get("deadlineSignal" as never) as
      | AbortSignal
      | undefined;
    const signal = AbortSignal.any([
      context.req.raw.signal,
      timeoutSignal,
      ...(deadlineSignal ? [deadlineSignal] : []),
    ]);
    try {
      let text: string;
      try {
        text = await readBoundedBody(
          context.req.raw,
          MAX_VERIFY_REQUEST_BYTES,
          signal,
        );
      } catch (error) {
        const code = error instanceof BodyError ? error.message : "BAD_REQUEST";
        if (code === "PAYLOAD_TOO_LARGE")
          return errorResponse(context, code, 413);
        if (code === "REQUEST_CANCELLED")
          return errorResponse(context, "TIMEOUT", 504);
        return errorResponse(
          context,
          "BAD_REQUEST",
          400,
          "Unreadable request body",
        );
      }
      let body: unknown;
      try {
        body = JSON.parse(text);
      } catch {
        return errorResponse(context, "BAD_REQUEST", 400, "Malformed JSON");
      }
      // Strict schema: exactly { credential: object }. Network, trust, CA, key-history and
      // rollback settings are server-controlled and are rejected if supplied.
      if (
        !isRecord(body) ||
        Object.keys(body).length !== 1 ||
        !Object.hasOwn(body, "credential") ||
        !isRecord(body.credential)
      )
        return errorResponse(
          context,
          "BAD_REQUEST",
          400,
          "Expected exactly one field: credential (object)",
        );
      if (
        Buffer.byteLength(JSON.stringify(body.credential)) >
        MAX_CREDENTIAL_BYTES
      )
        return errorResponse(context, "PAYLOAD_TOO_LARGE", 413);

      try {
        const outcome = await runtime.verify(body.credential, signal);
        return context.json(outcome, 200, { "cache-control": "no-store" });
      } catch (error) {
        const code =
          error instanceof Error ? (error.message.split(":")[0] ?? "") : "";
        if (code === "VERIFIER_BUSY")
          return errorResponse(context, "VERIFIER_BUSY", 503, undefined, {
            "retry-after": "1",
          });
        if (
          code === "VERIFIER_NOT_READY" ||
          code === "VERIFIER_DEPENDENCY_UNAVAILABLE"
        )
          return errorResponse(context, "VERIFIER_NOT_READY", 503);
        if (code === "REQUEST_CANCELLED" || signal.aborted)
          return errorResponse(context, "TIMEOUT", 504);
        // Only a fixed code is logged: never the credential, identifiers or error text.
        console.error(
          JSON.stringify({
            event: "VERIFY_ERROR",
            requestId: context.get("requestId" as never),
          }),
        );
        return errorResponse(context, "INTERNAL_ERROR", 500);
      }
    } finally {
      inFlight--;
    }
  });
}
