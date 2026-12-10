/**
 * Minimal public protocol resources for a reference issuer:
 *   - the issuer controller document (public verification methods only), served at issuerId;
 *   - the currently published signed Bitstring Status List, served at statusListId.
 *
 * Resources are looked up by exact (host, path) in a table built once from trusted issuer
 * configuration. Request data never selects a file, tenant or database. Private keys, issuance
 * records, subject identities and credential documents are never reachable from here.
 */
import type { Context } from "hono";
import type { IssuerRuntimePort } from "./issuer-runtime.js";

type Kind = "controller" | "status";

interface Entry {
  readonly kind: Kind;
  readonly runtime: IssuerRuntimePort;
  readonly url: string;
}

const RESERVED = ["/v1", "/health", "/ready", "/openapi.json"];

/** Validates that an identifier can be served as a public resource by this process. */
export function publicResourceLocation(identifier: string): {
  host: string;
  path: string;
} {
  let url: URL;
  try {
    url = new URL(identifier);
  } catch {
    throw new Error("PUBLIC_RESOURCE_URL_INVALID");
  }
  if (
    url.protocol !== "https:" ||
    url.href !== identifier ||
    url.search ||
    url.hash ||
    url.username ||
    url.password ||
    url.pathname === "/" ||
    RESERVED.some(
      (prefix) =>
        url.pathname === prefix || url.pathname.startsWith(`${prefix}/`),
    )
  ) {
    throw new Error("PUBLIC_RESOURCE_URL_INVALID");
  }
  return { host: url.host.toLowerCase(), path: url.pathname };
}

function key(host: string, path: string): string {
  return `${host}\u0000${path}`;
}

export function buildPublicResourceTable(
  runtimes: Iterable<IssuerRuntimePort>,
): Map<string, Entry> {
  const table = new Map<string, Entry>();
  for (const runtime of runtimes) {
    const statusListId = runtime.getStatusListId?.();
    if (!statusListId) throw new Error("PUBLIC_RESOURCE_URL_INVALID");
    for (const [kind, url] of [
      ["controller", runtime.getIssuerId()],
      ["status", statusListId],
    ] as const) {
      const location = publicResourceLocation(url);
      const id = key(location.host, location.path);
      // One URL, one tenant: overlapping identifiers would allow cross-tenant confusion.
      if (table.has(id)) throw new Error("PUBLIC_RESOURCE_URL_DUPLICATED");
      table.set(id, { kind, runtime, url });
    }
  }
  return table;
}

function notFound(context: Context): Response {
  return context.newResponse(
    JSON.stringify({
      error: {
        code: "NOT_FOUND",
        requestId: context.get("requestId" as never),
      },
    }),
    404,
    { "content-type": "application/json", "cache-control": "no-store" },
  );
}

export function mountPublicResources(
  app: {
    on: (
      methods: string[],
      path: string,
      handler: (context: Context) => Promise<Response>,
    ) => unknown;
  },
  runtimes: Iterable<IssuerRuntimePort>,
): void {
  const table = buildPublicResourceTable(runtimes);
  const paths = new Set(
    [...table.values()].map((entry) => publicResourceLocation(entry.url).path),
  );
  for (const path of paths) {
    app.on(["GET", "HEAD"], path, async (c) => {
      const host = (c.req.header("host") ?? "").toLowerCase();
      // Exact identifier match only: a query string never selects or alters a resource.
      if (new URL(c.req.url).search) return notFound(c);
      const entry = table.get(key(host, path));
      if (!entry || !entry.runtime.isReady()) return notFound(c);
      try {
        let document: unknown;
        if (entry.kind === "controller") {
          const controller = entry.runtime.getPublicControllerDocument?.();
          if (!controller) return notFound(c);
          document = controller;
        } else {
          document = await entry.runtime.getStatusDocument();
        }
        const body = JSON.stringify(document);
        return c.newResponse(c.req.method === "HEAD" ? null : body, 200, {
          "content-type": "application/ld+json",
          "content-length": String(Buffer.byteLength(body)),
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
        });
      } catch {
        return c.newResponse(
          JSON.stringify({
            error: {
              code: "SERVICE_UNAVAILABLE",
              requestId: c.get("requestId" as never),
            },
          }),
          503,
          { "content-type": "application/json", "cache-control": "no-store" },
        );
      }
    });
  }
}
