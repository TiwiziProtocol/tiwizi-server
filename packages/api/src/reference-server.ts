/**
 * Reference process configuration for issuer-only, verifier-only and combined deployments.
 * Synthetic engineering reference only; not a production deployment surface.
 */
import { readFile, stat } from "node:fs/promises";
import { createServer as createHttpsServer } from "node:https";
import { join, resolve } from "node:path";
import type { AddressInfo } from "node:net";
import { serve } from "@hono/node-server";
import { createSecuredApp } from "./app.js";
import { InMemoryApiKeyStore } from "./auth.js";
import { Authorizer } from "./authorizer.js";
import { ApiKeyAuthenticator } from "./middleware.js";
import { isValidPermission, type Permission } from "./principal.js";
import { IssuerRuntime } from "./issuer-runtime.js";
import { SqliteIdempotencyStore } from "./idempotency-sqlite.js";
import {
  VerifierRuntime,
  validateVerifierPolicy,
  type VerifierRuntimeConfig,
} from "./verifier-runtime.js";
import type { ServiceRole } from "./openapi.js";
import { LifecycleCoordinator } from "./lifecycle.js";
import { publicResourceLocation } from "./public-resources.js";
import {
  FileTrustedAuthorization,
  TenantTrustedAuthorization,
} from "./trusted-authorization.js";
import { acquireWriterLock, type WriterLock } from "./writer-lock.js";
import {
  readLatestCheckpoint,
  type ExternalCheckpoint,
} from "./publication-checkpoints.js";

const MAX_CONFIG_BYTES = 256 * 1024;
const SHUTDOWN_GRACE_MS = 10_000;

export interface ReferenceApiKey {
  readonly id: string;
  /** Hex SHA-256 of the bearer token. Plaintext tokens never appear in configuration. */
  readonly sha256: string;
  readonly tenantId: string;
  readonly principalId: string;
  readonly permissions: readonly Permission[];
  readonly allowedIssuers?: readonly string[];
}

export interface ReferenceVerifierTenant extends Omit<
  VerifierRuntimeConfig,
  "trustedCertificateAuthorities"
> {
  /** Path to a PEM bundle of trusted certificate authorities. */
  readonly trustedCertificateAuthoritiesPath: string;
}

export interface ReferenceIssuerTenant {
  readonly tenantId: string;
  readonly issuerId: string;
  readonly statusListId: string;
  readonly baseDir: string;
  /** Synthetic only: create signing material on first start. */
  readonly provision?: boolean;
  /**
   * Operator-managed registry of contribution approvals and lifecycle authorizations.
   * Required; when unavailable, issuance and lifecycle changes are denied and readiness fails.
   */
  readonly authorizationPath: string;
}

export interface ReferenceConfig {
  readonly version: 1;
  readonly role: ServiceRole;
  readonly listen?: {
    readonly host?: string;
    readonly port?: number;
    /** Serve HTTPS (required for public protocol resources reachable by verifiers). */
    readonly tls?: {
      readonly certificatePath: string;
      readonly keyPath: string;
    };
  };
  readonly requestTimeoutMs?: number;
  readonly maxConcurrentVerifications?: number;
  readonly verifyRateLimitPerMinute?: number;
  readonly apiKeys: readonly ReferenceApiKey[];
  readonly verifier?: { readonly tenants: readonly ReferenceVerifierTenant[] };
  readonly issuer?: {
    readonly idempotencyPath: string;
    /** Ownership lease for an in-flight idempotent request (default 30000 ms). */
    readonly idempotencyLeaseMs?: number;
    /** Serve public controller documents and signed status lists at their identifiers. */
    readonly publicResources?: boolean;
    readonly tenants: readonly ReferenceIssuerTenant[];
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function fail(code: string): never {
  throw new Error(`REFERENCE_CONFIG_INVALID: ${code}`);
}

function onlyKeys(
  value: Record<string, unknown>,
  keys: readonly string[],
  where: string,
) {
  for (const key of Object.keys(value))
    if (!keys.includes(key)) fail(`${where}.${key} is not allowed`);
}

/** Strictly validates a reference configuration object. Unknown fields are rejected. */
export function validateReferenceConfig(value: unknown): ReferenceConfig {
  if (!isRecord(value)) fail("root must be an object");
  onlyKeys(
    value,
    [
      "version",
      "role",
      "listen",
      "requestTimeoutMs",
      "maxConcurrentVerifications",
      "verifyRateLimitPerMinute",
      "apiKeys",
      "verifier",
      "issuer",
    ],
    "root",
  );
  if (value.version !== 1) fail("version must be 1");
  const role = value.role;
  if (role !== "issuer" && role !== "verifier" && role !== "combined")
    fail("role");
  if (role === "verifier" && value.issuer !== undefined)
    fail("verifier role must not configure issuer infrastructure");
  if (role === "issuer" && value.verifier !== undefined)
    fail("issuer role must not configure verifier policies");
  if (role !== "issuer" && !isRecord(value.verifier))
    fail("verifier section required");
  if (role !== "verifier" && !isRecord(value.issuer))
    fail("issuer section required");
  if (value.listen !== undefined) {
    if (!isRecord(value.listen)) fail("listen");
    onlyKeys(value.listen, ["host", "port", "tls"], "listen");
    if (value.listen.tls !== undefined) {
      const tls = value.listen.tls;
      if (!isRecord(tls)) fail("listen.tls");
      onlyKeys(tls, ["certificatePath", "keyPath"], "listen.tls");
      if (
        typeof tls.certificatePath !== "string" ||
        !tls.certificatePath ||
        typeof tls.keyPath !== "string" ||
        !tls.keyPath
      )
        fail("listen.tls");
    }
    if (
      value.listen.host !== undefined &&
      typeof value.listen.host !== "string"
    )
      fail("listen.host");
    if (
      value.listen.port !== undefined &&
      (!Number.isSafeInteger(value.listen.port) ||
        (value.listen.port as number) < 0 ||
        (value.listen.port as number) > 65535)
    )
      fail("listen.port");
  }
  for (const [key, max] of [
    ["requestTimeoutMs", 60_000],
    ["maxConcurrentVerifications", 256],
    ["verifyRateLimitPerMinute", 100_000],
  ] as const) {
    const n = value[key];
    if (
      n !== undefined &&
      (!Number.isSafeInteger(n) || (n as number) < 1 || (n as number) > max)
    )
      fail(key);
  }
  if (
    !Array.isArray(value.apiKeys) ||
    value.apiKeys.length === 0 ||
    value.apiKeys.length > 1000
  )
    fail("apiKeys");
  const keyIds = new Set<string>();
  for (const key of value.apiKeys as unknown[]) {
    if (!isRecord(key)) fail("apiKeys[]");
    onlyKeys(
      key,
      [
        "id",
        "sha256",
        "tenantId",
        "principalId",
        "permissions",
        "allowedIssuers",
      ],
      "apiKeys[]",
    );
    if (typeof key.id !== "string" || !key.id || keyIds.has(key.id))
      fail("apiKeys[].id");
    keyIds.add(key.id);
    if (typeof key.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(key.sha256))
      fail("apiKeys[].sha256");
    if (typeof key.tenantId !== "string" || !key.tenantId)
      fail("apiKeys[].tenantId");
    if (typeof key.principalId !== "string" || !key.principalId)
      fail("apiKeys[].principalId");
    if (
      !Array.isArray(key.permissions) ||
      key.permissions.some(
        (p) => typeof p !== "string" || !isValidPermission(p),
      )
    )
      fail("apiKeys[].permissions");
    if (
      key.allowedIssuers !== undefined &&
      (!Array.isArray(key.allowedIssuers) ||
        key.allowedIssuers.some(
          (i) => typeof i !== "string" || !i.startsWith("https://"),
        ))
    )
      fail("apiKeys[].allowedIssuers");
  }
  if (isRecord(value.verifier)) {
    onlyKeys(value.verifier, ["tenants"], "verifier");
    const tenants = value.verifier.tenants;
    if (!Array.isArray(tenants) || tenants.length === 0 || tenants.length > 256)
      fail("verifier.tenants");
    const ids = new Set<string>();
    for (const tenant of tenants as unknown[]) {
      if (!isRecord(tenant) || typeof tenant.tenantId !== "string")
        fail("verifier.tenants[]");
      if (ids.has(tenant.tenantId))
        fail("verifier.tenants[].tenantId duplicated");
      ids.add(tenant.tenantId);
      if (
        typeof tenant.trustedCertificateAuthoritiesPath !== "string" ||
        !tenant.trustedCertificateAuthoritiesPath
      )
        fail("verifier.tenants[].trustedCertificateAuthoritiesPath");
    }
  }
  if (isRecord(value.issuer)) {
    onlyKeys(
      value.issuer,
      ["idempotencyPath", "idempotencyLeaseMs", "publicResources", "tenants"],
      "issuer",
    );
    const lease = value.issuer.idempotencyLeaseMs;
    if (
      lease !== undefined &&
      (!Number.isSafeInteger(lease) ||
        (lease as number) < 1000 ||
        (lease as number) > 300_000)
    )
      fail("issuer.idempotencyLeaseMs");
    if (
      value.issuer.publicResources !== undefined &&
      typeof value.issuer.publicResources !== "boolean"
    )
      fail("issuer.publicResources");
    if (
      typeof value.issuer.idempotencyPath !== "string" ||
      !value.issuer.idempotencyPath
    )
      fail("issuer.idempotencyPath");
    const tenants = value.issuer.tenants;
    if (!Array.isArray(tenants) || tenants.length === 0 || tenants.length > 256)
      fail("issuer.tenants");
    const issuerTenantIds = new Set<string>();
    const publicUrls = new Set<string>();
    const baseDirs = new Set<string>();
    for (const tenant of tenants as unknown[]) {
      if (!isRecord(tenant)) fail("issuer.tenants[]");
      onlyKeys(
        tenant,
        [
          "tenantId",
          "issuerId",
          "statusListId",
          "baseDir",
          "provision",
          "authorizationPath",
        ],
        "issuer.tenants[]",
      );
      for (const field of [
        "tenantId",
        "issuerId",
        "statusListId",
        "baseDir",
        "authorizationPath",
      ])
        if (typeof tenant[field] !== "string" || !tenant[field])
          fail(`issuer.tenants[].${field}`);
      if (issuerTenantIds.has(tenant.tenantId as string))
        fail("issuer.tenants[].tenantId duplicated");
      issuerTenantIds.add(tenant.tenantId as string);
      const dir = resolve(tenant.baseDir as string);
      if (baseDirs.has(dir)) fail("issuer.tenants[].baseDir duplicated");
      baseDirs.add(dir);
      // Identifiers embedded in credentials are the public resource URLs; they must be
      // unambiguous across tenants so one tenant can never be served another's documents.
      for (const field of ["issuerId", "statusListId"]) {
        let location;
        try {
          location = publicResourceLocation(tenant[field] as string);
        } catch {
          fail(
            `issuer.tenants[].${field} must be an https URL without query or fragment`,
          );
        }
        const id = `${location.host}${location.path}`;
        if (publicUrls.has(id)) fail(`issuer.tenants[].${field} duplicated`);
        publicUrls.add(id);
      }
      if (
        tenant.provision !== undefined &&
        typeof tenant.provision !== "boolean"
      )
        fail("issuer.tenants[].provision");
    }
  }
  return value as unknown as ReferenceConfig;
}

export async function loadReferenceConfig(
  path: string,
): Promise<ReferenceConfig> {
  const absolute = resolve(path);
  const metadata = await stat(absolute).catch(() =>
    fail("config file not found"),
  );
  if (!metadata.isFile() || metadata.size > MAX_CONFIG_BYTES)
    fail("config file too large or not a file");
  let parsed: unknown;
  try {
    parsed = JSON.parse(await readFile(absolute, "utf8"));
  } catch {
    fail("config is not valid JSON");
  }
  return validateReferenceConfig(parsed);
}

export interface ReferenceServer {
  readonly port: number;
  readonly role: ServiceRole;
  readonly protocol: "http" | "https";
  /** Result of resuming recorded lifecycle operations before listening. */
  readonly recovery: { completed: number; pending: number; codes: string[] };
  /** Startup publication-checkpoint reconciliation per issuer tenant. */
  readonly checkpoints: {
    tenantId: string;
    reconciliation: "provisioned" | "consistent" | "intent_completed";
    seq: number;
    digest: string;
  }[];
  close(): Promise<void>;
}

/** Builds runtimes for the configured role, fails closed on any missing dependency, and listens. */
export async function startReferenceServer(
  config: ReferenceConfig,
): Promise<ReferenceServer> {
  validateReferenceConfig(config);
  const verifierRuntimes = new Map<string, VerifierRuntime>();
  const issuerRuntimes = new Map<string, IssuerRuntime>();
  let idempotency: SqliteIdempotencyStore | null = null;
  let idempotencyLock: WriterLock | null = null;
  const authorizationAdapters = new Map<string, FileTrustedAuthorization>();
  const closeAll = async () => {
    for (const runtime of verifierRuntimes.values()) runtime.close();
    for (const runtime of issuerRuntimes.values()) runtime.close();
    if (idempotency) await idempotency.close();
    idempotencyLock?.release();
  };
  try {
    for (const tenant of config.verifier?.tenants ?? []) {
      const { trustedCertificateAuthoritiesPath, ...policy } = tenant;
      const caPath = resolve(trustedCertificateAuthoritiesPath);
      const caStat = await stat(caPath).catch(() => {
        throw new Error("VERIFIER_CA_UNAVAILABLE");
      });
      if (!caStat.isFile() || caStat.size > 64 * 1024)
        throw new Error("VERIFIER_CA_UNAVAILABLE");
      const trustedCertificateAuthorities = await readFile(caPath, "utf8");
      const runtime = new VerifierRuntime(
        validateVerifierPolicy({ ...policy, trustedCertificateAuthorities }),
      );
      verifierRuntimes.set(runtime.tenantId, runtime);
      await runtime.init();
    }
    if (config.issuer) {
      for (const tenant of config.issuer.tenants) {
        const runtime = new IssuerRuntime({
          tenantId: tenant.tenantId,
          issuerId: tenant.issuerId,
          statusListId: tenant.statusListId,
          baseDir: tenant.baseDir,
        });
        issuerRuntimes.set(tenant.tenantId, runtime);
        authorizationAdapters.set(
          tenant.tenantId,
          new FileTrustedAuthorization(
            resolve(tenant.authorizationPath),
            tenant.tenantId,
            tenant.issuerId,
          ),
        );
        if (tenant.provision) await runtime.provision(tenant.tenantId);
        else await runtime.init();
      }
      // The shared idempotency/lifecycle database has its own exclusive writer.
      idempotencyLock = acquireWriterLock(
        `${resolve(config.issuer.idempotencyPath)}.lock`,
        "server",
      );
      idempotency = new SqliteIdempotencyStore(
        resolve(config.issuer.idempotencyPath),
        config.issuer.idempotencyLeaseMs
          ? { leaseMs: config.issuer.idempotencyLeaseMs }
          : {},
      );
    }
  } catch (error) {
    await closeAll().catch(() => {});
    throw error;
  }

  let tlsOptions: { cert: string; key: string } | null = null;
  try {
    if (config.listen?.tls) {
      tlsOptions = {
        cert: await readFile(
          resolve(config.listen.tls.certificatePath),
          "utf8",
        ),
        key: await readFile(resolve(config.listen.tls.keyPath), "utf8"),
      };
    }
  } catch {
    await closeAll().catch(() => {});
    throw new Error("TLS_MATERIAL_UNAVAILABLE");
  }

  const trustedAuthorization =
    authorizationAdapters.size > 0
      ? new TenantTrustedAuthorization(authorizationAdapters)
      : null;
  const coordinator = idempotency
    ? new LifecycleCoordinator(idempotency)
    : null;
  // Resume recorded revocations/corrections interrupted by a crash before accepting traffic.
  let recovery = { completed: 0, pending: 0, codes: [] as string[] };
  try {
    if (coordinator) recovery = await coordinator.recover(issuerRuntimes);
  } catch (error) {
    await closeAll().catch(() => {});
    throw error;
  }

  const checkpoints: ReferenceServer["checkpoints"] = [];
  for (const [tenantId, runtime] of issuerRuntimes) {
    const latest = runtime.latestCheckpoint();
    if (!latest) {
      await closeAll().catch(() => {});
      throw new Error("PUBLICATION_CHECKPOINT_MISSING");
    }
    checkpoints.push({
      tenantId,
      reconciliation: runtime.lastReconciliation ?? "provisioned",
      seq: latest.seq,
      digest: latest.digest,
    });
  }

  // From here on, any failure (bad key material, app construction, port in use) must release
  // writer ownership and close every store before rethrowing: the caller gets no handle.
  let server: ReturnType<typeof serve> | undefined;
  try {
    const keys = new InMemoryApiKeyStore();
    for (const key of config.apiKeys) {
      keys.add({
        id: key.id,
        hash: Buffer.from(key.sha256, "hex"),
        tenantId: key.tenantId,
        principalId: key.principalId,
        permissions: [...key.permissions],
        ...(key.allowedIssuers
          ? { allowedIssuers: [...key.allowedIssuers] }
          : {}),
        expiresAt: null,
        revoked: false,
        createdAt: Date.now(),
      });
    }
    const { RateLimiter } = await import("./rate-limit.js");
    const app = await createSecuredApp({
      serviceRole: config.role,
      authenticator: new ApiKeyAuthenticator(keys),
      authorizer: new Authorizer(),
      ...(config.role !== "issuer" ? { verifierRuntimes } : {}),
      ...(config.role !== "verifier"
        ? {
            issuerRuntimes,
            idempotencyStore: idempotency,
            contributionApproval: trustedAuthorization,
            lifecycleAuthorization: trustedAuthorization,
            lifecycleCoordinator: coordinator,
            publicResources: config.issuer?.publicResources === true,
          }
        : {}),
      requestTimeoutMs: config.requestTimeoutMs ?? 15_000,
      maxConcurrentVerifications: config.maxConcurrentVerifications ?? 8,
      verifyRateLimiter: new RateLimiter({
        windowMs: 60_000,
        max: config.verifyRateLimitPerMinute ?? 60,
        maxKeys: 1000,
      }),
      preAuthLimiter: new RateLimiter({
        windowMs: 60_000,
        max: 600,
        maxKeys: 100,
      }),
    });
    server = serve({
      fetch: app.fetch,
      hostname: config.listen?.host ?? "127.0.0.1",
      port: config.listen?.port ?? 0,
      ...(tlsOptions
        ? { createServer: createHttpsServer, serverOptions: tlsOptions }
        : {}),
    });
    await new Promise<void>((resolveListen, reject) => {
      server!.once("listening", () => resolveListen());
      server!.once("error", reject);
    });
  } catch (error) {
    if (server) await new Promise<void>((done) => server!.close(() => done()));
    await closeAll().catch(() => {});
    throw error;
  }
  const listening = server;
  const port = (listening.address() as AddressInfo).port;
  let closed = false;
  return {
    port,
    role: config.role,
    protocol: tlsOptions ? "https" : "http",
    recovery,
    checkpoints,
    async close() {
      if (closed) return;
      closed = true;
      // Graceful shutdown: stop accepting, let in-flight requests finish, drop idle keep-alive
      // connections, and force-close anything still open after the grace period.
      const http = listening as unknown as {
        closeIdleConnections?: () => void;
        closeAllConnections?: () => void;
      };
      const drained = new Promise<void>((resolveClose) =>
        listening.close(() => resolveClose()),
      );
      http.closeIdleConnections?.();
      let timer: NodeJS.Timeout | undefined;
      await Promise.race([
        drained,
        new Promise<void>((resolveTimeout) => {
          timer = setTimeout(() => {
            http.closeAllConnections?.();
            resolveTimeout();
          }, SHUTDOWN_GRACE_MS);
        }),
      ]);
      clearTimeout(timer);
      await closeAll();
    },
  };
}

/**
 * Operator-controlled status list refresh for one configured issuer tenant. It never runs on a
 * timer: an operator (or the operator's own scheduler) invokes it explicitly.
 */
export async function refreshReferenceStatusList(
  config: ReferenceConfig,
  tenantId: string,
): Promise<
  import("./issuer-runtime.js").StatusRefreshResult & {
    checkpoint: ExternalCheckpoint;
  }
> {
  validateReferenceConfig(config);
  const tenant = config.issuer?.tenants.find(
    (candidate) => candidate.tenantId === tenantId,
  );
  if (!tenant) throw new Error("ISSUER_TENANT_NOT_CONFIGURED");
  const runtime = new IssuerRuntime({
    tenantId: tenant.tenantId,
    issuerId: tenant.issuerId,
    statusListId: tenant.statusListId,
    baseDir: tenant.baseDir,
  });
  try {
    // Same exclusive ownership as the server: refused while an issuer process owns the storage.
    await runtime.init("refresh");
    const result = await runtime.refreshStatusList(tenant.tenantId);
    const latest = runtime.latestCheckpoint();
    if (!latest || latest.digest !== result.digest)
      throw new Error("PUBLICATION_CHECKPOINT_MISSING");
    return {
      ...result,
      checkpoint: {
        statusListId: latest.statusListId,
        seq: latest.seq,
        validFrom: latest.validFrom,
        digest: latest.digest,
      },
    };
  } finally {
    runtime.close();
  }
}

function issuerTenant(config: ReferenceConfig, tenantId: string) {
  validateReferenceConfig(config);
  const tenant = config.issuer?.tenants.find(
    (candidate) => candidate.tenantId === tenantId,
  );
  if (!tenant) throw new Error("ISSUER_TENANT_NOT_CONFIGURED");
  return tenant;
}

/**
 * Explicit, operator-controlled provisioning of one issuer tenant: generates the signing key,
 * controller document, key history, issuance, publication and checkpoint storage, publishes the
 * first signed status list, and exits. Refuses when any issuer state already exists or another
 * process owns the storage.
 */
export async function provisionReferenceIssuer(
  config: ReferenceConfig,
  tenantId: string,
): Promise<{
  tenantId: string;
  issuerId: string;
  keyId: string;
  checkpoint: ExternalCheckpoint;
}> {
  const tenant = issuerTenant(config, tenantId);
  const runtime = new IssuerRuntime({
    tenantId: tenant.tenantId,
    issuerId: tenant.issuerId,
    statusListId: tenant.statusListId,
    baseDir: tenant.baseDir,
  });
  try {
    await runtime.provision(tenant.tenantId, "provision");
    const controller = runtime.getPublicControllerDocument() as {
      assertionMethod: { id: string }[];
    };
    const latest = runtime.latestCheckpoint();
    if (!latest) throw new Error("PUBLICATION_CHECKPOINT_MISSING");
    return {
      tenantId: tenant.tenantId,
      issuerId: tenant.issuerId,
      keyId: controller.assertionMethod[0]!.id,
      checkpoint: {
        statusListId: latest.statusListId,
        seq: latest.seq,
        validFrom: latest.validFrom,
        digest: latest.digest,
      },
    };
  } finally {
    runtime.close();
  }
}

/** Latest durable publication checkpoint, for recording outside the issuer's storage. */
export function exportReferenceCheckpoint(
  config: ReferenceConfig,
  tenantId: string,
): ExternalCheckpoint {
  const tenant = issuerTenant(config, tenantId);
  return readLatestCheckpoint(
    join(resolve(tenant.baseDir), "publication-checkpoints.sqlite"),
    tenant.statusListId,
  );
}
