import { createHash, X509Certificate } from "node:crypto";
import { mkdir, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { isIP } from "node:net";
import { createSecureContext } from "node:tls";
import { contexts as credentialContexts } from "@digitalbazaar/credentials-context";
import { contexts as multikeyContexts } from "@digitalbazaar/multikey-context";
import {
  createHttpsResolver,
  createKeyHistory,
  createSqliteStatusStore,
  verifyCredentialOnline,
  type KeyHistory,
  type StatusStore,
} from "@volunteer-protocol/sdk";
import schemaResource from "./resources/credential.schema.json" with { type: "json" };
import contributionContext from "./resources/contribution.json" with { type: "json" };
import didContext from "./resources/did.json" with { type: "json" };

const MAX_CA_BYTES = 64 * 1024;
const MAX_ISSUERS = 32;
const MAX_URLS_PER_ISSUER = 32;
const MAX_ORIGINS = 32;
export const MAX_CREDENTIAL_BYTES = 65_536;

/** Trust anchor for one authorized issuer identity. Public material only. */
export interface TrustedVerifierIssuer {
  /** Exact issuer identifier (HTTPS URL of the controller document). */
  readonly issuer: string;
  /** Operator-provisioned SQLite key history holding the trusted public keys. */
  readonly historyPath: string;
  /** Exact HTTPS documents this issuer may cause the verifier to retrieve. Must include `issuer`. */
  readonly allowedUrls: readonly string[];
}

export interface VerifierRuntimeConfig {
  readonly tenantId: string;
  /** Stable policy identifier; rollback observations are scoped to (tenantId, policyId). */
  readonly policyId: string;
  readonly issuers: readonly TrustedVerifierIssuer[];
  /** Exact HTTPS origins; every allowed URL must belong to one of them. */
  readonly allowedOrigins: readonly string[];
  /** PEM certificate authorities trusted for issuer document retrieval. Replaces system roots. */
  readonly trustedCertificateAuthorities: string;
  /** Directory for persistent, tenant- and policy-scoped rollback observations. */
  readonly rollbackDirectory: string;
  /** Maximum accepted age of a signed status list (now - validFrom). */
  readonly maxStatusAgeMs: number;
  /** Concurrent verifications for this tenant policy (default 4, max 32). */
  readonly maxConcurrent?: number;
  /** Per-document network timeouts (defaults: dns 3000, connect 3000, response 5000). */
  readonly dnsTimeoutMs?: number;
  readonly connectTimeoutMs?: number;
  readonly responseTimeoutMs?: number;
}

export type ProofOutcome = "valid" | "invalid" | "unknown" | "not_checked";
export type StatusOutcome = "active" | "revoked" | "unknown";
export type IssuerTrustOutcome = "trusted" | "untrusted";

export interface VerificationIssue {
  readonly code: string;
  readonly message: string;
}

/** Independent outcomes. No field implies another, and none implies that claims are true. */
export interface VerificationOutcome {
  proof: ProofOutcome;
  issuerAuthorization: ProofOutcome;
  status: StatusOutcome;
  issuerTrust: IssuerTrustOutcome;
  presenterIdentity: "not_checked";
  claimAccuracy: "not_checked";
  issues: VerificationIssue[];
  policyId: string;
  checkedAt: string;
}

export interface VerifierRuntimePort {
  readonly tenantId: string;
  isReady(): boolean;
  verify(
    credential: unknown,
    signal?: AbortSignal,
  ): Promise<VerificationOutcome>;
  close?(): void;
}

/** Fixed, non-reflective messages. Raw resolver or TLS error text is never returned. */
const ISSUE_MESSAGES: Record<string, string> = {
  CREDENTIAL_INVALID: "Credential failed schema or semantic validation",
  CREDENTIAL_NOT_OBJECT: "Credential must be a JSON object",
  DOCUMENT_TOO_LARGE: "A document exceeded the configured size limit",
  PROOF_INVALID: "The Data Integrity proof did not verify",
  PROOF_UNSUPPORTED: "Unsupported proof type, cryptosuite or purpose",
  KEY_NOT_ACTIVE: "Signing key is not active in the trusted key history",
  KEY_NOT_AUTHORIZED: "Signing key is not authorized by the issuer controller",
  CONTROLLER_INVALID: "Issuer controller document is invalid",
  VERIFICATION_METHOD_INVALID: "Verification method is invalid",
  VERIFICATION_METHOD_MISMATCH: "Verification method does not match",
  HISTORY_UNAVAILABLE: "Trusted key history is unavailable",
  HISTORY_CHANGED: "Trusted key history changed during verification",
  AUTHORIZATION_POLICY_INVALID: "Trusted authorization policy does not match",
  ISSUER_NOT_TRUSTED:
    "Issuer is not authorized by this tenant's verifier policy",
  CONTEXT_NOT_PINNED: "A JSON-LD context is not pinned by the verifier",
  RESOLUTION_DENIED:
    "A referenced document is outside the trusted network policy",
  RESOLVER_URL_INVALID: "A referenced document URL is invalid",
  DNS_ADDRESS_DENIED: "Issuer host resolved to a non-public address",
  DNS_INVALID: "Issuer host DNS answer was invalid",
  DNS_TIMEOUT: "Issuer host DNS resolution timed out",
  DNS_RESOLUTION_FAILED: "Issuer host could not be resolved",
  CONNECT_TIMEOUT: "Connection to an issuer endpoint timed out",
  RESPONSE_TIMEOUT: "An issuer endpoint did not respond in time",
  CONNECTION_FAILED: "An issuer endpoint could not be reached",
  TLS_VALIDATION_FAILED: "An issuer endpoint failed TLS validation",
  HTTP_STATUS_DENIED:
    "An issuer endpoint returned a non-200 status (redirects are not followed)",
  CONTENT_TYPE_DENIED: "An issuer endpoint returned a disallowed content type",
  CONTENT_ENCODING_DENIED:
    "An issuer endpoint returned a disallowed content encoding",
  DOCUMENT_JSON_INVALID: "An issuer endpoint returned invalid JSON",
  RESPONSE_ABORTED: "An issuer endpoint aborted the response",
  RESOLVER_BUSY: "Resolver concurrency limit reached",
  RESOLVER_CAPACITY: "Resolver capacity exceeded",
  REQUEST_CANCELLED: "Resolution was cancelled",
  STATUS_RESOLUTION_FAILED: "The signed status list could not be retrieved",
  ENTRY_INVALID: "Credential status entry is invalid",
  LIST_UNAVAILABLE_OR_MISMATCHED:
    "Status list is unavailable or does not match",
  STATUS_STALE: "Signed status list is outside the freshness policy",
  ENCODING_INVALID: "Status list encoding is invalid",
  INDEX_OR_SIZE_INVALID: "Status list index or size is invalid",
  STATUS_KEY_POLICY_INVALID: "Status key policy does not match",
  STATUS_KEY_NOT_ACTIVE:
    "Status list signing key is not active in the trusted history",
  STATUS_KEY_MISMATCH:
    "Status list signing key does not match the trusted history",
  STATUS_PROOF_INVALID: "Status list proof did not verify",
  STATUS_HISTORY_CHANGED:
    "Trusted key history changed during status verification",
  STATUS_ROLLBACK:
    "Status list is older than, or conflicts with, a previously observed list",
  ROLLBACK_STORE_REQUIRED: "Persistent rollback storage is required",
  POLICY_REQUIRED: "Status freshness policy is required",
  STATUS_ERROR: "Status could not be determined",
  VERIFICATION_ERROR: "Verification could not be completed",
  RESOLUTION_FAILED: "A referenced document could not be retrieved",
};

function classifyIssue(raw: unknown): string {
  const text =
    typeof raw === "string"
      ? raw
      : raw &&
          typeof raw === "object" &&
          typeof (raw as { code?: unknown }).code === "string"
        ? String((raw as { code: string }).code)
        : "";
  const head = text.split(":")[0]?.trim() ?? "";
  if (
    /^[A-Z][A-Z0-9_]{1,63}$/.test(head) &&
    Object.hasOwn(ISSUE_MESSAGES, head)
  )
    return head;
  if (
    /^E(CONNREFUSED|CONNRESET|HOSTUNREACH|NETUNREACH|TIMEDOUT|PIPE)/.test(
      head,
    ) ||
    /\b(ECONNREFUSED|ECONNRESET|EHOSTUNREACH|ENETUNREACH|ETIMEDOUT|socket hang up)\b/i.test(
      text,
    )
  )
    return "CONNECTION_FAILED";
  if (/\b(ENOTFOUND|EAI_AGAIN|EAI_FAIL)\b/.test(text))
    return "DNS_RESOLUTION_FAILED";
  if (/certificate|self[- ]signed|SSL|TLS|altnames|ERR_TLS/i.test(text))
    return "TLS_VALIDATION_FAILED";
  return "RESOLUTION_FAILED";
}

function toIssues(raw: readonly unknown[]): VerificationIssue[] {
  const issues: VerificationIssue[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    const code = classifyIssue(item);
    if (seen.has(code)) continue;
    seen.add(code);
    issues.push({
      code,
      message: ISSUE_MESSAGES[code] ?? "Verification issue",
    });
  }
  return issues;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function canonicalHttpsUrl(value: unknown): URL | null {
  if (typeof value !== "string" || Buffer.byteLength(value) > 2048) return null;
  try {
    const url = new URL(value);
    if (
      url.protocol !== "https:" ||
      url.username ||
      url.password ||
      url.port ||
      url.hash ||
      isIP(url.hostname.replace(/^\[|\]$/g, "")) ||
      url.href !== value
    )
      return null;
    return url;
  } catch {
    return null;
  }
}

function canonicalOrigin(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const url = canonicalHttpsUrl(value.endsWith("/") ? value : `${value}/`);
  if (!url || url.pathname !== "/" || url.search) return null;
  return url.origin;
}

const FORBIDDEN_POLICY_KEYS = new Set([
  "privateKey",
  "privateKeyMultibase",
  "privateKeyPath",
  "secretKey",
  "signingKey",
  "seed",
  "idempotencyPath",
  "issuanceDatabase",
  "publisherDatabase",
  "baseDir",
]);

function assertNoPrivateMaterial(value: unknown, depth = 0): void {
  if (depth > 8) throw new Error("VERIFIER_POLICY_INVALID");
  if (Array.isArray(value)) {
    for (const item of value) assertNoPrivateMaterial(item, depth + 1);
    return;
  }
  if (!isRecord(value)) return;
  for (const [key, child] of Object.entries(value)) {
    if (FORBIDDEN_POLICY_KEYS.has(key))
      throw new Error("VERIFIER_POLICY_PRIVATE_MATERIAL");
    assertNoPrivateMaterial(child, depth + 1);
  }
}

function boundedTimeout(value: number | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < 1 || value > 30_000)
    throw new Error("VERIFIER_POLICY_INVALID");
  return value;
}

/** Validates a verifier policy and returns a frozen copy. Throws a fixed code on any defect. */
export function validateVerifierPolicy(
  config: VerifierRuntimeConfig,
): VerifierRuntimeConfig {
  if (!isRecord(config)) throw new Error("VERIFIER_POLICY_INVALID");
  assertNoPrivateMaterial(config);
  const allowedKeys = new Set([
    "tenantId",
    "policyId",
    "issuers",
    "allowedOrigins",
    "trustedCertificateAuthorities",
    "rollbackDirectory",
    "maxStatusAgeMs",
    "maxConcurrent",
    "dnsTimeoutMs",
    "connectTimeoutMs",
    "responseTimeoutMs",
  ]);
  for (const key of Object.keys(config))
    if (!allowedKeys.has(key)) throw new Error("VERIFIER_POLICY_INVALID");
  const ca = config.trustedCertificateAuthorities;
  if (
    typeof config.tenantId !== "string" ||
    !/^[A-Za-z0-9._:-]{1,128}$/.test(config.tenantId) ||
    typeof config.policyId !== "string" ||
    !/^[A-Za-z0-9._-]{1,128}$/.test(config.policyId) ||
    !Array.isArray(config.issuers) ||
    config.issuers.length === 0 ||
    config.issuers.length > MAX_ISSUERS ||
    !Array.isArray(config.allowedOrigins) ||
    config.allowedOrigins.length === 0 ||
    config.allowedOrigins.length > MAX_ORIGINS ||
    typeof ca !== "string" ||
    Buffer.byteLength(ca) === 0 ||
    Buffer.byteLength(ca) > MAX_CA_BYTES ||
    ca.includes("PRIVATE KEY") ||
    !ca.includes("-----BEGIN CERTIFICATE-----") ||
    typeof config.rollbackDirectory !== "string" ||
    !config.rollbackDirectory ||
    !Number.isSafeInteger(config.maxStatusAgeMs) ||
    config.maxStatusAgeMs <= 0 ||
    config.maxStatusAgeMs > 31 * 24 * 3_600_000 ||
    (config.maxConcurrent !== undefined &&
      (!Number.isSafeInteger(config.maxConcurrent) ||
        config.maxConcurrent < 1 ||
        config.maxConcurrent > 32))
  )
    throw new Error("VERIFIER_POLICY_INVALID");
  boundedTimeout(config.dnsTimeoutMs, 3000);
  boundedTimeout(config.connectTimeoutMs, 3000);
  boundedTimeout(config.responseTimeoutMs, 5000);

  const origins = new Set<string>();
  for (const origin of config.allowedOrigins) {
    const canonical = canonicalOrigin(origin);
    if (!canonical || origins.has(canonical))
      throw new Error("VERIFIER_ORIGIN_POLICY_INVALID");
    origins.add(canonical);
  }

  const issuers = new Set<string>();
  for (const entry of config.issuers) {
    if (
      entry === null ||
      typeof entry !== "object" ||
      Array.isArray(entry) ||
      Object.keys(entry).some(
        (key) => !["issuer", "historyPath", "allowedUrls"].includes(key),
      ) ||
      !canonicalHttpsUrl(entry.issuer) ||
      typeof entry.historyPath !== "string" ||
      !entry.historyPath ||
      issuers.has(entry.issuer) ||
      !Array.isArray(entry.allowedUrls) ||
      entry.allowedUrls.length === 0 ||
      entry.allowedUrls.length > MAX_URLS_PER_ISSUER
    )
      throw new Error("VERIFIER_ISSUER_POLICY_INVALID");
    issuers.add(entry.issuer);
    const urls = new Set<string>();
    for (const value of entry.allowedUrls) {
      const url = canonicalHttpsUrl(value);
      if (!url || !origins.has(url.origin) || urls.has(value))
        throw new Error("VERIFIER_URL_POLICY_INVALID");
      urls.add(value);
    }
    if (!urls.has(entry.issuer))
      throw new Error("VERIFIER_ISSUER_NOT_ALLOWLISTED");
  }

  // Every PEM block must parse as an X.509 CA certificate; the bundle replaces system roots.
  const blocks =
    ca.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ??
    [];
  if (blocks.length === 0 || blocks.length > 16)
    throw new Error("VERIFIER_CA_INVALID");
  try {
    for (const block of blocks)
      if (!new X509Certificate(block).ca) throw new Error("not a CA");
    createSecureContext({ ca });
  } catch {
    throw new Error("VERIFIER_CA_INVALID");
  }
  return Object.freeze(structuredClone(config));
}

/** Rollback observations are isolated per (tenant, policy). */
export function rollbackStoreFileName(
  tenantId: string,
  policyId: string,
): string {
  return `rollback-${createHash("sha256").update(`${tenantId}\0${policyId}`).digest("hex")}.sqlite`;
}

function hasActiveKey(history: KeyHistory): boolean {
  return history
    .listKeys()
    .some((key) => history.getKey(key.id)?.state === "active");
}

export const PINNED_CONTEXTS: ReadonlyMap<string, unknown> = (() => {
  const pinned = new Map<string, unknown>([
    ["urn:volunteer-protocol:v0.1:context", contributionContext],
    [
      "https://www.w3.org/ns/credentials/v2",
      credentialContexts.get("https://www.w3.org/ns/credentials/v2"),
    ],
    ["https://www.w3.org/ns/did/v1", didContext],
    [
      "https://w3id.org/security/multikey/v1",
      multikeyContexts.get("https://w3id.org/security/multikey/v1"),
    ],
  ]);
  for (const value of pinned.values())
    if (value === undefined) throw new Error("VERIFIER_CONTEXT_UNAVAILABLE");
  return pinned;
})();

/**
 * Independent online verifier for one tenant policy. Holds only public key histories and
 * rollback observations; it has no access to issuer signing keys, issuance or publisher stores.
 */
export class VerifierRuntime implements VerifierRuntimePort {
  readonly tenantId: string;
  readonly policyId: string;
  private readonly config: VerifierRuntimeConfig;
  private readonly histories = new Map<string, KeyHistory>();
  private rollbackStore: StatusStore | null = null;
  private ready = false;
  private closed = false;
  private active = 0;

  constructor(config: VerifierRuntimeConfig) {
    this.config = validateVerifierPolicy(config);
    this.tenantId = this.config.tenantId;
    this.policyId = this.config.policyId;
  }

  async init(): Promise<void> {
    if (this.closed) throw new Error("VERIFIER_RUNTIME_CLOSED");
    if (this.ready) return;
    try {
      for (const entry of this.config.issuers) {
        const historyPath = resolve(entry.historyPath);
        let metadata;
        try {
          metadata = await stat(historyPath);
        } catch {
          throw new Error("VERIFIER_HISTORY_MISSING");
        }
        if (!metadata.isFile()) throw new Error("VERIFIER_HISTORY_MISSING");
        const history = createKeyHistory({
          path: historyPath,
          tenantId: this.tenantId,
          issuer: entry.issuer,
          // The verifier never mutates trust state.
          authorize: () => false,
        });
        this.histories.set(entry.issuer, history);
        if (!hasActiveKey(history))
          throw new Error("VERIFIER_TRUST_HISTORY_EMPTY");
      }
      const directory = resolve(this.config.rollbackDirectory);
      await mkdir(directory, { recursive: true, mode: 0o700 });
      this.rollbackStore = createSqliteStatusStore(
        join(directory, rollbackStoreFileName(this.tenantId, this.policyId)),
      );
      this.ready = true;
    } catch (error) {
      this.closeHandles();
      const code = error instanceof Error ? error.message.split(":")[0] : "";
      throw new Error(
        code && /^VERIFIER_[A-Z_]+$/.test(code)
          ? code
          : "VERIFIER_RUNTIME_INIT_FAILED",
      );
    }
  }

  isReady(): boolean {
    if (!this.ready || this.closed || !this.rollbackStore) return false;
    try {
      for (const history of this.histories.values())
        if (!hasActiveKey(history)) return false;
      this.rollbackStore.hasObserved(
        "urn:tiwizi:readiness-probe",
        "0".repeat(64),
      );
      return true;
    } catch {
      return false;
    }
  }

  async verify(
    credential: unknown,
    signal?: AbortSignal,
  ): Promise<VerificationOutcome> {
    if (!this.isReady()) throw new Error("VERIFIER_NOT_READY");
    if (this.active >= (this.config.maxConcurrent ?? 4))
      throw new Error("VERIFIER_BUSY");
    if (signal?.aborted) throw new Error("REQUEST_CANCELLED");
    this.active++;
    try {
      const checkedAt = new Date();
      const base = {
        presenterIdentity: "not_checked" as const,
        claimAccuracy: "not_checked" as const,
        policyId: this.policyId,
        checkedAt: checkedAt.toISOString(),
      };
      if (!isRecord(credential)) {
        return {
          proof: "not_checked",
          issuerAuthorization: "not_checked",
          status: "unknown",
          issuerTrust: "untrusted",
          ...base,
          issues: toIssues(["CREDENTIAL_NOT_OBJECT"]),
        };
      }
      const entry =
        typeof credential.issuer === "string"
          ? this.config.issuers.find(
              (candidate) => candidate.issuer === credential.issuer,
            )
          : undefined;
      if (!entry) {
        // Reachability never establishes trust; nothing is retrieved for an untrusted issuer.
        return {
          proof: "not_checked",
          issuerAuthorization: "not_checked",
          status: "unknown",
          issuerTrust: "untrusted",
          ...base,
          issues: toIssues(["ISSUER_NOT_TRUSTED"]),
        };
      }
      const history = this.histories.get(entry.issuer);
      const rollbackStore = this.rollbackStore;
      if (!history || !rollbackStore)
        throw new Error("VERIFIER_DEPENDENCY_UNAVAILABLE");

      const resolver = await createHttpsResolver({
        enabled: true,
        // Scoped to the matched issuer: a credential cannot steer requests to another issuer's URLs.
        allowedUrls: [...entry.allowedUrls],
        allowedOrigins: [
          ...new Set(entry.allowedUrls.map((value) => new URL(value).origin)),
        ],
        pinnedDocuments: new Map(PINNED_CONTEXTS),
        maxDocuments: 64,
        maxBytes: 1_500_000,
        // The resolver is created per verification, so this cache never outlives one request.
        maxCacheEntries: 16,
        maxConcurrent: 4,
        dnsMs: boundedTimeout(this.config.dnsTimeoutMs, 3000),
        connectMs: boundedTimeout(this.config.connectTimeoutMs, 3000),
        responseMs: boundedTimeout(this.config.responseTimeoutMs, 5000),
        ca: this.config.trustedCertificateAuthorities,
        ...(signal ? { signal } : {}),
      });
      const { result, statusResolution, statusResolutionReason } =
        await verifyCredentialOnline({
          credential,
          resolver,
          schema: schemaResource,
          keyHistory: history,
          tenantId: this.tenantId,
          rollbackStore,
          maxStatusAgeMs: this.config.maxStatusAgeMs,
          now: checkedAt,
        });
      if (signal?.aborted) throw new Error("REQUEST_CANCELLED");
      const raw: unknown[] = [...(result.issues as unknown[])];
      if (statusResolution === "failed")
        raw.unshift(
          "STATUS_RESOLUTION_FAILED",
          statusResolutionReason ?? "RESOLUTION_FAILED",
        );
      return {
        proof: result.proof as ProofOutcome,
        issuerAuthorization: result.issuerAuthorization as ProofOutcome,
        status: result.status as StatusOutcome,
        issuerTrust: "trusted",
        ...base,
        issues: toIssues(raw),
      };
    } finally {
      this.active--;
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.closeHandles();
  }

  private closeHandles(): void {
    this.ready = false;
    for (const history of this.histories.values()) {
      try {
        history.close();
      } catch {
        // Closing is best effort; the handle is discarded either way.
      }
    }
    this.histories.clear();
    try {
      this.rollbackStore?.close();
    } catch {
      // Best effort.
    }
    this.rollbackStore = null;
  }
}
