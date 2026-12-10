/**
 * Explicit verifier onboarding: an operator adds an issuer's public verification method to a
 * verifier tenant's trusted key history. The controller document is fetched through the same
 * HTTPS resolver the verifier uses (operator allowlist, tenant CA bundle, public addresses only,
 * no redirects). Trust on first use is the operator's decision: the key fingerprint is printed and
 * `expectedPublicKeyMultibase` pins it to a value obtained out of band.
 */
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { createHttpsResolver, createKeyHistory } from "@volunteer-protocol/sdk";
import { PINNED_CONTEXTS } from "./verifier-runtime.js";
import type { ReferenceConfig } from "./reference-server.js";

export interface TrustIssuerResult {
  readonly tenantId: string;
  readonly issuer: string;
  readonly keyId: string;
  readonly publicKeyMultibase: string;
  readonly fingerprint: string;
  readonly outcome: "registered" | "already_trusted";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export async function trustReferenceIssuer(
  config: ReferenceConfig,
  tenantId: string,
  issuerId: string,
  options: { expectedPublicKeyMultibase?: string } = {},
): Promise<TrustIssuerResult> {
  const tenant = config.verifier?.tenants.find((t) => t.tenantId === tenantId);
  if (!tenant) throw new Error("VERIFIER_TENANT_NOT_CONFIGURED");
  const entry = tenant.issuers.find((i) => i.issuer === issuerId);
  if (!entry) throw new Error("ISSUER_NOT_TRUSTED_BY_POLICY");
  if (!entry.allowedUrls.includes(issuerId))
    throw new Error("ISSUER_URL_NOT_ALLOWED");
  const ca = await readFile(
    resolve(tenant.trustedCertificateAuthoritiesPath),
    "utf8",
  ).catch(() => {
    throw new Error("VERIFIER_CA_UNAVAILABLE");
  });
  const resolver = await createHttpsResolver({
    enabled: true,
    allowedUrls: [issuerId],
    allowedOrigins: [new URL(issuerId).origin],
    pinnedDocuments: new Map(PINNED_CONTEXTS),
    maxDocuments: 4,
    maxBytes: 64 * 1024,
    maxCacheEntries: 4,
    maxConcurrent: 1,
    dnsMs: 3000,
    connectMs: 3000,
    responseMs: 5000,
    ca,
  });
  let document: unknown;
  try {
    ({ document } = await resolver(issuerId));
  } catch {
    throw new Error("CONTROLLER_DOCUMENT_UNAVAILABLE");
  }
  if (
    !isRecord(document) ||
    document.id !== issuerId ||
    !Array.isArray(document.assertionMethod) ||
    document.assertionMethod.length !== 1
  )
    throw new Error("CONTROLLER_DOCUMENT_INVALID");
  const method = document.assertionMethod[0];
  if (
    !isRecord(method) ||
    method.type !== "Multikey" ||
    method.controller !== issuerId ||
    typeof method.id !== "string" ||
    !method.id.startsWith(`${issuerId}#`) ||
    typeof method.publicKeyMultibase !== "string" ||
    "secretKeyMultibase" in method
  )
    throw new Error("CONTROLLER_DOCUMENT_INVALID");
  const publicKeyMultibase = method.publicKeyMultibase;
  if (
    options.expectedPublicKeyMultibase !== undefined &&
    options.expectedPublicKeyMultibase !== publicKeyMultibase
  )
    throw new Error("TRUST_KEY_MISMATCH");
  const permit = Symbol("operator-onboarding");
  const history = createKeyHistory({
    path: resolve(entry.historyPath),
    tenantId,
    issuer: issuerId,
    authorize: (actor: unknown) => actor === permit,
  });
  let outcome: TrustIssuerResult["outcome"] = "registered";
  try {
    const existing = history.listKeys();
    const current = history.getKey(method.id);
    if (current?.state === "active") outcome = "already_trusted";
    else if (existing.some((k) => history.getKey(k.id)?.state === "active"))
      // Rotation needs an explicit, separately reviewed procedure; never replace silently.
      throw new Error("TRUST_KEY_CONFLICT");
    else {
      const operation = `onboard:${createHash("sha256").update(method.id).digest("hex")}`;
      await history.register(permit, `${operation}:register`, {
        "@context":
          method["@context"] ?? "https://w3id.org/security/multikey/v1",
        id: method.id,
        type: "Multikey",
        controller: issuerId,
        publicKeyMultibase,
      } as never);
      history.activate(permit, `${operation}:activate`, method.id);
    }
  } finally {
    history.close();
  }
  return {
    tenantId,
    issuer: issuerId,
    keyId: method.id,
    publicKeyMultibase,
    fingerprint: createHash("sha256").update(publicKeyMultibase).digest("hex"),
    outcome,
  };
}
