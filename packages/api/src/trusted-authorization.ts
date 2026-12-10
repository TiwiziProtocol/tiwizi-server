/**
 * Trusted, operator-controlled authorization decisions for issuance and lifecycle changes.
 *
 * Callers never supply approval decisions. The reference adapter reads an operator-managed
 * registry file (a synthetic stand-in for a volunteer-management system of record) on every
 * decision, so withdrawn approvals take effect immediately. There is no authorize-all mode:
 * a missing, unreadable, malformed, writable-by-others or mismatched registry denies everything
 * and reports not ready.
 */
import { createHash } from "node:crypto";
import { closeSync, fstatSync, openSync, readSync, constants } from "node:fs";
import type { Contribution } from "@volunteer-protocol/sdk";
import type { Principal } from "./principal.js";
import type { TrustedContributionApproval } from "./credentials.js";

export const REVOCATION_REASONS = [
  "issued_in_error",
  "contribution_withdrawn",
  "subject_request",
  "superseded",
] as const;
export type RevocationReason = (typeof REVOCATION_REASONS)[number];

export interface TrustedLifecycleAuthorization {
  /** True only when the trusted source of record is currently available. */
  isReady?(): boolean;
  authorizeRevocation(input: {
    principal: Principal;
    tenantId: string;
    issuerId: string;
    credentialId: string;
    subject: string;
    reason: RevocationReason;
  }): boolean | Promise<boolean>;
  authorizeCorrection(input: {
    principal: Principal;
    tenantId: string;
    issuerId: string;
    credentialId: string;
    subject: string;
    sourceVersion: string;
  }): boolean | Promise<boolean>;
}

const MAX_REGISTRY_BYTES = 1024 * 1024;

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

/** Digest an operator uses to approve one exact contribution. */
export function contributionDigest(contribution: Contribution): string {
  return createHash("sha256").update(canonicalJson(contribution)).digest("hex");
}

interface Registry {
  contributionApprovals: {
    subject: string;
    sourceVersion: string;
    contributionSha256: string;
    principals: string[];
  }[];
  revocations: {
    credentialId: string;
    reasons: string[];
    principals: string[];
  }[];
  corrections: {
    credentialId: string;
    sourceVersion: string;
    principals: string[];
  }[];
}

function stringList(value: unknown): value is string[] {
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    value.length <= 1000 &&
    value.every((item) => typeof item === "string" && item.length > 0)
  );
}

function only(value: Record<string, unknown>, keys: string[]): boolean {
  return Object.keys(value).every((key) => keys.includes(key));
}

/** Strict parse; any deviation makes the whole registry unusable (fail closed). */
export function parseAuthorizationRegistry(
  value: unknown,
  tenantId: string,
  issuerId: string,
): Registry | null {
  if (
    !isRecord(value) ||
    !only(value, [
      "version",
      "tenantId",
      "issuerId",
      "contributionApprovals",
      "revocations",
      "corrections",
    ]) ||
    value.version !== 1 ||
    value.tenantId !== tenantId ||
    value.issuerId !== issuerId
  ) {
    return null;
  }
  const lists = ["contributionApprovals", "revocations", "corrections"];
  for (const name of lists) {
    const list = value[name] ?? [];
    if (!Array.isArray(list) || list.length > 10_000) return null;
  }
  const contributionApprovals = (value.contributionApprovals ??
    []) as unknown[];
  const revocations = (value.revocations ?? []) as unknown[];
  const corrections = (value.corrections ?? []) as unknown[];
  for (const entry of contributionApprovals) {
    if (
      !isRecord(entry) ||
      !only(entry, [
        "subject",
        "sourceVersion",
        "contributionSha256",
        "principals",
      ]) ||
      typeof entry.subject !== "string" ||
      typeof entry.sourceVersion !== "string" ||
      typeof entry.contributionSha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(entry.contributionSha256) ||
      !stringList(entry.principals)
    ) {
      return null;
    }
  }
  for (const entry of revocations) {
    if (
      !isRecord(entry) ||
      !only(entry, ["credentialId", "reasons", "principals"]) ||
      typeof entry.credentialId !== "string" ||
      !stringList(entry.reasons) ||
      entry.reasons.some(
        (reason) => !(REVOCATION_REASONS as readonly string[]).includes(reason),
      ) ||
      !stringList(entry.principals)
    ) {
      return null;
    }
  }
  for (const entry of corrections) {
    if (
      !isRecord(entry) ||
      !only(entry, ["credentialId", "sourceVersion", "principals"]) ||
      typeof entry.credentialId !== "string" ||
      typeof entry.sourceVersion !== "string" ||
      !stringList(entry.principals)
    ) {
      return null;
    }
  }
  return {
    contributionApprovals:
      contributionApprovals as Registry["contributionApprovals"],
    revocations: revocations as Registry["revocations"],
    corrections: corrections as Registry["corrections"],
  };
}

/**
 * Reference adapter backed by an operator-managed JSON registry. The path comes only from
 * trusted server configuration; request data never selects a file.
 */
export class FileTrustedAuthorization
  implements TrustedContributionApproval, TrustedLifecycleAuthorization
{
  constructor(
    private readonly path: string,
    private readonly tenantId: string,
    private readonly issuerId: string,
  ) {
    if (!path || !tenantId || !issuerId) {
      throw new Error("TRUSTED_AUTHORIZATION_CONFIGURATION_INVALID");
    }
  }

  private load(): Registry | null {
    let fd: number | undefined;
    try {
      fd = openSync(
        this.path,
        constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0),
      );
      const metadata = fstatSync(fd);
      // Registries writable by group or others could be altered by untrusted local users.
      if (
        !metadata.isFile() ||
        metadata.size > MAX_REGISTRY_BYTES ||
        (metadata.mode & 0o022) !== 0
      ) {
        return null;
      }
      const buffer = Buffer.alloc(metadata.size);
      let offset = 0;
      while (offset < buffer.length) {
        const read = readSync(
          fd,
          buffer,
          offset,
          buffer.length - offset,
          offset,
        );
        if (read === 0) break;
        offset += read;
      }
      return parseAuthorizationRegistry(
        JSON.parse(buffer.subarray(0, offset).toString("utf8")),
        this.tenantId,
        this.issuerId,
      );
    } catch {
      return null;
    } finally {
      if (fd !== undefined) closeSync(fd);
    }
  }

  private registry(): Registry {
    const registry = this.load();
    if (!registry) throw new Error("TRUSTED_AUTHORIZATION_UNAVAILABLE");
    return registry;
  }

  isReady(): boolean {
    return this.load() !== null;
  }

  private scoped(principal: Principal, tenantId: string, issuerId: string) {
    return (
      principal.tenantId === this.tenantId &&
      tenantId === this.tenantId &&
      issuerId === this.issuerId
    );
  }

  authorize(input: {
    principal: Principal;
    tenantId: string;
    issuerId: string;
    subject: string;
    sourceVersion: string;
    contribution: Contribution;
  }): boolean {
    const registry = this.registry();
    if (!this.scoped(input.principal, input.tenantId, input.issuerId))
      return false;
    const digest = contributionDigest(input.contribution);
    return registry.contributionApprovals.some(
      (entry) =>
        entry.subject === input.subject &&
        entry.sourceVersion === input.sourceVersion &&
        entry.contributionSha256 === digest &&
        entry.principals.includes(input.principal.subject),
    );
  }

  authorizeRevocation(input: {
    principal: Principal;
    tenantId: string;
    issuerId: string;
    credentialId: string;
    subject: string;
    reason: RevocationReason;
  }): boolean {
    const registry = this.registry();
    if (!this.scoped(input.principal, input.tenantId, input.issuerId))
      return false;
    return registry.revocations.some(
      (entry) =>
        entry.credentialId === input.credentialId &&
        entry.reasons.includes(input.reason) &&
        entry.principals.includes(input.principal.subject),
    );
  }

  authorizeCorrection(input: {
    principal: Principal;
    tenantId: string;
    issuerId: string;
    credentialId: string;
    subject: string;
    sourceVersion: string;
  }): boolean {
    const registry = this.registry();
    if (!this.scoped(input.principal, input.tenantId, input.issuerId))
      return false;
    return registry.corrections.some(
      (entry) =>
        entry.credentialId === input.credentialId &&
        entry.sourceVersion === input.sourceVersion &&
        entry.principals.includes(input.principal.subject),
    );
  }
}

/** Routes each decision to the adapter configured for the caller's tenant; unknown tenants are denied. */
export class TenantTrustedAuthorization
  implements TrustedContributionApproval, TrustedLifecycleAuthorization
{
  constructor(
    private readonly tenants: ReadonlyMap<string, FileTrustedAuthorization>,
  ) {
    if (tenants.size === 0)
      throw new Error("TRUSTED_AUTHORIZATION_CONFIGURATION_INVALID");
  }

  private adapter(tenantId: string): FileTrustedAuthorization | null {
    return this.tenants.get(tenantId) ?? null;
  }

  isReady(): boolean {
    for (const adapter of this.tenants.values())
      if (!adapter.isReady()) return false;
    return true;
  }

  authorize(
    input: Parameters<FileTrustedAuthorization["authorize"]>[0],
  ): boolean {
    return this.adapter(input.tenantId)?.authorize(input) ?? false;
  }

  authorizeRevocation(
    input: Parameters<FileTrustedAuthorization["authorizeRevocation"]>[0],
  ): boolean {
    return this.adapter(input.tenantId)?.authorizeRevocation(input) ?? false;
  }

  authorizeCorrection(
    input: Parameters<FileTrustedAuthorization["authorizeCorrection"]>[0],
  ): boolean {
    return this.adapter(input.tenantId)?.authorizeCorrection(input) ?? false;
  }
}
