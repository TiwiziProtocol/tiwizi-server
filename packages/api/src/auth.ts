import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { isValidPermission, type Permission } from "./principal.js";

export interface ApiKeyRecord {
  readonly id: string;
  readonly hash: Buffer;
  readonly tenantId: string;
  readonly principalId: string;
  readonly permissions: readonly Permission[];
  readonly allowedIssuers?: readonly string[];
  readonly expiresAt: number | null;
  readonly revoked: boolean;
  readonly createdAt: number;
}

export interface ApiKeyCreateInput {
  readonly tenantId: string;
  readonly principalId: string;
  readonly permissions: readonly Permission[];
  readonly allowedIssuers?: readonly string[];
  readonly expiresAt?: number | null;
}

export interface GeneratedApiKey {
  readonly plaintext: string;
  readonly record: ApiKeyRecord;
}

export function hashApiKey(plaintext: string): Buffer {
  return createHash("sha256").update(plaintext, "utf8").digest();
}

export function safeEqual(a: Buffer, b: Buffer): boolean {
  if (a.length !== b.length) {
    const dummy = Buffer.alloc(Math.max(a.length, b.length));
    try {
      timingSafeEqual(dummy, dummy);
    } catch {
      // ignore
    }
    return false;
  }
  return timingSafeEqual(a, b);
}

export function generateApiKey(input: ApiKeyCreateInput): GeneratedApiKey {
  for (const p of input.permissions) {
    if (!isValidPermission(p)) throw new Error(`Invalid permission: ${p}`);
  }
  if (input.allowedIssuers) {
    for (const iss of input.allowedIssuers) {
      if (typeof iss !== "string" || !iss.startsWith("https://"))
        throw new Error(`Invalid issuer: ${iss}`);
    }
  }
  const plaintext = randomBytes(32).toString("base64url");
  const hash = hashApiKey(plaintext);
  const record: ApiKeyRecord = {
    id: randomBytes(8).toString("hex"),
    hash,
    tenantId: input.tenantId,
    principalId: input.principalId,
    permissions: [...input.permissions],
    allowedIssuers: input.allowedIssuers
      ? [...input.allowedIssuers]
      : undefined,
    expiresAt: input.expiresAt ?? null,
    revoked: false,
    createdAt: Date.now(),
  };
  return { plaintext, record };
}

export class InMemoryApiKeyStore {
  private readonly records: ApiKeyRecord[] = [];

  add(record: ApiKeyRecord): void {
    for (const p of record.permissions) {
      if (!isValidPermission(p as string))
        throw new Error(`Invalid permission in record: ${p}`);
    }
    this.records.push(record);
  }

  addGenerated(input: ApiKeyCreateInput): GeneratedApiKey {
    const gen = generateApiKey(input);
    this.add(gen.record);
    return gen;
  }

  revoke(id: string): boolean {
    const idx = this.records.findIndex((r) => r.id === id);
    if (idx === -1) return false;
    const rec = this.records[idx] as ApiKeyRecord;
    const updated: ApiKeyRecord = {
      id: rec.id,
      hash: rec.hash,
      tenantId: rec.tenantId,
      principalId: rec.principalId,
      permissions: rec.permissions,
      allowedIssuers: rec.allowedIssuers,
      expiresAt: rec.expiresAt,
      revoked: true,
      createdAt: rec.createdAt,
    };
    this.records[idx] = updated;
    return true;
  }

  expire(id: string, expiresAt: number): boolean {
    const idx = this.records.findIndex((r) => r.id === id);
    if (idx === -1) return false;
    const rec = this.records[idx] as ApiKeyRecord;
    const updated: ApiKeyRecord = {
      id: rec.id,
      hash: rec.hash,
      tenantId: rec.tenantId,
      principalId: rec.principalId,
      permissions: rec.permissions,
      allowedIssuers: rec.allowedIssuers,
      expiresAt,
      revoked: rec.revoked,
      createdAt: rec.createdAt,
    };
    this.records[idx] = updated;
    return true;
  }

  verify(candidate: string): ApiKeyRecord | null {
    const candidateHash = hashApiKey(candidate);
    let matched: ApiKeyRecord | null = null;
    for (const rec of this.records) {
      if (safeEqual(rec.hash, candidateHash)) {
        matched = rec;
        break;
      }
    }
    if (!matched) return null;
    if (matched.revoked) return null;
    if (matched.expiresAt !== null && Date.now() > matched.expiresAt)
      return null;
    return matched;
  }

  count(): number {
    return this.records.length;
  }
}
