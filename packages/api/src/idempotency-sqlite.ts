import { chmodSync, existsSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import type { DurableIdempotencyStore, IdempotencyScope } from "./index.js";

export interface IdempotencyScopeWithIssuer extends IdempotencyScope {
  issuer: string;
  /** Lifecycle operations bind the target credential; a replay naming another target conflicts. */
  targetId?: string;
}

export type LifecycleAction = "revoke" | "correct";
export type LifecyclePhase =
  | "authorized"
  | "revocation_requested"
  | "replacement_reserved"
  | "completed";

/** Durable record of one authorized lifecycle decision and its progress. */
export interface LifecycleOperation {
  tenantId: string;
  issuer: string;
  targetId: string;
  action: LifecycleAction;
  principalId: string;
  idempotencyKey: string;
  requestDigest: string;
  /** The validated, server-built SDK request used to drive (and recover) the operation. */
  request: unknown;
  reason: string | null;
  replacementId: string | null;
  phase: LifecyclePhase;
  statusListDigest: string | null;
  createdAt: number;
  updatedAt: number;
}

const LIFECYCLE_PHASES: readonly LifecyclePhase[] = [
  "authorized",
  "revocation_requested",
  "replacement_reserved",
  "completed",
];

export interface IdempotencyOwner {
  ownerId: string;
  recovered: boolean;
  credentialId: string | null;
}

export interface CompletedIdempotency {
  state: "complete";
  status: number;
  response: unknown;
  headers: { location: string | null; cacheControl: string };
}

function validateKey(key: string): void {
  if (typeof key !== "string" || key.length < 1 || key.length > 128) {
    throw new Error("IDEMPOTENCY_KEY_INVALID: length must be 1-128");
  }
  if (!/^[A-Za-z0-9_-]+$/.test(key)) {
    throw new Error("IDEMPOTENCY_KEY_INVALID: invalid characters");
  }
}

function validateOwner(ownerId: string): void {
  if (
    typeof ownerId !== "string" ||
    ownerId.length < 1 ||
    ownerId.length > 128
  ) {
    throw new Error("IDEMPOTENCY_OWNER_INVALID");
  }
}

export class SqliteIdempotencyStore implements DurableIdempotencyStore {
  private readonly db: DatabaseSync;
  private readonly leaseMs: number;
  private closed = false;

  constructor(path: string, options: { leaseMs?: number } = {}) {
    this.leaseMs = options.leaseMs ?? 30_000;
    if (!Number.isSafeInteger(this.leaseMs) || this.leaseMs < 1_000) {
      throw new Error("IDEMPOTENCY_LEASE_INVALID");
    }

    this.db = new DatabaseSync(path);
    try {
      this.initialize();
      // The database holds lifecycle request bodies (subject, contribution) and stored responses: owner-only,
      // whatever the process umask is (only the CLI entry point sets umask 077). SQLite creates -wal/-shm lazily.
      for (const suffix of ["", "-wal", "-shm"])
        if (existsSync(path + suffix)) chmodSync(path + suffix, 0o600);
    } catch (error) {
      try {
        this.db.close();
      } catch (closeError) {
        throw new AggregateError(
          [error, closeError],
          "Idempotency database initialization and close both failed",
        );
      }
      throw error;
    }
  }

  private initialize(): void {
    this.db.exec(`
      PRAGMA journal_mode=WAL;
      PRAGMA foreign_keys=ON;
      PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS idempotency (
        tenant TEXT NOT NULL,
        principal TEXT NOT NULL,
        action TEXT NOT NULL,
        issuer TEXT NOT NULL,
        key TEXT NOT NULL,
        request_digest TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('reserved','in_progress','complete')),
        status INTEGER,
        response TEXT,
        credential_id TEXT,
        location TEXT,
        created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
        PRIMARY KEY (tenant, principal, action, issuer, key)
      );
    `);
    this.addColumn("owner_id", "TEXT");
    this.addColumn("lease_until", "INTEGER NOT NULL DEFAULT 0");
    this.addColumn("sdk_credential_id", "TEXT");
    this.addColumn("response_headers", "TEXT");
    this.addColumn("target_id", "TEXT");
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS lifecycle_operations (
        tenant TEXT NOT NULL,
        issuer TEXT NOT NULL,
        target_id TEXT NOT NULL,
        action TEXT NOT NULL CHECK(action IN ('revoke','correct')),
        principal TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        request_digest TEXT NOT NULL,
        request_json TEXT NOT NULL,
        reason TEXT,
        replacement_id TEXT,
        phase TEXT NOT NULL CHECK(phase IN ('authorized','revocation_requested','replacement_reserved','completed')),
        status_list_digest TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (tenant, issuer, target_id)
      );
      CREATE UNIQUE INDEX IF NOT EXISTS lifecycle_replacement
        ON lifecycle_operations(tenant, issuer, replacement_id)
        WHERE replacement_id IS NOT NULL;
    `);
    this.migrateCompletedRows();
    this.validateSchema();
  }

  get heartbeatIntervalMs(): number {
    return Math.max(250, Math.floor(this.leaseMs / 3));
  }

  private addColumn(name: string, declaration: string): void {
    const columns = this.db.prepare("PRAGMA table_info(idempotency)").all() as {
      name: string;
    }[];
    if (!columns.some((column) => column.name === name)) {
      this.db.exec(`ALTER TABLE idempotency ADD COLUMN ${name} ${declaration}`);
    }
  }

  private migrateCompletedRows(): void {
    const rows = this.db
      .prepare(
        "SELECT tenant, principal, action, issuer, key, response, status FROM idempotency WHERE state='complete' AND response_headers IS NULL",
      )
      .all() as {
      tenant: string;
      principal: string;
      action: string;
      issuer: string;
      key: string;
      response: string | null;
      status: number | null;
    }[];
    const migrated = rows.map((row) => {
      if (
        row.response === null ||
        !Number.isSafeInteger(row.status) ||
        row.status === null
      ) {
        throw new Error("IDEMPOTENCY_COMPLETION_CORRUPT");
      }
      const response = JSON.parse(row.response) as unknown;
      const credentialId =
        response !== null &&
        typeof response === "object" &&
        "credentialId" in response &&
        typeof response.credentialId === "string"
          ? response.credentialId
          : null;
      const location =
        credentialId === null
          ? null
          : `/v1/credentials/${encodeURIComponent(credentialId)}`;
      return {
        ...row,
        location,
        headers: JSON.stringify({ location, cacheControl: "no-store" }),
      };
    });
    const update = this.db.prepare(
      "UPDATE idempotency SET response_headers=?, location=? WHERE tenant=? AND principal=? AND action=? AND issuer=? AND key=? AND state='complete' AND response_headers IS NULL",
    );
    if (migrated.length === 0) return;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      for (const row of migrated) {
        update.run(
          row.headers,
          row.location,
          row.tenant,
          row.principal,
          row.action,
          row.issuer,
          row.key,
        );
      }
      this.db.exec("COMMIT");
    } catch (error) {
      try {
        this.db.exec("ROLLBACK");
      } catch (rollbackError) {
        throw new AggregateError(
          [error, rollbackError],
          "Idempotency migration commit and rollback both failed",
        );
      }
      throw error;
    }
  }

  private validateSchema(): void {
    const columns = this.db.prepare("PRAGMA table_info(idempotency)").all() as {
      name: string;
      pk: number;
    }[];
    const primaryKey = columns
      .filter((column) => column.pk > 0)
      .sort((left, right) => left.pk - right.pk)
      .map((column) => column.name);
    const expectedPrimaryKey = [
      "tenant",
      "principal",
      "action",
      "issuer",
      "key",
    ];
    if (
      expectedPrimaryKey.some((name, index) => primaryKey[index] !== name) ||
      primaryKey.length !== expectedPrimaryKey.length
    ) {
      throw new Error("IDEMPOTENCY_SCHEMA_INCONSISTENT");
    }
    const result = this.db.prepare("PRAGMA integrity_check").get() as
      | { integrity_check: string }
      | undefined;
    if (result?.integrity_check !== "ok") {
      throw new Error("IDEMPOTENCY_DATABASE_CORRUPT");
    }
  }

  private assertOpen(): void {
    if (this.closed) throw new Error("IDEMPOTENCY_STORE_CLOSED");
  }

  isReady(): boolean {
    if (this.closed) return false;
    this.db.prepare("SELECT 1").get();
    return true;
  }

  async reserve(
    scope: IdempotencyScopeWithIssuer,
    ownerId: string,
    now = Date.now(),
  ): Promise<
    | ({ state: "reserved" } & IdempotencyOwner)
    | { state: "in_progress"; retryAfterMs: number }
    | { state: "conflict" }
    | CompletedIdempotency
  > {
    this.assertOpen();
    validateKey(scope.key);
    validateOwner(ownerId);
    if (!Number.isSafeInteger(now) || now < 0) {
      throw new Error("IDEMPOTENCY_CLOCK_INVALID");
    }
    const expires = now + this.leaseMs;
    if (!Number.isSafeInteger(expires)) {
      throw new Error("IDEMPOTENCY_LEASE_INVALID");
    }

    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare(
          "SELECT request_digest, state, status, response, response_headers, owner_id, lease_until, sdk_credential_id, target_id FROM idempotency WHERE tenant=? AND principal=? AND action=? AND issuer=? AND key=?",
        )
        .get(
          scope.tenantId,
          scope.principalId,
          scope.action,
          scope.issuer,
          scope.key,
        ) as
        | {
            request_digest: string;
            state: string;
            status: number | null;
            response: string | null;
            response_headers: string | null;
            owner_id: string | null;
            lease_until: number;
            sdk_credential_id: string | null;
            target_id: string | null;
          }
        | undefined;

      if (!row) {
        this.db
          .prepare(
            "INSERT INTO idempotency (tenant, principal, action, issuer, key, request_digest, state, owner_id, lease_until, target_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
          )
          .run(
            scope.tenantId,
            scope.principalId,
            scope.action,
            scope.issuer,
            scope.key,
            scope.requestDigest,
            "in_progress",
            ownerId,
            expires,
            scope.targetId ?? null,
          );
        this.db.exec("COMMIT");
        return {
          state: "reserved",
          ownerId,
          recovered: false,
          credentialId: null,
        };
      }

      if (
        row.request_digest !== scope.requestDigest ||
        (row.target_id ?? null) !== (scope.targetId ?? null)
      ) {
        this.db.exec("ROLLBACK");
        return { state: "conflict" };
      }

      if (row.state === "complete") {
        if (
          !Number.isSafeInteger(row.status) ||
          row.status === null ||
          typeof row.response !== "string" ||
          typeof row.response_headers !== "string"
        ) {
          throw new Error("IDEMPOTENCY_COMPLETION_CORRUPT");
        }
        const headers = JSON.parse(row.response_headers) as {
          location: string | null;
          cacheControl: string;
        };
        if (
          (headers.location !== null && typeof headers.location !== "string") ||
          headers.cacheControl !== "no-store"
        ) {
          throw new Error("IDEMPOTENCY_HEADERS_CORRUPT");
        }
        this.db.exec("COMMIT");
        return {
          state: "complete",
          status: row.status,
          response: JSON.parse(row.response) as unknown,
          headers,
        };
      }

      if (row.state !== "reserved" && row.state !== "in_progress") {
        throw new Error("IDEMPOTENCY_STATE_CORRUPT");
      }

      if (row.owner_id !== null && row.lease_until > now) {
        this.db.exec("COMMIT");
        return {
          state: "in_progress",
          retryAfterMs: row.lease_until - now,
        };
      }

      const claimed = this.db
        .prepare(
          "UPDATE idempotency SET state='in_progress', owner_id=?, lease_until=? WHERE tenant=? AND principal=? AND action=? AND issuer=? AND key=? AND request_digest=? AND (owner_id IS NULL OR lease_until<=?)",
        )
        .run(
          ownerId,
          expires,
          scope.tenantId,
          scope.principalId,
          scope.action,
          scope.issuer,
          scope.key,
          scope.requestDigest,
          now,
        );
      if (claimed.changes !== 1) {
        throw new Error("IDEMPOTENCY_OWNERSHIP_RACE");
      }
      this.db.exec("COMMIT");
      return {
        state: "reserved",
        ownerId,
        recovered: true,
        credentialId: row.sdk_credential_id,
      };
    } catch (error) {
      try {
        this.db.exec("ROLLBACK");
      } catch (rollbackError) {
        throw new AggregateError(
          [error, rollbackError],
          "Idempotency reservation failed and rollback also failed",
        );
      }
      throw error;
    }
  }

  async reserveLegacy(
    scope: IdempotencyScope,
    ownerId: string,
  ): Promise<
    | ({ state: "reserved" } & IdempotencyOwner)
    | { state: "in_progress"; retryAfterMs: number }
    | { state: "conflict" }
    | CompletedIdempotency
  > {
    return this.reserve({ ...scope, issuer: "default" }, ownerId);
  }

  async associateReservation(
    scope: IdempotencyScopeWithIssuer,
    ownerId: string,
    credentialId: string,
  ): Promise<void> {
    this.assertOpen();
    validateKey(scope.key);
    validateOwner(ownerId);
    if (typeof credentialId !== "string" || credentialId.length === 0) {
      throw new Error("IDEMPOTENCY_RESERVATION_INVALID");
    }
    const result = this.db
      .prepare(
        "UPDATE idempotency SET sdk_credential_id=? WHERE tenant=? AND principal=? AND action=? AND issuer=? AND key=? AND request_digest=? AND state='in_progress' AND owner_id=? AND (sdk_credential_id IS NULL OR sdk_credential_id=?)",
      )
      .run(
        credentialId,
        scope.tenantId,
        scope.principalId,
        scope.action,
        scope.issuer,
        scope.key,
        scope.requestDigest,
        ownerId,
        credentialId,
      );
    if (result.changes !== 1) {
      throw new Error("IDEMPOTENCY_RESERVATION_CONFLICT");
    }
  }

  async heartbeat(
    scope: IdempotencyScopeWithIssuer,
    ownerId: string,
    now = Date.now(),
  ): Promise<void> {
    this.assertOpen();
    const leaseUntil = now + this.leaseMs;
    if (!Number.isSafeInteger(leaseUntil)) {
      throw new Error("IDEMPOTENCY_LEASE_INVALID");
    }
    const result = this.db
      .prepare(
        "UPDATE idempotency SET lease_until=? WHERE tenant=? AND principal=? AND action=? AND issuer=? AND key=? AND request_digest=? AND state='in_progress' AND owner_id=?",
      )
      .run(
        leaseUntil,
        scope.tenantId,
        scope.principalId,
        scope.action,
        scope.issuer,
        scope.key,
        scope.requestDigest,
        ownerId,
      );
    if (result.changes !== 1) {
      throw new Error("IDEMPOTENCY_OWNERSHIP_LOST");
    }
  }

  async release(
    scope: IdempotencyScopeWithIssuer,
    ownerId: string,
  ): Promise<void> {
    this.assertOpen();
    this.db
      .prepare(
        "UPDATE idempotency SET owner_id=NULL, lease_until=0 WHERE tenant=? AND principal=? AND action=? AND issuer=? AND key=? AND request_digest=? AND state='in_progress' AND owner_id=?",
      )
      .run(
        scope.tenantId,
        scope.principalId,
        scope.action,
        scope.issuer,
        scope.key,
        scope.requestDigest,
        ownerId,
      );
  }

  async complete(
    scope: IdempotencyScopeWithIssuer,
    status: number,
    response: unknown,
    ownerId: string,
    options: { location?: string | null } = {},
  ): Promise<void> {
    this.assertOpen();
    validateKey(scope.key);
    validateOwner(ownerId);
    if (!Number.isSafeInteger(status) || status < 200 || status > 599) {
      throw new Error("IDEMPOTENCY_STATUS_INVALID");
    }
    const responseText = JSON.stringify(response);
    if (responseText === undefined) {
      throw new Error("IDEMPOTENCY_RESPONSE_INVALID");
    }
    const record = response as { credentialId?: unknown };
    const credentialId =
      response !== null &&
      typeof response === "object" &&
      typeof record.credentialId === "string"
        ? record.credentialId
        : null;
    const location =
      options.location !== undefined
        ? options.location
        : credentialId === null
          ? null
          : `/v1/credentials/${encodeURIComponent(credentialId)}`;
    const responseHeaders = JSON.stringify({
      location,
      cacheControl: "no-store",
    });
    const updated = this.db
      .prepare(
        "UPDATE idempotency SET state='complete', status=?, response=?, credential_id=?, location=?, response_headers=?, owner_id=NULL, lease_until=0 WHERE tenant=? AND principal=? AND action=? AND issuer=? AND key=? AND request_digest=? AND state='in_progress' AND owner_id=?",
      )
      .run(
        status,
        responseText,
        credentialId,
        location,
        responseHeaders,
        scope.tenantId,
        scope.principalId,
        scope.action,
        scope.issuer,
        scope.key,
        scope.requestDigest,
        ownerId,
      );
    if (updated.changes !== 1) {
      throw new Error(
        "IDEMPOTENCY_COMPLETE_CONFLICT: digest or ownership mismatch",
      );
    }
  }

  private lifecycleFromRow(row: Record<string, unknown>): LifecycleOperation {
    const phase = row.phase as LifecyclePhase;
    if (
      !LIFECYCLE_PHASES.includes(phase) ||
      (row.action !== "revoke" && row.action !== "correct") ||
      typeof row.request_json !== "string"
    ) {
      throw new Error("LIFECYCLE_STATE_CORRUPT");
    }
    return {
      tenantId: String(row.tenant),
      issuer: String(row.issuer),
      targetId: String(row.target_id),
      action: row.action,
      principalId: String(row.principal),
      idempotencyKey: String(row.idempotency_key),
      requestDigest: String(row.request_digest),
      request: JSON.parse(row.request_json) as unknown,
      reason: typeof row.reason === "string" ? row.reason : null,
      replacementId:
        typeof row.replacement_id === "string" ? row.replacement_id : null,
      phase,
      statusListDigest:
        typeof row.status_list_digest === "string"
          ? row.status_list_digest
          : null,
      createdAt: Number(row.created_at),
      updatedAt: Number(row.updated_at),
    };
  }

  /**
   * Atomically records one authorized lifecycle decision per target credential.
   * A second, different operation on the same target is a conflict until the first completes.
   */
  beginLifecycle(
    operation: Omit<
      LifecycleOperation,
      "replacementId" | "phase" | "statusListDigest" | "createdAt" | "updatedAt"
    >,
    now = Date.now(),
  ):
    | { state: "created" | "existing"; operation: LifecycleOperation }
    | { state: "completed_other"; operation: LifecycleOperation }
    | { state: "conflict"; operation: LifecycleOperation } {
    this.assertOpen();
    validateKey(operation.idempotencyKey);
    const requestJson = JSON.stringify(operation.request);
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const existing = this.db
        .prepare(
          "SELECT * FROM lifecycle_operations WHERE tenant=? AND issuer=? AND target_id=?",
        )
        .get(operation.tenantId, operation.issuer, operation.targetId) as
        | Record<string, unknown>
        | undefined;
      if (existing) {
        const current = this.lifecycleFromRow(existing);
        this.db.exec("COMMIT");
        if (
          current.action === operation.action &&
          current.principalId === operation.principalId &&
          current.idempotencyKey === operation.idempotencyKey &&
          current.requestDigest === operation.requestDigest
        ) {
          return { state: "existing", operation: current };
        }
        return current.phase === "completed"
          ? { state: "completed_other", operation: current }
          : { state: "conflict", operation: current };
      }
      this.db
        .prepare(
          "INSERT INTO lifecycle_operations (tenant, issuer, target_id, action, principal, idempotency_key, request_digest, request_json, reason, phase, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,'authorized',?,?)",
        )
        .run(
          operation.tenantId,
          operation.issuer,
          operation.targetId,
          operation.action,
          operation.principalId,
          operation.idempotencyKey,
          operation.requestDigest,
          requestJson,
          operation.reason,
          now,
          now,
        );
      const created = this.db
        .prepare(
          "SELECT * FROM lifecycle_operations WHERE tenant=? AND issuer=? AND target_id=?",
        )
        .get(operation.tenantId, operation.issuer, operation.targetId) as
        | Record<string, unknown>
        | undefined;
      if (!created) throw new Error("LIFECYCLE_STATE_CORRUPT");
      this.db.exec("COMMIT");
      return { state: "created", operation: this.lifecycleFromRow(created) };
    } catch (error) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // The transaction may already be closed.
      }
      throw error;
    }
  }

  getLifecycle(
    tenantId: string,
    issuer: string,
    targetId: string,
  ): LifecycleOperation | null {
    this.assertOpen();
    const row = this.db
      .prepare(
        "SELECT * FROM lifecycle_operations WHERE tenant=? AND issuer=? AND target_id=?",
      )
      .get(tenantId, issuer, targetId) as Record<string, unknown> | undefined;
    return row ? this.lifecycleFromRow(row) : null;
  }

  /** Phases only move forward; a replacement association, once written, never changes. */
  advanceLifecycle(
    tenantId: string,
    issuer: string,
    targetId: string,
    phase: LifecyclePhase,
    details: { replacementId?: string; statusListDigest?: string } = {},
    now = Date.now(),
  ): LifecycleOperation {
    this.assertOpen();
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare(
          "SELECT * FROM lifecycle_operations WHERE tenant=? AND issuer=? AND target_id=?",
        )
        .get(tenantId, issuer, targetId) as Record<string, unknown> | undefined;
      if (!row) throw new Error("LIFECYCLE_NOT_FOUND");
      const current = this.lifecycleFromRow(row);
      if (
        details.replacementId !== undefined &&
        current.replacementId !== null &&
        current.replacementId !== details.replacementId
      ) {
        throw new Error("LIFECYCLE_REPLACEMENT_CONFLICT");
      }
      const order = (value: LifecyclePhase) =>
        value === "authorized" ? 0 : value === "completed" ? 2 : 1;
      const nextPhase =
        order(phase) >= order(current.phase) ? phase : current.phase;
      this.db
        .prepare(
          "UPDATE lifecycle_operations SET phase=?, replacement_id=COALESCE(replacement_id, ?), status_list_digest=COALESCE(?, status_list_digest), updated_at=? WHERE tenant=? AND issuer=? AND target_id=?",
        )
        .run(
          nextPhase,
          details.replacementId ?? null,
          details.statusListDigest ?? null,
          now,
          tenantId,
          issuer,
          targetId,
        );
      const updated = this.db
        .prepare(
          "SELECT * FROM lifecycle_operations WHERE tenant=? AND issuer=? AND target_id=?",
        )
        .get(tenantId, issuer, targetId) as Record<string, unknown>;
      this.db.exec("COMMIT");
      return this.lifecycleFromRow(updated);
    } catch (error) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // The transaction may already be closed.
      }
      throw error;
    }
  }

  /**
   * Removes a decision the SDK rejected before changing any state (for example, the credential
   * was no longer active). Only the still-'authorized' phase of the same request can be removed.
   */
  abandonLifecycle(
    tenantId: string,
    issuer: string,
    targetId: string,
    idempotencyKey: string,
  ): void {
    this.assertOpen();
    this.db
      .prepare(
        "DELETE FROM lifecycle_operations WHERE tenant=? AND issuer=? AND target_id=? AND idempotency_key=? AND phase='authorized' AND replacement_id IS NULL",
      )
      .run(tenantId, issuer, targetId, idempotencyKey);
  }

  /** Incomplete operations in the order they were authorized, for restart recovery. */
  listIncompleteLifecycle(
    tenantId: string,
    issuer: string,
  ): LifecycleOperation[] {
    this.assertOpen();
    return (
      this.db
        .prepare(
          "SELECT * FROM lifecycle_operations WHERE tenant=? AND issuer=? AND phase!='completed' ORDER BY created_at, rowid",
        )
        .all(tenantId, issuer) as Record<string, unknown>[]
    ).map((row) => this.lifecycleFromRow(row));
  }

  async getCredentialId(
    scope: IdempotencyScopeWithIssuer,
  ): Promise<string | null> {
    this.assertOpen();
    const row = this.db
      .prepare(
        "SELECT sdk_credential_id FROM idempotency WHERE tenant=? AND principal=? AND action=? AND issuer=? AND key=?",
      )
      .get(
        scope.tenantId,
        scope.principalId,
        scope.action,
        scope.issuer,
        scope.key,
      ) as { sdk_credential_id: string | null } | undefined;
    return row?.sdk_credential_id ?? null;
  }

  async close(): Promise<void> {
    if (!this.closed) {
      this.closed = true;
      this.db.close();
    }
  }
}
