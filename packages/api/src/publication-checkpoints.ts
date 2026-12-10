/**
 * Durable, append-only publication checkpoints for one issuer's signed status list.
 *
 * Every publication (provisioning, SDK lifecycle publication, operator refresh) passes through
 * `CheckpointedPublisher`, which records an intent before the compare-and-swap and marks it
 * published only after verified readback. Checkpoints form a strictly monotonic history:
 *   - a candidate older than the latest published checkpoint is rejected, even if its revocation
 *     bits are identical;
 *   - a different document with the same `validFrom` as the latest checkpoint is rejected
 *     (equivocation);
 *   - a candidate that clears any bit set in the latest checkpointed list is rejected.
 * Startup reconciliation (`reconcile`) completes an intent whose publication landed before the
 * process stopped, abandons intents that never landed, and fails closed when the published list
 * is older than, or unknown to, the checkpoint history.
 *
 * Limitation: if the publication store and this checkpoint database are rolled back together
 * (whole-storage rollback), local checks cannot detect it. Operators record checkpoints externally
 * (`tiwizi-api checkpoint`) and restore can require one (`--external-checkpoint`).
 */
import { createHash } from "node:crypto";
import { chmodSync, existsSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { decodeList } from "@digitalbazaar/vc-bitstring-status-list";

export type CheckpointSource = "provision" | "lifecycle" | "refresh";

export interface PublicationCheckpoint {
  readonly seq: number;
  readonly statusListId: string;
  readonly validFrom: string;
  readonly digest: string;
  readonly source: CheckpointSource;
  readonly completedAt: string | null;
}

export interface ExternalCheckpoint {
  readonly statusListId: string;
  readonly seq: number;
  readonly validFrom: string;
  readonly digest: string;
}

interface PublicationStoreLike {
  read(id: string): Promise<unknown>;
  compareAndSwap(
    id: string,
    expectedDigest: string | null,
    document: unknown,
  ): Promise<void>;
  close(): void;
}

interface CheckpointRow {
  seq: number;
  status_list_id: string;
  valid_from: number;
  digest: string;
  document: string;
  state: string;
  source: CheckpointSource;
  completed_at: number | null;
}

/** Digest exactly as the SDK publication store computes it. */
export function publicationDigest(document: unknown): string {
  return createHash("sha256").update(JSON.stringify(document)).digest("hex");
}

function validFromOf(document: unknown): number {
  const value =
    document !== null && typeof document === "object"
      ? (document as { validFrom?: unknown }).validFrom
      : undefined;
  const parsed = typeof value === "string" ? Date.parse(value) : NaN;
  if (!Number.isFinite(parsed)) throw new Error("STATUS_LIST_INVALID");
  return parsed;
}

async function setBits(document: unknown): Promise<number[]> {
  const encodedList = (
    document as { credentialSubject?: { encodedList?: unknown } }
  )?.credentialSubject?.encodedList;
  if (typeof encodedList !== "string") throw new Error("STATUS_LIST_INVALID");
  const list = await decodeList({ encodedList });
  const bits: number[] = [];
  const length = list.length as number;
  for (let index = 0; index < length; index += 1)
    if (list.getStatus(index)) bits.push(index);
  return bits;
}

export class PublicationCheckpointStore {
  readonly path: string;
  readonly statusListId: string;
  private readonly db: DatabaseSync;

  constructor(
    path: string,
    statusListId: string,
    options: { create: boolean },
  ) {
    if (!options.create && !existsSync(path))
      throw new Error("ISSUER_PERSISTENT_STATE_MISSING");
    this.path = path;
    this.statusListId = statusListId;
    this.db = new DatabaseSync(path);
    try {
      chmodSync(path, 0o600);
      this.db.exec(`PRAGMA busy_timeout=5000;
        CREATE TABLE IF NOT EXISTS publication_checkpoints(
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          status_list_id TEXT NOT NULL,
          valid_from INTEGER NOT NULL,
          digest TEXT NOT NULL,
          document TEXT NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('intent','published','abandoned')),
          source TEXT NOT NULL CHECK(source IN ('provision','lifecycle','refresh')),
          created_at INTEGER NOT NULL,
          completed_at INTEGER);
        CREATE UNIQUE INDEX IF NOT EXISTS publication_checkpoints_published
          ON publication_checkpoints(status_list_id, digest) WHERE state='published';
        CREATE TRIGGER IF NOT EXISTS publication_checkpoints_no_delete
          BEFORE DELETE ON publication_checkpoints
          BEGIN SELECT RAISE(ABORT, 'CHECKPOINT_IMMUTABLE'); END;
        CREATE TRIGGER IF NOT EXISTS publication_checkpoints_published_immutable
          BEFORE UPDATE ON publication_checkpoints WHEN OLD.state='published'
          BEGIN SELECT RAISE(ABORT, 'CHECKPOINT_IMMUTABLE'); END;
        CREATE TRIGGER IF NOT EXISTS publication_checkpoints_content_immutable
          BEFORE UPDATE OF status_list_id, valid_from, digest, document, source, created_at
          ON publication_checkpoints
          BEGIN SELECT RAISE(ABORT, 'CHECKPOINT_IMMUTABLE'); END;`);
      const integrity = this.db.prepare("PRAGMA quick_check").get() as {
        quick_check?: string;
      };
      if (integrity.quick_check !== "ok")
        throw new Error("PUBLICATION_CHECKPOINTS_CORRUPT");
    } catch (error) {
      this.db.close();
      if (error instanceof Error && error.message.startsWith("PUBLICATION_"))
        throw error;
      throw new Error("PUBLICATION_CHECKPOINTS_CORRUPT");
    }
  }

  close(): void {
    this.db.close();
  }

  private toCheckpoint(row: CheckpointRow): PublicationCheckpoint {
    return {
      seq: Number(row.seq),
      statusListId: row.status_list_id,
      validFrom: new Date(Number(row.valid_from)).toISOString(),
      digest: row.digest,
      source: row.source,
      completedAt:
        row.completed_at === null
          ? null
          : new Date(Number(row.completed_at)).toISOString(),
    };
  }

  private latestRow(): CheckpointRow | undefined {
    return this.db
      .prepare(
        "SELECT * FROM publication_checkpoints WHERE status_list_id=? AND state='published' ORDER BY seq DESC LIMIT 1",
      )
      .get(this.statusListId) as CheckpointRow | undefined;
  }

  latest(): PublicationCheckpoint | null {
    const row = this.latestRow();
    return row ? this.toCheckpoint(row) : null;
  }

  latestDocument(): unknown {
    const row = this.latestRow();
    return row ? JSON.parse(row.document) : null;
  }

  count(): number {
    return Number(
      (
        this.db
          .prepare(
            "SELECT COUNT(*) AS n FROM publication_checkpoints WHERE status_list_id=? AND state='published'",
          )
          .get(this.statusListId) as { n: number }
      ).n,
    );
  }

  pendingIntents(): number {
    return Number(
      (
        this.db
          .prepare(
            "SELECT COUNT(*) AS n FROM publication_checkpoints WHERE status_list_id=? AND state='intent'",
          )
          .get(this.statusListId) as { n: number }
      ).n,
    );
  }

  /** Validates monotonicity of a candidate against the latest published checkpoint. */
  async assertCandidate(document: unknown): Promise<void> {
    const latest = this.latestRow();
    if (!latest) return;
    const digest = publicationDigest(document);
    if (digest === latest.digest) return;
    const validFrom = validFromOf(document);
    if (validFrom < Number(latest.valid_from))
      throw new Error("STATUS_PUBLICATION_OLDER_THAN_CHECKPOINT");
    if (validFrom === Number(latest.valid_from))
      throw new Error("STATUS_PUBLICATION_EQUIVOCATION");
    const required = await setBits(JSON.parse(latest.document));
    const candidate = new Set(await setBits(document));
    for (const index of required)
      if (!candidate.has(index))
        throw new Error("STATUS_PUBLICATION_BIT_CLEARED");
  }

  recordIntent(document: unknown, source: CheckpointSource): number {
    const digest = publicationDigest(document);
    const existing = this.db
      .prepare(
        "SELECT seq, state FROM publication_checkpoints WHERE status_list_id=? AND digest=? ORDER BY seq DESC LIMIT 1",
      )
      .get(this.statusListId, digest) as
      | { seq: number; state: string }
      | undefined;
    if (existing?.state === "published" || existing?.state === "intent")
      return Number(existing.seq);
    const result = this.db
      .prepare(
        "INSERT INTO publication_checkpoints(status_list_id,valid_from,digest,document,state,source,created_at) VALUES(?,?,?,?, 'intent', ?, ?)",
      )
      .run(
        this.statusListId,
        validFromOf(document),
        digest,
        JSON.stringify(document),
        source,
        Date.now(),
      );
    return Number(result.lastInsertRowid);
  }

  markPublished(digest: string): void {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare(
          "SELECT seq, valid_from FROM publication_checkpoints WHERE status_list_id=? AND digest=? AND state='intent' ORDER BY seq DESC LIMIT 1",
        )
        .get(this.statusListId, digest) as
        | { seq: number; valid_from: number }
        | undefined;
      if (!row) {
        this.db.exec("ROLLBACK");
        if (this.latestRow()?.digest === digest) return;
        throw new Error("PUBLICATION_CHECKPOINT_MISSING");
      }
      const latest = this.latestRow();
      if (latest && Number(row.valid_from) <= Number(latest.valid_from))
        throw new Error("STATUS_PUBLICATION_OLDER_THAN_CHECKPOINT");
      this.db
        .prepare(
          "UPDATE publication_checkpoints SET state='published', completed_at=? WHERE seq=?",
        )
        .run(Date.now(), row.seq);
      this.db
        .prepare(
          "UPDATE publication_checkpoints SET state='abandoned', completed_at=? WHERE status_list_id=? AND state='intent'",
        )
        .run(Date.now(), this.statusListId);
      this.db.exec("COMMIT");
    } catch (error) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // already rolled back
      }
      throw error;
    }
  }

  abandonIntents(): void {
    this.db
      .prepare(
        "UPDATE publication_checkpoints SET state='abandoned', completed_at=? WHERE status_list_id=? AND state='intent'",
      )
      .run(Date.now(), this.statusListId);
  }

  hasIntent(digest: string): boolean {
    return (
      this.db
        .prepare(
          "SELECT 1 FROM publication_checkpoints WHERE status_list_id=? AND digest=? AND state='intent'",
        )
        .get(this.statusListId, digest) !== undefined
    );
  }

  /**
   * Reconciles the published document with the checkpoint history. Returns what happened, or
   * throws a fail-closed code. `verify` must check the document's proof and issuer authorization.
   */
  async reconcile(
    published: unknown,
    verify: (
      document: Record<string, unknown>,
      options?: { atValidFrom?: boolean },
    ) => Promise<void>,
  ): Promise<"consistent" | "intent_completed"> {
    if (published === null || typeof published !== "object")
      throw new Error("ISSUER_STATUS_LIST_MISSING");
    const digest = publicationDigest(published);
    const latest = this.latestRow();
    if (!latest) {
      // Provisioning stopped after its publication landed but before the checkpoint completed.
      // Only the recorded initial intent, with no revocation bits, can complete here.
      if (!this.hasIntent(digest))
        throw new Error("PUBLICATION_CHECKPOINT_MISSING");
      await verify(published as Record<string, unknown>, { atValidFrom: true });
      if ((await setBits(published)).length > 0)
        throw new Error("STATUS_PUBLICATION_UNCHECKPOINTED");
      this.markPublished(digest);
      return "intent_completed";
    }
    if (digest === latest.digest) {
      this.abandonIntents();
      return "consistent";
    }
    const validFrom = validFromOf(published);
    if (validFrom <= Number(latest.valid_from))
      throw new Error("STATUS_PUBLICATION_ROLLBACK_DETECTED");
    if (!this.hasIntent(digest))
      throw new Error("STATUS_PUBLICATION_UNCHECKPOINTED");
    // The publication landed but the process stopped before its checkpoint was completed.
    // The document exactly matches an intent that was fully verified before publication, so
    // its signature and key authorization are re-checked at its own validFrom: a restart after
    // the list's validity window must still complete the checkpoint (the operator then
    // refreshes the expired list), never strand the issuer.
    await verify(published as Record<string, unknown>, { atValidFrom: true });
    await this.assertCandidate(published);
    this.markPublished(digest);
    return "intent_completed";
  }

  /** Compares the latest checkpoint with one recorded outside this storage. */
  assertNotOlderThan(external: ExternalCheckpoint): void {
    const latest = this.latest();
    if (!latest || external.statusListId !== this.statusListId)
      throw new Error("EXTERNAL_CHECKPOINT_MISMATCH");
    if (latest.seq < external.seq)
      throw new Error("RESTORE_OLDER_THAN_EXTERNAL_CHECKPOINT");
    const row = this.db
      .prepare(
        "SELECT digest, valid_from FROM publication_checkpoints WHERE status_list_id=? AND seq=? AND state='published'",
      )
      .get(this.statusListId, external.seq) as
      | { digest: string; valid_from: number }
      | undefined;
    if (
      !row ||
      row.digest !== external.digest ||
      new Date(Number(row.valid_from)).toISOString() !== external.validFrom
    )
      throw new Error("EXTERNAL_CHECKPOINT_MISMATCH");
  }
}

/**
 * Publication store wrapper used for every issuer publication. Reads pass through unchanged so
 * public resources and the SDK see exactly what is published; writes are checkpointed.
 */
export class CheckpointedPublisher implements PublicationStoreLike {
  private source: CheckpointSource = "lifecycle";

  constructor(
    private readonly inner: PublicationStoreLike,
    private readonly checkpoints: PublicationCheckpointStore,
    private readonly verify: (
      document: Record<string, unknown>,
    ) => Promise<void>,
  ) {}

  /** Labels the next publications (provision/refresh); lifecycle publications are the default. */
  async withSource<T>(source: CheckpointSource, action: () => Promise<T>) {
    const previous = this.source;
    this.source = source;
    try {
      return await action();
    } finally {
      this.source = previous;
    }
  }

  read(id: string): Promise<unknown> {
    return this.inner.read(id);
  }

  async compareAndSwap(
    id: string,
    expectedDigest: string | null,
    document: unknown,
  ): Promise<void> {
    if (id !== this.checkpoints.statusListId)
      throw new Error("PUBLICATION_ID_MISMATCH");
    const digest = publicationDigest(document);
    const latest = this.checkpoints.latest();
    if (latest?.digest !== digest) {
      await this.verify(document as Record<string, unknown>);
      await this.checkpoints.assertCandidate(document);
      this.checkpoints.recordIntent(document, this.source);
    }
    try {
      await this.inner.compareAndSwap(id, expectedDigest, document);
    } catch (error) {
      const current = await this.inner.read(id).catch(() => undefined);
      if (current !== undefined && publicationDigest(current) !== digest)
        this.checkpoints.abandonIntents();
      throw error;
    }
    const readback = await this.inner.read(id);
    if (publicationDigest(readback) !== digest)
      throw new Error("STATUS_PUBLICATION_READBACK_MISMATCH");
    if (latest?.digest !== digest) this.checkpoints.markPublished(digest);
  }

  close(): void {
    this.inner.close();
  }
}

/**
 * Reads the latest published checkpoint without taking writer ownership, so an operator can record
 * it externally while the issuer is running.
 */
export function readLatestCheckpoint(
  path: string,
  statusListId: string,
): ExternalCheckpoint {
  if (!existsSync(path)) throw new Error("ISSUER_PERSISTENT_STATE_MISSING");
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    db.exec("PRAGMA busy_timeout=5000");
    const row = db
      .prepare(
        "SELECT seq, valid_from, digest FROM publication_checkpoints WHERE status_list_id=? AND state='published' ORDER BY seq DESC LIMIT 1",
      )
      .get(statusListId) as
      | { seq: number; valid_from: number; digest: string }
      | undefined;
    if (!row) throw new Error("PUBLICATION_CHECKPOINT_MISSING");
    return {
      statusListId,
      seq: Number(row.seq),
      validFrom: new Date(Number(row.valid_from)).toISOString(),
      digest: row.digest,
    };
  } finally {
    db.close();
  }
}
