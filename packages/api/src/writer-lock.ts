/**
 * Exclusive writer ownership for one storage location.
 *
 * Ownership is an SQLite EXCLUSIVE transaction held open on a dedicated lock database for the
 * lifetime of the owner. SQLite implements it with POSIX advisory record locks, so:
 *   - a second process (or a second connection in the same process) cannot acquire it;
 *   - the kernel releases it when the owner exits for any reason, including SIGKILL, so recovery
 *     after abrupt termination needs no stale-lock heuristics;
 *   - no process ever deletes or overrides another owner's lock; there is no "force" path.
 *
 * Assumptions (documented in REFERENCE_SERVER.md / DEPLOYMENT_SECURITY.md): the storage is on a
 * local POSIX filesystem shared by at most one kernel. Network filesystems with unreliable
 * advisory locking (for example many NFS/SMB configurations) are unsupported.
 */
import { chmodSync, writeFileSync, renameSync } from "node:fs";
import { hostname } from "node:os";
import { resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";

export type WriterPurpose =
  | "server"
  | "provision"
  | "refresh"
  | "backup"
  | "restore";

export interface WriterLock {
  readonly path: string;
  readonly purpose: WriterPurpose;
  release(): void;
}

const held = new Map<string, DatabaseSync>();

function isBusy(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /database is locked|SQLITE_BUSY|database table is locked/i.test(
    message,
  );
}

/**
 * Acquires exclusive writer ownership of `lockPath`, or throws `STORAGE_WRITER_LOCKED` without
 * waiting. A diagnostic `<lockPath>.owner.json` is written for operators; it is informational only
 * and never consulted to decide ownership.
 */
export function acquireWriterLock(
  lockPath: string,
  purpose: WriterPurpose,
): WriterLock {
  lockPath = resolve(lockPath);
  if (held.has(lockPath)) throw new Error("STORAGE_WRITER_LOCKED");
  let db: DatabaseSync;
  try {
    db = new DatabaseSync(lockPath);
  } catch {
    throw new Error("STORAGE_WRITER_LOCK_UNAVAILABLE");
  }
  try {
    chmodSync(lockPath, 0o600);
    db.exec("PRAGMA busy_timeout=0");
    db.exec("PRAGMA journal_mode=DELETE");
    db.exec(
      "CREATE TABLE IF NOT EXISTS writer_owner(id INTEGER PRIMARY KEY CHECK(id=1), purpose TEXT NOT NULL, pid INTEGER NOT NULL, acquired_at INTEGER NOT NULL)",
    );
    db.exec("BEGIN EXCLUSIVE");
    // A write inside the held transaction keeps the RESERVED/EXCLUSIVE lock state unambiguous.
    db.prepare(
      "INSERT INTO writer_owner(id,purpose,pid,acquired_at) VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET purpose=excluded.purpose,pid=excluded.pid,acquired_at=excluded.acquired_at",
    ).run(purpose, process.pid, Date.now());
  } catch (error) {
    try {
      db.close();
    } catch {
      // ignore
    }
    if (isBusy(error)) throw new Error("STORAGE_WRITER_LOCKED");
    throw new Error("STORAGE_WRITER_LOCK_UNAVAILABLE");
  }
  held.set(lockPath, db);
  try {
    const temporary = `${lockPath}.owner.json.${process.pid}.tmp`;
    writeFileSync(
      temporary,
      `${JSON.stringify({ purpose, pid: process.pid, host: hostname(), acquiredAt: new Date().toISOString() })}\n`,
      { mode: 0o600 },
    );
    renameSync(temporary, `${lockPath}.owner.json`);
  } catch {
    // Diagnostics only.
  }
  let released = false;
  return {
    path: lockPath,
    purpose,
    release() {
      if (released) return;
      released = true;
      held.delete(lockPath);
      try {
        db.exec("ROLLBACK");
      } catch {
        // ignore
      }
      db.close();
    },
  };
}
