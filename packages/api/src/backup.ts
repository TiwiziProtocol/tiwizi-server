/**
 * Operator-controlled backup and restore for the reference issuer and verifier.
 *
 * Backup:
 *   - issuer storage is captured while holding every issuer writer lock and the idempotency lock,
 *     so the snapshot is consistent across the issuance, publication, checkpoint, key-history and
 *     idempotency databases (a running issuer server makes backup fail with STORAGE_WRITER_LOCKED);
 *   - every SQLite database is copied with SQLite's online backup API and integrity-checked, never
 *     by copying live database files;
 *   - output is written to a private staging directory and renamed into place only when complete;
 *     directories are 0700 and files 0600, including the issuer signing key;
 *   - `manifest.json` records every file's size and SHA-256 plus tenant identifiers, the latest
 *     publication checkpoint and the credential count.
 *
 * Restore:
 *   - fails closed on unsafe permissions, symbolic links, unexpected or missing files, digest
 *     mismatches, tenant/identifier mismatches with the target configuration, or any existing
 *     target path (restore never overwrites);
 *   - stages issuer storage beside the target, opens it with the issuer runtime (signing key,
 *     controller document, key history, checkpoint reconciliation and published list are all
 *     re-validated), compares it with the manifest and optional external checkpoints, then renames
 *     it into place.
 *
 * Verifier rollback stores are snapshotted online (single database each). Restoring an older
 * rollback store weakens rollback protection to the backup's observations; see BACKUP_AND_RECOVERY.md.
 */
import { createHash, randomUUID } from "node:crypto";
import {
  chmodSync,
  constants,
  copyFileSync,
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  rmdirSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { DatabaseSync, backup as sqliteBackup } from "node:sqlite";
import { IssuerRuntime } from "./issuer-runtime.js";
import { acquireWriterLock, type WriterLock } from "./writer-lock.js";
import { rollbackStoreFileName } from "./verifier-runtime.js";
import type { ExternalCheckpoint } from "./publication-checkpoints.js";
import type {
  ReferenceConfig,
  ReferenceIssuerTenant,
  ReferenceVerifierTenant,
} from "./reference-server.js";

export const BACKUP_FORMAT = "tiwizi-reference-backup";
const MAX_MANIFEST_BYTES = 1024 * 1024;

type FileKind = "sqlite" | "json" | "registry";

export interface BackupFile {
  readonly name: string;
  readonly kind: FileKind;
  readonly bytes: number;
  readonly sha256: string;
}

export interface IssuerTenantBackup {
  readonly tenantId: string;
  readonly issuerId: string;
  readonly statusListId: string;
  readonly keyId: string;
  readonly credentials: number;
  readonly checkpoint: { seq: number; validFrom: string; digest: string };
  readonly files: Record<string, BackupFile>;
}

export interface VerifierTenantBackup {
  readonly tenantId: string;
  readonly policyId: string;
  readonly rollback: BackupFile | null;
  readonly histories: { issuer: string; file: BackupFile }[];
}

export interface BackupManifest {
  readonly format: typeof BACKUP_FORMAT;
  readonly version: 1;
  readonly createdAt: string;
  readonly issuer?: {
    readonly idempotency: BackupFile;
    readonly tenants: IssuerTenantBackup[];
  };
  readonly verifier?: { readonly tenants: VerifierTenantBackup[] };
}

export interface BackupResult {
  readonly directory: string;
  readonly manifestSha256: string;
  readonly manifest: BackupManifest;
}

export interface RestoreOptions {
  /** Require the backup manifest to have this SHA-256 (recorded when the backup was taken). */
  readonly manifestSha256?: string;
  /** Checkpoints recorded outside the backed-up storage; restore refuses anything older. */
  readonly externalCheckpoints?: readonly ExternalCheckpoint[];
}

export interface RestoreResult {
  readonly issuer: {
    tenantId: string;
    baseDir: string;
    credentials: number;
    checkpoint: { seq: number; validFrom: string; digest: string };
  }[];
  readonly verifier: { tenantId: string; policyId: string }[];
}

/** Issuer storage files, in backup order. The signing key never leaves 0600 files. */
const ISSUER_FILES: readonly { name: string; kind: FileKind; mode: number }[] =
  [
    { name: "signing-key.json", kind: "json", mode: 0o600 },
    { name: "controller.json", kind: "json", mode: 0o644 },
    { name: "key-history.sqlite", kind: "sqlite", mode: 0o600 },
    { name: "issuer.sqlite", kind: "sqlite", mode: 0o600 },
    { name: "publisher.sqlite", kind: "sqlite", mode: 0o600 },
    { name: "publication-checkpoints.sqlite", kind: "sqlite", mode: 0o600 },
  ];

function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function fail(code: string): never {
  throw new Error(code);
}

function integrityOk(path: string): boolean {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    const row = db.prepare("PRAGMA integrity_check").get() as
      | Record<string, unknown>
      | undefined;
    return row !== undefined && Object.values(row)[0] === "ok";
  } finally {
    db.close();
  }
}

async function snapshotSqlite(source: string, destination: string) {
  if (!existsSync(source)) fail("BACKUP_SOURCE_MISSING");
  const db = new DatabaseSync(source, { readOnly: true });
  try {
    await sqliteBackup(db, destination);
  } finally {
    db.close();
  }
  chmodSync(destination, 0o600);
  // Store snapshots as single self-contained files (no -wal/-shm sidecars); stores that use WAL
  // re-enable it when they open the restored database.
  const snapshot = new DatabaseSync(destination);
  try {
    snapshot.exec("PRAGMA journal_mode=DELETE");
  } finally {
    snapshot.close();
  }
  // A fresh connection to the snapshot must find a complete, consistent database.
  if (!integrityOk(destination)) fail("BACKUP_INTEGRITY_CHECK_FAILED");
}

function copyPrivate(source: string, destination: string, json: boolean) {
  const stat = lstatSync(source, { throwIfNoEntry: false });
  if (!stat || !stat.isFile()) fail("BACKUP_SOURCE_MISSING");
  const bytes = readFileSync(source);
  if (json) JSON.parse(bytes.toString("utf8"));
  writeFileSync(destination, bytes, { mode: 0o600, flag: "wx" });
}

function entry(root: string, name: string, kind: FileKind): BackupFile {
  const path = join(root, name);
  return {
    name,
    kind,
    bytes: lstatSync(path).size,
    sha256: sha256File(path),
  };
}

function prepareOutput(directory: string): { final: string; staging: string } {
  const final = resolve(directory);
  if (existsSync(final)) fail("BACKUP_TARGET_EXISTS");
  const parent = dirname(final);
  const parentStat = lstatSync(parent, { throwIfNoEntry: false });
  if (!parentStat?.isDirectory()) fail("BACKUP_TARGET_PARENT_MISSING");
  const staging = `${final}.partial-${randomUUID()}`;
  mkdirSync(staging, { mode: 0o700 });
  chmodSync(staging, 0o700);
  return { final, staging };
}

/**
 * Takes a consistent backup of everything the configuration's role owns. Issuer components are
 * captured under exclusive writer ownership; verifier rollback stores are snapshotted online.
 */
export async function backupReference(
  config: ReferenceConfig,
  directory: string,
): Promise<BackupResult> {
  const { final, staging } = prepareOutput(directory);
  const locks: WriterLock[] = [];
  const runtimes: IssuerRuntime[] = [];
  try {
    const manifest: {
      format: typeof BACKUP_FORMAT;
      version: 1;
      createdAt: string;
      issuer?: BackupManifest["issuer"];
      verifier?: BackupManifest["verifier"];
    } = { format: BACKUP_FORMAT, version: 1, createdAt: "" };
    if (config.issuer) {
      const idempotencyPath = resolve(config.issuer.idempotencyPath);
      locks.push(acquireWriterLock(`${idempotencyPath}.lock`, "backup"));
      const tenants: IssuerTenantBackup[] = [];
      for (const [index, tenant] of config.issuer.tenants.entries()) {
        if (
          !lstatSync(resolve(tenant.baseDir), {
            throwIfNoEntry: false,
          })?.isDirectory()
        )
          fail("BACKUP_SOURCE_MISSING");
        const runtime = new IssuerRuntime({
          tenantId: tenant.tenantId,
          issuerId: tenant.issuerId,
          statusListId: tenant.statusListId,
          baseDir: tenant.baseDir,
        });
        runtimes.push(runtime);
        // Full validation (key, controller, history, checkpoint reconciliation) under ownership.
        await runtime.init("backup");
        const checkpoint = runtime.latestCheckpoint();
        if (!checkpoint) fail("PUBLICATION_CHECKPOINT_MISSING");
        const published = await runtime.getStatusDocument();
        if (
          createHash("sha256")
            .update(JSON.stringify(published))
            .digest("hex") !== checkpoint.digest
        )
          fail("STATUS_PUBLICATION_ROLLBACK_DETECTED");
        const folder = `issuer-${index}`;
        mkdirSync(join(staging, folder), { mode: 0o700 });
        const files: Record<string, BackupFile> = {};
        for (const file of ISSUER_FILES) {
          const name = `${folder}/${file.name}`;
          const source = join(resolve(tenant.baseDir), file.name);
          if (file.kind === "sqlite")
            await snapshotSqlite(source, join(staging, name));
          else copyPrivate(source, join(staging, name), true);
          files[file.name] = entry(staging, name, file.kind);
        }
        const registryName = `${folder}/authorization.json`;
        copyPrivate(
          resolve(tenant.authorizationPath),
          join(staging, registryName),
          true,
        );
        files["authorization.json"] = entry(staging, registryName, "registry");
        const issuance = new DatabaseSync(
          join(staging, folder, "issuer.sqlite"),
          {
            readOnly: true,
          },
        );
        let credentials: number;
        try {
          credentials = Number(
            (
              issuance.prepare("SELECT COUNT(*) AS n FROM issuance").get() as {
                n: number;
              }
            ).n,
          );
        } finally {
          issuance.close();
        }
        const controller = runtime.getPublicControllerDocument() as {
          assertionMethod: { id: string }[];
        };
        tenants.push({
          tenantId: tenant.tenantId,
          issuerId: tenant.issuerId,
          statusListId: tenant.statusListId,
          keyId: controller.assertionMethod[0]!.id,
          credentials,
          checkpoint: {
            seq: checkpoint.seq,
            validFrom: checkpoint.validFrom,
            digest: checkpoint.digest,
          },
          files,
        });
      }
      await snapshotSqlite(
        idempotencyPath,
        join(staging, "idempotency.sqlite"),
      );
      manifest.issuer = {
        idempotency: entry(staging, "idempotency.sqlite", "sqlite"),
        tenants,
      };
    }
    if (config.verifier) {
      const tenants: VerifierTenantBackup[] = [];
      for (const [index, tenant] of config.verifier.tenants.entries()) {
        const folder = `verifier-${index}`;
        mkdirSync(join(staging, folder), { mode: 0o700 });
        const rollbackSource = join(
          resolve(tenant.rollbackDirectory),
          rollbackStoreFileName(tenant.tenantId, tenant.policyId),
        );
        let rollback: BackupFile | null = null;
        // A verifier that has never observed a status list has no rollback store yet.
        if (existsSync(rollbackSource)) {
          await snapshotSqlite(
            rollbackSource,
            join(staging, folder, "rollback.sqlite"),
          );
          rollback = entry(staging, `${folder}/rollback.sqlite`, "sqlite");
        }
        const histories: VerifierTenantBackup["histories"] = [];
        for (const [issuerIndex, issuer] of tenant.issuers.entries()) {
          const name = `${folder}/history-${issuerIndex}.sqlite`;
          await snapshotSqlite(
            resolve(issuer.historyPath),
            join(staging, name),
          );
          histories.push({
            issuer: issuer.issuer,
            file: entry(staging, name, "sqlite"),
          });
        }
        tenants.push({
          tenantId: tenant.tenantId,
          policyId: tenant.policyId,
          rollback,
          histories,
        });
      }
      manifest.verifier = { tenants };
    }
    manifest.createdAt = new Date().toISOString();
    const bytes = `${JSON.stringify(manifest, null, 2)}\n`;
    writeFileSync(join(staging, "manifest.json"), bytes, {
      mode: 0o600,
      flag: "wx",
    });
    // Durable before it is reported: every file and directory, then the rename itself.
    fsyncTree(staging);
    renameSync(staging, final);
    fsyncPath(dirname(final));
    return {
      directory: final,
      manifestSha256: createHash("sha256").update(bytes).digest("hex"),
      manifest,
    };
  } catch (error) {
    rmSync(staging, { recursive: true, force: true });
    throw error;
  } finally {
    for (const runtime of runtimes) {
      try {
        runtime.close();
      } catch {
        // already reported through the primary error, if any
      }
    }
    for (const lock of locks) lock.release();
  }
}

function assertPrivate(path: string, kind: "file" | "directory") {
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (!stat) fail("BACKUP_COMPONENT_MISSING");
  if (stat.isSymbolicLink()) fail("BACKUP_PERMISSIONS_UNSAFE");
  if (kind === "file" ? !stat.isFile() : !stat.isDirectory())
    fail("BACKUP_COMPONENT_MISSING");
  if ((stat.mode & 0o077) !== 0) fail("BACKUP_PERMISSIONS_UNSAFE");
  if (typeof process.getuid === "function" && stat.uid !== process.getuid())
    fail("BACKUP_PERMISSIONS_UNSAFE");
}

function listFiles(root: string, prefix = ""): string[] {
  const names: string[] = [];
  for (const item of readdirSync(join(root, prefix), { withFileTypes: true })) {
    const name = prefix ? `${prefix}/${item.name}` : item.name;
    if (item.isDirectory()) {
      assertPrivate(join(root, name), "directory");
      names.push(...listFiles(root, name));
    } else names.push(name);
  }
  return names;
}

function isFileEntry(value: unknown): value is BackupFile {
  if (value === null || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.name === "string" &&
    /^[a-z0-9][a-z0-9.-]*(\/[a-z0-9][a-z0-9.-]*)?$/.test(v.name) &&
    !v.name.includes("..") &&
    (v.kind === "sqlite" || v.kind === "json" || v.kind === "registry") &&
    Number.isSafeInteger(v.bytes) &&
    typeof v.sha256 === "string" &&
    /^[a-f0-9]{64}$/.test(v.sha256)
  );
}

function parseManifest(bytes: Buffer): BackupManifest {
  let value: unknown;
  try {
    value = JSON.parse(bytes.toString("utf8"));
  } catch {
    fail("BACKUP_MANIFEST_INVALID");
  }
  const m = value as BackupManifest;
  if (
    !m ||
    m.format !== BACKUP_FORMAT ||
    m.version !== 1 ||
    typeof m.createdAt !== "string"
  )
    fail("BACKUP_MANIFEST_INVALID");
  const files: BackupFile[] = [];
  if (m.issuer) {
    if (!isFileEntry(m.issuer.idempotency) || !Array.isArray(m.issuer.tenants))
      fail("BACKUP_MANIFEST_INVALID");
    files.push(m.issuer.idempotency);
    for (const tenant of m.issuer.tenants) {
      if (
        typeof tenant.tenantId !== "string" ||
        typeof tenant.issuerId !== "string" ||
        typeof tenant.statusListId !== "string" ||
        typeof tenant.keyId !== "string" ||
        !Number.isSafeInteger(tenant.credentials) ||
        !tenant.checkpoint ||
        !Number.isSafeInteger(tenant.checkpoint.seq) ||
        typeof tenant.checkpoint.digest !== "string" ||
        typeof tenant.checkpoint.validFrom !== "string" ||
        !tenant.files
      )
        fail("BACKUP_MANIFEST_INVALID");
      for (const required of [
        ...ISSUER_FILES.map((f) => f.name),
        "authorization.json",
      ]) {
        const file = tenant.files[required];
        if (!isFileEntry(file)) fail("BACKUP_COMPONENT_MISSING");
        files.push(file);
      }
      if (Object.keys(tenant.files).length !== ISSUER_FILES.length + 1)
        fail("BACKUP_MANIFEST_INVALID");
    }
  }
  if (m.verifier) {
    if (!Array.isArray(m.verifier.tenants)) fail("BACKUP_MANIFEST_INVALID");
    for (const tenant of m.verifier.tenants) {
      if (
        typeof tenant.tenantId !== "string" ||
        typeof tenant.policyId !== "string" ||
        !Array.isArray(tenant.histories)
      )
        fail("BACKUP_MANIFEST_INVALID");
      if (tenant.rollback !== null) {
        if (!isFileEntry(tenant.rollback)) fail("BACKUP_MANIFEST_INVALID");
        files.push(tenant.rollback);
      }
      for (const history of tenant.histories) {
        if (typeof history.issuer !== "string" || !isFileEntry(history.file))
          fail("BACKUP_MANIFEST_INVALID");
        files.push(history.file);
      }
    }
  }
  const names = new Set(files.map((f) => f.name));
  if (names.size !== files.length) fail("BACKUP_MANIFEST_INVALID");
  return m;
}

function allFiles(manifest: BackupManifest): BackupFile[] {
  const files: BackupFile[] = [];
  if (manifest.issuer) {
    files.push(manifest.issuer.idempotency);
    for (const tenant of manifest.issuer.tenants)
      files.push(...Object.values(tenant.files));
  }
  for (const tenant of manifest.verifier?.tenants ?? []) {
    if (tenant.rollback) files.push(tenant.rollback);
    for (const history of tenant.histories) files.push(history.file);
  }
  return files;
}

function assertAbsent(path: string) {
  for (const candidate of [
    path,
    `${path}-wal`,
    `${path}-shm`,
    `${path}-journal`,
  ])
    if (lstatSync(candidate, { throwIfNoEntry: false }))
      fail("RESTORE_TARGET_NOT_EMPTY");
}

/** Flushes a file or directory entry to stable storage. */
function fsyncPath(path: string) {
  const fd = openSync(path, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/** Flushes every file and directory under `root` (inclusive). */
function fsyncTree(root: string) {
  for (const name of readdirSync(root)) {
    const path = join(root, name);
    if (lstatSync(path).isDirectory()) fsyncTree(path);
    else fsyncPath(path);
  }
  fsyncPath(root);
}

/** Places a staged file at `target` without ever replacing an existing file. */
function commitFile(staged: string, target: string, undo: (() => void)[]) {
  linkSync(staged, target);
  undo.push(() => unlinkSync(target));
  unlinkSync(staged);
}

function stageFile(source: string, target: string, mode: number): string {
  const staged = `${target}.restore-${randomUUID()}`;
  copyFileSync(source, staged, constants.COPYFILE_EXCL);
  chmodSync(staged, mode);
  return staged;
}

/**
 * Restores a backup into the storage locations named by `config` (which may be a different
 * environment with different paths, but must configure the same tenants and identifiers).
 */
export async function restoreReference(
  config: ReferenceConfig,
  directory: string,
  options: RestoreOptions = {},
): Promise<RestoreResult> {
  const root = resolve(directory);
  assertPrivate(root, "directory");
  const manifestPath = join(root, "manifest.json");
  assertPrivate(manifestPath, "file");
  if (lstatSync(manifestPath).size > MAX_MANIFEST_BYTES)
    fail("BACKUP_MANIFEST_INVALID");
  const manifestBytes = readFileSync(manifestPath);
  const manifestSha256 = createHash("sha256")
    .update(manifestBytes)
    .digest("hex");
  if (options.manifestSha256 && options.manifestSha256 !== manifestSha256)
    fail("BACKUP_MANIFEST_DIGEST_MISMATCH");
  const manifest = parseManifest(manifestBytes);

  // Every file present must be declared, and every declared file must match byte-for-byte.
  const declared = allFiles(manifest);
  const present = new Set(listFiles(root));
  present.delete("manifest.json");
  for (const file of declared) {
    if (!present.delete(file.name)) fail("BACKUP_COMPONENT_MISSING");
    const path = join(root, ...file.name.split("/"));
    assertPrivate(path, "file");
    if (lstatSync(path).size !== file.bytes || sha256File(path) !== file.sha256)
      fail("BACKUP_COMPONENT_CORRUPT");
    if (file.kind === "sqlite" && !integrityOk(path))
      fail("BACKUP_COMPONENT_CORRUPT");
  }
  if (present.size > 0) fail("BACKUP_UNEXPECTED_FILE");

  // The target configuration must describe exactly the backed-up tenants and identifiers.
  const issuerTenants = config.issuer?.tenants ?? [];
  const backupIssuer = manifest.issuer?.tenants ?? [];
  if (issuerTenants.length !== backupIssuer.length)
    fail("BACKUP_TENANT_MISMATCH");
  const plan = issuerTenants.map((tenant) => {
    const backup = backupIssuer.find((b) => b.tenantId === tenant.tenantId);
    if (
      !backup ||
      backup.issuerId !== tenant.issuerId ||
      backup.statusListId !== tenant.statusListId
    )
      fail("BACKUP_TENANT_MISMATCH");
    return { tenant, backup };
  });
  const verifierTenants = config.verifier?.tenants ?? [];
  const backupVerifier = manifest.verifier?.tenants ?? [];
  if (verifierTenants.length !== backupVerifier.length)
    fail("BACKUP_TENANT_MISMATCH");
  const verifierPlan = verifierTenants.map((tenant) => {
    const backup = backupVerifier.find(
      (b) => b.tenantId === tenant.tenantId && b.policyId === tenant.policyId,
    );
    if (
      !backup ||
      backup.histories.length !== tenant.issuers.length ||
      backup.histories.some((h, i) => h.issuer !== tenant.issuers[i]!.issuer)
    )
      fail("BACKUP_TENANT_MISMATCH");
    return { tenant, backup };
  });
  for (const external of options.externalCheckpoints ?? [])
    if (!plan.some((p) => p.tenant.statusListId === external.statusListId))
      fail("EXTERNAL_CHECKPOINT_MISMATCH");

  // Every target path must be distinct: two configured entries sharing a file would make the
  // commit fail half-way.
  const targets: string[] = [];
  for (const { tenant } of plan)
    targets.push(resolve(tenant.baseDir), resolve(tenant.authorizationPath));
  if (config.issuer) targets.push(resolve(config.issuer.idempotencyPath));
  for (const { tenant } of verifierPlan) {
    targets.push(
      join(
        resolve(tenant.rollbackDirectory),
        rollbackStoreFileName(tenant.tenantId, tenant.policyId),
      ),
    );
    for (const issuer of tenant.issuers)
      targets.push(resolve(issuer.historyPath));
  }
  if (new Set(targets).size !== targets.length) fail("RESTORE_TARGET_CONFLICT");
  for (const { tenant } of plan)
    for (const other of targets)
      if (other.startsWith(`${resolve(tenant.baseDir)}/`))
        fail("RESTORE_TARGET_CONFLICT");

  // Exclusive restore: the idempotency lock is the one every issuer server and backup also
  // needs, so neither can start until the restore has fully committed or fully rolled back.
  // Target issuer directories do not exist yet, and a runtime never creates one outside
  // provisioning, so nothing else can claim them meanwhile without the commit detecting it.
  const locks: WriterLock[] = [];
  if (config.issuer) {
    const idempotencyPath = resolve(config.issuer.idempotencyPath);
    if (
      !lstatSync(dirname(idempotencyPath), {
        throwIfNoEntry: false,
      })?.isDirectory()
    )
      fail("RESTORE_TARGET_PARENT_MISSING");
    locks.push(acquireWriterLock(`${idempotencyPath}.lock`, "restore"));
  }
  try {
    return await restoreUnderLock(
      config,
      root,
      manifest,
      plan,
      verifierPlan,
      options,
    );
  } finally {
    for (const lock of locks.reverse()) lock.release();
  }
}

async function restoreUnderLock(
  config: ReferenceConfig,
  root: string,
  manifest: BackupManifest,
  plan: { tenant: ReferenceIssuerTenant; backup: IssuerTenantBackup }[],
  verifierPlan: {
    tenant: ReferenceVerifierTenant;
    backup: VerifierTenantBackup;
  }[],
  options: RestoreOptions,
): Promise<RestoreResult> {
  // Restore never overwrites: every target must be absent.
  for (const { tenant } of plan) {
    if (lstatSync(resolve(tenant.baseDir), { throwIfNoEntry: false }))
      fail("RESTORE_TARGET_NOT_EMPTY");
    if (
      !lstatSync(dirname(resolve(tenant.baseDir)), {
        throwIfNoEntry: false,
      })?.isDirectory()
    )
      fail("RESTORE_TARGET_PARENT_MISSING");
    assertAbsent(resolve(tenant.authorizationPath));
  }
  if (config.issuer) assertAbsent(resolve(config.issuer.idempotencyPath));
  for (const { tenant } of verifierPlan) {
    assertAbsent(
      join(
        resolve(tenant.rollbackDirectory),
        rollbackStoreFileName(tenant.tenantId, tenant.policyId),
      ),
    );
    for (const issuer of tenant.issuers)
      assertAbsent(resolve(issuer.historyPath));
  }

  const stagingDirs: string[] = [];
  const stagedFiles: string[] = [];
  const createdDirs: string[] = [];
  const commits: ((undo: (() => void)[]) => void)[] = [];
  const syncDirs = new Set<string>();
  const result: {
    issuer: RestoreResult["issuer"][number][];
    verifier: RestoreResult["verifier"][number][];
  } = { issuer: [], verifier: [] };
  const discardStaging = () => {
    for (const dir of stagingDirs)
      rmSync(dir, { recursive: true, force: true });
    for (const file of stagedFiles) rmSync(file, { force: true });
    for (const dir of createdDirs.reverse()) {
      try {
        rmdirSync(dir);
      } catch {
        // not empty: something else now uses it; leave it
      }
    }
  };
  try {
    for (const { tenant, backup } of plan) {
      const baseDir = resolve(tenant.baseDir);
      const staging = `${baseDir}.restore-${randomUUID()}`;
      mkdirSync(staging, { mode: 0o700 });
      stagingDirs.push(staging);
      for (const file of ISSUER_FILES) {
        const source = join(root, ...backup.files[file.name]!.name.split("/"));
        copyFileSync(source, join(staging, file.name), constants.COPYFILE_EXCL);
        chmodSync(join(staging, file.name), file.mode);
      }
      // Re-validate everything the issuer needs before the storage becomes live.
      const runtime = new IssuerRuntime({
        tenantId: tenant.tenantId,
        issuerId: tenant.issuerId,
        statusListId: tenant.statusListId,
        baseDir: staging,
      });
      try {
        await runtime.init("restore");
        const checkpoint = runtime.latestCheckpoint();
        const controller = runtime.getPublicControllerDocument() as {
          assertionMethod: { id: string }[];
        };
        if (
          !checkpoint ||
          checkpoint.seq !== backup.checkpoint.seq ||
          checkpoint.digest !== backup.checkpoint.digest ||
          controller.assertionMethod[0]!.id !== backup.keyId
        )
          fail("RESTORE_INCONSISTENT");
        for (const external of options.externalCheckpoints ?? [])
          if (external.statusListId === tenant.statusListId)
            runtime.assertCheckpointNotOlderThan(external);
        const credentials = countCredentials(join(staging, "issuer.sqlite"));
        if (credentials !== backup.credentials) fail("RESTORE_INCONSISTENT");
        result.issuer.push({
          tenantId: tenant.tenantId,
          baseDir,
          credentials,
          checkpoint: {
            seq: checkpoint.seq,
            validFrom: checkpoint.validFrom,
            digest: checkpoint.digest,
          },
        });
      } finally {
        runtime.close();
      }
      // The validation run's lock files belong to the staging copy, not to the restored storage.
      for (const name of readdirSync(staging))
        if (name.startsWith("writer.lock"))
          rmSync(join(staging, name), { force: true });
      const registryTarget = resolve(tenant.authorizationPath);
      const registry = stageFile(
        join(root, ...backup.files["authorization.json"]!.name.split("/")),
        registryTarget,
        0o600,
      );
      stagedFiles.push(registry);
      syncDirs.add(dirname(baseDir)).add(dirname(registryTarget));
      commits.push((undo) => {
        if (lstatSync(baseDir, { throwIfNoEntry: false }))
          fail("RESTORE_TARGET_NOT_EMPTY");
        renameSync(staging, baseDir);
        undo.push(() => renameSync(baseDir, staging));
        commitFile(registry, registryTarget, undo);
      });
    }
    if (config.issuer && manifest.issuer) {
      const target = resolve(config.issuer.idempotencyPath);
      const staged = stageFile(
        join(root, ...manifest.issuer.idempotency.name.split("/")),
        target,
        0o600,
      );
      stagedFiles.push(staged);
      if (!integrityOk(staged)) fail("BACKUP_COMPONENT_CORRUPT");
      syncDirs.add(dirname(target));
      commits.push((undo) => commitFile(staged, target, undo));
    }
    for (const { tenant, backup } of verifierPlan) {
      const rollbackDirectory = resolve(tenant.rollbackDirectory);
      const created = mkdirSync(rollbackDirectory, {
        recursive: true,
        mode: 0o700,
      });
      if (created) {
        // Every directory this restore created, outermost first, so failure removes them all.
        let dir = rollbackDirectory;
        const chain: string[] = [];
        while (dir.startsWith(created)) {
          chain.unshift(dir);
          if (dir === created) break;
          dir = dirname(dir);
        }
        createdDirs.push(...chain);
      }
      if (backup.rollback) {
        const target = join(
          rollbackDirectory,
          rollbackStoreFileName(tenant.tenantId, tenant.policyId),
        );
        const staged = stageFile(
          join(root, ...backup.rollback.name.split("/")),
          target,
          0o600,
        );
        stagedFiles.push(staged);
        syncDirs.add(rollbackDirectory);
        commits.push((undo) => commitFile(staged, target, undo));
      }
      for (const [index, history] of backup.histories.entries()) {
        const target = resolve(tenant.issuers[index]!.historyPath);
        const staged = stageFile(
          join(root, ...history.file.name.split("/")),
          target,
          0o600,
        );
        stagedFiles.push(staged);
        syncDirs.add(dirname(target));
        commits.push((undo) => commitFile(staged, target, undo));
      }
      result.verifier.push({
        tenantId: tenant.tenantId,
        policyId: tenant.policyId,
      });
    }
    // Everything staged is durable before anything becomes live.
    for (const dir of stagingDirs) fsyncTree(dir);
    for (const file of stagedFiles) fsyncPath(file);
  } catch (error) {
    discardStaging();
    throw error;
  }
  // All-or-nothing commit: on any failure, undo what was already committed (in reverse) and
  // remove every staging copy, including the staged signing keys.
  const undo: (() => void)[] = [];
  try {
    for (const commit of commits) commit(undo);
    for (const dir of syncDirs) fsyncPath(dir);
  } catch (error) {
    for (const step of undo.reverse()) {
      try {
        step();
      } catch {
        // keep undoing the remaining steps
      }
    }
    discardStaging();
    throw new Error(
      error instanceof Error && error.message.startsWith("RESTORE_")
        ? error.message
        : "RESTORE_COMMIT_FAILED",
    );
  }
  return result;
}

function countCredentials(path: string): number {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    return Number(
      (db.prepare("SELECT COUNT(*) AS n FROM issuance").get() as { n: number })
        .n,
    );
  } finally {
    db.close();
  }
}

/** Parses an exported checkpoint JSON document (from `tiwizi-api checkpoint`). */
export function parseExternalCheckpoint(value: unknown): ExternalCheckpoint {
  const v = value as Record<string, unknown> | null;
  if (
    !v ||
    typeof v.statusListId !== "string" ||
    !Number.isSafeInteger(v.seq) ||
    typeof v.validFrom !== "string" ||
    typeof v.digest !== "string" ||
    !/^[a-f0-9]{64}$/.test(v.digest)
  )
    fail("EXTERNAL_CHECKPOINT_INVALID");
  return {
    statusListId: v.statusListId,
    seq: v.seq as number,
    validFrom: v.validFrom,
    digest: v.digest,
  };
}
