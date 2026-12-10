import {
  chmodSync,
  lstatSync,
  readdirSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import * as keys from "@digitalbazaar/ed25519-multikey";
import * as vc from "@digitalbazaar/vc";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  BitstringStatusList,
  createCredential,
  decodeList,
} from "@digitalbazaar/vc-bitstring-status-list";
import {
  createKeyHistory,
  createSqliteIssuanceStore,
  createSqlitePublicationStore,
  createIssuer,
  verifyCredentialWrapper,
  type KeyHistory,
  type IssuanceRequest,
  type PublicVerificationMethod,
} from "@volunteer-protocol/sdk";
import schemaResource from "./resources/credential.schema.json" with { type: "json" };
import {
  acquireWriterLock,
  type WriterLock,
  type WriterPurpose,
} from "./writer-lock.js";
import {
  CheckpointedPublisher,
  PublicationCheckpointStore,
  type ExternalCheckpoint,
  type PublicationCheckpoint,
} from "./publication-checkpoints.js";
import context from "./resources/contribution.json" with { type: "json" };

export interface IssuerRuntimeConfig {
  tenantId: string;
  issuerId: string;
  statusListId: string;
  baseDir: string;
}

export interface IssuerRuntimePort {
  readonly tenantId: string;
  isReady(): boolean;
  getStore(): ReturnType<typeof createSqliteIssuanceStore>;
  getIssuer(): ReturnType<typeof createIssuer>;
  getStatusDocument(): Promise<unknown>;
  getIssuerId(): string;
  getTenantId(): string;
  getStatusListId?(): string;
  /** Public controller document (public verification methods only). */
  getPublicControllerDocument?(): Record<string, unknown>;
  /** Read-only view of issuer lifecycle state used for queue ordering and evidence. */
  getLifecycleView?(): IssuerLifecycleView;
  verifyCredential?(credential: unknown): Promise<unknown>;
}

export interface IssuerLifecycleView {
  /** Oldest unpublished revocation/correction in the SDK publication outbox. */
  pendingPublicationHead(): { oldId: string; newId: string | null } | null;
  pendingPublicationCount(): number;
  revokedStatusIndices(): number[];
  credentialState(id: string): string | null;
  replacementFor(id: string): string | null;
}

export interface StatusRefreshResult {
  statusListId: string;
  previousDigest: string;
  digest: string;
  previousValidFrom: string;
  validFrom: string;
  validUntil: string;
  revokedCount: number;
}

export const STATUS_LIST_MAX_AGE_MS = 3_600_000;

export function documentDigest(document: unknown): string {
  return createHash("sha256").update(JSON.stringify(document)).digest("hex");
}

type ExportedKey = PublicVerificationMethod & { id: string };
type IssuerHandle = ReturnType<typeof createIssuer>;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function stableJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map(stableJson).join(",")}]`;
  }
  if (isRecord(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

export class IssuerRuntime implements IssuerRuntimePort {
  readonly tenantId: string;
  readonly issuerId: string;
  readonly statusListId: string;
  private readonly dir: string;
  private store: ReturnType<typeof createSqliteIssuanceStore> | null = null;
  private history: KeyHistory | null = null;
  private publisher: CheckpointedPublisher | null = null;
  private checkpoints: PublicationCheckpointStore | null = null;
  private writerLock: WriterLock | null = null;
  private issuer: IssuerHandle | null = null;
  private documentLoader:
    | ((url: string) => Promise<{
        document: unknown;
        documentUrl: string;
        contextUrl: string | null;
      }>)
    | null = null;
  private ready = false;
  private signingKey: Awaited<ReturnType<typeof keys.generate>> | null = null;
  private controllerDocument: Record<string, unknown> | null = null;
  private lifecycleDb: DatabaseSync | null = null;

  constructor(config: IssuerRuntimeConfig) {
    if (
      typeof config.baseDir !== "string" ||
      config.baseDir.length === 0 ||
      !config.tenantId ||
      !config.issuerId ||
      !config.statusListId
    ) {
      throw new Error("ISSUER_RUNTIME_CONFIGURATION_INVALID");
    }
    this.tenantId = config.tenantId;
    this.issuerId = config.issuerId;
    this.statusListId = config.statusListId;
    // The tenant directory is created only by provisioning. Every other purpose requires it
    // to exist already, so a failed start, refresh or backup never leaves storage behind.
    this.dir = config.baseDir;
  }

  private get keyPath(): string {
    return join(this.dir, "signing-key.json");
  }

  private get controllerPath(): string {
    return join(this.dir, "controller.json");
  }

  private get historyPath(): string {
    return join(this.dir, "key-history.sqlite");
  }

  private get storePath(): string {
    return join(this.dir, "issuer.sqlite");
  }

  private get publisherPath(): string {
    return join(this.dir, "publisher.sqlite");
  }

  private get checkpointPath(): string {
    return join(this.dir, "publication-checkpoints.sqlite");
  }

  /** Exclusive writer lock database for this issuer storage directory. */
  get lockPath(): string {
    return join(this.dir, "writer.lock");
  }

  private acquireOwnership(purpose: WriterPurpose): void {
    if (this.writerLock) return;
    this.writerLock = acquireWriterLock(this.lockPath, purpose);
  }

  private persist(path: string, value: unknown, mode: number): void {
    const temporaryPath = `${path}.tmp`;
    writeFileSync(temporaryPath, `${JSON.stringify(value)}\n`, {
      mode,
      flag: "wx",
    });
    try {
      renameSync(temporaryPath, path);
      chmodSync(path, mode);
    } catch (error) {
      throw error;
    }
  }

  async provision(
    authorizedActor: string,
    purpose: WriterPurpose = "provision",
  ): Promise<void> {
    if (this.ready) throw new Error("ISSUER_ALREADY_STARTED");
    if (authorizedActor !== this.tenantId) {
      throw new Error("UNAUTHORIZED_PROVISION");
    }
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    chmodSync(this.dir, 0o700);
    this.acquireOwnership(purpose);
    if (
      [
        this.keyPath,
        `${this.keyPath}.tmp`,
        this.controllerPath,
        `${this.controllerPath}.tmp`,
        this.historyPath,
        this.storePath,
        this.publisherPath,
        this.checkpointPath,
      ].some(existsSync)
    ) {
      this.close();
      throw new Error("ISSUER_STATE_ALREADY_EXISTS");
    }

    const key = await keys.generate({ controller: this.issuerId });
    const privateKey = await key.export({
      secretKey: true,
      publicKey: true,
      includeContext: true,
    });
    const publicKey = await key.export({
      publicKey: true,
      includeContext: true,
    });
    this.persist(this.keyPath, privateKey, 0o600);
    this.persist(this.controllerPath, publicKey, 0o644);

    try {
      await this.startInternal(key, true);
      await this.createAndPublishStatusList(key, publicKey);
      this.ready = true;
    } catch (error) {
      this.close();
      throw error;
    }
  }

  private async createAndPublishStatusList(
    key: Awaited<ReturnType<typeof keys.generate>>,
    publicKey: ExportedKey,
  ): Promise<void> {
    const list = new BitstringStatusList({ length: 131072 });
    const listCredential = await createCredential({
      id: this.statusListId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(listCredential, {
      issuer: this.issuerId,
      validFrom: new Date(Date.now() - 1000).toISOString(),
      validUntil: new Date(Date.now() + 3600000).toISOString(),
    });
    const controllerDocument = {
      "@context": [
        "https://www.w3.org/ns/did/v1",
        "https://w3id.org/security/multikey/v1",
      ],
      id: this.issuerId,
      assertionMethod: [publicKey],
    };
    const documentLoader = this.createDocumentLoader(
      publicKey,
      controllerDocument,
    );
    this.documentLoader = documentLoader;
    const statusDocument = await vc.issue({
      credential: listCredential,
      suite: new DataIntegrityProof({ signer: key.signer(), cryptosuite }),
      documentLoader,
    });
    const publisher = this.publisher;
    if (!publisher) throw new Error("PUBLISHER_NOT_OPEN");
    await publisher.withSource("provision", () =>
      publisher.compareAndSwap(this.statusListId, null, statusDocument),
    );
    this.restrictStateFiles();
  }

  private createDocumentLoader(
    publicKey: ExportedKey,
    controllerDocument: Record<string, unknown>,
  ): (url: string) => Promise<{
    document: unknown;
    documentUrl: string;
    contextUrl: string | null;
  }> {
    return async (url) => {
      if (url === publicKey.id) {
        return { document: publicKey, documentUrl: url, contextUrl: null };
      }
      if (url === this.issuerId) {
        return {
          document: controllerDocument,
          documentUrl: url,
          contextUrl: null,
        };
      }
      if (url === "urn:volunteer-protocol:v0.1:context") {
        return { document: context, documentUrl: url, contextUrl: null };
      }
      return vc.defaultDocumentLoader(url);
    };
  }

  private async startInternal(
    provisioningKey?: Awaited<ReturnType<typeof keys.generate>>,
    provisioning = false,
  ): Promise<void> {
    if (provisioningKey === undefined) {
      const requiredFiles = [
        this.keyPath,
        this.controllerPath,
        this.historyPath,
        this.storePath,
        this.publisherPath,
        this.checkpointPath,
      ];
      if (!requiredFiles.every(existsSync)) {
        throw new Error("ISSUER_PERSISTENT_STATE_MISSING");
      }
    }

    const key =
      provisioningKey ??
      (await keys.from(
        JSON.parse(readFileSync(this.keyPath, "utf8")) as Record<
          string,
          unknown
        >,
      ));
    const publicKey = (await key.export({
      publicKey: true,
      includeContext: true,
    })) as ExportedKey;
    if (publicKey.controller !== this.issuerId) {
      throw new Error("ISSUER_SIGNING_KEY_MISMATCH");
    }

    if (!provisioning) {
      const storedPublicKey = JSON.parse(
        readFileSync(this.controllerPath, "utf8"),
      ) as unknown;
      if (stableJson(storedPublicKey) !== stableJson(publicKey)) {
        throw new Error("ISSUER_CONTROLLER_KEY_MISMATCH");
      }
    }

    const controllerDocument = {
      "@context": [
        "https://www.w3.org/ns/did/v1",
        "https://w3id.org/security/multikey/v1",
      ],
      id: this.issuerId,
      assertionMethod: [publicKey],
    };
    const documentLoader = this.createDocumentLoader(
      publicKey,
      controllerDocument,
    );
    this.documentLoader = documentLoader;
    this.signingKey = key;
    this.controllerDocument = controllerDocument;
    const provisionPermit = Symbol("issuer-provisioning");
    const history = createKeyHistory({
      path: this.historyPath,
      tenantId: this.tenantId,
      issuer: this.issuerId,
      authorize: (actor) => provisioning && actor === provisionPermit,
    });
    this.history = history;

    if (provisioning) {
      const actor = provisionPermit;
      const operation = randomUUID();
      await history.register(actor, `${operation}:register`, publicKey);
      history.activate(actor, `${operation}:activate`, publicKey.id);
    } else {
      const authorization = history.getKey(publicKey.id);
      if (
        !authorization ||
        authorization.state !== "active" ||
        history.listKeys().length === 0
      ) {
        throw new Error("ISSUER_KEY_HISTORY_INCONSISTENT");
      }
    }

    const checkpoints = new PublicationCheckpointStore(
      this.checkpointPath,
      this.statusListId,
      { create: provisioning },
    );
    this.checkpoints = checkpoints;
    const publisher = new CheckpointedPublisher(
      createSqlitePublicationStore(this.publisherPath),
      checkpoints,
      (document) => this.assertPublishedStatusList(document),
    );
    this.publisher = publisher;
    const store = createSqliteIssuanceStore(
      this.storePath,
      (request: IssuanceRequest) =>
        request.tenantId === this.tenantId &&
        request.issuer === this.issuerId &&
        request.approved === true,
      {
        schema: schemaResource,
        statusListCredential: this.statusListId,
        keyHistory: history,
        tenantId: this.tenantId,
        documentLoader,
        maxAgeMs: STATUS_LIST_MAX_AGE_MS,
      },
    );
    this.store = store;
    const issuer = createIssuer({
      store,
      signer: key.signer(),
      schema: schemaResource,
      statusListCredential: this.statusListId,
      keyHistory: history,
      tenantId: this.tenantId,
      publisher,
      documentLoader,
      maxAgeMs: STATUS_LIST_MAX_AGE_MS,
    });
    this.issuer = issuer;

    if (!provisioning) {
      const currentStatus = await publisher.read(this.statusListId);
      if (currentStatus === null) {
        throw new Error("ISSUER_STATUS_LIST_MISSING");
      }
      // Fails closed on a rolled-back or unrecorded publication; completes an interrupted one.
      this.lastReconciliation = await checkpoints.reconcile(
        currentStatus,
        (document, options) =>
          this.assertPublishedStatusList(document, options),
      );
    }
    this.restrictStateFiles();
  }

  /**
   * Keeps every regular file in the tenant directory owner-only (0600). Some stores create
   * their SQLite files with the process umask; the tenant directory is already 0700.
   */
  private restrictStateFiles(): void {
    for (const name of readdirSync(this.dir)) {
      const path = join(this.dir, name);
      if (lstatSync(path).isFile()) chmodSync(path, 0o600);
    }
  }

  /** Outcome of the startup checkpoint reconciliation. */
  lastReconciliation: "consistent" | "intent_completed" | null = null;

  /** Latest durable publication checkpoint. */
  latestCheckpoint(): PublicationCheckpoint | null {
    if (!this.checkpoints) throw new Error("ISSUER_NOT_READY");
    return this.checkpoints.latest();
  }

  /** Fails unless the latest checkpoint descends from one recorded outside this storage. */
  assertCheckpointNotOlderThan(external: ExternalCheckpoint): void {
    if (!this.checkpoints) throw new Error("ISSUER_NOT_READY");
    this.checkpoints.assertNotOlderThan(external);
  }

  publicationCheckpointCount(): number {
    if (!this.checkpoints) throw new Error("ISSUER_NOT_READY");
    return this.checkpoints.count();
  }

  async init(purpose: WriterPurpose = "server"): Promise<void> {
    if (this.ready) return;
    if (!lstatSync(this.dir, { throwIfNoEntry: false })?.isDirectory())
      throw new Error("ISSUER_PERSISTENT_STATE_MISSING");
    try {
      this.acquireOwnership(purpose);
      await this.startInternal();
      this.ready = true;
    } catch (error) {
      this.close();
      // Unreadable files (corrupt SQLite, malformed key JSON) surface as one stable code;
      // the original error is kept as the cause and never printed by the process.
      if (error instanceof Error && !/^[A-Z][A-Z0-9_]+$/.test(error.message)) {
        throw new Error("ISSUER_PERSISTENT_STATE_CORRUPT", { cause: error });
      }
      throw error;
    }
  }

  async start(): Promise<void> {
    await this.init("server");
  }

  isReady(): boolean {
    return (
      this.ready &&
      this.issuer !== null &&
      this.store !== null &&
      this.history !== null &&
      this.publisher !== null
    );
  }

  getStore(): ReturnType<typeof createSqliteIssuanceStore> {
    if (!this.store) throw new Error("ISSUER_NOT_READY");
    return this.store;
  }

  getIssuer(): IssuerHandle {
    if (!this.issuer) throw new Error("ISSUER_NOT_READY");
    return this.issuer;
  }

  async getStatusDocument(): Promise<unknown> {
    if (!this.publisher) throw new Error("ISSUER_NOT_READY");
    const document = await this.publisher.read(this.statusListId);
    if (document === null) throw new Error("ISSUER_STATUS_LIST_MISSING");
    return document;
  }

  async verifyCredential(credential: unknown): Promise<unknown> {
    if (!this.history || !this.documentLoader) {
      throw new Error("ISSUER_NOT_READY");
    }
    return verifyCredentialWrapper({
      credential,
      statusDocument: await this.getStatusDocument(),
      documentLoader: this.documentLoader,
      schema: schemaResource,
      statusPolicy: {
        maxAgeMs: STATUS_LIST_MAX_AGE_MS,
        keyHistory: this.history,
        tenantId: this.tenantId,
      },
      authorizationPolicy: {
        mode: "current",
        history: this.history,
        tenantId: this.tenantId,
      },
    });
  }

  getIssuerId(): string {
    return this.issuerId;
  }

  getStatusListId(): string {
    return this.statusListId;
  }

  getPublicControllerDocument(): Record<string, unknown> {
    if (!this.controllerDocument) throw new Error("ISSUER_NOT_READY");
    return structuredClone(this.controllerDocument);
  }

  private lifecycleDatabase(): DatabaseSync {
    if (!this.ready) throw new Error("ISSUER_NOT_READY");
    if (!this.lifecycleDb) {
      this.lifecycleDb = new DatabaseSync(this.storePath, { readOnly: true });
      this.lifecycleDb.exec("PRAGMA busy_timeout=5000");
    }
    return this.lifecycleDb;
  }

  getLifecycleView(): IssuerLifecycleView {
    const db = () => this.lifecycleDatabase();
    return {
      pendingPublicationHead: () => {
        const row = db()
          .prepare(
            "SELECT old_id, new_id FROM publication_outbox WHERE state='pending' ORDER BY seq LIMIT 1",
          )
          .get() as { old_id: string; new_id: string | null } | undefined;
        return row ? { oldId: row.old_id, newId: row.new_id ?? null } : null;
      },
      pendingPublicationCount: () =>
        Number(
          (
            db()
              .prepare(
                "SELECT COUNT(*) AS n FROM publication_outbox WHERE state='pending'",
              )
              .get() as { n: number }
          ).n,
        ),
      revokedStatusIndices: () =>
        (
          db()
            .prepare(
              "SELECT status_index FROM issuance WHERE issuer=? AND state='revoked' ORDER BY status_index",
            )
            .all(this.issuerId) as { status_index: number }[]
        ).map((row) => Number(row.status_index)),
      credentialState: (id) => {
        const row = db()
          .prepare("SELECT state FROM issuance WHERE id=? AND issuer=?")
          .get(id, this.issuerId) as { state: string } | undefined;
        return row?.state ?? null;
      },
      replacementFor: (id) => {
        const row = db()
          .prepare("SELECT new_id FROM corrections WHERE old_id=?")
          .get(id) as { new_id: string } | undefined;
        return row?.new_id ?? null;
      },
    };
  }

  /**
   * Operator-controlled refresh of an expiring status list. It re-signs the currently published,
   * verified list with the same encoded bits and a strictly later validity window, publishes it by
   * compare-and-swap against the exact current digest, and verifies the readback. It refuses while
   * any revocation is still unpublished, and if any recorded revocation bit is missing.
   */
  async refreshStatusList(
    authorizedActor: string,
    now = Date.now(),
  ): Promise<StatusRefreshResult> {
    if (!this.isReady() || !this.publisher || !this.history)
      throw new Error("ISSUER_NOT_READY");
    if (authorizedActor !== this.tenantId) {
      throw new Error("UNAUTHORIZED_REFRESH");
    }
    const view = this.getLifecycleView();
    if (view.pendingPublicationCount() > 0) {
      throw new Error("STATUS_REFRESH_BLOCKED_PENDING_PUBLICATION");
    }
    const current = await this.publisher.read(this.statusListId);
    if (!isRecord(current)) throw new Error("ISSUER_STATUS_LIST_MISSING");
    await this.assertPublishedStatusList(current);
    const subject = current.credentialSubject as Record<string, unknown>;
    const encodedList = String(subject.encodedList);
    const list = await decodeList({ encodedList });
    const revoked = view.revokedStatusIndices();
    for (const index of revoked) {
      if (!list.getStatus(index)) {
        throw new Error("STATUS_REFRESH_ROLLBACK_DETECTED");
      }
    }
    const previousValidFrom = Date.parse(String(current.validFrom));
    if (!Number.isFinite(previousValidFrom) || previousValidFrom >= now) {
      throw new Error("STATUS_REFRESH_TIME_NOT_READY");
    }
    const unsigned: Record<string, unknown> = structuredClone(current);
    delete unsigned.proof;
    const validFrom = new Date(now).toISOString();
    const validUntil = new Date(now + STATUS_LIST_MAX_AGE_MS).toISOString();
    Object.assign(unsigned, { validFrom, validUntil });
    // The encoded bits are carried over byte-for-byte: a refresh can never clear a revocation.
    (unsigned.credentialSubject as Record<string, unknown>).encodedList =
      encodedList;
    const key = this.signingKey;
    const documentLoader = this.documentLoader;
    if (!key || !documentLoader) throw new Error("ISSUER_NOT_READY");
    const history = this.history as unknown as {
      withActiveAsync<T>(
        issuer: string,
        tenantId: string,
        id: string,
        action: () => Promise<T>,
      ): Promise<T>;
    };
    const signer = key.signer();
    const signed = (await history.withActiveAsync(
      this.issuerId,
      this.tenantId,
      String(signer.id),
      () =>
        vc.issue({
          credential: unsigned,
          suite: new DataIntegrityProof({ signer, cryptosuite }),
          documentLoader,
        }),
    )) as Record<string, unknown>;
    const previousDigest = documentDigest(current);
    const latest = this.checkpoints?.latest();
    if (!latest || latest.digest !== previousDigest) {
      throw new Error("STATUS_PUBLICATION_ROLLBACK_DETECTED");
    }
    const publisher = this.publisher;
    if (!publisher) throw new Error("ISSUER_NOT_READY");
    await publisher.withSource("refresh", () =>
      publisher.compareAndSwap(this.statusListId, previousDigest, signed),
    );
    const readback = await this.publisher.read(this.statusListId);
    if (JSON.stringify(readback) !== JSON.stringify(signed)) {
      throw new Error("STATUS_REFRESH_READBACK_MISMATCH");
    }
    await this.assertPublishedStatusList(readback as Record<string, unknown>);
    const readbackList = await decodeList({
      encodedList: String(
        (readback as { credentialSubject: { encodedList: string } })
          .credentialSubject.encodedList,
      ),
    });
    for (const index of revoked) {
      if (!readbackList.getStatus(index)) {
        throw new Error("STATUS_REFRESH_READBACK_MISMATCH");
      }
    }
    return {
      statusListId: this.statusListId,
      previousDigest,
      digest: documentDigest(readback),
      previousValidFrom: new Date(previousValidFrom).toISOString(),
      validFrom,
      validUntil,
      revokedCount: revoked.length,
    };
  }

  /** Verifies a status list document was signed by this issuer's currently authorized key. */
  private async assertPublishedStatusList(
    document: Record<string, unknown>,
    options: { atValidFrom?: boolean } = {},
  ): Promise<void> {
    if (!this.documentLoader || !this.history)
      throw new Error("ISSUER_NOT_READY");
    const subject = document.credentialSubject;
    const proof = document.proof as Record<string, unknown> | undefined;
    if (
      document.id !== this.statusListId ||
      document.issuer !== this.issuerId ||
      !isRecord(subject) ||
      subject.statusPurpose !== "revocation" ||
      typeof subject.encodedList !== "string" ||
      !isRecord(proof) ||
      typeof proof.verificationMethod !== "string" ||
      this.history.getKey(proof.verificationMethod)?.state !== "active"
    ) {
      throw new Error("STATUS_LIST_INVALID");
    }
    const result = (await vc.verifyCredential({
      credential: document,
      suite: new DataIntegrityProof({ cryptosuite }),
      documentLoader: this.documentLoader,
      ...(options.atValidFrom && typeof document.validFrom === "string"
        ? { now: document.validFrom }
        : {}),
    })) as { verified?: boolean };
    if (result.verified !== true) throw new Error("STATUS_LIST_INVALID");
  }

  getTenantId(): string {
    return this.tenantId;
  }

  close(): void {
    this.ready = false;
    const errors: unknown[] = [];
    if (this.lifecycleDb) {
      try {
        this.lifecycleDb.close();
      } catch (error) {
        errors.push(error);
      }
      this.lifecycleDb = null;
    }
    this.signingKey = null;
    this.controllerDocument = null;
    for (const handle of [
      this.store,
      this.history,
      this.publisher,
      this.checkpoints,
    ]) {
      if (handle) {
        try {
          handle.close();
        } catch (error) {
          errors.push(error);
        }
      }
    }
    this.store = null;
    this.history = null;
    this.publisher = null;
    this.checkpoints = null;
    this.issuer = null;
    this.documentLoader = null;
    if (this.writerLock) {
      try {
        this.writerLock.release();
      } catch (error) {
        errors.push(error);
      }
      this.writerLock = null;
    }
    if (errors.length > 0) {
      throw new AggregateError(
        errors,
        "Failed to close issuer database handles",
      );
    }
  }

  getDir(): string {
    return this.dir;
  }
}
