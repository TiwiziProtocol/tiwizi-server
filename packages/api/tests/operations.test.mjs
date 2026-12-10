// Reference Server v0.1 operations: single-writer ownership, publication checkpoints, backup and
// restore. Real HTTP, real subprocesses, persistent SQLite and actual SDK signing.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import {
  appendFile,
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { after, test } from "node:test";
import {
  BitstringStatusList,
  createCredential,
  decodeList,
} from "@digitalbazaar/vc-bitstring-status-list";
import { createKeyHistory } from "@volunteer-protocol/sdk";
import {
  backupReference,
  exportReferenceCheckpoint,
  provisionReferenceIssuer,
  refreshReferenceStatusList,
  restoreReference,
  startReferenceServer,
  CheckpointedPublisher,
  PublicationCheckpointStore,
  publicationDigest,
  acquireWriterLock,
} from "../dist/index.js";
import { contributionDigest } from "../dist/trusted-authorization.js";
import { IssuerRuntime } from "../dist/issuer-runtime.js";

const here = dirname(fileURLToPath(import.meta.url));
const apiBin = join(here, "..", "bin", "tiwizi-api.js");
const roots = [];
after(async () => {
  for (const root of roots) await rm(root, { recursive: true, force: true });
});

const sha256 = (value) => createHash("sha256").update(value).digest("hex");
const SUBJECT = "urn:uuid:44444444-4444-4444-8444-444444444444";
const TOKEN = "synthetic-operations-operator-token";
const TENANTS = {
  a: {
    tenantId: "tenant-a",
    issuerId: "https://ops.test/issuers/a",
    statusListId: "https://ops.test/status/a",
  },
  b: {
    tenantId: "tenant-b",
    issuerId: "https://ops.test/issuers/b",
    statusListId: "https://ops.test/status/b",
  },
};

function contribution(day, minutes = 60) {
  return {
    activityId: "urn:uuid:22222222-2222-4222-8222-222222222222",
    start: `2025-02-${String(day).padStart(2, "0")}T09:00:00Z`,
    end: `2025-02-${String(day).padStart(2, "0")}T12:00:00Z`,
    approvedMinutes: minutes,
    role: "Volunteer",
    approvalMethod: "manual_review",
  };
}

const path = (id, action) =>
  `/v1/credentials/${encodeURIComponent(id)}${action ? `/${action}` : ""}`;

async function makeRoot(prefix) {
  const root = await mkdtemp(join(tmpdir(), prefix));
  roots.push(root);
  return root;
}

function configFor(root, { provision = false } = {}) {
  return {
    version: 1,
    role: "issuer",
    listen: { host: "127.0.0.1", port: 0 },
    requestTimeoutMs: 20_000,
    apiKeys: [
      {
        id: "operator",
        sha256: sha256(TOKEN),
        tenantId: "tenant-a",
        principalId: "operator-principal",
        permissions: [
          "credentials:issue",
          "credentials:read",
          "credentials:revoke",
          "credentials:correct",
        ],
        allowedIssuers: [TENANTS.a.issuerId],
      },
    ],
    issuer: {
      idempotencyPath: join(root, "idempotency.sqlite"),
      publicResources: true,
      tenants: Object.entries(TENANTS).map(([name, tenant]) => ({
        ...tenant,
        baseDir: join(root, "issuers", name),
        authorizationPath: join(root, `authorization-${name}.json`),
        ...(provision ? { provision: true } : {}),
      })),
    },
  };
}

async function writeRegistries(root) {
  const registries = {};
  for (const [name, tenant] of Object.entries(TENANTS)) {
    registries[name] = {
      version: 1,
      tenantId: tenant.tenantId,
      issuerId: tenant.issuerId,
      contributionApprovals: [],
      revocations: [],
      corrections: [],
    };
    await writeFile(
      join(root, `authorization-${name}.json`),
      JSON.stringify(registries[name]),
      { mode: 0o600 },
    );
  }
  return registries;
}

/** Provisions both tenants explicitly through the operator command path. */
async function provisionedEnvironment(prefix) {
  const root = await makeRoot(prefix);
  await mkdir(join(root, "issuers"), { mode: 0o700 });
  const registries = await writeRegistries(root);
  const config = configFor(root);
  for (const tenant of Object.values(TENANTS))
    await provisionReferenceIssuer(config, tenant.tenantId);
  const env = {
    root,
    config,
    registries,
    server: null,
    async start(cfg = env.config) {
      env.server = await startReferenceServer(cfg);
      return env.server;
    },
    async stop() {
      if (env.server) await env.server.close();
      env.server = null;
    },
    async saveRegistry(name, cfgRoot = env.root) {
      await writeFile(
        join(cfgRoot, `authorization-${name}.json`),
        JSON.stringify(registries[name]),
        { mode: 0o600 },
      );
    },
    call(method, url, { body, key, host, token = TOKEN } = {}) {
      return new Promise((resolve, reject) => {
        const payload = body === undefined ? undefined : JSON.stringify(body);
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port: env.server.port,
            method,
            path: url,
            headers: {
              ...(host ? { host } : {}),
              ...(token ? { authorization: `Bearer ${token}` } : {}),
              ...(payload ? { "content-type": "application/json" } : {}),
              ...(key ? { "idempotency-key": key } : {}),
            },
          },
          (res) => {
            let text = "";
            res.on("data", (c) => (text += c));
            res.on("end", () => {
              let json = null;
              try {
                json = JSON.parse(text);
              } catch {
                // not JSON
              }
              resolve({ status: res.statusCode, text, json });
            });
          },
        );
        req.on("error", reject);
        if (payload) req.write(payload);
        req.end();
      });
    },
    async issue(sourceVersion, value, cfgRoot = env.root) {
      registries.a.contributionApprovals.push({
        subject: SUBJECT,
        sourceVersion,
        contributionSha256: contributionDigest(value),
        principals: ["operator-principal"],
      });
      await env.saveRegistry("a", cfgRoot);
      const response = await env.call("POST", "/v1/credentials/issue", {
        body: { subject: SUBJECT, sourceVersion, contribution: value },
        key: `issue-${sourceVersion}`,
      });
      assert.equal(response.status, 201, response.text);
      return response.json.credentialId;
    },
    async revoke(id, key, cfgRoot = env.root) {
      registries.a.revocations.push({
        credentialId: id,
        reasons: ["issued_in_error"],
        principals: ["operator-principal"],
      });
      await env.saveRegistry("a", cfgRoot);
      return env.call("POST", path(id, "revoke"), {
        body: { reason: "issued_in_error" },
        key,
      });
    },
    async correct(id, sourceVersion, value, key, cfgRoot = env.root) {
      registries.a.corrections.push({
        credentialId: id,
        sourceVersion,
        principals: ["operator-principal"],
      });
      registries.a.contributionApprovals.push({
        subject: SUBJECT,
        sourceVersion,
        contributionSha256: contributionDigest(value),
        principals: ["operator-principal"],
      });
      await env.saveRegistry("a", cfgRoot);
      return env.call("POST", path(id, "correct"), {
        body: { sourceVersion, contribution: value },
        key,
      });
    },
    async statusList() {
      const response = await env.call(
        "GET",
        new URL(TENANTS.a.statusListId).pathname,
        { token: null, host: "ops.test" },
      );
      assert.equal(response.status, 200);
      return {
        document: response.json,
        list: await decodeList({
          encodedList: response.json.credentialSubject.encodedList,
        }),
      };
    },
  };
  return env;
}

function runBin(args, { cwd } = {}) {
  const child = spawn(process.execPath, [apiBin, ...args], {
    cwd,
    stdio: ["ignore", "pipe", "pipe"],
  });
  const record = { stdout: "", stderr: "", events: [] };
  const listening = new Promise((resolve) => {
    child.stdout.on("data", (chunk) => {
      record.stdout += chunk;
      for (const line of String(chunk).split("\n")) {
        if (!line.trim()) continue;
        try {
          const event = JSON.parse(line);
          record.events.push(event);
          if (event.event === "LISTENING") resolve(event);
        } catch {
          // partial line
        }
      }
    });
  });
  child.stderr.on("data", (chunk) => (record.stderr += chunk));
  const exited = new Promise((resolve) =>
    child.on("exit", (code, signal) => resolve({ code, signal })),
  );
  return { child, record, listening, exited };
}

const stderrCode = (record) => {
  const line = record.stderr.trim().split("\n").pop();
  try {
    return JSON.parse(line).code;
  } catch {
    return line;
  }
};

test("operations 1: exclusive writer ownership blocks second servers and operator commands", async () => {
  const env = await provisionedEnvironment("ops-writer-");
  const configPath = join(env.root, "config.json");
  await writeFile(configPath, JSON.stringify(env.config));
  await env.start();
  try {
    // Same process: a second server, refresh, backup and provisioning are all refused.
    await assert.rejects(
      startReferenceServer(env.config),
      /STORAGE_WRITER_LOCKED/,
    );
    await assert.rejects(
      refreshReferenceStatusList(env.config, "tenant-a"),
      /STORAGE_WRITER_LOCKED/,
    );
    await assert.rejects(
      backupReference(env.config, join(env.root, "backup")),
      /STORAGE_WRITER_LOCKED/,
    );
    assert.equal(existsSync(join(env.root, "backup")), false);
    assert.deepEqual(
      (await readdir(env.root)).filter((n) => n.includes(".partial-")),
      [],
    );
    await assert.rejects(
      provisionReferenceIssuer(env.config, "tenant-a"),
      /STORAGE_WRITER_LOCKED/,
    );
    // Separate processes: startup and refresh are refused with a fixed code.
    const second = runBin(["--config", configPath]);
    const secondExit = await second.exited;
    assert.equal(secondExit.code, 1);
    assert.equal(stderrCode(second.record), "STORAGE_WRITER_LOCKED");
    const refresh = runBin([
      "refresh-status",
      "--config",
      configPath,
      "--tenant",
      "tenant-a",
    ]);
    assert.equal((await refresh.exited).code, 1);
    assert.equal(stderrCode(refresh.record), "STORAGE_WRITER_LOCKED");
    // The diagnostic owner file names the live owner but is never used to decide ownership.
    const owner = JSON.parse(
      await readFile(
        join(env.root, "issuers/a/writer.lock.owner.json"),
        "utf8",
      ),
    );
    assert.equal(owner.pid, process.pid);
    assert.equal(owner.purpose, "server");
    // The lock database itself is never writable by others.
    assert.equal(
      (await stat(join(env.root, "issuers/a/writer.lock"))).mode & 0o077,
      0,
    );
    // The issuer still serves while the refused processes exit.
    const id = await env.issue("w-1", contribution(1));
    assert.match(id, /^urn:uuid:/);
  } finally {
    await env.stop();
  }
  // Clean shutdown releases ownership: the operator command now succeeds.
  const refreshed = await refreshReferenceStatusList(env.config, "tenant-a");
  assert.equal(refreshed.checkpoint.digest, refreshed.digest);
  assert.ok(refreshed.checkpoint.seq >= 2);
  // Lock primitive: never acquirable twice, released exactly once.
  const lock = acquireWriterLock(join(env.root, "probe.lock"), "backup");
  assert.throws(
    () => acquireWriterLock(join(env.root, "probe.lock"), "backup"),
    /STORAGE_WRITER_LOCKED/,
  );
  lock.release();
  acquireWriterLock(join(env.root, "probe.lock"), "backup").release();
});

test("operations 2: abrupt termination releases ownership without removing it by hand", async () => {
  const env = await provisionedEnvironment("ops-crash-");
  const configPath = join(env.root, "config.json");
  await writeFile(configPath, JSON.stringify(env.config));
  const first = runBin(["--config", configPath]);
  const listening = await first.listening;
  assert.equal(listening.event, "LISTENING");
  // While alive, a second process is refused.
  const contender = runBin(["--config", configPath]);
  assert.equal((await contender.exited).code, 1);
  assert.equal(stderrCode(contender.record), "STORAGE_WRITER_LOCKED");
  const ownerBefore = await readFile(
    join(env.root, "issuers/a/writer.lock.owner.json"),
    "utf8",
  );
  assert.equal(JSON.parse(ownerBefore).pid, first.child.pid);
  first.child.kill("SIGKILL");
  assert.equal((await first.exited).signal, "SIGKILL");
  // The stale diagnostic file is still there; ownership was released by the kernel, not by us.
  assert.equal(
    await readFile(join(env.root, "issuers/a/writer.lock.owner.json"), "utf8"),
    ownerBefore,
  );
  const second = runBin(["--config", configPath]);
  const relisten = await second.listening;
  assert.notEqual(relisten.pid, listening.pid);
  // Graceful shutdown on SIGTERM releases ownership as well.
  second.child.kill("SIGTERM");
  const exit = await second.exited;
  assert.equal(exit.code, 0, second.record.stderr);
  assert.ok(second.record.events.some((e) => e.event === "STOPPED"));
  const third = runBin(["--config", configPath]);
  await third.listening;
  third.child.kill("SIGTERM");
  assert.equal((await third.exited).code, 0);
});

async function signedList(bits, validFrom) {
  const list = new BitstringStatusList({ length: 131072 });
  for (const bit of bits) list.setStatus(bit, true);
  const document = await createCredential({
    id: TENANTS.a.statusListId,
    list,
    statusPurpose: "revocation",
  });
  return {
    ...document,
    issuer: TENANTS.a.issuerId,
    validFrom: new Date(validFrom).toISOString(),
    validUntil: new Date(validFrom + 3_600_000).toISOString(),
    // Stand-in proof: checkpoint ordering is tested here with a permissive verify callback;
    // cryptographic verification is exercised through the issuer runtime below.
    proof: { type: "DataIntegrityProof", marker: sha256(String(validFrom)) },
  };
}

function memoryPublisher() {
  let current = null;
  let calls = 0;
  return {
    get calls() {
      return calls;
    },
    set(document) {
      current = document;
    },
    async read() {
      return current;
    },
    async compareAndSwap(_id, expected, document) {
      calls += 1;
      const prior = current === null ? null : publicationDigest(current);
      if (prior === publicationDigest(document)) return;
      if (prior !== expected) throw new Error("PUBLICATION_CONFLICT");
      current = document;
    },
    close() {},
  };
}

test("operations 3: publication checkpoints are monotonic, reject equivocation and recover intents", async () => {
  const root = await makeRoot("ops-checkpoint-");
  const store = new PublicationCheckpointStore(
    join(root, "checkpoints.sqlite"),
    TENANTS.a.statusListId,
    { create: true },
  );
  const inner = memoryPublisher();
  const publisher = new CheckpointedPublisher(inner, store, async () => {});
  const t0 = Date.now() - 60_000;
  const d0 = await signedList([], t0);
  await publisher.withSource("provision", () =>
    publisher.compareAndSwap(TENANTS.a.statusListId, null, d0),
  );
  const d1 = await signedList([3], t0 + 1000);
  await publisher.compareAndSwap(
    TENANTS.a.statusListId,
    publicationDigest(d0),
    d1,
  );
  assert.equal(store.count(), 2);
  assert.equal(store.latest().digest, publicationDigest(d1));
  const callsBefore = inner.calls;
  // Older document with identical bits: rejected before reaching the publication store.
  const olderSameBits = await signedList([3], t0 + 500);
  await assert.rejects(
    publisher.compareAndSwap(
      TENANTS.a.statusListId,
      publicationDigest(d1),
      olderSameBits,
    ),
    /STATUS_PUBLICATION_OLDER_THAN_CHECKPOINT/,
  );
  // A different document at the same publication timestamp: equivocation.
  const equivocating = await signedList([3, 4], t0 + 1000);
  await assert.rejects(
    publisher.compareAndSwap(
      TENANTS.a.statusListId,
      publicationDigest(d1),
      equivocating,
    ),
    /STATUS_PUBLICATION_EQUIVOCATION/,
  );
  // A newer document that clears a revocation bit.
  const cleared = await signedList([], t0 + 2000);
  await assert.rejects(
    publisher.compareAndSwap(
      TENANTS.a.statusListId,
      publicationDigest(d1),
      cleared,
    ),
    /STATUS_PUBLICATION_BIT_CLEARED/,
  );
  assert.equal(inner.calls, callsBefore);
  // Re-publishing the latest document is an idempotent no-op.
  await publisher.compareAndSwap(
    TENANTS.a.statusListId,
    publicationDigest(d1),
    d1,
  );
  assert.equal(store.count(), 2);

  // Interruption between publication and checkpoint completion: the intent is completed on restart.
  const d2 = await signedList([3, 9], t0 + 3000);
  store.recordIntent(d2, "lifecycle");
  await inner.compareAndSwap(TENANTS.a.statusListId, publicationDigest(d1), d2);
  assert.equal(store.pendingIntents(), 1);
  assert.equal(
    await store.reconcile(await inner.read(), async () => {}),
    "intent_completed",
  );
  assert.equal(store.latest().digest, publicationDigest(d2));
  assert.equal(store.pendingIntents(), 0);
  // Interruption before publication: the intent is abandoned, nothing changes.
  const d3 = await signedList([3, 9, 10], t0 + 4000);
  store.recordIntent(d3, "lifecycle");
  assert.equal(
    await store.reconcile(await inner.read(), async () => {}),
    "consistent",
  );
  assert.equal(store.pendingIntents(), 0);
  assert.equal(store.latest().digest, publicationDigest(d2));
  // Rolled-back publication store (older list, identical or fewer bits): fail closed.
  inner.set(d1);
  await assert.rejects(
    store.reconcile(d1, async () => {}),
    /STATUS_PUBLICATION_ROLLBACK_DETECTED/,
  );
  // A newer document that never went through the checkpointed path: fail closed.
  const foreign = await signedList([3, 9], t0 + 9000);
  await assert.rejects(
    store.reconcile(foreign, async () => {}),
    /STATUS_PUBLICATION_UNCHECKPOINTED/,
  );
  store.close();
  // Published checkpoints are append-only at the storage layer.
  const raw = new DatabaseSync(join(root, "checkpoints.sqlite"));
  assert.throws(
    () => raw.exec("DELETE FROM publication_checkpoints"),
    /CHECKPOINT_IMMUTABLE/,
  );
  assert.throws(
    () =>
      raw.exec(
        "UPDATE publication_checkpoints SET valid_from=0 WHERE state='published'",
      ),
    /CHECKPOINT_IMMUTABLE/,
  );
  raw.close();
});

test("operations 4: checkpoint history survives restart and missing or corrupt storage fails closed", async () => {
  const env = await provisionedEnvironment("ops-history-");
  await env.start();
  const id = await env.issue("h-1", contribution(2));
  const revoked = await env.revoke(id, "h-revoke");
  assert.equal(revoked.status, 200, revoked.text);
  await env.stop();
  const afterRevoke = exportReferenceCheckpoint(env.config, "tenant-a");
  assert.equal(afterRevoke.seq, 2);
  const refreshed = await refreshReferenceStatusList(env.config, "tenant-a");
  assert.equal(refreshed.checkpoint.seq, 3);
  assert.ok(
    Date.parse(refreshed.checkpoint.validFrom) >
      Date.parse(afterRevoke.validFrom),
  );
  // Restart preserves the monotonic history and the identity.
  await env.start();
  const { document, list } = await env.statusList();
  assert.equal(publicationDigest(document), refreshed.digest);
  assert.equal(list.getStatus(0), true);
  await env.stop();
  const runtime = new IssuerRuntime({
    ...TENANTS.a,
    baseDir: join(env.root, "issuers/a"),
  });
  await runtime.init();
  assert.equal(runtime.lastReconciliation, "consistent");
  assert.equal(runtime.publicationCheckpointCount(), 3);
  runtime.close();

  // Missing checkpoint storage: refused, never silently re-created.
  const checkpointPath = join(
    env.root,
    "issuers/a/publication-checkpoints.sqlite",
  );
  const saved = await readFile(checkpointPath);
  await rm(checkpointPath);
  await assert.rejects(
    startReferenceServer(env.config),
    /ISSUER_PERSISTENT_STATE_MISSING/,
  );
  assert.equal(existsSync(checkpointPath), false);
  // Corrupt checkpoint storage.
  await writeFile(checkpointPath, Buffer.alloc(saved.length, 7));
  await assert.rejects(
    startReferenceServer(env.config),
    /PUBLICATION_CHECKPOINTS_CORRUPT|ISSUER_PERSISTENT_STATE_CORRUPT/,
  );
  await writeFile(checkpointPath, saved);
  // Missing signing key.
  const keyPath = join(env.root, "issuers/a/signing-key.json");
  const key = await readFile(keyPath);
  await rm(keyPath);
  await assert.rejects(
    startReferenceServer(env.config),
    /ISSUER_PERSISTENT_STATE_MISSING/,
  );
  await writeFile(keyPath, key, { mode: 0o600 });
  // Corrupt issuance storage.
  const issuancePath = join(env.root, "issuers/a/issuer.sqlite");
  const issuance = await readFile(issuancePath);
  await writeFile(issuancePath, Buffer.alloc(issuance.length, 3));
  await assert.rejects(
    startReferenceServer(env.config),
    /ISSUER_PERSISTENT_STATE_CORRUPT/,
  );
  await writeFile(issuancePath, issuance);
  // Restored files: the issuer starts again with the same identity.
  await env.start();
  const again = await env.call("GET", path(id));
  assert.equal(again.status, 404); // revoked credentials are not exportable
  await env.stop();
});

async function treeModes(root) {
  const modes = {};
  const walk = async (dir, prefix) => {
    for (const item of await readdir(dir, { withFileTypes: true })) {
      const name = prefix ? `${prefix}/${item.name}` : item.name;
      const full = join(dir, item.name);
      modes[name] = (await stat(full)).mode & 0o777;
      if (item.isDirectory()) await walk(full, name);
    }
  };
  modes["."] = (await stat(root)).mode & 0o777;
  await walk(root, "");
  return modes;
}

test("operations 5: backup and restore into a separate environment preserve credentials and lifecycle", async () => {
  const env = await provisionedEnvironment("ops-backup-");
  await env.start();
  const active = await env.issue("b-1", contribution(3));
  const toRevoke = await env.issue("b-2", contribution(4));
  const toCorrect = await env.issue("b-3", contribution(5));
  assert.equal((await env.revoke(toRevoke, "b-revoke")).status, 200);
  const corrected = await env.correct(
    toCorrect,
    "b-3-fixed",
    contribution(5, 120),
    "b-correct",
  );
  assert.equal(corrected.status, 201, corrected.text);
  const replacement = corrected.json.credentialId;
  const originals = {};
  for (const id of [active, replacement])
    originals[id] = (await env.call("GET", path(id))).text;
  const statusBefore = await env.statusList();
  await env.stop();

  const backupDir = join(env.root, "backup-1");
  const backup = await backupReference(env.config, backupDir);
  assert.equal(backup.directory, backupDir);
  // Private material is never readable by group or others.
  for (const [name, mode] of Object.entries(await treeModes(backupDir)))
    assert.equal(mode & 0o077, 0, `${name} ${mode.toString(8)}`);
  const manifest = JSON.parse(
    await readFile(join(backupDir, "manifest.json"), "utf8"),
  );
  assert.equal(
    sha256(await readFile(join(backupDir, "manifest.json"))),
    backup.manifestSha256,
  );
  const tenantA = manifest.issuer.tenants.find(
    (t) => t.tenantId === "tenant-a",
  );
  assert.equal(tenantA.credentials, 4);
  assert.equal(
    tenantA.checkpoint.digest,
    publicationDigest(statusBefore.document),
  );
  assert.deepEqual(Object.keys(tenantA.files).sort(), [
    "authorization.json",
    "controller.json",
    "issuer.sqlite",
    "key-history.sqlite",
    "publication-checkpoints.sqlite",
    "publisher.sqlite",
    "signing-key.json",
  ]);
  // Snapshots are self-contained SQLite databases, not copies of live WAL/journal files.
  const files = await readdir(join(backupDir, "issuer-0"));
  assert.ok(!files.some((f) => /-(wal|shm|journal)$/.test(f)), files.join());

  // Restore into a separate environment with different paths.
  const target = await makeRoot("ops-restore-");
  await mkdir(join(target, "issuers"), { mode: 0o700 });
  const targetConfig = configFor(target);
  const restored = await restoreReference(targetConfig, backupDir, {
    manifestSha256: backup.manifestSha256,
    externalCheckpoints: [exportReferenceCheckpoint(env.config, "tenant-a")],
  });
  assert.equal(restored.issuer.length, 2);
  assert.equal(
    restored.issuer.find((t) => t.tenantId === "tenant-a").credentials,
    4,
  );
  assert.equal(
    (await stat(join(target, "issuers/a/signing-key.json"))).mode & 0o077,
    0,
  );
  env.root = target;
  env.config = targetConfig;
  await env.start();
  try {
    // Original identifiers, proofs and status are retained byte-for-byte.
    for (const [id, text] of Object.entries(originals)) {
      const read = await env.call("GET", path(id));
      assert.equal(read.status, 200);
      assert.equal(read.text, text);
    }
    assert.equal((await env.call("GET", path(toRevoke))).status, 404);
    assert.equal((await env.call("GET", path(toCorrect))).status, 404);
    const statusAfter = await env.statusList();
    assert.equal(
      publicationDigest(statusAfter.document),
      publicationDigest(statusBefore.document),
    );
    // Completed lifecycle replays are preserved by the restored idempotency records.
    const replay = await env.call("POST", path(toRevoke, "revoke"), {
      body: { reason: "issued_in_error" },
      key: "b-revoke",
    });
    assert.equal(replay.status, 200);
    // The complete lifecycle works on restored storage.
    const fresh = await env.issue("b-4", contribution(6));
    const correctedAgain = await env.correct(
      active,
      "b-1-fixed",
      contribution(3, 90),
      "b-correct-2",
    );
    assert.equal(correctedAgain.status, 201, correctedAgain.text);
    const revokedFresh = await env.revoke(fresh, "b-revoke-2");
    assert.equal(revokedFresh.status, 200, revokedFresh.text);
    const { list } = await env.statusList();
    for (const index of [1, 2])
      assert.equal(list.getStatus(index), true, `bit ${index}`);
  } finally {
    await env.stop();
  }
  const runtime = new IssuerRuntime({
    ...TENANTS.a,
    baseDir: join(target, "issuers/a"),
  });
  await runtime.init();
  const record = runtime.getStore().get(active);
  const verified = await runtime.verifyCredential(
    JSON.parse(record.credential_json),
  );
  assert.equal(verified.proof, "valid");
  assert.equal(verified.issuerAuthorization, "valid");
  assert.equal(verified.status, "revoked");
  runtime.close();
});

test("operations 6: restore fails closed on missing, corrupt, unsafe or inconsistent backups", async () => {
  const env = await provisionedEnvironment("ops-restore-fail-");
  await env.start();
  await env.issue("f-1", contribution(7));
  await env.stop();
  const backupDir = join(env.root, "backup");
  const backup = await backupReference(env.config, backupDir);
  const later = await refreshReferenceStatusList(env.config, "tenant-a");

  let attempt = 0;
  const freshTarget = async () => {
    const target = join(env.root, `target-${(attempt += 1)}`);
    await mkdir(join(target, "issuers"), { recursive: true, mode: 0o700 });
    return { target, config: configFor(target) };
  };
  const copyBackup = async (name) => {
    const copy = join(env.root, name);
    await mkdir(copy, { mode: 0o700 });
    for (const [file, mode] of Object.entries(await treeModes(backupDir))) {
      if (file === ".") continue;
      const source = join(backupDir, file);
      if ((await stat(source)).isDirectory())
        await mkdir(join(copy, file), { mode: 0o700 });
      else await writeFile(join(copy, file), await readFile(source), { mode });
    }
    return copy;
  };
  const expectFailure = async (dir, pattern, options = {}) => {
    const { target, config } = await freshTarget();
    await assert.rejects(restoreReference(config, dir, options), pattern);
    // Nothing is left behind in the target environment.
    assert.deepEqual(await readdir(join(target, "issuers")), []);
    assert.equal(existsSync(join(target, "idempotency.sqlite")), false);
    assert.equal(existsSync(join(target, "authorization-a.json")), false);
  };

  // Missing component.
  const missing = await copyBackup("missing");
  await rm(join(missing, "issuer-0/signing-key.json"));
  await expectFailure(missing, /BACKUP_COMPONENT_MISSING/);
  // Corrupted component.
  const corrupt = await copyBackup("corrupt");
  await appendFile(join(corrupt, "issuer-0/publisher.sqlite"), "x");
  await expectFailure(corrupt, /BACKUP_COMPONENT_CORRUPT/);
  // Unsafe permissions on private material.
  const unsafe = await copyBackup("unsafe");
  await chmod(join(unsafe, "issuer-0/signing-key.json"), 0o644);
  await expectFailure(unsafe, /BACKUP_PERMISSIONS_UNSAFE/);
  // Unexpected extra file.
  const extra = await copyBackup("extra");
  await writeFile(join(extra, "issuer-0/notes.txt"), "x", { mode: 0o600 });
  await expectFailure(extra, /BACKUP_UNEXPECTED_FILE/);
  // Manifest substituted after the operator recorded its digest.
  await expectFailure(backupDir, /BACKUP_MANIFEST_DIGEST_MISMATCH/, {
    manifestSha256: "0".repeat(64),
  });
  // Internally consistent manifest over inconsistent components (another tenant's controller).
  const swapped = await copyBackup("swapped");
  const manifest = JSON.parse(
    await readFile(join(swapped, "manifest.json"), "utf8"),
  );
  const other = await readFile(join(swapped, "issuer-1/controller.json"));
  await writeFile(join(swapped, "issuer-0/controller.json"), other, {
    mode: 0o600,
  });
  manifest.issuer.tenants[0].files["controller.json"].sha256 = sha256(other);
  manifest.issuer.tenants[0].files["controller.json"].bytes = other.length;
  await writeFile(join(swapped, "manifest.json"), JSON.stringify(manifest), {
    mode: 0o600,
  });
  await expectFailure(
    swapped,
    /ISSUER_SIGNING_KEY_MISMATCH|ISSUER_CONTROLLER_KEY_MISMATCH/,
  );
  // Target configuration describing different identifiers.
  {
    const { target, config } = await freshTarget();
    config.issuer.tenants[0].issuerId = "https://ops.test/issuers/other";
    await assert.rejects(
      restoreReference(config, backupDir),
      /BACKUP_TENANT_MISMATCH/,
    );
    assert.deepEqual(await readdir(join(target, "issuers")), []);
  }
  // Backup older than an externally recorded checkpoint (whole-storage rollback guard).
  await expectFailure(backupDir, /RESTORE_OLDER_THAN_EXTERNAL_CHECKPOINT/, {
    externalCheckpoints: [later.checkpoint],
  });
  // Restore never overwrites an existing environment.
  await assert.rejects(
    restoreReference(env.config, backupDir),
    /RESTORE_TARGET_NOT_EMPTY/,
  );
  // A clean restore of the same backup still succeeds.
  const { config } = await freshTarget();
  const ok = await restoreReference(config, backupDir, {
    manifestSha256: backup.manifestSha256,
  });
  assert.equal(ok.issuer.length, 2);
});

test("operations 7: verifier backup captures rollback observations and trusted histories", async () => {
  const root = await makeRoot("ops-verifier-backup-");
  const historyPath = join(root, "history.sqlite");
  const history = createKeyHistory({
    path: historyPath,
    tenantId: "verifier-a",
    issuer: TENANTS.a.issuerId,
    authorize: () => true,
  });
  history.close();
  await writeFile(join(root, "ca.pem"), "synthetic", { mode: 0o600 });
  await mkdir(join(root, "rollback"), { mode: 0o700 });
  const tenant = {
    tenantId: "verifier-a",
    policyId: "policy-a",
    issuers: [
      {
        issuer: TENANTS.a.issuerId,
        historyPath,
        allowedUrls: [TENANTS.a.issuerId, TENANTS.a.statusListId],
      },
    ],
    allowedOrigins: ["https://ops.test"],
    trustedCertificateAuthoritiesPath: join(root, "ca.pem"),
    rollbackDirectory: join(root, "rollback"),
    maxStatusAgeMs: 600_000,
  };
  const config = {
    version: 1,
    role: "verifier",
    apiKeys: [
      {
        id: "v",
        sha256: sha256("v"),
        tenantId: "verifier-a",
        principalId: "v",
        permissions: ["credentials:verify"],
      },
    ],
    verifier: { tenants: [tenant] },
  };
  const backup = await backupReference(config, join(root, "backup"));
  assert.equal(backup.manifest.verifier.tenants[0].rollback, null);
  assert.equal(backup.manifest.verifier.tenants[0].histories.length, 1);
  const target = join(root, "restored");
  await mkdir(target, { mode: 0o700 });
  const restoredConfig = {
    ...config,
    verifier: {
      tenants: [
        {
          ...tenant,
          issuers: [
            {
              ...tenant.issuers[0],
              historyPath: join(target, "history.sqlite"),
            },
          ],
          rollbackDirectory: join(target, "rollback"),
        },
      ],
    },
  };
  const restored = await restoreReference(restoredConfig, join(root, "backup"));
  assert.deepEqual(restored.verifier, [
    { tenantId: "verifier-a", policyId: "policy-a" },
  ]);
  assert.equal(existsSync(join(target, "history.sqlite")), true);
});
