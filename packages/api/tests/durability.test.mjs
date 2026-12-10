import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { test } from "node:test";
import { createInterface } from "node:readline";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { IssuerRuntime } from "../dist/issuer-runtime.js";

const tenantId = "durability-tenant";
const issuerId = `https://issuer.example/${tenantId}`;
const statusListId = `${issuerId}/status`;
const apiToken = "synthetic-process-api-token";
const childScript = fileURLToPath(
  new URL("./issuer-process.mjs", import.meta.url),
);

function makePayload(sourceVersion = "durability-source") {
  return {
    subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
    sourceVersion,
    contribution: {
      activityId: "urn:uuid:22222222-2222-4222-8222-222222222222",
      start: "2025-01-01T09:00:00Z",
      end: "2025-01-01T12:00:00Z",
      approvedMinutes: 60,
      role: "Volunteer",
      approvalMethod: "manual_review",
    },
  };
}

async function startApi(root, options = {}) {
  const child = spawn(process.execPath, [childScript], {
    env: {
      ...process.env,
      API_TOKEN: apiToken,
      BASE_DIR: join(root, "issuer"),
      CRASH_MODE: options.crashMode ?? "",
      IDEMPOTENCY_PATH: join(root, "idempotency.sqlite"),
      ISSUER_ID: issuerId,
      LEASE_MS: "1000",
      PROVISION: options.provision ? "1" : "0",
      STATUS_LIST_ID: statusListId,
      TENANT_ID: tenantId,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const lines = createInterface({ input: child.stdout });
  const ready = new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error(`API process startup timed out: ${stderr}`)),
      20_000,
    );
    lines.on("line", (line) => {
      try {
        const message = JSON.parse(line);
        if (message.ready === true) {
          clearTimeout(timer);
          resolve(message);
        }
      } catch {
        // Request logs are emitted after the startup message.
      }
    });
    child.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(
        new Error(`API process exited during startup (${code}): ${stderr}`),
      );
    });
  });
  const startup = await ready;
  return {
    child,
    base: `http://127.0.0.1:${startup.port}`,
    keyId: startup.keyId,
    stderr: () => stderr,
  };
}

async function stopApi(api) {
  if (api.child.exitCode !== null || api.child.signalCode !== null) return;
  const exited = once(api.child, "exit");
  api.child.kill("SIGTERM");
  await exited;
}

async function waitForExit(child) {
  if (child.exitCode !== null || child.signalCode !== null) {
    return { code: child.exitCode, signal: child.signalCode };
  }
  const [code, signal] = await once(child, "exit");
  return { code, signal };
}

async function issue(api, payload, key = "durability-key") {
  return fetch(`${api.base}/v1/credentials/issue`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${apiToken}`,
      "content-type": "application/json",
      "Idempotency-Key": key,
    },
    body: JSON.stringify(payload),
  });
}

async function retrieve(api, credentialId) {
  return fetch(
    `${api.base}/v1/credentials/${encodeURIComponent(credentialId)}`,
    { headers: { Authorization: `Bearer ${apiToken}` } },
  );
}

function issuanceRows(root) {
  const db = new DatabaseSync(join(root, "issuer", "issuer.sqlite"));
  try {
    return db.prepare("SELECT id, state, credential_json FROM issuance").all();
  } finally {
    db.close();
  }
}

function idempotencyRow(root) {
  const db = new DatabaseSync(join(root, "idempotency.sqlite"));
  try {
    return db
      .prepare(
        "SELECT state, sdk_credential_id FROM idempotency WHERE key='recovery-key'",
      )
      .get();
  } finally {
    db.close();
  }
}

test("durability: HTTP issue, full process restart, export, verifier, and exact replay", async () => {
  const root = await mkdtemp(join(tmpdir(), "api-process-durability-"));
  let first;
  let second;
  let verifierRuntime;
  try {
    first = await startApi(root, { provision: true });
    const keyBefore = await readFile(join(root, "issuer", "signing-key.json"));
    const payload = makePayload();
    const response = await issue(first, payload);
    assert.equal(response.status, 201);
    const issued = await response.json();
    assert.equal(
      response.headers.get("Location"),
      `/v1/credentials/${encodeURIComponent(issued.credentialId)}`,
    );
    assert.equal(response.headers.get("Cache-Control"), "no-store");

    const firstRead = await retrieve(first, issued.credentialId);
    assert.equal(firstRead.status, 200);
    const originalCredential = await firstRead.text();
    verifierRuntime = new IssuerRuntime({
      tenantId,
      issuerId,
      statusListId,
      baseDir: join(root, "issuer"),
    });
    // Single-writer ownership: a second runtime cannot open storage owned by the live API process.
    await assert.rejects(verifierRuntime.init(), /STORAGE_WRITER_LOCKED/);
    await stopApi(first);
    assert.equal(existsSync(join(root, "issuer", "issuer.sqlite")), true);
    await verifierRuntime.init();
    const firstVerification = await verifierRuntime.verifyCredential(
      JSON.parse(originalCredential),
    );
    assert.equal(firstVerification.proof, "valid");
    assert.equal(firstVerification.issuerAuthorization, "valid");
    assert.equal(firstVerification.status, "active");
    verifierRuntime.close();
    verifierRuntime = null;

    second = await startApi(root);
    assert.equal(
      await readFile(join(root, "issuer", "signing-key.json"), "utf8"),
      keyBefore.toString("utf8"),
    );
    assert.equal(second.keyId, first.keyId);

    const replay = await issue(second, payload);
    assert.equal(replay.status, 201);
    const replayed = await replay.json();
    assert.equal(replayed.credentialId, issued.credentialId);
    assert.equal(
      replay.headers.get("Location"),
      response.headers.get("Location"),
    );
    assert.equal(
      replay.headers.get("Cache-Control"),
      response.headers.get("Cache-Control"),
    );

    const afterRestart = await retrieve(second, issued.credentialId);
    assert.equal(afterRestart.status, 200);
    const credentialJson = await afterRestart.text();
    assert.equal(credentialJson, originalCredential);
    await stopApi(second);

    const rows = issuanceRows(root);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].id, issued.credentialId);
    assert.equal(rows[0].state, "active");

    const historyDb = new DatabaseSync(
      join(root, "issuer", "key-history.sqlite"),
    );
    try {
      assert.equal(
        historyDb.prepare("SELECT COUNT(*) AS count FROM key_events").get()
          .count,
        2,
      );
    } finally {
      historyDb.close();
    }
    const publisherDb = new DatabaseSync(
      join(root, "issuer", "publisher.sqlite"),
    );
    try {
      const published = publisherDb
        .prepare("SELECT id FROM published_lists")
        .all();
      assert.equal(published.length, 1);
      assert.equal(published[0].id, statusListId);
    } finally {
      publisherDb.close();
    }
    const idempotencyDb = new DatabaseSync(join(root, "idempotency.sqlite"));
    try {
      assert.equal(
        idempotencyDb.prepare("SELECT COUNT(*) AS count FROM idempotency").get()
          .count,
        1,
      );
    } finally {
      idempotencyDb.close();
    }

    verifierRuntime = new IssuerRuntime({
      tenantId,
      issuerId,
      statusListId,
      baseDir: join(root, "issuer"),
    });
    await verifierRuntime.init();
    const verification = await verifierRuntime.verifyCredential(
      JSON.parse(credentialJson),
    );
    assert.equal(verification.proof, "valid");
    assert.equal(verification.issuerAuthorization, "valid");
    assert.equal(verification.status, "active");
    verifierRuntime.close();
    verifierRuntime = null;
    assert.equal(existsSync(join(root, "issuer", "signing-key.json")), true);
  } finally {
    if (first) await stopApi(first);
    if (second) await stopApi(second);
    verifierRuntime?.close();
    await rm(root, { recursive: true, force: true });
  }
});

test("durability: startup fails closed and never regenerates missing or corrupt signing state", async () => {
  const root = await mkdtemp(join(tmpdir(), "api-provisioning-"));
  const baseDir = join(root, "issuer");
  const config = {
    tenantId,
    issuerId,
    statusListId,
    baseDir,
  };
  let runtime = new IssuerRuntime(config);
  try {
    await assert.rejects(runtime.init(), /ISSUER_PERSISTENT_STATE_MISSING/);
    assert.equal(existsSync(join(baseDir, "signing-key.json")), false);
    await assert.rejects(
      runtime.provision("other-tenant"),
      /UNAUTHORIZED_PROVISION/,
    );
    assert.equal(existsSync(join(baseDir, "signing-key.json")), false);
    await runtime.provision(tenantId);
    runtime.close();
    const corruptKey = "{broken";
    await writeFile(join(baseDir, "signing-key.json"), corruptKey, {
      mode: 0o600,
    });

    runtime = new IssuerRuntime(config);
    await assert.rejects(runtime.init());
    assert.equal(
      await readFile(join(baseDir, "signing-key.json"), "utf8"),
      corruptKey,
    );
    runtime.close();
  } finally {
    runtime.close();
    await rm(root, { recursive: true, force: true });
  }
});

for (const [crashMode, expectedCode] of [
  ["before-reservation-link", 71],
  ["before-activate", 72],
  ["after-activate", 73],
]) {
  test(`durability: subprocess recovery after ${crashMode}`, async () => {
    const root = await mkdtemp(join(tmpdir(), `api-process-${crashMode}-`));
    let crashed;
    let recovered;
    try {
      crashed = await startApi(root, {
        provision: true,
        crashMode,
      });
      await issue(crashed, makePayload(`recovery-${crashMode}`), "recovery-key")
        .then((response) => response.body?.cancel())
        .catch(() => undefined);
      const { code } = await waitForExit(crashed.child);
      assert.equal(code, expectedCode, crashed.stderr());

      const interrupted = issuanceRows(root);
      assert.equal(interrupted.length, 1);
      assert.equal(
        interrupted[0].state,
        crashMode === "after-activate" ? "active" : "reserved",
      );
      if (crashMode === "before-activate") {
        assert.equal(typeof interrupted[0].credential_json, "string");
      }
      const reservedCredentialId = interrupted[0].id;

      await new Promise((resolve) => setTimeout(resolve, 1100));
      recovered = await startApi(root);
      const response = await issue(
        recovered,
        makePayload(`recovery-${crashMode}`),
        "recovery-key",
      );
      assert.equal(response.status, 201);
      const completed = await response.json();
      assert.equal(completed.credentialId, reservedCredentialId);
      assert.equal(completed.state, "active");
      const replay = await issue(
        recovered,
        makePayload(`recovery-${crashMode}`),
        "recovery-key",
      );
      assert.equal(replay.status, 201);
      assert.equal((await replay.json()).credentialId, reservedCredentialId);
      await stopApi(recovered);
      recovered = null;

      const rows = issuanceRows(root);
      assert.equal(rows.length, 1);
      assert.equal(rows[0].state, "active");
      assert.equal(typeof rows[0].credential_json, "string");
      assert.equal(idempotencyRow(root).state, "complete");
    } finally {
      if (crashed) await stopApi(crashed);
      if (recovered) await stopApi(recovered);
      await rm(root, { recursive: true, force: true });
    }
  });
}
