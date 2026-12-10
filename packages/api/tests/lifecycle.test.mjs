// API 05 lifecycle: revocation, correction, durable operations, public resources and refresh.
// Real HTTP against the reference server with persistent SQLite and actual SDK signing.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, test } from "node:test";
import { decodeList } from "@digitalbazaar/vc-bitstring-status-list";
import { requestRevocation } from "@volunteer-protocol/sdk";
import {
  startReferenceServer,
  validateReferenceConfig,
  refreshReferenceStatusList,
} from "../dist/reference-server.js";
import { createSecuredApp } from "../dist/app.js";
import { ApiKeyAuthenticator, InMemoryApiKeyStore } from "../dist/index.js";
import { SqliteIdempotencyStore } from "../dist/idempotency-sqlite.js";
import { contributionDigest } from "../dist/trusted-authorization.js";
import { IssuerRuntime } from "../dist/issuer-runtime.js";

const roots = [];
after(async () => {
  for (const root of roots) await rm(root, { recursive: true, force: true });
});

const sha256 = (value) => createHash("sha256").update(value).digest("hex");
const SUBJECT = "urn:uuid:33333333-3333-4333-8333-333333333333";
const TOKENS = {
  operator: "synthetic-lifecycle-operator-token",
  reader: "synthetic-lifecycle-reader-token",
  otherIssuer: "synthetic-lifecycle-other-issuer-token",
  tenantB: "synthetic-lifecycle-tenant-b-token",
};

function contribution(day, minutes = 60) {
  return {
    activityId: "urn:uuid:22222222-2222-4222-8222-222222222222",
    start: `2025-01-${String(day).padStart(2, "0")}T09:00:00Z`,
    end: `2025-01-${String(day).padStart(2, "0")}T12:00:00Z`,
    approvedMinutes: minutes,
    role: "Volunteer",
    approvalMethod: "manual_review",
  };
}

async function createEnv() {
  const root = await mkdtemp(join(tmpdir(), "api-lifecycle-"));
  roots.push(root);
  const tenants = {
    a: {
      tenantId: "tenant-a",
      issuerId: "https://issuer.test/issuers/a",
      statusListId: "https://issuer.test/status/a",
    },
    b: {
      tenantId: "tenant-b",
      issuerId: "https://issuer.test/issuers/b",
      statusListId: "https://issuer.test/status/b",
    },
  };
  const registries = {};
  for (const [name, tenant] of Object.entries(tenants)) {
    registries[name] = {
      path: join(root, `authorization-${name}.json`),
      value: {
        version: 1,
        tenantId: tenant.tenantId,
        issuerId: tenant.issuerId,
        contributionApprovals: [],
        revocations: [],
        corrections: [],
      },
    };
  }
  const saveRegistry = async (name) => {
    await writeFile(
      registries[name].path,
      JSON.stringify(registries[name].value),
    );
    await chmod(registries[name].path, 0o644);
  };
  await saveRegistry("a");
  await saveRegistry("b");
  const key = (id, token, tenant, permissions, allowedIssuers) => ({
    id,
    sha256: sha256(token),
    tenantId: tenant.tenantId,
    principalId: `${id}-principal`,
    permissions,
    allowedIssuers,
  });
  const config = {
    version: 1,
    role: "issuer",
    requestTimeoutMs: 20_000,
    apiKeys: [
      key(
        "operator",
        TOKENS.operator,
        tenants.a,
        [
          "credentials:issue",
          "credentials:read",
          "credentials:revoke",
          "credentials:correct",
        ],
        [tenants.a.issuerId],
      ),
      key(
        "reader",
        TOKENS.reader,
        tenants.a,
        ["credentials:read"],
        [tenants.a.issuerId],
      ),
      key(
        "other-issuer",
        TOKENS.otherIssuer,
        tenants.a,
        ["credentials:revoke", "credentials:correct"],
        ["https://issuer.test/issuers/elsewhere"],
      ),
      key(
        "tenant-b",
        TOKENS.tenantB,
        tenants.b,
        ["credentials:revoke", "credentials:correct", "credentials:issue"],
        [tenants.b.issuerId],
      ),
    ],
    issuer: {
      idempotencyPath: join(root, "idempotency.sqlite"),
      publicResources: true,
      tenants: Object.entries(tenants).map(([name, tenant]) => ({
        ...tenant,
        baseDir: join(root, `issuer-${name}`),
        provision: true,
        authorizationPath: registries[name].path,
      })),
    },
  };
  const server = await startReferenceServer(config);
  const env = {
    root,
    config,
    tenants,
    registries,
    server,
    async restart() {
      await env.server.close();
      env.server = await startReferenceServer({
        ...config,
        issuer: {
          ...config.issuer,
          tenants: config.issuer.tenants.map((tenant) => ({
            ...tenant,
            provision: false,
          })),
        },
      });
    },
    async approve(
      name,
      sourceVersion,
      value,
      principal = "operator-principal",
    ) {
      registries[name].value.contributionApprovals.push({
        subject: SUBJECT,
        sourceVersion,
        contributionSha256: contributionDigest(value),
        principals: [principal],
      });
      await saveRegistry(name);
    },
    async allowRevocation(name, credentialId, reasons = ["issued_in_error"]) {
      registries[name].value.revocations.push({
        credentialId,
        reasons,
        principals: ["operator-principal", "tenant-b-principal"],
      });
      await saveRegistry(name);
    },
    async allowCorrection(name, credentialId, sourceVersion) {
      registries[name].value.corrections.push({
        credentialId,
        sourceVersion,
        principals: ["operator-principal", "tenant-b-principal"],
      });
      await saveRegistry(name);
    },
    saveRegistry,
    async call(
      method,
      path,
      { token = TOKENS.operator, body, key, host, raw } = {},
    ) {
      return new Promise((resolve, reject) => {
        const payload =
          raw ?? (body === undefined ? undefined : JSON.stringify(body));
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port: env.server.port,
            method,
            path,
            headers: {
              ...(host ? { host } : {}),
              ...(token ? { authorization: `Bearer ${token}` } : {}),
              ...(payload !== undefined
                ? { "content-type": "application/json" }
                : {}),
              ...(key ? { "idempotency-key": key } : {}),
            },
          },
          (res) => {
            let text = "";
            res.on("data", (chunk) => (text += chunk));
            res.on("end", () => {
              let json = null;
              try {
                json = JSON.parse(text);
              } catch {
                // not JSON
              }
              resolve({
                status: res.statusCode,
                headers: res.headers,
                text,
                json,
              });
            });
          },
        );
        req.on("error", reject);
        if (payload !== undefined) req.write(payload);
        req.end();
      });
    },
    async issue(name, sourceVersion, value, token = TOKENS.operator) {
      await env.approve(
        name,
        sourceVersion,
        value,
        name === "a" ? "operator-principal" : "tenant-b-principal",
      );
      const response = await env.call("POST", "/v1/credentials/issue", {
        token,
        body: { subject: SUBJECT, sourceVersion, contribution: value },
        key: `issue-${sourceVersion}`,
      });
      assert.equal(response.status, 201, response.text);
      return response.json.credentialId;
    },
    issuerDb(name) {
      return new DatabaseSync(join(root, `issuer-${name}`, "issuer.sqlite"), {
        readOnly: true,
      });
    },
    async statusBits(name, indices) {
      const response = await env.call(
        "GET",
        new URL(tenants[name].statusListId).pathname,
        { token: null, host: "issuer.test" },
      );
      assert.equal(response.status, 200);
      const list = await decodeList({
        encodedList: response.json.credentialSubject.encodedList,
      });
      return {
        document: response.json,
        bits: indices.map((i) => list.getStatus(i)),
      };
    },
  };
  return env;
}

const path = (id, action) =>
  `/v1/credentials/${encodeURIComponent(id)}${action ? `/${action}` : ""}`;

test("lifecycle 1: revocation requires authentication, permission, issuer and trusted authorization", async () => {
  const env = await createEnv();
  try {
    const id = await env.issue("a", "auth-1", contribution(1));
    const body = { reason: "issued_in_error" };
    assert.equal(
      (
        await env.call("POST", path(id, "revoke"), {
          token: null,
          body,
          key: "k",
        })
      ).status,
      401,
    );
    assert.equal(
      (
        await env.call("POST", path(id, "revoke"), {
          token: TOKENS.reader,
          body,
          key: "k",
        })
      ).status,
      403,
    );
    const otherIssuer = await env.call("POST", path(id, "revoke"), {
      token: TOKENS.otherIssuer,
      body,
      key: "k",
    });
    assert.equal(otherIssuer.status, 403);
    // Authenticated and permitted, but the operator registry has not authorized it.
    const denied = await env.call("POST", path(id, "revoke"), {
      body,
      key: "k",
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.error.message, "Revocation not authorized");
    // Caller-supplied approval and unknown fields are rejected, never honored.
    for (const bad of [
      { reason: "issued_in_error", approved: true },
      { reason: "because" },
      {},
    ]) {
      const response = await env.call("POST", path(id, "revoke"), {
        body: bad,
        key: "k",
      });
      assert.equal(response.status, 400, JSON.stringify(bad));
    }
    await env.allowRevocation("a", id);
    const noKey = await env.call("POST", path(id, "revoke"), { body });
    assert.equal(noKey.status, 400);
    const db = env.issuerDb("a");
    assert.equal(
      db.prepare("SELECT state FROM issuance WHERE id=?").get(id).state,
      "active",
    );
    db.close();
  } finally {
    await env.server.close();
  }
});

test("lifecycle 2: revocation publishes a verified status list and is idempotent", async () => {
  const env = await createEnv();
  try {
    const id = await env.issue("a", "rev-1", contribution(2));
    await env.allowRevocation("a", id, ["issued_in_error", "superseded"]);
    const before = await env.statusBits("a", [0]);
    assert.deepEqual(before.bits, [false]);
    const revoked = await env.call("POST", path(id, "revoke"), {
      body: { reason: "issued_in_error" },
      key: "revoke-1",
    });
    assert.equal(revoked.status, 200, revoked.text);
    assert.equal(revoked.json.state, "revoked");
    assert.equal(revoked.headers.location, undefined);
    assert.equal(revoked.headers["cache-control"], "no-store");
    const after = await env.statusBits("a", [0]);
    assert.deepEqual(after.bits, [true]);
    assert.ok(
      Date.parse(after.document.validFrom) >
        Date.parse(before.document.validFrom),
    );
    assert.equal(
      revoked.json.statusListDigest,
      sha256(JSON.stringify(after.document)),
    );
    // The original signed credential is preserved, never deleted or modified.
    const db = env.issuerDb("a");
    const row = db
      .prepare("SELECT state, credential_json FROM issuance WHERE id=?")
      .get(id);
    assert.equal(row.state, "revoked");
    assert.equal(JSON.parse(row.credential_json).id, id);
    db.close();
    assert.equal(
      (await env.call("GET", path(id), { token: TOKENS.operator })).status,
      404,
    );
    // Same key: identical replay. Another key: safe, same final state. Same key, other body: conflict.
    const replay = await env.call("POST", path(id, "revoke"), {
      body: { reason: "issued_in_error" },
      key: "revoke-1",
    });
    assert.deepEqual(replay.json, revoked.json);
    const again = await env.call("POST", path(id, "revoke"), {
      body: { reason: "superseded" },
      key: "revoke-2",
    });
    assert.equal(again.status, 200);
    assert.equal(again.json.state, "revoked");
    const conflict = await env.call("POST", path(id, "revoke"), {
      body: { reason: "superseded" },
      key: "revoke-1",
    });
    assert.equal(conflict.status, 409);
    // Repeated revocations never republish the list.
    assert.equal(
      (await env.statusBits("a", [0])).document.validFrom,
      after.document.validFrom,
    );
  } finally {
    await env.server.close();
  }
});

test("lifecycle 3: cross-tenant, unknown and malformed targets are not found", async () => {
  const env = await createEnv();
  try {
    const id = await env.issue("a", "xt-1", contribution(3));
    await env.allowRevocation("a", id);
    await env.allowRevocation("b", id);
    const crossTenant = await env.call("POST", path(id, "revoke"), {
      token: TOKENS.tenantB,
      body: { reason: "issued_in_error" },
      key: "cross",
    });
    assert.equal(crossTenant.status, 404);
    const unknown = await env.call(
      "POST",
      path("urn:uuid:99999999-9999-4999-8999-999999999999", "revoke"),
      { body: { reason: "issued_in_error" }, key: "unknown" },
    );
    assert.equal(unknown.status, 404);
    const malformed = await env.call(
      "POST",
      "/v1/credentials/..%2F..%2Fetc/revoke",
      {
        body: { reason: "issued_in_error" },
        key: "bad",
      },
    );
    assert.equal(malformed.status, 404);
    const db = env.issuerDb("a");
    assert.equal(
      db.prepare("SELECT state FROM issuance WHERE id=?").get(id).state,
      "active",
    );
    db.close();
  } finally {
    await env.server.close();
  }
});

test("lifecycle 4: correction revokes the original, activates one replacement, never duplicates", async () => {
  const env = await createEnv();
  try {
    const id = await env.issue("a", "cor-1", contribution(4));
    const fixed = contribution(4, 120);
    await env.allowCorrection("a", id, "cor-1-fixed");
    // Correction authorization alone is not enough: the corrected contribution must be approved.
    const unapproved = await env.call("POST", path(id, "correct"), {
      body: { sourceVersion: "cor-1-fixed", contribution: fixed },
      key: "correct-1",
    });
    assert.equal(unapproved.status, 403);
    await env.approve("a", "cor-1-fixed", fixed);
    const corrected = await env.call("POST", path(id, "correct"), {
      body: { sourceVersion: "cor-1-fixed", contribution: fixed },
      key: "correct-1",
    });
    assert.equal(corrected.status, 201, corrected.text);
    assert.equal(corrected.json.replacesCredentialId, id);
    assert.equal(corrected.json.originalState, "revoked");
    assert.equal(corrected.json.state, "active");
    const replacementId = corrected.json.credentialId;
    assert.equal(corrected.headers.location, path(replacementId));
    const exported = await env.call("GET", path(replacementId));
    assert.equal(exported.status, 200);
    assert.equal(
      exported.json.credentialSubject.contribution.approvedMinutes,
      120,
    );
    assert.equal((await env.call("GET", path(id))).status, 404);
    const bits = await env.statusBits("a", [
      Number(corrected.json.originalStatusListIndex),
      Number(corrected.json.statusListIndex),
    ]);
    assert.deepEqual(bits.bits, [true, false]);
    // Replays and different keys never create a second replacement.
    const replay = await env.call("POST", path(id, "correct"), {
      body: { sourceVersion: "cor-1-fixed", contribution: fixed },
      key: "correct-1",
    });
    assert.deepEqual(replay.json, corrected.json);
    const second = await env.call("POST", path(id, "correct"), {
      body: { sourceVersion: "cor-1-fixed", contribution: fixed },
      key: "correct-2",
    });
    assert.equal(second.status, 409);
    const db = env.issuerDb("a");
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM corrections WHERE old_id=?").get(id)
        .n,
      1,
    );
    assert.equal(
      db
        .prepare("SELECT COUNT(*) AS n FROM issuance WHERE subject=?")
        .get(SUBJECT).n,
      2,
    );
    const original = db
      .prepare("SELECT state, credential_json FROM issuance WHERE id=?")
      .get(id);
    assert.equal(original.state, "revoked");
    assert.equal(
      JSON.parse(original.credential_json).credentialSubject.contribution
        .approvedMinutes,
      60,
    );
    db.close();
  } finally {
    await env.server.close();
  }
});

test("lifecycle 5: concurrent correction and revocation of one credential cannot both win", async () => {
  const env = await createEnv();
  try {
    const id = await env.issue("a", "race-1", contribution(5));
    const fixed = contribution(5, 90);
    await env.allowRevocation("a", id);
    await env.allowCorrection("a", id, "race-1-fixed");
    await env.approve("a", "race-1-fixed", fixed);
    const [revoke, correct] = await Promise.all([
      env.call("POST", path(id, "revoke"), {
        body: { reason: "issued_in_error" },
        key: "race-revoke",
      }),
      env.call("POST", path(id, "correct"), {
        body: { sourceVersion: "race-1-fixed", contribution: fixed },
        key: "race-correct",
      }),
    ]);
    const statuses = [revoke.status, correct.status].sort();
    assert.ok(
      (statuses[0] === 200 || statuses[0] === 201) && statuses[1] === 409,
      `${revoke.status} ${revoke.text} / ${correct.status} ${correct.text}`,
    );
    const db = env.issuerDb("a");
    assert.equal(
      db.prepare("SELECT state FROM issuance WHERE id=?").get(id).state,
      "revoked",
    );
    const corrections = db
      .prepare("SELECT COUNT(*) AS n FROM corrections WHERE old_id=?")
      .get(id).n;
    assert.equal(corrections, correct.status === 201 ? 1 : 0);
    assert.equal(
      db
        .prepare(
          "SELECT COUNT(*) AS n FROM publication_outbox WHERE state='pending'",
        )
        .get().n,
      0,
    );
    db.close();
  } finally {
    await env.server.close();
  }
});

test("lifecycle 6: an actual publication failure leaves a durable pending operation that recovers", async () => {
  const env = await createEnv();
  try {
    const id = await env.issue("a", "fail-1", contribution(6));
    await env.allowRevocation("a", id);
    // Dependency fault: another connection holds the publisher's write lock.
    const lock = new DatabaseSync(
      join(env.root, "issuer-a", "publisher.sqlite"),
    );
    lock.exec("PRAGMA busy_timeout=0; BEGIN IMMEDIATE");
    let pending;
    try {
      pending = await env.call("POST", path(id, "revoke"), {
        body: { reason: "issued_in_error" },
        key: "fail-revoke",
      });
    } finally {
      lock.exec("ROLLBACK");
      lock.close();
    }
    assert.equal(pending.status, 202, pending.text);
    assert.equal(pending.json.code, "REVOCATION_PENDING");
    assert.equal(pending.json.phase, "revocation_requested");
    assert.equal(pending.headers["retry-after"], "2");
    assert.deepEqual((await env.statusBits("a", [0])).bits, [false]);
    const db = env.issuerDb("a");
    assert.equal(
      db.prepare("SELECT state FROM issuance WHERE id=?").get(id).state,
      "correction_pending",
    );
    db.close();
    const retried = await env.call("POST", path(id, "revoke"), {
      body: { reason: "issued_in_error" },
      key: "fail-revoke",
    });
    assert.equal(retried.status, 200, retried.text);
    assert.deepEqual((await env.statusBits("a", [0])).bits, [true]);
  } finally {
    await env.server.close();
  }
});

test("lifecycle 7: restart recovery completes a recorded operation without the client", async () => {
  const env = await createEnv();
  try {
    const id = await env.issue("a", "rec-1", contribution(7));
    await env.allowRevocation("a", id);
    const lock = new DatabaseSync(
      join(env.root, "issuer-a", "publisher.sqlite"),
    );
    lock.exec("PRAGMA busy_timeout=0; BEGIN IMMEDIATE");
    let pending;
    try {
      pending = await env.call("POST", path(id, "revoke"), {
        body: { reason: "issued_in_error" },
        key: "rec-revoke",
      });
    } finally {
      lock.exec("ROLLBACK");
      lock.close();
    }
    assert.equal(pending.status, 202);
    await env.restart();
    assert.deepEqual(env.server.recovery, {
      completed: 1,
      pending: 0,
      codes: [],
    });
    assert.deepEqual((await env.statusBits("a", [0])).bits, [true]);
    const store = new SqliteIdempotencyStore(env.config.issuer.idempotencyPath);
    assert.equal(
      store.getLifecycle("tenant-a", env.tenants.a.issuerId, id).phase,
      "completed",
    );
    await store.close();
    const replay = await env.call("POST", path(id, "revoke"), {
      body: { reason: "issued_in_error" },
      key: "rec-revoke",
    });
    assert.equal(replay.status, 200);
  } finally {
    await env.server.close();
  }
});

test("lifecycle 8: lifecycle operation records bind target, move forward only, keep replacements", async () => {
  const root = await mkdtemp(join(tmpdir(), "api-lifecycle-store-"));
  roots.push(root);
  const store = new SqliteIdempotencyStore(join(root, "idem.sqlite"));
  const base = {
    tenantId: "t",
    issuer: "https://issuer.test/i",
    targetId: "urn:uuid:11111111-1111-4111-8111-111111111111",
    action: "correct",
    principalId: "p",
    idempotencyKey: "k1",
    requestDigest: "d1",
    request: { synthetic: true },
    reason: null,
  };
  assert.equal(store.beginLifecycle(base).state, "created");
  assert.equal(store.beginLifecycle(base).state, "existing");
  assert.equal(
    store.beginLifecycle({ ...base, idempotencyKey: "k2" }).state,
    "conflict",
  );
  assert.equal(
    store.beginLifecycle({ ...base, action: "revoke" }).state,
    "conflict",
  );
  store.advanceLifecycle(
    "t",
    base.issuer,
    base.targetId,
    "replacement_reserved",
    {
      replacementId: "urn:uuid:replacement-1",
    },
  );
  assert.throws(
    () =>
      store.advanceLifecycle(
        "t",
        base.issuer,
        base.targetId,
        "replacement_reserved",
        {
          replacementId: "urn:uuid:replacement-2",
        },
      ),
    /LIFECYCLE_REPLACEMENT_CONFLICT/,
  );
  const back = store.advanceLifecycle(
    "t",
    base.issuer,
    base.targetId,
    "authorized",
  );
  assert.equal(back.phase, "replacement_reserved");
  store.abandonLifecycle("t", base.issuer, base.targetId, "k1");
  assert.ok(
    store.getLifecycle("t", base.issuer, base.targetId),
    "progressed work is never abandoned",
  );
  store.advanceLifecycle("t", base.issuer, base.targetId, "completed", {
    statusListDigest: "x",
  });
  assert.equal(
    store.beginLifecycle({ ...base, idempotencyKey: "k3" }).state,
    "completed_other",
  );
  assert.equal(store.listIncompleteLifecycle("t", base.issuer).length, 0);
  // Idempotency replays naming a different target conflict.
  const scope = {
    tenantId: "t",
    principalId: "p",
    action: "revoke",
    issuer: base.issuer,
    key: "same-key",
    requestDigest: "same",
    targetId: "urn:uuid:a",
  };
  assert.equal((await store.reserve(scope, "owner-1")).state, "reserved");
  assert.equal(
    (await store.reserve({ ...scope, targetId: "urn:uuid:b" }, "owner-2"))
      .state,
    "conflict",
  );
  await store.close();
});

test("lifecycle 9: issuer readiness fails closed without trusted authorization adapters", async () => {
  const env = await createEnv();
  try {
    const ready = await env.call("GET", "/ready", { token: null });
    assert.equal(ready.status, 200);
    // Registry made writable by others: untrusted, so denied and not ready.
    await chmod(env.registries.a.path, 0o666);
    const writable = await env.call("GET", "/ready", { token: null });
    assert.equal(writable.status, 503);
    assert.equal(writable.json.code, "TRUSTED_AUTHORIZATION_NOT_READY");
    await chmod(env.registries.a.path, 0o644);
    await writeFile(env.registries.a.path, "{not json");
    assert.equal(
      (await env.call("GET", "/ready", { token: null })).json.code,
      "TRUSTED_AUTHORIZATION_NOT_READY",
    );
    // Unavailable decision source: issuance is refused too (fail closed, not authorize-all).
    const refused = await env.call("POST", "/v1/credentials/issue", {
      body: {
        subject: SUBJECT,
        sourceVersion: "ready-1",
        contribution: contribution(9),
      },
      key: "ready-issue",
    });
    assert.equal(refused.status, 503);
    await rm(env.registries.a.path);
    assert.equal(
      (await env.call("GET", "/ready", { token: null })).json.code,
      "TRUSTED_AUTHORIZATION_NOT_READY",
    );
    await env.saveRegistry("a");
    assert.equal(
      (await env.call("GET", "/ready", { token: null })).status,
      200,
    );
  } finally {
    await env.server.close();
  }
  // A programmatic issuer app without adapters never reports ready.
  const root = await mkdtemp(join(tmpdir(), "api-lifecycle-ready-"));
  roots.push(root);
  const runtime = new IssuerRuntime({
    tenantId: "t1",
    issuerId: "https://issuer.test/t1",
    statusListId: "https://issuer.test/t1/status",
    baseDir: join(root, "issuer"),
  });
  await runtime.provision("t1");
  const idempotencyStore = new SqliteIdempotencyStore(
    join(root, "idem.sqlite"),
  );
  try {
    for (const [extra, code] of [
      [{}, "CONTRIBUTION_APPROVAL_NOT_CONFIGURED"],
      [
        { contributionApproval: { authorize: () => false } },
        "LIFECYCLE_AUTHORIZATION_NOT_CONFIGURED",
      ],
    ]) {
      const app = await createSecuredApp({
        serviceRole: "issuer",
        authenticator: new ApiKeyAuthenticator(new InMemoryApiKeyStore()),
        issuerRuntimes: new Map([["t1", runtime]]),
        idempotencyStore,
        ...extra,
      });
      const response = await app.request("/ready");
      assert.equal(response.status, 503);
      assert.equal((await response.json()).code, code);
    }
  } finally {
    runtime.close();
    await idempotencyStore.close();
  }
});

test("lifecycle 10: public resources serve only public documents at configured identifiers", async () => {
  const env = await createEnv();
  try {
    const id = await env.issue("a", "pub-1", contribution(10));
    const controller = await env.call("GET", "/issuers/a", {
      token: null,
      host: "issuer.test",
    });
    assert.equal(controller.status, 200);
    assert.equal(controller.headers["content-type"], "application/ld+json");
    assert.equal(controller.json.id, env.tenants.a.issuerId);
    assert.equal(controller.json.assertionMethod.length, 1);
    assert.equal(
      controller.json.assertionMethod[0].controller,
      env.tenants.a.issuerId,
    );
    assert.equal(controller.text.includes("secretKeyMultibase"), false);
    const status = await env.call("GET", "/status/a", {
      token: null,
      host: "issuer.test",
    });
    assert.equal(status.json.id, env.tenants.a.statusListId);
    const head = await env.call("HEAD", "/status/a", {
      token: null,
      host: "issuer.test",
    });
    assert.equal(head.status, 200);
    assert.equal(head.text, "");
    // Tenant B's identifiers resolve only to tenant B's documents.
    const statusB = await env.call("GET", "/status/b", {
      token: null,
      host: "issuer.test",
    });
    assert.equal(statusB.json.issuer, env.tenants.b.issuerId);
    for (const [probe, host] of [
      ["/status/a", "attacker.test"],
      ["/status/a/..%2Fb", "issuer.test"],
      ["/status/a%2F..%2F..%2Fissuer-a%2Fsigning-key.json", "issuer.test"],
      ["/status/a?x=1/../../signing-key.json", "issuer.test"],
      ["/issuers/a/signing-key.json", "issuer.test"],
      ["/signing-key.json", "issuer.test"],
      ["/issuer.sqlite", "issuer.test"],
      [`/credentials/${encodeURIComponent(id)}`, "issuer.test"],
    ]) {
      const response = await env.call("GET", probe, { token: null, host });
      assert.notEqual(response.status, 200, probe);
      assert.equal(response.text.includes(SUBJECT), false);
    }
    const post = await env.call("POST", "/status/a", {
      token: null,
      host: "issuer.test",
      body: {},
    });
    assert.equal(post.status, 404);
    for (const document of [controller.text, status.text]) {
      assert.equal(document.includes(SUBJECT), false);
      assert.equal(document.includes(id), false);
    }
  } finally {
    await env.server.close();
  }
  assert.throws(
    () =>
      validateReferenceConfig({
        version: 1,
        role: "issuer",
        apiKeys: [
          {
            id: "x",
            sha256: "0".repeat(64),
            tenantId: "t",
            principalId: "p",
            permissions: [],
          },
        ],
        issuer: {
          idempotencyPath: "/tmp/x",
          tenants: [
            {
              tenantId: "t1",
              issuerId: "https://i.test/a",
              statusListId: "https://i.test/s",
              baseDir: "/tmp/a",
              authorizationPath: "/tmp/r",
            },
            {
              tenantId: "t2",
              issuerId: "https://i.test/b",
              statusListId: "https://i.test/s",
              baseDir: "/tmp/b",
              authorizationPath: "/tmp/r",
            },
          ],
        },
      }),
    /statusListId duplicated/,
  );
  for (const bad of [
    "https://i.test/v1/issuer",
    "http://i.test/a",
    "https://i.test/a?x=1",
    "https://i.test/",
  ]) {
    assert.throws(
      () =>
        validateReferenceConfig({
          version: 1,
          role: "issuer",
          apiKeys: [
            {
              id: "x",
              sha256: "0".repeat(64),
              tenantId: "t",
              principalId: "p",
              permissions: [],
            },
          ],
          issuer: {
            idempotencyPath: "/tmp/x",
            tenants: [
              {
                tenantId: "t1",
                issuerId: bad,
                statusListId: "https://i.test/s",
                baseDir: "/tmp/a",
                authorizationPath: "/tmp/r",
              },
            ],
          },
        }),
      /issuerId must be an https URL/,
      bad,
    );
  }
});

test("lifecycle 11: operator refresh preserves every revocation bit and is refused when unsafe", async () => {
  const env = await createEnv();
  try {
    const first = await env.issue("a", "ref-1", contribution(11));
    const second = await env.issue("a", "ref-2", contribution(12));
    await env.allowRevocation("a", first);
    const revoked = await env.call("POST", path(first, "revoke"), {
      body: { reason: "issued_in_error" },
      key: "ref-revoke",
    });
    assert.equal(revoked.status, 200);
    const before = await env.statusBits("a", [0, 1]);
    assert.deepEqual(before.bits, [true, false]);
    await env.server.close();
    const result = await refreshReferenceStatusList(env.config, "tenant-a");
    assert.equal(result.revokedCount, 1);
    assert.equal(
      result.previousDigest,
      sha256(JSON.stringify(before.document)),
    );
    assert.ok(
      Date.parse(result.validFrom) > Date.parse(before.document.validFrom),
    );
    await env.restart();
    const after = await env.statusBits("a", [0, 1]);
    assert.deepEqual(after.bits, [true, false]);
    assert.equal(
      after.document.credentialSubject.encodedList,
      before.document.credentialSubject.encodedList,
    );
    assert.equal(sha256(JSON.stringify(after.document)), result.digest);
    await assert.rejects(
      refreshReferenceStatusList(env.config, "tenant-unknown"),
      /ISSUER_TENANT_NOT_CONFIGURED/,
    );
    await env.server.close();

    // A pending, unpublished revocation blocks refresh until the lifecycle operation completes.
    const runtime = new IssuerRuntime({
      ...env.tenants.a,
      baseDir: join(env.root, "issuer-a"),
    });
    await runtime.init();
    const record = runtime.getStore().get(second);
    const credential = JSON.parse(record.credential_json);
    requestRevocation(
      runtime.getIssuer(),
      {
        tenantId: "tenant-a",
        issuer: env.tenants.a.issuerId,
        subject: SUBJECT,
        sourceVersion: "ref-2",
        approved: true,
        contribution: credential.credentialSubject.contribution,
      },
      second,
    );
    await assert.rejects(
      runtime.refreshStatusList("tenant-a"),
      /STATUS_REFRESH_BLOCKED_PENDING_PUBLICATION/,
    );
    await assert.rejects(
      runtime.refreshStatusList("tenant-b"),
      /UNAUTHORIZED_REFRESH/,
    );
    runtime.close();
    env.server = await startReferenceServer({
      ...env.config,
      issuer: {
        ...env.config.issuer,
        tenants: env.config.issuer.tenants.map((t) => ({
          ...t,
          provision: false,
        })),
      },
    });
  } finally {
    await env.server.close();
  }
});

test("lifecycle 12: a rolled-back published list is detected by refresh", async () => {
  const env = await createEnv();
  try {
    const id = await env.issue("a", "rb-1", contribution(13));
    const before = await env.statusBits("a", [0]);
    await env.allowRevocation("a", id);
    assert.equal(
      (
        await env.call("POST", path(id, "revoke"), {
          body: { reason: "issued_in_error" },
          key: "rb",
        })
      ).status,
      200,
    );
    await env.server.close();
    // Dependency fault: storage rolled back to the validly signed pre-revocation list.
    const publisher = new DatabaseSync(
      join(env.root, "issuer-a", "publisher.sqlite"),
    );
    publisher
      .prepare("UPDATE published_lists SET digest=?, document=?")
      .run(
        sha256(JSON.stringify(before.document)),
        JSON.stringify(before.document),
      );
    publisher.close();
    // The durable publication checkpoint detects the rollback before refresh can sign anything.
    await assert.rejects(
      refreshReferenceStatusList(env.config, "tenant-a"),
      /STATUS_PUBLICATION_ROLLBACK_DETECTED/,
    );
    const restartConfig = {
      ...env.config,
      issuer: {
        ...env.config.issuer,
        tenants: env.config.issuer.tenants.map((t) => ({
          ...t,
          provision: false,
        })),
      },
    };
    // The issuer also refuses to start on rolled-back publication storage.
    await assert.rejects(
      startReferenceServer(restartConfig),
      /STATUS_PUBLICATION_ROLLBACK_DETECTED/,
    );
    env.server = { close: async () => {} };
  } finally {
    await env.server.close();
  }
});
