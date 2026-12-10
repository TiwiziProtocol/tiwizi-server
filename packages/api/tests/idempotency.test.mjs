import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { SqliteIdempotencyStore } from "../dist/idempotency-sqlite.js";

const scope = {
  tenantId: "tenant-a",
  principalId: "principal-a",
  action: "issue",
  issuer: "https://issuer.example/tenant-a",
  key: "durable-key",
  requestDigest: "a".repeat(64),
};

test("idempotency lease recovers abandoned ownership and replays exact HTTP metadata", async () => {
  const dir = await mkdtemp(join(tmpdir(), "api-idempotency-"));
  const path = join(dir, "idempotency.sqlite");
  const store = new SqliteIdempotencyStore(path, { leaseMs: 1000 });
  try {
    const first = await store.reserve(scope, "owner-one", 10_000);
    assert.deepEqual(
      { state: first.state, recovered: first.recovered },
      { state: "reserved", recovered: false },
    );
    if (first.state !== "reserved") throw new Error("Initial claim missing");

    const concurrent = await store.reserve(scope, "owner-two", 10_500);
    assert.deepEqual(concurrent, { state: "in_progress", retryAfterMs: 500 });
    await store.associateReservation(
      scope,
      first.ownerId,
      "urn:uuid:credential-one",
    );

    const recovered = await store.reserve(scope, "owner-three", 11_000);
    assert.deepEqual(
      {
        state: recovered.state,
        recovered: recovered.recovered,
        credentialId: recovered.credentialId,
      },
      {
        state: "reserved",
        recovered: true,
        credentialId: "urn:uuid:credential-one",
      },
    );
    if (recovered.state !== "reserved") {
      throw new Error("Expired operation was not recovered");
    }

    await store.complete(
      scope,
      201,
      { credentialId: "urn:uuid:credential-one", state: "active" },
      recovered.ownerId,
    );
    const replay = await store.reserve(scope, "owner-four", 11_001);
    assert.equal(replay.state, "complete");
    if (replay.state !== "complete") throw new Error("Completion not replayed");
    assert.equal(replay.status, 201);
    assert.equal(replay.response.credentialId, "urn:uuid:credential-one");
    assert.deepEqual(replay.headers, {
      location: "/v1/credentials/urn%3Auuid%3Acredential-one",
      cacheControl: "no-store",
    });

    const changed = await store.reserve(
      { ...scope, requestDigest: "b".repeat(64) },
      "owner-five",
      11_002,
    );
    assert.equal(changed.state, "conflict");
  } finally {
    await store.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("idempotency migrates prior completed responses without losing replay headers", async () => {
  const dir = await mkdtemp(join(tmpdir(), "api-idempotency-migration-"));
  const path = join(dir, "idempotency.sqlite");
  const legacyDb = new DatabaseSync(path);
  legacyDb.exec(`
    CREATE TABLE idempotency (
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
  legacyDb
    .prepare(
      "INSERT INTO idempotency (tenant,principal,action,issuer,key,request_digest,state,status,response,credential_id,location) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    )
    .run(
      scope.tenantId,
      scope.principalId,
      scope.action,
      scope.issuer,
      scope.key,
      scope.requestDigest,
      "complete",
      201,
      JSON.stringify({
        credentialId: "urn:uuid:legacy-credential",
        state: "active",
      }),
      "urn:uuid:legacy-credential",
      null,
    );
  legacyDb.close();

  const store = new SqliteIdempotencyStore(path);
  try {
    const replay = await store.reserve(scope, "new-owner");
    assert.equal(replay.state, "complete");
    if (replay.state !== "complete") throw new Error("Legacy completion lost");
    assert.equal(replay.status, 201);
    assert.equal(
      replay.headers.location,
      "/v1/credentials/urn%3Auuid%3Alegacy-credential",
    );
    assert.equal(replay.headers.cacheControl, "no-store");
  } finally {
    await store.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("idempotency keys have bounded length and allowed characters", async () => {
  const dir = await mkdtemp(join(tmpdir(), "api-idempotency-key-"));
  const store = new SqliteIdempotencyStore(join(dir, "idempotency.sqlite"));
  try {
    await assert.rejects(
      store.reserve({ ...scope, key: "x".repeat(129) }, "owner"),
      /IDEMPOTENCY_KEY_INVALID/,
    );
    await assert.rejects(
      store.reserve({ ...scope, key: "bad key" }, "owner"),
      /IDEMPOTENCY_KEY_INVALID/,
    );
  } finally {
    await store.close();
    await rm(dir, { recursive: true, force: true });
  }
});
