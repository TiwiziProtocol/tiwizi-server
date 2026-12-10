// @ts-nocheck
import assert from "node:assert/strict";
import { test } from "node:test";
import { once } from "node:events";
import { serve } from "@hono/node-server";
import { mkdtemp, rm } from "node:fs/promises";
import { existsSync, readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createSecuredApp as createSecuredAppWithoutApproval,
  InMemoryApiKeyStore,
} from "../dist/app.js";
import { ApiKeyAuthenticator } from "../dist/middleware.js";
import { Authorizer } from "../dist/authorizer.js";
import { RateLimiter } from "../dist/rate-limit.js";
import { SqliteIdempotencyStore } from "../dist/idempotency-sqlite.js";
import { IssuerRuntime } from "../dist/issuer-runtime.js";

async function withServer(app, fn) {
  const server = serve({ fetch: app.fetch, hostname: "127.0.0.1", port: 0 });
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    await fn(base);
  } finally {
    await new Promise((r, j) => server.close((e) => (e ? j(e) : r())));
  }
}

function makeContribution(overrides = {}) {
  return {
    activityId: "urn:uuid:22222222-2222-4222-8222-222222222222",
    start: "2025-01-01T09:00:00Z",
    end: "2025-01-01T12:00:00Z",
    approvedMinutes: 60,
    role: "Volunteer",
    approvalMethod: "manual_review",
    ...overrides,
  };
}

function createSecuredApp(options = {}) {
  return createSecuredAppWithoutApproval({
    ...options,
    contributionApproval: options.contributionApproval ?? {
      authorize: ({
        principal,
        tenantId,
        issuerId,
        sourceVersion,
        contribution,
      }) =>
        principal.tenantId === tenantId &&
        issuerId.startsWith(`https://issuer.example/${tenantId}`) &&
        sourceVersion.length > 0 &&
        contribution.approvalMethod === "manual_review",
    },
  });
}

async function createTestEnv(tenantId = "tenant-a") {
  const issuerId = `https://issuer.example/${tenantId}`;
  const statusListId = `https://issuer.example/${tenantId}/status`;
  const dir = await mkdtemp(join(tmpdir(), "api-issuance-"));
  const idempotencyPath = join(dir, "idempotency.sqlite");
  const store = new InMemoryApiKeyStore();
  const runtime = new IssuerRuntime({
    tenantId,
    issuerId,
    statusListId,
    baseDir: join(dir, "issuer"),
  });
  await runtime.provision(tenantId);
  const idempotencyStore = new SqliteIdempotencyStore(idempotencyPath);
  const issuerRuntimes = new Map([[tenantId, runtime]]);
  return {
    dir,
    store,
    runtime,
    idempotencyStore,
    issuerRuntimes,
    issuerId,
    statusListId,
    tenantId,
  };
}

async function cleanupEnv(env) {
  try {
    env.runtime.close();
  } catch {}
  try {
    await env.idempotencyStore.close();
  } catch {}
  try {
    await rm(env.dir, { recursive: true, force: true });
  } catch {}
}

test("1: successful authorized issuance returns 201", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue", "credentials:read"],
      allowedIssuers: [env.issuerId],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      authorizer: new Authorizer(),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const res = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gen.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "key-1",
        },
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "src-1",
          contribution: makeContribution(),
        }),
      });
      if (res.status !== 201) {
        console.log("TEST1 FAIL", res.status, await res.text());
      }
      assert.equal(res.status, 201);
      assert.ok(res.headers.get("Location")?.includes("/v1/credentials/"));
      assert.equal(res.headers.get("Cache-Control"), "no-store");
      const body = await res.json();
      assert.ok(body.credentialId);
      assert.ok(body.statusIndex !== undefined);
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("2: issued credential is cryptographically valid", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue", "credentials:read"],
      allowedIssuers: [env.issuerId],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      authorizer: new Authorizer(),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const issueRes = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gen.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "key-valid",
        },
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "src-valid",
          contribution: makeContribution(),
        }),
      });
      assert.equal(issueRes.status, 201);
      const { credentialId } = await issueRes.json();

      const getRes = await fetch(
        `${base}/v1/credentials/${encodeURIComponent(credentialId)}`,
        {
          headers: { Authorization: `Bearer ${gen.plaintext}` },
        },
      );
      assert.equal(getRes.status, 200);
      const credJson = await getRes.text();
      const cred = JSON.parse(credJson);
      // Basic proof check: has proof
      assert.ok(cred.proof);
      assert.equal(cred.issuer, env.issuerId);
      const verified = await env.runtime.verifyCredential(cred);
      assert.equal(verified.proof, "valid");
      assert.equal(verified.issuerAuthorization, "valid");
      assert.equal(verified.status, "active");
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("3: unauthorized issuance is rejected", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const res = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: { "content-type": "application/json", "Idempotency-Key": "k" },
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "src-1",
          contribution: makeContribution(),
        }),
      });
      assert.equal(res.status, 401);
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("4: insufficient permission rejected", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:read"],
      allowedIssuers: [env.issuerId],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const res = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gen.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "k2",
        },
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "src-2",
          contribution: makeContribution(),
        }),
      });
      assert.equal(res.status, 403);
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("5: unauthorized issuer rejected", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue"],
      allowedIssuers: ["https://evil.example/issuer"],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const res = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gen.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "k3",
        },
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "src-3",
          contribution: makeContribution(),
        }),
      });
      assert.equal(res.status, 403);
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("6: cross-tenant retrieval rejected", async () => {
  const envA = await createTestEnv("tenant-a");
  const envB = await createTestEnv("tenant-b");
  // Need combined map for app that serves both tenants
  const combinedRuntimes = new Map([
    ...envA.issuerRuntimes,
    ...envB.issuerRuntimes,
  ]);
  // Use single idempotency store from envA for issuance
  try {
    const genA = envA.store.addGenerated({
      tenantId: "tenant-a",
      principalId: "p1",
      permissions: ["credentials:issue", "credentials:read"],
      allowedIssuers: [envA.issuerId],
    });
    // Add same store's tenant-b principal to same store for cross test
    const genB = envA.store.addGenerated({
      tenantId: "tenant-b",
      principalId: "p2",
      permissions: ["credentials:read"],
      allowedIssuers: [envB.issuerId],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(envA.store),
      issuerRuntimes: combinedRuntimes,
      idempotencyStore: envA.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const issue = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${genA.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "cross-1",
        },
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "src-cross",
          contribution: makeContribution(),
        }),
      });
      assert.equal(issue.status, 201);
      const { credentialId } = await issue.json();
      const get = await fetch(
        `${base}/v1/credentials/${encodeURIComponent(credentialId)}`,
        {
          headers: { Authorization: `Bearer ${genB.plaintext}` },
        },
      );
      // Should be 404 to prevent enumeration, or 403; we implement 404
      assert.ok([404, 403].includes(get.status));
    });
  } finally {
    await cleanupEnv(envA);
    await cleanupEnv(envB);
  }
});

test("7: caller-controlled approval and identity overrides rejected", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue"],
      allowedIssuers: [env.issuerId],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      for (const payload of [
        {
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "s1",
          contribution: makeContribution(),
          approved: true,
        },
        {
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "s1",
          contribution: makeContribution(),
          tenantId: "other",
        },
        {
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "s1",
          contribution: makeContribution(),
          issuer: "https://evil.example",
        },
        {
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "s1",
          contribution: { ...makeContribution(), approved: true },
        },
      ]) {
        const res = await fetch(`${base}/v1/credentials/issue`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${gen.plaintext}`,
            "content-type": "application/json",
            "Idempotency-Key": `override-${Math.random()}`,
          },
          body: JSON.stringify(payload),
        });
        assert.equal(res.status, 400);
      }
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("7a: authentication alone does not approve an individual contribution", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue"],
      allowedIssuers: [env.issuerId],
    });
    const app = await createSecuredAppWithoutApproval({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const response = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gen.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "no-contribution-approval",
        },
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "unapproved-source",
          contribution: makeContribution(),
        }),
      });
      assert.equal(response.status, 403);
      assert.equal(
        (await response.json()).error.message,
        "Contribution approval unavailable",
      );
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("8: successful authorized retrieval", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue", "credentials:read"],
      allowedIssuers: [env.issuerId],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const issue = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gen.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "retr-1",
        },
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "src-retr",
          contribution: makeContribution(),
        }),
      });
      assert.equal(issue.status, 201);
      const { credentialId } = await issue.json();
      const get = await fetch(
        `${base}/v1/credentials/${encodeURIComponent(credentialId)}`,
        {
          headers: { Authorization: `Bearer ${gen.plaintext}` },
        },
      );
      assert.equal(get.status, 200);
      assert.equal(get.headers.get("Cache-Control"), "no-store");
      const body = await get.text();
      assert.ok(body.includes(credentialId));
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("8a: SDK export eligibility failure prevents credential retrieval", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue", "credentials:read"],
      allowedIssuers: [env.issuerId],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const issue = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gen.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "export-ineligible",
        },
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "export-ineligible-source",
          contribution: makeContribution(),
        }),
      });
      assert.equal(issue.status, 201);
      const { credentialId } = await issue.json();
      const store = env.runtime.getStore();
      store.exportCredential = async () => {
        throw new Error("NOT_ACTIVE");
      };
      const retrieval = await fetch(
        `${base}/v1/credentials/${encodeURIComponent(credentialId)}`,
        { headers: { Authorization: `Bearer ${gen.plaintext}` } },
      );
      assert.equal(retrieval.status, 404);
      assert.equal((await retrieval.json()).error.code, "NOT_FOUND");
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("8b: schema-valid contributions have no API-specific minute cap", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue"],
      allowedIssuers: [env.issuerId],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const response = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gen.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "no-arbitrary-minute-cap",
        },
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "no-arbitrary-minute-cap",
          contribution: makeContribution({
            start: "2025-01-01T00:00:00Z",
            end: "2025-01-01T12:00:00Z",
            approvedMinutes: 600,
          }),
        }),
      });
      assert.equal(response.status, 201);
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("9: idempotent replay returns same credential", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue"],
      allowedIssuers: [env.issuerId],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const payload = {
        subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
        sourceVersion: "replay-src",
        contribution: makeContribution(),
      };
      const h = {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "application/json",
        "Idempotency-Key": "replay-key",
      };
      const r1 = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: h,
        body: JSON.stringify(payload),
      });
      assert.equal(r1.status, 201);
      const b1 = await r1.json();
      const r2 = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: h,
        body: JSON.stringify(payload),
      });
      assert.equal(r2.status, 201);
      const b2 = await r2.json();
      assert.equal(b1.credentialId, b2.credentialId);
      assert.equal(b1.statusIndex, b2.statusIndex);
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("10: concurrent duplicate prevention", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue"],
      allowedIssuers: [env.issuerId],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const payload = {
        subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
        sourceVersion: "concurrent-src",
        contribution: makeContribution(),
      };
      const h = {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "application/json",
        "Idempotency-Key": "conc-key",
      };
      const [r1, r2] = await Promise.all([
        fetch(`${base}/v1/credentials/issue`, {
          method: "POST",
          headers: h,
          body: JSON.stringify(payload),
        }),
        fetch(`${base}/v1/credentials/issue`, {
          method: "POST",
          headers: h,
          body: JSON.stringify(payload),
        }),
      ]);
      assert.ok([201, 202].includes(r1.status));
      assert.ok([201, 202].includes(r2.status));
      assert.ok([r1.status, r2.status].includes(201));
      const completedResponse =
        r1.status === 201 ? r1 : r2.status === 201 ? r2 : null;
      if (completedResponse) {
        const completed = await completedResponse.json();
        const replay = await fetch(`${base}/v1/credentials/issue`, {
          method: "POST",
          headers: h,
          body: JSON.stringify(payload),
        });
        assert.equal(replay.status, 201);
        assert.equal(
          (await replay.json()).credentialId,
          completed.credentialId,
        );
      }
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("11: idempotency conflict for changed request", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue"],
      allowedIssuers: [env.issuerId],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const h = {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "application/json",
        "Idempotency-Key": "conflict-key",
      };
      const r1 = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: h,
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "conflict-src",
          contribution: makeContribution({ approvedMinutes: 60 }),
        }),
      });
      assert.equal(r1.status, 201);
      const r2 = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: h,
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "conflict-src",
          contribution: makeContribution({ approvedMinutes: 90 }),
        }),
      });
      assert.equal(r2.status, 409);
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("12: a new runtime reloads the durable key and replays complete issuance", async () => {
  const dir = await mkdtemp(join(tmpdir(), "restart-"));
  const idempotencyPath = join(dir, "idempotency.sqlite");
  const issuerDir = join(dir, "issuer");
  const tenantId = "tenant-a";
  const issuerId = `https://issuer.example/${tenantId}`;
  const statusListId = `${issuerId}/status`;
  const store = new InMemoryApiKeyStore();
  const gen = store.addGenerated({
    tenantId,
    principalId: "p1",
    permissions: ["credentials:issue", "credentials:read"],
    allowedIssuers: [issuerId],
  });
  const runtime1 = new IssuerRuntime({
    tenantId,
    issuerId,
    statusListId,
    baseDir: issuerDir,
  });
  await runtime1.provision(tenantId);
  const idem1 = new SqliteIdempotencyStore(idempotencyPath);
  let runtime2;
  let idem2;
  let credentialId;
  const payload = {
    subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
    sourceVersion: "restart-src",
    contribution: makeContribution(),
  };
  const keyBefore = readFileSync(join(issuerDir, "signing-key.json"), "utf8");
  try {
    const app1 = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(store),
      issuerRuntimes: new Map([[tenantId, runtime1]]),
      idempotencyStore: idem1,
    });
    await withServer(app1, async (base) => {
      const r = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gen.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "restart-key",
        },
        body: JSON.stringify(payload),
      });
      assert.equal(r.status, 201);
      credentialId = (await r.json()).credentialId;
    });
    runtime1.close();
    await idem1.close();
    assert.equal(existsSync(issuerDir), true);

    runtime2 = new IssuerRuntime({
      tenantId,
      issuerId,
      statusListId,
      baseDir: issuerDir,
    });
    await runtime2.init();
    idem2 = new SqliteIdempotencyStore(idempotencyPath);
    const app2 = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(store),
      issuerRuntimes: new Map([[tenantId, runtime2]]),
      idempotencyStore: idem2,
    });
    await withServer(app2, async (base) => {
      const r2 = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gen.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "restart-key",
        },
        body: JSON.stringify(payload),
      });
      assert.equal(r2.status, 201);
      const replay = await r2.json();
      assert.equal(replay.credentialId, credentialId);
      assert.equal(
        r2.headers.get("Location"),
        `/v1/credentials/${encodeURIComponent(credentialId)}`,
      );
      assert.equal(r2.headers.get("Cache-Control"), "no-store");
      const retrieved = await fetch(
        `${base}/v1/credentials/${encodeURIComponent(credentialId)}`,
        { headers: { Authorization: `Bearer ${gen.plaintext}` } },
      );
      assert.equal(retrieved.status, 200);
      assert.equal((await retrieved.json()).id, credentialId);
    });
    assert.equal(
      readFileSync(join(issuerDir, "signing-key.json"), "utf8"),
      keyBefore,
    );
    const db = new DatabaseSync(join(issuerDir, "issuer.sqlite"));
    try {
      assert.equal(
        db.prepare("SELECT COUNT(*) AS count FROM issuance").get().count,
        1,
      );
    } finally {
      db.close();
    }
  } finally {
    runtime1.close();
    runtime2?.close();
    await idem1.close();
    await idem2?.close();
    try {
      await rm(dir, { recursive: true, force: true });
    } catch {}
  }
});

test("13: storage failure remains incomplete and retries the SDK reservation", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue"],
      allowedIssuers: [env.issuerId],
    });
    const issuanceStore = env.runtime.getStore();
    const storeSignedDraft = issuanceStore.storeSignedDraft.bind(issuanceStore);
    let failStorage = true;
    issuanceStore.storeSignedDraft = (id, signed) => {
      if (failStorage) {
        failStorage = false;
        throw new Error("TEST_STORAGE_FAILURE");
      }
      storeSignedDraft(id, signed);
    };
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const request = () =>
        fetch(`${base}/v1/credentials/issue`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${gen.plaintext}`,
            "content-type": "application/json",
            "Idempotency-Key": "storage-failure-key",
          },
          body: JSON.stringify({
            subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
            sourceVersion: "storage-failure-src",
            contribution: makeContribution(),
          }),
        });
      const failed = await request();
      assert.equal(failed.status, 500);
      assert.equal((await failed.json()).error.code, "INTERNAL_ERROR");
      const recovered = await request();
      assert.equal(recovered.status, 201);
      assert.equal((await recovered.json()).state, "active");
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("14: real request timeout is followed by successful idempotent reconciliation", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue"],
      allowedIssuers: [env.issuerId],
    });
    const issuer = env.runtime.getIssuer();
    const issue = issuer.issue.bind(issuer);
    issuer.issue = async (...args) => {
      await new Promise((resolve) => setTimeout(resolve, 80));
      return issue(...args);
    };
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
      requestTimeoutMs: 10,
    });
    await withServer(app, async (base) => {
      const request = () =>
        fetch(`${base}/v1/credentials/issue`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${gen.plaintext}`,
            "content-type": "application/json",
            "Idempotency-Key": "timeout-key",
          },
          body: JSON.stringify({
            subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
            sourceVersion: "timeout-src",
            contribution: makeContribution(),
          }),
        });
      const first = await request();
      assert.equal(first.status, 504);
      assert.equal((await first.json()).error.code, "TIMEOUT");
      await new Promise((resolve) => setTimeout(resolve, 150));
      const replay = await request();
      assert.equal(replay.status, 201);
      assert.equal((await replay.json()).state, "active");
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("15: dependency failure and fail-closed readiness", async () => {
  const store = new InMemoryApiKeyStore();
  store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  const fakeIssuer = {
    isReady: () => false,
    tenantId: "t1",
    issuerId: "https://issuer.example/t1",
    getStore: () => {},
    getIssuer: () => {},
    getStatusDocument: () => {},
  };
  const idem = { isReady: () => true };
  const app = await createSecuredApp({
    authenticator: new ApiKeyAuthenticator(store),
    issuerRuntimes: new Map([["t1", fakeIssuer]]),
    idempotencyStore: idem,
  });
  await withServer(app, async (base) => {
    const ready = await fetch(`${base}/ready`);
    assert.equal(ready.status, 503);
    const body = await ready.json();
    assert.equal(body.code, "ISSUER_NOT_READY");
  });
});

test("16: rate limit without spoofable identity", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue", "credentials:read"],
      allowedIssuers: [env.issuerId],
    });
    const pre = new RateLimiter({ windowMs: 60000, max: 2, maxKeys: 10 });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      preAuthLimiter: pre,
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      // Two requests with different X-Forwarded-For should still be limited globally
      await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gen.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "rate-1",
          "X-Forwarded-For": "1.1.1.1",
        },
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "rate-1",
          contribution: makeContribution(),
        }),
      });
      await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gen.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "rate-2",
          "X-Forwarded-For": "2.2.2.2",
        },
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "rate-2",
          contribution: makeContribution(),
        }),
      });
      const r3 = await fetch(`${base}/v1/credentials/issue`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gen.plaintext}`,
          "content-type": "application/json",
          "Idempotency-Key": "rate-3",
          "X-Forwarded-For": "3.3.3.3",
        },
        body: JSON.stringify({
          subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
          sourceVersion: "rate-3",
          contribution: makeContribution(),
        }),
      });
      assert.equal(r3.status, 429);
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("17: no sensitive data in logs", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue", "credentials:read"],
      allowedIssuers: [env.issuerId],
    });
    const logs = [];
    const orig = console.log;
    console.log = (...a) => logs.push(a.join(" "));
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    try {
      await withServer(app, async (base) => {
        const r = await fetch(`${base}/v1/credentials/issue`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${gen.plaintext}`,
            "content-type": "application/json",
            "Idempotency-Key": "log-key",
          },
          body: JSON.stringify({
            subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
            sourceVersion: "log-src",
            contribution: makeContribution(),
          }),
        });
        assert.equal(r.status, 201);
        const cred = await r.json();
        const logText = logs.join("\n");
        assert.equal(logText.includes(gen.plaintext), false);
        assert.equal(logText.toLowerCase().includes("private"), false);
        assert.equal(logText.includes(cred.credentialId), false);
      });
    } finally {
      console.log = orig;
    }
  } finally {
    await cleanupEnv(env);
  }
});

test("18: test-only routes unavailable in normal runtime", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:read"],
      allowedIssuers: [env.issuerId],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
      includeTestRoutes: false,
    });
    await withServer(app, async (base) => {
      const r = await fetch(`${base}/v1/test/secure`, {
        headers: { Authorization: `Bearer ${gen.plaintext}` },
      });
      assert.equal(r.status, 404);
    });
  } finally {
    await cleanupEnv(env);
  }
});

test("security refresh: an invalid subject is refused before any status index is reserved", async () => {
  const env = await createTestEnv("tenant-a");
  try {
    const gen = env.store.addGenerated({
      tenantId: env.tenantId,
      principalId: "p1",
      permissions: ["credentials:issue", "credentials:read"],
      allowedIssuers: [env.issuerId],
    });
    const app = await createSecuredApp({
      authenticator: new ApiKeyAuthenticator(env.store),
      authorizer: new Authorizer(),
      issuerRuntimes: env.issuerRuntimes,
      idempotencyStore: env.idempotencyStore,
    });
    await withServer(app, async (base) => {
      const post = (key, subject, sourceVersion) =>
        fetch(`${base}/v1/credentials/issue`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${gen.plaintext}`,
            "content-type": "application/json",
            "Idempotency-Key": key,
          },
          body: JSON.stringify({
            subject,
            sourceVersion,
            contribution: makeContribution(),
          }),
        });
      for (const bad of [
        "NOT A URI \u0000 x",
        "https://example.org:abc/",
        "p1",
      ])
        assert.equal(
          (await post(`k-${bad.length}`, bad, "src-shared")).status,
          400,
          bad,
        );
      // The same sourceVersion is not bound to the rejected requests and the first index is still unused.
      const ok = await post(
        "k-ok",
        "urn:uuid:11111111-1111-4111-8111-111111111111",
        "src-shared",
      );
      assert.equal(ok.status, 201);
      assert.equal((await ok.json()).statusIndex, 0);
    });
  } finally {
    await cleanupEnv(env);
  }
});
