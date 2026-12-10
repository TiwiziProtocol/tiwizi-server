import assert from "node:assert/strict";
import { test } from "node:test";
import { once } from "node:events";
import { serve } from "@hono/node-server";
import {
  createSecuredApp,
  InMemoryApiKeyStore,
  RateLimiter,
} from "../dist/app.js";
import { ApiKeyAuthenticator } from "../dist/middleware.js";
import { Authorizer } from "../dist/authorizer.js";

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
function makeStore() {
  return new InMemoryApiKeyStore();
}
function makeAuth(store) {
  return new ApiKeyAuthenticator(store);
}

test("hardening: pre-auth limiter does not trust X-Forwarded-For", async () => {
  const store = makeStore();
  store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  // Pre-auth limiter with max 1, global bucket
  const pre = new RateLimiter({ windowMs: 60000, max: 1, maxKeys: 10 });
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    preAuthLimiter: pre,
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    // First unauthenticated request should succeed (or 401 but not 429)
    const r1 = await fetch(`${base}/v1/test/secure`);
    assert.equal(r1.status, 401);
    // Second request with spoofed X-Forwarded-For should still be rate-limited (global bucket)
    const r2 = await fetch(`${base}/v1/test/secure`, {
      headers: { "X-Forwarded-For": "1.2.3.4" },
    });
    assert.equal(r2.status, 429);
    const r3 = await fetch(`${base}/v1/test/secure`, {
      headers: { "X-Forwarded-For": "5.6.7.8" },
    });
    assert.equal(r3.status, 429);
  });
});

test("hardening: authenticated limiter is per-principal after auth", async () => {
  const store = makeStore();
  const g1 = store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  const g2 = store.addGenerated({
    tenantId: "t1",
    principalId: "p2",
    permissions: ["credentials:read"],
  });
  const authLimiter = new RateLimiter({ windowMs: 60000, max: 1, maxKeys: 10 });
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    rateLimiter: authLimiter,
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const r1 = await fetch(`${base}/v1/test/secure`, {
      headers: { Authorization: `Bearer ${g1.plaintext}` },
    });
    assert.equal(r1.status, 200);
    const r2 = await fetch(`${base}/v1/test/secure`, {
      headers: { Authorization: `Bearer ${g1.plaintext}` },
    });
    assert.equal(r2.status, 429);
    // Different principal should not be limited
    const r3 = await fetch(`${base}/v1/test/secure`, {
      headers: { Authorization: `Bearer ${g2.plaintext}` },
    });
    assert.equal(r3.status, 200);
  });
});

test("hardening: rate limiter config validation", async () => {
  assert.throws(
    () => new RateLimiter({ windowMs: 0, max: 10, maxKeys: 10 }),
    /windowMs/,
  );
  assert.throws(
    () => new RateLimiter({ windowMs: 1000, max: 0, maxKeys: 10 }),
    /max must/,
  );
  assert.throws(
    () => new RateLimiter({ windowMs: 1000, max: 10, maxKeys: 0 }),
    /maxKeys/,
  );
  assert.throws(
    () => new RateLimiter({ windowMs: 1.5, max: 10, maxKeys: 10 }),
    /windowMs/,
  );
  assert.throws(
    () =>
      new RateLimiter({
        windowMs: 1000,
        max: Number.MAX_SAFE_INTEGER + 1,
        maxKeys: 10,
      }),
    /max must/,
  );
});

test("hardening: safe logging uses route template not concrete path", async () => {
  const store = makeStore();
  const gen = store.addGenerated({
    tenantId: "tenant-a",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  const logs = [];
  const orig = console.log;
  console.log = (...a) => logs.push(a.join(" "));
  try {
    const app = await createSecuredApp({
      authenticator: makeAuth(store),
      includeTestRoutes: true,
    });
    await withServer(app, async (base) => {
      await fetch(`${base}/v1/test/tenants/tenant-a/resource`, {
        headers: { Authorization: `Bearer ${gen.plaintext}` },
      });
    });
    const entry = JSON.parse(logs[logs.length - 1]);
    assert.ok(entry.route);
    // Should be template, not concrete tenant value leaked
    assert.equal(entry.route, "/v1/test/tenants/:tenantId/resource");
  } finally {
    console.log = orig;
  }
});

test("hardening: exact JSON media type validation", async () => {
  const store = makeStore();
  const gen = store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:issue"],
  });
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const r1 = await fetch(`${base}/v1/test/echo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ action: "issue" }),
    });
    assert.equal(r1.status, 200);

    const r2 = await fetch(`${base}/v1/test/echo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "text/application/json",
      },
      body: JSON.stringify({ action: "issue" }),
    });
    assert.equal(r2.status, 415);

    const r3 = await fetch(`${base}/v1/test/echo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "application/json-malicious",
      },
      body: JSON.stringify({ action: "issue" }),
    });
    assert.equal(r3.status, 415);

    const r4 = await fetch(`${base}/v1/test/echo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "application/json; charset=utf-8",
      },
      body: JSON.stringify({ action: "issue" }),
    });
    assert.equal(r4.status, 200);

    // Missing content-type should be 415 for POST
    const r5 = await fetch(`${base}/v1/test/echo`, {
      method: "POST",
      headers: { Authorization: `Bearer ${gen.plaintext}` },
      body: JSON.stringify({ action: "issue" }),
    });
    assert.equal(r5.status, 415);
  });
});

test("hardening: readiness fails when issuer or idempotency dependencies are missing", async () => {
  const store = makeStore();
  const auth = makeAuth(store);
  // Missing issuer/idempotency dependencies never report ready.
  const app1 = await createSecuredApp({
    authenticator: auth,
    includeTestRoutes: true,
  });
  await withServer(app1, async (base) => {
    const r = await fetch(`${base}/ready`);
    assert.equal(r.status, 503);
    assert.equal((await r.json()).code, "ISSUER_NOT_CONFIGURED");
  });
  // With issuer not ready -> 503
  const fakeIssuer = {
    isReady: () => false,
    tenantId: "t1",
    issuerId: "https://issuer.example/t1",
  };
  const app2 = await createSecuredApp({
    authenticator: auth,
    issuerRuntime: fakeIssuer,
    idempotencyStore: { isReady: () => true },
    includeTestRoutes: true,
  });
  await withServer(app2, async (base) => {
    const r = await fetch(`${base}/ready`);
    assert.equal(r.status, 503);
    const b = await r.json();
    assert.equal(b.code, "ISSUER_NOT_READY");
  });
});

test("hardening: test-only routes unavailable in normal runtime", async () => {
  const store = makeStore();
  const gen = store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    includeTestRoutes: false,
  });
  await withServer(app, async (base) => {
    const r = await fetch(`${base}/v1/test/secure`, {
      headers: { Authorization: `Bearer ${gen.plaintext}` },
    });
    assert.equal(r.status, 404);
  });
});

test("hardening: issuer permissions server-controlled and unknown actions rejected", async () => {
  const store = makeStore();
  void store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
    allowedIssuers: ["https://issuer.example/t1"],
  });
  const authorizer = new Authorizer();
  // Unknown permission should be rejected at generation
  assert.throws(
    () =>
      store.addGenerated({
        tenantId: "t1",
        principalId: "p2",
        permissions: ["unknown:perm"],
      }),
    /Invalid permission/,
  );
  // Unknown action should be rejected
  const principal = {
    subject: "p1",
    tenantId: "t1",
    permissions: ["credentials:read"],
  };
  assert.equal(
    authorizer.authorize({
      principal,
      tenantId: "t1",
      action: "unknownAction",
    }),
    false,
  );
  // Issuer not allowed
  assert.equal(
    authorizer.authorize({
      principal: {
        subject: "p1",
        tenantId: "t1",
        permissions: ["credentials:read"],
        allowedIssuers: ["https://issuer.example/t1"],
      },
      tenantId: "t1",
      action: "read",
      issuerId: "https://evil.example",
    }),
    false,
  );
  // Allowed issuer passes
  assert.equal(
    authorizer.authorize({
      principal: {
        subject: "p1",
        tenantId: "t1",
        permissions: ["credentials:read"],
        allowedIssuers: ["https://issuer.example/t1"],
      },
      tenantId: "t1",
      action: "read",
      issuerId: "https://issuer.example/t1",
    }),
    true,
  );
});

test("hardening: active authenticated buckets cannot be evicted to bypass limits", async () => {
  const limiter = new RateLimiter({ windowMs: 60_000, max: 1, maxKeys: 2 });
  // Fill buckets
  limiter.consume("a");
  limiter.consume("b");
  assert.equal(limiter.size(), 2);
  // A new principal cannot evict either active principal.
  const r1 = limiter.consume("c");
  assert.equal(r1.allowed, false);
  assert.equal(limiter.size(), 2);
  const rA2 = limiter.consume("a");
  assert.equal(rA2.allowed, false);
  assert.equal(limiter.consume("b").allowed, false);
});
