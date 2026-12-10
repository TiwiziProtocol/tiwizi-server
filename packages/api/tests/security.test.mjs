import assert from "node:assert/strict";
import { test } from "node:test";
import { once } from "node:events";
import { serve } from "@hono/node-server";
import { createSecuredApp, InMemoryApiKeyStore } from "../dist/app.js";
import { ApiKeyAuthenticator } from "../dist/middleware.js";
import { Authorizer } from "../dist/authorizer.js";
import { RateLimiter } from "../dist/rate-limit.js";

// Helper to start server and return base url + close
async function withServer(app, fn) {
  const server = serve({ fetch: app.fetch, hostname: "127.0.0.1", port: 0 });
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    await fn(base);
  } finally {
    await new Promise((resolve, reject) =>
      server.close((e) => (e ? reject(e) : resolve())),
    );
  }
}

function makeStore() {
  return new InMemoryApiKeyStore();
}

function makeAuth(store) {
  return new ApiKeyAuthenticator(store);
}

test("1: missing authentication is rejected with 401", async () => {
  const store = makeStore();
  store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    authorizer: new Authorizer(),
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const res = await fetch(`${base}/v1/test/secure`);
    assert.equal(res.status, 401);
    const body = await res.json();
    assert.equal(body.error.code, "UNAUTHORIZED");
    assert.ok(body.error.requestId);
    assert.equal(res.headers.get("x-request-id"), body.error.requestId);
  });
});

test("2: invalid API key is rejected", async () => {
  const store = makeStore();
  store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const res = await fetch(`${base}/v1/test/secure`, {
      headers: { Authorization: "Bearer invalid-key-123" },
    });
    assert.equal(res.status, 401);
    const body = await res.json();
    assert.equal(body.error.code, "UNAUTHORIZED");
  });
});

test("3: expired API key is rejected", async () => {
  const store = makeStore();
  const gen = store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  // expire it in the past
  store.expire(gen.record.id, Date.now() - 1000);
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const res = await fetch(`${base}/v1/test/secure`, {
      headers: { Authorization: `Bearer ${gen.plaintext}` },
    });
    assert.equal(res.status, 401);
  });
});

test("4: revoked API key is rejected", async () => {
  const store = makeStore();
  const gen = store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  store.revoke(gen.record.id);
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const res = await fetch(`${base}/v1/test/secure`, {
      headers: { Authorization: `Bearer ${gen.plaintext}` },
    });
    assert.equal(res.status, 401);
  });
});

test("5: valid authenticated principal succeeds", async () => {
  const store = makeStore();
  const gen = store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const res = await fetch(`${base}/v1/test/secure`, {
      headers: { Authorization: `Bearer ${gen.plaintext}` },
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.principal.tenantId, "t1");
    assert.equal(body.principal.subject, "p1");
    assert.ok(body.requestId);
    assert.equal(res.headers.get("x-request-id"), body.requestId);
    // Response must not contain plaintext key or hash
    const txt = JSON.stringify(body);
    assert.equal(txt.includes(gen.plaintext), false);
  });
});

test("6: insufficient permissions are rejected with 403", async () => {
  const store = makeStore();
  const gen = store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  }); // only read
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const res = await fetch(`${base}/v1/test/echo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ action: "issue", data: "x" }), // needs issue
    });
    assert.equal(res.status, 403);
    const body = await res.json();
    assert.equal(body.error.code, "FORBIDDEN");
  });
});

test("7: cross-tenant access is denied", async () => {
  const store = makeStore();
  const gen = store.addGenerated({
    tenantId: "tenant-a",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const res = await fetch(`${base}/v1/test/tenants/tenant-b/resource`, {
      headers: { Authorization: `Bearer ${gen.plaintext}` },
    });
    assert.equal(res.status, 403);
    const body = await res.json();
    assert.equal(body.error.code, "FORBIDDEN");
  });
});

test("8: caller-supplied tenant override is rejected", async () => {
  const store = makeStore();
  const gen = store.addGenerated({
    tenantId: "tenant-a",
    principalId: "p1",
    permissions: ["credentials:issue"],
  });
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const res = await fetch(`${base}/v1/test/echo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ tenantId: "tenant-b", action: "issue" }),
    });
    assert.equal(res.status, 403);
    const body = await res.json();
    assert.equal(body.error.code, "FORBIDDEN");
    assert.match(body.error.message ?? "", /Tenant override/);

    // Also test caller-supplied permissions / approved / issuerId
    const res2 = await fetch(`${base}/v1/test/echo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        action: "issue",
        permissions: ["credentials:revoke"],
      }),
    });
    assert.equal(res2.status, 403);
    const res3 = await fetch(`${base}/v1/test/echo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ action: "issue", approved: true }),
    });
    assert.equal(res3.status, 403);
    const res4 = await fetch(`${base}/v1/test/echo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ action: "issue", issuerId: "evil-issuer" }),
    });
    assert.equal(res4.status, 403);
  });
});

test("9: oversized request is rejected with 413", async () => {
  const store = makeStore();
  const gen = store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:issue"],
  });
  // Small limit for test: 1KB
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    bodyLimitMaxSize: 1024,
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const big = "x".repeat(2048);
    const res = await fetch(`${base}/v1/test/echo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ action: "issue", big }),
    });
    assert.equal(res.status, 413);
    const body = await res.json();
    assert.equal(body.error.code, "PAYLOAD_TOO_LARGE");
  });
});

test("10: malformed JSON is rejected with 400", async () => {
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
    const res = await fetch(`${base}/v1/test/echo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "application/json",
      },
      body: "{ not json",
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.error.code, "BAD_REQUEST");
  });
});

test("11: unsupported content type is rejected with 415", async () => {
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
    const res = await fetch(`${base}/v1/test/echo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gen.plaintext}`,
        "content-type": "text/plain",
      },
      body: "hello",
    });
    assert.equal(res.status, 415);
    const body = await res.json();
    assert.equal(body.error.code, "UNSUPPORTED_MEDIA_TYPE");
  });
});

test("12: rate limiting enforces bounded state and returns 429", async () => {
  const store = makeStore();
  const gen = store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  const limiter = new RateLimiter({ windowMs: 60_000, max: 2, maxKeys: 10 });
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    rateLimiter: limiter,
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const headers = { Authorization: `Bearer ${gen.plaintext}` };
    const r1 = await fetch(`${base}/v1/test/secure`, { headers });
    assert.equal(r1.status, 200);
    const r2 = await fetch(`${base}/v1/test/secure`, { headers });
    assert.equal(r2.status, 200);
    const r3 = await fetch(`${base}/v1/test/secure`, { headers });
    assert.equal(r3.status, 429);
    const body = await r3.json();
    assert.equal(body.error.code, "RATE_LIMITED");
    assert.equal(r3.headers.get("x-ratelimit-remaining"), "0");

    // Bounded state: create many distinct keys and ensure eviction doesn't crash
    for (let i = 0; i < 15; i++) {
      const g = store.addGenerated({
        tenantId: `t-${i}`,
        principalId: `p-${i}`,
        permissions: ["credentials:read"],
      });
      const rr = await fetch(`${base}/v1/test/secure`, {
        headers: { Authorization: `Bearer ${g.plaintext}` },
      });
      assert.ok([200, 429].includes(rr.status));
    }
    assert.ok(limiter.size() <= 10);
  });
});

test("13: missing security configuration fails closed", async () => {
  const app = await createSecuredApp({
    authenticator: null,
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const ready = await fetch(`${base}/ready`);
    assert.equal(ready.status, 503);
    const rBody = await ready.json();
    assert.equal(rBody.code, "RUNTIME_NOT_CONFIGURED");

    const res = await fetch(`${base}/v1/test/secure`);
    assert.equal(res.status, 503);
    const body = await res.json();
    assert.equal(body.error.code, "SERVICE_UNAVAILABLE");
  });
});

test("14: no secret leakage in logs or responses", async () => {
  const store = makeStore();
  const gen = store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    includeTestRoutes: true,
  });

  // Capture console.log and console.error
  const logs = [];
  const errors = [];
  const origLog = console.log;
  const origErr = console.error;
  console.log = (...args) => logs.push(args.join(" "));
  console.error = (...args) => errors.push(args.join(" "));

  try {
    await withServer(app, async (base) => {
      const res = await fetch(`${base}/v1/test/secure`, {
        headers: { Authorization: `Bearer ${gen.plaintext}` },
      });
      assert.equal(res.status, 200);
      const body = await res.json();
      const respText = JSON.stringify(body);
      // Response must not contain key, hash, or stack
      assert.equal(respText.includes(gen.plaintext), false);
      assert.equal(respText.includes("stack"), false);
      assert.equal(respText.includes("private"), false);

      // Try invalid to trigger error path
      const bad = await fetch(`${base}/v1/test/secure`, {
        headers: { Authorization: "Bearer bad-key" },
      });
      assert.equal(bad.status, 401);
      const badBody = await bad.json();
      assert.equal(JSON.stringify(badBody).includes("bad-key"), false);
    });

    const allLogs = logs.join("\n") + errors.join("\n");
    // Logs must not contain plaintext key, authorization header, credential bodies, or private keys
    assert.equal(allLogs.includes(gen.plaintext), false);
    assert.equal(allLogs.toLowerCase().includes("authorization"), false);
    assert.equal(allLogs.includes("stack"), false);
    assert.equal(allLogs.toLowerCase().includes("private"), false);
  } finally {
    console.log = origLog;
    console.error = origErr;
  }
});

test("request identifiers are present and unique", async () => {
  const store = makeStore();
  store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const r1 = await fetch(`${base}/health`);
    const r2 = await fetch(`${base}/health`);
    const id1 = r1.headers.get("x-request-id");
    const id2 = r2.headers.get("x-request-id");
    assert.ok(id1);
    assert.ok(id2);
    assert.notEqual(id1, id2);
  });
});

test("structured sanitized errors never expose stack or keys", async () => {
  const store = makeStore();
  store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  const app = await createSecuredApp({
    authenticator: makeAuth(store),
    includeTestRoutes: true,
  });
  await withServer(app, async (base) => {
    const res = await fetch(`${base}/v1/test/secure`, {
      headers: { Authorization: "Bearer invalid" },
    });
    const body = await res.json();
    assert.equal(body.error.code, "UNAUTHORIZED");
    assert.equal(typeof body.error.requestId, "string");
    // No stack trace
    assert.equal("stack" in body.error, false);
    assert.equal("stack" in body, false);
  });
});

test("hash storage never keeps plaintext and uses timing-safe compare", async () => {
  const { hashApiKey, safeEqual } = await import("../dist/auth.js");
  const store = makeStore();
  const gen = store.addGenerated({
    tenantId: "t1",
    principalId: "p1",
    permissions: ["credentials:read"],
  });
  // Stored hash length is 32 bytes (SHA256)
  assert.equal(gen.record.hash.length, 32);
  // Plaintext not stored; verify we can recover via hash
  const h = hashApiKey(gen.plaintext);
  assert.ok(safeEqual(h, gen.record.hash));
  // Different key fails safeEqual
  const h2 = hashApiKey("different-key");
  assert.equal(safeEqual(h, h2), false);
});
