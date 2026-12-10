import assert from "node:assert/strict";
import { once } from "node:events";
import { existsSync, writeFileSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { rootCertificates } from "node:tls";
import { DatabaseSync } from "node:sqlite";
import { serve } from "@hono/node-server";
import {
  createSecuredApp,
  InMemoryApiKeyStore,
  RateLimiter,
} from "../dist/app.js";
import { ApiKeyAuthenticator } from "../dist/middleware.js";
import { Authorizer } from "../dist/authorizer.js";
import {
  VerifierRuntime,
  validateVerifierPolicy,
  rollbackStoreFileName,
} from "../dist/verifier-runtime.js";
import {
  startReferenceServer,
  validateReferenceConfig,
} from "../dist/reference-server.js";
import { hashApiKey } from "../dist/auth.js";
import { createSyntheticIssuer } from "./helpers/synthetic-issuer.mjs";

const issuer = "https://issuer.example.test/issuer";
const statusUrl = "https://issuer.example.test/status/1";
const ca = rootCertificates[0];

const outcome = {
  proof: "valid",
  issuerAuthorization: "valid",
  status: "active",
  issuerTrust: "trusted",
  presenterIdentity: "not_checked",
  claimAccuracy: "not_checked",
  issues: [],
  policyId: "fake-policy",
  checkedAt: "2026-01-01T00:00:00.000Z",
};

async function withServer(app, callback) {
  const server = serve({ fetch: app.fetch, hostname: "127.0.0.1", port: 0 });
  await once(server, "listening");
  try {
    await callback(`http://127.0.0.1:${server.address().port}`);
  } finally {
    await new Promise((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  }
}

function fakeRuntime(tenantId, verify = async () => outcome) {
  const calls = [];
  return {
    calls,
    runtime: {
      tenantId,
      isReady: () => true,
      verify: async (credential, signal) => {
        calls.push({ credential, signal });
        return verify(credential, signal);
      },
    },
  };
}

async function harness(options = {}) {
  const keys = new InMemoryApiKeyStore();
  const verifier = keys.addGenerated({
    tenantId: "tenant-a",
    principalId: "verifier-a",
    permissions: ["credentials:verify"],
  });
  const readOnly = keys.addGenerated({
    tenantId: "tenant-a",
    principalId: "read-only",
    permissions: ["credentials:read", "credentials:issue"],
  });
  const noPolicy = keys.addGenerated({
    tenantId: "tenant-without-policy",
    principalId: "verifier-c",
    permissions: ["credentials:verify"],
  });
  const fake = fakeRuntime("tenant-a", options.verify);
  const app = await createSecuredApp({
    serviceRole: "verifier",
    authenticator: new ApiKeyAuthenticator(keys),
    authorizer: new Authorizer(),
    verifierRuntimes: new Map([["tenant-a", fake.runtime]]),
    ...options.app,
  });
  return { app, verifier, readOnly, noPolicy, calls: fake.calls };
}

function post(base, body, token, headers = {}) {
  return fetch(`${base}/v1/credentials/verify`, {
    method: "POST",
    headers: {
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      "content-type": "application/json",
      ...headers,
    },
    body,
  });
}

test("verify: completed verification returns independent outcomes with no-store", async () => {
  const { app, verifier, calls } = await harness();
  await withServer(app, async (base) => {
    const response = await post(
      base,
      JSON.stringify({ credential: { issuer } }),
      verifier.plaintext,
    );
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("cache-control"), "no-store");
    const body = await response.json();
    assert.deepEqual(body, outcome);
    assert.equal("verified" in body, false, "no universal verified boolean");
    assert.equal(calls.length, 1);
    assert.equal(calls[0].signal instanceof AbortSignal, true);
  });
});

test("verify: authentication, permission and tenant policy are enforced (all responses no-store)", async () => {
  const { app, readOnly, noPolicy, calls } = await harness();
  await withServer(app, async (base) => {
    const body = JSON.stringify({ credential: { issuer } });
    const missing = await post(base, body);
    assert.equal(missing.status, 401);
    assert.equal(missing.headers.get("cache-control"), "no-store");
    const bad = await post(base, body, "not-a-real-token");
    assert.equal(bad.status, 401);
    const forbidden = await post(base, body, readOnly.plaintext);
    assert.equal(forbidden.status, 403);
    assert.equal(forbidden.headers.get("cache-control"), "no-store");
    const unconfigured = await post(base, body, noPolicy.plaintext);
    assert.equal(unconfigured.status, 503);
    assert.equal(
      (await unconfigured.json()).error.code,
      "VERIFIER_POLICY_UNAVAILABLE",
    );
    assert.equal(calls.length, 0);
  });
});

test("verify: strict schema rejects caller-supplied trust, network and tenant settings", async () => {
  const { app, verifier, calls } = await harness();
  await withServer(app, async (base) => {
    const rejected = [
      { credential: { issuer }, tenantId: "tenant-b" },
      { credential: { issuer }, allowedUrls: ["https://evil.example/"] },
      { credential: { issuer }, trustedCertificateAuthorities: ca },
      { credential: { issuer }, keyHistory: [] },
      { credential: { issuer }, rollbackStore: "/tmp/x" },
      { credential: { issuer }, policyId: "other" },
      { credential: [issuer] },
      { credential: "string" },
      {},
      [],
    ];
    for (const value of rejected) {
      const response = await post(
        base,
        JSON.stringify(value),
        verifier.plaintext,
      );
      assert.equal(response.status, 400, JSON.stringify(value));
      assert.equal(response.headers.get("cache-control"), "no-store");
    }
    assert.equal((await post(base, "{broken", verifier.plaintext)).status, 400);
    assert.equal((await post(base, "", verifier.plaintext)).status, 400);
    const text = await post(
      base,
      JSON.stringify({ credential: {} }),
      verifier.plaintext,
      { "content-type": "text/plain" },
    );
    assert.equal(text.status, 415);
    assert.equal(calls.length, 0);
  });
});

test("verify: oversized requests are rejected by declared length, streamed length and credential size", async () => {
  const { app, verifier, calls } = await harness();
  await withServer(app, async (base) => {
    const huge = JSON.stringify({
      credential: { issuer, pad: "x".repeat(70_000) },
    });
    const declared = await post(base, huge, verifier.plaintext);
    assert.equal(declared.status, 413);
    assert.equal(declared.headers.get("cache-control"), "no-store");

    // Chunked transfer without Content-Length: the stream reader stops at the limit.
    const url = new URL(`${base}/v1/credentials/verify`);
    const streamed = await new Promise((resolve, reject) => {
      const req = httpRequest(
        {
          host: url.hostname,
          port: url.port,
          path: url.pathname,
          method: "POST",
          headers: {
            authorization: `Bearer ${verifier.plaintext}`,
            "content-type": "application/json",
            "transfer-encoding": "chunked",
          },
        },
        (res) => {
          res.resume();
          res.on("end", () => resolve(res.statusCode));
        },
      );
      req.on("error", (error) =>
        error.code === "ECONNRESET" || error.code === "EPIPE"
          ? resolve("reset")
          : reject(error),
      );
      req.write('{"credential":{"pad":"');
      const chunk = "y".repeat(8192);
      let sent = 0;
      const pump = () => {
        while (sent < 200_000) {
          sent += chunk.length;
          if (!req.write(chunk)) return req.once("drain", pump);
        }
        req.end('"}}');
      };
      pump();
    });
    assert.ok(
      streamed === 413 || streamed === "reset",
      `streamed oversize -> ${streamed}`,
    );

    // Fits the request envelope but exceeds the 64 KiB credential limit.
    const credential = { issuer, pad: "z".repeat(65_540 - 30) };
    const overCredential = await post(
      base,
      JSON.stringify({ credential }),
      verifier.plaintext,
    );
    assert.equal(overCredential.status, 413);
    assert.equal(calls.length, 0);
  });
});

test("verify: per-principal rate limit and process-wide concurrency bound", async () => {
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  const { app, verifier } = await harness({
    verify: async () => {
      await gate;
      return outcome;
    },
    app: {
      verifyRateLimiter: new RateLimiter({
        windowMs: 60_000,
        max: 3,
        maxKeys: 10,
      }),
      maxConcurrentVerifications: 1,
    },
  });
  await withServer(app, async (base) => {
    const body = JSON.stringify({ credential: { issuer } });
    const first = post(base, body, verifier.plaintext);
    await new Promise((resolve) => setTimeout(resolve, 100));
    const busy = await post(base, body, verifier.plaintext);
    assert.equal(busy.status, 503);
    assert.equal((await busy.json()).error.code, "VERIFIER_BUSY");
    assert.equal(busy.headers.get("retry-after"), "1");
    release();
    assert.equal((await first).status, 200);
    assert.equal((await post(base, body, verifier.plaintext)).status, 200);
    const limited = await post(base, body, verifier.plaintext);
    assert.equal(limited.status, 429);
    assert.ok(Number(limited.headers.get("retry-after")) >= 1);
    assert.equal(limited.headers.get("cache-control"), "no-store");
  });
});

test("verify: resolution deadline aborts the runtime signal and returns 504", async () => {
  let observed;
  const { app, verifier } = await harness({
    verify: (_credential, signal) =>
      new Promise((_resolve, reject) => {
        observed = signal;
        signal.addEventListener("abort", () =>
          reject(new Error("REQUEST_CANCELLED")),
        );
      }),
    app: { requestTimeoutMs: 400 },
  });
  await withServer(app, async (base) => {
    const response = await post(
      base,
      JSON.stringify({ credential: { issuer } }),
      verifier.plaintext,
    );
    assert.equal(response.status, 504);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(observed.aborted, true);
  });
});

test("verify: unexpected runtime errors never leak credential content to responses or logs", async () => {
  const secret = "urn:uuid:99999999-9999-4999-8999-999999999999";
  const { app, verifier } = await harness({
    verify: async () => {
      throw new Error(`boom ${secret} proofValue=zSecret`);
    },
  });
  const logged = [];
  const original = { log: console.log, error: console.error };
  console.log = (...args) => logged.push(args.join(" "));
  console.error = (...args) => logged.push(args.join(" "));
  try {
    await withServer(app, async (base) => {
      const response = await post(
        base,
        JSON.stringify({
          credential: { issuer, id: secret, proof: { proofValue: "zSecret" } },
        }),
        verifier.plaintext,
      );
      assert.equal(response.status, 500);
      const text = await response.text();
      assert.equal(text.includes(secret), false);
      assert.equal(text.includes("zSecret"), false);
    });
  } finally {
    Object.assign(console, original);
  }
  const all = logged.join("\n");
  assert.equal(all.includes(secret), false);
  assert.equal(all.includes("zSecret"), false);
  assert.ok(all.includes("VERIFY_ERROR"));
});

test("readiness: verifier-only role needs no issuer or idempotency infrastructure and fails closed", async () => {
  const keys = new InMemoryApiKeyStore();
  const auth = new ApiKeyAuthenticator(keys);
  const ready = fakeRuntime("t").runtime;
  const notReady = { ...ready, isReady: () => false };
  const throwing = {
    ...ready,
    isReady: () => {
      throw new Error("db gone");
    },
  };
  const cases = [
    [
      {
        serviceRole: "verifier",
        authenticator: auth,
        verifierRuntimes: new Map([["t", ready]]),
      },
      200,
      undefined,
    ],
    [
      { serviceRole: "verifier", authenticator: auth },
      503,
      "VERIFIER_NOT_CONFIGURED",
    ],
    [
      {
        serviceRole: "verifier",
        authenticator: auth,
        verifierRuntimes: new Map([["t", notReady]]),
      },
      503,
      "VERIFIER_NOT_READY",
    ],
    [
      {
        serviceRole: "verifier",
        authenticator: auth,
        verifierRuntimes: new Map([["t", throwing]]),
      },
      503,
      "VERIFIER_NOT_READY",
    ],
    [
      { serviceRole: "verifier", verifierRuntimes: new Map([["t", ready]]) },
      503,
      "RUNTIME_NOT_CONFIGURED",
    ],
    [
      {
        serviceRole: "combined",
        authenticator: auth,
        verifierRuntimes: new Map([["t", ready]]),
      },
      503,
      "ISSUER_NOT_CONFIGURED",
    ],
    [
      { serviceRole: "issuer", authenticator: auth },
      503,
      "ISSUER_NOT_CONFIGURED",
    ],
  ];
  for (const [options, status, code] of cases) {
    const app = await createSecuredApp(options);
    const response = await app.request("/ready");
    assert.equal(
      response.status,
      status,
      JSON.stringify({ role: options.serviceRole, code }),
    );
    const body = await response.json();
    if (code) assert.equal(body.code, code);
    else assert.equal(body.role, "verifier");
  }
  await assert.rejects(
    createSecuredApp({
      serviceRole: "verifier",
      authenticator: auth,
      verifierRuntimes: new Map([["t", ready]]),
      idempotencyStore: { isReady: () => true },
    }),
    /SERVICE_ROLE_MISMATCH/,
  );
  await assert.rejects(
    createSecuredApp({
      serviceRole: "issuer",
      authenticator: auth,
      verifierRuntimes: new Map([["t", ready]]),
    }),
    /SERVICE_ROLE_MISMATCH/,
  );
  // The verify route does not exist in an issuer-only deployment (authentication still runs first).
  const caller = keys.addGenerated({
    tenantId: "t",
    principalId: "p",
    permissions: ["credentials:verify"],
  });
  const issuerOnly = await createSecuredApp({
    serviceRole: "issuer",
    authenticator: auth,
  });
  const missing = await issuerOnly.request("/v1/credentials/verify", {
    method: "POST",
    headers: {
      authorization: `Bearer ${caller.plaintext}`,
      "content-type": "application/json",
    },
    body: "{}",
  });
  assert.equal(missing.status, 404);
});

test("openapi: verify contract is documented per role with independent outcomes", async () => {
  const verifierApp = await createSecuredApp({
    serviceRole: "verifier",
    authenticator: new ApiKeyAuthenticator(new InMemoryApiKeyStore()),
    verifierRuntimes: new Map([["t", fakeRuntime("t").runtime]]),
  });
  const spec = await (await verifierApp.request("/openapi.json")).json();
  assert.equal(spec.openapi, "3.1.0");
  const verify = spec.paths["/v1/credentials/verify"].post;
  assert.deepEqual(verify.security, [{ bearerAuth: [] }]);
  assert.equal(
    verify.requestBody.content["application/json"].schema.additionalProperties,
    false,
  );
  assert.deepEqual(
    verify.requestBody.content["application/json"].schema.required,
    ["credential"],
  );
  for (const code of [
    "200",
    "400",
    "401",
    "403",
    "413",
    "415",
    "429",
    "503",
    "504",
  ])
    assert.ok(verify.responses[code], code);
  const result = spec.components.schemas.VerificationResult;
  for (const field of [
    "proof",
    "issuerAuthorization",
    "status",
    "issuerTrust",
    "presenterIdentity",
    "claimAccuracy",
    "issues",
  ])
    assert.ok(result.required.includes(field), field);
  assert.equal("verified" in result.properties, false);
  assert.equal(
    spec.paths["/v1/credentials/issue"],
    undefined,
    "verifier-only spec omits issuance",
  );
  const issuerApp = await createSecuredApp({
    serviceRole: "issuer",
    authenticator: new ApiKeyAuthenticator(new InMemoryApiKeyStore()),
  });
  const issuerSpec = await (await issuerApp.request("/openapi.json")).json();
  assert.equal(issuerSpec.paths["/v1/credentials/verify"], undefined);
  assert.ok(issuerSpec.paths["/v1/credentials/issue"]);
});

function basePolicy(root, overrides = {}) {
  return {
    tenantId: "tenant-a",
    policyId: "policy-a",
    issuers: [
      {
        issuer,
        historyPath: join(root, "history.sqlite"),
        allowedUrls: [issuer, statusUrl],
      },
    ],
    allowedOrigins: ["https://issuer.example.test"],
    trustedCertificateAuthorities: ca,
    rollbackDirectory: join(root, "rollback"),
    maxStatusAgeMs: 600_000,
    ...overrides,
  };
}

test("policy: trusted verifier configuration is validated strictly and never accepts private material", async () => {
  const root = "/nonexistent-policy-root";
  assert.ok(validateVerifierPolicy(basePolicy(root)));
  const invalid = [
    basePolicy(root, { allowedOrigins: ["http://issuer.example.test"] }),
    basePolicy(root, { allowedOrigins: ["https://other.example.test"] }),
    basePolicy(root, {
      issuers: [{ issuer, historyPath: "h", allowedUrls: [statusUrl] }],
    }),
    basePolicy(root, {
      issuers: [
        {
          issuer,
          historyPath: "h",
          allowedUrls: [issuer, "https://issuer.example.test:8443/status"],
        },
      ],
    }),
    basePolicy(root, {
      issuers: [
        {
          issuer,
          historyPath: "h",
          allowedUrls: [issuer, "https://11.0.0.1/status"],
        },
      ],
    }),
    basePolicy(root, {
      issuers: [
        {
          issuer,
          historyPath: "h",
          allowedUrls: [issuer, `${statusUrl}#frag`],
        },
      ],
    }),
    basePolicy(root, {
      issuers: [
        {
          issuer,
          historyPath: "h",
          allowedUrls: [issuer],
          privateKeyMultibase: "z",
        },
      ],
    }),
    basePolicy(root, { issuers: [] }),
    basePolicy(root, { trustedCertificateAuthorities: "" }),
    basePolicy(root, {
      trustedCertificateAuthorities: `${ca}\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----`,
    }),
    basePolicy(root, {
      trustedCertificateAuthorities:
        "-----BEGIN CERTIFICATE-----\nnot-a-cert\n-----END CERTIFICATE-----",
    }),
    basePolicy(root, { maxStatusAgeMs: 0 }),
    basePolicy(root, { idempotencyPath: "/tmp/idem.sqlite" }),
    basePolicy(root, { unknownSetting: true }),
    basePolicy(root, { policyId: "../escape" }),
  ];
  for (const policy of invalid)
    assert.throws(
      () => validateVerifierPolicy(policy),
      /VERIFIER_/,
      JSON.stringify(policy).slice(0, 200),
    );
});

test("runtime: fails closed without trusted history, isolates rollback storage, closes handles", async () => {
  const root = await mkdtemp(join(tmpdir(), "api-verifier-runtime-"));
  try {
    const missing = new VerifierRuntime(basePolicy(root));
    await assert.rejects(missing.init(), /VERIFIER_HISTORY_MISSING/);
    assert.equal(missing.isReady(), false);

    const synthetic = await createSyntheticIssuer(issuer);
    // History exists but holds no active key: trust is never inferred.
    const emptyPath = join(root, "empty.sqlite");
    const { createKeyHistory } = await import("@volunteer-protocol/sdk");
    createKeyHistory({
      path: emptyPath,
      tenantId: "tenant-a",
      issuer,
      authorize: () => true,
    }).close();
    const empty = new VerifierRuntime(
      basePolicy(root, {
        issuers: [{ issuer, historyPath: emptyPath, allowedUrls: [issuer] }],
      }),
    );
    await assert.rejects(empty.init(), /VERIFIER_TRUST_HISTORY_EMPTY/);

    await synthetic.writeTrustedHistory(
      join(root, "history.sqlite"),
      "tenant-a",
    );
    await synthetic.writeTrustedHistory(
      join(root, "history-b.sqlite"),
      "tenant-b",
    );
    const a = new VerifierRuntime(basePolicy(root));
    const b = new VerifierRuntime(
      basePolicy(root, {
        tenantId: "tenant-b",
        issuers: [
          {
            issuer,
            historyPath: join(root, "history-b.sqlite"),
            allowedUrls: [issuer, statusUrl],
          },
        ],
      }),
    );
    await a.init();
    await b.init();
    assert.equal(a.isReady(), true);
    assert.notEqual(
      rollbackStoreFileName("tenant-a", "policy-a"),
      rollbackStoreFileName("tenant-b", "policy-a"),
    );
    assert.notEqual(
      rollbackStoreFileName("tenant-a", "policy-a"),
      rollbackStoreFileName("tenant-a", "policy-b"),
    );
    assert.ok(
      existsSync(
        join(root, "rollback", rollbackStoreFileName("tenant-a", "policy-a")),
      ),
    );
    assert.ok(
      existsSync(
        join(root, "rollback", rollbackStoreFileName("tenant-b", "policy-a")),
      ),
    );

    // Untrusted issuer: completed verification, nothing resolved over the network.
    const foreign = await createSyntheticIssuer(
      "https://untrusted.example.test/issuer",
    );
    const credential = await foreign.issueCredential({
      statusListCredential: "https://untrusted.example.test/status",
    });
    const result = await a.verify(credential);
    assert.equal(result.issuerTrust, "untrusted");
    assert.equal(result.proof, "not_checked");
    assert.equal(result.status, "unknown");
    assert.deepEqual(
      result.issues.map((issue) => issue.code),
      ["ISSUER_NOT_TRUSTED"],
    );
    assert.equal(result.presenterIdentity, "not_checked");
    assert.equal(result.claimAccuracy, "not_checked");
    const notObject = await a.verify("x");
    assert.equal(notObject.issues[0].code, "CREDENTIAL_NOT_OBJECT");

    a.close();
    b.close();
    assert.equal(a.isReady(), false);
    await assert.rejects(a.verify(credential), /VERIFIER_NOT_READY/);
    // Handles are released: an exclusive transaction on each database succeeds.
    for (const file of [
      join(root, "history.sqlite"),
      join(root, "rollback", rollbackStoreFileName("tenant-a", "policy-a")),
    ]) {
      const db = new DatabaseSync(file);
      db.exec("BEGIN EXCLUSIVE; COMMIT;");
      db.close();
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("reference configs: verifier-only, issuer-only and combined start independently", async () => {
  const root = await mkdtemp(join(tmpdir(), "api-reference-config-"));
  const servers = [];
  try {
    const synthetic = await createSyntheticIssuer(issuer);
    await synthetic.writeTrustedHistory(
      join(root, "history.sqlite"),
      "tenant-a",
    );
    await writeFile(join(root, "ca.pem"), ca);
    const token = "reference-config-token";
    const apiKeys = [
      {
        id: "k1",
        sha256: hashApiKey(token).toString("hex"),
        tenantId: "tenant-a",
        principalId: "p1",
        permissions: [
          "credentials:verify",
          "credentials:issue",
          "credentials:read",
        ],
      },
    ];
    const { trustedCertificateAuthorities: _ignored, ...policy } =
      basePolicy(root);
    void _ignored;
    const verifierSection = {
      tenants: [
        { ...policy, trustedCertificateAuthoritiesPath: join(root, "ca.pem") },
      ],
    };
    const issuerSection = (name) => {
      // Operator-managed trusted authorization registry (empty: nothing is approved yet).
      const authorizationPath = join(root, `${name}-authorization.json`);
      writeFileSync(
        authorizationPath,
        JSON.stringify({
          version: 1,
          tenantId: "tenant-a",
          issuerId: "https://issuer.example.test/issuer",
        }),
        { mode: 0o644 },
      );
      return {
        idempotencyPath: join(root, `${name}-idempotency.sqlite`),
        tenants: [
          {
            tenantId: "tenant-a",
            issuerId: "https://issuer.example.test/issuer",
            statusListId: "https://issuer.example.test/status/1",
            baseDir: join(root, `${name}-issuer`),
            provision: true,
            authorizationPath,
          },
        ],
      };
    };

    assert.throws(
      () =>
        validateReferenceConfig({
          version: 1,
          role: "verifier",
          apiKeys,
          verifier: verifierSection,
          issuer: issuerSection("x"),
        }),
      /verifier role must not configure issuer/,
    );
    assert.throws(
      () =>
        validateReferenceConfig({
          version: 1,
          role: "verifier",
          apiKeys,
          verifier: verifierSection,
          extra: 1,
        }),
      /not allowed/,
    );
    assert.throws(
      () =>
        validateReferenceConfig({
          version: 1,
          role: "verifier",
          apiKeys: [{ ...apiKeys[0], token }],
          verifier: verifierSection,
        }),
      /not allowed/,
    );

    const verifierOnly = await startReferenceServer({
      version: 1,
      role: "verifier",
      apiKeys,
      verifier: verifierSection,
    });
    servers.push(verifierOnly);
    const ready = await fetch(`http://127.0.0.1:${verifierOnly.port}/ready`);
    assert.equal(ready.status, 200);
    assert.equal((await ready.json()).role, "verifier");
    assert.equal(existsSync(join(root, "x-idempotency.sqlite")), false);
    const issueOnVerifier = await fetch(
      `http://127.0.0.1:${verifierOnly.port}/v1/credentials/issue`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: "{}",
      },
    );
    assert.equal(issueOnVerifier.status, 404);

    const issuerOnly = await startReferenceServer({
      version: 1,
      role: "issuer",
      apiKeys,
      issuer: issuerSection("issuer-only"),
    });
    servers.push(issuerOnly);
    const issuerReady = await fetch(
      `http://127.0.0.1:${issuerOnly.port}/ready`,
    );
    assert.equal(issuerReady.status, 200);
    assert.equal((await issuerReady.json()).role, "issuer");
    const verifyOnIssuer = await fetch(
      `http://127.0.0.1:${issuerOnly.port}/v1/credentials/verify`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ credential: {} }),
      },
    );
    assert.equal(verifyOnIssuer.status, 404);

    const combined = await startReferenceServer({
      version: 1,
      role: "combined",
      apiKeys,
      verifier: {
        tenants: [
          { ...verifierSection.tenants[0], policyId: "combined-policy" },
        ],
      },
      issuer: issuerSection("combined"),
    });
    servers.push(combined);
    const combinedReady = await fetch(
      `http://127.0.0.1:${combined.port}/ready`,
    );
    assert.equal(combinedReady.status, 200);
    const spec = await (
      await fetch(`http://127.0.0.1:${combined.port}/openapi.json`)
    ).json();
    assert.ok(
      spec.paths["/v1/credentials/verify"] &&
        spec.paths["/v1/credentials/issue"],
    );

    // A verifier reference config with an unavailable trust anchor never starts.
    await assert.rejects(
      startReferenceServer({
        version: 1,
        role: "verifier",
        apiKeys,
        verifier: {
          tenants: [
            {
              ...verifierSection.tenants[0],
              trustedCertificateAuthoritiesPath: join(root, "missing.pem"),
            },
          ],
        },
      }),
      /VERIFIER_CA_UNAVAILABLE/,
    );
    const history = await readFile(join(root, "history.sqlite"));
    assert.ok(history.length > 0);
  } finally {
    for (const server of servers) await server.close();
    await rm(root, { recursive: true, force: true });
  }
});
