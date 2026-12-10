import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { rootCertificates } from "node:tls";
import { test } from "node:test";
import {
  VerifierRuntime,
  createSecuredApp,
  validateVerifierPolicy,
  validateReferenceConfig,
} from "@volunteer-protocol/api";

const issuer = "https://issuer.example.test/credentials";
const policy = {
  tenantId: "isolated-consumer",
  policyId: "consumer-policy",
  issuers: [
    {
      issuer,
      historyPath: "./public-history.sqlite",
      allowedUrls: [issuer, "https://issuer.example.test/status/1"],
    },
  ],
  allowedOrigins: ["https://issuer.example.test"],
  trustedCertificateAuthorities: rootCertificates[0],
  rollbackDirectory: "./rollback",
  maxStatusAgeMs: 60_000,
};

test("isolated API tarball exposes the verifier runtime, reference bin and HTTP contract", async () => {
  assert.ok(validateVerifierPolicy(policy));
  assert.throws(
    () => validateVerifierPolicy({ ...policy, privateKeyMultibase: "z" }),
    /VERIFIER_POLICY_PRIVATE_MATERIAL/,
  );
  assert.throws(
    () =>
      validateReferenceConfig({
        version: 1,
        role: "verifier",
        apiKeys: [],
        verifier: { tenants: [] },
      }),
    /REFERENCE_CONFIG_INVALID/,
  );
  const runtime = new VerifierRuntime(policy);
  try {
    assert.equal(runtime.tenantId, "isolated-consumer");
    assert.equal(runtime.isReady(), false, "not ready before init");
    const app = await createSecuredApp({
      serviceRole: "verifier",
      authenticator: { authenticate: async () => null },
      verifierRuntimes: new Map([[runtime.tenantId, runtime]]),
    });
    assert.equal((await app.request("/ready")).status, 503);
    const spec = await (await app.request("/openapi.json")).json();
    assert.ok(spec.paths["/v1/credentials/verify"]);
    assert.ok(spec.components.schemas.VerificationResult);
    const unauthenticated = await app.request("/v1/credentials/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ credential: {} }),
    });
    assert.equal(unauthenticated.status, 401);
    assert.equal(unauthenticated.headers.get("cache-control"), "no-store");
  } finally {
    runtime.close();
  }
  const entry = fileURLToPath(import.meta.resolve("@volunteer-protocol/api"));
  const packageRoot = dirname(dirname(entry));
  assert.ok(existsSync(join(packageRoot, "bin", "tiwizi-api.js")));
});
