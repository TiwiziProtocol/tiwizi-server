import { once } from "node:events";
import { readFileSync } from "node:fs";
import { serve } from "@hono/node-server";
import { hashApiKey, InMemoryApiKeyStore } from "../dist/auth.js";
import { createSecuredApp } from "../dist/app.js";
import { ApiKeyAuthenticator } from "../dist/middleware.js";
import { Authorizer } from "../dist/authorizer.js";
import { SqliteIdempotencyStore } from "../dist/idempotency-sqlite.js";
import { IssuerRuntime } from "../dist/issuer-runtime.js";

const {
  API_TOKEN,
  BASE_DIR,
  CRASH_MODE = "",
  IDEMPOTENCY_PATH,
  ISSUER_ID,
  LEASE_MS = "1000",
  PROVISION = "0",
  STATUS_LIST_ID,
  TENANT_ID,
} = process.env;

if (
  !API_TOKEN ||
  !BASE_DIR ||
  !IDEMPOTENCY_PATH ||
  !ISSUER_ID ||
  !STATUS_LIST_ID ||
  !TENANT_ID
) {
  throw new Error("Missing isolated API process configuration");
}

const keys = new InMemoryApiKeyStore();
keys.add({
  id: "isolated-api-test",
  hash: hashApiKey(API_TOKEN),
  tenantId: TENANT_ID,
  principalId: "isolated-principal",
  permissions: ["credentials:issue", "credentials:read"],
  allowedIssuers: [ISSUER_ID],
  expiresAt: null,
  revoked: false,
  createdAt: Date.now(),
});

const runtime = new IssuerRuntime({
  tenantId: TENANT_ID,
  issuerId: ISSUER_ID,
  statusListId: STATUS_LIST_ID,
  baseDir: BASE_DIR,
});
if (PROVISION === "1") {
  await runtime.provision(TENANT_ID);
} else {
  await runtime.init();
}

const idempotency = new SqliteIdempotencyStore(IDEMPOTENCY_PATH, {
  leaseMs: Number(LEASE_MS),
});

if (CRASH_MODE === "before-reservation-link") {
  idempotency.associateReservation = async () => process.exit(71);
} else if (CRASH_MODE === "before-activate") {
  runtime.getStore().activate = async () => process.exit(72);
} else if (CRASH_MODE === "after-activate") {
  idempotency.complete = async () => process.exit(73);
}

const app = await createSecuredApp({
  authenticator: new ApiKeyAuthenticator(keys),
  authorizer: new Authorizer(),
  issuerRuntimes: new Map([[TENANT_ID, runtime]]),
  idempotencyStore: idempotency,
  contributionApproval: {
    authorize: (input) =>
      input.principal.tenantId === input.tenantId &&
      input.issuerId === ISSUER_ID &&
      input.principal.subject === "isolated-principal" &&
      input.sourceVersion.length > 0 &&
      input.contribution.approvalMethod === "manual_review",
  },
});
const server = serve({
  fetch: app.fetch,
  hostname: "127.0.0.1",
  port: 0,
});
await once(server, "listening");
console.log(
  JSON.stringify({
    ready: true,
    port: server.address().port,
    keyId: JSON.parse(readFileSync(`${BASE_DIR}/signing-key.json`, "utf8")).id,
  }),
);

process.on("SIGTERM", () => {
  server.close(async (error) => {
    runtime.close();
    await idempotency.close();
    process.exit(error ? 1 : 0);
  });
});
