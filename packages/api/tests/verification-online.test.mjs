// Real HTTP + HTTPS acceptance for POST /v1/credentials/verify.
// Runs inside the isolated Linux network namespace created by scripts/run-online-acceptance.sh:
//   - tiwizi.example.org -> 11.0.0.1 (independent HTTPS issuer fixture process)
//   - offline.example.org -> 11.0.0.3 (no listener, no route: unreachable)
// API processes are real subprocesses running as an unprivileged UID with no access to issuer keys.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmod,
  chown,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
  copyFile,
  appendFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { after, before, describe, it } from "node:test";
import { createSyntheticIssuer } from "./helpers/synthetic-issuer.mjs";

const enabled =
  process.platform === "linux" &&
  process.getuid?.() === 0 &&
  Boolean(
    process.env.TIWIZI_TLS_CERT &&
    process.env.TIWIZI_TLS_KEY &&
    process.env.TIWIZI_CA_CERT &&
    process.env.TIWIZI_UNTRUSTED_CA,
  );
const apiBin =
  process.env.TIWIZI_API_BIN || resolve("packages/api/bin/tiwizi-api.js");
const fixtureScript =
  process.env.TIWIZI_API_FIXTURE_SCRIPT ||
  resolve("tests/fixtures/api-https-issuer.mjs");
const evidencePath = process.env.TIWIZI_EVIDENCE_PATH;
const unprivileged = { uid: 65534, gid: 65534 };

const ORIGIN = "https://tiwizi.example.org";
const ISSUER = `${ORIGIN}/issuer`;
const STATUS = `${ORIGIN}/status/1`;
const STATUS_STALE = `${ORIGIN}/status/stale`;
const STATUS_REDIRECT = `${ORIGIN}/status/redirect`;
const STATUS_MISSING = `${ORIGIN}/status/missing`;
const STATUS_DROP = `${ORIGIN}/status/drop`;
const STATUS_UNLISTED = `${ORIGIN}/status/unlisted`;
const OFFLINE_ISSUER = "https://offline.example.org/issuer";
const OFFLINE_STATUS = "https://offline.example.org/status/1";
const OTHER_ISSUER = "https://other.example.org/issuer";

const tokens = {
  a: "synthetic-token-tenant-a-verifier",
  reader: "synthetic-token-tenant-a-reader",
  b: "synthetic-token-tenant-b-verifier",
  c: "synthetic-token-tenant-c-verifier",
  tls: "synthetic-token-tenant-tls-verifier",
  offline: "synthetic-token-tenant-offline-verifier",
};

const evidence = {
  scenarios: [],
  processes: [],
  startedAt: new Date().toISOString(),
};
const sha256 = (value) => createHash("sha256").update(value).digest("hex");

function startProcess(label, args, options) {
  const child = spawn(process.execPath, args, {
    stdio: ["ignore", "pipe", "pipe"],
    ...options,
  });
  const record = {
    label,
    pid: child.pid,
    uid: options.uid ?? process.getuid(),
    stdout: "",
    stderr: "",
    exitCode: null,
  };
  evidence.processes.push(record);
  child.stdout.on("data", (chunk) => (record.stdout += chunk));
  child.stderr.on("data", (chunk) => (record.stderr += chunk));
  const exited = new Promise((resolveExit) =>
    child.on("close", (code, signal) => {
      record.exitCode = code ?? signal;
      resolveExit(record.exitCode);
    }),
  );
  return { child, record, exited };
}

async function waitFor(record, exited, predicate, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const found = predicate(record);
    if (found) return found;
    if (record.exitCode !== null) return null;
    await Promise.race([new Promise((r) => setTimeout(r, 50)), exited]);
  }
  throw new Error(`timeout waiting for ${record.label}`);
}

function listening(record) {
  for (const line of record.stdout.split("\n")) {
    try {
      const message = JSON.parse(line);
      if (message.event === "LISTENING") return message;
    } catch {
      // not JSON
    }
  }
  return null;
}

describe(
  "API 04 online verification over real HTTP and HTTPS",
  {
    skip:
      !enabled && "requires Linux root inside the acceptance network namespace",
  },
  () => {
    let root, webDir, issuerPrivateDir, verifierDir, configPath;
    let issuerSide,
      offlineSide,
      credentials = {},
      statusLists = {};
    let fixture;
    let api = null;
    const sensitive = [];

    async function setRoutes(overrides = {}) {
      const routes = {
        "/issuer": { file: "controller.json" },
        "/status/1": { file: "status-1.json" },
        "/status/stale": { file: "status-stale.json" },
        "/status/redirect": { redirect: STATUS },
        "/status/drop": { drop: true },
        ...overrides,
      };
      await writeFile(join(webDir, "routes.json"), JSON.stringify(routes));
    }

    async function publish(file, document) {
      await writeFile(join(webDir, file), JSON.stringify(document));
    }

    async function fixtureRequests() {
      const text = await readFile(join(webDir, "requests.jsonl"), "utf8").catch(
        () => "",
      );
      return text
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line));
    }

    async function startApi(label, path = configPath) {
      const proc = startProcess(label, [apiBin, "--config", path], {
        cwd: verifierDir,
        ...unprivileged,
        env: { PATH: process.env.PATH },
      });
      const message = await waitFor(proc.record, proc.exited, listening);
      return { ...proc, port: message?.port, pid: proc.child.pid };
    }

    async function stopApi(instance) {
      instance.child.kill("SIGTERM");
      const code = await instance.exited;
      assert.equal(
        code,
        0,
        `${instance.record.label} exit ${code}: ${instance.record.stderr}`,
      );
    }

    async function call(
      scenario,
      { token, body, headers = {}, instance = api, raw } = {},
    ) {
      const before = (await fixtureRequests()).length;
      const response = await fetch(
        `http://127.0.0.1:${instance.port}/v1/credentials/verify`,
        {
          method: "POST",
          headers: {
            ...(token ? { authorization: `Bearer ${token}` } : {}),
            "content-type": "application/json",
            ...headers,
          },
          body: raw ?? JSON.stringify(body),
        },
      );
      const text = await response.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
      const observed = (await fixtureRequests()).slice(before);
      evidence.scenarios.push({
        scenario,
        apiPid: instance.pid,
        http: {
          status: response.status,
          cacheControl: response.headers.get("cache-control"),
          body: json,
        },
        observedHttpsRequests: observed.map(
          ({ method, url, headers: h, bodyBytes }) => ({
            method,
            url,
            headers: h,
            bodyBytes,
          }),
        ),
      });
      return {
        status: response.status,
        headers: response.headers,
        json,
        text,
        observed,
      };
    }

    const codes = (json) => json.issues.map((issue) => issue.code);

    before(async () => {
      root = await mkdtemp(join(tmpdir(), "api04-online-"));
      await chmod(root, 0o755);
      webDir = join(root, "web");
      issuerPrivateDir = join(root, "issuer-private");
      verifierDir = join(root, "verifier");
      await mkdir(webDir, { mode: 0o755 });
      await mkdir(issuerPrivateDir, { mode: 0o700 });
      await mkdir(verifierDir, { mode: 0o700 });

      // ---- Issuer side (root-only): signing keys and an issuance record never leave this directory.
      issuerSide = await createSyntheticIssuer(ISSUER);
      offlineSide = await createSyntheticIssuer(OFFLINE_ISSUER);
      await writeFile(
        join(issuerPrivateDir, "signing-key.json"),
        JSON.stringify({
          note: "synthetic issuer private material",
          keyId: issuerSide.activePublic.id,
        }),
        { mode: 0o600 },
      );
      await writeFile(
        join(issuerPrivateDir, "issuance.sqlite"),
        "synthetic issuance database placeholder",
        { mode: 0o600 },
      );

      const now = Date.now();
      statusLists.old = await issuerSide.signStatusList({
        id: STATUS,
        revoked: [7],
        validFrom: new Date(now - 120_000).toISOString(),
      });
      statusLists.newer = await issuerSide.signStatusList({
        id: STATUS,
        revoked: [7],
        validFrom: new Date(now - 30_000).toISOString(),
      });
      statusLists.stale = await issuerSide.signStatusList({
        id: STATUS_STALE,
        validFrom: new Date(now - 2 * 3_600_000).toISOString(),
        validUntil: new Date(now + 3_600_000).toISOString(),
      });
      await publish("controller.json", issuerSide.controller);
      await publish("status-1.json", statusLists.old);
      await publish("status-stale.json", statusLists.stale);
      await setRoutes();

      credentials.active = await issuerSide.issueCredential({
        statusListCredential: STATUS,
        statusListIndex: "0",
      });
      credentials.revoked = await issuerSide.issueCredential({
        statusListCredential: STATUS,
        statusListIndex: "7",
      });
      credentials.rogue = await issuerSide.issueCredential({
        statusListCredential: STATUS,
        statusListIndex: "1",
        signWith: "rogue",
      });
      credentials.stale = await issuerSide.issueCredential({
        statusListCredential: STATUS_STALE,
      });
      credentials.redirect = await issuerSide.issueCredential({
        statusListCredential: STATUS_REDIRECT,
      });
      credentials.missing = await issuerSide.issueCredential({
        statusListCredential: STATUS_MISSING,
      });
      credentials.drop = await issuerSide.issueCredential({
        statusListCredential: STATUS_DROP,
      });
      credentials.unlisted = await issuerSide.issueCredential({
        statusListCredential: STATUS_UNLISTED,
      });
      credentials.loopback = await issuerSide.issueCredential({
        statusListCredential: "https://localhost/status",
      });
      credentials.offline = await offlineSide.issueCredential({
        statusListCredential: OFFLINE_STATUS,
      });
      credentials.tampered = structuredClone(credentials.active);
      credentials.tampered.credentialSubject.contribution.role =
        "Synthetic coordinator";
      credentials.foreignKey = structuredClone(credentials.active);
      credentials.foreignKey.proof.verificationMethod =
        "https://evil.example.org/keys#z6MkSynthetic";
      for (const credential of Object.values(credentials)) {
        sensitive.push(
          credential.id,
          credential.credentialSubject.id,
          credential.proof.proofValue,
        );
      }
      sensitive.push(...Object.values(tokens));

      // ---- Verifier side (unprivileged UID): public key histories, CA bundles, rollback storage.
      const tenants = ["tenant-a", "tenant-c", "tenant-tls"];
      for (const tenant of tenants)
        await issuerSide.writeTrustedHistory(
          join(verifierDir, `${tenant}-history.sqlite`),
          tenant,
        );
      await offlineSide.writeTrustedHistory(
        join(verifierDir, "tenant-offline-history.sqlite"),
        "tenant-offline",
      );
      const otherSide = await createSyntheticIssuer(OTHER_ISSUER);
      await otherSide.writeTrustedHistory(
        join(verifierDir, "tenant-b-history.sqlite"),
        "tenant-b",
      );
      await copyFile(
        process.env.TIWIZI_CA_CERT,
        join(verifierDir, "trusted-ca.pem"),
      );
      await copyFile(
        process.env.TIWIZI_UNTRUSTED_CA,
        join(verifierDir, "untrusted-ca.pem"),
      );
      const tenant = (tenantId, issuerEntries, ca = "trusted-ca.pem") => ({
        tenantId,
        policyId: `${tenantId}-policy`,
        issuers: issuerEntries,
        allowedOrigins: [
          ...new Set(
            issuerEntries.flatMap((entry) =>
              entry.allowedUrls.map((url) => new URL(url).origin),
            ),
          ),
        ],
        trustedCertificateAuthoritiesPath: join(verifierDir, ca),
        rollbackDirectory: join(verifierDir, "rollback"),
        maxStatusAgeMs: 600_000,
        connectTimeoutMs: 2000,
        responseTimeoutMs: 3000,
        dnsTimeoutMs: 2000,
      });
      const key = (id, tenantId, permissions) => ({
        id,
        sha256: sha256(tokens[id]),
        tenantId,
        principalId: `${id}-principal`,
        permissions,
      });
      const config = {
        version: 1,
        role: "verifier",
        listen: { host: "127.0.0.1", port: 0 },
        requestTimeoutMs: 15_000,
        verifyRateLimitPerMinute: 1000,
        apiKeys: [
          key("a", "tenant-a", ["credentials:verify"]),
          key("reader", "tenant-a", ["credentials:read", "credentials:issue"]),
          key("b", "tenant-b", ["credentials:verify"]),
          key("c", "tenant-c", ["credentials:verify"]),
          key("tls", "tenant-tls", ["credentials:verify"]),
          key("offline", "tenant-offline", ["credentials:verify"]),
        ],
        verifier: {
          tenants: [
            tenant("tenant-a", [
              {
                issuer: ISSUER,
                historyPath: join(verifierDir, "tenant-a-history.sqlite"),
                allowedUrls: [
                  ISSUER,
                  STATUS,
                  STATUS_STALE,
                  STATUS_REDIRECT,
                  STATUS_MISSING,
                  STATUS_DROP,
                ],
              },
            ]),
            tenant("tenant-b", [
              {
                issuer: OTHER_ISSUER,
                historyPath: join(verifierDir, "tenant-b-history.sqlite"),
                allowedUrls: [OTHER_ISSUER],
              },
            ]),
            tenant("tenant-c", [
              {
                issuer: ISSUER,
                historyPath: join(verifierDir, "tenant-c-history.sqlite"),
                allowedUrls: [ISSUER, STATUS],
              },
            ]),
            tenant(
              "tenant-tls",
              [
                {
                  issuer: ISSUER,
                  historyPath: join(verifierDir, "tenant-tls-history.sqlite"),
                  allowedUrls: [ISSUER, STATUS],
                },
              ],
              "untrusted-ca.pem",
            ),
            tenant("tenant-offline", [
              {
                issuer: OFFLINE_ISSUER,
                historyPath: join(verifierDir, "tenant-offline-history.sqlite"),
                allowedUrls: [OFFLINE_ISSUER, OFFLINE_STATUS],
              },
            ]),
          ],
        },
      };
      configPath = join(verifierDir, "verifier-config.json");
      await writeFile(configPath, JSON.stringify(config, null, 2));
      await chown(verifierDir, unprivileged.uid, unprivileged.gid);
      for (const file of [
        "verifier-config.json",
        "trusted-ca.pem",
        "untrusted-ca.pem",
        ...tenants.map((t) => `${t}-history.sqlite`),
        "tenant-b-history.sqlite",
        "tenant-offline-history.sqlite",
      ])
        await chown(
          join(verifierDir, file),
          unprivileged.uid,
          unprivileged.gid,
        );

      fixture = startProcess("https-issuer-fixture", [fixtureScript], {
        env: {
          PATH: process.env.PATH,
          TIWIZI_FIXTURE_DIR: webDir,
          TIWIZI_TLS_CERT: process.env.TIWIZI_TLS_CERT,
          TIWIZI_TLS_KEY: process.env.TIWIZI_TLS_KEY,
        },
      });
      assert.ok(
        await waitFor(fixture.record, fixture.exited, (r) =>
          r.stdout.includes("API_HTTPS_FIXTURE_READY"),
        ),
        fixture.record.stderr,
      );
      api = await startApi("verifier-api-process-1");
      assert.ok(api.port, api.record.stderr);
    });

    after(async () => {
      if (api && api.record.exitCode === null)
        await stopApi(api).catch(() => {});
      if (fixture && fixture.record.exitCode === null) {
        fixture.child.kill("SIGTERM");
        await fixture.exited;
      }
      evidence.finishedAt = new Date().toISOString();
      if (evidencePath)
        await writeFile(evidencePath, JSON.stringify(evidence, null, 2));
      if (root) await rm(root, { recursive: true, force: true });
    });

    it("01 authentic active credential: proof, authorization, status and trust evaluated independently", async () => {
      const r = await call("01-authentic-active", {
        token: tokens.a,
        body: { credential: credentials.active },
      });
      assert.equal(r.status, 200, r.text);
      assert.equal(r.headers.get("cache-control"), "no-store");
      assert.equal(r.json.proof, "valid");
      assert.equal(r.json.issuerAuthorization, "valid");
      assert.equal(r.json.status, "active");
      assert.equal(r.json.issuerTrust, "trusted");
      assert.equal(r.json.presenterIdentity, "not_checked");
      assert.equal(r.json.claimAccuracy, "not_checked");
      assert.deepEqual(r.json.issues, []);
      assert.equal("verified" in r.json, false);
    });

    it("02 fragment-based verification method is resolved remotely; fragments are never sent", async () => {
      const r = await call("02-fragment-key-resolution", {
        token: tokens.a,
        body: { credential: credentials.active },
      });
      assert.equal(r.json.proof, "valid");
      assert.match(
        credentials.active.proof.verificationMethod,
        /^https:\/\/tiwizi\.example\.org\/issuer#z6Mk/,
      );
      const paths = r.observed.map((request) => request.url);
      assert.ok(paths.includes("/issuer"), JSON.stringify(paths));
      assert.equal(
        paths.some((path) => path.includes("#") || path.includes("z6Mk")),
        false,
      );
    });

    it("03 signed status list is retrieved over HTTPS from the issuer origin", async () => {
      const r = await call("03-remote-status", {
        token: tokens.a,
        body: { credential: credentials.active },
      });
      assert.equal(r.json.status, "active");
      assert.ok(
        r.observed.some(
          (request) => request.method === "GET" && request.url === "/status/1",
        ),
      );
    });

    it("04 revoked credential is reported as revoked", async () => {
      const r = await call("04-revoked", {
        token: tokens.a,
        body: { credential: credentials.revoked },
      });
      assert.equal(r.status, 200);
      assert.equal(r.json.proof, "valid");
      assert.equal(r.json.status, "revoked");
    });

    it("05 tampered credential is rejected", async () => {
      const r = await call("05-tampered", {
        token: tokens.a,
        body: { credential: credentials.tampered },
      });
      assert.equal(r.status, 200);
      assert.notEqual(r.json.proof, "valid");
      assert.ok(
        codes(r.json).includes("PROOF_INVALID"),
        JSON.stringify(r.json),
      );
      assert.notEqual(r.json.issuerAuthorization, "valid");
    });

    it("06 key published by the issuer but absent from trusted history is not authorized", async () => {
      const r = await call("06-unauthorized-signing-key", {
        token: tokens.a,
        body: { credential: credentials.rogue },
      });
      assert.equal(r.json.proof, "valid", "cryptographically valid signature");
      assert.equal(r.json.issuerAuthorization, "invalid");
      assert.ok(codes(r.json).includes("KEY_NOT_ACTIVE"));
    });

    it("07 untrusted issuer: completed verification, nothing retrieved, reachability grants no trust", async () => {
      const r = await call("07-untrusted-issuer", {
        token: tokens.b,
        body: { credential: credentials.active },
      });
      assert.equal(r.status, 200);
      assert.equal(r.json.issuerTrust, "untrusted");
      assert.equal(r.json.proof, "not_checked");
      assert.equal(r.json.status, "unknown");
      assert.deepEqual(codes(r.json), ["ISSUER_NOT_TRUSTED"]);
      assert.equal(
        r.observed.length,
        0,
        "no HTTPS request for an untrusted issuer",
      );
    });

    it("08 stale signed status list is rejected", async () => {
      const r = await call("08-stale-status", {
        token: tokens.a,
        body: { credential: credentials.stale },
      });
      assert.equal(r.json.proof, "valid");
      assert.equal(r.json.status, "unknown");
      assert.ok(codes(r.json).includes("STATUS_STALE"));
      assert.ok(r.observed.some((request) => request.url === "/status/stale"));
    });

    it("09 status rollback is rejected across separate API processes (persistent observation)", async () => {
      // Process 1 observes the newer list.
      await publish("status-1.json", statusLists.newer);
      const newer = await call("09a-newer-status-process-1", {
        token: tokens.a,
        body: { credential: credentials.active },
      });
      assert.equal(newer.json.status, "active");
      const firstPid = api.pid;
      await stopApi(api);
      // Process 2: a new OS process with the same configuration and rollback directory.
      api = await startApi("verifier-api-process-2");
      assert.notEqual(api.pid, firstPid);
      const sameAfterRestart = await call("09b-same-status-process-2", {
        token: tokens.a,
        body: { credential: credentials.active },
      });
      assert.equal(sameAfterRestart.json.status, "active");
      // The issuer endpoint now serves the older (still fresh, validly signed) list.
      await publish("status-1.json", statusLists.old);
      const rolledBack = await call("09c-rollback-process-2", {
        token: tokens.a,
        body: { credential: credentials.active },
      });
      assert.equal(rolledBack.json.status, "unknown");
      assert.ok(
        codes(rolledBack.json).includes("STATUS_ROLLBACK"),
        JSON.stringify(rolledBack.json),
      );
      assert.ok(
        rolledBack.observed.some((request) => request.url === "/status/1"),
      );
      evidence.restart = { process1Pid: firstPid, process2Pid: api.pid };
    });

    it("10 invalid TLS (certificate not issued by a trusted CA) is rejected", async () => {
      const r = await call("10-invalid-tls", {
        token: tokens.tls,
        body: { credential: credentials.active },
      });
      assert.equal(r.status, 200);
      assert.equal(r.json.issuerTrust, "trusted");
      assert.equal(r.json.proof, "unknown");
      assert.equal(r.json.status, "unknown");
      assert.ok(
        codes(r.json).includes("TLS_VALIDATION_FAILED"),
        JSON.stringify(r.json),
      );
      assert.equal(
        r.observed.length,
        0,
        "TLS handshake failed before any HTTP request",
      );
    });

    it("11 unreachable issuer and unreachable or failing status endpoints", async () => {
      const offline = await call("11a-unreachable-issuer", {
        token: tokens.offline,
        body: { credential: credentials.offline },
      });
      assert.equal(offline.status, 200);
      assert.equal(offline.json.proof, "unknown");
      assert.equal(offline.json.status, "unknown");
      assert.ok(
        codes(offline.json).includes("CONNECTION_FAILED"),
        JSON.stringify(offline.json),
      );
      for (const [label, credential, path] of [
        ["11b-status-404", credentials.missing, "/status/missing"],
        ["11c-status-connection-dropped", credentials.drop, "/status/drop"],
      ]) {
        const r = await call(label, { token: tokens.a, body: { credential } });
        assert.equal(r.json.proof, "valid");
        assert.equal(r.json.status, "unknown");
        assert.ok(
          codes(r.json).includes("STATUS_RESOLUTION_FAILED"),
          JSON.stringify(r.json),
        );
        assert.ok(
          codes(r.json).some((code) =>
            [
              "HTTP_STATUS_DENIED",
              "CONNECTION_FAILED",
              "RESPONSE_ABORTED",
            ].includes(code),
          ),
          JSON.stringify(r.json),
        );
        assert.ok(r.observed.some((request) => request.url === path));
      }
    });

    it("12 unauthorized destinations and redirects are never followed", async () => {
      const redirect = await call("12a-redirect", {
        token: tokens.a,
        body: { credential: credentials.redirect },
      });
      assert.equal(redirect.json.status, "unknown");
      assert.ok(codes(redirect.json).includes("STATUS_RESOLUTION_FAILED"));
      assert.ok(
        codes(redirect.json).includes("HTTP_STATUS_DENIED"),
        JSON.stringify(redirect.json),
      );
      const redirectPaths = redirect.observed.map((request) => request.url);
      assert.ok(redirectPaths.includes("/status/redirect"));
      assert.equal(
        redirectPaths.includes("/status/1"),
        false,
        "redirect target was not requested",
      );
      for (const [label, credential] of [
        ["12b-unlisted-status-url", credentials.unlisted],
        ["12c-loopback-status-url", credentials.loopback],
      ]) {
        const r = await call(label, { token: tokens.a, body: { credential } });
        assert.equal(r.json.status, "unknown");
        assert.ok(
          codes(r.json).includes("RESOLUTION_DENIED"),
          JSON.stringify(r.json),
        );
        assert.equal(
          r.observed.some(
            (request) =>
              request.url.startsWith("/status/unlisted") ||
              request.headers.host === "localhost",
          ),
          false,
        );
      }
      const foreign = await call("12d-foreign-verification-method", {
        token: tokens.a,
        body: { credential: credentials.foreignKey },
      });
      assert.equal(foreign.json.proof, "unknown");
      assert.ok(
        codes(foreign.json).includes("RESOLUTION_DENIED"),
        JSON.stringify(foreign.json),
      );
      assert.equal(
        foreign.observed.some((request) => request.url.includes("keys")),
        false,
      );
    });

    it("13 missing authentication and insufficient permission", async () => {
      const none = await call("13a-missing-auth", {
        body: { credential: credentials.active },
      });
      assert.equal(none.status, 401);
      assert.equal(none.headers.get("cache-control"), "no-store");
      const wrong = await call("13b-invalid-token", {
        token: "not-a-configured-token",
        body: { credential: credentials.active },
      });
      assert.equal(wrong.status, 401);
      const reader = await call("13c-insufficient-permission", {
        token: tokens.reader,
        body: { credential: credentials.active },
      });
      assert.equal(reader.status, 403);
      for (const r of [none, wrong, reader]) assert.equal(r.observed.length, 0);
    });

    it("14 verifier policy and rollback observations are isolated between tenants", async () => {
      // tenant-b trusts a different issuer: credential A is untrusted there (no requests).
      const b = await call("14a-tenant-b-untrusted", {
        token: tokens.b,
        body: { credential: credentials.active },
      });
      assert.equal(b.json.issuerTrust, "untrusted");
      assert.equal(b.observed.length, 0);
      // tenant-c trusts the same issuer with its own rollback storage: tenant-a's observation of the
      // newer list does not leak; tenant-c accepts the older list on first observation (documented limitation).
      const c = await call("14b-tenant-c-first-observation", {
        token: tokens.c,
        body: { credential: credentials.active },
      });
      assert.equal(c.json.status, "active", JSON.stringify(c.json));
      assert.equal(c.json.policyId, "tenant-c-policy");
      // A caller cannot select another tenant's policy.
      const override = await call("14c-tenant-override-rejected", {
        token: tokens.c,
        body: { credential: credentials.active, tenantId: "tenant-a" },
      });
      assert.equal(override.status, 400);
    });

    it("15 oversized, malformed and non-JSON requests are rejected before verification", async () => {
      const huge = await call("15a-oversized", {
        token: tokens.a,
        raw: JSON.stringify({
          credential: { ...credentials.active, pad: "x".repeat(80_000) },
        }),
      });
      assert.equal(huge.status, 413);
      const malformed = await call("15b-malformed", {
        token: tokens.a,
        raw: '{"credential":',
      });
      assert.equal(malformed.status, 400);
      const extra = await call("15c-caller-trust-override", {
        token: tokens.a,
        body: {
          credential: credentials.active,
          trustedCertificateAuthorities: "x",
          allowedUrls: ["https://evil.example.org/"],
        },
      });
      assert.equal(extra.status, 400);
      const media = await call("15d-wrong-content-type", {
        token: tokens.a,
        raw: JSON.stringify({ credential: credentials.active }),
        headers: { "content-type": "text/plain" },
      });
      assert.equal(media.status, 415);
      for (const r of [huge, malformed, extra, media]) {
        assert.equal(r.observed.length, 0);
        assert.equal(r.headers.get("cache-control"), "no-store");
      }
    });

    it("16 verifier processes run without access to issuer private keys or databases", async () => {
      assert.equal(api.record.uid, unprivileged.uid);
      const configText = await readFile(configPath, "utf8");
      assert.equal(configText.includes(issuerPrivateDir), false);
      assert.equal(
        /privateKey|idempotency|issuance|baseDir/.test(configText),
        false,
      );
      // Same UID as the API process: issuer material is unreadable.
      const probe = startProcess(
        "uid-probe",
        [
          "--input-type=module",
          "-e",
          `import { readFile } from "node:fs/promises"; for (const f of ${JSON.stringify([join(issuerPrivateDir, "signing-key.json"), join(issuerPrivateDir, "issuance.sqlite"), process.env.TIWIZI_TLS_KEY])}) { try { await readFile(f); console.log("READABLE " + f); process.exit(3); } catch (e) { console.log(e.code); } }`,
        ],
        { ...unprivileged, env: { PATH: process.env.PATH } },
      );
      assert.equal(
        await probe.exited,
        0,
        probe.record.stdout + probe.record.stderr,
      );
      assert.equal(
        probe.record.stdout
          .trim()
          .split("\n")
          .every((line) => line === "EACCES"),
        true,
        probe.record.stdout,
      );
      const ready = await fetch(`http://127.0.0.1:${api.port}/ready`);
      assert.equal(ready.status, 200);
      assert.equal((await ready.json()).role, "verifier");
    });

    it("17 no sensitive information in outbound HTTPS requests, API logs or error bodies", async () => {
      const requests = await fixtureRequests();
      assert.ok(requests.length > 0);
      const allowedHeaders = new Set([
        "host",
        "accept",
        "accept-encoding",
        "connection",
      ]);
      for (const request of requests) {
        assert.equal(request.method, "GET");
        assert.equal(request.bodyBytes, 0);
        for (const header of Object.keys(request.headers))
          assert.ok(
            allowedHeaders.has(header),
            `unexpected outbound header ${header}`,
          );
        const serialized = JSON.stringify(request);
        for (const value of sensitive)
          assert.equal(
            serialized.includes(value),
            false,
            "sensitive value in outbound request",
          );
        assert.equal(
          /credentialSubject|proofValue|authorization|bearer/i.test(serialized),
          false,
        );
      }
      const logs = evidence.processes
        .filter((p) => p.label.startsWith("verifier-api"))
        .map((p) => p.stdout + p.stderr)
        .join("\n");
      assert.ok(
        logs.includes("/v1/credentials/verify"),
        "request logs were captured",
      );
      for (const value of sensitive)
        assert.equal(
          logs.includes(value),
          false,
          "sensitive value in API logs",
        );
      for (const scenario of evidence.scenarios) {
        const body = JSON.stringify(scenario.http.body);
        for (const value of sensitive)
          assert.equal(
            body.includes(value),
            false,
            `sensitive value in ${scenario.scenario} response`,
          );
        assert.equal(
          /ECONNREFUSED|ENETUNREACH|11\.0\.0\.|certificate/i.test(body),
          false,
          "raw transport error text leaked",
        );
      }
    });

    it("18 readiness fails closed on missing trust configuration and on dependency failure", async () => {
      const config = JSON.parse(await readFile(configPath, "utf8"));
      const variants = {
        "missing-history": (c) =>
          (c.verifier.tenants[0].issuers[0].historyPath = join(
            verifierDir,
            "does-not-exist.sqlite",
          )),
        "missing-ca": (c) =>
          (c.verifier.tenants[0].trustedCertificateAuthoritiesPath = join(
            verifierDir,
            "missing-ca.pem",
          )),
        "unwritable-rollback": (c) =>
          (c.verifier.tenants[0].rollbackDirectory = join(
            issuerPrivateDir,
            "rollback",
          )),
        "issuer-infrastructure-in-verifier-role": (c) =>
          (c.issuer = { idempotencyPath: "x", tenants: [] }),
      };
      const expected = {
        "missing-history": "VERIFIER_HISTORY_MISSING",
        "missing-ca": "VERIFIER_CA_UNAVAILABLE",
        "unwritable-rollback": "VERIFIER_RUNTIME_INIT_FAILED",
        "issuer-infrastructure-in-verifier-role": "REFERENCE_CONFIG_INVALID",
      };
      for (const [name, mutate] of Object.entries(variants)) {
        const variant = structuredClone(config);
        mutate(variant);
        const path = join(verifierDir, `config-${name}.json`);
        await writeFile(path, JSON.stringify(variant));
        await chown(path, unprivileged.uid, unprivileged.gid);
        const proc = startProcess(
          `failclosed-${name}`,
          [apiBin, "--config", path],
          {
            cwd: verifierDir,
            ...unprivileged,
            env: { PATH: process.env.PATH },
          },
        );
        const code = await proc.exited;
        assert.equal(
          code,
          1,
          `${name}: ${proc.record.stdout}${proc.record.stderr}`,
        );
        assert.equal(listening(proc.record), null, `${name} must never listen`);
        assert.ok(
          proc.record.stderr.includes(expected[name]),
          `${name}: ${proc.record.stderr}`,
        );
      }
      // Dependency failure while running: the rollback database becomes unusable.
      const { rollbackStoreFileName } =
        await import("../dist/verifier-runtime.js");
      const before = await fetch(`http://127.0.0.1:${api.port}/ready`);
      assert.equal(before.status, 200);
      await writeFile(
        join(
          verifierDir,
          "rollback",
          rollbackStoreFileName("tenant-a", "tenant-a-policy"),
        ),
        Buffer.alloc(8192, 0x5a),
      );
      const after = await fetch(`http://127.0.0.1:${api.port}/ready`);
      assert.equal(after.status, 503);
      assert.equal((await after.json()).code, "VERIFIER_NOT_READY");
      const refused = await call("18-verify-with-failed-dependency", {
        token: tokens.a,
        body: { credential: credentials.active },
      });
      assert.equal(refused.status, 503);
      assert.equal(refused.json.error.code, "VERIFIER_NOT_READY");
      assert.equal(refused.observed.length, 0);
      await appendFile(join(root, "done"), "ok");
    });
  },
);
