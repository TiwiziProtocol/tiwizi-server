// API 05 end-to-end lifecycle acceptance over real HTTP/HTTPS with separate OS processes.
// Runs inside the isolated Linux network namespace created by scripts/run-online-acceptance.sh:
//   - lifecycle.example.org -> 11.0.0.4: the reference issuer API process (HTTPS :443, UID 2001),
//     serving its public controller document and signed status lists from persistent SQLite;
//   - an independent verifier-only API process (UID 65534) that resolves both over HTTPS.
// Faults are real dependency faults (SQLite write locks, rolled-back storage) or real process
// terminations (SIGKILL via the test-only fixture); no request can select a simulation.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import {
  chmod,
  chown,
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, before, describe, it } from "node:test";
import { decodeList } from "@digitalbazaar/vc-bitstring-status-list";
import { createKeyHistory } from "@volunteer-protocol/sdk";
import { contributionDigest } from "../dist/trusted-authorization.js";

const runtimeDir = process.env.TIWIZI_API_RUNTIME;
const enabled =
  process.platform === "linux" &&
  process.getuid?.() === 0 &&
  Boolean(
    runtimeDir &&
    process.env.TIWIZI_TLS_CERT &&
    process.env.TIWIZI_TLS_KEY &&
    process.env.TIWIZI_CA_CERT,
  );
const apiBin = runtimeDir && join(runtimeDir, "packages/api/bin/tiwizi-api.js");
const crashFixture = runtimeDir && join(runtimeDir, "api-lifecycle-crash.mjs");
const evidencePath = process.env.TIWIZI_EVIDENCE_PATH;
const issuerUser = { uid: 2001, gid: 2001 };
const verifierUser = { uid: 65534, gid: 65534 };

const HOST = "lifecycle.example.org";
const ORIGIN = `https://${HOST}`;
const ISSUER_A = `${ORIGIN}/issuers/a`;
const STATUS_A = `${ORIGIN}/status/a`;
const ISSUER_B = `${ORIGIN}/issuers/b`;
const STATUS_B = `${ORIGIN}/status/b`;

const tokens = {
  operator: "synthetic-api05-operator-token",
  reader: "synthetic-api05-reader-token",
  tenantB: "synthetic-api05-tenant-b-token",
  verifier: "synthetic-api05-verifier-token",
  fresh: "synthetic-api05-fresh-verifier-token",
};
const sha256 = (value) => createHash("sha256").update(value).digest("hex");
const subject = (n) =>
  `urn:uuid:44444444-4444-4444-8444-${String(n).padStart(12, "0")}`;
const contribution = (minutes = 60) => ({
  activityId: "urn:uuid:22222222-2222-4222-8222-222222222222",
  start: "2025-03-01T09:00:00Z",
  end: "2025-03-01T12:00:00Z",
  approvedMinutes: minutes,
  role: "Volunteer",
  approvalMethod: "manual_review",
});

const evidence = {
  startedAt: new Date().toISOString(),
  scenarios: [],
  processes: [],
  httpsStatusFetches: [],
};
const responses = [];

function startProcess(label, args, options) {
  const child = spawn(process.execPath, args, {
    stdio: ["ignore", "pipe", "pipe"],
    ...options,
  });
  const record = {
    label,
    pid: child.pid,
    uid: options.uid,
    stdout: "",
    stderr: "",
    exit: null,
  };
  evidence.processes.push(record);
  child.stdout.on("data", (chunk) => (record.stdout += chunk));
  child.stderr.on("data", (chunk) => (record.stderr += chunk));
  const exited = new Promise((resolveExit) =>
    child.on("close", (code, signal) => {
      record.exit = signal ?? code;
      resolveExit(record.exit);
    }),
  );
  return { child, record, exited };
}

function events(record) {
  return record.stdout
    .split("\n")
    .map((line) => {
      try {
        return JSON.parse(line);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

async function waitForEvent(proc, name, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const found = events(proc.record).find((event) => event.event === name);
    if (found) return found;
    if (proc.record.exit !== null)
      throw new Error(`${proc.record.label} exited: ${proc.record.stderr}`);
    await new Promise((resolveWait) => setTimeout(resolveWait, 50));
  }
  throw new Error(`timeout waiting for ${name} from ${proc.record.label}`);
}

describe(
  "API 05 credential lifecycle over real HTTP and HTTPS",
  {
    skip:
      !enabled && "requires Linux root inside the acceptance network namespace",
  },
  () => {
    let root, issuerDir, operatorDir, verifierDir;
    let issuer = null;
    let verifier = null;
    let ca;
    const registry = {
      a: {
        version: 1,
        tenantId: "tenant-a",
        issuerId: ISSUER_A,
        contributionApprovals: [],
        revocations: [],
        corrections: [],
      },
      b: {
        version: 1,
        tenantId: "tenant-b",
        issuerId: ISSUER_B,
        contributionApprovals: [],
        revocations: [],
        corrections: [],
      },
    };
    const ids = {};
    const statusHistory = [];

    const scenario = (name, details) => {
      evidence.scenarios.push({
        name,
        at: new Date().toISOString(),
        ...details,
      });
    };

    async function saveRegistry(name) {
      const path = join(operatorDir, `authorization-${name}.json`);
      await writeFile(path, JSON.stringify(registry[name]));
      await chmod(path, 0o644);
    }

    /** Opens issuer-owned SQLite as root and restores ownership of any side files afterwards. */
    async function withIssuerDb(relative, fn, { readOnly = true } = {}) {
      const path = join(issuerDir, relative);
      const db = new DatabaseSync(path, { readOnly });
      try {
        return fn(db);
      } finally {
        db.close();
        for (const suffix of ["", "-wal", "-shm", "-journal"]) {
          if (existsSync(path + suffix))
            await chown(path + suffix, issuerUser.uid, issuerUser.gid);
        }
      }
    }

    const credentialRow = (id) =>
      withIssuerDb("tenant-a/issuer.sqlite", (db) =>
        db
          .prepare("SELECT id, state, status_index FROM issuance WHERE id=?")
          .get(id),
      );

    async function startIssuer(label, configFile = "config.json", crashPoint) {
      const args = crashPoint
        ? [crashFixture, "--config", join(issuerDir, configFile)]
        : [apiBin, "--config", join(issuerDir, configFile)];
      const proc = startProcess(label, args, {
        cwd: issuerDir,
        ...issuerUser,
        env: {
          PATH: process.env.PATH,
          ...(crashPoint ? { TIWIZI_CRASH_POINT: crashPoint } : {}),
        },
      });
      const listening = await waitForEvent(proc, "LISTENING");
      const recovery = events(proc.record).find(
        (event) => event.event === "LIFECYCLE_RECOVERY",
      );
      return { ...proc, listening, recovery };
    }

    async function stop(instance) {
      instance.child.kill("SIGTERM");
      const code = await instance.exited;
      assert.equal(
        code,
        0,
        `${instance.record.label}: ${instance.record.stderr}`,
      );
    }

    /** HTTPS to the issuer process through the namespace's DNS and the synthetic test CA. */
    function issuerCall(
      method,
      path,
      { token = tokens.operator, body, key } = {},
    ) {
      return new Promise((resolveCall, reject) => {
        const payload = body === undefined ? undefined : JSON.stringify(body);
        const req = httpsRequest(
          {
            host: HOST,
            port: 443,
            method,
            path,
            ca,
            servername: HOST,
            headers: {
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
              const result = {
                status: res.statusCode,
                headers: res.headers,
                text,
                json,
                tls: req.socket?.getProtocol?.() ?? null,
              };
              responses.push({ method, path, status: res.statusCode, text });
              resolveCall(result);
            });
          },
        );
        req.on("error", reject);
        if (payload !== undefined) req.write(payload);
        req.end();
      });
    }

    function verify(credential, token = tokens.verifier) {
      return new Promise((resolveCall, reject) => {
        const payload = JSON.stringify({ credential });
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port: verifier.listening.port,
            method: "POST",
            path: "/v1/credentials/verify",
            headers: {
              authorization: `Bearer ${token}`,
              "content-type": "application/json",
            },
          },
          (res) => {
            let text = "";
            res.on("data", (chunk) => (text += chunk));
            res.on("end", () => {
              responses.push({
                method: "POST",
                path: "verify",
                status: res.statusCode,
                text,
              });
              resolveCall({ status: res.statusCode, json: JSON.parse(text) });
            });
          },
        );
        req.on("error", reject);
        req.write(payload);
        req.end();
      });
    }

    const codes = (json) => (json.issues ?? []).map((issue) => issue.code);

    async function fetchStatus(path = "/status/a") {
      const response = await issuerCall("GET", path, { token: null });
      assert.equal(response.status, 200);
      assert.equal(response.headers["content-type"], "application/ld+json");
      const list = await decodeList({
        encodedList: response.json.credentialSubject.encodedList,
      });
      const entry = {
        validFrom: response.json.validFrom,
        digest: sha256(JSON.stringify(response.json)),
        tls: response.tls,
      };
      evidence.httpsStatusFetches.push(entry);
      return { document: response.json, list, ...entry };
    }

    async function issue(name, n, sourceVersion, value = contribution()) {
      registry.a.contributionApprovals.push({
        subject: subject(n),
        sourceVersion,
        contributionSha256: contributionDigest(value),
        principals: ["operator-principal"],
      });
      await saveRegistry("a");
      const response = await issuerCall("POST", "/v1/credentials/issue", {
        body: { subject: subject(n), sourceVersion, contribution: value },
        key: `issue-${sourceVersion}`,
      });
      assert.equal(response.status, 201, response.text);
      ids[name] = response.json.credentialId;
      const exported = await issuerCall("GET", path(ids[name]));
      assert.equal(exported.status, 200);
      return exported.json;
    }

    const path = (id, action) =>
      `/v1/credentials/${encodeURIComponent(id)}${action ? `/${action}` : ""}`;

    async function allowRevocation(name) {
      registry.a.revocations.push({
        credentialId: ids[name],
        reasons: ["issued_in_error"],
        principals: ["operator-principal"],
      });
      await saveRegistry("a");
    }

    async function allowCorrection(name, n, sourceVersion, value) {
      registry.a.corrections.push({
        credentialId: ids[name],
        sourceVersion,
        principals: ["operator-principal"],
      });
      registry.a.contributionApprovals.push({
        subject: subject(n),
        sourceVersion,
        contributionSha256: contributionDigest(value),
        principals: ["operator-principal"],
      });
      await saveRegistry("a");
    }

    const credentials = {};

    before(async () => {
      root = await mkdtemp(join(tmpdir(), "api05-lifecycle-"));
      await chmod(root, 0o755);
      issuerDir = join(root, "issuer");
      operatorDir = join(root, "operator");
      verifierDir = join(root, "verifier");
      await mkdir(issuerDir, { mode: 0o700 });
      await mkdir(operatorDir, { mode: 0o755 });
      await mkdir(verifierDir, { mode: 0o700 });
      ca = await readFile(process.env.TIWIZI_CA_CERT, "utf8");
      await copyFile(
        process.env.TIWIZI_TLS_CERT,
        join(issuerDir, "tls-cert.pem"),
      );
      await copyFile(
        process.env.TIWIZI_TLS_KEY,
        join(issuerDir, "tls-key.pem"),
      );
      await chmod(join(issuerDir, "tls-key.pem"), 0o600);
      await saveRegistry("a");
      await saveRegistry("b");
      const key = (id, tenantId, permissions, allowedIssuers) => ({
        id,
        sha256: sha256(tokens[id]),
        tenantId,
        principalId: `${id}-principal`,
        permissions,
        ...(allowedIssuers ? { allowedIssuers } : {}),
      });
      const issuerConfig = (provision) => ({
        version: 1,
        role: "issuer",
        listen: {
          host: "11.0.0.4",
          port: 443,
          tls: {
            certificatePath: join(issuerDir, "tls-cert.pem"),
            keyPath: join(issuerDir, "tls-key.pem"),
          },
        },
        requestTimeoutMs: 30_000,
        apiKeys: [
          key(
            "operator",
            "tenant-a",
            [
              "credentials:issue",
              "credentials:read",
              "credentials:revoke",
              "credentials:correct",
            ],
            [ISSUER_A],
          ),
          key("reader", "tenant-a", ["credentials:read"], [ISSUER_A]),
          key(
            "tenantB",
            "tenant-b",
            [
              "credentials:issue",
              "credentials:read",
              "credentials:revoke",
              "credentials:correct",
            ],
            [ISSUER_B],
          ),
        ],
        issuer: {
          idempotencyPath: join(issuerDir, "idempotency.sqlite"),
          idempotencyLeaseMs: 2000,
          publicResources: true,
          tenants: [
            {
              tenantId: "tenant-a",
              issuerId: ISSUER_A,
              statusListId: STATUS_A,
              baseDir: join(issuerDir, "tenant-a"),
              provision,
              authorizationPath: join(operatorDir, "authorization-a.json"),
            },
            {
              tenantId: "tenant-b",
              issuerId: ISSUER_B,
              statusListId: STATUS_B,
              baseDir: join(issuerDir, "tenant-b"),
              provision,
              authorizationPath: join(operatorDir, "authorization-b.json"),
            },
          ],
        },
      });
      await writeFile(
        join(issuerDir, "config-provision.json"),
        JSON.stringify(issuerConfig(true)),
      );
      await writeFile(
        join(issuerDir, "config.json"),
        JSON.stringify(issuerConfig(false)),
      );
      for (const file of [
        "",
        "tls-cert.pem",
        "tls-key.pem",
        "config.json",
        "config-provision.json",
      ])
        await chown(join(issuerDir, file), issuerUser.uid, issuerUser.gid);

      issuer = await startIssuer("issuer-provision", "config-provision.json");
      await stop(issuer);
      issuer = await startIssuer("issuer-1");
      assert.equal(issuer.listening.protocol, "https");

      // Operator onboarding: the verifier trusts the key read from the public controller document.
      const controller = await issuerCall("GET", "/issuers/a", { token: null });
      assert.equal(controller.status, 200);
      for (const tenantId of ["verifier-a", "verifier-fresh"]) {
        const history = createKeyHistory({
          path: join(verifierDir, `${tenantId}-history.sqlite`),
          tenantId,
          issuer: ISSUER_A,
          authorize: () => true,
        });
        try {
          await history.register(
            "synthetic-operator",
            `register-${tenantId}`,
            controller.json.assertionMethod[0],
          );
          history.activate(
            "synthetic-operator",
            `activate-${tenantId}`,
            controller.json.assertionMethod[0].id,
          );
        } finally {
          history.close();
        }
      }
      await copyFile(
        process.env.TIWIZI_CA_CERT,
        join(verifierDir, "trusted-ca.pem"),
      );
      const verifierTenant = (tenantId, maxStatusAgeMs) => ({
        tenantId,
        policyId: `${tenantId}-policy`,
        issuers: [
          {
            issuer: ISSUER_A,
            historyPath: join(verifierDir, `${tenantId}-history.sqlite`),
            allowedUrls: [ISSUER_A, STATUS_A],
          },
        ],
        allowedOrigins: [ORIGIN],
        trustedCertificateAuthoritiesPath: join(verifierDir, "trusted-ca.pem"),
        rollbackDirectory: join(verifierDir, "rollback"),
        maxStatusAgeMs,
        connectTimeoutMs: 3000,
        responseTimeoutMs: 5000,
        dnsTimeoutMs: 2000,
      });
      await mkdir(join(verifierDir, "rollback"), { mode: 0o700 });
      await writeFile(
        join(verifierDir, "config.json"),
        JSON.stringify({
          version: 1,
          role: "verifier",
          listen: { host: "127.0.0.1", port: 0 },
          requestTimeoutMs: 15_000,
          verifyRateLimitPerMinute: 1000,
          apiKeys: [
            {
              id: "verifier",
              sha256: sha256(tokens.verifier),
              tenantId: "verifier-a",
              principalId: "verifier-principal",
              permissions: ["credentials:verify"],
            },
            {
              id: "fresh",
              sha256: sha256(tokens.fresh),
              tenantId: "verifier-fresh",
              principalId: "fresh-principal",
              permissions: ["credentials:verify"],
            },
          ],
          verifier: {
            tenants: [
              verifierTenant("verifier-a", 600_000),
              verifierTenant("verifier-fresh", 4_000),
            ],
          },
        }),
      );
      const { readdir } = await import("node:fs/promises");
      for (const entry of ["", ...(await readdir(verifierDir))])
        await chown(
          join(verifierDir, entry),
          verifierUser.uid,
          verifierUser.gid,
        );
      verifier = startProcess(
        "verifier-1",
        [apiBin, "--config", join(verifierDir, "config.json")],
        {
          cwd: verifierDir,
          ...verifierUser,
          env: { PATH: process.env.PATH },
        },
      );
      verifier.listening = await waitForEvent(verifier, "LISTENING");
    });

    after(async () => {
      if (issuer && issuer.record.exit === null)
        await stop(issuer).catch(() => {});
      if (verifier && verifier.record.exit === null)
        await stop(verifier).catch(() => {});
      if (evidencePath) {
        for (const record of evidence.processes) {
          record.events = events(record).filter((event) => event.event);
          record.stdoutLines = record.stdout.split("\n").filter(Boolean).length;
          delete record.stdout;
        }
        evidence.finishedAt = new Date().toISOString();
        await writeFile(evidencePath, JSON.stringify(evidence, null, 2));
      }
      if (root) await rm(root, { recursive: true, force: true });
    });

    it("01 issue and retrieve an authentic credential", async () => {
      credentials.A = await issue("A", 1, "a-1");
      assert.equal(credentials.A.issuer, ISSUER_A);
      assert.equal(
        credentials.A.credentialStatus.statusListCredential,
        STATUS_A,
      );
      assert.match(
        credentials.A.proof.verificationMethod,
        new RegExp(`^${ISSUER_A}#z6Mk`),
      );
      assert.equal(credentials.A.proof.cryptosuite, "eddsa-rdfc-2022");
      statusHistory.push(await fetchStatus());
      scenario("01-issue-retrieve", {
        credentialId: ids.A,
        statusListIndex: credentials.A.credentialStatus.statusListIndex,
        transport: statusHistory[0].tls,
      });
    });

    it("02 independent online verification of the credential", async () => {
      const before = events(issuer.record).filter(
        (e) => e.route === "/status/a",
      ).length;
      const result = await verify(credentials.A);
      assert.equal(result.status, 200);
      assert.equal(result.json.proof, "valid");
      assert.equal(result.json.issuerAuthorization, "valid");
      assert.equal(result.json.status, "active");
      assert.equal(result.json.issuerTrust, "trusted");
      const fetched =
        events(issuer.record).filter((e) => e.route === "/status/a").length -
        before;
      assert.ok(
        fetched >= 1,
        "the verifier fetched the status list from the issuer over HTTPS",
      );
      scenario("02-independent-verify", {
        verifier: result.json,
        issuerStatusFetchesObserved: fetched,
        verifierPid: verifier.child.pid,
        issuerPid: issuer.child.pid,
      });
    });

    it("03 revoke through HTTP", async () => {
      await allowRevocation("A");
      const revoked = await issuerCall("POST", path(ids.A, "revoke"), {
        body: { reason: "issued_in_error" },
        key: "revoke-A",
      });
      assert.equal(revoked.status, 200, revoked.text);
      assert.equal(revoked.json.state, "revoked");
      const row = await credentialRow(ids.A);
      assert.equal(row.state, "revoked");
      scenario("03-revoke-http", {
        response: revoked.json,
        dbState: row.state,
      });
    });

    it("04 retrieve the newly published signed status list over HTTPS", async () => {
      const status = await fetchStatus();
      const index = Number(credentials.A.credentialStatus.statusListIndex);
      assert.equal(status.list.getStatus(index), true);
      assert.ok(
        Date.parse(status.validFrom) > Date.parse(statusHistory[0].validFrom),
      );
      assert.equal(status.document.proof.cryptosuite, "eddsa-rdfc-2022");
      statusHistory.push(status);
      scenario("04-https-status", {
        digest: status.digest,
        validFrom: status.validFrom,
        revokedIndex: index,
        tls: status.tls,
      });
    });

    it("05 independently verify the original is revoked", async () => {
      const result = await verify(credentials.A);
      assert.equal(result.json.proof, "valid");
      assert.equal(result.json.status, "revoked");
      scenario("05-verify-revoked", { verifier: result.json });
    });

    it("06 correct another credential", async () => {
      credentials.B = await issue("B", 2, "b-1");
      const fixed = contribution(150);
      await allowCorrection("B", 2, "b-1-fixed", fixed);
      const corrected = await issuerCall("POST", path(ids.B, "correct"), {
        body: { sourceVersion: "b-1-fixed", contribution: fixed },
        key: "correct-B",
      });
      assert.equal(corrected.status, 201, corrected.text);
      ids.B2 = corrected.json.credentialId;
      assert.equal(corrected.json.replacesCredentialId, ids.B);
      scenario("06-correct-http", { response: corrected.json });
    });

    it("07 the original is revoked and the replacement is active", async () => {
      assert.equal((await issuerCall("GET", path(ids.B))).status, 404);
      const replacement = await issuerCall("GET", path(ids.B2));
      assert.equal(replacement.status, 200);
      credentials.B2 = replacement.json;
      assert.equal(
        credentials.B2.credentialSubject.contribution.approvedMinutes,
        150,
      );
      const db = await withIssuerDb("tenant-a/issuer.sqlite", (d) => ({
        original: d.prepare("SELECT state FROM issuance WHERE id=?").get(ids.B)
          .state,
        replacement: d
          .prepare("SELECT state FROM issuance WHERE id=?")
          .get(ids.B2).state,
        corrections: d
          .prepare(
            "SELECT old_id, new_id, state FROM corrections WHERE old_id=?",
          )
          .all(ids.B),
        originalUnchanged:
          JSON.parse(
            d
              .prepare("SELECT credential_json FROM issuance WHERE id=?")
              .get(ids.B).credential_json,
          ).proof.proofValue === credentials.B.proof.proofValue,
      }));
      assert.equal(db.original, "revoked");
      assert.equal(db.replacement, "active");
      assert.equal(db.corrections.length, 1);
      assert.equal(db.originalUnchanged, true);
      const lifecycle = await withIssuerDb("idempotency.sqlite", (d) =>
        d
          .prepare(
            "SELECT action, phase, replacement_id, status_list_digest FROM lifecycle_operations WHERE target_id=?",
          )
          .get(ids.B),
      );
      assert.equal(lifecycle.phase, "completed");
      assert.equal(lifecycle.replacement_id, ids.B2);
      scenario("07-correction-state", { db, lifecycle });
    });

    it("08 independently verify both the revoked original and the active replacement", async () => {
      const original = await verify(credentials.B);
      const replacement = await verify(credentials.B2);
      assert.equal(original.json.status, "revoked");
      assert.equal(replacement.json.proof, "valid");
      assert.equal(replacement.json.status, "active");
      scenario("08-verify-both", {
        original: original.json.status,
        replacement: replacement.json,
      });
    });

    it("09 unauthorized and cross-tenant operations are rejected", async () => {
      credentials.C = await issue("C", 3, "c-1");
      const body = { reason: "issued_in_error" };
      const results = {
        noToken: (
          await issuerCall("POST", path(ids.C, "revoke"), {
            token: null,
            body,
            key: "x1",
          })
        ).status,
        readerWithoutPermission: (
          await issuerCall("POST", path(ids.C, "revoke"), {
            token: tokens.reader,
            body,
            key: "x2",
          })
        ).status,
        notAuthorizedByRegistry: (
          await issuerCall("POST", path(ids.C, "revoke"), { body, key: "x3" })
        ).status,
        callerSuppliedApproval: (
          await issuerCall("POST", path(ids.C, "revoke"), {
            body: { ...body, approved: true },
            key: "x4",
          })
        ).status,
      };
      registry.b.revocations.push({
        credentialId: ids.C,
        reasons: ["issued_in_error"],
        principals: ["tenantB-principal"],
      });
      await saveRegistry("b");
      results.crossTenantRevoke = (
        await issuerCall("POST", path(ids.C, "revoke"), {
          token: tokens.tenantB,
          body,
          key: "x5",
        })
      ).status;
      results.crossTenantRead = (
        await issuerCall("GET", path(ids.C), { token: tokens.tenantB })
      ).status;
      assert.deepEqual(results, {
        noToken: 401,
        readerWithoutPermission: 403,
        notAuthorizedByRegistry: 403,
        callerSuppliedApproval: 400,
        crossTenantRevoke: 404,
        crossTenantRead: 404,
      });
      assert.equal((await credentialRow(ids.C)).state, "active");
      scenario("09-unauthorized-cross-tenant", {
        results,
        stateAfter: "active",
      });
    });

    it("10 duplicate replacements are prevented", async () => {
      const fixed = contribution(170);
      credentials.D = await issue("D", 4, "d-1");
      await allowCorrection("D", 4, "d-1-fixed", fixed);
      const body = { sourceVersion: "d-1-fixed", contribution: fixed };
      const parallel = await Promise.all(
        [1, 2, 3].map(() =>
          issuerCall("POST", path(ids.D, "correct"), {
            body,
            key: "correct-D",
          }),
        ),
      );
      const statuses = parallel.map((r) => r.status);
      assert.ok(statuses.includes(201), JSON.stringify(statuses));
      assert.ok(
        statuses.every((s) => s === 201 || s === 409),
        JSON.stringify(statuses),
      );
      const winner = parallel.find((r) => r.status === 201).json.credentialId;
      const replay = await issuerCall("POST", path(ids.D, "correct"), {
        body,
        key: "correct-D",
      });
      assert.equal(replay.json.credentialId, winner);
      const otherKey = await issuerCall("POST", path(ids.D, "correct"), {
        body,
        key: "correct-D-2",
      });
      assert.equal(otherKey.status, 409);
      const db = await withIssuerDb("tenant-a/issuer.sqlite", (d) => ({
        corrections: d
          .prepare("SELECT COUNT(*) AS n FROM corrections WHERE old_id=?")
          .get(ids.D).n,
        credentialsForSubject: d
          .prepare("SELECT COUNT(*) AS n FROM issuance WHERE subject=?")
          .get(subject(4)).n,
      }));
      assert.deepEqual(db, { corrections: 1, credentialsForSubject: 2 });
      scenario("10-no-duplicate-replacements", {
        parallelStatuses: statuses,
        replacement: winner,
        otherKeyStatus: otherKey.status,
        db,
      });
    });

    it("11 concurrent correction and revocation of one credential", async () => {
      const fixed = contribution(95);
      await allowRevocation("C");
      await allowCorrection("C", 3, "c-1-fixed", fixed);
      const [revoke, correct] = await Promise.all([
        issuerCall("POST", path(ids.C, "revoke"), {
          body: { reason: "issued_in_error" },
          key: "race-revoke-C",
        }),
        issuerCall("POST", path(ids.C, "correct"), {
          body: { sourceVersion: "c-1-fixed", contribution: fixed },
          key: "race-correct-C",
        }),
      ]);
      const winners = [revoke, correct].filter(
        (r) => r.status === 200 || r.status === 201,
      );
      const losers = [revoke, correct].filter((r) => r.status === 409);
      assert.equal(
        winners.length,
        1,
        `${revoke.status} ${revoke.text} | ${correct.status} ${correct.text}`,
      );
      assert.equal(losers.length, 1);
      const db = await withIssuerDb("tenant-a/issuer.sqlite", (d) => ({
        state: d.prepare("SELECT state FROM issuance WHERE id=?").get(ids.C)
          .state,
        corrections: d
          .prepare("SELECT COUNT(*) AS n FROM corrections WHERE old_id=?")
          .get(ids.C).n,
        pendingPublications: d
          .prepare(
            "SELECT COUNT(*) AS n FROM publication_outbox WHERE state='pending'",
          )
          .get().n,
      }));
      assert.equal(db.state, "revoked");
      assert.equal(db.corrections, correct.status === 201 ? 1 : 0);
      assert.equal(db.pendingPublications, 0);
      scenario("11-concurrent-correct-revoke", {
        revokeStatus: revoke.status,
        correctStatus: correct.status,
        loserCode: losers[0].json.error.code,
        db,
      });
    });

    it("12 recovery from an actual publication failure", async () => {
      credentials.E = await issue("E", 5, "e-1");
      await allowRevocation("E");
      const index = Number(credentials.E.credentialStatus.statusListIndex);
      // Dependency fault: another process-level connection holds the publisher database write lock.
      const lockPath = join(issuerDir, "tenant-a/publisher.sqlite");
      const lock = new DatabaseSync(lockPath);
      lock.exec("PRAGMA busy_timeout=0; BEGIN IMMEDIATE");
      let pending;
      try {
        pending = await issuerCall("POST", path(ids.E, "revoke"), {
          body: { reason: "issued_in_error" },
          key: "revoke-E",
        });
      } finally {
        lock.exec("ROLLBACK");
        lock.close();
        for (const suffix of ["", "-journal"])
          if (existsSync(lockPath + suffix))
            await chown(lockPath + suffix, issuerUser.uid, issuerUser.gid);
      }
      assert.equal(pending.status, 202, pending.text);
      assert.equal(pending.json.code, "REVOCATION_PENDING");
      const during = await fetchStatus();
      assert.equal(
        during.list.getStatus(index),
        false,
        "nothing was reported or published as revoked",
      );
      const stillActive = await verify(credentials.E);
      assert.equal(stillActive.json.status, "active");
      const rowDuring = await credentialRow(ids.E);
      const retried = await issuerCall("POST", path(ids.E, "revoke"), {
        body: { reason: "issued_in_error" },
        key: "revoke-E",
      });
      assert.equal(retried.status, 200, retried.text);
      const after = await fetchStatus();
      assert.equal(after.list.getStatus(index), true);
      const revoked = await verify(credentials.E);
      assert.equal(revoked.json.status, "revoked");
      scenario("12-publication-failure-recovery", {
        pending: pending.json,
        dbStateDuringFailure: rowDuring.state,
        verifierDuringFailure: stillActive.json.status,
        retryStatus: retried.status,
        verifierAfterRecovery: revoked.json.status,
      });
    });

    it("13 recovery after process termination and restart at every lifecycle point", async () => {
      const cases = [
        { point: "before_replacement_reservation", action: "correct", n: 6 },
        { point: "after_replacement_signing", action: "correct", n: 7 },
        { point: "before_publication", action: "revoke", n: 8 },
        { point: "after_publication", action: "revoke", n: 9 },
        { point: "before_http_completion", action: "correct", n: 10 },
      ];
      const results = [];
      for (const testCase of cases) {
        const name = `crash-${testCase.n}`;
        credentials[name] = await issue(name, testCase.n, `${name}-v1`);
        const fixed = contribution(30 + testCase.n);
        if (testCase.action === "correct")
          await allowCorrection(name, testCase.n, `${name}-fixed`, fixed);
        else await allowRevocation(name);
        const body =
          testCase.action === "correct"
            ? { sourceVersion: `${name}-fixed`, contribution: fixed }
            : { reason: "issued_in_error" };
        const key = `crash-key-${testCase.n}`;

        await stop(issuer);
        const crashing = await startIssuer(
          `issuer-crash-${testCase.point}`,
          "config.json",
          testCase.point,
        );
        const outcome = await issuerCall(
          "POST",
          path(ids[name], testCase.action),
          { body, key },
        ).then(
          (r) => `HTTP ${r.status}`,
          (error) => error.code ?? "REQUEST_FAILED",
        );
        const exit = await crashing.exited;
        assert.equal(
          exit,
          "SIGKILL",
          `${testCase.point}: ${crashing.record.stdout}`,
        );
        assert.ok(
          events(crashing.record).some((e) => e.event === "CRASH_INJECTED"),
        );

        const afterCrash = await withIssuerDb(
          "tenant-a/issuer.sqlite",
          (d) => ({
            original: d
              .prepare("SELECT state FROM issuance WHERE id=?")
              .get(ids[name]).state,
            replacement:
              d
                .prepare("SELECT new_id FROM corrections WHERE old_id=?")
                .get(ids[name])?.new_id ?? null,
            replacementSigned:
              d
                .prepare(
                  "SELECT credential_json IS NOT NULL AS signed FROM issuance WHERE id=(SELECT new_id FROM corrections WHERE old_id=?)",
                )
                .get(ids[name])?.signed === 1,
          }),
        );
        const publishedAfterCrash = await withIssuerDb(
          "tenant-a/publisher.sqlite",
          async (d) => {
            const doc = JSON.parse(
              d.prepare("SELECT document FROM published_lists").get().document,
            );
            const list = await decodeList({
              encodedList: doc.credentialSubject.encodedList,
            });
            return list.getStatus(
              Number(credentials[name].credentialStatus.statusListIndex),
            );
          },
        );
        const lifecycleAfterCrash = await withIssuerDb(
          "idempotency.sqlite",
          (d) =>
            d
              .prepare(
                "SELECT phase, replacement_id FROM lifecycle_operations WHERE target_id=?",
              )
              .get(ids[name]) ?? null,
        );

        issuer = await startIssuer(`issuer-restart-${testCase.point}`);
        assert.notEqual(issuer.child.pid, crashing.child.pid);
        const recovery = issuer.recovery;
        // The idempotency lease of the killed request expires; the client retries the same key.
        await new Promise((r) => setTimeout(r, 2500));
        const retried = await issuerCall(
          "POST",
          path(ids[name], testCase.action),
          { body, key },
        );
        assert.equal(
          retried.status,
          testCase.action === "correct" ? 201 : 200,
          retried.text,
        );

        const final = await withIssuerDb("tenant-a/issuer.sqlite", (d) => ({
          original: d
            .prepare("SELECT state FROM issuance WHERE id=?")
            .get(ids[name]).state,
          corrections: d
            .prepare("SELECT COUNT(*) AS n FROM corrections WHERE old_id=?")
            .get(ids[name]).n,
          replacementState:
            d
              .prepare(
                "SELECT state FROM issuance WHERE id=(SELECT new_id FROM corrections WHERE old_id=?)",
              )
              .get(ids[name])?.state ?? null,
          credentialsForSubject: d
            .prepare("SELECT COUNT(*) AS n FROM issuance WHERE subject=?")
            .get(subject(testCase.n)).n,
        }));
        assert.equal(final.original, "revoked");
        if (testCase.action === "correct") {
          assert.equal(final.corrections, 1);
          assert.equal(final.replacementState, "active");
          assert.equal(final.credentialsForSubject, 2);
          assert.equal(retried.json.replacesCredentialId, ids[name]);
          if (afterCrash.replacement)
            assert.equal(
              retried.json.credentialId,
              afterCrash.replacement,
              "the same replacement survives the crash",
            );
        }
        const verified = await verify(credentials[name]);
        assert.equal(verified.json.status, "revoked");
        if (testCase.action === "correct") {
          const replacement = await issuerCall(
            "GET",
            path(retried.json.credentialId),
          );
          const replacementVerified = await verify(replacement.json);
          assert.equal(replacementVerified.json.status, "active");
        }
        results.push({
          point: testCase.point,
          action: testCase.action,
          clientObserved: outcome,
          crashedPid: crashing.child.pid,
          crashedExit: exit,
          afterCrash,
          publishedBitAfterCrash: publishedAfterCrash,
          lifecycleAfterCrash,
          restartedPid: issuer.child.pid,
          recovery,
          retryStatus: retried.status,
          final,
        });
      }
      // Interrupted before publication: nothing published until recovery. After publication: published, unconfirmed.
      assert.equal(results[2].publishedBitAfterCrash, false);
      assert.equal(results[3].publishedBitAfterCrash, true);
      assert.equal(results[3].afterCrash.original, "correction_pending");
      assert.equal(results[1].afterCrash.replacementSigned, true);
      assert.equal(results[4].lifecycleAfterCrash.phase, "completed");
      for (const result of results.slice(0, 4))
        assert.equal(result.recovery.completed, 1, JSON.stringify(result));
      scenario("13-crash-restart-recovery", { results });
    });

    it("14 stale and rolled-back status documents are rejected", async () => {
      credentials.F = await issue("F", 11, "f-1");
      await allowRevocation("F");
      // Rolled-back storage: the validly signed list from before revocation A is put back.
      const latest = await withIssuerDb("tenant-a/publisher.sqlite", (d) =>
        d.prepare("SELECT digest, document FROM published_lists").get(),
      );
      const old = statusHistory[0].document;
      await withIssuerDb(
        "tenant-a/publisher.sqlite",
        (d) =>
          d
            .prepare("UPDATE published_lists SET digest=?, document=?")
            .run(sha256(JSON.stringify(old)), JSON.stringify(old)),
        { readOnly: false },
      );
      const served = await fetchStatus();
      assert.equal(served.digest, statusHistory[0].digest);
      const rolledBack = await verify(credentials.A);
      assert.equal(rolledBack.json.status, "unknown");
      assert.ok(
        codes(rolledBack.json).includes("STATUS_ROLLBACK"),
        JSON.stringify(rolledBack.json),
      );
      // The issuer also refuses to publish on top of a rolled-back base.
      const refused = await issuerCall("POST", path(ids.F, "revoke"), {
        body: { reason: "issued_in_error" },
        key: "revoke-F",
      });
      assert.equal(refused.status, 202, refused.text);
      await withIssuerDb(
        "tenant-a/publisher.sqlite",
        (d) =>
          d
            .prepare("UPDATE published_lists SET digest=?, document=?")
            .run(latest.digest, latest.document),
        { readOnly: false },
      );
      const completed = await issuerCall("POST", path(ids.F, "revoke"), {
        body: { reason: "issued_in_error" },
        key: "revoke-F",
      });
      assert.equal(completed.status, 200, completed.text);
      // Stale: a verifier policy with a 4 s maximum age rejects a list older than that.
      const lastPublication = Date.parse((await fetchStatus()).validFrom);
      await new Promise((r) =>
        setTimeout(r, Math.max(0, lastPublication + 4500 - Date.now())),
      );
      const stale = await verify(credentials.B2, tokens.fresh);
      assert.equal(stale.json.status, "unknown");
      assert.ok(
        codes(stale.json).includes("STATUS_STALE"),
        JSON.stringify(stale.json),
      );
      scenario("14-stale-rollback", {
        rollback: {
          verifier: rolledBack.json.status,
          codes: codes(rolledBack.json),
          issuerLifecycle: refused.json.reason,
        },
        recoveredAfterRestore: completed.status,
        stale: { verifier: stale.json.status, codes: codes(stale.json) },
      });
    });

    it("15 operator refresh preserves every revocation bit", async () => {
      const before = await fetchStatus();
      const revoked = await withIssuerDb("tenant-a/issuer.sqlite", (d) =>
        d
          .prepare(
            "SELECT status_index FROM issuance WHERE state='revoked' ORDER BY status_index",
          )
          .all()
          .map((r) => r.status_index),
      );
      assert.ok(revoked.length >= 9, JSON.stringify(revoked));
      const refreshArgs = [
        apiBin,
        "refresh-status",
        "--config",
        join(issuerDir, "config.json"),
        "--tenant",
        "tenant-a",
      ];
      const operator = {
        cwd: issuerDir,
        ...issuerUser,
        env: { PATH: process.env.PATH },
      };
      // Single-writer ownership: refresh is refused while the issuer process owns the storage.
      const refused = startProcess(
        "operator-refresh-refused",
        refreshArgs,
        operator,
      );
      assert.equal(await refused.exited, 1);
      assert.match(refused.record.stderr, /STORAGE_WRITER_LOCKED/);
      // Separate operator process after a clean issuer shutdown, then the issuer restarts.
      await stop(issuer);
      const refresh = startProcess("operator-refresh", refreshArgs, operator);
      assert.equal(await refresh.exited, 0, refresh.record.stderr);
      const refreshed = events(refresh.record).find(
        (e) => e.event === "STATUS_REFRESHED",
      );
      issuer = await startIssuer("issuer-after-refresh");
      assert.equal(refreshed.revokedCount, revoked.length);
      assert.equal(refreshed.previousDigest, before.digest);
      assert.equal(refreshed.checkpoint.digest, refreshed.digest);
      const after = await fetchStatus();
      assert.equal(after.digest, refreshed.digest);
      assert.ok(Date.parse(after.validFrom) > Date.parse(before.validFrom));
      for (const index of revoked)
        assert.equal(after.list.getStatus(index), true, `bit ${index}`);
      assert.equal(
        after.document.credentialSubject.encodedList,
        before.document.credentialSubject.encodedList,
      );
      const fresh = await verify(credentials.B2, tokens.fresh);
      assert.equal(fresh.json.status, "active");
      const stillRevoked = await verify(credentials.A, tokens.fresh);
      assert.equal(stillRevoked.json.status, "revoked");
      scenario("15-refresh-preserves-bits", {
        refusedWhileServing: refused.record.stderr.trim(),
        refreshed,
        revokedIndices: revoked,
        verifierAfterRefresh: {
          replacement: fresh.json.status,
          revokedOriginal: stillRevoked.json.status,
        },
      });
    });

    it("16 no sensitive information in public resources, logs or errors", async () => {
      const signingKey = JSON.parse(
        await readFile(join(issuerDir, "tenant-a/signing-key.json"), "utf8"),
      );
      assert.ok(signingKey.secretKeyMultibase);
      const tlsKey = await readFile(join(issuerDir, "tls-key.pem"), "utf8");
      const controller = await issuerCall("GET", "/issuers/a", { token: null });
      const status = await issuerCall("GET", "/status/a", { token: null });
      const secrets = [
        signingKey.secretKeyMultibase,
        tlsKey.split("\n")[1],
        ...Object.values(tokens),
      ];
      const identities = Array.from({ length: 11 }, (_, i) => subject(i + 1));
      const logs = evidence.processes
        .map((p) => `${p.stdout ?? ""}\n${p.stderr}`)
        .join("\n");
      const errors = responses
        .filter((r) => r.status >= 400 || r.status === 202)
        .map((r) => r.text)
        .join("\n");
      const publicDocs = `${controller.text}\n${status.text}`;
      for (const secret of secrets) {
        assert.equal(logs.includes(secret), false, "secret in logs");
        assert.equal(errors.includes(secret), false, "secret in errors");
        assert.equal(
          publicDocs.includes(secret),
          false,
          "secret in public resources",
        );
      }
      for (const identity of identities) {
        assert.equal(logs.includes(identity), false, "identity in logs");
        assert.equal(errors.includes(identity), false, "identity in errors");
        assert.equal(
          publicDocs.includes(identity),
          false,
          "identity in public resources",
        );
      }
      assert.equal(
        /\n\s+at .*\.(?:js|mjs|ts):\d+/.test(errors + logs),
        false,
        "no stack traces",
      );
      assert.equal(publicDocs.includes("secretKeyMultibase"), false);
      assert.equal(publicDocs.includes("credential_json"), false);
      scenario("16-no-sensitive-data", {
        processesScanned: evidence.processes.length,
        errorResponsesScanned: responses.filter(
          (r) => r.status >= 400 || r.status === 202,
        ).length,
        publicResourceBytes: publicDocs.length,
      });
    });
  },
);
