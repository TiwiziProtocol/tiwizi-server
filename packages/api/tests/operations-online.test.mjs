// Reference Server v0.1 operational acceptance over real HTTPS with separate OS processes.
// Runs inside the isolated Linux network namespace created by scripts/run-online-acceptance.sh:
//   - ops.example.org -> 11.0.0.5: reference issuer processes (HTTPS :443, UID 2001) on persistent
//     SQLite storage, provisioned, backed up, refreshed and restored through the operator commands;
//   - independent verifier processes (UID 65534) that never see issuer storage and resolve the
//     issuer's controller document and status list over HTTPS.
// Faults are real: competing processes, SIGKILL (including the test-only crash fixture between
// publication and checkpoint completion), deleted/corrupted/rolled-back files and unsafe
// permissions. No request can select a simulation.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFile,
  chmod,
  chown,
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it as nodeIt } from "node:test";
import { decodeList } from "@digitalbazaar/vc-bitstring-status-list";
import { contributionDigest } from "../dist/trusted-authorization.js";

// Each scenario is bounded so one failure cannot stall the whole acceptance run.
const it = (name, fn) => nodeIt(name, { timeout: 120_000 }, fn);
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

const HOST = "ops.example.org";
const ORIGIN = `https://${HOST}`;
const ISSUER = `${ORIGIN}/issuers/a`;
const STATUS = `${ORIGIN}/status/a`;
const tokens = {
  operator: "synthetic-ops-operator-token",
  verifier: "synthetic-ops-verifier-token",
};
const sha256 = (value) => createHash("sha256").update(value).digest("hex");
const subject = (n) =>
  `urn:uuid:55555555-5555-4555-8555-${String(n).padStart(12, "0")}`;
const contribution = (minutes = 60) => ({
  activityId: "urn:uuid:22222222-2222-4222-8222-222222222222",
  start: "2025-04-01T09:00:00Z",
  end: "2025-04-01T12:00:00Z",
  approvedMinutes: minutes,
  role: "Volunteer",
  approvalMethod: "manual_review",
});
const path = (id, action) =>
  `/v1/credentials/${encodeURIComponent(id)}${action ? `/${action}` : ""}`;

const evidence = {
  startedAt: new Date().toISOString(),
  scenarios: [],
  processes: [],
};

const spawned = new Set();
function startProcess(label, args, options) {
  const child = spawn(process.execPath, args, {
    stdio: ["ignore", "pipe", "pipe"],
    ...options,
  });
  spawned.add(child);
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

const failureCode = (record) => {
  try {
    return JSON.parse(record.stderr.trim().split("\n").pop()).code;
  } catch {
    return record.stderr.trim();
  }
};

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
  "Reference Server v0.1 operational acceptance over real HTTPS",
  {
    skip:
      !enabled && "requires Linux root inside the acceptance network namespace",
  },
  () => {
    let root, issuerDir, operatorDir, verifierDir, backupDir, restoredDir;
    let issuer = null;
    let verifier = null;
    let ca;
    let issuerConfigPath, restoredConfigPath, verifierConfigPath;
    const ids = {};
    const exported = {};
    const shared = {};
    const registry = {
      version: 1,
      tenantId: "tenant-a",
      issuerId: ISSUER,
      contributionApprovals: [],
      revocations: [],
      corrections: [],
    };
    let registryPath;

    const scenario = (name, details) =>
      evidence.scenarios.push({
        name,
        at: new Date().toISOString(),
        ...details,
      });

    async function saveRegistry(target = registryPath) {
      await writeFile(target, JSON.stringify(registry));
      await chmod(target, 0o644);
    }

    const asIssuer = (label, args) =>
      startProcess(label, [apiBin, ...args], {
        cwd: root,
        ...issuerUser,
        env: { PATH: process.env.PATH },
      });
    const asVerifier = (label, args) =>
      startProcess(label, [apiBin, ...args], {
        cwd: root,
        ...verifierUser,
        env: { PATH: process.env.PATH },
      });

    async function runIssuerCommand(label, args) {
      const proc = asIssuer(label, args);
      const exit = await proc.exited;
      return { exit, record: proc.record, events: events(proc.record) };
    }

    async function startIssuer(label, configPath = issuerConfigPath, crash) {
      const proc = startProcess(
        label,
        [crash ? crashFixture : apiBin, "--config", configPath],
        {
          cwd: root,
          ...issuerUser,
          env: {
            PATH: process.env.PATH,
            ...(crash ? { TIWIZI_CRASH_POINT: crash } : {}),
          },
        },
      );
      const listening = await waitForEvent(proc, "LISTENING");
      const checkpoints = events(proc.record).find(
        (e) => e.event === "PUBLICATION_CHECKPOINTS",
      );
      const recovery = events(proc.record).find(
        (e) => e.event === "LIFECYCLE_RECOVERY",
      );
      return { ...proc, listening, checkpoints, recovery };
    }

    async function startVerifier(label, configPath = verifierConfigPath) {
      const proc = asVerifier(label, ["--config", configPath]);
      const listening = await waitForEvent(proc, "LISTENING");
      return { ...proc, listening };
    }

    async function stop(instance) {
      instance.child.kill("SIGTERM");
      const code = await instance.exited;
      assert.equal(
        code,
        0,
        `${instance.record.label}: ${instance.record.stderr}`,
      );
      assert.ok(
        events(instance.record).some((e) => e.event === "STOPPED"),
        instance.record.label,
      );
    }

    function issuerCall(
      method,
      url,
      { token = tokens.operator, body, key } = {},
    ) {
      return new Promise((resolveCall, reject) => {
        const payload = body === undefined ? undefined : JSON.stringify(body);
        const req = httpsRequest(
          {
            host: HOST,
            port: 443,
            method,
            path: url,
            ca,
            servername: HOST,
            headers: {
              ...(token ? { authorization: `Bearer ${token}` } : {}),
              ...(payload ? { "content-type": "application/json" } : {}),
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
              resolveCall({
                status: res.statusCode,
                text,
                json,
                tls: req.socket?.getProtocol?.() ?? null,
              });
            });
          },
        );
        req.on("error", reject);
        if (payload) req.write(payload);
        req.end();
      });
    }

    function verify(credential, instance = verifier) {
      return new Promise((resolveCall, reject) => {
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port: instance.listening.port,
            method: "POST",
            path: "/v1/credentials/verify",
            headers: {
              authorization: `Bearer ${tokens.verifier}`,
              "content-type": "application/json",
            },
          },
          (res) => {
            let text = "";
            res.on("data", (chunk) => (text += chunk));
            res.on("end", () =>
              resolveCall({ status: res.statusCode, json: JSON.parse(text) }),
            );
          },
        );
        req.on("error", reject);
        req.write(JSON.stringify({ credential }));
        req.end();
      });
    }

    async function fetchStatus() {
      const response = await issuerCall("GET", "/status/a", { token: null });
      assert.equal(response.status, 200);
      return {
        document: response.json,
        digest: sha256(JSON.stringify(response.json)),
        list: await decodeList({
          encodedList: response.json.credentialSubject.encodedList,
        }),
        tls: response.tls,
      };
    }

    async function issue(name, n, sourceVersion, value = contribution()) {
      registry.contributionApprovals.push({
        subject: subject(n),
        sourceVersion,
        contributionSha256: contributionDigest(value),
        principals: ["operator-principal"],
      });
      await saveRegistry();
      const response = await issuerCall("POST", "/v1/credentials/issue", {
        body: { subject: subject(n), sourceVersion, contribution: value },
        key: `issue-${sourceVersion}`,
      });
      assert.equal(response.status, 201, response.text);
      ids[name] = response.json.credentialId;
      const read = await issuerCall("GET", path(ids[name]));
      assert.equal(read.status, 200);
      exported[name] = read.text;
      return read.json;
    }

    async function allowRevocation(name) {
      registry.revocations.push({
        credentialId: ids[name],
        reasons: ["issued_in_error"],
        principals: ["operator-principal"],
      });
      await saveRegistry();
    }

    /** Copies a file as root and gives it back to the issuer UID. */
    async function issuerCopy(from, to, mode = 0o600) {
      await copyFile(from, to);
      await chown(to, issuerUser.uid, issuerUser.gid);
      await chmod(to, mode);
    }

    /** Attempts to read `file` as the verifier UID; returns the error code (or "READ_OK"). */
    async function readAsVerifier(file) {
      const proc = startProcess(
        "verifier-uid-read-probe",
        [
          "-e",
          "try{require('fs').readFileSync(process.argv[1]);console.log('READ_OK')}catch(e){console.log(e.code)}",
          file,
        ],
        { cwd: "/", ...verifierUser, env: { PATH: process.env.PATH } },
      );
      await proc.exited;
      return proc.record.stdout.trim();
    }

    function issuerConfig(base, registryFile) {
      return {
        version: 1,
        role: "issuer",
        listen: {
          host: "11.0.0.5",
          port: 443,
          tls: {
            certificatePath: join(issuerDir, "tls-cert.pem"),
            keyPath: join(issuerDir, "tls-key.pem"),
          },
        },
        requestTimeoutMs: 30_000,
        apiKeys: [
          {
            id: "operator",
            sha256: sha256(tokens.operator),
            tenantId: "tenant-a",
            principalId: "operator-principal",
            permissions: [
              "credentials:issue",
              "credentials:read",
              "credentials:revoke",
              "credentials:correct",
            ],
            allowedIssuers: [ISSUER],
          },
        ],
        issuer: {
          idempotencyPath: join(base, "idempotency.sqlite"),
          idempotencyLeaseMs: 2000,
          publicResources: true,
          tenants: [
            {
              tenantId: "tenant-a",
              issuerId: ISSUER,
              statusListId: STATUS,
              baseDir: join(base, "tenant-a"),
              authorizationPath: registryFile,
            },
          ],
        },
      };
    }

    function verifierConfig(base) {
      return {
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
        ],
        verifier: {
          tenants: [
            {
              tenantId: "verifier-a",
              policyId: "ops-policy",
              issuers: [
                {
                  issuer: ISSUER,
                  historyPath: join(base, "trusted-issuer.sqlite"),
                  allowedUrls: [ISSUER, STATUS],
                },
              ],
              allowedOrigins: [ORIGIN],
              trustedCertificateAuthoritiesPath: join(base, "trusted-ca.pem"),
              rollbackDirectory: join(base, "rollback"),
              maxStatusAgeMs: 600_000,
              connectTimeoutMs: 3000,
              responseTimeoutMs: 5000,
              dnsTimeoutMs: 2000,
            },
          ],
        },
      };
    }

    before(async () => {
      root = await mkdtemp(join(tmpdir(), "reference-ops-"));
      await chmod(root, 0o755);
      issuerDir = join(root, "issuer");
      operatorDir = join(root, "operator");
      verifierDir = join(root, "verifier");
      backupDir = join(root, "backups");
      restoredDir = join(root, "restored");
      for (const dir of [issuerDir, backupDir, restoredDir]) {
        await mkdir(dir, { mode: 0o700 });
        await chown(dir, issuerUser.uid, issuerUser.gid);
      }
      await mkdir(operatorDir, { mode: 0o755 });
      await mkdir(verifierDir, { mode: 0o700 });
      await mkdir(join(verifierDir, "rollback"), { mode: 0o700 });
      ca = await readFile(process.env.TIWIZI_CA_CERT, "utf8");
      await issuerCopy(
        process.env.TIWIZI_TLS_CERT,
        join(issuerDir, "tls-cert.pem"),
        0o644,
      );
      await issuerCopy(
        process.env.TIWIZI_TLS_KEY,
        join(issuerDir, "tls-key.pem"),
      );
      registryPath = join(operatorDir, "authorization-a.json");
      await saveRegistry();
      issuerConfigPath = join(issuerDir, "config.json");
      await writeFile(
        issuerConfigPath,
        JSON.stringify(issuerConfig(issuerDir, registryPath)),
      );
      await chown(issuerConfigPath, issuerUser.uid, issuerUser.gid);
      restoredConfigPath = join(restoredDir, "config.json");
      await writeFile(
        restoredConfigPath,
        JSON.stringify(
          issuerConfig(restoredDir, join(restoredDir, "authorization-a.json")),
        ),
      );
      await chown(restoredConfigPath, issuerUser.uid, issuerUser.gid);
      await copyFile(
        process.env.TIWIZI_CA_CERT,
        join(verifierDir, "trusted-ca.pem"),
      );
      verifierConfigPath = join(verifierDir, "config.json");
      await writeFile(
        verifierConfigPath,
        JSON.stringify(verifierConfig(verifierDir)),
      );
      const restoredVerifierDir = join(root, "verifier-restored");
      await mkdir(restoredVerifierDir, { mode: 0o700 });
      await copyFile(
        process.env.TIWIZI_CA_CERT,
        join(restoredVerifierDir, "trusted-ca.pem"),
      );
      await writeFile(
        join(restoredVerifierDir, "config.json"),
        JSON.stringify(verifierConfig(restoredVerifierDir)),
      );
      for (const dir of [verifierDir, restoredVerifierDir]) {
        for (const name of ["", ...(await readdir(dir))])
          await chown(join(dir, name), verifierUser.uid, verifierUser.gid);
      }
      shared.restoredVerifierDir = restoredVerifierDir;
    });

    after(async () => {
      for (const instance of [issuer, verifier, shared.restoredVerifier]) {
        if (instance && instance.record.exit === null) {
          instance.child.kill("SIGTERM");
          await instance.exited;
        }
      }
      // Anything else still alive after a failed scenario is killed so the run always ends.
      for (const child of spawned)
        if (child.exitCode === null && child.signalCode === null)
          child.kill("SIGKILL");
      if (evidencePath)
        await writeFile(evidencePath, `${JSON.stringify(evidence, null, 2)}\n`);
      await rm(root, { recursive: true, force: true });
    });

    it("1 clean installation, explicit provisioning and verifier onboarding", async () => {
      const provision = await runIssuerCommand("issuer-provision", [
        "provision",
        "--config",
        issuerConfigPath,
        "--tenant",
        "tenant-a",
      ]);
      assert.equal(provision.exit, 0, provision.record.stderr);
      const provisioned = provision.events.find(
        (e) => e.event === "PROVISIONED",
      );
      assert.equal(provisioned.issuerId, ISSUER);
      assert.equal(provisioned.checkpoint.seq, 1);
      const modes = {};
      for (const name of [
        "tenant-a",
        "tenant-a/signing-key.json",
        "tenant-a/issuer.sqlite",
        "tenant-a/publisher.sqlite",
        "tenant-a/publication-checkpoints.sqlite",
        "tenant-a/writer.lock",
      ]) {
        const info = await stat(join(issuerDir, name));
        modes[name] = (info.mode & 0o777).toString(8);
        assert.equal(info.uid, issuerUser.uid, name);
        assert.equal(info.mode & 0o077, 0, `${name} ${modes[name]}`);
      }
      // Provisioning again never overwrites an existing identity.
      const again = await runIssuerCommand("issuer-provision-again", [
        "provision",
        "--config",
        issuerConfigPath,
        "--tenant",
        "tenant-a",
      ]);
      assert.equal(again.exit, 1);
      assert.equal(failureCode(again.record), "ISSUER_STATE_ALREADY_EXISTS");
      issuer = await startIssuer("issuer-1");
      assert.equal(issuer.listening.protocol, "https");
      assert.equal(issuer.checkpoints.tenants[0].reconciliation, "consistent");
      // Operator onboarding over HTTPS, as the verifier UID, with no access to issuer storage.
      const onboard = asVerifier("verifier-onboard", [
        "trust-issuer",
        "--config",
        verifierConfigPath,
        "--tenant",
        "verifier-a",
        "--issuer",
        ISSUER,
      ]);
      assert.equal(await onboard.exited, 0, onboard.record.stderr);
      const trusted = events(onboard.record).find(
        (e) => e.event === "ISSUER_TRUSTED",
      );
      assert.equal(trusted.keyId, provisioned.keyId);
      verifier = await startVerifier("verifier-1");
      scenario("01-clean-provisioning", {
        provisioned,
        modes,
        secondProvision: failureCode(again.record),
        issuerPid: issuer.child.pid,
        startupCheckpoints: issuer.checkpoints.tenants,
        onboarding: trusted,
        verifierPid: verifier.child.pid,
      });
    });

    it("2 persistent identity across restart", async () => {
      const controllerBefore = await issuerCall("GET", "/issuers/a", {
        token: null,
      });
      assert.equal(controllerBefore.status, 200);
      const keyBefore = sha256(
        await readFile(join(issuerDir, "tenant-a/signing-key.json")),
      );
      const credential = await issue("A", 1, "a-1");
      const before = await verify(credential);
      assert.equal(before.json.status, "active");
      const firstPid = issuer.child.pid;
      await stop(issuer);
      issuer = await startIssuer("issuer-2");
      const controllerAfter = await issuerCall("GET", "/issuers/a", {
        token: null,
      });
      assert.equal(controllerAfter.text, controllerBefore.text);
      assert.equal(
        sha256(await readFile(join(issuerDir, "tenant-a/signing-key.json"))),
        keyBefore,
      );
      const reread = await issuerCall("GET", path(ids.A));
      assert.equal(reread.text, exported.A);
      const afterRestart = await verify(reread.json);
      assert.equal(afterRestart.json.proof, "valid");
      assert.equal(afterRestart.json.status, "active");
      scenario("02-persistent-identity", {
        pids: [firstPid, issuer.child.pid],
        keyId: controllerAfter.json.assertionMethod[0].id,
        controllerIdentical: true,
        credentialIdentical: true,
        verifierAfterRestart: afterRestart.json.status,
        tls: controllerAfter.tls,
      });
    });

    it("3 concurrent writers and unsafe operator commands are rejected", async () => {
      const outcomes = {};
      const second = startProcess(
        "issuer-second-writer",
        [apiBin, "--config", issuerConfigPath],
        { cwd: root, ...issuerUser, env: { PATH: process.env.PATH } },
      );
      assert.equal(await second.exited, 1);
      outcomes.secondServer = failureCode(second.record);
      for (const [name, args] of [
        [
          "refresh",
          [
            "refresh-status",
            "--config",
            issuerConfigPath,
            "--tenant",
            "tenant-a",
          ],
        ],
        [
          "backup",
          [
            "backup",
            "--config",
            issuerConfigPath,
            "--out",
            join(backupDir, "refused"),
          ],
        ],
        [
          "provision",
          ["provision", "--config", issuerConfigPath, "--tenant", "tenant-a"],
        ],
      ]) {
        const result = await runIssuerCommand(
          `issuer-${name}-while-running`,
          args,
        );
        assert.equal(result.exit, 1, name);
        outcomes[name] = failureCode(result.record);
      }
      for (const code of Object.values(outcomes))
        assert.equal(code, "STORAGE_WRITER_LOCKED");
      assert.deepEqual(await readdir(backupDir), []);
      // Read-only checkpoint export does not need ownership.
      const checkpoint = await runIssuerCommand(
        "issuer-checkpoint-while-running",
        ["checkpoint", "--config", issuerConfigPath, "--tenant", "tenant-a"],
      );
      assert.equal(checkpoint.exit, 0, checkpoint.record.stderr);
      // The owner keeps serving.
      assert.equal(
        (await issuerCall("GET", "/ready", { token: null })).status,
        200,
      );
      assert.equal((await issuerCall("GET", path(ids.A))).text, exported.A);
      scenario("03-concurrent-writers", {
        refused: outcomes,
        ownerPid: issuer.child.pid,
        checkpointWhileRunning: checkpoint.events[0],
      });
    });

    it("4 crash between publication and checkpoint completion is recovered on restart", async () => {
      const credential = await issue("B", 2, "b-1");
      assert.equal((await verify(credential)).json.status, "active");
      await allowRevocation("B");
      await stop(issuer);
      const crashing = await startIssuer(
        "issuer-crash-after-publication",
        issuerConfigPath,
        "after_publication",
      );
      let clientOutcome;
      try {
        const response = await issuerCall("POST", path(ids.B, "revoke"), {
          body: { reason: "issued_in_error" },
          key: "revoke-B",
        });
        clientOutcome = `HTTP ${response.status}`;
      } catch (error) {
        clientOutcome = error.code ?? error.message;
      }
      assert.equal(await crashing.exited, "SIGKILL");
      const pending = await runIssuerCommand("issuer-checkpoint-after-crash", [
        "checkpoint",
        "--config",
        issuerConfigPath,
        "--tenant",
        "tenant-a",
      ]);
      const checkpointAfterCrash = pending.events[0];
      // Ownership was released by the kernel: the restart acquires it and completes the intent.
      issuer = await startIssuer("issuer-after-crash");
      const reconciliation = issuer.checkpoints.tenants[0];
      assert.equal(reconciliation.reconciliation, "intent_completed");
      assert.equal(reconciliation.seq > checkpointAfterCrash.seq, true);
      assert.equal(issuer.recovery.completed, 1);
      const status = await fetchStatus();
      assert.equal(status.digest, reconciliation.digest);
      assert.equal((await verify(credential)).json.status, "revoked");
      scenario("04-crash-recovery", {
        crashedPid: crashing.child.pid,
        crashedExit: crashing.record.exit,
        clientOutcome,
        checkpointAfterCrash,
        restartedPid: issuer.child.pid,
        startupCheckpoints: issuer.checkpoints.tenants,
        lifecycleRecovery: issuer.recovery,
        verifier: "revoked",
      });
    });

    it("5 status refresh is checkpointed and rolled-back publication storage is refused", async () => {
      const before = await fetchStatus();
      await stop(issuer);
      const publisherPath = join(issuerDir, "tenant-a/publisher.sqlite");
      const rolledBackCopy = join(root, "publisher-before-refresh.sqlite");
      await copyFile(publisherPath, rolledBackCopy);
      const refresh = await runIssuerCommand("operator-refresh", [
        "refresh-status",
        "--config",
        issuerConfigPath,
        "--tenant",
        "tenant-a",
      ]);
      assert.equal(refresh.exit, 0, refresh.record.stderr);
      const refreshed = refresh.events.find(
        (e) => e.event === "STATUS_REFRESHED",
      );
      assert.equal(refreshed.previousDigest, before.digest);
      const checkpoint = await runIssuerCommand("operator-checkpoint", [
        "checkpoint",
        "--config",
        issuerConfigPath,
        "--tenant",
        "tenant-a",
      ]);
      const external = checkpoint.events[0];
      assert.equal(external.digest, refreshed.digest);
      // The operator records the checkpoint outside the issuer's storage.
      shared.externalCheckpoint = join(operatorDir, "checkpoint.json");
      const exportedCheckpoint = { ...external };
      delete exportedCheckpoint.event;
      await writeFile(
        shared.externalCheckpoint,
        JSON.stringify(exportedCheckpoint),
      );
      await chmod(shared.externalCheckpoint, 0o644);
      // Roll the publication store back to the validly signed, bit-identical older list.
      const refreshedCopy = join(root, "publisher-refreshed.sqlite");
      await copyFile(publisherPath, refreshedCopy);
      await issuerCopy(rolledBackCopy, publisherPath);
      const rejected = startProcess(
        "issuer-on-rolled-back-storage",
        [apiBin, "--config", issuerConfigPath],
        { cwd: root, ...issuerUser, env: { PATH: process.env.PATH } },
      );
      assert.equal(await rejected.exited, 1);
      assert.equal(
        failureCode(rejected.record),
        "STATUS_PUBLICATION_ROLLBACK_DETECTED",
      );
      const refusedRefresh = await runIssuerCommand(
        "operator-refresh-on-rollback",
        [
          "refresh-status",
          "--config",
          issuerConfigPath,
          "--tenant",
          "tenant-a",
        ],
      );
      assert.equal(refusedRefresh.exit, 1);
      assert.equal(
        failureCode(refusedRefresh.record),
        "STATUS_PUBLICATION_ROLLBACK_DETECTED",
      );
      await issuerCopy(refreshedCopy, publisherPath);
      issuer = await startIssuer("issuer-after-refresh");
      const after = await fetchStatus();
      assert.equal(after.digest, refreshed.digest);
      assert.equal(
        after.document.credentialSubject.encodedList,
        before.document.credentialSubject.encodedList,
      );
      assert.ok(
        Date.parse(after.document.validFrom) >
          Date.parse(before.document.validFrom),
      );
      assert.equal(after.list.getStatus(1), true);
      assert.equal(
        (await verify(JSON.parse(exported.A))).json.status,
        "active",
      );
      assert.equal(
        (await verify(JSON.parse(exported.B))).json.status,
        "revoked",
      );
      scenario("05-refresh-and-rollback", {
        refreshed,
        externalCheckpoint: exportedCheckpoint,
        rolledBackStartup: failureCode(rejected.record),
        rolledBackRefresh: failureCode(refusedRefresh.record),
        servedAfterRepair: after.digest,
        bitsPreserved: true,
      });
    });

    it("6 readiness fails closed when the trusted authorization registry is unsafe or missing", async () => {
      const probe = async (label) => {
        const proc = asIssuer(label, ["probe", "--config", issuerConfigPath]);
        return { exit: await proc.exited, event: events(proc.record)[0] };
      };
      assert.equal((await probe("probe-ready")).exit, 0);
      await chmod(registryPath, 0o666);
      const unsafe = await issuerCall("GET", "/ready", { token: null });
      assert.equal(unsafe.status, 503);
      const unsafeProbe = await probe("probe-unsafe-registry");
      assert.equal(unsafeProbe.exit, 1);
      await chmod(registryPath, 0o644);
      await rm(registryPath);
      const missing = await issuerCall("GET", "/ready", { token: null });
      assert.equal(missing.status, 503);
      const denied = await issuerCall("POST", "/v1/credentials/issue", {
        body: {
          subject: subject(9),
          sourceVersion: "x-1",
          contribution: contribution(),
        },
        key: "issue-x-1",
      });
      assert.notEqual(denied.status, 201);
      await saveRegistry();
      const restored = await issuerCall("GET", "/ready", { token: null });
      assert.equal(restored.status, 200);
      scenario("06-readiness", {
        unsafeRegistry: {
          ready: unsafe.status,
          body: unsafe.json,
          probeExit: unsafeProbe.exit,
        },
        missingRegistry: {
          ready: missing.status,
          body: missing.json,
          issue: denied.status,
        },
        afterRepair: restored.status,
      });
    });

    it("7 consistent backups of issuer and verifier storage with private permissions", async () => {
      await stop(issuer);
      issuer = null;
      const backup = await runIssuerCommand("operator-backup", [
        "backup",
        "--config",
        issuerConfigPath,
        "--out",
        join(backupDir, "issuer-1"),
      ]);
      assert.equal(backup.exit, 0, backup.record.stderr);
      const completed = backup.events.find(
        (e) => e.event === "BACKUP_COMPLETED",
      );
      shared.manifestSha256 = completed.manifestSha256;
      const files = await readdir(join(backupDir, "issuer-1", "issuer-0"));
      for (const name of files) {
        const info = await stat(join(backupDir, "issuer-1", "issuer-0", name));
        assert.equal(info.mode & 0o077, 0, name);
        assert.equal(info.uid, issuerUser.uid, name);
      }
      assert.ok(!files.some((f) => /-(wal|shm|journal)$/.test(f)));
      assert.equal(
        await readAsVerifier(
          join(backupDir, "issuer-1", "issuer-0", "signing-key.json"),
        ),
        "EACCES",
      );
      // Verifier storage is snapshotted online while the verifier keeps running.
      const verifierBackup = asVerifier("verifier-backup", [
        "backup",
        "--config",
        verifierConfigPath,
        "--out",
        join(verifierDir, "backup-1"),
      ]);
      assert.equal(
        await verifierBackup.exited,
        0,
        verifierBackup.record.stderr,
      );
      const verifierCompleted = events(verifierBackup.record).find(
        (e) => e.event === "BACKUP_COMPLETED",
      );
      assert.equal(verifierCompleted.verifierTenants[0].rollbackStore, true);
      scenario("07-backup", {
        issuer: completed,
        backupFiles: files,
        verifierReadOfBackupKey: "EACCES",
        verifier: verifierCompleted,
      });
    });

    it("8 missing and corrupted storage and backups fail closed", async () => {
      const results = {};
      const startFails = async (label) => {
        const proc = startProcess(
          label,
          [apiBin, "--config", issuerConfigPath],
          {
            cwd: root,
            ...issuerUser,
            env: { PATH: process.env.PATH },
          },
        );
        assert.equal(await proc.exited, 1, label);
        return failureCode(proc.record);
      };
      const checkpointPath = join(
        issuerDir,
        "tenant-a/publication-checkpoints.sqlite",
      );
      const saved = join(root, "checkpoints.saved");
      await copyFile(checkpointPath, saved);
      await rm(checkpointPath);
      results.missingCheckpoints = await startFails(
        "issuer-missing-checkpoints",
      );
      assert.equal(
        results.missingCheckpoints,
        "ISSUER_PERSISTENT_STATE_MISSING",
      );
      await issuerCopy(saved, checkpointPath);
      const keyPath = join(issuerDir, "tenant-a/signing-key.json");
      const savedKey = join(root, "key.saved");
      await copyFile(keyPath, savedKey);
      await rm(keyPath);
      results.missingSigningKey = await startFails("issuer-missing-key");
      assert.equal(
        results.missingSigningKey,
        "ISSUER_PERSISTENT_STATE_MISSING",
      );
      await issuerCopy(savedKey, keyPath);
      const issuancePath = join(issuerDir, "tenant-a/issuer.sqlite");
      const savedIssuance = join(root, "issuance.saved");
      await copyFile(issuancePath, savedIssuance);
      await writeFile(
        issuancePath,
        Buffer.alloc((await stat(savedIssuance)).size, 5),
      );
      results.corruptIssuance = await startFails("issuer-corrupt-issuance");
      assert.equal(results.corruptIssuance, "ISSUER_PERSISTENT_STATE_CORRUPT");
      await issuerCopy(savedIssuance, issuancePath);
      // A tampered backup is refused before anything is written to the target.
      const tampered = join(backupDir, "tampered");
      const copyTree = startProcess(
        "operator-copy-backup",
        [
          "-e",
          `require('fs').cpSync(${JSON.stringify(join(backupDir, "issuer-1"))}, ${JSON.stringify(tampered)}, {recursive:true})`,
        ],
        { cwd: root, ...issuerUser, env: { PATH: process.env.PATH } },
      );
      assert.equal(await copyTree.exited, 0, copyTree.record.stderr);
      await appendFile(join(tampered, "issuer-0", "publisher.sqlite"), "x");
      const refused = await runIssuerCommand("operator-restore-tampered", [
        "restore",
        "--config",
        restoredConfigPath,
        "--from",
        tampered,
      ]);
      assert.equal(refused.exit, 1);
      results.tamperedBackup = failureCode(refused.record);
      assert.equal(results.tamperedBackup, "BACKUP_COMPONENT_CORRUPT");
      assert.deepEqual(
        (await readdir(restoredDir)).filter((n) => n !== "config.json"),
        [],
      );
      // The repaired original storage starts again.
      issuer = await startIssuer("issuer-after-repair");
      assert.equal((await issuerCall("GET", path(ids.A))).text, exported.A);
      await stop(issuer);
      issuer = null;
      scenario("08-missing-corrupt-storage", results);
    });

    it("9 restore into a separate environment retains identifiers, proofs and status", async () => {
      const restore = await runIssuerCommand("operator-restore", [
        "restore",
        "--config",
        restoredConfigPath,
        "--from",
        join(backupDir, "issuer-1"),
        "--manifest-sha256",
        shared.manifestSha256,
        "--external-checkpoint",
        shared.externalCheckpoint,
      ]);
      assert.equal(restore.exit, 0, restore.record.stderr);
      const restored = restore.events.find((e) => e.event === "RESTORED");
      assert.equal(restored.issuer[0].baseDir, join(restoredDir, "tenant-a"));
      // Restore never overwrites: a second restore into the same environment is refused.
      const again = await runIssuerCommand("operator-restore-again", [
        "restore",
        "--config",
        restoredConfigPath,
        "--from",
        join(backupDir, "issuer-1"),
      ]);
      assert.equal(again.exit, 1);
      assert.equal(failureCode(again.record), "RESTORE_TARGET_NOT_EMPTY");
      issuer = await startIssuer("issuer-restored", restoredConfigPath);
      assert.equal(issuer.checkpoints.tenants[0].reconciliation, "consistent");
      const a = await issuerCall("GET", path(ids.A));
      assert.equal(a.text, exported.A);
      assert.equal((await issuerCall("GET", path(ids.B))).status, 404);
      const status = await fetchStatus();
      assert.equal(status.digest, restored.issuer[0].checkpoint.digest);
      const verifiedA = await verify(a.json);
      assert.equal(verifiedA.json.proof, "valid");
      assert.equal(verifiedA.json.status, "active");
      assert.equal(
        (await verify(JSON.parse(exported.B))).json.status,
        "revoked",
      );
      // The verifier's own backup restores into a separate directory and keeps working.
      const verifierRestore = asVerifier("verifier-restore", [
        "restore",
        "--config",
        join(shared.restoredVerifierDir, "config.json"),
        "--from",
        join(verifierDir, "backup-1"),
      ]);
      assert.equal(
        await verifierRestore.exited,
        0,
        verifierRestore.record.stderr,
      );
      shared.restoredVerifier = await startVerifier(
        "verifier-restored",
        join(shared.restoredVerifierDir, "config.json"),
      );
      const byRestoredVerifier = await verify(a.json, shared.restoredVerifier);
      assert.equal(byRestoredVerifier.json.status, "active");
      scenario("09-restore-separate-environment", {
        restored,
        secondRestore: failureCode(again.record),
        restoredIssuerPid: issuer.child.pid,
        credentialIdentical: true,
        verifier: { A: verifiedA.json.status, B: "revoked" },
        restoredVerifier: byRestoredVerifier.json.status,
      });
    });

    it("10 complete credential lifecycle on the restored issuer", async () => {
      const restoredRegistry = join(restoredDir, "authorization-a.json");
      registryPath = restoredRegistry;
      await saveRegistry(restoredRegistry);
      await chown(restoredRegistry, issuerUser.uid, issuerUser.gid);
      const c = await issue("C", 3, "c-1");
      assert.equal((await verify(c)).json.status, "active");
      await allowRevocation("C");
      const revoked = await issuerCall("POST", path(ids.C, "revoke"), {
        body: { reason: "issued_in_error" },
        key: "revoke-C",
      });
      assert.equal(revoked.status, 200, revoked.text);
      const fixed = contribution(120);
      registry.corrections.push({
        credentialId: ids.A,
        sourceVersion: "a-1-fixed",
        principals: ["operator-principal"],
      });
      registry.contributionApprovals.push({
        subject: subject(1),
        sourceVersion: "a-1-fixed",
        contributionSha256: contributionDigest(fixed),
        principals: ["operator-principal"],
      });
      await saveRegistry();
      const corrected = await issuerCall("POST", path(ids.A, "correct"), {
        body: { sourceVersion: "a-1-fixed", contribution: fixed },
        key: "correct-A",
      });
      assert.equal(corrected.status, 201, corrected.text);
      const replacement = await issuerCall(
        "GET",
        path(corrected.json.credentialId),
      );
      assert.equal(replacement.status, 200);
      const results = {
        C: (await verify(c)).json.status,
        A: (await verify(JSON.parse(exported.A))).json.status,
        replacement: (await verify(replacement.json)).json.status,
        B: (await verify(JSON.parse(exported.B))).json.status,
      };
      assert.deepEqual(results, {
        C: "revoked",
        A: "revoked",
        replacement: "active",
        B: "revoked",
      });
      const backupAfter = await runIssuerCommand(
        "operator-checkpoint-restored",
        ["checkpoint", "--config", restoredConfigPath, "--tenant", "tenant-a"],
      );
      scenario("10-lifecycle-after-restore", {
        verifier: results,
        replacementId: corrected.json.credentialId,
        checkpoint: backupAfter.events[0],
      });
    });

    it("11 issuer and verifier stay isolated", async () => {
      const probes = {};
      for (const [name, file] of [
        ["issuerSigningKey", join(issuerDir, "tenant-a/signing-key.json")],
        ["restoredSigningKey", join(restoredDir, "tenant-a/signing-key.json")],
        ["issuerDatabase", join(issuerDir, "tenant-a/issuer.sqlite")],
        ["idempotency", join(restoredDir, "idempotency.sqlite")],
        ["issuerTlsKey", join(issuerDir, "tls-key.pem")],
        ["backupManifest", join(backupDir, "issuer-1", "manifest.json")],
      ])
        probes[name] = await readAsVerifier(file);
      for (const [name, code] of Object.entries(probes))
        assert.equal(code, "EACCES", name);
      const verifierConfigText = await readFile(verifierConfigPath, "utf8");
      for (const dir of [issuerDir, restoredDir, backupDir])
        assert.ok(!verifierConfigText.includes(dir), dir);
      assert.equal(verifier.record.uid, verifierUser.uid);
      assert.equal(issuer.record.uid, issuerUser.uid);
      scenario("11-isolation", {
        verifierUid: verifierUser.uid,
        issuerUid: issuerUser.uid,
        verifierReads: probes,
        verifierConfigReferencesIssuerStorage: false,
      });
    });

    it("12 no secrets in process output or error responses", async () => {
      const signingKey = JSON.parse(
        await readFile(join(issuerDir, "tenant-a/signing-key.json"), "utf8"),
      );
      const tlsKey = await readFile(join(issuerDir, "tls-key.pem"), "utf8");
      const secrets = [
        signingKey.secretKeyMultibase,
        tlsKey.split("\n")[1],
        ...Object.values(tokens),
      ];
      const output = evidence.processes
        .map((p) => `${p.stdout}\n${p.stderr}`)
        .join("\n");
      for (const secret of secrets) assert.ok(!output.includes(secret));
      for (let n = 1; n <= 3; n += 1) assert.ok(!output.includes(subject(n)));
      assert.ok(!/\n\s+at\s/.test(output), "no stack traces");
      scenario("12-no-secrets", {
        processesScanned: evidence.processes.length,
      });
    });
  },
);
