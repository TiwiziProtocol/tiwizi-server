#!/usr/bin/env node
// Reference API process (synthetic engineering scope only; not production ready).
//   tiwizi-api --config <config.json>                                  start (issuer/verifier/combined)
//   tiwizi-api provision --config <config.json> --tenant <tenantId>    explicit issuer provisioning
//   tiwizi-api refresh-status --config <config.json> --tenant <id>     operator status-list refresh
//   tiwizi-api checkpoint --config <config.json> --tenant <id>         print latest publication checkpoint
//   tiwizi-api backup --config <config.json> --out <dir>               consistent backup
//   tiwizi-api restore --config <config.json> --from <dir> [--manifest-sha256 <hex>]
//                      [--external-checkpoint <file>]...               fail-closed restore
//   tiwizi-api trust-issuer --config <verifier.json> --tenant <id> --issuer <url> [--expect-key <multibase>]
//   tiwizi-api probe --config <config.json> [--path /ready]            health/readiness probe
import { readFile } from "node:fs/promises";

// Every file this process creates (SQLite sidecars, backups, locks) is owner-only.
process.umask(0o077);
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import {
  backupReference,
  exportReferenceCheckpoint,
  loadReferenceConfig,
  parseExternalCheckpoint,
  provisionReferenceIssuer,
  refreshReferenceStatusList,
  restoreReference,
  startReferenceServer,
  trustReferenceIssuer,
} from "../dist/index.js";

const args = process.argv.slice(2);
// Strict argument grammar: an explicit subcommand (or `start`, or a leading flag for start),
// then only that command's flags, each followed by a value. Anything else is a usage error, so
// a typo can never fall through to starting a long-running server or drop a security pin.
const grammar = {
  start: { "--config": 1 },
  provision: { "--config": 1, "--tenant": 1 },
  "refresh-status": { "--config": 1, "--tenant": 1 },
  checkpoint: { "--config": 1, "--tenant": 1 },
  backup: { "--config": 1, "--out": 1 },
  restore: {
    "--config": 1,
    "--from": 1,
    "--manifest-sha256": 1,
    "--external-checkpoint": Infinity,
  },
  "trust-issuer": {
    "--config": 1,
    "--tenant": 1,
    "--issuer": 1,
    "--expect-key": 1,
  },
  probe: { "--config": 1, "--path": 1 },
};
const usage = () => {
  process.stderr.write(
    "usage: tiwizi-api [start|provision|refresh-status|checkpoint|backup|restore|trust-issuer|probe] --config <config.json> ...\n",
  );
  process.exit(2);
};
let command = "start";
let rest = args;
if (args[0] !== undefined && !args[0].startsWith("--")) {
  if (!Object.hasOwn(grammar, args[0])) usage();
  command = args[0];
  rest = args.slice(1);
}
const parsed = new Map();
for (let index = 0; index < rest.length; index += 2) {
  const flag = rest[index];
  const value = rest[index + 1];
  const limit = grammar[command][flag];
  if (!limit || value === undefined || value === "" || value.startsWith("--"))
    usage();
  const values = parsed.get(flag) ?? [];
  if (values.length >= limit) usage();
  parsed.set(flag, [...values, value]);
}
const option = (name) => parsed.get(name)?.[0];
const options = (name) => parsed.get(name) ?? [];
const configPath = option("--config");
const emit = (value) => process.stdout.write(`${JSON.stringify(value)}\n`);
const failure = (event, error) => {
  // Only a fixed error code is printed: configuration contents and secrets are never echoed.
  const code =
    error instanceof Error ? error.message.split(":")[0] : "STARTUP_FAILED";
  process.stderr.write(`${JSON.stringify({ event, code })}\n`);
  process.exit(1);
};
const required = (name) => option(name) ?? usage();

if (!configPath) usage();

async function run(event, action) {
  try {
    const result = await action(await loadReferenceConfig(configPath));
    if (result !== undefined) emit({ event, ...result });
    process.exit(0);
  } catch (error) {
    failure(`${event}_FAILED`, error);
  }
}

if (command === "provision") {
  const tenantId = required("--tenant");
  await run("PROVISIONED", (config) =>
    provisionReferenceIssuer(config, tenantId),
  );
}
if (command === "refresh-status") {
  const tenantId = required("--tenant");
  await run("STATUS_REFRESHED", async (config) => ({
    tenantId,
    ...(await refreshReferenceStatusList(config, tenantId)),
  }));
}
if (command === "checkpoint") {
  const tenantId = required("--tenant");
  await run("CHECKPOINT", async (config) =>
    exportReferenceCheckpoint(config, tenantId),
  );
}
if (command === "backup") {
  const out = required("--out");
  await run("BACKUP_COMPLETED", async (config) => {
    const result = await backupReference(config, out);
    return {
      directory: result.directory,
      manifestSha256: result.manifestSha256,
      issuerTenants: (result.manifest.issuer?.tenants ?? []).map((t) => ({
        tenantId: t.tenantId,
        credentials: t.credentials,
        checkpoint: t.checkpoint,
      })),
      verifierTenants: (result.manifest.verifier?.tenants ?? []).map((t) => ({
        tenantId: t.tenantId,
        rollbackStore: t.rollback !== null,
      })),
    };
  });
}
if (command === "restore") {
  const from = required("--from");
  const manifestSha256 = option("--manifest-sha256");
  if (manifestSha256 !== undefined && !/^[a-f0-9]{64}$/.test(manifestSha256))
    usage();
  await run("RESTORED", async (config) => {
    const externalCheckpoints = [];
    for (const file of options("--external-checkpoint")) {
      let parsed;
      try {
        parsed = JSON.parse(await readFile(file, "utf8"));
      } catch {
        throw new Error("EXTERNAL_CHECKPOINT_INVALID");
      }
      externalCheckpoints.push(parseExternalCheckpoint(parsed));
    }
    return restoreReference(config, from, {
      ...(manifestSha256 ? { manifestSha256 } : {}),
      externalCheckpoints,
    });
  });
}
if (command === "trust-issuer") {
  const tenantId = required("--tenant");
  const issuer = required("--issuer");
  const expected = option("--expect-key");
  await run("ISSUER_TRUSTED", (config) =>
    trustReferenceIssuer(config, tenantId, issuer, {
      ...(expected ? { expectedPublicKeyMultibase: expected } : {}),
    }),
  );
}
if (command === "probe") {
  // Liveness/readiness probe for container health checks. It connects only to the local listener
  // and sends no credentials; TLS certificate names are not checked on this loopback probe.
  const path = option("--path") ?? "/ready";
  if (path !== "/ready" && path !== "/health") usage();
  let config;
  try {
    config = await loadReferenceConfig(configPath);
  } catch (error) {
    failure("PROBE_FAILED", error);
  }
  const host =
    !config.listen?.host || config.listen.host === "0.0.0.0"
      ? "127.0.0.1"
      : config.listen.host;
  const port = config.listen?.port;
  if (!port) failure("PROBE_FAILED", new Error("PROBE_PORT_NOT_CONFIGURED"));
  const tls = Boolean(config.listen?.tls);
  const send = tls ? httpsRequest : httpRequest;
  const status = await new Promise((resolveStatus) => {
    const req = send(
      {
        host,
        port,
        path,
        method: "GET",
        timeout: 3000,
        ...(tls ? { rejectUnauthorized: false } : {}),
      },
      (res) => {
        res.resume();
        resolveStatus(res.statusCode ?? 0);
      },
    );
    req.on("timeout", () => req.destroy());
    req.on("error", () => resolveStatus(0));
    req.end();
  });
  emit({ event: "PROBE", path, status });
  process.exit(status === 200 ? 0 : 1);
}

// Signal handlers are installed before startup so a signal can never hit the default disposition.
let server;
let stopping = false;
const stop = async (signal) => {
  if (stopping) return;
  stopping = true;
  emit({ event: "STOPPING", signal, pid: process.pid });
  if (!server) return; // startup completes first, then stops (see below)
  try {
    await server.close();
  } catch (error) {
    failure("SHUTDOWN_FAILED", error);
  }
  emit({ event: "STOPPED", pid: process.pid });
  process.exit(0);
};
process.on("SIGTERM", () => stop("SIGTERM"));
process.on("SIGINT", () => stop("SIGINT"));
try {
  server = await startReferenceServer(await loadReferenceConfig(configPath));
} catch (error) {
  failure("STARTUP_FAILED", error);
}
emit({ event: "PUBLICATION_CHECKPOINTS", tenants: server.checkpoints });
emit({ event: "LIFECYCLE_RECOVERY", ...server.recovery });
if (stopping) {
  try {
    await server.close();
  } catch (error) {
    failure("SHUTDOWN_FAILED", error);
  }
  emit({ event: "STOPPED", pid: process.pid });
  process.exit(0);
}
emit({
  event: "LISTENING",
  role: server.role,
  protocol: server.protocol,
  port: server.port,
  pid: process.pid,
});
