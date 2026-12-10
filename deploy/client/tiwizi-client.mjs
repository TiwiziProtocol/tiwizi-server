#!/usr/bin/env node
// Synthetic quickstart client for the Tiwizi reference server (not a product client).
// It talks to the issuer and verifier HTTP APIs over HTTPS with the synthetic CA and edits the
// operator-managed authorization registry. Tokens are read from files and never printed.
//
//   tiwizi-client issue <sourceVersion> <contribution.json> [--key k]
//   tiwizi-client retrieve <credentialId> [--out file]
//   tiwizi-client verify <credential.json>
//   tiwizi-client revoke <credentialId> <reason> [--key k]
//   tiwizi-client correct <credentialId> <sourceVersion> <contribution.json> [--key k]
//   tiwizi-client status <statusListUrl> <index>...
//   tiwizi-client approve-contribution <registry> <subject> <sourceVersion> <contribution.json> <principal>
//   tiwizi-client allow-revocation <registry> <credentialId> <reason> <principal>
//   tiwizi-client allow-correction <registry> <credentialId> <sourceVersion> <principal>
//
// Environment: TIWIZI_CA (CA bundle path), TIWIZI_ISSUER_API, TIWIZI_VERIFIER_API,
// TIWIZI_ISSUER_TOKEN_FILE, TIWIZI_VERIFIER_TOKEN_FILE, TIWIZI_SUBJECT.
import { randomUUID } from "node:crypto";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { request } from "node:https";
import { contributionDigest } from "/app/packages/api/dist/trusted-authorization.js";
import { decodeList } from "@digitalbazaar/vc-bitstring-status-list";

const [command, ...rest] = process.argv.slice(2);
const flag = (name) => {
  const index = rest.indexOf(name);
  if (index < 0) return undefined;
  const value = rest[index + 1];
  rest.splice(index, 2);
  return value;
};
const env = (name) => {
  const value = process.env[name];
  if (!value) die(`missing ${name}`);
  return value;
};
function die(message) {
  process.stderr.write(`${message}\n`);
  process.exit(2);
}
const readJson = (file) => JSON.parse(readFileSync(file, "utf8"));
const token = (name) => readFileSync(env(name), "utf8").trim();

function call(base, method, path, { body, bearer, key } = {}) {
  const url = new URL(path, base);
  const payload = body === undefined ? undefined : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = request(
      url,
      {
        method,
        ca: readFileSync(env("TIWIZI_CA")),
        headers: {
          accept: "application/json",
          ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
          ...(payload ? { "content-type": "application/json" } : {}),
          ...(key ? { "idempotency-key": key } : {}),
        },
        timeout: 30_000,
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
          resolve({ status: res.statusCode, json, text });
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error("TIMEOUT")));
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function print(response) {
  process.stdout.write(
    `${JSON.stringify({ httpStatus: response.status, body: response.json ?? response.text }, null, 2)}\n`,
  );
  process.exit(response.status >= 200 && response.status < 300 ? 0 : 1);
}

function editRegistry(file, edit) {
  const registry = readJson(file);
  edit(registry);
  // Atomic replacement; the issuer re-reads the registry on every decision.
  const temporary = `${file}.${process.pid}.tmp`;
  writeFileSync(temporary, `${JSON.stringify(registry, null, 2)}\n`, {
    mode: 0o600,
  });
  renameSync(temporary, file);
  process.stdout.write(`${JSON.stringify({ updated: file })}\n`);
}

const issuerApi = () => env("TIWIZI_ISSUER_API");
const issuerToken = () => token("TIWIZI_ISSUER_TOKEN_FILE");

switch (command) {
  case "issue": {
    const key = flag("--key") ?? `issue-${randomUUID()}`;
    const [sourceVersion, file] = rest;
    if (!file) die("issue <sourceVersion> <contribution.json>");
    print(
      await call(issuerApi(), "POST", "/v1/credentials/issue", {
        bearer: issuerToken(),
        key,
        body: {
          subject: env("TIWIZI_SUBJECT"),
          sourceVersion,
          contribution: readJson(file),
        },
      }),
    );
    break;
  }
  case "retrieve": {
    const out = flag("--out");
    const [id] = rest;
    if (!id) die("retrieve <credentialId>");
    const response = await call(
      issuerApi(),
      "GET",
      `/v1/credentials/${encodeURIComponent(id)}`,
      { bearer: issuerToken() },
    );
    if (out && response.status === 200)
      writeFileSync(out, `${response.text}\n`, { mode: 0o600 });
    print(response);
    break;
  }
  case "verify": {
    const [file] = rest;
    if (!file) die("verify <credential.json>");
    print(
      await call(env("TIWIZI_VERIFIER_API"), "POST", "/v1/credentials/verify", {
        bearer: token("TIWIZI_VERIFIER_TOKEN_FILE"),
        body: { credential: readJson(file) },
      }),
    );
    break;
  }
  case "revoke": {
    const key = flag("--key") ?? `revoke-${randomUUID()}`;
    const [id, reason] = rest;
    if (!reason) die("revoke <credentialId> <reason>");
    print(
      await call(
        issuerApi(),
        "POST",
        `/v1/credentials/${encodeURIComponent(id)}/revoke`,
        { bearer: issuerToken(), key, body: { reason } },
      ),
    );
    break;
  }
  case "correct": {
    const key = flag("--key") ?? `correct-${randomUUID()}`;
    const [id, sourceVersion, file] = rest;
    if (!file)
      die("correct <credentialId> <sourceVersion> <contribution.json>");
    print(
      await call(
        issuerApi(),
        "POST",
        `/v1/credentials/${encodeURIComponent(id)}/correct`,
        {
          bearer: issuerToken(),
          key,
          body: { sourceVersion, contribution: readJson(file) },
        },
      ),
    );
    break;
  }
  case "status": {
    const [url, ...indices] = rest;
    if (!url) die("status <statusListUrl> <index>...");
    const response = await call(url, "GET", new URL(url).pathname);
    if (response.status !== 200) print(response);
    const list = await decodeList({
      encodedList: response.json.credentialSubject.encodedList,
    });
    process.stdout.write(
      `${JSON.stringify(
        {
          statusList: url,
          validFrom: response.json.validFrom,
          validUntil: response.json.validUntil,
          bits: Object.fromEntries(
            indices.map((i) => [
              i,
              list.getStatus(Number(i)) ? "revoked" : "unset",
            ]),
          ),
        },
        null,
        2,
      )}\n`,
    );
    break;
  }
  case "approve-contribution": {
    const [file, subject, sourceVersion, contribution, principal] = rest;
    if (!principal)
      die(
        "approve-contribution <registry> <subject> <sourceVersion> <contribution.json> <principal>",
      );
    editRegistry(file, (registry) =>
      registry.contributionApprovals.push({
        subject,
        sourceVersion,
        contributionSha256: contributionDigest(readJson(contribution)),
        principals: [principal],
      }),
    );
    break;
  }
  case "allow-revocation": {
    const [file, credentialId, reason, principal] = rest;
    if (!principal)
      die("allow-revocation <registry> <credentialId> <reason> <principal>");
    editRegistry(file, (registry) =>
      registry.revocations.push({
        credentialId,
        reasons: [reason],
        principals: [principal],
      }),
    );
    break;
  }
  case "allow-correction": {
    const [file, credentialId, sourceVersion, principal] = rest;
    if (!principal)
      die(
        "allow-correction <registry> <credentialId> <sourceVersion> <principal>",
      );
    editRegistry(file, (registry) =>
      registry.corrections.push({
        credentialId,
        sourceVersion,
        principals: [principal],
      }),
    );
    break;
  }
  default:
    die(
      "usage: tiwizi-client issue|retrieve|verify|revoke|correct|status|approve-contribution|allow-revocation|allow-correction ...",
    );
}
