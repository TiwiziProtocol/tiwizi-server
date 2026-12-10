// TEST FIXTURE ONLY. Runs the real reference API process, but terminates it abruptly with
// SIGKILL at one named point inside the lifecycle dependencies (SQLite issuance store, status
// publisher, idempotency store). The crash point comes from this fixture's environment, set by
// the acceptance test when it launches the process; HTTP requests can never select or trigger it.
//
//   TIWIZI_CRASH_POINT=before_replacement_reservation | after_replacement_signing |
//                      before_publication | after_publication | before_http_completion
//   node api-lifecycle-crash.mjs --config <reference-config.json>
//
// The copy of this file lives next to the copied runtime packages so the wrapped classes are
// the exact module instances the API process loads.
import { writeSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const load = (path) => import(pathToFileURL(join(root, path)).href);
const point = process.env.TIWIZI_CRASH_POINT;
const points = [
  "before_replacement_reservation",
  "after_replacement_signing",
  "before_publication",
  "after_publication",
  "before_http_completion",
];
if (!points.includes(point)) {
  process.stderr.write('{"event":"CRASH_FIXTURE_INVALID_POINT"}\n');
  process.exit(2);
}

const die = () => {
  writeSync(1, `${JSON.stringify({ event: "CRASH_INJECTED", point })}\n`);
  process.kill(process.pid, "SIGKILL");
};

// Multi-repository layout: the issuer package is installed from the vendored tiwizi-sdk-js tarball, so
// the API process resolves it under node_modules (in the monorepo that path was a workspace link to
// packages/issuer). Loading the same real path keeps these the exact module instances the API uses.
const { SqliteIssuanceStore } = await load(
  "node_modules/@volunteer-protocol/issuer/dist/sqlite.js",
);
const { SqliteStatusPublisher } = await load(
  "node_modules/@volunteer-protocol/issuer/dist/publication-store.mjs",
);
const { SqliteIdempotencyStore } = await load(
  "packages/api/dist/idempotency-sqlite.js",
);

const wrap = (prototype, name, before, after) => {
  const original = prototype[name];
  prototype[name] = function (...args) {
    if (before?.(...args)) die();
    const result = original.apply(this, args);
    if (after && result && typeof result.then === "function") {
      return result.then((value) => {
        if (after(...args)) die();
        return value;
      });
    }
    if (after?.(...args)) die();
    return result;
  };
};

switch (point) {
  case "before_replacement_reservation":
    wrap(SqliteIssuanceStore.prototype, "reserveCorrection", () => true);
    break;
  case "after_replacement_signing":
    wrap(SqliteIssuanceStore.prototype, "storeSignedDraft", null, () => true);
    break;
  case "before_publication":
    wrap(SqliteStatusPublisher.prototype, "compareAndSwap", () => true);
    break;
  case "after_publication":
    wrap(SqliteStatusPublisher.prototype, "compareAndSwap", null, () => true);
    break;
  case "before_http_completion":
    wrap(
      SqliteIdempotencyStore.prototype,
      "complete",
      (scope) => scope.action === "revoke" || scope.action === "correct",
    );
    break;
}

await load("packages/api/bin/tiwizi-api.js");
