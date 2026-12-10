import assert from "node:assert/strict";
import { test } from "node:test";
import { once } from "node:events";
import { serve } from "@hono/node-server";
import { createFoundationApp } from "../dist/index.js";

test("foundation exposes liveness while readiness and unimplemented operations fail closed", async () => {
  const app = await createFoundationApp();
  const server = serve({ fetch: app.fetch, hostname: "127.0.0.1", port: 0 });
  await once(server, "listening");
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const health = await fetch(`${base}/health`);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { status: "alive" });
    const ready = await fetch(`${base}/ready`);
    assert.equal(ready.status, 503);
    assert.deepEqual(await ready.json(), {
      status: "not_ready",
      code: "RUNTIME_NOT_CONFIGURED",
    });
    const spec = await fetch(`${base}/openapi.json`);
    assert.equal(spec.status, 200);
    const document = await spec.json();
    assert.equal(document.openapi, "3.1.0");
    assert.deepEqual(Object.keys(document.paths).sort(), [
      "/health",
      "/openapi.json",
      "/ready",
    ]);
    const issue = await fetch(`${base}/v1/credentials/issue`, {
      method: "POST",
    });
    assert.equal(issue.status, 404);
    assert.deepEqual(await issue.json(), { error: { code: "NOT_FOUND" } });
  } finally {
    await new Promise((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  }
});
