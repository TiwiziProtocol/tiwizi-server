import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import {
  copyFile,
  lstat,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  rm,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const repositoryRoot = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../../..",
);
const fixtures = join(repositoryRoot, "packages/api/tests/fixtures");
const workspaces = [
  "@volunteer-protocol/core",
  "@volunteer-protocol/issuer",
  "@volunteer-protocol/verifier",
  "@volunteer-protocol/sdk",
  "@volunteer-protocol/api",
];

/** Every installed path must resolve inside the isolated installation (no repository links). */
async function assertSelfContained(root, directory, depth = 0) {
  if (depth > 6) return;
  for (const entry of await readdir(directory)) {
    const path = join(directory, entry);
    const info = await lstat(path);
    if (info.isSymbolicLink()) {
      const target = await realpath(path);
      assert.ok(
        target.startsWith(root + sep),
        `installed link escapes isolation: ${path}`,
      );
      assert.equal(
        target.startsWith(repositoryRoot + sep),
        false,
        `installed link points into repository: ${path}`,
      );
    } else if (
      info.isDirectory() &&
      (entry.startsWith("@") || depth === 0 || entry === "node_modules")
    ) {
      await assertSelfContained(root, path, depth + 1);
    }
  }
}

test("installed API package works from a deterministic isolated installation", async () => {
  const installDir = await realpath(
    await mkdtemp(join(tmpdir(), "api-installed-package-")),
  );
  try {
    // Multi-repository layout: the API package is packed from this repository; the SDK packages are
    // the verified tarballs vendored from tiwizi-sdk-js (checked against PROVENANCE.json by
    // scripts/verify-vendor.mjs before installation).
    execFileSync(
      "npm",
      [
        "pack",
        "--workspace=@volunteer-protocol/api",
        "--pack-destination",
        installDir,
      ],
      {
        cwd: repositoryRoot,
        stdio: "ignore",
      },
    );
    for (const workspace of workspaces.filter(
      (w) => w !== "@volunteer-protocol/api",
    )) {
      const file = `${workspace.slice(1).replace("/", "-")}-0.1.0.tgz`;
      await copyFile(
        join(repositoryRoot, "vendor/tiwizi-sdk-js", file),
        join(installDir, file),
      );
    }
    await copyFile(
      join(fixtures, "installed-package.json"),
      join(installDir, "package.json"),
    );
    await copyFile(
      join(fixtures, "installed-package-lock.json"),
      join(installDir, "package-lock.json"),
    );
    const lockBefore = await readFile(
      join(installDir, "package-lock.json"),
      "utf8",
    );
    // npm ci installs exactly the committed lockfile (third-party versions and integrity pinned);
    // workspace packages come only from the freshly packed tarballs.
    execFileSync(
      "npm",
      ["ci", "--ignore-scripts", "--no-audit", "--no-fund", "--prefer-offline"],
      {
        cwd: installDir,
        stdio: "pipe",
        env: { ...process.env, npm_config_workspaces: "false" },
      },
    );
    assert.equal(
      await readFile(join(installDir, "package-lock.json"), "utf8"),
      lockBefore,
      "lockfile was rewritten",
    );
    await assertSelfContained(installDir, join(installDir, "node_modules"));
    for (const workspace of workspaces) {
      const manifest = JSON.parse(
        await readFile(
          join(
            installDir,
            "node_modules",
            ...workspace.split("/"),
            "package.json",
          ),
          "utf8",
        ),
      );
      assert.equal(manifest.name, workspace);
      assert.equal(
        (
          await lstat(join(installDir, "node_modules", ...workspace.split("/")))
        ).isSymbolicLink(),
        false,
      );
    }

    const consumer = `
      import assert from "node:assert/strict";
      import { mkdtemp, readFile, rm } from "node:fs/promises";
      import { tmpdir } from "node:os";
      import { join } from "node:path";
      import { IssuerRuntime } from "@volunteer-protocol/api";
      const resolved = import.meta.resolve("@volunteer-protocol/api");
      assert.ok(resolved.startsWith(${JSON.stringify(`file://${installDir}/node_modules/`)}), resolved);
      const baseDir = await mkdtemp(join(tmpdir(), "api-installed-runtime-"));
      const runtime = new IssuerRuntime({
        tenantId: "installed-package-test",
        issuerId: "https://issuer.example/installed-package-test",
        statusListId: "https://issuer.example/installed-package-test/status",
        baseDir,
      });
      try {
        await runtime.provision("installed-package-test");
        assert.equal(runtime.isReady(), true);
        assert.ok(await runtime.getStatusDocument());
        runtime.close();
        assert.ok(await readFile(join(baseDir, "signing-key.json"), "utf8"));
      } finally {
        runtime.close();
        await rm(baseDir, { recursive: true, force: true });
      }
    `;
    execFileSync(process.execPath, ["--input-type=module", "-e", consumer], {
      cwd: installDir,
      stdio: "pipe",
    });

    // Verifier-only reference process from the installed bin: no issuer runtime, no idempotency store.
    const setup = `
      import { writeFile } from "node:fs/promises";
      import { rootCertificates } from "node:tls";
      import { createHash } from "node:crypto";
      import * as multikey from "@digitalbazaar/ed25519-multikey";
      import { createKeyHistory } from "@volunteer-protocol/sdk";
      const issuer = "https://issuer.example.test/issuer";
      const key = await multikey.generate({ controller: issuer });
      const pub = await key.export({ publicKey: true, includeContext: true });
      const history = createKeyHistory({ path: "history.sqlite", tenantId: "t1", issuer, authorize: () => true });
      await history.register("operator", "r1", pub);
      history.activate("operator", "a1", pub.id);
      history.close();
      await writeFile("ca.pem", rootCertificates[0]);
      await writeFile("verifier.json", JSON.stringify({
        version: 1, role: "verifier",
        apiKeys: [{ id: "k", sha256: createHash("sha256").update("installed-token").digest("hex"), tenantId: "t1", principalId: "p", permissions: ["credentials:verify"] }],
        verifier: { tenants: [{ tenantId: "t1", policyId: "installed", issuers: [{ issuer, historyPath: "history.sqlite", allowedUrls: [issuer] }], allowedOrigins: ["https://issuer.example.test"], trustedCertificateAuthoritiesPath: "ca.pem", rollbackDirectory: "rollback", maxStatusAgeMs: 60000 }] },
      }));
    `;
    execFileSync(process.execPath, ["--input-type=module", "-e", setup], {
      cwd: installDir,
      stdio: "pipe",
    });
    const child = spawn(
      process.execPath,
      [
        join(
          installDir,
          "node_modules/@volunteer-protocol/api/bin/tiwizi-api.js",
        ),
        "--config",
        "verifier.json",
      ],
      {
        cwd: installDir,
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    try {
      let output = "";
      child.stdout.on("data", (chunk) => (output += chunk));
      const deadline = Date.now() + 15_000;
      let port;
      while (!port && Date.now() < deadline) {
        const line = output.split("\n").find((l) => l.includes('"LISTENING"'));
        if (line) port = JSON.parse(line).port;
        else await new Promise((r) => setTimeout(r, 50));
      }
      assert.ok(port, "installed verifier-only process did not start");
      const ready = await fetch(`http://127.0.0.1:${port}/ready`);
      assert.equal(ready.status, 200);
      assert.equal((await ready.json()).role, "verifier");
    } finally {
      child.kill("SIGTERM");
      await new Promise((r) => child.once("close", r));
    }
  } finally {
    await rm(installDir, { recursive: true, force: true });
  }
});
