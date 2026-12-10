// The shipped example configurations stay valid against the reference server's config schema,
// keep roles separated, and are refused while they still contain placeholder token digests.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { validateReferenceConfig } from "../dist/index.js";

const dir = new URL("../../../deploy/config/", import.meta.url);
const load = (name) => readFileSync(new URL(name, dir), "utf8");
const fill = (text) =>
  text.replace(/REPLACE_WITH_SHA256_HEX_OF_[A-Z_]+/g, (m) =>
    createHash("sha256").update(m).digest("hex"),
  );

for (const [name, role] of [
  ["issuer.example.json", "issuer"],
  ["verifier.example.json", "verifier"],
  ["combined.example.json", "combined"],
]) {
  test(`deploy config ${name} validates as ${role}`, () => {
    const raw = load(name);
    assert.throws(() => validateReferenceConfig(JSON.parse(raw)));
    const config = validateReferenceConfig(JSON.parse(fill(raw)));
    assert.equal(config.role, role);
    assert.equal(config.issuer !== undefined, role !== "verifier");
    assert.equal(config.verifier !== undefined, role !== "issuer");
    assert.ok(!/BEGIN|PRIVATE|secretKey/.test(raw));
  });
}
