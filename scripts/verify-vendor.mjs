// Verifies vendored artifacts from other Tiwizi repositories BEFORE they are installed or used.
//   node scripts/verify-vendor.mjs
// Each vendor/<repository>/PROVENANCE.json names the source repository and commit and the SHA-256 and
// npm integrity of every artifact. npm does not record integrity for local `file:` tarballs, so this
// check is what pins their bytes: CI runs it before `npm ci`. The coordinated release manifest pins the
// same source commits, and the cross-repository validation rebuilds each artifact at its commit and
// compares content digests (see tiwizi-conformance/integration).
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const vendor = join(root, "vendor");
let failures = 0;
let checked = 0;
for (const repo of existsSync(vendor) ? readdirSync(vendor).sort() : []) {
  const dir = join(vendor, repo);
  const provenancePath = join(dir, "PROVENANCE.json");
  if (!existsSync(provenancePath)) continue;
  const provenance = JSON.parse(readFileSync(provenancePath, "utf8"));
  if (!/^[0-9a-f]{40}$/.test(provenance.source?.commit ?? ""))
    throw new Error(`${repo}: PROVENANCE.json has no 40-hex source commit`);
  if (provenance.source.modified)
    throw new Error(`${repo}: artifacts were built from a modified tree`);
  const listed = new Set(provenance.artifacts.map((a) => a.file));
  for (const file of readdirSync(dir))
    if (file !== "PROVENANCE.json" && !listed.has(file)) {
      console.error(
        `${repo}/${file}: present but not listed in PROVENANCE.json`,
      );
      failures++;
    }
  for (const a of provenance.artifacts) {
    const bytes = readFileSync(join(dir, a.file));
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    const integrity = `sha512-${createHash("sha512").update(bytes).digest("base64")}`;
    if (sha256 !== a.sha256 || integrity !== a.integrity) {
      console.error(`${repo}/${a.file}: digest mismatch`);
      failures++;
    }
    checked++;
  }
  console.log(
    `${repo}: ${provenance.artifacts.length} artifact(s) from ${provenance.source.repository}@${provenance.source.commit.slice(0, 12)}`,
  );
}
if (failures) process.exit(1);
console.log(
  `verify-vendor: ${checked} artifact(s) match their PROVENANCE.json`,
);
