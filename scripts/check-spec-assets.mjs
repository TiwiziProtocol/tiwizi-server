// Checks that the copies of frozen specification artifacts bundled in this repository's packages are
// byte-identical to TiwiziProtocol/tiwizi-spec at the pinned commit (spec-assets.json).
//   node scripts/check-spec-assets.mjs [--against <tiwizi-spec checkout at the pinned commit>]
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const pin = JSON.parse(readFileSync(join(root, "spec-assets.json"), "utf8"));
const sha256 = (p) =>
  createHash("sha256").update(readFileSync(p)).digest("hex");
const i = process.argv.indexOf("--against");
const against = i > 0 ? process.argv[i + 1] : undefined;
let bad = 0;
for (const [specFile, { sha256: expected, copies }] of Object.entries(
  pin.files,
)) {
  if (against && sha256(join(against, specFile)) !== expected) {
    console.error(`upstream ${specFile} differs from the pinned digest`);
    bad++;
  }
  for (const copy of copies)
    if (sha256(join(root, copy)) !== expected) {
      console.error(
        `${copy} is not byte-identical to ${pin.repository}@${pin.commit.slice(0, 12)}:${specFile}`,
      );
      bad++;
    }
}
if (bad) process.exit(1);
console.log(
  `spec assets OK: bundled copies match ${pin.repository}@${pin.commit.slice(0, 12)}`,
);
