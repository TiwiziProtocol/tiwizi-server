#!/usr/bin/env bash
set -euo pipefail
# Isolated API consumer: the API package packed from this repository plus the verified SDK tarballs
# vendored from tiwizi-sdk-js, installed from the committed lockfile in a temporary directory (no
# workspace links), then the runtime import and OpenAPI test. Moved from the monorepo's
# scripts/consumer-test.sh, which ran this test after the SDK consumer tests.
for f in consumer/api-consumer.test.mjs consumer/package.json consumer/package-lock.json; do
  [ -f "$f" ] || { echo "ERROR: $f missing" >&2; exit 1; }
done
node scripts/verify-vendor.mjs >/dev/null
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
echo "Packing to $DIR"
cp vendor/tiwizi-sdk-js/volunteer-protocol-*.tgz "$DIR/"
npm pack --workspace=@volunteer-protocol/api --pack-destination="$DIR" >/dev/null
mkdir -p "$DIR/consumer"
cp consumer/api-consumer.test.mjs "$DIR/consumer/"
cat > "$DIR/consumer/package.json" <<JSON
{
  "name": "@volunteer-protocol/consumer-test",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "dependencies": {
    "@volunteer-protocol/core": "file:../volunteer-protocol-core-0.1.0.tgz",
    "@volunteer-protocol/issuer": "file:../volunteer-protocol-issuer-0.1.0.tgz",
    "@volunteer-protocol/verifier": "file:../volunteer-protocol-verifier-0.1.0.tgz",
    "@volunteer-protocol/sdk": "file:../volunteer-protocol-sdk-0.1.0.tgz",
    "@volunteer-protocol/api": "file:../volunteer-protocol-api-0.1.0.tgz",
    "@digitalbazaar/ed25519-multikey": "1.3.1",
    "@digitalbazaar/vc": "7.3.0",
    "@digitalbazaar/data-integrity": "2.5.0",
    "@digitalbazaar/eddsa-rdfc-2022-cryptosuite": "1.3.0",
    "@digitalbazaar/vc-bitstring-status-list": "2.0.1"
  },
  "devDependencies": {
    "@types/node": "22.20.5",
    "typescript": "5.9.3"
  }
}
JSON
cd "$DIR/consumer"
cp "$OLDPWD/consumer/package-lock.json" ./package-lock.json
npm ci --ignore-scripts
if ! cmp -s "$OLDPWD/consumer/package-lock.json" ./package-lock.json; then
  echo "ERROR: lockfile was rewritten during install — not deterministic" >&2
  exit 1
fi
echo "Running isolated API runtime import and OpenAPI test"
node --test api-consumer.test.mjs
