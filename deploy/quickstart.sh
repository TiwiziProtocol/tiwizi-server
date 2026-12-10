#!/usr/bin/env bash
# Tiwizi reference server v0.1 — reproducible synthetic quickstart.
#
# Runs every operator step with real commands against real containers:
#   1 provision an issuer        2 configure trusted approvals   3 start the issuer
#   4 start an independent verifier                                5 issue a credential
#   6 retrieve it                7 verify it over HTTPS          8 correct one, revoke another
#   9 verify the updated status 10 back up the issuer and restore it into separate volumes,
#                                   then run the lifecycle again on the restored issuer
#
# Requirements: Docker Engine with Compose v2. Synthetic data only.
# Usage: deploy/quickstart.sh            (removes containers and volumes at the end)
#        KEEP=1 deploy/quickstart.sh     (leaves the deployment running for inspection)
set -euo pipefail
cd "$(dirname "$0")"
PROJECT="${TIWIZI_PROJECT:-tiwizi-quickstart}"
compose() { docker compose -f compose.yaml -p "$PROJECT" "$@"; }
step() { printf '\n=== %s ===\n' "$*"; }
id_from() { sed -n 's/.*"credentialId": "\(urn:uuid:[0-9a-f-]*\)".*/\1/p' | head -n 1; }
field() { sed -n "s/.*\"$1\": *\"\\([^\"]*\\)\".*/\\1/p" | head -n 1; }
expect() { # expect <description> <pattern> <text>
  if ! grep -q -- "$2" <<<"$3"; then
    echo "QUICKSTART_FAILED: $1 (expected $2)" >&2
    echo "$3" >&2
    exit 1
  fi
  echo "ok: $1"
}
cleanup() {
  if [ "${KEEP:-0}" != "1" ]; then
    compose --profile setup --profile tools --profile dr --profile web down -v --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

SUBJECT=urn:uuid:7d2f8a3c-4b1e-4c6a-9f0d-3e5b2a1c8d47
REGISTRY=/etc/tiwizi-registry/authorization-a.json
OPERATOR=quickstart-operator
STATUS_LIST=https://issuer.tiwizi.test/status/a
WORK=/var/lib/tiwizi-client

step "0. Build the reference image (pinned base image, npm ci from lockfile)"
compose build issuer

step "1. Provision the issuer (synthetic CA/TLS/tokens/config, then explicit issuer provisioning)"
compose run --rm synthetic-init
out=$(compose run --rm issuer-provision)
echo "$out"
expect "issuer provisioned" '"event":"PROVISIONED"' "$out"

step "2. Configure trusted approvals (operator registry, not request fields)"
compose run --rm registry-admin approve-contribution "$REGISTRY" "$SUBJECT" qs-1 /examples/contribution-1.json "$OPERATOR"
compose run --rm registry-admin approve-contribution "$REGISTRY" "$SUBJECT" qs-2 /examples/contribution-2.json "$OPERATOR"

step "3. Start the issuer"
compose up -d --wait issuer
compose ps issuer

step "4. Onboard and start the independent verifier (no issuer volumes mounted)"
out=$(compose run --rm verifier-onboard)
echo "$out"
expect "issuer key trusted by verifier" '"event":"ISSUER_TRUSTED"' "$out"
compose up -d --wait verifier
compose ps verifier

step "5. Issue a credential"
out=$(compose run --rm client issue qs-1 /examples/contribution-1.json --key qs-issue-1)
echo "$out"
expect "credential issued" '"httpStatus": 201' "$out"
ORIGINAL=$(id_from <<<"$out")

step "6. Retrieve it"
out=$(compose run --rm client retrieve "$ORIGINAL" --out "$WORK/original.json")
expect "credential retrieved" '"httpStatus": 200' "$out"
expect "credential has an eddsa-rdfc-2022 proof" '"cryptosuite": "eddsa-rdfc-2022"' "$out"

step "7. Verify it over HTTPS with the independent verifier"
out=$(compose run --rm client verify "$WORK/original.json")
echo "$out"
expect "proof valid" '"proof": "valid"' "$out"
expect "status active" '"status": "active"' "$out"

step "8. Correct it, and issue and revoke a second credential"
compose run --rm registry-admin allow-correction "$REGISTRY" "$ORIGINAL" qs-1-fixed "$OPERATOR"
compose run --rm registry-admin approve-contribution "$REGISTRY" "$SUBJECT" qs-1-fixed /examples/contribution-1-corrected.json "$OPERATOR"
out=$(compose run --rm client correct "$ORIGINAL" qs-1-fixed /examples/contribution-1-corrected.json --key qs-correct-1)
echo "$out"
expect "correction completed" '"httpStatus": 201' "$out"
expect "original revoked by correction" '"originalState": "revoked"' "$out"
REPLACEMENT=$(id_from <<<"$out")
out=$(compose run --rm client issue qs-2 /examples/contribution-2.json --key qs-issue-2)
expect "second credential issued" '"httpStatus": 201' "$out"
SECOND=$(id_from <<<"$out")
compose run --rm client retrieve "$SECOND" --out "$WORK/second.json" >/dev/null
compose run --rm registry-admin allow-revocation "$REGISTRY" "$SECOND" issued_in_error "$OPERATOR"
out=$(compose run --rm client revoke "$SECOND" issued_in_error --key qs-revoke-2)
echo "$out"
expect "revocation completed" '"state": "revoked"' "$out"

step "9. Verify the updated status over HTTPS"
out=$(compose run --rm client verify "$WORK/original.json")
expect "corrected original is revoked" '"status": "revoked"' "$out"
out=$(compose run --rm client retrieve "$REPLACEMENT" --out "$WORK/replacement.json")
expect "replacement retrieved" '"httpStatus": 200' "$out"
out=$(compose run --rm client verify "$WORK/replacement.json")
expect "replacement is active" '"status": "active"' "$out"
out=$(compose run --rm client verify "$WORK/second.json")
expect "revoked credential is revoked" '"status": "revoked"' "$out"
compose run --rm client status "$STATUS_LIST" 0 1 2

if [ "${WEB:-0}" = "1" ]; then
  step "9b. Optional: web verifier over the independent verifier (WEB=1; adds checks, changes none)"
  compose --profile web up -d --build --wait web-verifier
  expect "web verifier is ready" '"status":"ready"' "$(curl -fsS http://127.0.0.1:3000/api/ready)"
  web_verify() { # web_verify <credential file in the client volume>
    local credential
    credential=$(compose run --rm --entrypoint cat client "$1")
    curl -sS -X POST http://127.0.0.1:3000/api/verify \
      -H 'content-type: application/json' -H 'origin: http://127.0.0.1:3000' \
      --data-binary "$(printf '{"credential":%s}' "$credential")"
  }
  out=$(web_verify "$WORK/replacement.json")
  expect "web verifier: replacement proof valid" '"proof":"valid"' "$out"
  expect "web verifier: replacement active" '"status":"active"' "$out"
  expect "web verifier: replacement issuer trusted" '"issuerTrust":"trusted"' "$out"
  out=$(web_verify "$WORK/original.json")
  expect "web verifier: corrected original revoked" '"status":"revoked"' "$out"
  out=$(web_verify "$WORK/second.json")
  expect "web verifier: revoked credential revoked" '"status":"revoked"' "$out"
  web_mounts=$(docker inspect "$(compose --profile web ps -q web-verifier)" --format '{{range .Mounts}}{{.Name}} {{end}}')
  case "$web_mounts" in
    *issuer*) echo "QUICKSTART_FAILED: web verifier mounts an issuer volume: $web_mounts" >&2; exit 1;;
  esac
  echo "ok: web verifier mounts no issuer volume ($web_mounts)"
  compose --profile web stop web-verifier
fi

step "10a. Back up the issuer (requires the writer lock: stop it first)"
compose stop issuer
out=$(compose run --rm issuer-admin backup --config /etc/tiwizi/config.json --out /var/backups/tiwizi/backup-1)
echo "$out"
expect "backup completed" '"event":"BACKUP_COMPLETED"' "$out"
MANIFEST_SHA256=$(field manifestSha256 <<<"$out")
[[ "$MANIFEST_SHA256" =~ ^[0-9a-f]{64}$ ]] || { echo "FAIL: backup manifest digest not found" >&2; exit 1; }
compose run --rm issuer-admin checkpoint --config /etc/tiwizi/config.json --tenant tenant-a
compose rm -sf issuer

step "10b. Restore into separate volumes and start the restored issuer"
out=$(compose run --rm issuer-restore restore --config /etc/tiwizi/config.json --from /var/backups/tiwizi/backup-1 --manifest-sha256 "$MANIFEST_SHA256")
echo "$out"
expect "restore completed" '"event":"RESTORED"' "$out"
compose up -d --wait issuer-dr
out=$(compose run --rm client retrieve "$REPLACEMENT" --out "$WORK/replacement-restored.json")
expect "replacement retrieved from restored issuer" '"httpStatus": 200' "$out"
compose run --rm --entrypoint cmp client "$WORK/replacement.json" "$WORK/replacement-restored.json"
echo "ok: restored credential is byte-for-byte identical (identifier and proof)"
out=$(compose run --rm client verify "$WORK/replacement-restored.json")
expect "restored replacement is active" '"status": "active"' "$out"
out=$(compose run --rm client verify "$WORK/original.json")
expect "restored issuer still reports the original as revoked" '"status": "revoked"' "$out"
out=$(compose run --rm client verify "$WORK/second.json")
expect "restored issuer still reports the second as revoked" '"status": "revoked"' "$out"

step "10c. Complete lifecycle on the restored issuer"
compose run --rm registry-admin-dr approve-contribution "$REGISTRY" "$SUBJECT" qs-3 /examples/contribution-2.json "$OPERATOR" >/dev/null
out=$(compose run --rm client issue qs-3 /examples/contribution-2.json --key qs-issue-3)
expect "issuance on restored issuer" '"httpStatus": 201' "$out"
THIRD=$(id_from <<<"$out")
compose run --rm registry-admin-dr allow-revocation "$REGISTRY" "$THIRD" issued_in_error "$OPERATOR" >/dev/null
out=$(compose run --rm client revoke "$THIRD" issued_in_error --key qs-revoke-3)
expect "revocation on restored issuer" '"state": "revoked"' "$out"
compose run --rm client status "$STATUS_LIST" 0 1 2 3 4

step "QUICKSTART_COMPLETED"
