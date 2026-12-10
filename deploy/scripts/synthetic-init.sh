#!/bin/sh
# One-shot synthetic setup for the reference deployment (run by the `synthetic-init` service).
# Generates, inside private Docker volumes only:
#   - a throwaway synthetic CA (its private key never leaves this container and is discarded),
#   - TLS certificates for issuer.tiwizi.test and verifier.tiwizi.test,
#   - random API tokens (only their SHA-256 hashes go into server configuration),
#   - issuer and verifier configurations and an empty trusted-authorization registry.
# Synthetic data only. Refuses to overwrite an existing setup.
set -eu
umask 077
RUNTIME_UID=10001
RUNTIME_GID=10001
ISSUER_HOST=issuer.tiwizi.test
VERIFIER_HOST=verifier.tiwizi.test
ISSUER_ID="https://${ISSUER_HOST}/issuers/a"
STATUS_ID="https://${ISSUER_HOST}/status/a"

for dir in /out/issuer-config /out/issuer-registry /out/verifier-config /out/client; do
  [ -d "$dir" ] || { echo "missing volume $dir" >&2; exit 1; }
done
if [ -e /out/issuer-config/config.json ] || [ -e /out/verifier-config/config.json ]; then
  echo '{"event":"SYNTHETIC_INIT_SKIPPED","reason":"already initialized"}'
  exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
openssl req -x509 -newkey rsa:3072 -nodes -keyout ca-key.pem -out ca.pem -days 30 \
  -subj '/CN=Tiwizi Synthetic Reference CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
issue_cert() {
  name=$1 host=$2
  openssl req -new -newkey rsa:3072 -nodes -keyout "$name-key.pem" -out "$name.csr" -subj "/CN=$host" >/dev/null 2>&1
  printf 'subjectAltName=DNS:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' "$host" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
    -out "$name-cert.pem" -days 30 -extfile "$name.ext" >/dev/null 2>&1
}
issue_cert issuer "$ISSUER_HOST"
issue_cert verifier "$VERIFIER_HOST"
openssl rand -hex 32 > issuer-token
openssl rand -hex 32 > verifier-token
hash() { printf '%s' "$(cat "$1")" | sha256sum | cut -d' ' -f1; }
ISSUER_HASH=$(hash issuer-token)
VERIFIER_HASH=$(hash verifier-token)

cat > /out/issuer-config/config.json <<JSON
{
  "version": 1,
  "role": "issuer",
  "listen": {
    "host": "0.0.0.0",
    "port": 443,
    "tls": { "certificatePath": "/etc/tiwizi/tls-cert.pem", "keyPath": "/etc/tiwizi/tls-key.pem" }
  },
  "requestTimeoutMs": 20000,
  "apiKeys": [
    {
      "id": "quickstart-operator",
      "sha256": "${ISSUER_HASH}",
      "tenantId": "tenant-a",
      "principalId": "quickstart-operator",
      "permissions": ["credentials:issue", "credentials:read", "credentials:revoke", "credentials:correct"],
      "allowedIssuers": ["${ISSUER_ID}"]
    }
  ],
  "issuer": {
    "idempotencyPath": "/var/lib/tiwizi/idempotency.sqlite",
    "publicResources": true,
    "tenants": [
      {
        "tenantId": "tenant-a",
        "issuerId": "${ISSUER_ID}",
        "statusListId": "${STATUS_ID}",
        "baseDir": "/var/lib/tiwizi/tenant-a",
        "authorizationPath": "/etc/tiwizi-registry/authorization-a.json"
      }
    ]
  }
}
JSON
cp issuer-cert.pem /out/issuer-config/tls-cert.pem
cp issuer-key.pem /out/issuer-config/tls-key.pem
cat > /out/issuer-registry/authorization-a.json <<JSON
{
  "version": 1,
  "tenantId": "tenant-a",
  "issuerId": "${ISSUER_ID}",
  "contributionApprovals": [],
  "revocations": [],
  "corrections": []
}
JSON

cat > /out/verifier-config/config.json <<JSON
{
  "version": 1,
  "role": "verifier",
  "listen": {
    "host": "0.0.0.0",
    "port": 8443,
    "tls": { "certificatePath": "/etc/tiwizi/tls-cert.pem", "keyPath": "/etc/tiwizi/tls-key.pem" }
  },
  "requestTimeoutMs": 15000,
  "apiKeys": [
    {
      "id": "quickstart-verifier",
      "sha256": "${VERIFIER_HASH}",
      "tenantId": "verifier-a",
      "principalId": "quickstart-verifier",
      "permissions": ["credentials:verify"]
    }
  ],
  "verifier": {
    "tenants": [
      {
        "tenantId": "verifier-a",
        "policyId": "quickstart",
        "issuers": [
          {
            "issuer": "${ISSUER_ID}",
            "historyPath": "/var/lib/tiwizi/trusted-issuer-a.sqlite",
            "allowedUrls": ["${ISSUER_ID}", "${STATUS_ID}"]
          }
        ],
        "allowedOrigins": ["https://${ISSUER_HOST}"],
        "trustedCertificateAuthoritiesPath": "/etc/tiwizi/trusted-ca.pem",
        "rollbackDirectory": "/var/lib/tiwizi",
        "maxStatusAgeMs": 3600000
      }
    ]
  }
}
JSON
cp verifier-cert.pem /out/verifier-config/tls-cert.pem
cp verifier-key.pem /out/verifier-config/tls-key.pem
cp ca.pem /out/verifier-config/trusted-ca.pem

cp ca.pem /out/client/ca.pem
cp issuer-token /out/client/issuer-token
cp verifier-token /out/client/verifier-token

# The web verifier receives only the verifier-scoped token and the public CA certificate; it never
# sees the issuer token, issuer volumes or any signing material.
cp ca.pem /out/web/ca.pem
cp verifier-token /out/web/verifier-token

for dir in /out/issuer-config /out/issuer-registry /out/verifier-config /out/client; do
  chown -R "$RUNTIME_UID:$RUNTIME_GID" "$dir"
  chmod 0700 "$dir"
  find "$dir" -type f -exec chmod 0600 {} +
done
# The web verifier runs as its own unprivileged identity (10002), distinct from the reference server.
chown -R 10002:10002 /out/web
chmod 0700 /out/web
find /out/web -type f -exec chmod 0400 {} +
fingerprint=$(openssl x509 -in ca.pem -noout -fingerprint -sha256 | cut -d= -f2)
echo "{\"event\":\"SYNTHETIC_INIT_COMPLETED\",\"issuerId\":\"${ISSUER_ID}\",\"statusListId\":\"${STATUS_ID}\",\"caSha256\":\"${fingerprint}\"}"
