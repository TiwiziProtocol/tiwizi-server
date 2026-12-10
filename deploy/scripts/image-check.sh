#!/usr/bin/env bash
# Checks the built reference image: non-root user, Node 24, no private keys, tokens,
# credentials or SQLite state baked in, and fail-closed startup without configuration.
set -euo pipefail
IMAGE="${1:-tiwizi-reference:0.1.0-synthetic}"
fail() { echo "IMAGE_CHECK_FAILED: $*" >&2; exit 1; }
user=$(docker image inspect "$IMAGE" --format '{{.Config.User}}')
[ "$user" = "10001:10001" ] || fail "image user is '$user', expected 10001:10001"
node_version=$(docker run --rm --entrypoint node "$IMAGE" --version)
case "$node_version" in v24.*) ;; *) fail "node $node_version";; esac
found=$(docker run --rm --entrypoint sh "$IMAGE" -c \
  'find / -xdev \( -path /proc -o -path /sys -o -path /usr/share -o -path /usr/lib/ssl \) -prune -o -type f \( -name "*.pem" -o -name "*.key" -o -name "signing-key.json" -o -name "*.sqlite" -o -name "tokens*" -o -name "*.token" \) -print' || true)
[ -z "$found" ] || fail "secret or state files in image: $found"
for dir in /var/lib/tiwizi /etc/tiwizi /etc/tiwizi-registry /var/backups/tiwizi; do
  [ -z "$(docker run --rm --entrypoint sh "$IMAGE" -c "ls -A $dir")" ] || fail "$dir is not empty in the image"
done
if docker run --rm "$IMAGE" >/tmp/image-check.out 2>&1; then fail "started without configuration"; fi
echo "IMAGE_CHECK_PASSED user=$user node=$node_version"
