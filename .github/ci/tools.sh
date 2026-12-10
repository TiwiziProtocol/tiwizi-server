#!/usr/bin/env bash
# Installs pinned CI tools WITHOUT third-party GitHub Actions. The TiwiziProtocol organisation allows only
# local actions (allowed_actions: local_only), so every workflow checks out with git and installs its tools
# here. Each download is verified against the publisher's checksum file before use.
#   bash .github/ci/tools.sh node | deno | gitleaks
set -euo pipefail
NODE_VERSION=24.24.0
DENO_VERSION=2.9.6
GITLEAKS_VERSION=8.24.3
dest="${RUNNER_TEMP:-/tmp}/tiwizi-tools"
mkdir -p "$dest"
cd "$dest"
fetch() { curl -fsSL --retry 3 --proto '=https' --tlsv1.2 -o "$2" "$1"; }
case "${1:-}" in
  node)
    cached="/opt/hostedtoolcache/node/$NODE_VERSION/x64"
    if [ -x "$cached/bin/node" ]; then
      bin="$cached/bin"
    else
      f="node-v$NODE_VERSION-linux-x64.tar.xz"
      fetch "https://nodejs.org/dist/v$NODE_VERSION/$f" "$f"
      fetch "https://nodejs.org/dist/v$NODE_VERSION/SHASUMS256.txt" SHASUMS256.txt
      grep " $f\$" SHASUMS256.txt | sha256sum -c -
      # Unpack into the runner's tool cache when it is writable (where actions/setup-node puts Node): the
      # real-HTTPS and browser suites run processes through sudo in network namespaces, and those cannot
      # execute a binary under the runner's home directory.
      if mkdir -p "$(dirname "$cached")" 2>/dev/null && [ -w "$(dirname "$cached")" ]; then
        rm -rf "$cached" && mkdir -p "$cached"
        tar -xJf "$f" -C "$cached" --strip-components=1
        bin="$cached/bin"
      else
        tar -xJf "$f"
        bin="$dest/node-v$NODE_VERSION-linux-x64/bin"
      fi
    fi
    echo "$bin" >> "$GITHUB_PATH"
    "$bin/node" --version
    ;;
  deno)
    f="deno-x86_64-unknown-linux-gnu.zip"
    fetch "https://github.com/denoland/deno/releases/download/v$DENO_VERSION/$f" "$f"
    fetch "https://github.com/denoland/deno/releases/download/v$DENO_VERSION/$f.sha256sum" "$f.sha256sum"
    echo "$(awk '{print $1}' "$f.sha256sum")  $f" | sha256sum -c -
    mkdir -p deno && unzip -oq "$f" -d deno
    echo "$dest/deno" >> "$GITHUB_PATH"
    "$dest/deno/deno" --version | head -1
    ;;
  gitleaks)
    f="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
    fetch "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/$f" "$f"
    fetch "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_checksums.txt" checksums.txt
    grep " $f\$" checksums.txt | sha256sum -c -
    mkdir -p gitleaks && tar -xzf "$f" -C gitleaks gitleaks
    echo "$dest/gitleaks" >> "$GITHUB_PATH"
    "$dest/gitleaks/gitleaks" version
    ;;
  *)
    echo "usage: tools.sh node|deno|gitleaks" >&2
    exit 2
    ;;
esac
