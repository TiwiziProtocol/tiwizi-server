#!/usr/bin/env bash
set -euo pipefail
namespace=${TIWIZI_TEST_NAMESPACE:-tiwizi-acceptance}
case "$namespace" in (*[!a-zA-Z0-9_-]*|'') echo 'Invalid namespace name' >&2; exit 1;; esac
case "${1:-}" in
  create)
    if [ "$(uname -s)" != Linux ]; then echo 'Network namespaces require Linux' >&2; exit 1; fi
    command -v ip >/dev/null || { echo 'iproute2 is required' >&2; exit 1; }
    sudo ip netns add "$namespace"
    trap 'sudo ip netns del "$namespace" 2>/dev/null || true; sudo rm -rf "/etc/netns/$namespace"' ERR
    sudo ip -n "$namespace" link set lo up
    sudo ip -n "$namespace" address add 11.0.0.1/32 dev lo
    sudo ip -n "$namespace" address add 11.0.0.4/32 dev lo
    sudo ip -n "$namespace" address add 11.0.0.5/32 dev lo
    # The reference issuer API serves HTTPS on 443 as an unprivileged UID inside this namespace only.
    sudo ip netns exec "$namespace" sysctl -qw net.ipv4.ip_unprivileged_port_start=0
    sudo mkdir -p "/etc/netns/$namespace"
    printf '127.0.0.1 localhost\n11.0.0.1 tiwizi.example.org\n11.0.0.3 offline.example.org\n11.0.0.4 lifecycle.example.org\n11.0.0.5 ops.example.org\n' | sudo tee "/etc/netns/$namespace/hosts" >/dev/null
    printf 'nameserver 127.0.0.1\n' | sudo tee "/etc/netns/$namespace/resolv.conf" >/dev/null
    if [ -n "$(sudo ip -n "$namespace" route show default)" ]; then echo 'Unexpected default route' >&2; exit 1; fi
    trap - ERR
    ;;
  destroy)
    sudo ip netns del "$namespace"
    sudo rm -rf "/etc/netns/$namespace"
    ;;
  *) echo "Usage: $0 create|destroy" >&2; exit 2;;
esac
