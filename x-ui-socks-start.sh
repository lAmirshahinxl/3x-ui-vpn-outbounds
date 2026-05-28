#!/usr/bin/env bash
# Wait for OpenVPN tun, then run microsocks bound to the tunnel IP.
set -euo pipefail

TUN_DEV="${TUN_DEV:?TUN_DEV required}"
SOCKS_PORT="${SOCKS_PORT:?SOCKS_PORT required}"
BIND_IP="${BIND_IP:-127.0.0.1}"

MICROSOCKS="${MICROSOCKS_BIN:-/usr/local/bin/microsocks}"
if [[ ! -x "$MICROSOCKS" ]]; then
  MICROSOCKS="$(command -v microsocks || true)"
fi
[[ -n "$MICROSOCKS" && -x "$MICROSOCKS" ]] || {
  echo "microsocks not found; install to /usr/local/bin/microsocks" >&2
  exit 1
}

IP=""
for _ in $(seq 1 90); do
  IP=$(ip -4 -o addr show dev "$TUN_DEV" 2>/dev/null | awk '/inet / {print $4}' | head -1 | cut -d/ -f1)
  [[ -n "$IP" ]] && break
  sleep 1
done
[[ -n "$IP" ]] || { echo "timeout waiting for $TUN_DEV" >&2; exit 1; }

exec "$MICROSOCKS" -i "$IP" -p "$SOCKS_PORT" -b "$BIND_IP"
