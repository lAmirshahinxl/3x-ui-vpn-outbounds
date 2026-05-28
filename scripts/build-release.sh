#!/usr/bin/env bash
# Build x-ui binary + frontend for VPN-outbound fork. Uses proxy 127.0.0.1:2080 by default.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export http_proxy="${http_proxy:-http://127.0.0.1:2080}"
export https_proxy="${https_proxy:-$http_proxy}"

echo "==> go build"
go build -o x-ui .

echo "==> frontend"
cd frontend
if [[ -f package-lock.json ]]; then
  npm ci
else
  npm install
fi
npm run build
cd ..

echo "==> pack hint"
echo "Include in x-ui-linux-amd64.tar.gz: x-ui, x-ui.sh, bin/, x-ui-socks@.service, x-ui-socks-start.sh, x-ui.service.*"
