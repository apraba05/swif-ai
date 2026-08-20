#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export GOCACHE="${GOCACHE:-/tmp/swif-demo-go-cache}"
PORT="${PORT:-8000}"
export PORT
echo "Swif Policy Control Room → http://localhost:${PORT}"
exec go run .
