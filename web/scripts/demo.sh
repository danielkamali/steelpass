#!/bin/bash
# make demo: the dev server with no time limit, then web/scripts/demo.mjs.
# Local only (localhost:8781-8783). Ctrl+C stops both; data is thrown away.
set -euo pipefail
cd "$(dirname "$0")/../.."
LOG=$(mktemp)
(cd web && npm run build >/dev/null)
SP_E2E=browser SP_E2E_PORTS=8781,8782,8783 SP_E2E_TIMEOUT=0 \
  go test -count=1 -timeout 0 -run '^TestE2EServer$' ./internal/app >"$LOG" 2>&1 &
SERVER=$!
stop() {
  curl -s -X POST http://localhost:8783/stop >/dev/null 2>&1 || true
  wait $SERVER 2>/dev/null || true
  rm -f "$LOG"
}
trap stop EXIT
for _ in $(seq 1 120); do
  curl -sf http://localhost:8783/ready >/dev/null 2>&1 && break
  kill -0 $SERVER 2>/dev/null || { cat "$LOG"; exit 1; }
  sleep 1
done
cd web && node scripts/demo.mjs
