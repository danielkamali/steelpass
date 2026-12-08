#!/bin/bash
# Builds everything smoke.sh needs into OUT, from the repository root:
#   deploy/smoke/prepare.sh OUT [ARCH]
# SteelPass and the load test for linux/ARCH (default: this machine's), the
# spjwt Access stand-in, a throwaway age post-quantum backup key, a config
# pointing at it, and the shipped systemd units. Used by run.sh (Lima VM)
# and by CI (the GitHub runner is the throwaway machine).
set -euo pipefail
OUT=${1:?usage: prepare.sh OUT [ARCH]}
ARCH=${2:-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

echo "== build (linux/$ARCH)"
(cd web && npm run build >/dev/null)
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath -ldflags="-s -w" -o "$OUT/steelpass" ./cmd/steelpass
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go test -c -o "$OUT/app.test" ./internal/app
(cd deploy/smoke/spjwt && CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -o "$OUT/spjwt" .)
ls -l "$OUT/steelpass" | awk '{printf "binary: %.1f MB\n", $5/1048576}'

echo "== throwaway keys and config"
go run filippo.io/age/cmd/age-keygen -pq -o "$OUT/backup.key" 2>/dev/null
PUB=$(grep -o 'age1pq1[a-z0-9]*' "$OUT/backup.key" | head -1)
python3 - "$OUT/config.json" "$PUB" <<'EOF'
import json, sys
c = json.load(open("deploy/config.example.json"))
c["backup_recipient"] = sys.argv[2]
c["access"]["audience"] = "smoke-aud"
c["access"]["issuer"] = "https://smoke.cloudflareaccess.com"
json.dump(c, open(sys.argv[1], "w"), indent=2)
EOF
cp deploy/steelpass.service deploy/steelpass-backup.service deploy/smoke/smoke.sh "$OUT/"
