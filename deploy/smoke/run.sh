#!/bin/bash
# Linux smoke test, run from the repository root on a Mac with Lima
# (brew install lima):  make linux-smoke
#
# Builds SteelPass and the load test for linux/arm64, makes throwaway keys
# (Access signing key, age backup key) and a config, then runs smoke.sh as
# root inside a Lima VM named steelpass-smoke (Ubuntu LTS). The VM is created
# on first use and stopped afterwards; `limactl delete steelpass-smoke`
# removes it. Nothing here touches a real server.
set -euo pipefail
VM=${SP_SMOKE_VM:-steelpass-smoke}
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
command -v limactl >/dev/null || { echo "needs Lima: brew install lima" >&2; exit 1; }

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

echo "== build (linux/$ARCH)"
(cd web && npm run build >/dev/null)
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath -ldflags="-s -w" -o "$W/steelpass" ./cmd/steelpass
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go test -c -o "$W/app.test" ./internal/app
(cd deploy/smoke/spjwt && CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -o "$W/spjwt" .)
ls -l "$W/steelpass" | awk '{printf "binary: %.1f MB\n", $5/1048576}'

echo "== throwaway keys and config"
go run filippo.io/age/cmd/age-keygen -pq -o "$W/backup.key" 2>/dev/null
PUB=$(grep -o 'age1pq1[a-z0-9]*' "$W/backup.key" | head -1)
python3 - "$W/config.json" "$PUB" <<'EOF'
import json, sys
c = json.load(open("deploy/config.example.json"))
c["backup_recipient"] = sys.argv[2]
c["access"]["audience"] = "smoke-aud"
c["access"]["issuer"] = "https://smoke.cloudflareaccess.com"
json.dump(c, open(sys.argv[1], "w"), indent=2)
EOF
cp deploy/steelpass.service deploy/steelpass-backup.service deploy/smoke/smoke.sh "$W/"

echo "== VM $VM"
if ! limactl list -q 2>/dev/null | grep -qx "$VM"; then
  limactl start --name="$VM" --tty=false template:ubuntu-lts
  limactl shell "$VM" -- sudo touch /etc/steelpass-smoke-vm # smoke.sh runs only where this exists
else
  limactl start "$VM" >/dev/null 2>&1 || true
fi
limactl shell "$VM" -- bash -c 'rm -rf /tmp/sp && mkdir -p /tmp/sp'
limactl copy "$W"/* "$VM":/tmp/sp/

rc=0
limactl shell "$VM" -- sudo bash /tmp/sp/smoke.sh || rc=$?
limactl stop "$VM" >/dev/null 2>&1 || true
exit $rc
