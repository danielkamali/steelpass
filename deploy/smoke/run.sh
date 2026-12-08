#!/bin/bash
# Linux smoke test, run from the repository root on a Mac with Lima
# (brew install lima):  make linux-smoke
#
# prepare.sh builds SteelPass and the load test for Linux and makes
# throwaway keys and a config; this then runs smoke.sh as root inside a Lima
# VM named steelpass-smoke (Ubuntu LTS). The VM is created on first use and
# stopped afterwards; `limactl delete steelpass-smoke`
# removes it. Nothing here touches a real server.
set -euo pipefail
VM=${SP_SMOKE_VM:-steelpass-smoke}
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
command -v limactl >/dev/null || { echo "needs Lima: brew install lima" >&2; exit 1; }

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

deploy/smoke/prepare.sh "$W" "$ARCH"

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
