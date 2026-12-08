#!/bin/bash
# Linux smoke test for SteelPass. Runs as root INSIDE A THROWAWAY VM made by
# run.sh. It installs SteelPass the README way with the shipped systemd units,
# then checks them. It changes the machine (a steelpass user, a dummy wg0, a
# stand-in wg-quick@ unit, /etc/steelpass), so it refuses to run anywhere
# without the marker file run.sh creates in its VM.
set -uo pipefail
if [ ! -f /etc/steelpass-smoke-vm ]; then
  echo "refusing: this is not a smoke-test VM (no /etc/steelpass-smoke-vm). Never run this on a real server." >&2
  exit 2
fi
B=/tmp/sp
fails=0
step() { echo; echo "== $*"; }
check() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fails=$((fails + 1)); fi; }

step "install"
id steelpass >/dev/null 2>&1 || useradd --system --home-dir /var/lib/steelpass --no-create-home --shell /usr/sbin/nologin steelpass
install -m 0755 $B/steelpass /usr/local/bin/steelpass
install -d -m 0755 /etc/steelpass
install -d -m 0700 -o steelpass -g steelpass /var/lib/steelpass /var/backups/steelpass
# WireGuard stand-in: a dummy wg0 with the management address and a no-op
# wg-quick@ unit, so the shipped steelpass.service runs unchanged.
ip link show wg0 >/dev/null 2>&1 || { ip link add wg0 type dummy; ip addr add 10.8.0.1/24 dev wg0; ip link set wg0 up; }
printf '[Unit]\nDescription=WireGuard stand-in for the smoke test (dummy wg0)\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n' > /etc/systemd/system/wg-quick@.service
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=mgmt.vault.example.org \
  -addext "subjectAltName=DNS:mgmt.vault.example.org,IP:10.8.0.1" -keyout /etc/steelpass/mgmt.key -out /etc/steelpass/mgmt.crt 2>/dev/null
chgrp steelpass /etc/steelpass/mgmt.key && chmod 0640 /etc/steelpass/mgmt.key
install -m 0644 $B/config.json /etc/steelpass/config.json
mkdir -p /root/jwt && $B/spjwt keygen /root/jwt && install -m 0644 -o steelpass /root/jwt/jwks.json /var/lib/steelpass/access-certs.json
install -m 0644 $B/steelpass.service $B/steelpass-backup.service /etc/systemd/system/
systemctl daemon-reload
file /usr/local/bin/steelpass

step "bootstrap"
sudo -u steelpass steelpass bootstrap -config /etc/steelpass/config.json -owner a@example.org -owner b@example.org | sed -E 's/#.*/#<fragment hidden>/'

step "serve under systemd (shipped unit and sandbox)"
systemctl restart steelpass; sleep 2
check "service active" '[ "$(systemctl is-active steelpass)" = active ]'
journalctl -u steelpass -n 5 --no-pager -o cat
PID=$(systemctl show -p MainPID --value steelpass)
TOK=$($B/spjwt sign /root/jwt a@example.org smoke-aud https://smoke.cloudflareaccess.com)
BAD=$($B/spjwt sign /root/jwt a@example.org wrong-aud https://smoke.cloudflareaccess.com)
pub() { curl -s -o /dev/null -w '%{http_code}' -H 'Host: vault.example.org' "$@"; }
check "public: no Access token refused"     'c=$(pub http://127.0.0.1:8080/api/info); [ $c = 401 ] || [ $c = 403 ]'
check "public: wrong audience refused"      'c=$(pub -H "Cf-Access-Jwt-Assertion: $BAD" http://127.0.0.1:8080/api/info); [ $c = 401 ] || [ $c = 403 ]'
check "public: valid Access token served"   '[ "$(pub -H "Cf-Access-Jwt-Assertion: $TOK" http://127.0.0.1:8080/api/info)" = 200 ]'
check "public: page served with CSP"        'curl -s -D - -o /dev/null -H "Host: vault.example.org" -H "Cf-Access-Jwt-Assertion: $TOK" http://127.0.0.1:8080/ | grep -qi "content-security-policy: default-src .none."'
check "public: not on other interfaces"     '! curl -s -m 2 -o /dev/null http://10.8.0.1:8080/'
check "mgmt: TLS 1.3 from allowlisted addr" '[ "$(curl -sk --tlsv1.3 -o /dev/null -w "%{http_code}" --resolve mgmt.vault.example.org:8443:10.8.0.1 https://mgmt.vault.example.org:8443/api/info)" = 200 ]'
check "mgmt: TLS 1.2 refused"               '! curl -sk --tls-max 1.2 -o /dev/null --resolve mgmt.vault.example.org:8443:10.8.0.1 https://mgmt.vault.example.org:8443/api/info'
sleep 20; echo "idle RSS: $(grep VmRSS /proc/$PID/status)"
check "data files are 0600" '[ -z "$(find /var/lib/steelpass -type f -name "steelpass*" -perm /077)" ]'

step "outbound calls blocked by the unit"
check "IPAddressDeny set" 'systemctl show steelpass -p IPAddressDeny | grep -q "0.0.0.0/0\|any\|::/0"'
check "no outbound connect with the unit's IP rules" '! systemd-run --wait -q -p IPAddressDeny=any -p IPAddressAllow="localhost 10.8.0.0/24" -p User=steelpass curl -s -m 3 -o /dev/null http://1.1.1.1/ 2>/dev/null'

step "backup, restore test, audit"
systemctl start steelpass-backup
check "backup made" 'ls /var/backups/steelpass/*.age >/dev/null 2>&1'
install -m 0600 -o steelpass $B/backup.key /tmp/backup.key
check "restore test" 'sudo -u steelpass steelpass restore-test -config /etc/steelpass/config.json -identity /tmp/backup.key'
rm -f /tmp/backup.key
check "audit chain verifies" 'sudo -u steelpass steelpass audit-verify -config /etc/steelpass/config.json'

step "systemd-analyze security"
systemd-analyze security steelpass --no-pager | tail -1

step "journal has no tokens"
check "no Access token in logs" '! journalctl -u steelpass --no-pager | grep -q "eyJ"'

if [ -x $B/app.test ]; then
  step "load test (50 people, 30 s)"
  (cd /tmp && SP_LOAD=1 runuser -u nobody -- $B/app.test -test.run '^TestLoad$' -test.v -test.count=1 >/tmp/load.out 2>&1; echo $? >/tmp/load.rc)
  sed 's/^ *load_test.go:[0-9]*: //' /tmp/load.out | grep -E "MORNING|SUSTAINED|total|MEMORY|^  [a-z/]+ +[0-9]" | grep -vE "^  (unlock|sign-in)"
  check "load test" '[ "$(cat /tmp/load.rc)" = 0 ]'
fi

echo
[ $fails -eq 0 ] && echo "ALL CHECKS PASSED" || echo "$fails CHECK(S) FAILED"
exit $((fails > 0))
