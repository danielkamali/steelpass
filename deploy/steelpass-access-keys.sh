#!/bin/sh
# Refreshes Cloudflare Access signing keys for SteelPass (decision B3).
# The app never fetches them itself; it reloads this file when it changes.
# Usage: steelpass-access-keys.sh https://TEAM.cloudflareaccess.com /var/lib/steelpass/access-certs.json
set -eu
team="$1"
dest="$2"
tmp="$(mktemp "${dest}.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 20 \
  "${team%/}/cdn-cgi/access/certs" -o "$tmp"
# Basic shape check; SteelPass also refuses a file without usable RS256 keys
# and keeps the previous keys in that case.
grep -q '"keys"' "$tmp"
chmod 0600 "$tmp"
mv -f "$tmp" "$dest"
trap - EXIT
