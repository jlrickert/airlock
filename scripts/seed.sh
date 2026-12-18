#!/bin/sh
# Loads dev/fixtures into the dev stack through the airlock CLI. Runs inside
# the client container (mise run stack:seed). Safe to run again: it replaces
# what it created.
set -eu
fx=/src/dev/fixtures
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "== credentials"
airlock credential import --file "$fx/credentials.json" --replace

echo "== scripts"
airlock script import --dir "$fx"

echo "== group base"
airlock group show base >/dev/null 2>&1 || airlock group create base --description "dev fixtures"
airlock group update base \
  --add-script uptime --add-script tail_log --add-script disk_report \
  --add-builtin read_file --add-builtin list_dir --add-builtin tail_file >/dev/null

echo "== connections (host keys pinned by fingerprint from .dev/hostkeys)"
fp() { ssh-keygen -lf "/dev-state/hostkeys/$1/ssh_host_ed25519_key.pub" | awk '{print $2}'; }
jq --arg w1 "$(fp web-1)" --arg w2 "$(fp web-2)" \
  'map(. + {host_key_fingerprint: (if .host == "web-1" then $w1 else $w2 end)})' \
  "$fx/connections.json" > "$tmp/connections.json"
airlock connection import --file "$tmp/connections.json" --replace

echo "== agent token dev-agent (label env=dev, all tools)"
airlock token revoke dev-agent >/dev/null 2>&1 || true
umask 077
airlock token create dev-agent --label env=dev --all-tools > /dev-state/agent.token 2>/dev/null
# With rootful Docker this script runs as real root; give the file to
# whoever owns the state folder so it is readable on the host.
chown "$(stat -c %u:%g /dev-state)" /dev-state/agent.token 2>/dev/null || true
echo "secret written to .dev/agent.token"

cat <<MSG

Seeded. Try, in mise run shell:
  airlock connection test web-1
  airlock tool run uptime --connection web-1
  airlock tool run tail_log --connection web-2 --param log=errors --param lines=5

Connect Claude Code (on the host) with the dev agent token:
  claude mcp add --transport http airlock-dev http://127.0.0.1:8443/mcp --header "Authorization: Bearer \$(cat .dev/agent.token)"
MSG
