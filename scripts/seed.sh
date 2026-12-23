#!/bin/sh
# Loads dev/fixtures into the dev stack through the airlock CLI. Runs inside
# the client container (mise run stack:seed). Safe to run again: it replaces
# what it created.
set -eu
fx=/fixtures
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "== credentials"
airlock credential import --file "$fx/credentials.json" --replace

echo "== certificate authority dev-ca (logins with certificates that last minutes)"
# Kept across runs: the targets trust its public key, which stack.sh
# installs on them as root after this script.
airlock credential show dev-ca >/dev/null 2>&1 || airlock credential create dev-ca --type ssh_ca >/dev/null 2>&1
ca=$(airlock credential show dev-ca --json | jq -r .public_key)
[ -n "$ca" ] && [ "$ca" != null ] || { echo "dev-ca has no public key" >&2; exit 1; }
(umask 022; printf '%s airlock-ca:dev-ca\n' "$ca" > /dev-state/airlock_ca.pub)
chown "$(stat -c %u:%g /dev-state)" /dev-state/airlock_ca.pub 2>/dev/null || true

echo "== scripts"
airlock script import --dir "$fx"

echo "== connections (host keys pinned by fingerprint from .dev/hostkeys)"
fp() { ssh-keygen -lf "/dev-state/hostkeys/$1/ssh_host_ed25519_key.pub" | awk '{print $2}'; }
jq --arg w1 "$(fp web-1)" --arg w2 "$(fp web-2)" \
  'map(. + {host_key_fingerprint: (if .host == "web-1" then $w1 else $w2 end)})' \
  "$fx/connections.json" > "$tmp/connections.json"
airlock connection import --file "$tmp/connections.json" --replace

echo "== secret PGPASSWORD on web-1 (scripts get AIRLOCK_SECRET_PGPASSWORD)"
printf 'airlock-dev-db\n' | airlock secret set PGPASSWORD --connection web-1 --stdin

echo "== database servers (web-1's hold sample data, web-2's are to work on, db-1's is not behind SSH) and the policy personal-data"
dbserver() {
  name=$1; shift
  airlock dbserver delete "$name" >/dev/null 2>&1 || true
  printf 'airlock-dev-db\n' | airlock dbserver create "$name" --user app --password-stdin "$@" >/dev/null
}
dbserver test-pg --connection web-1 --engine postgresql --tag test --description "Test, PostgreSQL: the shop"
dbserver test-maria --connection web-1 --engine mariadb --tag test --description "Test, MariaDB: the blog"
dbserver dev-pg --connection web-2 --engine postgresql --tag dev --description "Development, PostgreSQL"
dbserver dev-maria --connection web-2 --engine mariadb --tag dev --description "Development, MariaDB"
dbserver direct-pg --host db-1 --ca-file /dev-state/tls/ca.crt --engine postgresql --tag direct --description "On db-1, PostgreSQL: reached without SSH"
airlock policy delete personal-data >/dev/null 2>&1 || true
airlock policy create personal-data --dbserver-tag test --deny-table users --deny-table logins \
  --description "Who the customers are stays in test" >/dev/null

echo "== ssh key dev (.dev/keys/id_ed25519) for the SSH endpoint"
airlock sshkey delete dev >/dev/null 2>&1 || true
airlock sshkey create dev --file /dev-state/keys/id_ed25519.pub >/dev/null

echo "== agent token dev-agent (tag dev, all tools, ports 8080 and 5432, services sql and dump_app)"
airlock token revoke dev-agent >/dev/null 2>&1 || true
umask 077
airlock token create dev-agent --tag dev --all-tools --tunnel-port 8080 --tunnel-port 5432 \
  --service sql --service dump_app > /dev-state/agent.token 2>/dev/null
# With rootful Docker this script runs as real root; give the file to
# whoever owns the state folder so it is readable on the host.
chown "$(stat -c %u:%g /dev-state)" /dev-state/agent.token 2>/dev/null || true
echo "secret written to .dev/agent.token"

echo "== agent token dev-db (web-1 only, the tools tagged db; reads and backs up what is on the test servers, and has databases dev_* on the dev ones)"
airlock token revoke dev-db >/dev/null 2>&1 || true
airlock token create dev-db --connection web-1 --tool-tag db > /dev-state/db-agent.token 2>/dev/null
chown "$(stat -c %u:%g /dev-state)" /dev-state/db-agent.token 2>/dev/null || true
airlock token grant dev-db --dbserver-tag test --action read --action backup >/dev/null
airlock token grant dev-db --dbserver-tag dev --database 'dev_*' --action backup --action write --action create --action drop >/dev/null
echo "secret written to .dev/db-agent.token"

cat <<MSG

Seeded. Try, in mise run shell:admin (and see the agent's side in mise run shell:agent):
  airlock connection test web-1
  airlock tool run uptime --connection web-1
  airlock tool run tail_log --connection web-2 --param log=errors --param lines=5
  printf 'GET /hello.txt HTTP/1.0\r\n\r\n' | airlock tunnel open web-1 --port 8080 --stdio
  airlock tunnel open web-1 --port 5432 --listen 127.0.0.1:15432 &   # then:
  PGPASSWORD=airlock-dev-db psql -h 127.0.0.1 -p 15432 -U app app
  airlock tunnel open web-1 --service dump_app --stdio > app.dump    # a script service: bytes only, no password
  airlock tunnel open web-1 --service restore_copy --stdio < app.dump
  ssh -i /dev-state/keys/id_ed25519 -p 2222 -W dump_app:1 web-1@gateway > app.dump
  airlock shell web-1                          # a recorded shell (web-1 has allow_shell)
  airlock shell web-1 -- uname -a
  ssh -i /dev-state/keys/id_ed25519 -p 2222 web-1@gateway
  airlock recording list
  airlock tool run uptime --connection web-2-ca   # logs in with a 5-minute certificate
  airlock sshcert issue --key /dev-state/keys/id_ed25519.pub --ttl 1h

Every script is a tool on every connection; a token picks which it may call.
dev-agent has all tools; dev-db only the ones tagged db (db_size), on
web-1. Compare:
  airlock token show dev-db                    # resolves to: its tools now
  airlock tag list                             # every tag, and what has it
  airlock tool list --tag db
  airlock script update uptime --add-tag low-risk   # tags are versioned
  airlock token update dev-agent --add-deny-tag password   # deny always wins

Databases: test-pg/shop and test-maria/blog (web-1) hold sample data, whose
users table the policy personal-data keeps from every agent. dev-pg and
dev-maria (web-2) are yours to fill, and so is direct-pg (db-1), which airlockd
connects to itself, over TLS. dev-db may copy into any name there that
starts with dev_, without users:
  airlock database list                                                   # asks every server
  airlock database transfer test-pg/shop dev-pg/my_shop --create-database # you may take everything
  airlock database drop dev-pg/my_shop                                    # after a backup
  airlock database rules test-pg/shop                                     # the policies on it, and which tokens may use it
  airlock token save db --server http://gateway:8443 --token-stdin < /dev-state/db-agent.token
  airlock tool run db_transfer --token-name db -- --from test-pg/shop --to dev-pg/dev_shop --create-database   # refused
  airlock tool run db_transfer --token-name db -- --from test-pg/shop --to dev-pg/dev_shop --create-database --exclude users --exclude 'logins*'

dev-agent may open the services sql and dump_app on web-1 (airlock target list
shows the names), not restore_copy or pg.

dev-agent has no shell: agents get shells and run_command only from a token
made with --shell, and only on connections with allow_shell.

Connect Claude Code (on the host) with the dev agent token:
  claude mcp add --transport http airlock-dev http://127.0.0.1:8443/mcp --header "Authorization: Bearer \$(cat .dev/agent.token)"
MSG
