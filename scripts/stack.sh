#!/bin/sh
# Dev stack helper: stack.sh up|down|reset|logs|shell [admin|agent]|seed|compose ARGS...
# Keys, the vault key and tokens live in .dev/ (gitignored).
#
# AIRLOCK_STACK_PROJECT (default airlock-dev), AIRLOCK_STACK_PORT (8443),
# AIRLOCK_STACK_WEB_PORT (8445), AIRLOCK_STACK_SSH_PORT (2222),
# AIRLOCK_STACK_METRICS_PORT (9464) and AIRLOCK_STACK_DIR (.dev) select another stack; the integration tests use
# them to run beside the dev stack.
set -eu
unset CDPATH
cd "$(dirname "$0")/.."
project="${AIRLOCK_STACK_PROJECT:-airlock-dev}"
export AIRLOCK_STACK_PORT="${AIRLOCK_STACK_PORT:-8443}"
export AIRLOCK_STACK_WEB_PORT="${AIRLOCK_STACK_WEB_PORT:-8445}"
export AIRLOCK_STACK_SSH_PORT="${AIRLOCK_STACK_SSH_PORT:-2222}"
export AIRLOCK_STACK_METRICS_PORT="${AIRLOCK_STACK_METRICS_PORT:-9464}"
export AIRLOCK_STACK_DIR="${AIRLOCK_STACK_DIR:-./.dev}"
dir="$AIRLOCK_STACK_DIR"
targets="web-1 web-2 db-1"
compose() { scripts/engine.sh compose -p "$project" "$@"; }
url="http://127.0.0.1:$AIRLOCK_STACK_PORT"

keys() {
  umask 077
  mkdir -p "$dir/keys" "$dir/hostkeys"
  if [ ! -s "$dir/gateway.env" ]; then
    printf 'AIRLOCK_VAULT_KEY=%s\n' "$(openssl rand -base64 32)" > "$dir/gateway.env"
  fi
  [ -s "$dir/keys/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C airlock-dev -f "$dir/keys/id_ed25519"
  for t in $targets; do
    mkdir -p "$dir/hostkeys/$t"
    [ -s "$dir/hostkeys/$t/ssh_host_ed25519_key" ] ||
      ssh-keygen -q -t ed25519 -N '' -C "$t" -f "$dir/hostkeys/$t/ssh_host_ed25519_key"
  done
  [ -s "$dir/tls/db-1.crt" ] || certificate db-1
  # The targets copy these as root; make the public halves readable.
  chmod 644 "$dir/keys/id_ed25519.pub" "$dir"/hostkeys/*/*.pub
}

# certificate makes a CA, and a certificate for the host $1 signed by it.
certificate() {
  mkdir -p "$dir/tls"
  (
    cd "$dir/tls"
    ec="-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
    # shellcheck disable=SC2086
    openssl req -x509 $ec -days 3650 -subj "/CN=airlock dev databases" -keyout ca.key -out ca.crt 2>/dev/null
    # shellcheck disable=SC2086
    openssl req -new $ec -subj "/CN=$1" -keyout "$1.key" -out "$1.csr" 2>/dev/null
    printf 'subjectAltName=DNS:%s\n' "$1" > "$1.ext"
    openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -extfile "$1.ext" -out "$1.crt" 2>/dev/null
  )
}

wait_healthy() {
  i=0
  until curl -fsS "$url/healthz" >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 60 ]; then
      echo "gateway did not become healthy; see: mise run stack:logs" >&2
      exit 1
    fi
    sleep 1
  done
}

# wait_targets waits until each target runs sshd and its database servers; on first
# start they generate test data before that.
wait_targets() {
  for t in $targets; do
    i=0
    until compose exec -T "$t" sh -c 'test -s /run/sshd.pid && test -e /run/postgres-ready && test -e /run/mariadb-ready' >/dev/null 2>&1; do
      i=$((i + 1))
      if [ "$i" -ge 90 ]; then
        echo "target $t did not start; see: mise run stack:logs" >&2
        exit 1
      fi
      sleep 1
    done
  done
}

owner_token() {
  if [ -s "$dir/owner.token" ] &&
    curl -fsS -o /dev/null -H "Authorization: Bearer $(cat "$dir/owner.token")" "$url/api/v1/status"; then
    return
  fi
  umask 077
  compose exec -T gateway airlockd owner token --expires 30d > "$dir/owner.token.new"
  mv "$dir/owner.token.new" "$dir/owner.token"
}

# owner_password sets a generated GUI password the first time, and again
# after a reset. It is kept in .dev/owner.password.
owner_password() {
  [ -s "$dir/owner.password" ] && return
  umask 077
  openssl rand -base64 18 > "$dir/owner.password.new"
  compose exec -T gateway airlockd owner set-password --password-stdin < "$dir/owner.password.new" >/dev/null
  mv "$dir/owner.password.new" "$dir/owner.password"
}

case "${1:-}" in
  up)
    keys
    echo "building images (first run takes a few minutes)..."
    compose --profile tools build --quiet
    # shellcheck disable=SC2086
    compose up -d gateway $targets
    wait_healthy
    wait_targets
    owner_token
    owner_password
    cat <<MSG

airlock dev stack is up.
  gateway   $url   (MCP: $url/mcp)
  web GUI   http://localhost:$AIRLOCK_STACK_WEB_PORT   (password in $dir/owner.password)
  ssh       127.0.0.1:$AIRLOCK_STACK_SSH_PORT   (tunnels, and shells where a connection allows them: ssh -p $AIRLOCK_STACK_SSH_PORT web-1@127.0.0.1 with a key from airlock sshkey create)
  metrics   http://127.0.0.1:$AIRLOCK_STACK_METRICS_PORT/metrics
  targets   web-1, web-2, and db-1 for databases without SSH (only reachable inside the stack)

Next:
  mise run shell:admin  a shell with the airlock CLI, logged in as the owner (also: mise run shell)
  mise run shell:agent  a shell with only the dev agent's token (after stack:seed)
                        both have Claude Code: run claude, then /login once per shell
  mise run stack:seed   load dev/fixtures (credentials, scripts, connections, an agent token)
  mise run stack:logs   follow logs     mise run stack:down / stack:reset
MSG
    ;;
  down) compose --profile tools down ;;
  reset)
    compose --profile tools down -v
    rm -f "$dir/owner.token" "$dir/agent.token" "$dir/owner.password" "$dir/airlock_ca.pub"
    echo "stack removed with its data and the shells' Claude sign-ins; keys in .dev/ kept. Start again with: mise run stack"
    ;;
  logs) compose logs -f ;;
  shell)
    case "${2:-admin}" in
      admin) compose run --rm client ;;
      agent)
        if [ ! -s "$dir/agent.token" ]; then
          echo "no agent token in $dir/agent.token; run: mise run stack:seed" >&2
          exit 1
        fi
        compose run --rm agent
        ;;
      *) echo "usage: $0 shell [admin|agent]" >&2; exit 2 ;;
    esac
    ;;
  seed)
    # Only this run sees the fixtures and the seed script; the shells do
    # not mount the repo.
    compose run --rm -T -v "$PWD/dev/fixtures:/fixtures:ro" -v "$PWD/scripts/seed.sh:/seed.sh:ro" client sh /seed.sh
    # The seed left the dev CA's public key in the state folder. Trusting
    # it is the server owner's step, never airlock's: do it here as root
    # on each target, as configuration management would.
    for t in web-1 web-2; do
      compose exec -T "$t" install -m 644 /seed/airlock_ca.pub /etc/ssh/airlock_ca.pub
    done
    echo "dev CA installed on web-1 and web-2 (TrustedUserCAKeys /etc/ssh/airlock_ca.pub)"
    ;;
  compose) shift; compose "$@" ;;
  *) echo "usage: $0 up|down|reset|logs|shell [admin|agent]|seed|compose ARGS..." >&2; exit 2 ;;
esac
