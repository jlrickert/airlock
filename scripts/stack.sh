#!/bin/sh
# Dev stack helper: stack.sh up|down|reset|logs|shell|seed
# Keys, the vault key and tokens live in .dev/ (gitignored).
set -eu
unset CDPATH
cd "$(dirname "$0")/.."
compose() { scripts/engine.sh compose "$@"; }
url=http://127.0.0.1:8443

keys() {
  umask 077
  mkdir -p .dev/keys .dev/hostkeys
  if [ ! -s .dev/gateway.env ]; then
    printf 'AIRLOCK_VAULT_KEY=%s\n' "$(openssl rand -base64 32)" > .dev/gateway.env
  fi
  [ -s .dev/keys/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -C airlock-dev -f .dev/keys/id_ed25519
  for t in web-1 web-2; do
    mkdir -p ".dev/hostkeys/$t"
    [ -s ".dev/hostkeys/$t/ssh_host_ed25519_key" ] ||
      ssh-keygen -q -t ed25519 -N '' -C "$t" -f ".dev/hostkeys/$t/ssh_host_ed25519_key"
  done
  # The targets copy these as root; make the public halves readable.
  chmod 644 .dev/keys/id_ed25519.pub .dev/hostkeys/*/*.pub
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

owner_token() {
  if [ -s .dev/owner.token ] &&
    curl -fsS -o /dev/null -H "Authorization: Bearer $(cat .dev/owner.token)" "$url/api/v1/status"; then
    return
  fi
  umask 077
  compose exec -T gateway airlockd owner token --expires 30d > .dev/owner.token.new
  mv .dev/owner.token.new .dev/owner.token
}

case "${1:-}" in
  up)
    keys
    echo "building images (first run takes a few minutes)..."
    compose --profile tools build --quiet
    compose up -d gateway web-1 web-2
    wait_healthy
    owner_token
    cat <<MSG

airlock dev stack is up.
  gateway   $url   (MCP: $url/mcp)
  targets   web-1, web-2 (only reachable inside the stack)

Next:
  mise run shell        a shell with the airlock CLI, logged in as the owner
  mise run stack:seed   load dev/fixtures (credentials, scripts, connections, an agent token)
  mise run stack:logs   follow logs     mise run stack:down / stack:reset
MSG
    ;;
  down) compose --profile tools down ;;
  reset)
    compose --profile tools down -v
    rm -f .dev/owner.token .dev/agent.token
    echo "stack removed with its data; keys in .dev/ kept. Start again with: mise run stack"
    ;;
  logs) compose logs -f ;;
  shell) compose run --rm client ;;
  seed) compose run --rm -T client sh /src/scripts/seed.sh ;;
  *) echo "usage: $0 up|down|reset|logs|shell|seed" >&2; exit 2 ;;
esac
