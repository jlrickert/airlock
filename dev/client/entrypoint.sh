#!/bin/sh
# Dev shells. AIRLOCK_DEV_ROLE picks the point of view:
#   admin (default)  log in to the stack's gateway with the owner token
#                    from .dev
#   agent            only an agent token, saved under its name; a scratch
#                    project in /work that uses it. Never an owner login.
# Then run the given command or an interactive bash.
set -eu
# Claude Code signs in with /login, kept in /claude. An API key in the
# environment would bill the API instead, so none gets through.
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN
role="${AIRLOCK_DEV_ROLE:-admin}"

# Claude Code's status line says which Claude this is (admin or agent).
# Set once per shell volume; a status line already chosen there is kept.
statusline() {
  dir="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
  f="$dir/settings.json"
  mkdir -p "$dir" 2>/dev/null || return 0
  [ -s "$f" ] || echo '{}' > "$f"
  if ! new=$(jq '.statusLine //= {"type": "command", "command": "/usr/local/bin/airlock-dev-statusline"}' "$f" 2>/dev/null); then
    echo "warning: $f is not JSON; leaving Claude Code's status line alone" >&2
    return 0
  fi
  printf '%s\n' "$new" > "$f.tmp" && mv "$f.tmp" "$f"
}
statusline
case "$role" in
  admin)
    if [ ! -s /dev-state/owner.token ]; then
      echo "no owner token in .dev/owner.token; run: mise run stack" >&2
      exit 1
    fi
    if ! out=$(airlock login --server http://gateway:8443 --token-stdin < /dev-state/owner.token 2>&1); then
      echo "$out" >&2
      echo "login failed; if the stack was reset, run: mise run stack" >&2
      exit 1
    fi
    ;;
  agent)
    if [ ! -s /run/airlock/agent.token ]; then
      echo "no agent token; run: mise run stack:seed" >&2
      exit 1
    fi
    if ! out=$(airlock token save dev-agent --server http://gateway:8443 --token-stdin < /run/airlock/agent.token 2>&1); then
      echo "$out" >&2
      exit 1
    fi
    cd /work
    # Writes .airlock.json and .mcp.json (the headers helper) here.
    if ! out=$(airlock use dev-agent 2>&1); then
      echo "$out" >&2
      exit 1
    fi
    ;;
  *)
    echo "unknown AIRLOCK_DEV_ROLE: $role (admin or agent)" >&2
    exit 2
    ;;
esac
if [ "$#" -gt 0 ]; then
  exec "$@"
fi
exec bash --rcfile /etc/airlock-dev.bashrc -i
