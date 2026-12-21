#!/bin/sh
# Claude Code status line for the dev shells: which Claude this is.
# Claude Code runs it with the session as JSON on stdin and shows what it
# prints. It reads local files only, so it is instant and never calls the
# gateway.
#   airlock ADMIN · owner @ gateway:8443 · Fable · /work
#   airlock AGENT · token dev-agent @ gateway:8443 · Fable · /work
input=$(cat 2>/dev/null || true)
field() { printf '%s' "$input" | jq -r "$1 // empty" 2>/dev/null || true; }
model=$(field .model.display_name)
dir=$(field .workspace.current_dir)
[ -n "$dir" ] || dir=$(pwd)
host() { printf '%s' "$1" | sed -e 's|^[a-z]*://||' -e 's|/.*$||'; }

if [ "${AIRLOCK_DEV_ROLE:-admin}" = agent ]; then
  color='\033[1;33m' role=AGENT who="no token" server=
  # The nearest .airlock.json, walking up, as airlock itself looks.
  d=$dir
  while [ -n "$d" ]; do
    if [ -f "$d/.airlock.json" ]; then
      p=$(jq -r '.token // .profile // empty' "$d/.airlock.json" 2>/dev/null || true)
      [ -n "$p" ] && who="token $p"
      server=$(jq -r '.url // empty' "$d/.airlock.json" 2>/dev/null || true)
      break
    fi
    [ "$d" = / ] && break
    d=$(dirname "$d")
  done
else
  color='\033[1;36m' role=ADMIN who="not logged in" server=
  s="${XDG_CONFIG_HOME:-$HOME/.config}/airlock/session.json"
  if [ -s "$s" ]; then
    who=owner
    server=$(jq -r '.server // empty' "$s" 2>/dev/null || true)
  fi
fi

line="$who"
[ -n "$server" ] && line="$line @ $(host "$server")"
[ -n "$model" ] && line="$line · $model"
line="$line · $dir"
printf '%bairlock %s%b · %s\n' "$color" "$role" '\033[0m' "$line"
