#!/bin/sh
# Dev shell: log in to the stack's gateway with the owner token from .dev,
# then run the given command or an interactive bash.
set -eu
if [ ! -s /dev-state/owner.token ]; then
  echo "no owner token in .dev/owner.token; run: mise run stack" >&2
  exit 1
fi
if ! out=$(airlock login --server http://gateway:8443 --token-stdin < /dev-state/owner.token 2>&1); then
  echo "$out" >&2
  echo "login failed; if the stack was reset, run: mise run stack" >&2
  exit 1
fi
if [ "$#" -gt 0 ]; then
  exec "$@"
fi
exec bash --rcfile /etc/airlock-dev.bashrc -i
