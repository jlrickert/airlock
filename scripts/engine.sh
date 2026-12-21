#!/bin/sh
# Runs the container engine: $AIRLOCK_ENGINE, else podman when installed, else docker.
set -eu
engine="${AIRLOCK_ENGINE:-}"
if [ -z "$engine" ]; then
  if command -v podman >/dev/null 2>&1; then engine=podman; else engine=docker; fi
fi
exec "$engine" "$@"
