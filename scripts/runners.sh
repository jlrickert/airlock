#!/bin/sh
# Builds airlock-runner for both Linux architectures where a release's
# binaries embed it from. Usage: scripts/runners.sh 1.2.3
set -eu
unset CDPATH
cd "$(dirname "$0")/.."
version="${1:?usage: scripts/runners.sh X.Y.Z}"
mkdir -p internal/runnerbin/bin
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "-s -w -X main.version=$version" \
    -o "internal/runnerbin/bin/airlock-runner-linux-$arch" ./cmd/airlock-runner
done
