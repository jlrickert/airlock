#!/bin/sh
# Builds static binaries into ./bin. The runner is built first for both Linux
# architectures and embedded into airlockd and airlock.
set -eu
export CGO_ENABLED=0
flags="-trimpath"
mkdir -p bin internal/runnerbin/bin
for arch in amd64 arm64; do
  [ -d cmd/airlock-runner ] || break
  GOOS=linux GOARCH="$arch" go build $flags -o "internal/runnerbin/bin/airlock-runner-linux-$arch" ./cmd/airlock-runner
done
for cmd in airlockd airlock; do
  [ -d "cmd/$cmd" ] || continue
  go build $flags -tags embedrunner -o "bin/$cmd" "./cmd/$cmd"
done
cp internal/runnerbin/bin/airlock-runner-linux-* bin/
