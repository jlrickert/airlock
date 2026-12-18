#!/bin/sh
# Builds release archives into ./dist: airlockd for linux (amd64, arm64)
# with both runners embedded, and the airlock CLI for darwin and linux
# (amd64, arm64), plus SHA256SUMS. Usage: scripts/release.sh v1.2.3
set -eu
unset CDPATH
cd "$(dirname "$0")/.."
tag="${1:?usage: scripts/release.sh vX.Y.Z}"
case "$tag" in
  v[0-9]*) ;;
  *) echo "tag must look like v1.2.3, got $tag" >&2; exit 2 ;;
esac
version="${tag#v}"
export CGO_ENABLED=0
ldflags="-s -w -X main.version=$version"

rm -rf dist
mkdir -p dist internal/runnerbin/bin
for arch in amd64 arm64; do
  GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "$ldflags" \
    -o "internal/runnerbin/bin/airlock-runner-linux-$arch" ./cmd/airlock-runner
done

pack() { # cmd os arch
  name="$1_${version}_$2_$3"
  mkdir -p "dist/$name"
  GOOS="$2" GOARCH="$3" go build -trimpath -tags embedrunner -ldflags "$ldflags" -o "dist/$name/$1" "./cmd/$1"
  cp LICENSE README.md "dist/$name/"
  if [ "$1" = airlockd ]; then
    mkdir -p "dist/$name/deploy"
    cp deploy/airlockd.service deploy/airlockd.json "dist/$name/deploy/"
  fi
  COPYFILE_DISABLE=1 tar --no-xattrs -C dist -czf "dist/$name.tar.gz" "$name"
  rm -rf "dist/$name"
}
for arch in amd64 arm64; do
  pack airlockd linux "$arch"
  for os in linux darwin; do
    pack airlock "$os" "$arch"
  done
done

cd dist
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -- *.tar.gz > SHA256SUMS
else
  shasum -a 256 -- *.tar.gz > SHA256SUMS
fi
cat SHA256SUMS
