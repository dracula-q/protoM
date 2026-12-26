#!/bin/bash
# Builds the protoM server and relay Linux archives.
#
#   bash scripts/build.sh [version] [output-dir]
#
# Output goes to dist/: one archive per program and platform, a standalone
# VPS installer bundle and SHA256SUMS for the current release. Builds are static
# (no cgo), stripped and path-independent, so the same source and Go version
# give the same binaries. Needs go, tar, gzip and sha256sum.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VERSION=${1:-$(git describe --tags --always 2>/dev/null || sed -n 's/^const Version = "\(.*\)"/v\1/p' internal/transport/server.go)}
DIST="${2:-$ROOT/dist}"
if [[ ! $VERSION =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]]; then
  echo "Invalid release version: $VERSION" >&2
  exit 1
fi
mkdir -p "$DIST"
DIST=$(cd "$DIST" && pwd)
WORK=$(mktemp -d "$DIST/.build.XXXXXXXX")
trap 'rm -rf -- "$WORK"' EXIT

# program: platforms it is built for
declare -A TARGETS=(
  [protom-server]="linux/amd64 linux/arm64"
  [protom-relay]="linux/amd64 linux/arm64"
)
# program: example files shipped with it
declare -A EXTRAS=(
  [protom-server]="configs/server.example.json configs/server.egress.example.json configs/protom-server.service"
  [protom-relay]=""
)

for prog in protom-server protom-relay; do
  for target in ${TARGETS[$prog]}; do
    os=${target%/*}
    arch=${target#*/}
    name="$prog-$os-$arch"
    stage="$WORK/$name"
    mkdir -p "$stage"
    echo "building $name"
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -mod=readonly -trimpath -ldflags="-s -w -buildid=" \
      -o "$stage/$prog" "./cmd/$prog"
    for f in ${EXTRAS[$prog]}; do cp "$f" "$stage/"; done
    cp LICENSE "$stage/"
    tar -C "$WORK" --owner=0 --group=0 --numeric-owner -czf "$WORK/$name.tar.gz" "$name"
    rm -rf "$stage"
  done
done

bundle="$WORK/protom-vps"
mkdir "$bundle"
cp scripts/install.py "$bundle/"
cp "$WORK"/protom-server-linux-*.tar.gz "$bundle/"
(cd "$bundle" && sha256sum -- *.tar.gz > SHA256SUMS)
tar -C "$WORK" --owner=0 --group=0 --numeric-owner -czf "$WORK/protom-vps.tar.gz" protom-vps

(cd "$WORK" && sha256sum -- *.tar.gz > SHA256SUMS)
mv -- "$WORK"/*.tar.gz "$DIST/"
mv -- "$WORK/SHA256SUMS" "$DIST/"
echo "Release $VERSION: $DIST/SHA256SUMS"
