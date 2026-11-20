#!/bin/bash
# Builds release archives of protoM for every supported platform.
#
#   bash scripts/build.sh [version]
#
# Output goes to dist/: one archive per program and platform, a standalone
# VPS installer bundle and SHA256SUMS for the current release. Builds are static
# (no cgo), stripped and path-independent, so the same source and Go version
# give the same binaries. Needs go, tar, gzip, python3 (for .zip) and sha256sum.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VERSION=${1:-$(git describe --tags --always 2>/dev/null || sed -n 's/^const Version = "\(.*\)"/v\1/p' internal/transport/server.go)}
DIST="$ROOT/dist"
if [[ ! $VERSION =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]]; then
  echo "Invalid release version: $VERSION" >&2
  exit 1
fi
mkdir -p "$DIST"
WORK=$(mktemp -d "$DIST/.build.XXXXXXXX")
trap 'rm -rf -- "$WORK"' EXIT

# program: platforms it is built for
declare -A TARGETS=(
  [protom-server]="linux/amd64 linux/arm64"
  [protom-relay]="linux/amd64 linux/arm64"
  [protom-client]="linux/amd64 linux/arm64 windows/amd64 windows/arm64 android/arm64"
)
# program: example files shipped with it
declare -A EXTRAS=(
  [protom-server]="configs/server.example.json configs/protom-server.service"
  [protom-relay]=""
  [protom-client]="configs/client.example.json"
)

for prog in protom-server protom-relay protom-client; do
  for target in ${TARGETS[$prog]}; do
    os=${target%/*}
    arch=${target#*/}
    platform=$os
    exe=$prog
    if [ "$os" = windows ]; then
      platform=win
      exe="$prog.exe"
    fi
    name="$prog-$platform-$arch"
    stage="$WORK/$name"
    mkdir -p "$stage"
    echo "building $name"
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w -buildid=" \
      -o "$stage/$exe" "./cmd/$prog"
    for f in ${EXTRAS[$prog]}; do cp "$f" "$stage/"; done
    cp LICENSE "$stage/"
    if [[ $os == windows || $os == android ]]; then
      (cd "$WORK" && python3 -m zipfile -c "$name.zip" "$name")
    else
      # Owned by root in the archive: tar run as root on the server restores
      # owners, and the builder's uid means nothing there.
      tar -C "$WORK" --owner=0 --group=0 --numeric-owner -czf "$WORK/$name.tar.gz" "$name"
    fi
    rm -rf "$stage"
  done
done

bundle="$WORK/protom-vps"
mkdir "$bundle"
cp scripts/install.py "$bundle/"
cp "$WORK"/protom-server-linux-*.tar.gz "$bundle/"
(cd "$bundle" && sha256sum -- *.tar.gz > SHA256SUMS)
tar -C "$WORK" --owner=0 --group=0 --numeric-owner -czf "$WORK/protom-vps.tar.gz" protom-vps

(cd "$WORK" && sha256sum -- *.tar.gz *.zip > SHA256SUMS)
mv -- "$WORK"/*.tar.gz "$WORK"/*.zip "$DIST/"
mv -- "$WORK/SHA256SUMS" "$DIST/"
echo "Release $VERSION: $DIST/SHA256SUMS"
