#!/bin/bash
# Builds release archives of protoM for every supported platform.
#
#   bash scripts/build.sh [version]
#
# Output goes to dist/: one archive per program and platform, each holding the
# program and the example files it needs, plus SHA256SUMS. Builds are static
# (no cgo), stripped and path-independent, so the same source and Go version
# give the same binaries. Needs go, tar, python3 (for .zip) and sha256sum.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VERSION=${1:-$(git describe --tags --always 2>/dev/null || sed -n 's/^const Version = "\(.*\)"/v\1/p' internal/transport/server.go)}
DIST="$ROOT/dist"
rm -rf "$DIST"
mkdir -p "$DIST"

# program: platforms it is built for
declare -A TARGETS=(
  [protom-server]="linux/amd64 linux/arm64"
  [protom-relay]="linux/amd64 linux/arm64"
  [protom-client]="linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64 android/arm64"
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
    name="$prog-$VERSION-$os-$arch"
    stage="$DIST/$name"
    mkdir -p "$stage"
    exe=$prog
    [ "$os" = windows ] && exe="$prog.exe"
    echo "building $name"
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w -buildid=" \
      -o "$stage/$exe" "./cmd/$prog"
    for f in ${EXTRAS[$prog]}; do cp "$f" "$stage/"; done
    cp LICENSE "$stage/"
    if [ "$os" = windows ]; then
      (cd "$DIST" && python3 -m zipfile -c "$name.zip" "$name")
    else
      # Owned by root in the archive: tar run as root on the server restores
      # owners, and the builder's uid means nothing there.
      tar -C "$DIST" --owner=0 --group=0 --numeric-owner -czf "$DIST/$name.tar.gz" "$name"
    fi
    rm -rf "$stage"
  done
done

(cd "$DIST" && sha256sum -- *.tar.gz *.zip > SHA256SUMS)
echo
echo "dist/ for $VERSION:"
ls -1 "$DIST"
