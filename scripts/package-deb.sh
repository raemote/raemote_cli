#!/bin/sh
# Build a .deb containing raemote + raemoted (run on Debian/Ubuntu).
#
#   scripts/package-deb.sh <version> <arch> <bin-dir> <out-dir>
#
# <arch> is the package architecture (amd64 or arm64). Binaries are expected
# in <bin-dir> (for example target/<triple>/release).
set -eu

if [ $# -ne 4 ]; then
    echo "usage: $0 <version> <arch> <bin-dir> <out-dir>" >&2
    exit 2
fi

version="${1#v}"
arch="$2"
bin_dir="$3"
out_dir="$4"

case "$arch" in
    amd64) deb_arch=amd64 ;;
    arm64) deb_arch=arm64 ;;
    *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
esac

for bin in raemote raemoted; do
    [ -x "$bin_dir/$bin" ] || { echo "missing $bin_dir/$bin" >&2; exit 1; }
done

staging=$(mktemp -d 2>/dev/null || mktemp -d -t raemote-deb)
trap 'rm -rf "$staging"' EXIT
mkdir -p "$staging/DEBIAN" "$staging/usr/bin"
cp "$bin_dir/raemote" "$bin_dir/raemoted" "$staging/usr/bin/"

cat > "$staging/DEBIAN/control" <<EOF
Package: raemote
Version: $version
Section: net
Priority: optional
Architecture: $deb_arch
Depends: ca-certificates
Maintainer: Raemote <raemote@users.noreply.github.com>
Description: Private, account-free access to web apps on your own machine
 Raemote discovers local web apps and makes them reachable over an
 end-to-end encrypted connection from the Raemote iOS app or raemote connect.
EOF

mkdir -p "$out_dir"
out=$(cd "$out_dir" && pwd)/"raemote_${version}_${deb_arch}.deb"
dpkg-deb --root-owner-group --build "$staging" "$out" >/dev/null
echo "$out"
