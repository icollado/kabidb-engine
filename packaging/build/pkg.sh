#!/bin/sh
# Construye el paquete .pkg de KabiDB para macOS con los binarios ya compilados.
#   sh packaging/build/pkg.sh <carpeta de binarios> <carpeta de salida>
set -eu
BIN=$1
OUT=$2
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
ARCH=$(lipo -archs "$BIN/kabid" | tr ' ' '-')
ROOT=$(mktemp -d)
SCRIPTS=$(mktemp -d)
trap 'rm -rf "$ROOT" "$SCRIPTS"' EXIT

install -d -m 0755 "$ROOT/usr/local/bin" "$ROOT/Library/LaunchDaemons" "$ROOT/usr/local/share/doc/kabidb"
install -m 0755 "$BIN/kabid" "$ROOT/usr/local/bin/kabid"
install -m 0644 packaging/launchd/com.kabidb.kabid.plist "$ROOT/Library/LaunchDaemons/com.kabidb.kabid.plist"
install -m 0644 LICENSE NOTICE "$ROOT/usr/local/share/doc/kabidb/"
install -m 0755 packaging/macos/preinstall "$SCRIPTS/preinstall"
install -m 0755 packaging/macos/postinstall "$SCRIPTS/postinstall"

# Sin atributos extendidos: si no, el paquete lleva ficheros `._nombre`.
xattr -cr "$ROOT"
mkdir -p "$OUT"
COPYFILE_DISABLE=1 pkgbuild --root "$ROOT" --scripts "$SCRIPTS" --identifier com.kabidb.kabid \
    --version "$VERSION" --install-location / --ownership recommended \
    "$OUT/kabidb-$VERSION-macos-$ARCH.pkg"
