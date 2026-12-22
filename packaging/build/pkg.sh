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
PARTS=$(mktemp -d)
RESOURCES=$(mktemp -d)
trap 'rm -rf "$ROOT" "$SCRIPTS" "$PARTS" "$RESOURCES"' EXIT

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
    "$PARTS/kabid.pkg"

# El paquete que se reparte envuelve al anterior con lo que el instalador enseña: la
# bienvenida, la licencia y, al terminar, los pasos que faltan.
install -m 0644 packaging/macos/welcome.html packaging/macos/conclusion.html "$RESOURCES/"
install -m 0644 LICENSE "$RESOURCES/LICENSE.txt"
sed -e "s/@VERSION@/$VERSION/g" -e "s/@ARCHS@/$(echo "$ARCH" | tr '-' ',')/g" \
    packaging/macos/distribution.xml >"$PARTS/distribution.xml"
productbuild --distribution "$PARTS/distribution.xml" --package-path "$PARTS" \
    --resources "$RESOURCES" "$OUT/kabidb-engine-$VERSION-macos-$ARCH.pkg"
