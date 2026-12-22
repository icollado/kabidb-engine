#!/bin/sh
# Construye el paquete .deb de KabiDB con los binarios ya compilados.
#   sh packaging/build/deb.sh <carpeta de binarios> <carpeta de salida>
set -eu
BIN=$1
OUT=$2
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
ARCH=$(dpkg --print-architecture)
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT

install -D -m 0755 "$BIN/kabid" "$ROOT/usr/bin/kabid"
install -D -m 0644 packaging/systemd/kabid.service "$ROOT/usr/lib/systemd/system/kabid.service"
install -D -m 0644 LICENSE "$ROOT/usr/share/doc/kabidb/copyright"
install -D -m 0644 NOTICE "$ROOT/usr/share/doc/kabidb/NOTICE"

install -d -m 0755 "$ROOT/DEBIAN"
SIZE=$(du -sk "$ROOT/usr" | cut -f1)
cat >"$ROOT/DEBIAN/control" <<CONTROL
Package: kabidb
Version: $VERSION
Architecture: $ARCH
Maintainer: KabiDB <noreply@kabidb.invalid>
Installed-Size: $SIZE
Depends: libc6 (>= 2.35), libgcc-s1, passwd, systemd
Section: database
Priority: optional
Homepage: https://github.com/icollado/kabidb-engine
Description: KabiDB, servidor de base de datos compatible con MySQL 8.4
 Motor SQL distribuido con los datos cifrados en disco y TLS. Instala el
 servidor kabid y su servicio de systemd, que corre con el usuario kabidb.
 El nodo se inicializa a mano, una vez, con kabid init.
CONTROL
install -m 0755 packaging/linux/postinst "$ROOT/DEBIAN/postinst"
install -m 0755 packaging/linux/prerm "$ROOT/DEBIAN/prerm"

mkdir -p "$OUT"
dpkg-deb --root-owner-group --build "$ROOT" "$OUT/kabidb-engine_${VERSION}_${ARCH}.deb"
