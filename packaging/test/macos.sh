#!/bin/sh
# Instala el paquete .pkg y comprueba que el servicio arranca, que atiende por TLS, que
# corre con su usuario, que se para de forma ordenada y que una contraseña de root
# perdida se restablece sin perder los datos.
# Se ejecuta como root, en una máquina de usar y tirar:
#   sudo sh macos.sh <carpeta de binarios> <paquete .pkg>
set -eu
BIN=$1
PKG=$2
PORT=33906
ZEROS=SHA256:0000000000000000000000000000000000000000000000000000000000000000
DIR=/usr/local/var/kabidb
LOG=/usr/local/var/log/kabidb/kabid.log
PLIST=/Library/LaunchDaemons/com.kabidb.kabid.plist

wait_for() {
    n=0
    until grep -q "$1" "$LOG" 2>/dev/null; do
        n=$((n + 1))
        if [ "$n" -gt 60 ]; then
            echo "no apareció «$1» en el registro:" >&2
            cat "$LOG" >&2 || true
            launchctl print system/com.kabidb.kabid >&2 || true
            exit 1
        fi
        sleep 0.5
    done
}

echo "== El instalador dice qué falta al terminar"
LOOK=$(mktemp -d)
pkgutil --expand "$PKG" "$LOOK/pkg"
grep -q 'conclusion file="conclusion.html"' "$LOOK/pkg/Distribution"
grep -q 'kabid init --dir /usr/local/var/kabidb' "$LOOK/pkg/Resources/conclusion.html"
grep -q 'launchctl bootstrap system' "$LOOK/pkg/Resources/conclusion.html"
test -s "$LOOK/pkg/Resources/welcome.html"
test -s "$LOOK/pkg/Resources/LICENSE.txt"
rm -rf "$LOOK"

echo "== Se instala el paquete"
installer -pkg "$PKG" -target /
dscl . -read /Users/_kabidb UniqueID
ls -l /usr/local/bin/kabid "$PLIST"

echo "== Se inicializa el nodo con el usuario del servicio"
PW="clave de prueba $(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
# En /tmp: la carpeta temporal de root no la puede atravesar otro usuario.
PWFILE=$(mktemp /tmp/kabi-pw.XXXXXX)
printf '%s\n' "$PW" >"$PWFILE"
chown _kabidb "$PWFILE"
cd /
sudo -u _kabidb /usr/local/bin/kabid init --dir "$DIR" --root-password-file "$PWFILE"
rm -f "$PWFILE"
echo "listen = 127.0.0.1:$PORT" >>"$DIR/kabid.conf"
cd - >/dev/null

echo "== Arranca y atiende por TLS"
launchctl bootstrap system "$PLIST"
wait_for "kabid escucha"
FP=$(grep -o 'SHA256:[0-9a-f]\{64\}' "$LOG" | tail -1)
KABI_PASSWORD="$PW" "$BIN/examples/ping" 127.0.0.1 "$PORT" root "$FP"
if KABI_PASSWORD="$PW" "$BIN/examples/ping" 127.0.0.1 "$PORT" root "$ZEROS"; then
    echo "se conectó con una huella que no es la suya" >&2
    exit 1
fi

echo "== Corre con su usuario"
PID=$(launchctl print system/com.kabidb.kabid | awk '$1 == "pid" {print $3}')
WHO=$(ps -o user= -p "$PID" | tr -d ' ')
[ "$WHO" = _kabidb ] || { echo "corre como $WHO" >&2; exit 1; }

echo "== Se para de forma ordenada"
launchctl bootout system/com.kabidb.kabid
wait_for "kabid parado"

echo "== Al reinstalar, el servicio vuelve a arrancar con sus datos"
: >"$LOG"
installer -pkg "$PKG" -target /
wait_for "kabid escucha"
KABI_PASSWORD="$PW" "$BIN/examples/ping" 127.0.0.1 "$PORT" root "$FP"

echo "== Con la contraseña de root perdida, se restablece nada más parar el servicio"
# Como lo hace el cliente de escritorio: para el servicio y, sin esperarle, restablece.
launchctl bootout system/com.kabidb.kabid
cd /
NEW=$(sudo -u _kabidb /usr/local/bin/kabid reset-root --dir "$DIR" |
    sed -n 's/^Contraseña de root@localhost (no se volverá a mostrar): //p')
cd - >/dev/null
[ -n "$NEW" ] || { echo "reset-root no dio la contraseña nueva" >&2; exit 1; }
# Como root a secas no: dejaría en el nodo ficheros que el servicio no puede tocar.
if /usr/local/bin/kabid reset-root --dir "$DIR" >/dev/null 2>&1; then
    echo "reset-root funcionó sin ser el dueño del nodo" >&2
    exit 1
fi
: >"$LOG"
launchctl bootstrap system "$PLIST"
wait_for "kabid escucha"
KABI_PASSWORD="$NEW" "$BIN/examples/ping" 127.0.0.1 "$PORT" root "$FP"
if KABI_PASSWORD="$PW" "$BIN/examples/ping" 127.0.0.1 "$PORT" root "$FP"; then
    echo "la contraseña perdida sigue valiendo" >&2
    exit 1
fi
launchctl bootout system/com.kabidb.kabid
wait_for "kabid parado"
echo "== Bien"
