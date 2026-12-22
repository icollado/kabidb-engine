#!/bin/sh
# Instala el paquete .deb y comprueba que el servicio arranca, que atiende por TLS, que
# corre con su usuario, que se para de forma ordenada y que desinstalar no toca los datos.
# Se ejecuta como root, en una máquina de usar y tirar:
#   sudo sh linux.sh <carpeta de binarios> <paquete .deb>
set -eu
BIN=$1
DEB=$(realpath "$2")
PORT=33906
ZEROS=SHA256:0000000000000000000000000000000000000000000000000000000000000000

log() { journalctl -u kabid -o cat --no-pager; }
wait_for() {
    n=0
    until log | grep -q "$1"; do
        n=$((n + 1))
        if [ "$n" -gt 60 ]; then
            echo "no apareció «$1» en el registro:" >&2
            log >&2
            systemctl status kabid --no-pager >&2 || true
            exit 1
        fi
        sleep 0.5
    done
}

echo "== Se instala el paquete"
dpkg-deb --info "$DEB"
apt-get install -y "$DEB"
getent passwd kabidb

echo "== Sin nodo inicializado, el servicio no arranca"
systemctl start kabid
sleep 1
if systemctl is-active --quiet kabid; then
    echo "arrancó sin nodo" >&2
    exit 1
fi

echo "== Se inicializa el nodo con el usuario del servicio"
PW="clave de prueba $(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
PWFILE=$(mktemp)
printf '%s\n' "$PW" >"$PWFILE"
chown kabidb "$PWFILE"
sudo -u kabidb kabid init --dir /var/lib/kabidb --root-password-file "$PWFILE"
rm -f "$PWFILE"
echo "listen = 127.0.0.1:$PORT" >>/var/lib/kabidb/kabid.conf

echo "== Arranca y atiende por TLS"
systemctl start kabid
wait_for "kabid escucha"
FP=$(log | grep -o 'SHA256:[0-9a-f]\{64\}' | tail -1)
KABI_PASSWORD="$PW" "$BIN/examples/ping" 127.0.0.1 "$PORT" root "$FP"
if KABI_PASSWORD="$PW" "$BIN/examples/ping" 127.0.0.1 "$PORT" root "$ZEROS"; then
    echo "se conectó con una huella que no es la suya" >&2
    exit 1
fi

echo "== Corre con su usuario"
PID=$(systemctl show -p MainPID --value kabid)
WHO=$(ps -o user= -p "$PID" | tr -d ' ')
[ "$WHO" = kabidb ] || { echo "corre como $WHO" >&2; exit 1; }

echo "== Se para de forma ordenada y vuelve a arrancar con sus datos"
systemctl stop kabid
wait_for "kabid parado"
systemctl start kabid
sleep 2
systemctl is-active --quiet kabid
KABI_PASSWORD="$PW" "$BIN/examples/ping" 127.0.0.1 "$PORT" root "$FP"

echo "== Con la contraseña de root perdida, se restablece con el servicio parado"
systemctl stop kabid
# Como root a secas no: dejaría en el nodo ficheros que el servicio no puede tocar.
if kabid reset-root --dir /var/lib/kabidb >/dev/null 2>&1; then
    echo "reset-root funcionó sin ser el dueño del nodo" >&2
    exit 1
fi
NEW=$(sudo -u kabidb kabid reset-root --dir /var/lib/kabidb |
    sed -n 's/^Contraseña de root@localhost (no se volverá a mostrar): //p')
[ -n "$NEW" ] || { echo "reset-root no dio la contraseña nueva" >&2; exit 1; }
systemctl start kabid
sleep 2
KABI_PASSWORD="$NEW" "$BIN/examples/ping" 127.0.0.1 "$PORT" root "$FP"
if KABI_PASSWORD="$PW" "$BIN/examples/ping" 127.0.0.1 "$PORT" root "$FP"; then
    echo "la contraseña perdida sigue valiendo" >&2
    exit 1
fi

echo "== Lo que systemd deja al descubierto"
systemd-analyze security kabid --no-pager | tail -4
# El umbral existe desde systemd 250.
if [ "$(systemctl --version | awk 'NR == 1 {print $2}')" -ge 250 ]; then
    systemd-analyze security kabid --no-pager --threshold=25 >/dev/null
fi

echo "== Se desinstala: el servicio se para y los datos siguen ahí"
apt-get remove -y kabidb
if systemctl is-active --quiet kabid; then
    echo "el servicio sigue en marcha" >&2
    exit 1
fi
[ ! -e /usr/bin/kabid ] || { echo "queda el binario" >&2; exit 1; }
[ -e /var/lib/kabidb/data/control.kdb ] || { echo "se borraron los datos" >&2; exit 1; }
echo "== Bien"
