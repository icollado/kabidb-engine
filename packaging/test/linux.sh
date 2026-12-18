#!/bin/sh
# Instala kabid como servicio de systemd, igual que lo hará el paquete, y comprueba que
# arranca, que atiende por TLS, que corre con su usuario y que se para de forma ordenada.
# Se ejecuta como root, en una máquina de usar y tirar: sudo sh linux.sh <carpeta de binarios>
set -eu
BIN=$1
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

install -m 0755 "$BIN/kabid" /usr/bin/kabid
install -m 0644 packaging/systemd/kabid.service /etc/systemd/system/kabid.service
sh packaging/linux/postinst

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

echo "== Lo que systemd deja al descubierto"
systemd-analyze security kabid --no-pager | tail -4
systemd-analyze security kabid --no-pager --threshold=25 >/dev/null

systemctl stop kabid
echo "== Bien"
