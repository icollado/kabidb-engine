#!/usr/bin/env python3
"""Genera la tabla de pesos primarios de utf8mb4_0900_ai_ci a partir de la DUCET 9.0.0.

Uso: python3 tools/gen_uca.py allkeys-9.0.0.txt crates/kabi-types/src/uca_0900.bin

La DUCET se descarga de https://www.unicode.org/Public/UCA/9.0.0/allkeys.txt (licencia
de datos de Unicode, ver NOTICE). Solo se guardan los pesos primarios distintos de cero:
la collation `_ai_ci` compara solo en el nivel primario y los pesos variables cuentan
(non-ignorable), como MySQL.

Formato (enteros little-endian):
    b"UCA9" | n u32 | n × (punto u24 | k u8 | k × peso u16)
            | m u32 | m × (l u8 | l × punto u24 | k u8 | k × peso u16)
La primera lista son los puntos de código sueltos (k = 0: ignorable del todo); la
segunda, las contracciones (secuencias de l > 1 puntos con pesos propios).
"""
import re
import struct
import sys

ELEMENT = re.compile(r"\[[.*]([0-9A-F]{4})\.[0-9A-F]{4}\.[0-9A-F]{4}\]")


def main(src, dst):
    singles = {}
    contractions = {}
    with open(src, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith("@"):
                continue
            cps, elems = line.split(";", 1)
            cps = tuple(int(c, 16) for c in cps.split())
            weights = [int(w, 16) for w in ELEMENT.findall(elems)]
            primaries = [w for w in weights if w != 0]
            if len(cps) == 1:
                singles[cps[0]] = primaries
            else:
                contractions[cps] = primaries
    out = bytearray(b"UCA9")
    out += struct.pack("<I", len(singles))
    for cp in sorted(singles):
        w = singles[cp]
        out += cp.to_bytes(3, "little") + bytes([len(w)])
        out += b"".join(struct.pack("<H", x) for x in w)
    out += struct.pack("<I", len(contractions))
    for cps in sorted(contractions):
        w = contractions[cps]
        out += bytes([len(cps)]) + b"".join(c.to_bytes(3, "little") for c in cps)
        out += bytes([len(w)]) + b"".join(struct.pack("<H", x) for x in w)
    with open(dst, "wb") as f:
        f.write(out)
    print(f"{len(singles)} puntos, {len(contractions)} contracciones, {len(out)} bytes")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
