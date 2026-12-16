//! CRC-32C (Castagnoli), el mismo polinomio que usan iSCSI, ext4 y RocksDB.

const fn make_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0x82F6_3B78
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static TABLE: [u32; 256] = make_table();

/// CRC-32C de `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_parts(&[data])
}

/// CRC-32C de la concatenación de `parts`, sin copiarlos.
pub fn crc32c_parts(parts: &[&[u8]]) -> u32 {
    let mut c = !0u32;
    for data in parts {
        for &b in *data {
            c = TABLE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
        }
    }
    !c
}

#[cfg(test)]
mod tests {
    #[test]
    fn known_vector() {
        assert_eq!(super::crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(super::crc32c_parts(&[b"1234", b"", b"56789"]), 0xE306_9283);
    }
}
