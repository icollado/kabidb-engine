//! Identificadores y formato de página.
//!
//! Las páginas tienen tamaño variable, como en Umbra: la clase `k` mide
//! `tamaño_base << k`. Cada clase vive en su propio fichero, así que la posición de una
//! página es `(número - 1) * tamaño_de_su_clase`.
//!
//! Formato en disco (todo en little-endian):
//!
//! | bytes      | campo                                        |
//! |------------|----------------------------------------------|
//! | `0..4`     | CRC-32C de los bytes `4..` de la página      |
//! | `4..12`    | [`PageId`] de la propia página               |
//! | `12..20`   | LSN de la última modificación                |
//! | `20..22`   | número de *swips* (referencias a hijas)      |
//! | `22..32`   | reservado, a cero                            |
//! | `32..`     | *swips*, 8 bytes cada uno, y después datos   |
//!
//! El CRC detecta páginas rotas por una caída; el `PageId` detecta escrituras en la
//! posición equivocada. Cuando llegue el cifrado, el CRC se sustituirá por la etiqueta
//! de AES-256-GCM y el nonce ocupará la zona reservada (y algo más de cabecera).

use crate::crc::crc32c;

/// Número de secuencia del log (en el motor completo, el índice del log de Raft).
pub type Lsn = u64;

/// Tamaño de la cabecera de página.
pub const HEADER: usize = 32;

/// Bytes de un *swip* (referencia a página hija).
pub const SWIP: usize = 8;

/// Número máximo de clases de tamaño.
pub const MAX_CLASSES: u8 = 64;

const CLASS_SHIFT: u32 = 56;
const NUMBER_MASK: u64 = (1 << CLASS_SHIFT) - 1;

/// Bit que marca un *swip* apuntando a un marco en memoria. Nunca llega a disco.
pub(crate) const HOT: u64 = 1 << 63;

/// Identificador de página: clase de tamaño (6 bits) y número dentro de la clase (56
/// bits, desde 1). El valor 0 está reservado para "sin página" y el bit 63 para los
/// *swips* en memoria.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct PageId(u64);

impl PageId {
    /// Página `number` (desde 1) de la clase `class`.
    pub fn new(class: u8, number: u64) -> Self {
        assert!(class < MAX_CLASSES, "clase {class} fuera de rango");
        assert!(
            (1..=NUMBER_MASK).contains(&number),
            "número de página {number} fuera de rango"
        );
        Self((u64::from(class) << CLASS_SHIFT) | number)
    }

    /// Reconstruye un `PageId` de su forma cruda. `None` si no es válido.
    pub fn from_raw(raw: u64) -> Option<Self> {
        (raw & NUMBER_MASK != 0 && raw & HOT == 0 && raw >> CLASS_SHIFT < u64::from(MAX_CLASSES))
            .then_some(Self(raw))
    }

    /// Forma cruda, la que se guarda en disco.
    pub fn raw(self) -> u64 {
        self.0
    }

    /// Clase de tamaño.
    pub fn class(self) -> u8 {
        (self.0 >> CLASS_SHIFT) as u8
    }

    /// Número dentro de la clase, desde 1.
    pub fn number(self) -> u64 {
        self.0 & NUMBER_MASK
    }
}

pub(crate) fn get_u64(buf: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(buf[at..at + 8].try_into().expect("8 bytes"))
}

pub(crate) fn put_u64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn swip_count(buf: &[u8]) -> usize {
    usize::from(u16::from_le_bytes([buf[20], buf[21]]))
}

pub(crate) fn lsn(buf: &[u8]) -> Lsn {
    get_u64(buf, 12)
}

pub(crate) fn set_lsn(buf: &mut [u8], lsn: Lsn) {
    put_u64(buf, 12, lsn);
}

pub(crate) fn swip_at(slot: usize) -> usize {
    HEADER + slot * SWIP
}

/// Prepara la cabecera de una página nueva (el resto debe estar a cero).
pub(crate) fn format(buf: &mut [u8], pid: PageId, swips: u16, lsn: Lsn) {
    assert!(
        HEADER + usize::from(swips) * SWIP <= buf.len(),
        "{swips} swips no caben en una página de {} bytes",
        buf.len()
    );
    put_u64(buf, 4, pid.raw());
    set_lsn(buf, lsn);
    buf[20..22].copy_from_slice(&swips.to_le_bytes());
}

/// Escribe el CRC de la página.
pub(crate) fn seal(buf: &mut [u8]) {
    let crc = crc32c(&buf[4..]);
    buf[0..4].copy_from_slice(&crc.to_le_bytes());
}

/// Por qué una página leída de disco no vale.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Invalid {
    /// Todo ceros: nunca se escribió.
    Missing,
    /// Rota o ajena.
    Corrupt,
}

/// Comprueba una página leída de disco.
pub(crate) fn check(buf: &[u8], pid: PageId) -> Result<(), Invalid> {
    let stored = u32::from_le_bytes(buf[0..4].try_into().expect("4 bytes"));
    if crc32c(&buf[4..]) != stored {
        return Err(if buf.iter().all(|&b| b == 0) {
            Invalid::Missing
        } else {
            Invalid::Corrupt
        });
    }
    let n = swip_count(buf);
    let sane = get_u64(buf, 4) == pid.raw()
        && HEADER + n * SWIP <= buf.len()
        && (0..n).all(|i| get_u64(buf, swip_at(i)) & HOT == 0);
    if sane { Ok(()) } else { Err(Invalid::Corrupt) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_id_round_trip() {
        let pid = PageId::new(5, 1234);
        assert_eq!((pid.class(), pid.number()), (5, 1234));
        assert_eq!(PageId::from_raw(pid.raw()), Some(pid));
        assert_eq!(PageId::from_raw(0), None);
        assert_eq!(PageId::from_raw(HOT | 7), None);
    }

    #[test]
    fn check_detects_damage() {
        let pid = PageId::new(0, 3);
        let mut buf = vec![0; 256];
        assert_eq!(check(&buf, pid), Err(Invalid::Missing));
        format(&mut buf, pid, 2, 9);
        buf[200] = 42;
        seal(&mut buf);
        assert_eq!(check(&buf, pid), Ok(()));
        assert_eq!(check(&buf, PageId::new(0, 4)), Err(Invalid::Corrupt));
        buf[201] = 1;
        assert_eq!(check(&buf, pid), Err(Invalid::Corrupt));
    }
}
