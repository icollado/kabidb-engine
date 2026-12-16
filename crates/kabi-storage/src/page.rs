//! Identificadores y formato de página.
//!
//! Las páginas tienen tamaño variable, como en Umbra: la clase `k` mide
//! `tamaño_base << k`. Cada clase vive en su propio fichero, así que la posición de una
//! página es `(número - 1) * tamaño_de_su_clase`.
//!
//! Formato en disco (enteros en little-endian):
//!
//! | bytes    | campo                                                  | en disco            |
//! |----------|--------------------------------------------------------|---------------------|
//! | `0..16`  | etiqueta de AES-256-GCM (ceros sin cifrado)            | —                   |
//! | `16..24` | [`PageId`] de la propia página                         | en claro, autenticado |
//! | `24..32` | LSN de la última modificación                          | en claro, autenticado |
//! | `32..36` | clave de datos ([`crate::crypt::KeyId`]; 0 = sin cifrar) | en claro, autenticada |
//! | `36..60` | bytes aleatorios de la escritura (sal del KDF y nonce) | en claro, autenticados |
//! | `60..64` | CRC-32C de todos los demás bytes, ya cifrados          | en claro            |
//! | `64..66` | número de *swips* (referencias a hijas)                | cifrado             |
//! | `66..72` | reservado, a cero                                      | cifrado             |
//! | `72..`   | *swips*, 8 bytes cada uno, y después datos             | cifrado             |
//!
//! El CRC distingue los dos fallos posibles. Si no cuadra, la página se rompió en una
//! caída y se repara desde el doublewrite. Si cuadra pero la etiqueta no, la página se
//! manipuló o la clave es incorrecta: es un incidente de seguridad y no se repara solo
//! ([`Invalid::Tampered`]). El `PageId` detecta escrituras en la posición equivocada.
//!
//! En memoria la página está en claro y conserva la clave con la que se cifra: la de su
//! árbol ([`crate::crypt`]). La etiqueta, los bytes aleatorios y el CRC solo tienen
//! sentido en disco y se dejan a cero al leer. Una página cifrada con una clave ya
//! destruida es [`Invalid::Shredded`]: ilegible para siempre.

use crate::crc::crc32c_parts;
use crate::crypt::{self, Crypto, Keyring, NONCE_LEN, NonceBytes, TAG_LEN};

/// Número de secuencia del log (en el motor completo, el índice del log de Raft).
pub type Lsn = u64;

/// Tamaño de la cabecera de página.
pub const HEADER: usize = 72;

const PID_AT: usize = 16;
const LSN_AT: usize = 24;
const KEY_AT: usize = 32;
const NONCE_AT: usize = 36;
const CRC_AT: usize = 60;
const SWIPS_AT: usize = 64;
/// Bytes autenticados en claro.
const AAD: std::ops::Range<usize> = PID_AT..CRC_AT;
/// Primer byte cifrado.
const SEALED_FROM: usize = SWIPS_AT;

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
    pub const fn new(class: u8, number: u64) -> Self {
        assert!(class < MAX_CLASSES, "clase de página fuera de rango");
        assert!(
            number >= 1 && number <= NUMBER_MASK,
            "número de página fuera de rango"
        );
        Self(((class as u64) << CLASS_SHIFT) | number)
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
    usize::from(u16::from_le_bytes([buf[SWIPS_AT], buf[SWIPS_AT + 1]]))
}

pub(crate) fn lsn(buf: &[u8]) -> Lsn {
    get_u64(buf, LSN_AT)
}

pub(crate) fn set_lsn(buf: &mut [u8], lsn: Lsn) {
    put_u64(buf, LSN_AT, lsn);
}

/// `PageId` guardado en la cabecera (en disco está en claro).
pub(crate) fn stored_id(buf: &[u8]) -> u64 {
    get_u64(buf, PID_AT)
}

pub(crate) fn set_id(buf: &mut [u8], pid: PageId) {
    put_u64(buf, PID_AT, pid.raw());
}

pub(crate) fn swip_at(slot: usize) -> usize {
    HEADER + slot * SWIP
}

/// Clave con la que se cifra la página.
pub(crate) fn key(buf: &[u8]) -> crypt::KeyId {
    u32::from_le_bytes(buf[KEY_AT..NONCE_AT].try_into().expect("4 bytes"))
}

pub(crate) fn set_key(buf: &mut [u8], key: crypt::KeyId) {
    buf[KEY_AT..NONCE_AT].copy_from_slice(&key.to_le_bytes());
}

/// Prepara la cabecera de una página nueva (el resto debe estar a cero).
pub(crate) fn format(buf: &mut [u8], pid: PageId, swips: u16, lsn: Lsn, key: crypt::KeyId) {
    assert!(
        HEADER + usize::from(swips) * SWIP <= buf.len(),
        "{swips} swips no caben en una página de {} bytes",
        buf.len()
    );
    set_id(buf, pid);
    set_lsn(buf, lsn);
    set_key(buf, key);
    buf[SWIPS_AT..SWIPS_AT + 2].copy_from_slice(&swips.to_le_bytes());
}

fn page_crc(buf: &[u8]) -> u32 {
    crc32c_parts(&[&buf[..CRC_AT], &buf[CRC_AT + 4..]])
}

/// Prepara para disco una página en claro: la cifra con `crypto`, si lo hay, bajo la
/// clave de su cabecera, y escribe el CRC.
pub(crate) fn seal(buf: &mut [u8], crypto: Option<&mut Crypto>) {
    buf[..TAG_LEN].fill(0);
    match crypto {
        None => buf[KEY_AT..CRC_AT].fill(0),
        Some(c) => {
            let key = key(buf);
            assert_ne!(key, crypt::NO_KEY, "página sin clave en un almacén cifrado");
            let nonce = c.entropy.nonce();
            buf[NONCE_AT..CRC_AT].copy_from_slice(&nonce);
            let (head, body) = buf.split_at_mut(SEALED_FROM);
            let tag = c
                .ring
                .seal(key, crypt::PAGE_LABEL, &nonce, &head[AAD], body);
            head[..TAG_LEN].copy_from_slice(&tag);
        }
    }
    let crc = page_crc(buf);
    buf[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
}

/// Por qué una página leída de disco no vale.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Invalid {
    /// Todo ceros: nunca se escribió.
    Missing,
    /// Rota o ajena: se puede reparar desde el doublewrite o el log.
    Corrupt,
    /// El CRC cuadra pero la autenticación no: manipulada, de clave desconocida o sin
    /// cifrar en un almacén cifrado. No se repara.
    Tampered,
    /// Cifrada con una clave destruida: el contenido de un árbol ya liberado. Solo
    /// puede estar en una página libre; en un árbol vivo es manipulación.
    Shredded,
}

/// Comprueba una página leída de disco y, si está cifrada, la descifra en su sitio.
/// `keys` es `None` en un almacén sin cifrar.
pub(crate) fn check(buf: &mut [u8], pid: PageId, keys: Option<&Keyring>) -> Result<(), Invalid> {
    let stored = u32::from_le_bytes(buf[CRC_AT..CRC_AT + 4].try_into().expect("4 bytes"));
    if page_crc(buf) != stored {
        return Err(if buf.iter().all(|&b| b == 0) {
            Invalid::Missing
        } else {
            Invalid::Corrupt
        });
    }
    let key = u32::from_le_bytes(buf[KEY_AT..NONCE_AT].try_into().expect("4 bytes"));
    match (key, keys) {
        (crypt::NO_KEY, None) => {}
        // Sin cifrar en un almacén cifrado, o cifrada en uno que no lo está: alguien
        // ha puesto ahí una página que no escribió este almacén.
        (crypt::NO_KEY, Some(_)) | (_, None) => return Err(Invalid::Tampered),
        (key, Some(ring)) if ring.state(key) == crypt::Known::Shredded => {
            return Err(Invalid::Shredded);
        }
        (key, Some(ring)) => {
            let nonce: NonceBytes = buf[NONCE_AT..CRC_AT].try_into().expect("24 bytes");
            let tag: [u8; TAG_LEN] = buf[..TAG_LEN].try_into().expect("16 bytes");
            let (head, body) = buf.split_at_mut(SEALED_FROM);
            if !ring.open(key, crypt::PAGE_LABEL, &nonce, &head[AAD], &tag, body) {
                return Err(Invalid::Tampered);
            }
        }
    }
    let n = swip_count(buf);
    let sane = stored_id(buf) == pid.raw()
        && HEADER + n * SWIP <= buf.len()
        && (0..n).all(|i| get_u64(buf, swip_at(i)) & HOT == 0);
    if !sane {
        return Err(Invalid::Corrupt);
    }
    // En memoria, los campos de disco a cero; la clave se queda.
    buf[..TAG_LEN].fill(0);
    buf[NONCE_AT..SWIPS_AT].fill(0);
    debug_assert_eq!(CRC_AT - NONCE_AT, NONCE_LEN);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypt::{DATA_KEY, Entropy, KEY_LEN, Keyring};
    use kabi_env::Rng;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn crypto() -> Crypto {
        let mut keys = BTreeMap::new();
        keys.insert(DATA_KEY, zeroize::Zeroizing::new([4u8; KEY_LEN]));
        Crypto::new(Arc::new(Keyring::new(keys)), Entropy::seeded(Rng::new(3)))
    }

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
        assert_eq!(check(&mut buf.clone(), pid, None), Err(Invalid::Missing));
        format(&mut buf, pid, 2, 9, crypt::NO_KEY);
        buf[200] = 42;
        seal(&mut buf, None);
        assert_eq!(check(&mut buf.clone(), pid, None), Ok(()));
        assert_eq!(
            check(&mut buf.clone(), PageId::new(0, 4), None),
            Err(Invalid::Corrupt)
        );
        buf[201] = 1;
        assert_eq!(check(&mut buf.clone(), pid, None), Err(Invalid::Corrupt));
    }

    /// Página cifrada con `marker` en los datos, lista para disco.
    fn sealed(c: &mut Crypto, pid: PageId, marker: &[u8]) -> Vec<u8> {
        let mut buf = vec![0; 512];
        format(&mut buf, pid, 1, 9, DATA_KEY);
        buf[300..300 + marker.len()].copy_from_slice(marker);
        seal(&mut buf, Some(c));
        buf
    }

    #[test]
    fn encrypted_page_round_trips_and_hides_data() {
        let mut c = crypto();
        let pid = PageId::new(0, 3);
        let marker = b"TEXTO-TESTIGO-EN-CLARO";
        let disk = sealed(&mut c, pid, marker);
        assert!(
            !disk.windows(marker.len()).any(|w| w == marker),
            "texto en claro en disco"
        );
        let mut buf = disk.clone();
        assert_eq!(check(&mut buf, pid, Some(&c.ring)), Ok(()));
        assert_eq!(&buf[300..300 + marker.len()], marker);
        assert_eq!((lsn(&buf), swip_count(&buf)), (9, 1));
        // Dos escrituras de la misma página no se parecen.
        let again = sealed(&mut c, pid, marker);
        assert_ne!(disk[SEALED_FROM..], again[SEALED_FROM..]);
    }

    #[test]
    fn torn_and_tampered_pages_are_told_apart() {
        let mut c = crypto();
        let pid = PageId::new(0, 3);
        let disk = sealed(&mut c, pid, b"x");
        let ring = Arc::clone(&c.ring);
        // Rota: el CRC no cuadra.
        let mut torn = disk.clone();
        torn[400] ^= 1;
        assert_eq!(check(&mut torn, pid, Some(&ring)), Err(Invalid::Corrupt));
        // Manipulada: alguien cambia un byte y rehace el CRC.
        for at in [5, 20, 26, 40, 70, 400] {
            let mut t = disk.clone();
            t[at] ^= 1;
            let crc = page_crc(&t);
            t[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
            assert_eq!(
                check(&mut t, pid, Some(&ring)),
                Err(Invalid::Tampered),
                "byte {at}"
            );
        }
        // Una página sin cifrar puesta en un almacén cifrado, y al revés.
        let mut plain = vec![0; 512];
        format(&mut plain, pid, 1, 9, crypt::NO_KEY);
        seal(&mut plain, None);
        assert_eq!(
            check(&mut plain.clone(), pid, Some(&ring)),
            Err(Invalid::Tampered)
        );
        assert_eq!(check(&mut disk.clone(), pid, None), Err(Invalid::Tampered));
        // Otra clave.
        let mut keys = BTreeMap::new();
        keys.insert(DATA_KEY, zeroize::Zeroizing::new([5u8; KEY_LEN]));
        let other = Keyring::new(keys);
        assert_eq!(
            check(&mut disk.clone(), pid, Some(&other)),
            Err(Invalid::Tampered)
        );
    }

    #[test]
    fn a_page_under_a_destroyed_key_is_shredded() {
        let mut c = crypto();
        let pid = PageId::new(0, 3);
        let child = c.ring.allocate();
        c.ring
            .insert(child, zeroize::Zeroizing::new([8u8; KEY_LEN]));
        let mut buf = vec![0; 512];
        format(&mut buf, pid, 1, 9, child);
        buf[300] = 1;
        seal(&mut buf, Some(&mut c));
        let mut open = buf.clone();
        assert_eq!(check(&mut open, pid, Some(&c.ring)), Ok(()));
        assert_eq!(key(&open), child, "la clave se queda en memoria");
        c.ring.remove(child);
        assert_eq!(
            check(&mut buf.clone(), pid, Some(&c.ring)),
            Err(Invalid::Shredded)
        );
        // Una clave que nunca existió es manipulación.
        let mut forged = buf.clone();
        set_key(&mut forged, child + 5);
        let crc = page_crc(&forged);
        forged[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(
            check(&mut forged, pid, Some(&c.ring)),
            Err(Invalid::Tampered)
        );
    }

    #[test]
    fn an_old_copy_in_another_position_is_misplaced() {
        let mut c = crypto();
        let disk = sealed(&mut c, PageId::new(0, 3), b"x");
        let ring = Arc::clone(&c.ring);
        assert_eq!(
            check(&mut disk.clone(), PageId::new(0, 4), Some(&ring)),
            Err(Invalid::Corrupt)
        );
    }
}
