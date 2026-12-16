//! Log de redo (WAL) local.
//!
//! Cada registro es una mini-transacción: todos los cambios de página de una operación
//! atómica del árbol (una inserción en hoja, o una partición con sus tres páginas).
//! El CRC cubre el registro entero, así que tras una caída una mini-transacción se
//! recupera completa o no se recupera.
//!
//! Formato de cada registro:
//!
//! `longitud u32 | crc32c u32 | clave u32 | bytes aleatorios (24) | contenido | etiqueta (16)`
//!
//! El contenido es `lsn u64 | número de cambios u32 | cambios`, cifrado con AES-256-GCM
//! y una clave propia derivada de la clave del log ([`crate::crypt`]); sin cifrado, la
//! clave es 0 y la etiqueta, ceros. Cada checkpoint estrena clave del log y destruye la
//! anterior: lo escrito antes del checkpoint, que la recuperación ya no lee, queda
//! ilegible aunque el fichero no se recorte. La autenticación cubre la clave, los bytes
//! aleatorios y el offset del registro, así que tampoco se puede mover un registro
//! válido a otra posición. El CRC cubre todo lo que le sigue: si no cuadra, el registro
//! quedó a medias en una caída y marca el final del log; si cuadra y la autenticación
//! no, el log se manipuló y la recuperación se detiene ([`Error::Tampered`]). Los LSN
//! son consecutivos; un registro con un LSN fuera de secuencia marca el final del log.
//!
//! En el clúster, el log de Raft hará este papel y este módulo quedará para el caso de
//! un nodo.

use crate::buffer::Error;
use crate::crc::crc32c;
use crate::crypt::{self, Crypto, KeyId, Keyring, NONCE_LEN, NonceBytes, TAG_LEN, Tamper};
use crate::page::{Lsn, PageId};
use kabi_env::Disk;

/// Longitud, CRC, clave y bytes aleatorios.
const FRAME: usize = 8 + 4 + NONCE_LEN;
const TAG_IMAGE: u8 = 1;
const TAG_PUT: u8 = 2;
const TAG_DEL: u8 = 3;
const TAG_FREE: u8 = 4;
const TAG_KEY_NEW: u8 = 5;
const TAG_KEY_RETIRE: u8 = 6;
const TAG_KEY_DROP: u8 = 7;

/// Cambio de una página dentro de una mini-transacción.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Redo {
    /// Imagen completa de la página (desswizzleada, sin CRC), ya con el LSN del registro.
    Image { pid: PageId, data: Vec<u8> },
    /// Inserta o sustituye `key → val` en una hoja.
    Put {
        pid: PageId,
        key: Vec<u8>,
        val: Vec<u8>,
    },
    /// Borra `key` de una hoja.
    Del { pid: PageId, key: Vec<u8> },
    /// La página pasa a la lista de páginas libres. No cambia la página.
    Free { pid: PageId },
    /// Clave nueva `id`, envuelta con su madre (0: la clave maestra).
    KeyNew {
        id: KeyId,
        parent: KeyId,
        wrapped: Vec<u8>,
    },
    /// La clave `id` se retira: se destruirá con su última hija.
    KeyRetire { id: KeyId },
    /// La clave `id` se destruye.
    KeyDrop { id: KeyId },
}

impl Redo {
    /// Página que cambia; `None` en los cambios de claves.
    pub(crate) fn pid(&self) -> Option<PageId> {
        match self {
            Redo::Image { pid, .. }
            | Redo::Put { pid, .. }
            | Redo::Del { pid, .. }
            | Redo::Free { pid } => Some(*pid),
            Redo::KeyNew { .. } | Redo::KeyRetire { .. } | Redo::KeyDrop { .. } => None,
        }
    }
}

/// Registro del log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    pub lsn: Lsn,
    pub changes: Vec<Redo>,
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

fn aad(key: u32, nonce: &NonceBytes, offset: u64) -> [u8; 4 + NONCE_LEN + 8] {
    let mut a = [0u8; 4 + NONCE_LEN + 8];
    a[..4].copy_from_slice(&key.to_le_bytes());
    a[4..4 + NONCE_LEN].copy_from_slice(nonce);
    a[4 + NONCE_LEN..].copy_from_slice(&offset.to_le_bytes());
    a
}

/// Registro listo para escribir en `offset`.
fn encode(rec: &Record, crypto: Option<(&mut Crypto, KeyId)>, offset: u64) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&rec.lsn.to_le_bytes());
    p.extend_from_slice(&(rec.changes.len() as u32).to_le_bytes());
    for c in &rec.changes {
        match c {
            Redo::Image { pid, data } => {
                p.push(TAG_IMAGE);
                p.extend_from_slice(&pid.raw().to_le_bytes());
                put_bytes(&mut p, data);
            }
            Redo::Put { pid, key, val } => {
                p.push(TAG_PUT);
                p.extend_from_slice(&pid.raw().to_le_bytes());
                put_bytes(&mut p, key);
                put_bytes(&mut p, val);
            }
            Redo::Del { pid, key } => {
                p.push(TAG_DEL);
                p.extend_from_slice(&pid.raw().to_le_bytes());
                put_bytes(&mut p, key);
            }
            Redo::Free { pid } => {
                p.push(TAG_FREE);
                p.extend_from_slice(&pid.raw().to_le_bytes());
            }
            Redo::KeyNew {
                id,
                parent,
                wrapped,
            } => {
                p.push(TAG_KEY_NEW);
                p.extend_from_slice(&id.to_le_bytes());
                p.extend_from_slice(&parent.to_le_bytes());
                put_bytes(&mut p, wrapped);
            }
            Redo::KeyRetire { id } => {
                p.push(TAG_KEY_RETIRE);
                p.extend_from_slice(&id.to_le_bytes());
            }
            Redo::KeyDrop { id } => {
                p.push(TAG_KEY_DROP);
                p.extend_from_slice(&id.to_le_bytes());
            }
        }
    }
    let (key, nonce, tag) = match crypto {
        None => (crypt::NO_KEY, [0u8; NONCE_LEN], [0u8; TAG_LEN]),
        Some((c, key)) => {
            assert_ne!(key, crypt::NO_KEY, "log cifrado sin clave");
            let nonce = c.entropy.nonce();
            let a = aad(key, &nonce, offset);
            let tag = c.ring.seal(key, crypt::LOG_LABEL, &nonce, &a, &mut p);
            (key, nonce, tag)
        }
    };
    let mut out = Vec::with_capacity(FRAME + p.len() + TAG_LEN);
    out.extend_from_slice(&(p.len() as u32).to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&key.to_le_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&p);
    out.extend_from_slice(&tag);
    let crc = crc32c(&out[8..]);
    out[4..8].copy_from_slice(&crc.to_le_bytes());
    out
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let n = u32::from_le_bytes(self.take(4)?.try_into().ok()?) as usize;
        Some(self.take(n)?.to_vec())
    }
}

fn decode(p: &[u8]) -> Option<Record> {
    let mut r = Reader { b: p, at: 0 };
    let lsn = r.u64()?;
    let n = u32::from_le_bytes(r.take(4)?.try_into().ok()?);
    let mut changes = Vec::with_capacity((n as usize).min(p.len() / 9));
    for _ in 0..n {
        let tag = r.take(1)?[0];
        match tag {
            TAG_KEY_NEW => {
                changes.push(Redo::KeyNew {
                    id: r.u32()?,
                    parent: r.u32()?,
                    wrapped: r.bytes()?,
                });
                continue;
            }
            TAG_KEY_RETIRE => {
                changes.push(Redo::KeyRetire { id: r.u32()? });
                continue;
            }
            TAG_KEY_DROP => {
                changes.push(Redo::KeyDrop { id: r.u32()? });
                continue;
            }
            _ => {}
        }
        let pid = PageId::from_raw(r.u64()?)?;
        changes.push(match tag {
            TAG_IMAGE => Redo::Image {
                pid,
                data: r.bytes()?,
            },
            TAG_PUT => Redo::Put {
                pid,
                key: r.bytes()?,
                val: r.bytes()?,
            },
            TAG_DEL => Redo::Del {
                pid,
                key: r.bytes()?,
            },
            TAG_FREE => Redo::Free { pid },
            _ => return None,
        });
    }
    (r.at == p.len()).then_some(Record { lsn, changes })
}

/// Log de redo sobre un disco de solo-añadir.
#[derive(Debug)]
pub(crate) struct Wal<D> {
    disk: D,
    crypto: Option<Crypto>,
    /// Clave con la que se cifran los registros nuevos.
    key: KeyId,
    end: u64,
    next_lsn: Lsn,
    durable_lsn: Lsn,
    poisoned: bool,
}

impl<D: Disk> Wal<D> {
    /// Abre el log y lee los registros desde `start` (offset en bytes). Los LSN deben
    /// empezar en `first_lsn` o después y ser consecutivos. Recorta y sincroniza la cola
    /// inválida que haya dejado una caída. Con `crypto`, los registros se descifran y
    /// los nuevos se cifran.
    pub fn open(
        mut disk: D,
        start: u64,
        first_lsn: Lsn,
        crypto: Option<Crypto>,
    ) -> Result<(Self, Vec<Record>), Error> {
        let len = disk.len();
        let mut buf = vec![0; len.saturating_sub(start) as usize];
        if !buf.is_empty() {
            disk.read_at(start, &mut buf).map_err(Error::Io)?;
        }
        let mut records = Vec::new();
        let mut at = 0usize;
        let mut expected: Option<Lsn> = None;
        let keys: Option<&Keyring> = crypto.as_ref().map(|c| &*c.ring);
        while let Some(frame) = buf.get(at..at + FRAME) {
            let n = u32::from_le_bytes(frame[0..4].try_into().expect("4")) as usize;
            let crc = u32::from_le_bytes(frame[4..8].try_into().expect("4"));
            let key = u32::from_le_bytes(frame[8..12].try_into().expect("4"));
            let nonce: NonceBytes = frame[12..FRAME].try_into().expect("24");
            let Some(whole) = buf.get(at..at + FRAME + n + TAG_LEN) else {
                break;
            };
            if crc32c(&whole[8..]) != crc {
                break;
            }
            let offset = start + at as u64;
            let tampered = Error::Tampered(Tamper::Log(offset));
            let mut payload = whole[FRAME..FRAME + n].to_vec();
            match (key, keys) {
                (crypt::NO_KEY, None) => {}
                (crypt::NO_KEY, Some(_)) | (_, None) => return Err(tampered),
                (key, Some(ring)) => {
                    let tag = &whole[FRAME + n..];
                    let a = aad(key, &nonce, offset);
                    if !ring.open(key, crypt::LOG_LABEL, &nonce, &a, tag, &mut payload) {
                        return Err(tampered);
                    }
                }
            }
            let Some(rec) = decode(&payload) else { break };
            let in_order = match expected {
                None => rec.lsn >= first_lsn,
                Some(e) => rec.lsn == e,
            };
            if !in_order {
                break;
            }
            expected = Some(rec.lsn + 1);
            at += FRAME + n + TAG_LEN;
            records.push(rec);
        }
        let end = start + at as u64;
        if end < len {
            disk.set_len(end).map_err(Error::Io)?;
            disk.sync().map_err(Error::Io)?;
        }
        let next_lsn = expected.unwrap_or(first_lsn).max(1);
        Ok((
            Self {
                disk,
                crypto,
                key: crypt::NO_KEY,
                end,
                next_lsn,
                durable_lsn: next_lsn - 1,
                poisoned: false,
            },
            records,
        ))
    }

    /// LSN que recibirá el próximo registro.
    pub fn next_lsn(&self) -> Lsn {
        self.next_lsn
    }

    /// Último LSN duradero.
    pub fn durable_lsn(&self) -> Lsn {
        self.durable_lsn
    }

    /// Cifra los registros nuevos con `key`.
    pub fn set_key(&mut self, key: KeyId) {
        self.key = key;
    }

    /// Offset donde empezará el próximo registro.
    pub fn end(&self) -> u64 {
        self.end
    }

    /// Escribe un registro con LSN `next_lsn()`. No sincroniza.
    pub fn append(&mut self, changes: Vec<Redo>) -> Result<Lsn, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let rec = Record {
            lsn: self.next_lsn,
            changes,
        };
        let key = self.key;
        let bytes = encode(&rec, self.crypto.as_mut().map(|c| (c, key)), self.end);
        if let Err(e) = self.disk.write_at(self.end, &bytes) {
            self.poisoned = true;
            return Err(Error::Io(e));
        }
        self.end += bytes.len() as u64;
        self.next_lsn += 1;
        Ok(rec.lsn)
    }

    /// Hace duradero todo lo escrito. Si falla, el log queda envenenado.
    pub fn sync(&mut self) -> Result<Lsn, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if self.durable_lsn + 1 < self.next_lsn {
            if let Err(e) = self.disk.sync() {
                self.poisoned = true;
                return Err(Error::Io(e));
            }
            self.durable_lsn = self.next_lsn - 1;
        }
        Ok(self.durable_lsn)
    }

    pub fn disk_mut(&mut self) -> &mut D {
        &mut self.disk
    }

    pub fn into_disk(self) -> D {
        self.disk
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_round_trip() {
        let rec = Record {
            lsn: 42,
            changes: vec![
                Redo::Image {
                    pid: PageId::new(0, 1),
                    data: vec![1, 2, 3],
                },
                Redo::Put {
                    pid: PageId::new(1, 9),
                    key: b"k".to_vec(),
                    val: vec![],
                },
                Redo::Del {
                    pid: PageId::new(0, 3),
                    key: b"x".to_vec(),
                },
                Redo::Free {
                    pid: PageId::new(2, 7),
                },
                Redo::KeyNew {
                    id: 9,
                    parent: 1,
                    wrapped: vec![4; 40],
                },
                Redo::KeyRetire { id: 3 },
                Redo::KeyDrop { id: 9 },
            ],
        };
        let bytes = encode(&rec, None, 0);
        assert_eq!(decode(&bytes[FRAME..bytes.len() - TAG_LEN]), Some(rec));
    }
}
