//! Log de redo (WAL) local.
//!
//! Cada registro es una mini-transacción: todos los cambios de página de una operación
//! atómica del árbol (una inserción en hoja, o una partición con sus tres páginas).
//! El CRC cubre el registro entero, así que tras una caída una mini-transacción se
//! recupera completa o no se recupera.
//!
//! Formato: `longitud u32 LE | crc32c u32 LE | contenido`, y el contenido es
//! `lsn u64 | número de cambios u32 | cambios`. Los LSN son consecutivos; un registro con
//! un LSN fuera de secuencia marca el final del log.
//!
//! En el clúster, el log de Raft hará este papel y este módulo quedará para el caso de
//! un nodo.

use crate::buffer::Error;
use crate::crc::crc32c;
use crate::page::{Lsn, PageId};
use kabi_env::Disk;

const FRAME: usize = 8;
const TAG_IMAGE: u8 = 1;
const TAG_PUT: u8 = 2;
const TAG_DEL: u8 = 3;
const TAG_FREE: u8 = 4;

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
}

impl Redo {
    pub(crate) fn pid(&self) -> PageId {
        match self {
            Redo::Image { pid, .. }
            | Redo::Put { pid, .. }
            | Redo::Del { pid, .. }
            | Redo::Free { pid } => *pid,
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

fn encode(rec: &Record) -> Vec<u8> {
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
        }
    }
    let mut out = Vec::with_capacity(FRAME + p.len());
    out.extend_from_slice(&(p.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc32c(&p).to_le_bytes());
    out.extend_from_slice(&p);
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
    end: u64,
    next_lsn: Lsn,
    durable_lsn: Lsn,
    poisoned: bool,
}

impl<D: Disk> Wal<D> {
    /// Abre el log y lee los registros desde `start` (offset en bytes). Los LSN deben
    /// empezar en `first_lsn` o después y ser consecutivos. Recorta y sincroniza la cola
    /// inválida que haya dejado una caída.
    pub fn open(mut disk: D, start: u64, first_lsn: Lsn) -> Result<(Self, Vec<Record>), Error> {
        let len = disk.len();
        let mut buf = vec![0; len.saturating_sub(start) as usize];
        if !buf.is_empty() {
            disk.read_at(start, &mut buf).map_err(Error::Io)?;
        }
        let mut records = Vec::new();
        let mut at = 0usize;
        let mut expected: Option<Lsn> = None;
        while let Some(frame) = buf.get(at..at + FRAME) {
            let n = u32::from_le_bytes(frame[0..4].try_into().expect("4")) as usize;
            let crc = u32::from_le_bytes(frame[4..8].try_into().expect("4"));
            let Some(payload) = buf.get(at + FRAME..at + FRAME + n) else {
                break;
            };
            if crc32c(payload) != crc {
                break;
            }
            let Some(rec) = decode(payload) else { break };
            let in_order = match expected {
                None => rec.lsn >= first_lsn,
                Some(e) => rec.lsn == e,
            };
            if !in_order {
                break;
            }
            expected = Some(rec.lsn + 1);
            at += FRAME + n;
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
        let bytes = encode(&rec);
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
            ],
        };
        let bytes = encode(&rec);
        assert_eq!(decode(&bytes[FRAME..]), Some(rec));
    }
}
