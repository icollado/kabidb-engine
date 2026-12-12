//! Almacén duradero del estado de Raft: un log de solo-añadir con registros verificados.
//!
//! Formato de cada registro: `longitud u32 LE | crc32c u32 LE | contenido`. Al abrir, se
//! leen registros hasta el primero incompleto o con checksum inválido (una escritura
//! rota por una caída) y el fichero se recorta ahí.
//!
//! Fase 0: el fichero crece sin límite. La compactación llegará con los snapshots.

use crate::{Entry, PersistOp, Term};
use kabi_env::{Disk, NodeId};
use kabi_storage::crc::crc32c;
use std::io;

const HEADER: usize = 8;
const TAG_HARD_STATE: u8 = 1;
const TAG_TRUNCATE: u8 = 2;
const TAG_APPEND: u8 = 3;

/// Estado recuperado de disco al arrancar.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Recovered {
    /// Último término persistido.
    pub term: Term,
    /// Voto emitido en ese término.
    pub vote: Option<NodeId>,
    /// Entradas del log, desde la 1.
    pub entries: Vec<Entry>,
}

/// Log duradero sobre un [`Disk`].
#[derive(Debug)]
pub struct LogStore<D> {
    disk: D,
    end: u64,
}

impl<D: Disk> LogStore<D> {
    /// Abre el almacén y recupera su estado. Recorta la cola rota si la hay.
    pub fn open(mut disk: D) -> io::Result<(Self, Recovered)> {
        let len = disk.len();
        let mut bytes = vec![0; len as usize];
        disk.read_at(0, &mut bytes)?;

        let mut recovered = Recovered::default();
        let mut pos = 0;
        while let Some((payload, next)) = next_record(&bytes, pos) {
            if !apply_record(&mut recovered, payload) {
                break;
            }
            pos = next;
        }
        if pos as u64 != len {
            disk.set_len(pos as u64)?;
            disk.sync()?;
        }
        Ok((
            Self {
                disk,
                end: pos as u64,
            },
            recovered,
        ))
    }

    /// Escribe los cambios (todavía no duraderos).
    pub fn write(&mut self, ops: &[PersistOp]) -> io::Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let mut buf = Vec::new();
        for op in ops {
            encode(op, &mut buf);
        }
        self.disk.write_at(self.end, &buf)?;
        self.end += buf.len() as u64;
        Ok(())
    }

    /// Hace duradero todo lo escrito. Si falla, el nodo debe detenerse.
    pub fn sync(&mut self) -> io::Result<()> {
        self.disk.sync()
    }

    /// Acceso al disco subyacente (para inyectar fallos en simulación).
    pub fn disk_mut(&mut self) -> &mut D {
        &mut self.disk
    }

    /// Devuelve el disco, por ejemplo para simular una caída y reabrirlo.
    pub fn into_disk(self) -> D {
        self.disk
    }
}

fn next_record(bytes: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let header = bytes.get(pos..pos.checked_add(HEADER)?)?;
    let len = u32::from_le_bytes(header[0..4].try_into().ok()?) as usize;
    let crc = u32::from_le_bytes(header[4..8].try_into().ok()?);
    let start = pos + HEADER;
    let end = start.checked_add(len)?;
    let payload = bytes.get(start..end)?;
    (crc32c(payload) == crc).then_some((payload, end))
}

fn put_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn read_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
}

fn encode(op: &PersistOp, buf: &mut Vec<u8>) {
    let start = buf.len();
    buf.extend_from_slice(&[0; HEADER]);
    match op {
        PersistOp::HardState { term, vote } => {
            buf.push(TAG_HARD_STATE);
            put_u64(buf, *term);
            put_u64(buf, vote.unwrap_or(0));
        }
        PersistOp::Truncate { from } => {
            buf.push(TAG_TRUNCATE);
            put_u64(buf, *from);
        }
        PersistOp::Append { index, entry } => {
            buf.push(TAG_APPEND);
            put_u64(buf, *index);
            put_u64(buf, entry.term);
            buf.extend_from_slice(&entry.data);
        }
    }
    let payload_len = (buf.len() - start - HEADER) as u32;
    let crc = crc32c(&buf[start + HEADER..]);
    buf[start..start + 4].copy_from_slice(&payload_len.to_le_bytes());
    buf[start + 4..start + 8].copy_from_slice(&crc.to_le_bytes());
}

/// Aplica un registro al estado. `false` si el registro no tiene sentido (se trata como
/// el final del log válido).
fn apply_record(state: &mut Recovered, payload: &[u8]) -> bool {
    let Some((&tag, rest)) = payload.split_first() else {
        return false;
    };
    match tag {
        TAG_HARD_STATE if rest.len() == 16 => {
            state.term = read_u64(rest, 0);
            let vote = read_u64(rest, 8);
            state.vote = (vote != 0).then_some(vote);
            true
        }
        TAG_TRUNCATE if rest.len() == 8 => {
            let from = read_u64(rest, 0);
            if from == 0 {
                return false;
            }
            state.entries.truncate((from - 1) as usize);
            true
        }
        TAG_APPEND if rest.len() >= 16 => {
            let index = read_u64(rest, 0);
            if index != state.entries.len() as u64 + 1 {
                return false;
            }
            state.entries.push(Entry {
                term: read_u64(rest, 8),
                data: rest[16..].to_vec(),
            });
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kabi_env::Rng;
    use kabi_sim::SimDisk;

    fn entry(term: Term, data: &[u8]) -> Entry {
        Entry {
            term,
            data: data.to_vec(),
        }
    }

    #[test]
    fn round_trip() {
        let (mut store, rec) = LogStore::open(SimDisk::new()).unwrap();
        assert_eq!(rec, Recovered::default());
        store
            .write(&[
                PersistOp::HardState {
                    term: 3,
                    vote: Some(2),
                },
                PersistOp::Append {
                    index: 1,
                    entry: entry(1, b"a"),
                },
                PersistOp::Append {
                    index: 2,
                    entry: entry(2, b"b"),
                },
                PersistOp::Truncate { from: 2 },
                PersistOp::Append {
                    index: 2,
                    entry: entry(3, b"c"),
                },
            ])
            .unwrap();
        store.sync().unwrap();
        let (_, rec) = LogStore::open(store.into_disk()).unwrap();
        assert_eq!(rec.term, 3);
        assert_eq!(rec.vote, Some(2));
        assert_eq!(rec.entries, vec![entry(1, b"a"), entry(3, b"c")]);
    }

    #[test]
    fn torn_tail_is_discarded_and_log_stays_usable() {
        for seed in 0..300 {
            let mut rng = Rng::new(seed);
            let (mut store, _) = LogStore::open(SimDisk::new()).unwrap();
            store
                .write(&[PersistOp::Append {
                    index: 1,
                    entry: entry(1, b"duradera"),
                }])
                .unwrap();
            store.sync().unwrap();
            store
                .write(&[
                    PersistOp::Append {
                        index: 2,
                        entry: entry(1, b"sin sync 1"),
                    },
                    PersistOp::Append {
                        index: 3,
                        entry: entry(1, b"sin sync 2"),
                    },
                ])
                .unwrap();
            let mut disk = store.into_disk();
            disk.crash(&mut rng);

            let (mut store, rec) = LogStore::open(disk).unwrap();
            assert_eq!(rec.entries[0], entry(1, b"duradera"), "semilla {seed}");
            assert!(rec.entries.len() <= 3);
            // Tras recuperar, se puede seguir añadiendo y reabrir.
            let next = rec.entries.len() as u64 + 1;
            store
                .write(&[PersistOp::Append {
                    index: next,
                    entry: entry(2, b"nueva"),
                }])
                .unwrap();
            store.sync().unwrap();
            let (_, rec2) = LogStore::open(store.into_disk()).unwrap();
            assert_eq!(rec2.entries.len() as u64, next, "semilla {seed}");
        }
    }
}
