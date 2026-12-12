use kabi_env::{Disk, Rng};
use std::io;

#[derive(Debug, Clone)]
enum Op {
    Write { offset: u64, data: Vec<u8> },
    SetLen(u64),
}

fn apply(buf: &mut Vec<u8>, op: &Op) {
    match op {
        Op::Write { offset, data } => {
            let start = *offset as usize;
            let end = start + data.len();
            if buf.len() < end {
                buf.resize(end, 0);
            }
            buf[start..end].copy_from_slice(data);
        }
        Op::SetLen(len) => buf.resize(*len as usize, 0),
    }
}

/// Disco simulado que modela qué sobrevive a una caída.
///
/// Guarda dos imágenes: la duradera (lo sincronizado) y la actual (lo que ve el
/// proceso). Al caer el nodo con [`SimDisk::crash`], sobrevive un prefijo aleatorio de
/// las operaciones no sincronizadas, y la siguiente puede quedar escrita a medias.
///
/// Limitación conocida: un disco real puede persistir las operaciones no sincronizadas
/// en cualquier orden, no solo como prefijo. Se modelará cuando el motor de
/// almacenamiento escriba fuera de un log de solo-añadir.
#[derive(Debug, Clone, Default)]
pub struct SimDisk {
    durable: Vec<u8>,
    current: Vec<u8>,
    pending: Vec<Op>,
    fail_next_sync: bool,
}

impl SimDisk {
    /// Disco vacío.
    pub fn new() -> Self {
        Self::default()
    }

    /// Hace que el próximo `sync` falle, como un `fsync` que devuelve `EIO`.
    pub fn fail_next_sync(&mut self) {
        self.fail_next_sync = true;
    }

    /// Quita los fallos programados.
    pub fn clear_faults(&mut self) {
        self.fail_next_sync = false;
    }

    /// Operaciones escritas pero aún no sincronizadas.
    pub fn unsynced_ops(&self) -> usize {
        self.pending.len()
    }

    /// Simula la caída del nodo: decide qué parte de lo no sincronizado sobrevive.
    pub fn crash(&mut self, rng: &mut Rng) {
        let pending = std::mem::take(&mut self.pending);
        let keep = rng.below(pending.len() as u64 + 1) as usize;
        for op in &pending[..keep] {
            apply(&mut self.durable, op);
        }
        // La primera operación que no sobrevive entera puede quedar rota a medias.
        if let Some(Op::Write { offset, data }) = pending.get(keep) {
            if !data.is_empty() && rng.chance(0.5) {
                let torn = rng.below(data.len() as u64) as usize;
                apply(
                    &mut self.durable,
                    &Op::Write {
                        offset: *offset,
                        data: data[..torn].to_vec(),
                    },
                );
            }
        }
        self.current = self.durable.clone();
        self.fail_next_sync = false;
    }
}

impl Disk for SimDisk {
    fn len(&self) -> u64 {
        self.current.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let start = offset as usize;
        let src = start
            .checked_add(buf.len())
            .and_then(|end| self.current.get(start..end))
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        buf.copy_from_slice(src);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let op = Op::Write {
            offset,
            data: data.to_vec(),
        };
        apply(&mut self.current, &op);
        self.pending.push(op);
        Ok(())
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        let op = Op::SetLen(len);
        apply(&mut self.current, &op);
        self.pending.push(op);
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        if self.fail_next_sync {
            self.fail_next_sync = false;
            return Err(io::Error::other("fallo de fsync simulado"));
        }
        for op in std::mem::take(&mut self.pending) {
            apply(&mut self.durable, &op);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(disk: &SimDisk) -> Vec<u8> {
        let mut buf = vec![0; disk.len() as usize];
        disk.read_at(0, &mut buf).unwrap();
        buf
    }

    #[test]
    fn synced_data_survives_crash() {
        let mut disk = SimDisk::new();
        disk.write_at(0, b"hola").unwrap();
        disk.sync().unwrap();
        disk.write_at(4, b" mundo").unwrap();
        disk.crash(&mut Rng::new(1));
        assert!(read_all(&disk).starts_with(b"hola"));
        assert_eq!(disk.unsynced_ops(), 0);
    }

    #[test]
    fn crash_keeps_a_prefix_of_unsynced_writes() {
        for seed in 0..200 {
            let mut disk = SimDisk::new();
            disk.write_at(0, b"aaaa").unwrap();
            disk.write_at(4, b"bbbb").unwrap();
            disk.crash(&mut Rng::new(seed));
            let data = read_all(&disk);
            assert!(b"aaaabbbb".starts_with(&data), "semilla {seed}: {data:?}");
        }
    }

    #[test]
    fn failed_sync_makes_nothing_durable() {
        let mut disk = SimDisk::new();
        disk.write_at(0, b"x").unwrap();
        disk.fail_next_sync();
        assert!(disk.sync().is_err());
        assert_eq!(disk.unsynced_ops(), 1);
    }
}
