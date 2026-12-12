//! Almacén de un nodo: buffer manager, log de redo, fichero de control y asignador de
//! páginas. Hace los checkpoints y la recuperación tras una caída.
//!
//! # Durabilidad
//!
//! - Toda modificación de páginas se registra en el log como una mini-transacción
//!   ([`crate::wal`]) antes de que la página pueda llegar a disco (regla WAL).
//! - Una operación es duradera cuando [`Store::sync`] devuelve su LSN o uno posterior.
//! - Las páginas rotas por una caída se restauran desde el doublewrite del buffer
//!   manager (estrategia de InnoDB) y después se les aplica el redo. Se descartó guardar
//!   imágenes completas en el log (PostgreSQL) porque el log será el de Raft y se
//!   replica a todos los nodos. En el clúster se añadirá la reparación de páginas desde
//!   otra réplica (SQL Server, Oracle).
//!
//! # Checkpoint
//!
//! 1. Se anota el LSN y el offset actuales del log: desde ahí empezará la recuperación.
//! 2. Se sincroniza el log, se escriben todas las páginas sucias y se sincronizan.
//! 3. Se escribe el fichero de control (dos copias alternas con CRC) y se sincroniza.
//!
//! # Recuperación
//!
//! Primero se restauran desde el doublewrite las páginas rotas o ausentes. Después se
//! leen los registros desde el offset del control y se aplican a cada página cuyo LSN
//! sea menor que el del registro (ARIES, de IBM: se repite la historia). Una imagen
//! completa (páginas nuevas y particiones) sustituye la página; un cambio pequeño exige
//! una página válida. Las páginas resultantes se escriben y la apertura termina con un
//! checkpoint.
//!
//! Límite actual: el log no se recorta; la recuperación solo lee desde el último
//! checkpoint, pero el fichero crece. Se recortará por segmentos.

use crate::btree::{self, PageAlloc};
use crate::buffer::{BufferConfig, BufferManager, Error, Result};
use crate::crc::crc32c;
use crate::page::{self, Lsn, PageId};
use crate::wal::{Redo, Wal};
use kabi_env::{Disk, Rng};
use std::collections::BTreeMap;

const CONTROL_SLOT: usize = 32;

/// Qué hizo la última recuperación.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecoveryStats {
    /// Registros del log leídos desde el último checkpoint.
    pub records: u64,
    /// Imágenes completas instaladas.
    pub images: u64,
    /// Cambios pequeños aplicados.
    pub deltas: u64,
    /// Páginas rotas o ausentes en disco restauradas desde el doublewrite.
    pub repaired: u64,
}

/// Almacén de un nodo. Ver la documentación del módulo.
#[derive(Debug)]
pub struct Store<D> {
    pub(crate) bm: BufferManager<D>,
    pub(crate) alloc: PageAlloc,
    wal: Wal<D>,
    control: D,
    control_seq: u64,
    poisoned: bool,
    recovery: RecoveryStats,
}

enum OnDisk {
    Valid(Vec<u8>),
    Missing,
    Corrupt,
}

fn read_page<D: Disk>(disks: &[D], pid: PageId, size: usize) -> Result<OnDisk> {
    let disk = &disks[usize::from(pid.class())];
    let offset = (pid.number() - 1) * size as u64;
    if offset + size as u64 > disk.len() {
        return Ok(OnDisk::Missing);
    }
    let mut buf = vec![0; size];
    disk.read_at(offset, &mut buf).map_err(Error::Io)?;
    Ok(match page::check(&buf, pid) {
        Ok(()) => OnDisk::Valid(buf),
        Err(page::Invalid::Missing) => OnDisk::Missing,
        Err(page::Invalid::Corrupt) => OnDisk::Corrupt,
    })
}

fn read_control<D: Disk>(control: &D) -> Result<Option<(u64, u64, Lsn)>> {
    let mut best: Option<(u64, u64, Lsn)> = None;
    for slot in 0..2 {
        let at = (slot * CONTROL_SLOT) as u64;
        if at + CONTROL_SLOT as u64 > control.len() {
            continue;
        }
        let mut b = [0u8; CONTROL_SLOT];
        control.read_at(at, &mut b).map_err(Error::Io)?;
        let crc = u32::from_le_bytes(b[0..4].try_into().expect("4"));
        if crc != crc32c(&b[8..]) {
            continue;
        }
        let field = |i: usize| u64::from_le_bytes(b[8 + i * 8..16 + i * 8].try_into().expect("8"));
        let (seq, offset, lsn) = (field(0), field(1), field(2));
        if seq > 0 && best.is_none_or(|(s, _, _)| seq > s) {
            best = Some((seq, offset, lsn));
        }
    }
    Ok(best)
}

impl<D: Disk> Store<D> {
    /// Abre el almacén (vacío o existente), recupera lo que haga falta y termina con un
    /// checkpoint. `data` lleva un disco por clase de tamaño.
    pub fn open(
        cfg: BufferConfig,
        mut data: Vec<D>,
        doublewrite: D,
        wal: D,
        control: D,
        rng: Rng,
    ) -> Result<Self> {
        let (seq, start, redo_lsn) = read_control(&control)?.unwrap_or((0, 0, 1));
        let (wal, records) = Wal::open(wal, start, redo_lsn)?;
        let page_size = |pid: PageId| cfg.base_page_size << pid.class();
        let mut stats = RecoveryStats {
            records: records.len() as u64,
            ..RecoveryStats::default()
        };
        // 1. Doublewrite: la copia más reciente de cada página que esté en la zona.
        let mut copies: BTreeMap<PageId, Vec<u8>> = BTreeMap::new();
        let mut at = 0u64;
        while at + 4 <= doublewrite.len() {
            let mut len = [0u8; 4];
            doublewrite.read_at(at, &mut len).map_err(Error::Io)?;
            let n = u32::from_le_bytes(len) as u64;
            if n < page::HEADER as u64 || at + 4 + n > doublewrite.len() {
                break;
            }
            let mut img = vec![0; n as usize];
            doublewrite.read_at(at + 4, &mut img).map_err(Error::Io)?;
            let pid = PageId::from_raw(page::get_u64(&img, 4))
                .filter(|p| p.class() < cfg.classes && img.len() == page_size(*p));
            let Some(pid) = pid.filter(|p| page::check(&img, *p).is_ok()) else {
                break;
            };
            if copies
                .get(&pid)
                .is_none_or(|c| page::lsn(c) < page::lsn(&img))
            {
                copies.insert(pid, img);
            }
            at += 4 + n;
        }
        for (pid, img) in copies {
            if !matches!(read_page(&data, pid, img.len())?, OnDisk::Valid(_)) {
                let offset = (pid.number() - 1) * img.len() as u64;
                data[usize::from(pid.class())]
                    .write_at(offset, &img)
                    .map_err(Error::Io)?;
                stats.repaired += 1;
            }
        }
        // 2. Redo.
        let mut max_number = vec![0u64; usize::from(cfg.classes)];
        let mut pages: BTreeMap<PageId, OnDisk> = BTreeMap::new();
        for rec in &records {
            for change in &rec.changes {
                let pid = change.pid();
                if pid.class() >= cfg.classes {
                    return Err(Error::Corrupt(pid));
                }
                let n = &mut max_number[usize::from(pid.class())];
                *n = (*n).max(pid.number());
                let slot = match pages.entry(pid) {
                    std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::btree_map::Entry::Vacant(e) => {
                        e.insert(read_page(&data, pid, page_size(pid))?)
                    }
                };
                let current = match &*slot {
                    OnDisk::Valid(b) => Some(page::lsn(b)),
                    _ => None,
                };
                match change {
                    Redo::Image { data: img, .. } => {
                        if current.is_none_or(|l| l < rec.lsn) {
                            *slot = OnDisk::Valid(img.clone());
                            stats.images += 1;
                        }
                    }
                    Redo::Put { .. } | Redo::Del { .. } => {
                        let OnDisk::Valid(buf) = slot else {
                            // Página rota sin copia en el doublewrite: no debería ocurrir.
                            return Err(Error::Corrupt(pid));
                        };
                        if page::lsn(buf) < rec.lsn {
                            btree::redo_apply(buf, change);
                            page::set_lsn(buf, rec.lsn);
                            stats.deltas += 1;
                        }
                    }
                }
            }
        }
        for (pid, page) in pages {
            if let OnDisk::Valid(mut buf) = page {
                page::seal(&mut buf);
                let offset = (pid.number() - 1) * buf.len() as u64;
                data[usize::from(pid.class())]
                    .write_at(offset, &buf)
                    .map_err(Error::Io)?;
            }
        }
        let mut alloc = PageAlloc::new(cfg.classes);
        for class in 0..cfg.classes {
            let size = (cfg.base_page_size << class) as u64;
            let on_disk = data[usize::from(class)].len().div_ceil(size);
            alloc.set_next(class, on_disk.max(max_number[usize::from(class)]) + 1);
        }
        let mut bm = BufferManager::new(cfg, data, rng).with_doublewrite(doublewrite);
        bm.set_durable_lsn(wal.durable_lsn());
        let mut store = Self {
            bm,
            alloc,
            wal,
            control,
            control_seq: seq,
            poisoned: false,
            recovery: stats,
        };
        store.checkpoint()?;
        Ok(store)
    }

    /// Qué hizo la recuperación al abrir.
    pub fn recovery_stats(&self) -> &RecoveryStats {
        &self.recovery
    }

    /// Buffer manager, para consultas y estadísticas.
    pub fn buffer(&self) -> &BufferManager<D> {
        &self.bm
    }

    /// Último LSN duradero del log.
    pub fn durable_lsn(&self) -> Lsn {
        self.wal.durable_lsn()
    }

    /// Hace duradero todo lo registrado hasta ahora y devuelve el último LSN duradero.
    pub fn sync(&mut self) -> Result<Lsn> {
        self.check_alive()?;
        let durable = self.wal.sync()?;
        self.bm.set_durable_lsn(durable);
        Ok(durable)
    }

    /// Checkpoint: ver la documentación del módulo.
    pub fn checkpoint(&mut self) -> Result<()> {
        self.check_alive()?;
        let begin = self.wal.next_lsn();
        let offset = self.wal.end();
        self.sync()?;
        self.bm.checkpoint()?;
        let seq = self.control_seq + 1;
        let mut b = [0u8; CONTROL_SLOT];
        b[8..16].copy_from_slice(&seq.to_le_bytes());
        b[16..24].copy_from_slice(&offset.to_le_bytes());
        b[24..32].copy_from_slice(&begin.to_le_bytes());
        let crc = crc32c(&b[8..]);
        b[0..4].copy_from_slice(&crc.to_le_bytes());
        let at = ((seq % 2) as usize * CONTROL_SLOT) as u64;
        let written = self
            .control
            .write_at(at, &b)
            .and_then(|()| self.control.sync());
        if let Err(e) = written {
            self.poisoned = true;
            return Err(Error::Io(e));
        }
        self.control_seq = seq;
        Ok(())
    }

    /// Devuelve los discos: datos (uno por clase), doublewrite, log y control.
    pub fn into_disks(self) -> (Vec<D>, D, D, D) {
        let (data, dw) = self.bm.into_parts();
        (
            data,
            dw.expect("doublewrite"),
            self.wal.into_disk(),
            self.control,
        )
    }

    /// Disco de doublewrite.
    pub fn doublewrite_disk_mut(&mut self) -> &mut D {
        self.bm.doublewrite_mut().expect("doublewrite")
    }

    /// Disco de datos de la clase `class`.
    pub fn data_disk_mut(&mut self, class: u8) -> &mut D {
        self.bm.disk_mut(class)
    }

    /// Disco del log.
    pub fn wal_disk_mut(&mut self) -> &mut D {
        self.wal.disk_mut()
    }

    /// Disco de control.
    pub fn control_disk_mut(&mut self) -> &mut D {
        &mut self.control
    }

    pub(crate) fn check_alive(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::Poisoned)
        } else {
            Ok(())
        }
    }

    /// LSN que llevará la próxima mini-transacción.
    pub(crate) fn next_lsn(&self) -> Lsn {
        self.wal.next_lsn()
    }

    /// Registra una mini-transacción con LSN `lsn`, que debe ser `next_lsn()`.
    pub(crate) fn log(&mut self, lsn: Lsn, changes: Vec<Redo>) -> Result<()> {
        assert_eq!(
            lsn,
            self.wal.next_lsn(),
            "LSN de mini-transacción fuera de orden"
        );
        self.wal.append(changes).map(|_| ())
    }
}
