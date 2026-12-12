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
//! 3. Se escribe la lista de páginas libres en el fichero de control, en una zona que
//!    no pisa la del checkpoint anterior, y después el registro de control (dos copias
//!    alternas con CRC, que guardan también dónde está la lista y su CRC); se
//!    sincroniza una vez. Si la caída deja a medias la lista o el registro, su CRC no
//!    cuadra y la recuperación usa el checkpoint anterior, que sigue intacto porque el
//!    log no se recorta.
//!
//! # Páginas libres
//!
//! Las páginas que se liberan (hojas vaciadas o fusionadas, árboles borrados, cadenas
//! de desbordamiento sustituidas) van a una lista en memoria y se reutilizan antes de
//! hacer crecer el fichero, empezando por la de número más bajo. Liberar es un cambio
//! `Free` del log, dentro de la misma mini-transacción que deja la página sin
//! referencias, así que tras una caída una página nunca queda libre y referenciada a la
//! vez. La recuperación parte de la lista guardada en el checkpoint y repite el log: un
//! `Free` la añade y una imagen completa de la página (que es como se registra toda
//! página nueva) la quita. Es el esquema de InnoDB (lista de libres del espacio) con la
//! reutilización inmediata de SQL Server (GAM/PFS); Oracle y Db2 llevan el mismo
//! registro por extensiones.
//!
//! # Grupos atómicos
//!
//! [`Store::atomic`] junta varias operaciones (de uno o varios árboles) en una sola
//! mini-transacción: todas comparten LSN y van en un único registro del log. Sirve
//! para que, por ejemplo, borrar la entrada que apunta a un árbol y liberar sus páginas
//! no se puedan separar en una caída. Las páginas que toca el grupo no se pueden
//! escribir hasta que el grupo termina, así que un grupo debe caber en el pool.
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
use std::collections::{BTreeMap, BTreeSet};

/// Registro de control: `crc u32 | 0 u32 | seq | offset del log | LSN de inicio |
/// offset de la lista de libres | su longitud | su crc` (enteros u64 LE).
const CONTROL_SLOT: usize = 64;
/// Las listas de libres empiezan detrás de los dos registros de control.
const BLOB_START: u64 = 2 * CONTROL_SLOT as u64;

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
    /// Páginas libres tras la recuperación.
    pub free_pages: u64,
}

/// Almacén de un nodo. Ver la documentación del módulo.
#[derive(Debug)]
pub struct Store<D> {
    pub(crate) bm: BufferManager<D>,
    pub(crate) alloc: PageAlloc,
    wal: Wal<D>,
    control: D,
    control_seq: u64,
    /// Zona del fichero de control con la lista de libres del último checkpoint.
    blob: (u64, u64),
    free: BTreeSet<PageId>,
    group: Option<Group>,
    poisoned: bool,
    recovery: RecoveryStats,
}

/// Grupo atómico abierto: cambios acumulados con el LSN `lsn`.
#[derive(Debug)]
struct Group {
    depth: u32,
    changes: Vec<Redo>,
}

/// Estado guardado por un checkpoint.
struct Control {
    seq: u64,
    offset: u64,
    lsn: Lsn,
    blob: (u64, u64),
    free: BTreeSet<PageId>,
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

fn read_control<D: Disk>(control: &D) -> Result<Option<Control>> {
    let mut best: Option<Control> = None;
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
        let (blob_off, blob_len, blob_crc) = (field(3), field(4), field(5));
        if seq == 0 || best.as_ref().is_some_and(|c| c.seq >= seq) {
            continue;
        }
        if blob_len % 8 != 0 || blob_off.saturating_add(blob_len) > control.len() {
            continue;
        }
        let mut blob = vec![0u8; blob_len as usize];
        control.read_at(blob_off, &mut blob).map_err(Error::Io)?;
        if u64::from(crc32c(&blob)) != blob_crc {
            continue;
        }
        let mut free = BTreeSet::new();
        for raw in blob.chunks_exact(8) {
            let raw = u64::from_le_bytes(raw.try_into().expect("8"));
            let Some(pid) = PageId::from_raw(raw) else {
                return Err(Error::Corrupt(PageId::new(0, 1)));
            };
            free.insert(pid);
        }
        best = Some(Control {
            seq,
            offset,
            lsn,
            blob: (blob_off, blob_len),
            free,
        });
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
        let ctl = read_control(&control)?.unwrap_or(Control {
            seq: 0,
            offset: 0,
            lsn: 1,
            blob: (BLOB_START, 0),
            free: BTreeSet::new(),
        });
        let (seq, start, redo_lsn) = (ctl.seq, ctl.offset, ctl.lsn);
        let mut free = ctl.free;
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
            // Un registro puede cambiar varias veces la misma página (grupos atómicos):
            // se decide una sola vez, con el LSN previo al registro, si se aplica.
            let mut applies: BTreeMap<PageId, bool> = BTreeMap::new();
            for change in &rec.changes {
                let pid = change.pid();
                if pid.class() >= cfg.classes {
                    return Err(Error::Corrupt(pid));
                }
                let n = &mut max_number[usize::from(pid.class())];
                *n = (*n).max(pid.number());
                match change {
                    Redo::Free { .. } => {
                        free.insert(pid);
                        continue;
                    }
                    Redo::Image { .. } => {
                        free.remove(&pid);
                    }
                    _ => {}
                }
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
                let apply = *applies
                    .entry(pid)
                    .or_insert_with(|| current.is_none_or(|l| l < rec.lsn));
                if !apply {
                    continue;
                }
                match change {
                    Redo::Image { data: img, .. } => {
                        *slot = OnDisk::Valid(img.clone());
                        stats.images += 1;
                    }
                    Redo::Put { .. } | Redo::Del { .. } => {
                        let OnDisk::Valid(buf) = slot else {
                            // Página rota sin copia en el doublewrite: no debería ocurrir.
                            return Err(Error::Corrupt(pid));
                        };
                        btree::redo_apply(buf, change);
                        page::set_lsn(buf, rec.lsn);
                        stats.deltas += 1;
                    }
                    Redo::Free { .. } => unreachable!(),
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
        // Una página libre puede no estar en disco ni en el log desde el checkpoint (se
        // creó y se liberó antes de escribirse): también cuenta para el próximo número.
        for pid in &free {
            let n = &mut max_number[usize::from(pid.class())];
            *n = (*n).max(pid.number());
        }
        let mut alloc = PageAlloc::new(cfg.classes);
        for class in 0..cfg.classes {
            let size = (cfg.base_page_size << class) as u64;
            let on_disk = data[usize::from(class)].len().div_ceil(size);
            alloc.set_next(class, on_disk.max(max_number[usize::from(class)]) + 1);
        }
        let mut bm = BufferManager::new(cfg, data, rng).with_doublewrite(doublewrite);
        bm.set_durable_lsn(wal.durable_lsn());
        stats.free_pages = free.len() as u64;
        let mut store = Self {
            bm,
            alloc,
            wal,
            control,
            control_seq: seq,
            blob: ctl.blob,
            free,
            group: None,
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
        assert!(
            self.group.is_none(),
            "checkpoint dentro de un grupo atómico"
        );
        let begin = self.wal.next_lsn();
        let offset = self.wal.end();
        self.sync()?;
        self.bm.checkpoint()?;
        let blob: Vec<u8> = self
            .free
            .iter()
            .flat_map(|p| p.raw().to_le_bytes())
            .collect();
        let len = blob.len() as u64;
        // La lista nueva no pisa la vigente: antes de ella si cabe, si no detrás.
        let (active_off, active_len) = self.blob;
        let blob_off = if BLOB_START + len <= active_off || active_len == 0 {
            BLOB_START
        } else {
            active_off + active_len
        };
        let seq = self.control_seq + 1;
        let mut b = [0u8; CONTROL_SLOT];
        let fields = [seq, offset, begin, blob_off, len, u64::from(crc32c(&blob))];
        for (i, v) in fields.iter().enumerate() {
            b[8 + i * 8..16 + i * 8].copy_from_slice(&v.to_le_bytes());
        }
        let crc = crc32c(&b[8..]);
        b[0..4].copy_from_slice(&crc.to_le_bytes());
        let at = ((seq % 2) as usize * CONTROL_SLOT) as u64;
        let written = self
            .control
            .write_at(blob_off, &blob)
            .and_then(|()| self.control.write_at(at, &b))
            .and_then(|()| self.control.sync());
        if let Err(e) = written {
            self.poisoned = true;
            return Err(Error::Io(e));
        }
        self.control_seq = seq;
        self.blob = (blob_off, len);
        Ok(())
    }

    /// Ejecuta `op` como una sola mini-transacción: ver la documentación del módulo.
    /// Se pueden anidar. Si `op` falla después de haber cambiado páginas, el almacén
    /// queda envenenado (los cambios en memoria no se pueden deshacer) y hay que
    /// reabrirlo, que es lo mismo que una caída.
    pub fn atomic<T, E: From<Error>>(
        &mut self,
        op: impl FnOnce(&mut Self) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        self.check_alive()?;
        let before = match &mut self.group {
            Some(g) => {
                g.depth += 1;
                g.changes.len()
            }
            None => {
                self.group = Some(Group {
                    depth: 1,
                    changes: Vec::new(),
                });
                0
            }
        };
        let r = op(self);
        let g = self.group.as_mut().expect("grupo abierto");
        g.depth -= 1;
        let grew = g.changes.len() > before;
        let outermost = g.depth == 0;
        if r.is_err() && grew {
            self.poisoned = true;
        }
        if outermost {
            let g = self.group.take().expect("grupo abierto");
            if r.is_ok() && !g.changes.is_empty() {
                self.wal.append(g.changes)?;
            }
        }
        r
    }

    /// Reserva una página de la clase `class`: la libre de número más bajo o, si no hay,
    /// una nueva al final del fichero. Toda página reservada debe registrarse en el log
    /// con su imagen completa en la misma mini-transacción.
    pub(crate) fn allocate(&mut self, class: u8) -> PageId {
        let reused = self
            .free
            .range(PageId::new(class, 1)..)
            .next()
            .copied()
            .filter(|p| p.class() == class);
        match reused {
            Some(pid) => {
                self.free.remove(&pid);
                pid
            }
            None => self.alloc.allocate(class),
        }
    }

    /// Devuelve una página reservada que no llegó a crearse.
    pub(crate) fn unallocate(&mut self, pid: PageId) {
        if self.alloc.next(pid.class()) == pid.number() + 1 {
            self.alloc.set_next(pid.class(), pid.number());
        } else {
            self.free.insert(pid);
        }
    }

    /// Anota `pid` como libre y devuelve el cambio del log que lo registra, que debe ir
    /// en la mini-transacción que deja la página sin referencias.
    pub(crate) fn release_page(&mut self, pid: PageId) -> Redo {
        let fresh = self.free.insert(pid);
        assert!(fresh, "{pid:?} liberada dos veces");
        Redo::Free { pid }
    }

    /// Páginas libres.
    pub fn free_pages(&self) -> &BTreeSet<PageId> {
        &self.free
    }

    /// Último número de página asignado en la clase `class` (0 si ninguno).
    pub fn high_water(&self, class: u8) -> u64 {
        self.alloc.next(class) - 1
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

    /// Deja el almacén inservible tras un fallo a mitad de una modificación.
    pub(crate) fn poison(&mut self) {
        self.poisoned = true;
    }

    pub(crate) fn check_alive(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::Poisoned)
        } else {
            Ok(())
        }
    }

    /// LSN que llevará la próxima mini-transacción (dentro de un grupo, la del grupo).
    pub(crate) fn next_lsn(&self) -> Lsn {
        self.wal.next_lsn()
    }

    /// Registra una mini-transacción con LSN `lsn`, que debe ser `next_lsn()`. Dentro
    /// de un grupo atómico los cambios se acumulan en el registro del grupo.
    pub(crate) fn log(&mut self, lsn: Lsn, changes: Vec<Redo>) -> Result<()> {
        assert_eq!(
            lsn,
            self.wal.next_lsn(),
            "LSN de mini-transacción fuera de orden"
        );
        match &mut self.group {
            Some(g) => {
                g.changes.extend(changes);
                Ok(())
            }
            None => self.wal.append(changes).map(|_| ()),
        }
    }
}
