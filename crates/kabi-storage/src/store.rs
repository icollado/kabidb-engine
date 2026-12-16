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
//!    alternas con CRC, que guardan también dónde está la lista y su CRC). La lista se
//!    sincroniza antes de escribir el registro, y el registro después. Si la caída deja
//!    a medias el registro, su CRC no cuadra y la recuperación usa el checkpoint
//!    anterior, que sigue intacto porque el log no se recorta; un registro entero
//!    siempre tiene su lista entera.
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
//! # Cifrado
//!
//! El fichero de control empieza con la cabecera de claves, en dos copias alternas con
//! CRC: si el almacén está cifrado, el identificador de la clave maestra y las claves
//! de datos envueltas con ella ([`crate::crypt`]). Se escribe al crear el almacén,
//! antes que nada. Con cifrado, páginas, doublewrite y log van cifrados y
//! autenticados, y cada registro de control lleva un código de autenticación (HMAC) que
//! cubre también la lista de libres: quien lo cambie, por ejemplo para hacer retroceder
//! el punto de recuperación, provoca [`Error::Tampered`]. Lo que queda en claro: la
//! cabecera de claves, la posición del log y del checkpoint, los números de página
//! libres y las cabeceras de página y de registro, todo autenticado salvo la cabecera
//! de claves, cuyas envolturas se autentican solas.
//!
//! Límite actual: el log no se recorta; la recuperación solo lee desde el último
//! checkpoint, pero el fichero crece. Se recortará por segmentos.

use crate::btree::{self, PageAlloc};
use crate::buffer::{BufferConfig, BufferManager, Error, Result};
use crate::crc::crc32c;
use crate::crypt::{self, Crypto, Encryption, KeyError, KeyId, Keyring, MAC_LEN, Secret, Tamper};
use crate::page::{self, Lsn, PageId};
use crate::wal::{Redo, Wal};
use kabi_env::{Disk, Rng};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Cada copia de la cabecera de claves: `crc u32 | 0 u32 | "KABIKEYS" | versión u32 |
/// seq u64 | cifrado u32 | longitud u16 e identificador de la clave maestra | número
/// u16 de claves | por clave: id u32, longitud u16 y envoltura`.
const KEYS_SLOT: usize = 4096;
const KEYS_MAGIC: &[u8; 8] = b"KABIKEYS";
const KEYS_VERSION: u32 = 1;
/// Los registros de control van detrás de las dos copias de la cabecera de claves.
const CONTROL_START: u64 = 2 * KEYS_SLOT as u64;
/// Registro de control: `crc u32 | 0 u32 | seq | offset del log | LSN de inicio |
/// offset de la lista de libres | su longitud | su crc` (enteros u64 LE), y el HMAC de
/// todo ello más la lista (ceros sin cifrado). Sin relleno: no queda ningún byte que
/// no cubran el CRC y el HMAC.
const CONTROL_SLOT: usize = MAC_AT + MAC_LEN;
const MAC_AT: usize = 56;
/// Las listas de libres empiezan detrás de los dos registros de control.
const BLOB_START: u64 = CONTROL_START + 2 * CONTROL_SLOT as u64;

/// Cabecera de claves leída del fichero de control.
struct KeyHeader {
    seq: u64,
    encrypted: bool,
    master: String,
    wrapped: Vec<(KeyId, Vec<u8>)>,
}

fn read_keys<D: Disk>(control: &D) -> Result<Option<KeyHeader>> {
    let mut best: Option<KeyHeader> = None;
    for slot in 0..2u64 {
        let at = slot * KEYS_SLOT as u64;
        if at + KEYS_SLOT as u64 > control.len() {
            continue;
        }
        let mut b = vec![0u8; KEYS_SLOT];
        control.read_at(at, &mut b).map_err(Error::Io)?;
        let crc = u32::from_le_bytes(b[0..4].try_into().expect("4"));
        if crc != crc32c(&b[8..]) || &b[8..16] != KEYS_MAGIC {
            continue;
        }
        let Some(h) = parse_keys(&b) else { continue };
        if best.as_ref().is_none_or(|c| c.seq < h.seq) {
            best = Some(h);
        }
    }
    Ok(best)
}

fn parse_keys(b: &[u8]) -> Option<KeyHeader> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?));
    if u32_at(16)? != KEYS_VERSION {
        return None;
    }
    let seq = u64::from_le_bytes(b.get(20..28)?.try_into().ok()?);
    let encrypted = u32_at(28)? & 1 == 1;
    let mut at = 32;
    let n = usize::from(u16_at(at)?);
    let master = String::from_utf8(b.get(at + 2..at + 2 + n)?.to_vec()).ok()?;
    at += 2 + n;
    let count = u16_at(at)?;
    at += 2;
    let mut wrapped = Vec::new();
    for _ in 0..count {
        let id = u32_at(at)?;
        let n = usize::from(u16_at(at + 4)?);
        wrapped.push((id, b.get(at + 6..at + 6 + n)?.to_vec()));
        at += 6 + n;
    }
    Some(KeyHeader {
        seq,
        encrypted,
        master,
        wrapped,
    })
}

fn write_keys<D: Disk>(control: &mut D, h: &KeyHeader) -> Result<()> {
    let mut b = vec![0u8; KEYS_SLOT];
    b[8..16].copy_from_slice(KEYS_MAGIC);
    b[16..20].copy_from_slice(&KEYS_VERSION.to_le_bytes());
    b[20..28].copy_from_slice(&h.seq.to_le_bytes());
    b[28..32].copy_from_slice(&u32::from(h.encrypted).to_le_bytes());
    let mut body = Vec::new();
    body.extend_from_slice(&(h.master.len() as u16).to_le_bytes());
    body.extend_from_slice(h.master.as_bytes());
    body.extend_from_slice(&(h.wrapped.len() as u16).to_le_bytes());
    for (id, w) in &h.wrapped {
        body.extend_from_slice(&id.to_le_bytes());
        body.extend_from_slice(&(w.len() as u16).to_le_bytes());
        body.extend_from_slice(w);
    }
    assert!(
        32 + body.len() <= KEYS_SLOT,
        "la cabecera de claves no cabe"
    );
    b[32..32 + body.len()].copy_from_slice(&body);
    let crc = crc32c(&b[8..]);
    b[0..4].copy_from_slice(&crc.to_le_bytes());
    let at = (h.seq % 2) * KEYS_SLOT as u64;
    control
        .write_at(at, &b)
        .and_then(|()| control.sync())
        .map_err(Error::Io)
}

/// Lee o crea la cabecera de claves y devuelve las claves de datos desenvueltas.
fn open_keys<D: Disk>(control: &mut D, enc: &mut Encryption) -> Result<Option<Arc<Keyring>>> {
    let header = match read_keys(control)? {
        Some(h) => h,
        // Sin cabecera solo puede estar un almacén nuevo (o una creación a medias): si
        // hay algo detrás, alguien la ha borrado o cambiado.
        None if control.len() > CONTROL_START => return Err(Error::Tampered(Tamper::Control)),
        None => {
            let h = match enc {
                Encryption::Off => KeyHeader {
                    seq: 1,
                    encrypted: false,
                    master: String::new(),
                    wrapped: Vec::new(),
                },
                Encryption::On { master, entropy } => {
                    let mut wrapped = Vec::new();
                    for id in [crypt::DATA_KEY, crypt::LOG_KEY] {
                        let dek = entropy.key();
                        wrapped.push((id, master.wrap(&dek).map_err(Error::Key)?));
                    }
                    KeyHeader {
                        seq: 1,
                        encrypted: true,
                        master: master.id().to_string(),
                        wrapped,
                    }
                }
            };
            write_keys(control, &h)?;
            h
        }
    };
    match enc {
        Encryption::Off if header.encrypted => Err(Error::Key(KeyError::Required)),
        Encryption::Off => Ok(None),
        Encryption::On { .. } if !header.encrypted => Err(Error::Key(KeyError::NotEncrypted)),
        Encryption::On { master, .. } => {
            if master.id() != header.master {
                return Err(Error::Key(KeyError::Rejected(format!(
                    "el almacén usa la clave maestra '{}', no '{}'",
                    header.master,
                    master.id()
                ))));
            }
            let mut keys: BTreeMap<KeyId, Secret> = BTreeMap::new();
            for (id, w) in &header.wrapped {
                keys.insert(*id, master.unwrap(w).map_err(Error::Key)?);
            }
            if !keys.contains_key(&crypt::DATA_KEY) || !keys.contains_key(&crypt::LOG_KEY) {
                return Err(Error::Tampered(Tamper::Control));
            }
            Ok(Some(Arc::new(Keyring::new(keys))))
        }
    }
}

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
    /// Claves de datos, si el almacén está cifrado (para el HMAC del control).
    keys: Option<Arc<Keyring>>,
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

fn read_page<D: Disk>(
    disks: &[D],
    pid: PageId,
    size: usize,
    keys: Option<&Keyring>,
) -> Result<OnDisk> {
    let disk = &disks[usize::from(pid.class())];
    let offset = (pid.number() - 1) * size as u64;
    if offset + size as u64 > disk.len() {
        return Ok(OnDisk::Missing);
    }
    let mut buf = vec![0; size];
    disk.read_at(offset, &mut buf).map_err(Error::Io)?;
    Ok(match page::check(&mut buf, pid, keys) {
        Ok(()) => OnDisk::Valid(buf),
        Err(page::Invalid::Missing) => OnDisk::Missing,
        Err(page::Invalid::Corrupt) => OnDisk::Corrupt,
        Err(page::Invalid::Tampered) => return Err(Error::Tampered(Tamper::Page(pid))),
    })
}

fn read_control<D: Disk>(control: &D, keys: Option<&Keyring>) -> Result<Option<Control>> {
    // El registro vigente es el de mayor secuencia con el CRC bien. El otro es el
    // anterior: su lista puede estar ya pisada por la de un checkpoint posterior, así
    // que no se mira.
    let mut newest: Option<[u8; CONTROL_SLOT]> = None;
    for slot in 0..2 {
        let at = CONTROL_START + (slot * CONTROL_SLOT) as u64;
        if at + CONTROL_SLOT as u64 > control.len() {
            continue;
        }
        let mut b = [0u8; CONTROL_SLOT];
        control.read_at(at, &mut b).map_err(Error::Io)?;
        let crc = u32::from_le_bytes(b[0..4].try_into().expect("4"));
        let seq = u64::from_le_bytes(b[8..16].try_into().expect("8"));
        if crc != crc32c(&b[8..]) || seq == 0 {
            continue;
        }
        let older =
            |n: &[u8; CONTROL_SLOT]| u64::from_le_bytes(n[8..16].try_into().expect("8")) < seq;
        if newest.as_ref().is_none_or(older) {
            newest = Some(b);
        }
    }
    let Some(b) = newest else { return Ok(None) };
    let field = |i: usize| u64::from_le_bytes(b[8 + i * 8..16 + i * 8].try_into().expect("8"));
    let (seq, offset, lsn) = (field(0), field(1), field(2));
    let (blob_off, blob_len, blob_crc) = (field(3), field(4), field(5));
    // El registro es entero (su CRC cuadra) y su lista se sincronizó antes que él: si la
    // lista no está o no cuadra, o el HMAC no cuadra, alguien cambió uno de los dos.
    let tampered = || Error::Tampered(Tamper::Control);
    if blob_len % 8 != 0 || blob_off.saturating_add(blob_len) > control.len() {
        return Err(tampered());
    }
    let mut blob = vec![0u8; blob_len as usize];
    control.read_at(blob_off, &mut blob).map_err(Error::Io)?;
    if u64::from(crc32c(&blob)) != blob_crc {
        return Err(tampered());
    }
    if let Some(ring) = keys
        && !ring.verify_mac(&[&b[8..MAC_AT], &blob], &b[MAC_AT..MAC_AT + MAC_LEN])
    {
        return Err(tampered());
    }
    let mut free = BTreeSet::new();
    for raw in blob.chunks_exact(8) {
        let raw = u64::from_le_bytes(raw.try_into().expect("8"));
        let Some(pid) = PageId::from_raw(raw) else {
            return Err(tampered());
        };
        free.insert(pid);
    }
    Ok(Some(Control {
        seq,
        offset,
        lsn,
        blob: (blob_off, blob_len),
        free,
    }))
}

impl<D: Disk> Store<D> {
    /// Abre el almacén (vacío o existente), recupera lo que haga falta y termina con un
    /// checkpoint. `data` lleva un disco por clase de tamaño. `enc` debe coincidir con
    /// cómo se creó el almacén: uno cifrado no se abre sin su clave maestra.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        cfg: BufferConfig,
        mut data: Vec<D>,
        doublewrite: D,
        wal: D,
        mut control: D,
        rng: Rng,
        mut enc: Encryption,
    ) -> Result<Self> {
        let keys = open_keys(&mut control, &mut enc)?;
        let mut crypto = match (&keys, enc) {
            (Some(ring), Encryption::On { entropy, .. }) => {
                Some(Crypto::new(Arc::clone(ring), entropy))
            }
            _ => None,
        };
        let ring = keys.as_deref();
        let ctl = read_control(&control, ring)?.unwrap_or(Control {
            seq: 0,
            offset: 0,
            lsn: 1,
            blob: (BLOB_START, 0),
            free: BTreeSet::new(),
        });
        let (seq, start, redo_lsn) = (ctl.seq, ctl.offset, ctl.lsn);
        let mut free = ctl.free;
        let wal_crypto = crypto.as_mut().map(Crypto::fork);
        let (wal, records) = Wal::open(wal, start, redo_lsn, wal_crypto)?;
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
            let pid = PageId::from_raw(page::stored_id(&img))
                .filter(|p| p.class() < cfg.classes && img.len() == page_size(*p));
            let Some(pid) = pid else { break };
            // Se comprueba una copia: lo que se restaura es la página tal como estaba en
            // disco, cifrada.
            match page::check(&mut img.clone(), pid, ring) {
                Ok(()) => {}
                Err(page::Invalid::Tampered) => {
                    return Err(Error::Tampered(Tamper::Page(pid)));
                }
                // Zona a medias por una caída: lo que sigue no vale.
                Err(_) => break,
            }
            if copies
                .get(&pid)
                .is_none_or(|c| page::lsn(c) < page::lsn(&img))
            {
                copies.insert(pid, img);
            }
            at += 4 + n;
        }
        for (pid, img) in copies {
            if !matches!(read_page(&data, pid, img.len(), ring)?, OnDisk::Valid(_)) {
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
                        e.insert(read_page(&data, pid, page_size(pid), ring)?)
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
                page::seal(&mut buf, crypto.as_mut());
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
        if let Some(c) = crypto {
            bm = bm.with_crypto(c);
        }
        bm.set_durable_lsn(wal.durable_lsn());
        stats.free_pages = free.len() as u64;
        let mut store = Self {
            bm,
            alloc,
            wal,
            control,
            keys,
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
        if let Some(ring) = &self.keys {
            let mac = ring.mac(&[&b[8..MAC_AT], &blob]);
            b[MAC_AT..MAC_AT + MAC_LEN].copy_from_slice(&mac);
        }
        let crc = crc32c(&b[8..]);
        b[0..4].copy_from_slice(&crc.to_le_bytes());
        let at = CONTROL_START + ((seq % 2) as usize * CONTROL_SLOT) as u64;
        // La lista se sincroniza antes de escribir el registro que la señala: así un
        // registro con el CRC bien siempre tiene su lista entera, y si no cuadra es que
        // alguien la cambió, no una caída.
        let written = self
            .control
            .write_at(blob_off, &blob)
            .and_then(|()| self.control.sync())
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
