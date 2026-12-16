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
//! CRC: si el almacén está cifrado, el identificador de la clave maestra y la clave del
//! sistema envuelta con ella ([`crate::crypt`]). Se escribe al crear el almacén, antes
//! que nada.
//!
//! # Jerarquía de claves y borrado por destrucción
//!
//! - **Clave maestra** (fuera del nodo) → **clave del sistema** (cabecera de claves) y
//!   **claves de esquema** ([`Store::create_key`] sin madre).
//! - **Clave del sistema** → árboles del sistema y del catálogo, y la **clave del log**.
//! - **Clave de esquema** → una **clave por árbol** (tabla o índice), que cifra sus
//!   páginas, sus cadenas de desbordamiento y sus versiones anteriores
//!   ([`Store::seal_value`]).
//!
//! Las claves nuevas y las destruidas van al log en la misma mini-transacción que el
//! árbol que las usa; el checkpoint guarda el directorio de claves (envueltas, con su
//! madre) junto a la lista de libres, bajo el mismo HMAC. Liberar un árbol destruye su
//! clave ([`Store::key_state`] pasa a `Pending`). El siguiente checkpoint completa la
//! destrucción ([`KeyState::Shredded`]): escribe un directorio sin ella, estrena clave
//! del log, olvida la anterior y pone a cero las listas y directorios viejos del
//! fichero de control. Desde ese momento no queda en el nodo ninguna copia legible de
//! la clave: ni en el control, ni en el log (cifrado con claves del log ya olvidadas),
//! ni en las páginas, que siguen ahí pero cifradas con ella. Una clave de esquema
//! retirada ([`Store::retire_key`]) se destruye con su última hija. Con cifrado, páginas, doublewrite y log van cifrados y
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
use crate::crypt::{
    self, Crypto, Encryption, KeyError, KeyId, Keyring, MAC_LEN, MasterKey, NONCE_LEN, Secret,
    TAG_LEN, Tamper,
};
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
const KEYS_VERSION: u32 = 2;
/// Los registros de control van detrás de las dos copias de la cabecera de claves.
const CONTROL_START: u64 = 2 * KEYS_SLOT as u64;
/// Registro de control: `crc u32 | 0 u32 | seq | offset del log | LSN de inicio |
/// offset del bloque de estado | su longitud | su crc` (enteros u64 LE), y el HMAC de
/// todo ello más el bloque (ceros sin cifrado). El bloque de estado lleva la lista de
/// libres y el directorio de claves ([`encode_blob`]). Sin relleno: no queda ningún byte que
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
                    let dek = entropy.key();
                    let wrapped = vec![(crypt::DATA_KEY, master.wrap(&dek).map_err(Error::Key)?)];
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
            if keys.len() != 1 || !keys.contains_key(&crypt::DATA_KEY) {
                return Err(Error::Tampered(Tamper::Control));
            }
            Ok(Some(Arc::new(Keyring::new(keys))))
        }
    }
}

/// Clave del directorio, envuelta con su madre.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DirEntry {
    /// Clave madre; [`MASTER`] si la envuelve la clave maestra.
    parent: KeyId,
    wrapped: Vec<u8>,
    /// Retirada: se destruye con su última hija.
    retired: bool,
}

/// Madre de las claves envueltas con la clave maestra.
const MASTER: KeyId = 0;

/// Estado de una clave, para la vista del estado de los borrados.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    /// Almacén sin cifrar: no hay clave que destruir.
    None,
    /// En uso.
    Live,
    /// Retirada: se destruirá con su última hija.
    Retired,
    /// Destruida desde el último checkpoint: aún queda una copia envuelta en el
    /// control o en el log. El próximo checkpoint la elimina.
    Pending,
    /// Destruida: no queda en el nodo ninguna copia legible.
    Shredded,
}

/// Bloque de estado del checkpoint: `número de libres u64 | libres u64... | próxima
/// clave u32 | clave del log u32 | número de claves u32 | por clave: id u32, madre u32,
/// retirada u8, longitud u16 y envoltura`.
fn encode_blob(
    free: &BTreeSet<PageId>,
    next_key: KeyId,
    log_key: KeyId,
    dir: &BTreeMap<KeyId, DirEntry>,
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(free.len() as u64).to_le_bytes());
    for p in free {
        b.extend_from_slice(&p.raw().to_le_bytes());
    }
    b.extend_from_slice(&next_key.to_le_bytes());
    b.extend_from_slice(&log_key.to_le_bytes());
    b.extend_from_slice(&(dir.len() as u32).to_le_bytes());
    for (id, e) in dir {
        b.extend_from_slice(&id.to_le_bytes());
        b.extend_from_slice(&e.parent.to_le_bytes());
        b.push(u8::from(e.retired));
        b.extend_from_slice(&(e.wrapped.len() as u16).to_le_bytes());
        b.extend_from_slice(&e.wrapped);
    }
    b
}

/// Contenido de un bloque de estado.
struct Blob {
    free: BTreeSet<PageId>,
    next_key: KeyId,
    log_key: KeyId,
    dir: BTreeMap<KeyId, DirEntry>,
}

fn decode_blob(b: &[u8]) -> Option<Blob> {
    let mut at = 0usize;
    let mut take = |n: usize| -> Option<&[u8]> {
        let s = b.get(at..at.checked_add(n)?)?;
        at += n;
        Some(s)
    };
    let n = u64::from_le_bytes(take(8)?.try_into().ok()?);
    let mut free = BTreeSet::new();
    for _ in 0..n {
        free.insert(PageId::from_raw(u64::from_le_bytes(
            take(8)?.try_into().ok()?,
        ))?);
    }
    let next_key = u32::from_le_bytes(take(4)?.try_into().ok()?);
    let log_key = u32::from_le_bytes(take(4)?.try_into().ok()?);
    let count = u32::from_le_bytes(take(4)?.try_into().ok()?);
    let mut dir = BTreeMap::new();
    for _ in 0..count {
        let id = u32::from_le_bytes(take(4)?.try_into().ok()?);
        let parent = u32::from_le_bytes(take(4)?.try_into().ok()?);
        let retired = match take(1)?[0] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let len = usize::from(u16::from_le_bytes(take(2)?.try_into().ok()?));
        let wrapped = take(len)?.to_vec();
        // Toda madre es anterior a su hija y está en el directorio (o es la maestra o
        // la del sistema).
        let parent_ok = parent == MASTER
            || parent == crypt::DATA_KEY
            || (parent < id && dir.contains_key(&parent));
        if id <= crypt::DATA_KEY || id >= next_key || !parent_ok {
            return None;
        }
        dir.insert(
            id,
            DirEntry {
                parent,
                wrapped,
                retired,
            },
        );
    }
    let log_ok = log_key == crypt::NO_KEY || dir.contains_key(&log_key);
    (at == b.len() && log_ok).then_some(Blob {
        free,
        next_key,
        log_key,
        dir,
    })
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
    /// Claves de datos, si el almacén está cifrado.
    keys: Option<Arc<Keyring>>,
    /// Clave maestra y aleatoriedad para claves nuevas y valores sellados.
    master: Option<Arc<dyn MasterKey>>,
    crypto: Option<Crypto>,
    /// Directorio de claves: todas las vivas salvo la del sistema.
    dir: BTreeMap<KeyId, DirEntry>,
    /// Clave del log en uso.
    log_key: KeyId,
    /// Claves destruidas desde el último checkpoint, con el LSN de la destrucción.
    pending: BTreeMap<KeyId, Lsn>,
    /// El próximo checkpoint pone a cero todo el fichero de control fuera de su bloque
    /// (tras abrir, puede quedar un bloque viejo de antes de una caída).
    scrub_all: bool,
    /// Páginas liberadas que aún pueden tener su contenido en disco: el próximo
    /// checkpoint las pone a cero.
    unscrubbed: BTreeSet<PageId>,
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
    state: Blob,
}

enum OnDisk {
    Valid(Vec<u8>),
    Missing,
    Corrupt,
}

/// `free`: lista libre del checkpoint del que parte la recuperación. Solo ahí puede
/// quedar una página cifrada con una clave destruida (una caída entre el checkpoint y su
/// borrado seguro); en cualquier otra página es alguien que cambió la clave de la
/// cabecera para hacerla pasar por libre.
fn read_page<D: Disk>(
    disks: &[D],
    pid: PageId,
    size: usize,
    keys: Option<&Keyring>,
    free: &BTreeSet<PageId>,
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
        // Cifrada con una clave destruida: contenido de una página libre, como ausente.
        Err(page::Invalid::Missing) => OnDisk::Missing,
        Err(page::Invalid::Shredded) if free.contains(&pid) => OnDisk::Missing,
        Err(page::Invalid::Shredded) => return Err(Error::Tampered(Tamper::Page(pid))),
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
    if blob_off < BLOB_START || blob_off.saturating_add(blob_len) > control.len() {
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
    let state = decode_blob(&blob).ok_or_else(tampered)?;
    // Sin cifrado no puede haber claves; con cifrado, hay clave del log.
    if (keys.is_none() && (state.log_key != crypt::NO_KEY || !state.dir.is_empty()))
        || (keys.is_some() && state.log_key == crypt::NO_KEY)
    {
        return Err(tampered());
    }
    Ok(Some(Control {
        seq,
        offset,
        lsn,
        blob: (blob_off, blob_len),
        state,
    }))
}

fn value_aad(key: KeyId, aad: &[u8]) -> Vec<u8> {
    let mut a = key.to_le_bytes().to_vec();
    a.extend_from_slice(aad);
    a
}

/// Desenvuelve una clave del directorio con su madre.
fn unwrap_key(ring: &Keyring, master: Option<&dyn MasterKey>, e: &DirEntry) -> Result<Secret> {
    if e.parent == MASTER {
        let m = master.ok_or(Error::Key(KeyError::Required))?;
        m.unwrap(&e.wrapped).map_err(Error::Key)
    } else {
        ring.unwrap(e.parent, &e.wrapped)
            .ok_or(Error::Tampered(Tamper::Control))
    }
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
        let (master, mut crypto) = match (&keys, enc) {
            (Some(ring), Encryption::On { master, entropy }) => {
                (Some(master), Some(Crypto::new(Arc::clone(ring), entropy)))
            }
            _ => (None, None),
        };
        let ring = keys.as_deref();
        let ctl = read_control(&control, ring)?.unwrap_or(Control {
            seq: 0,
            offset: 0,
            lsn: 1,
            blob: (BLOB_START, 0),
            state: Blob {
                free: BTreeSet::new(),
                next_key: crypt::DATA_KEY + 1,
                log_key: crypt::NO_KEY,
                dir: BTreeMap::new(),
            },
        });
        let (seq, start, redo_lsn) = (ctl.seq, ctl.offset, ctl.lsn);
        let Blob {
            mut free,
            next_key,
            log_key,
            mut dir,
        } = ctl.state;
        let shreddable = free.clone();
        // Claves del directorio: cada madre va antes que sus hijas.
        if let Some(r) = ring {
            r.set_next(next_key);
            for (&id, e) in &dir {
                let key = unwrap_key(r, master.as_deref(), e)?;
                r.insert(id, key);
            }
        }
        let wal_crypto = crypto.as_mut().map(Crypto::fork);
        let (mut wal, records) = Wal::open(wal, start, redo_lsn, wal_crypto)?;
        wal.set_key(log_key);
        let page_size = |pid: PageId| cfg.base_page_size << pid.class();
        let mut stats = RecoveryStats {
            records: records.len() as u64,
            ..RecoveryStats::default()
        };
        // 0. Claves creadas y destruidas desde el checkpoint. Las destruidas siguen en
        // el anillo durante el redo (un cambio anterior a la destrucción puede
        // necesitarlas) y se olvidan al final.
        let mut pending: BTreeMap<KeyId, Lsn> = BTreeMap::new();
        for rec in &records {
            for change in &rec.changes {
                match change {
                    Redo::KeyNew {
                        id,
                        parent,
                        wrapped,
                    } => {
                        let r = ring.ok_or(Error::Tampered(Tamper::Control))?;
                        let e = DirEntry {
                            parent: *parent,
                            wrapped: wrapped.clone(),
                            retired: false,
                        };
                        let known = *parent == MASTER
                            || *parent == crypt::DATA_KEY
                            || dir.contains_key(parent)
                            || pending.contains_key(parent);
                        if !known || r.state(*id) != crypt::Known::Unknown {
                            return Err(Error::Tampered(Tamper::Control));
                        }
                        let key = unwrap_key(r, master.as_deref(), &e)?;
                        r.insert(*id, key);
                        dir.insert(*id, e);
                    }
                    Redo::KeyRetire { id } => {
                        if let Some(e) = dir.get_mut(id) {
                            e.retired = true;
                        }
                    }
                    Redo::KeyDrop { id } => {
                        dir.remove(id);
                        pending.insert(*id, rec.lsn);
                    }
                    _ => {}
                }
            }
        }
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
            at += 4 + n;
            // Se comprueba una copia: lo que se restaura es la página tal como estaba en
            // disco, cifrada.
            match page::check(&mut img.clone(), pid, ring) {
                Ok(()) => {}
                Err(page::Invalid::Tampered) => {
                    return Err(Error::Tampered(Tamper::Page(pid)));
                }
                // Copia de una página de un árbol ya liberado: no sirve. Solo puede serlo
                // una página libre en el checkpoint.
                Err(page::Invalid::Shredded) if shreddable.contains(&pid) => continue,
                Err(page::Invalid::Shredded) => {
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
        }
        for (pid, img) in copies {
            if !matches!(
                read_page(&data, pid, img.len(), ring, &shreddable)?,
                OnDisk::Valid(_)
            ) {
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
                let Some(pid) = change.pid() else { continue };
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
                        e.insert(read_page(&data, pid, page_size(pid), ring, &shreddable)?)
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
                    _ => unreachable!(),
                }
            }
        }
        for (pid, page) in pages {
            if let OnDisk::Valid(mut buf) = page {
                // Una página cuya clave se destruyó pertenece a un árbol liberado.
                if pending.contains_key(&page::key(&buf)) {
                    continue;
                }
                if ring.is_some_and(|r| r.state(page::key(&buf)) != crypt::Known::Live) {
                    return Err(Error::Tampered(Tamper::Page(pid)));
                }
                page::seal(&mut buf, crypto.as_mut());
                let offset = (pid.number() - 1) * buf.len() as u64;
                data[usize::from(pid.class())]
                    .write_at(offset, &buf)
                    .map_err(Error::Io)?;
            }
        }
        if let Some(r) = ring {
            for id in pending.keys() {
                r.remove(*id);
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
        let own = crypto.as_mut().map(Crypto::fork);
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
            master,
            crypto: own,
            dir,
            log_key,
            pending,
            scrub_all: true,
            // Tras abrir no se sabe qué páginas libres se borraron ya: todas.
            unscrubbed: free.clone(),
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
        // Clave del log nueva, envuelta con la del sistema. Los registros desde `offset`
        // se escribirán todos con ella: durante el checkpoint no se registra nada.
        let mut dir = self.dir.clone();
        let mut new_log = crypt::NO_KEY;
        let mut next_key = crypt::NO_KEY;
        if let (Some(ring), Some(c)) = (&self.keys, &mut self.crypto) {
            new_log = ring.allocate();
            let secret = c.entropy.key();
            let wrapped = ring
                .wrap(crypt::DATA_KEY, &secret)
                .expect("clave del sistema");
            ring.insert(new_log, secret);
            dir.remove(&self.log_key);
            dir.insert(
                new_log,
                DirEntry {
                    parent: crypt::DATA_KEY,
                    wrapped,
                    retired: false,
                },
            );
            next_key = ring.next_id();
        }
        let blob = encode_blob(&self.free, next_key, new_log, &dir);
        let len = blob.len() as u64;
        // El bloque nuevo no pisa el vigente: antes de él si cabe, si no detrás.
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
        // El bloque se sincroniza antes de escribir el registro que lo señala: así un
        // registro con el CRC bien siempre tiene su bloque entero, y si no cuadra es que
        // alguien lo cambió, no una caída.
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
        // El checkpoint es duradero: la recuperación ya no lee nada anterior. Se olvida
        // la clave del log vieja y se borran los bloques viejos, que guardaban claves
        // ya destruidas y la clave del log vieja.
        if let Some(ring) = &self.keys {
            ring.remove(self.log_key);
        }
        self.log_key = new_log;
        self.wal.set_key(new_log);
        self.dir = dir;
        let stale: Vec<(u64, u64)> = if self.scrub_all {
            let end = self.control.len();
            vec![(BLOB_START, blob_off), ((blob_off + len).min(end), end)]
        } else {
            vec![(active_off, active_off + active_len)]
        };
        let scrubbed = stale
            .into_iter()
            .filter(|(from, to)| from < to)
            .try_for_each(|(from, to)| {
                self.control
                    .write_at(from, &vec![0u8; (to - from) as usize])
            })
            .and_then(|()| self.control.sync());
        if let Err(e) = scrubbed {
            self.poisoned = true;
            return Err(Error::Io(e));
        }
        self.scrub_all = false;
        self.blob = (blob_off, len);
        self.pending.clear();
        // Borrado seguro de las páginas liberadas y del doublewrite: con el checkpoint
        // duradero, la recuperación ya no los necesita.
        let pages: Vec<PageId> = self.unscrubbed.intersection(&self.free).copied().collect();
        self.bm.scrub(&pages)?;
        self.unscrubbed.clear();
        Ok(())
    }

    /// Clave del sistema ([`crypt::NO_KEY`] sin cifrado): la de los árboles del sistema
    /// y del catálogo.
    pub fn system_key(&self) -> KeyId {
        if self.keys.is_some() {
            crypt::DATA_KEY
        } else {
            crypt::NO_KEY
        }
    }

    /// `true` si el almacén está cifrado.
    pub fn encrypted(&self) -> bool {
        self.keys.is_some()
    }

    /// Crea una clave nueva y la registra en el log (en el grupo atómico abierto, si lo
    /// hay). `parent = None`: clave de esquema, envuelta con la clave maestra; si no, la
    /// envuelve `parent`, que debe estar viva y no retirada. Sin cifrado devuelve
    /// [`crypt::NO_KEY`].
    pub fn create_key(&mut self, parent: Option<KeyId>) -> Result<KeyId> {
        self.check_alive()?;
        let Some(ring) = self.keys.clone() else {
            return Ok(crypt::NO_KEY);
        };
        let secret = self.crypto.as_mut().expect("aleatoriedad").entropy.key();
        let (parent, wrapped) = match parent {
            None => {
                let m = self.master.as_ref().expect("clave maestra");
                (MASTER, m.wrap(&secret).map_err(Error::Key)?)
            }
            Some(p) => {
                assert!(
                    p == crypt::DATA_KEY || self.dir.get(&p).is_some_and(|e| !e.retired),
                    "clave madre {p} inexistente o retirada"
                );
                (p, ring.wrap(p, &secret).expect("clave madre viva"))
            }
        };
        let id = ring.allocate();
        let lsn = self.next_lsn();
        self.log(
            lsn,
            vec![Redo::KeyNew {
                id,
                parent,
                wrapped: wrapped.clone(),
            }],
        )?;
        ring.insert(id, secret);
        self.dir.insert(
            id,
            DirEntry {
                parent,
                wrapped,
                retired: false,
            },
        );
        Ok(id)
    }

    fn children(&self, id: KeyId) -> usize {
        self.dir.values().filter(|e| e.parent == id).count()
    }

    /// Retira la clave `id`: se destruye ya si no tiene hijas, o con la última. Las
    /// claves del sistema y del log no se retiran.
    pub fn retire_key(&mut self, id: KeyId) -> Result<()> {
        self.check_alive()?;
        let Some(e) = self.dir.get(&id) else {
            return Ok(());
        };
        if e.retired || id == self.log_key {
            return Ok(());
        }
        if self.children(id) == 0 {
            return self.destroy_key(id);
        }
        let lsn = self.next_lsn();
        self.log(lsn, vec![Redo::KeyRetire { id }])?;
        self.dir.get_mut(&id).expect("clave").retired = true;
        Ok(())
    }

    /// Destruye la clave `id`, que no puede tener hijas ni páginas en memoria: lo
    /// cifrado con ella queda ilegible. Si su madre está retirada y era su última hija,
    /// la madre también se destruye.
    pub(crate) fn destroy_key(&mut self, id: KeyId) -> Result<()> {
        self.check_alive()?;
        if id == crypt::NO_KEY || id == crypt::DATA_KEY || id == self.log_key {
            return Ok(());
        }
        let Some(e) = self.dir.get(&id) else {
            return Ok(());
        };
        let parent = e.parent;
        assert_eq!(self.children(id), 0, "la clave {id} tiene hijas");
        assert!(
            !self.bm.uses_key(id),
            "páginas en memoria con la clave {id}"
        );
        let lsn = self.next_lsn();
        self.log(lsn, vec![Redo::KeyDrop { id }])?;
        self.dir.remove(&id);
        if let Some(ring) = &self.keys {
            ring.remove(id);
        }
        self.pending.insert(id, lsn);
        if self.dir.get(&parent).is_some_and(|p| p.retired) && self.children(parent) == 0 {
            self.destroy_key(parent)?;
        }
        Ok(())
    }

    /// Estado de la clave `id`.
    pub fn key_state(&self, id: KeyId) -> KeyState {
        let Some(ring) = &self.keys else {
            return KeyState::None;
        };
        if id == crypt::NO_KEY {
            return KeyState::None;
        }
        if id == crypt::DATA_KEY {
            return KeyState::Live;
        }
        if let Some(e) = self.dir.get(&id) {
            return if e.retired {
                KeyState::Retired
            } else {
                KeyState::Live
            };
        }
        if self.pending.contains_key(&id) {
            return KeyState::Pending;
        }
        match ring.state(id) {
            crypt::Known::Shredded => KeyState::Shredded,
            _ => KeyState::None,
        }
    }

    /// Claves vivas del directorio (de esquema y de árbol, retiradas incluidas), sin la
    /// del sistema ni la del log.
    pub fn live_keys(&self) -> BTreeSet<KeyId> {
        self.dir
            .keys()
            .copied()
            .filter(|&k| k != self.log_key)
            .collect()
    }

    /// Sella `data` con la clave `key` (AES-256-GCM con clave propia de la escritura,
    /// como las páginas), autenticando también `aad`: `bytes aleatorios (24) | cifrado |
    /// etiqueta (16)`. Sin cifrado devuelve `data` tal cual.
    pub fn seal_value(&mut self, key: KeyId, aad: &[u8], data: &[u8]) -> Vec<u8> {
        let (Some(ring), Some(c)) = (&self.keys, &mut self.crypto) else {
            return data.to_vec();
        };
        let nonce = c.entropy.nonce();
        let a = value_aad(key, aad);
        let mut body = data.to_vec();
        let tag = ring.seal(key, crypt::VALUE_LABEL, &nonce, &a, &mut body);
        let mut out = Vec::with_capacity(NONCE_LEN + body.len() + TAG_LEN);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        out.extend_from_slice(&tag);
        out
    }

    /// Abre un valor de [`Self::seal_value`]. `Ok(None)` si su clave se destruyó;
    /// [`Error::Tampered`] si no cuadra.
    pub fn open_value(&self, key: KeyId, aad: &[u8], sealed: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(ring) = &self.keys else {
            return Ok(Some(sealed.to_vec()));
        };
        let tampered = Error::Tampered(Tamper::Value);
        match ring.state(key) {
            crypt::Known::Shredded => return Ok(None),
            crypt::Known::Unknown => return Err(tampered),
            crypt::Known::Live => {}
        }
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return Err(tampered);
        }
        let nonce: crypt::NonceBytes = sealed[..NONCE_LEN].try_into().expect("24");
        let tag = &sealed[sealed.len() - TAG_LEN..];
        let mut body = sealed[NONCE_LEN..sealed.len() - TAG_LEN].to_vec();
        if !ring.open(
            key,
            crypt::VALUE_LABEL,
            &nonce,
            &value_aad(key, aad),
            tag,
            &mut body,
        ) {
            return Err(tampered);
        }
        Ok(Some(body))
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
                self.unscrubbed.remove(&pid);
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
        self.unscrubbed.insert(pid);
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
