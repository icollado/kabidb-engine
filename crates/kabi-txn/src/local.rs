//! Transacciones MVCC de un nodo.
//!
//! Ver la tabla "MVCC y transacciones: qué se toma de cada motor" del documento de
//! diseño. En resumen:
//!
//! - **Versiones** (InnoDB, Oracle, SQL Server): la última versión de cada fila vive en el
//!   B+tree de la tabla; al sobrescribirla, la anterior se guarda entera en el almacén de
//!   versiones (otro B+tree, persistente y con log) y la nueva apunta a ella. La cadena va
//!   de la versión más nueva a la más vieja.
//! - **Visibilidad** (Oracle SCN, HyPer): cada transacción confirmada recibe un timestamp
//!   de commit; una instantánea es un timestamp de lectura. Una versión es visible si la
//!   escribió la propia transacción o una confirmada con timestamp menor o igual.
//! - **Estado** (SQL Server ADR): una tabla persistente guarda `txn → commit_ts` o
//!   "abortada". Una transacción que no aparece en ella ni está viva se considera
//!   abortada: tras una caída no hay fase de undo, la recuperación es instantánea.
//! - **Rollback** (SQL Server ADR): las versiones abortadas se saltan al leer y se
//!   revierten al escribir encima. Un `ROLLBACK` explícito las revierte en el momento.
//! - **Lecturas y escrituras** (InnoDB, obligado por MySQL): un `SELECT` lee la
//!   instantánea sin bloquear; DML y `SELECT ... FOR UPDATE` bloquean la fila hasta el
//!   commit y leen la última versión confirmada. Un conflicto espera ([`TxnError::Wait`]);
//!   un interbloqueo aborta a la transacción que lo provoca ([`TxnError::Deadlock`]).
//!
//! Límites de este hito: sin purga de versiones antiguas, sin bloqueos de hueco
//! (next-key) ni SERIALIZABLE, y la creación de un árbol no es transaccional: si la
//! transacción que lo crea aborta, el árbol queda huérfano. Las raíces de los árboles del
//! sistema son fijas, como el `bootstrap$` de Oracle o la página de arranque de SQL
//! Server.

use crate::TxnId;
use crate::lock::{Acquire, LockManager, LockMode};
use kabi_env::Disk;
use kabi_storage::{BTree, PageId, Store, TreeError};
use std::collections::BTreeMap;
use std::fmt;

/// Timestamp de commit o de lectura.
pub type Ts = u64;

/// Raíz del árbol de estado de transacciones.
pub const STATUS_ROOT: PageId = PageId::new(0, 1);
/// Raíz del almacén de versiones.
pub const VERSIONS_ROOT: PageId = PageId::new(0, 2);
/// Espacio de bloqueos reservado para objetos que no son filas (metadatos). No choca con
/// las raíces de las tablas.
pub const META_SPACE: u64 = u64::MAX;

const CLOCK_KEY: &[u8] = b"clock";
const CLOCK_BLOCK: u64 = 1024;
const COMMITTED: u8 = 1;
const ABORTED: u8 = 2;
const TOMBSTONE: u8 = 1;
const REC_HDR: usize = 21;

/// Errores de una operación transaccional.
#[derive(Debug)]
pub enum TxnError {
    /// La fila la tiene bloqueada otra transacción: repetir la operación cuando termine.
    Wait(TxnId),
    /// Interbloqueo: la transacción se ha abortado y sus bloqueos se han soltado.
    Deadlock,
    /// La transacción no existe o ya terminó.
    NotActive(TxnId),
    /// Error del almacén. Si es de E/S, el nodo debe reiniciar y recuperar.
    Storage(TreeError),
}

impl fmt::Display for TxnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TxnError::Wait(h) => write!(f, "fila bloqueada por la transacción {h}"),
            TxnError::Deadlock => write!(f, "interbloqueo: transacción abortada"),
            TxnError::NotActive(t) => write!(f, "la transacción {t} no está activa"),
            TxnError::Storage(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for TxnError {}

impl From<TreeError> for TxnError {
    fn from(e: TreeError) -> Self {
        TxnError::Storage(e)
    }
}

impl From<kabi_storage::Error> for TxnError {
    fn from(e: kabi_storage::Error) -> Self {
        TxnError::Storage(TreeError::Buffer(e))
    }
}

/// Resultado de una operación transaccional.
pub type Result<T> = std::result::Result<T, TxnError>;

/// Contadores de actividad.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TxnStats {
    /// Transacciones confirmadas con escrituras.
    pub commits: u64,
    /// Transacciones abortadas (incluidas las víctimas de interbloqueo).
    pub rollbacks: u64,
    /// Esperas por bloqueo.
    pub waits: u64,
    /// Interbloqueos detectados.
    pub deadlocks: u64,
    /// Versiones anteriores leídas al recorrer cadenas.
    pub chain_steps: u64,
    /// Versiones abortadas revertidas al escribir encima.
    pub reverted_on_write: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Mine,
    Active,
    Committed(Ts),
    Aborted,
}

#[derive(Debug)]
struct Active {
    read_ts: Ts,
    next_seq: u32,
    writes: Vec<(PageId, Vec<u8>)>,
}

/// Cabecera de una versión: borrado, quién la escribió y versión anterior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Header {
    tombstone: bool,
    writer: TxnId,
    roll: Option<(TxnId, u32)>,
}

fn encode_record(h: Header, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(REC_HDR + payload.len());
    out.push(if h.tombstone { TOMBSTONE } else { 0 });
    out.extend_from_slice(&h.writer.to_le_bytes());
    let (rt, rs) = h.roll.unwrap_or((0, 0));
    out.extend_from_slice(&rt.to_le_bytes());
    out.extend_from_slice(&rs.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_header(rec: &[u8]) -> Header {
    let u64_at = |at: usize| u64::from_le_bytes(rec[at..at + 8].try_into().expect("8"));
    let rt = u64_at(9);
    let rs = u32::from_le_bytes(rec[17..21].try_into().expect("4"));
    Header {
        tombstone: rec[0] & TOMBSTONE != 0,
        writer: u64_at(1),
        roll: (rt != 0).then_some((rt, rs)),
    }
}

fn version_key(txn: TxnId, seq: u32) -> Vec<u8> {
    let mut k = txn.to_be_bytes().to_vec();
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

/// Gestor de transacciones de un nodo, dueño del almacén.
#[derive(Debug)]
pub struct TxnManager<D> {
    store: Store<D>,
    status: BTree,
    versions: BTree,
    tables: BTreeMap<PageId, BTree>,
    clock: u64,
    reserved: u64,
    last_commit: Ts,
    active: BTreeMap<TxnId, Active>,
    finished: BTreeMap<TxnId, Status>,
    locks: LockManager,
    stats: TxnStats,
}

impl<D: Disk> TxnManager<D> {
    /// Prepara un almacén vacío: crea los árboles del sistema y reserva el reloj.
    pub fn create(mut store: Store<D>) -> Result<Self> {
        let status = BTree::create(&mut store, 0)?;
        let versions = BTree::create(&mut store, 0)?;
        assert_eq!(
            (status.root(), versions.root()),
            (STATUS_ROOT, VERSIONS_ROOT)
        );
        let mut m = Self::with(store, status, versions, 1);
        m.reserve()?;
        Ok(m)
    }

    /// Abre un almacén ya preparado (por ejemplo, tras una caída). No hay nada que
    /// deshacer: las transacciones que no constan como confirmadas están abortadas.
    pub fn open(mut store: Store<D>) -> Result<Self> {
        let status = BTree::open(&store, STATUS_ROOT);
        let versions = BTree::open(&store, VERSIONS_ROOT);
        let clock = status
            .get(&mut store, CLOCK_KEY)?
            .map(|v| u64::from_le_bytes(v.as_slice().try_into().expect("reloj")))
            .expect("almacén sin reloj: usar TxnManager::create");
        Ok(Self::with(store, status, versions, clock))
    }

    fn with(store: Store<D>, status: BTree, versions: BTree, clock: u64) -> Self {
        Self {
            store,
            status,
            versions,
            tables: BTreeMap::new(),
            clock,
            reserved: clock,
            // Todo lo confirmado antes de una caída tiene timestamp menor que la reserva.
            last_commit: clock - 1,
            active: BTreeMap::new(),
            finished: BTreeMap::new(),
            locks: LockManager::default(),
            stats: TxnStats::default(),
        }
    }

    /// Reserva un bloque del reloj de forma duradera (como las secuencias con caché de
    /// Oracle), para no reutilizar identificadores ni timestamps tras una caída.
    fn reserve(&mut self) -> Result<()> {
        let upto = self.clock + CLOCK_BLOCK;
        self.status
            .insert(&mut self.store, CLOCK_KEY, &upto.to_le_bytes())?;
        self.store.sync()?;
        self.reserved = upto;
        Ok(())
    }

    fn tick(&mut self) -> Result<u64> {
        if self.clock >= self.reserved {
            self.reserve()?;
        }
        self.clock += 1;
        Ok(self.clock - 1)
    }

    /// Crea una tabla vacía y devuelve su raíz. Es duradera al volver.
    pub fn create_table(&mut self) -> Result<PageId> {
        let tree = BTree::create(&mut self.store, 0)?;
        self.store.sync()?;
        let root = tree.root();
        self.tables.insert(root, tree);
        Ok(root)
    }

    /// `true` si una fila con esa clave y ese valor cabe en la tabla (y su versión
    /// anterior, en el almacén de versiones).
    pub fn fits(&self, table: PageId, key_len: usize, value_len: usize) -> bool {
        let tree = self.tree(table);
        let rec = REC_HDR + value_len;
        let version_key = 12;
        key_len <= tree.max_key()
            && key_len + rec <= tree.max_entry()
            && version_key + rec <= self.versions.max_entry()
    }

    /// Registra una tabla existente.
    pub fn open_table(&mut self, root: PageId) {
        let tree = BTree::open(&self.store, root);
        self.tables.insert(root, tree);
    }

    /// Empieza una transacción con una instantánea de todo lo confirmado hasta ahora.
    pub fn begin(&mut self) -> Result<TxnId> {
        let id = self.tick()?;
        self.active.insert(
            id,
            Active {
                read_ts: self.last_commit,
                next_seq: 1,
                writes: Vec::new(),
            },
        );
        Ok(id)
    }

    /// Timestamp de la instantánea de `txn`.
    pub fn read_ts(&self, txn: TxnId) -> Option<Ts> {
        self.active.get(&txn).map(|a| a.read_ts)
    }

    /// Timestamp del último commit.
    pub fn last_commit(&self) -> Ts {
        self.last_commit
    }

    /// Contadores de actividad.
    pub fn stats(&self) -> &TxnStats {
        &self.stats
    }

    /// Almacén, para checkpoints e inyección de fallos.
    pub fn store_mut(&mut self) -> &mut Store<D> {
        &mut self.store
    }

    /// Devuelve el almacén (las transacciones vivas se pierden, como en una caída).
    pub fn into_store(self) -> Store<D> {
        self.store
    }

    /// Comprueba la estructura de todos los árboles y devuelve las filas físicas de las
    /// tablas (incluidas versiones no visibles).
    pub fn check(&mut self) -> Result<usize> {
        self.status.check(&mut self.store)?;
        self.versions.check(&mut self.store)?;
        let mut n = 0;
        for tree in self.tables.values() {
            n += tree.check(&mut self.store)?;
        }
        Ok(n)
    }

    fn tree(&self, table: PageId) -> BTree {
        self.tables
            .get(&table)
            .cloned()
            .unwrap_or_else(|| BTree::open(&self.store, table))
    }

    fn status_of(&mut self, writer: TxnId, me: TxnId) -> Result<Status> {
        if writer == me {
            return Ok(Status::Mine);
        }
        if self.active.contains_key(&writer) {
            return Ok(Status::Active);
        }
        if let Some(s) = self.finished.get(&writer) {
            return Ok(*s);
        }
        let s = match self.status.get(&mut self.store, &writer.to_be_bytes())? {
            Some(v) if v[0] == COMMITTED => {
                Status::Committed(u64::from_le_bytes(v[1..9].try_into().expect("ts")))
            }
            // Abortada, o viva cuando el nodo cayó: lo mismo.
            _ => Status::Aborted,
        };
        self.finished.insert(writer, s);
        Ok(s)
    }

    /// Versión visible de `key` para `me` con timestamp de lectura `read_ts`.
    fn visible(
        &mut self,
        table: PageId,
        key: &[u8],
        me: TxnId,
        read_ts: Ts,
    ) -> Result<Option<Vec<u8>>> {
        let tree = self.tree(table);
        let Some(mut rec) = tree.get(&mut self.store, key)? else {
            return Ok(None);
        };
        self.resolve(&mut rec, me, read_ts)
    }

    fn resolve(&mut self, rec: &mut Vec<u8>, me: TxnId, read_ts: Ts) -> Result<Option<Vec<u8>>> {
        loop {
            let h = decode_header(rec);
            let ok = match self.status_of(h.writer, me)? {
                Status::Mine => true,
                Status::Committed(ts) => ts <= read_ts,
                Status::Active | Status::Aborted => false,
            };
            if ok {
                return Ok((!h.tombstone).then(|| rec[REC_HDR..].to_vec()));
            }
            let Some((t, s)) = h.roll else {
                return Ok(None);
            };
            self.stats.chain_steps += 1;
            *rec = self
                .versions
                .get(&mut self.store, &version_key(t, s))?
                .expect("cadena de versiones rota");
        }
    }

    fn check_active(&self, txn: TxnId) -> Result<Ts> {
        self.active
            .get(&txn)
            .map(|a| a.read_ts)
            .ok_or(TxnError::NotActive(txn))
    }

    /// Lectura de la instantánea, sin bloqueos.
    pub fn get(&mut self, txn: TxnId, table: PageId, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let read_ts = self.check_active(txn)?;
        self.visible(table, key, txn, read_ts)
    }

    /// Hasta `limit` filas visibles en la instantánea con `lo <= clave < hi`.
    pub fn scan(
        &mut self,
        txn: TxnId,
        table: PageId,
        lo: &[u8],
        hi: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let read_ts = self.check_active(txn)?;
        self.scan_at(txn, read_ts, table, lo, hi, limit)
    }

    fn scan_at(
        &mut self,
        txn: TxnId,
        read_ts: Ts,
        table: PageId,
        lo: &[u8],
        hi: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let tree = self.tree(table);
        let mut out = Vec::new();
        for (k, mut rec) in tree.scan(&mut self.store, lo, hi, usize::MAX)? {
            if out.len() >= limit {
                break;
            }
            if let Some(v) = self.resolve(&mut rec, txn, read_ts)? {
                out.push((k, v));
            }
        }
        Ok(out)
    }

    /// Última versión confirmada (o propia) de `key`, sin bloquear: la lectura
    /// confirmada de InnoDB. Sirve para el catálogo, protegido por bloqueos de metadatos.
    pub fn get_latest(&mut self, txn: TxnId, table: PageId, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.check_active(txn)?;
        self.visible(table, key, txn, Ts::MAX)
    }

    /// Como [`TxnManager::scan`] pero con la última versión confirmada (o propia) de cada
    /// fila, sin bloquear.
    pub fn scan_latest(
        &mut self,
        txn: TxnId,
        table: PageId,
        lo: &[u8],
        hi: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.check_active(txn)?;
        self.scan_at(txn, Ts::MAX, table, lo, hi, limit)
    }

    /// `true` si la instantánea de `txn` ve lo que escribió `writer`: es ella misma o
    /// una transacción confirmada con timestamp menor o igual que el de lectura.
    pub fn sees(&mut self, txn: TxnId, writer: TxnId) -> Result<bool> {
        let read_ts = self.check_active(txn)?;
        Ok(match self.status_of(writer, txn)? {
            Status::Mine => true,
            Status::Committed(ts) => ts <= read_ts,
            Status::Active | Status::Aborted => false,
        })
    }

    /// Bloquea un objeto que no es una fila (por ejemplo, los metadatos de una tabla en
    /// el espacio [`META_SPACE`]) hasta el final de la transacción.
    pub fn lock_object(
        &mut self,
        txn: TxnId,
        space: u64,
        key: &[u8],
        mode: LockMode,
    ) -> Result<()> {
        self.check_active(txn)?;
        self.lock_mode(txn, (space, key.to_vec()), mode)
    }

    /// Reserva un identificador único y creciente, que no se reutiliza tras una caída
    /// (como una secuencia con caché de Oracle). Comparte contador con transacciones y
    /// timestamps.
    pub fn allocate_id(&mut self) -> Result<u64> {
        self.tick()
    }

    fn lock(&mut self, txn: TxnId, table: PageId, key: &[u8]) -> Result<()> {
        self.lock_mode(txn, (table.raw(), key.to_vec()), LockMode::Exclusive)
    }

    fn lock_mode(&mut self, txn: TxnId, key: (u64, Vec<u8>), mode: LockMode) -> Result<()> {
        match self.locks.acquire_mode(txn, &key, mode) {
            Acquire::Granted => Ok(()),
            Acquire::Wait(h) => {
                self.stats.waits += 1;
                Err(TxnError::Wait(h))
            }
            Acquire::Deadlock => {
                self.stats.deadlocks += 1;
                self.rollback(txn)?;
                Err(TxnError::Deadlock)
            }
        }
    }

    /// Bloquea la fila y devuelve su cabecera actual tras revertir versiones abortadas
    /// que hubiera encima (ADR: revert lógico bajo demanda).
    fn current_head(&mut self, txn: TxnId, table: PageId, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let tree = self.tree(table);
        loop {
            let Some(rec) = tree.get(&mut self.store, key)? else {
                return Ok(None);
            };
            let h = decode_header(&rec);
            match self.status_of(h.writer, txn)? {
                Status::Aborted => {
                    self.stats.reverted_on_write += 1;
                    self.revert_one(table, key, h)?;
                }
                Status::Active => unreachable!("fila bloqueada escrita por otra transacción viva"),
                _ => return Ok(Some(rec)),
            }
        }
    }

    /// Quita la versión de cabeza (abortada) y restaura la anterior.
    fn revert_one(&mut self, table: PageId, key: &[u8], h: Header) -> Result<()> {
        let tree = self.tree(table);
        match h.roll {
            None => {
                tree.delete(&mut self.store, key)?;
            }
            Some((t, s)) => {
                let prev = self
                    .versions
                    .get(&mut self.store, &version_key(t, s))?
                    .expect("cadena de versiones rota");
                tree.insert(&mut self.store, key, &prev)?;
            }
        }
        Ok(())
    }

    /// Lectura bloqueante (`SELECT ... FOR UPDATE`): última versión confirmada o propia.
    pub fn get_for_update(
        &mut self,
        txn: TxnId,
        table: PageId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        self.check_active(txn)?;
        self.lock(txn, table, key)?;
        let Some(rec) = self.current_head(txn, table, key)? else {
            return Ok(None);
        };
        let h = decode_header(&rec);
        Ok((!h.tombstone).then(|| rec[REC_HDR..].to_vec()))
    }

    fn write(
        &mut self,
        txn: TxnId,
        table: PageId,
        key: &[u8],
        payload: Option<&[u8]>,
    ) -> Result<bool> {
        self.check_active(txn)?;
        if !self.fits(table, key.len(), payload.map_or(0, <[u8]>::len)) {
            return Err(TxnError::Storage(TreeError::TooLarge));
        }
        self.lock(txn, table, key)?;
        let head = self.current_head(txn, table, key)?;
        let existed = head.as_ref().is_some_and(|r| !decode_header(r).tombstone);
        if payload.is_none() && !existed {
            return Ok(false);
        }
        let tree = self.tree(table);
        let roll = match &head {
            Some(rec) if decode_header(rec).writer == txn => decode_header(rec).roll,
            Some(rec) => {
                let a = self.active.get_mut(&txn).expect("activa");
                let seq = a.next_seq;
                a.next_seq += 1;
                self.versions
                    .insert(&mut self.store, &version_key(txn, seq), rec)?;
                Some((txn, seq))
            }
            None => None,
        };
        let header = Header {
            tombstone: payload.is_none(),
            writer: txn,
            roll,
        };
        tree.insert(
            &mut self.store,
            key,
            &encode_record(header, payload.unwrap_or(&[])),
        )?;
        self.active
            .get_mut(&txn)
            .expect("activa")
            .writes
            .push((table, key.to_vec()));
        Ok(existed)
    }

    /// Inserta o sustituye la fila. Puede devolver [`TxnError::Wait`] o
    /// [`TxnError::Deadlock`] antes de modificar nada.
    pub fn put(&mut self, txn: TxnId, table: PageId, key: &[u8], value: &[u8]) -> Result<()> {
        self.write(txn, table, key, Some(value)).map(|_| ())
    }

    /// Borra la fila. Devuelve si existía (en la última versión confirmada o propia).
    pub fn delete(&mut self, txn: TxnId, table: PageId, key: &[u8]) -> Result<bool> {
        self.write(txn, table, key, None)
    }

    /// Confirma: registra el timestamp en la tabla de estado y sincroniza el log. Si la
    /// sincronización falla, la transacción queda en duda hasta la recuperación.
    pub fn commit(&mut self, txn: TxnId) -> Result<Ts> {
        self.check_active(txn)?;
        let has_writes = !self.active[&txn].writes.is_empty();
        if !has_writes {
            self.active.remove(&txn);
            self.locks.release_all(txn);
            return Ok(self.last_commit);
        }
        let ts = self.tick()?;
        let mut v = vec![COMMITTED];
        v.extend_from_slice(&ts.to_le_bytes());
        self.status
            .insert(&mut self.store, &txn.to_be_bytes(), &v)?;
        self.store.sync()?;
        self.last_commit = ts;
        self.active.remove(&txn);
        self.finished.insert(txn, Status::Committed(ts));
        self.locks.release_all(txn);
        self.stats.commits += 1;
        Ok(ts)
    }

    /// Aborta: marca la transacción, revierte sus filas y suelta sus bloqueos. La marca no
    /// necesita `sync`: si se pierde, la transacción sigue contando como abortada.
    pub fn rollback(&mut self, txn: TxnId) -> Result<()> {
        let Some(a) = self.active.remove(&txn) else {
            return Err(TxnError::NotActive(txn));
        };
        self.finished.insert(txn, Status::Aborted);
        self.stats.rollbacks += 1;
        let result = (|| {
            if !a.writes.is_empty() {
                self.status
                    .insert(&mut self.store, &txn.to_be_bytes(), &[ABORTED])?;
            }
            for (table, key) in &a.writes {
                let tree = self.tree(*table);
                while let Some(rec) = tree.get(&mut self.store, key)? {
                    let h = decode_header(&rec);
                    if h.writer != txn {
                        break;
                    }
                    self.revert_one(*table, key, h)?;
                }
            }
            Ok(())
        })();
        self.locks.release_all(txn);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kabi_storage::BufferConfig;
    use std::io;

    #[derive(Debug, Default)]
    struct MemDisk(Vec<u8>);

    impl Disk for MemDisk {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let o = offset as usize;
            buf.copy_from_slice(&self.0[o..o + buf.len()]);
            Ok(())
        }
        fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            let o = offset as usize;
            if self.0.len() < o + data.len() {
                self.0.resize(o + data.len(), 0);
            }
            self.0[o..o + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn set_len(&mut self, len: u64) -> io::Result<()> {
            self.0.resize(len as usize, 0);
            Ok(())
        }
        fn sync(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn manager() -> (TxnManager<MemDisk>, PageId) {
        let cfg = BufferConfig {
            base_page_size: 1024,
            classes: 1,
            memory_budget: 1 << 20,
            cooling_percent: 20,
        };
        let d = MemDisk::default;
        let store = Store::open(cfg, vec![d()], d(), d(), d(), kabi_env::Rng::new(1)).unwrap();
        let mut m = TxnManager::create(store).unwrap();
        let t = m.create_table().unwrap();
        (m, t)
    }

    #[test]
    fn snapshot_isolation_and_rollback() {
        let (mut m, t) = manager();
        let a = m.begin().unwrap();
        m.put(a, t, b"k", b"1").unwrap();
        m.commit(a).unwrap();

        let reader = m.begin().unwrap();
        let w = m.begin().unwrap();
        m.put(w, t, b"k", b"2").unwrap();
        // La escritura no confirmada no se ve fuera; dentro, sí.
        assert_eq!(m.get(reader, t, b"k").unwrap(), Some(b"1".to_vec()));
        assert_eq!(m.get(w, t, b"k").unwrap(), Some(b"2".to_vec()));
        m.commit(w).unwrap();
        // La instantánea del lector no cambia.
        assert_eq!(m.get(reader, t, b"k").unwrap(), Some(b"1".to_vec()));
        m.commit(reader).unwrap();

        let r = m.begin().unwrap();
        m.delete(r, t, b"k").unwrap();
        m.put(r, t, b"new", b"x").unwrap();
        m.rollback(r).unwrap();
        let s = m.begin().unwrap();
        assert_eq!(m.get(s, t, b"k").unwrap(), Some(b"2".to_vec()));
        assert_eq!(m.get(s, t, b"new").unwrap(), None);
    }

    #[test]
    fn conflicting_writers_wait_and_deadlocks_abort() {
        let (mut m, t) = manager();
        let a = m.begin().unwrap();
        let b = m.begin().unwrap();
        m.put(a, t, b"x", b"a").unwrap();
        m.put(b, t, b"y", b"b").unwrap();
        assert!(matches!(m.put(b, t, b"x", b"b"), Err(TxnError::Wait(h)) if h == a));
        assert!(matches!(m.put(a, t, b"y", b"a"), Err(TxnError::Deadlock)));
        // `a` fue la víctima: `b` ya puede seguir.
        m.put(b, t, b"x", b"b").unwrap();
        m.commit(b).unwrap();
        let c = m.begin().unwrap();
        assert_eq!(m.get(c, t, b"x").unwrap(), Some(b"b".to_vec()));
        assert_eq!(m.get(c, t, b"y").unwrap(), Some(b"b".to_vec()));
    }
}
