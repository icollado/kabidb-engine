//! Transacciones MVCC de un nodo.
//!
//! Ver las tablas "MVCC y transacciones" y "Purga, espacio y tipos" del documento de
//! diseño. En resumen:
//!
//! - **Versiones** (InnoDB, Oracle, SQL Server): la última versión de cada fila vive en el
//!   B+tree de la tabla. La primera vez que una transacción escribe una fila deja en el
//!   almacén de versiones (otro B+tree, persistente y con log) una entrada con la versión
//!   anterior entera, o vacía si la fila no existía, y la nueva versión apunta a ella.
//!   La cadena va de la versión más nueva a la más vieja.
//! - **Conjunto de escritura persistente**: esas entradas, con clave `(txn, seq)`, son
//!   también la lista de lo que tocó cada transacción (como el undo de InnoDB), igual que
//!   las entradas de creación y borrado de árboles. Rollback, purga y recuperación las
//!   recorren; no hace falta nada en memoria.
//! - **Visibilidad** (Oracle SCN, HyPer): cada transacción confirmada recibe un timestamp
//!   de commit; una instantánea es un timestamp de lectura. Una versión es visible si la
//!   escribió la propia transacción o una confirmada con timestamp menor o igual.
//! - **Estado** (SQL Server ADR): una tabla persistente guarda `txn → commit_ts`. Una
//!   transacción que no aparece en ella ni está viva se considera abortada: tras una
//!   caída no hay fase de undo, la recuperación es instantánea.
//! - **Sellado** (*delayed block cleanout* de Oracle): la purga sustituye en cada versión
//!   el identificador de la transacción por su timestamp de commit, y una versión
//!   anterior se guarda ya sellada. Así el estado de una transacción purgada se puede
//!   borrar.
//! - **Rollback** (SQL Server ADR): las versiones abortadas se saltan al leer y se
//!   revierten al escribir encima. Un `ROLLBACK` explícito y la purga las revierten.
//! - **Purga** (purge de InnoDB, retención de undo de Oracle): por debajo del horizonte
//!   (la instantánea más vieja viva y la retención pedida), se sellan las filas, se
//!   borran las filas borradas, las versiones anteriores y el estado, y se liberan los
//!   árboles borrados. Una lectura `AS OF` anterior al horizonte recibe
//!   [`TxnError::SnapshotTooOld`] (el ORA-01555 de Oracle).
//! - **Tiempo** (`SMON_SCN_TIME` de Oracle): los commits anotan, como mucho una vez por
//!   segundo, qué timestamp corresponde a cada instante, para traducir una retención en
//!   horas a un horizonte.
//! - **Lecturas y escrituras** (InnoDB, obligado por MySQL): un `SELECT` lee la
//!   instantánea sin bloquear; DML y `SELECT ... FOR UPDATE` bloquean la fila hasta el
//!   commit y leen la última versión confirmada. Un conflicto espera ([`TxnError::Wait`]);
//!   un interbloqueo aborta a la transacción que lo provoca ([`TxnError::Deadlock`]).
//!
//! - **Claves** (borrado por destrucción de clave): cada árbol creado con
//!   [`TxnManager::create_tree`] tiene su propia clave, hija de la de su esquema
//!   ([`TxnManager::create_key`]). Las versiones anteriores de una fila se guardan
//!   selladas con la clave de su tabla, así que liberar el árbol (con la purga, o al
//!   abortar quien lo creó) deja ilegibles también sus versiones. Crear y retirar claves
//!   de esquema es transaccional, como crear y borrar árboles.
//!
//! - **Puntos de guardado** (undo por cambio de InnoDB): [`TxnManager::savepoint`] marca
//!   la posición del conjunto de escritura. Una fila que la transacción ya había escrito
//!   antes de la marca deja, al reescribirla, otra entrada con su versión propia
//!   intermedia; así [`TxnManager::rollback_to`] deshace, de la más nueva a la más vieja,
//!   las entradas posteriores a la marca (filas, árboles y claves) y la fila vuelve a lo
//!   que la transacción tenía en ese punto. Los bloqueos se conservan, como en InnoDB.
//!   Es la base de la atomicidad de cada sentencia y del `SAVEPOINT` de SQL.
//!
//! Límites de este hito: sin bloqueos de hueco (next-key) ni SERIALIZABLE. Las raíces de
//! los árboles del sistema son fijas, como el `bootstrap$` de Oracle o la página de
//! arranque de SQL Server.

use crate::TxnId;
use crate::lock::{Acquire, LockManager, LockMode};
use kabi_env::Disk;
use kabi_storage::{
    BTree, Error, KeyId, KeyState, PageId, Store, Tamper, TreeError, btree::MAX_VALUE,
};
use std::collections::BTreeMap;
use std::fmt;

mod repl;

pub use repl::{Applied, Confirmed, Outcome, ReplicateError, Replicator, node_of};

/// Timestamp de commit o de lectura.
pub type Ts = u64;

/// Nombre de un árbol, el mismo en todos los nodos de un clúster. Cada nodo guarda en
/// qué página suya está la raíz (como el `object_id` de SQL Server frente a la
/// dirección de una página): lo que se replica nunca nombra una página.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct TreeId(u64);

impl TreeId {
    /// El árbol de sistema número `n` (desde 1): los que [`TxnManager::create_table`]
    /// crea fuera de toda transacción, en el mismo orden en todos los nodos.
    pub const fn system(n: u64) -> Self {
        assert!(
            n >= 1 && n < (1 << NODE_BITS),
            "árbol de sistema fuera de rango"
        );
        Self(n)
    }

    /// Reconstruye un identificador de su forma guardada. `None` si no es válido.
    pub fn from_raw(raw: u64) -> Option<Self> {
        (raw != 0 && raw != META_SPACE).then_some(Self(raw))
    }

    /// Forma guardada.
    pub fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for TreeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Nombre de una clave de esquema, el mismo en todos los nodos. Cada nodo tiene la suya
/// propia, envuelta con su clave maestra: ninguna clave sale del nodo.
pub type KeyRef = u64;

/// Sin clave de esquema: la del sistema.
pub const NO_KEY_REF: KeyRef = 0;

/// Bits bajos de todo lo que sale del reloj (transacciones, timestamps,
/// identificadores) que llevan el número del nodo: lo de un nodo no choca nunca con lo
/// de otro.
pub const NODE_BITS: u32 = 12;
/// Mayor número de nodo. El 0 es el de un nodo sin clúster.
pub const MAX_NODE: u16 = (1 << NODE_BITS) - 1;
/// Mayor tamaño de un lote: una transacción que escribe más no se puede replicar en
/// una entrada (como `group_replication_transaction_size_limit`).
pub const MAX_BATCH: usize = 16 << 20;

/// Raíz del árbol de estado de transacciones.
pub const STATUS_ROOT: PageId = PageId::new(0, 1);
/// Raíz del almacén de versiones.
pub const VERSIONS_ROOT: PageId = PageId::new(0, 2);
/// Espacio de bloqueos reservado para objetos que no son filas (metadatos). No choca con
/// las raíces de las tablas.
pub const META_SPACE: u64 = u64::MAX;

const CLOCK_KEY: &[u8] = b"clock";
const HORIZON_KEY: &[u8] = b"horizon";
/// Número del nodo. Ninguna clave fija del árbol de estado mide 8 bytes: esas son los
/// estados de las transacciones.
const NODE_KEY: &[u8] = b"node";
/// Versión del formato de lo que este gestor guarda.
const FORMAT_KEY: &[u8] = b"format";
/// La 2 nombra árboles y claves con identificadores que valen en todos los nodos; un
/// almacén anterior (sin versión) los nombraba por su página.
pub const FORMAT: u32 = 2;
/// Última entrada aplicada: `índice u64 | término u64 | timestamp u64`.
const APPLIED_KEY: &[u8] = b"applied";
/// Prefijo de `árbol → raíz u64 | clave local u32`.
const TREE_PREFIX: u8 = b'r';
/// Prefijo de `árbol liberado → clave local u32`, para saber si su clave ya se destruyó.
const GONE_PREFIX: u8 = b'x';
/// Prefijo de `clave de esquema → clave local u32`.
const KEY_PREFIX: u8 = b'k';
/// Prefijo de las muestras instante → timestamp en el árbol de estado.
const TIME_PREFIX: u8 = b't';
/// Intervalo mínimo entre muestras de tiempo, en milisegundos.
const TIME_SAMPLE_MS: u64 = 1000;
const CLOCK_BLOCK: u64 = 1024;
const COMMITTED: u8 = 1;
const TOMBSTONE: u8 = 1;
/// El campo del escritor lleva el timestamp de commit, no el identificador.
const STAMPED: u8 = 2;
const REC_HDR: usize = 21;
/// Tipos de entrada del almacén de versiones.
const ENTRY_ROW: u8 = 1;
const ENTRY_CREATE_TREE: u8 = 2;
const ENTRY_DROP_TREE: u8 = 3;
const ENTRY_FREE_TREE: u8 = 4;
const ENTRY_CREATE_KEY: u8 = 5;
const ENTRY_DROP_KEY: u8 = 6;
/// Lo que ocupa de más una entrada de fila sellada: tipo, tabla, clave, bytes
/// aleatorios, etiqueta, longitud de la clave de la fila e indicador.
const ROW_ENTRY_OVERHEAD: usize = 1 + 8 + 4 + 24 + 16 + 2 + 1;

/// Errores de una operación transaccional.
#[derive(Debug)]
pub enum TxnError {
    /// La fila la tiene bloqueada otra transacción: repetir la operación cuando termine.
    Wait(TxnId),
    /// Interbloqueo: la transacción se ha abortado y sus bloqueos se han soltado.
    Deadlock,
    /// La transacción no existe o ya terminó.
    NotActive(TxnId),
    /// La lectura pide un instante anterior al horizonte de purga: las versiones que
    /// necesita ya no existen (el ORA-01555 de Oracle).
    SnapshotTooOld {
        /// Timestamp pedido.
        asked: Ts,
        /// Horizonte de purga actual.
        horizon: Ts,
    },
    /// El árbol no existe en este nodo (nunca existió o ya se liberó).
    NoTree(TreeId),
    /// Este nodo no es el líder de su grupo: aquí no se escribe. Repetir en el líder.
    ReadOnly,
    /// No se sabe si el commit llegó a los demás nodos. La transacción queda preparada,
    /// con sus bloqueos, hasta que el log la confirma o la descarta;
    /// [`TxnManager::commit_ts`] lo dice después.
    InDoubt(TxnId),
    /// Otro nodo tomó el relevo mientras la transacción estaba viva: se ha abortado.
    Fenced(TxnId),
    /// La transacción escribe más de lo que cabe en un lote ([`MAX_BATCH`]).
    TooBig {
        /// Lo que ocuparía el lote, al menos.
        size: usize,
    },
    /// El almacén lo escribió una versión del motor con otro formato: esta no lo abre
    /// (ni lo toca). `None`: una anterior a que el formato tuviera número.
    Format(Option<u32>),
    /// Lo que llega del log no encaja con lo que este nodo tiene: no se aplica nada más.
    /// El nodo tiene que pararse.
    Replica(&'static str),
    /// Error del almacén. Si es de E/S, el nodo debe reiniciar y recuperar.
    Storage(TreeError),
}

impl fmt::Display for TxnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TxnError::Wait(h) => write!(f, "fila bloqueada por la transacción {h}"),
            TxnError::Deadlock => write!(f, "interbloqueo: transacción abortada"),
            TxnError::NotActive(t) => write!(f, "la transacción {t} no está activa"),
            TxnError::SnapshotTooOld { asked, horizon } => write!(
                f,
                "instantánea demasiado antigua: se pidió {asked} y el horizonte de purga es {horizon}"
            ),
            TxnError::NoTree(t) => write!(f, "el árbol {t} no existe en este nodo"),
            TxnError::ReadOnly => write!(f, "este nodo no es el líder: aquí no se escribe"),
            TxnError::InDoubt(t) => write!(
                f,
                "no se sabe si la transacción {t} se confirmó: queda preparada hasta que el log lo diga"
            ),
            TxnError::Fenced(t) => {
                write!(f, "la transacción {t} se abortó: otro nodo tomó el relevo")
            }
            TxnError::TooBig { size } => write!(
                f,
                "la transacción escribe {size} bytes o más y un lote admite {MAX_BATCH}"
            ),
            TxnError::Format(v) => {
                let found = v.map_or("anterior".to_string(), |v| v.to_string());
                write!(
                    f,
                    "los datos son de otra versión del motor (formato {found}; esta usa el {FORMAT}): \
                     no se abren ni se cambian. Hay que abrirlos con la versión que los escribió"
                )
            }
            TxnError::Replica(why) => write!(f, "réplica inconsistente: {why}"),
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
    /// Transacciones purgadas (confirmadas o abortadas).
    pub purged_txns: u64,
    /// Filas selladas con su timestamp de commit.
    pub stamped: u64,
    /// Filas borradas eliminadas por la purga.
    pub tombstones_removed: u64,
    /// Versiones abortadas revertidas por la purga.
    pub reverted_by_purge: u64,
    /// Árboles liberados (borrados confirmados o creados por transacciones abortadas).
    pub trees_freed: u64,
    /// Vueltas a un punto de guardado.
    pub savepoint_rollbacks: u64,
    /// Lotes de otros nodos (o de antes de reiniciar) escritos aquí.
    pub replayed: u64,
    /// Lotes propios confirmados por el camino corto.
    pub confirmed: u64,
    /// Lotes rechazados por su timestamp.
    pub rejected: u64,
    /// Transacciones abortadas porque otro nodo tomó el relevo.
    pub fenced: u64,
    /// Restos de una transacción deshechos antes de volver a aplicar su lote.
    pub leftovers: u64,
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
    /// Posición del punto de guardado más reciente: una fila cuya entrada es anterior
    /// necesita otra al reescribirla.
    mark: u32,
    /// Preparada: su lote ya salió hacia los demás nodos con este timestamp. No admite
    /// nada más hasta que el log diga qué fue de ella.
    prepared: Option<Ts>,
}

/// Punto de guardado de una transacción: la posición de su conjunto de escritura.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Savepoint {
    txn: TxnId,
    seq: u32,
}

/// Quién escribió una versión.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writer {
    /// Transacción aún sin sellar.
    Txn(TxnId),
    /// Sellada: confirmada con este timestamp.
    Committed(Ts),
}

/// Cabecera de una versión: borrado, quién la escribió y entrada con la versión anterior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Header {
    tombstone: bool,
    writer: Writer,
    roll: Option<(TxnId, u32)>,
}

fn encode_record(h: Header, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(REC_HDR + payload.len());
    let (flags, w) = match h.writer {
        Writer::Txn(t) => (0, t),
        Writer::Committed(ts) => (STAMPED, ts),
    };
    out.push(flags | if h.tombstone { TOMBSTONE } else { 0 });
    out.extend_from_slice(&w.to_le_bytes());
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
    let w = u64_at(1);
    Header {
        tombstone: rec[0] & TOMBSTONE != 0,
        writer: if rec[0] & STAMPED != 0 {
            Writer::Committed(w)
        } else {
            Writer::Txn(w)
        },
        roll: (rt != 0).then_some((rt, rs)),
    }
}

/// Cambia la cabecera de una versión conservando su contenido.
fn with_header(rec: &[u8], h: Header) -> Vec<u8> {
    encode_record(h, &rec[REC_HDR..])
}

fn version_key(txn: TxnId, seq: u32) -> Vec<u8> {
    let mut k = txn.to_be_bytes().to_vec();
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

/// Entrada del almacén de versiones.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    /// La transacción escribió `key` en `table`; `before` es la versión anterior.
    Row {
        table: TreeId,
        key: Vec<u8>,
        before: Option<Vec<u8>>,
    },
    /// La transacción creó el árbol bajo esa clave de esquema: se libera si aborta.
    CreateTree(TreeId, KeyRef),
    /// La transacción borró el árbol: se libera cuando la purga la alcanza.
    DropTree(TreeId),
    /// La transacción borró el árbol sin retención: se libera en la primera purga tras
    /// el commit.
    FreeTree(TreeId),
    /// La transacción creó la clave de esquema: se retira si aborta.
    CreateKey(KeyRef),
    /// La transacción retiró la clave de esquema: se retira cuando la purga la alcanza.
    DropKey(KeyRef),
    /// Fila de una tabla cuya clave ya se destruyó: ilegible, solo queda borrarla.
    Dead,
}

/// Forma guardada de una entrada que no es de fila (esas van selladas: ver
/// [`TxnManager::seal_entry`]).
fn encode_entry(e: &Entry) -> Vec<u8> {
    let mut out = Vec::new();
    match e {
        Entry::CreateTree(root, parent) => {
            out.push(ENTRY_CREATE_TREE);
            out.extend_from_slice(&root.raw().to_le_bytes());
            out.extend_from_slice(&parent.to_le_bytes());
        }
        Entry::DropTree(root) => {
            out.push(ENTRY_DROP_TREE);
            out.extend_from_slice(&root.raw().to_le_bytes());
        }
        Entry::FreeTree(root) => {
            out.push(ENTRY_FREE_TREE);
            out.extend_from_slice(&root.raw().to_le_bytes());
        }
        Entry::CreateKey(k) => {
            out.push(ENTRY_CREATE_KEY);
            out.extend_from_slice(&k.to_le_bytes());
        }
        Entry::DropKey(k) => {
            out.push(ENTRY_DROP_KEY);
            out.extend_from_slice(&k.to_le_bytes());
        }
        Entry::Row { .. } | Entry::Dead => unreachable!("las filas van selladas"),
    }
    out
}

/// Datos autenticados de una entrada de fila: su clave en el almacén de versiones y su
/// tabla, para que no se pueda mover a otra posición ni a otra tabla.
fn row_aad(vk: &[u8], table: TreeId) -> Vec<u8> {
    let mut a = vk.to_vec();
    a.extend_from_slice(&table.raw().to_le_bytes());
    a
}

/// Clave de un identificador en el árbol de estado: `prefijo | id` (big-endian, para
/// recorrerlos en orden).
fn slot(prefix: u8, id: u64) -> [u8; 9] {
    let mut k = [prefix; 9];
    k[1..].copy_from_slice(&id.to_be_bytes());
    k
}

fn u32_of(v: &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(
        v.try_into().map_err(|_| corrupt_entry())?,
    ))
}

/// Valor de un árbol en el árbol de estado: `raíz u64 | clave local u32`.
fn tree_slot(root: PageId, key: KeyId) -> [u8; 12] {
    let mut v = [0; 12];
    v[..8].copy_from_slice(&root.raw().to_le_bytes());
    v[8..].copy_from_slice(&key.to_le_bytes());
    v
}

fn open_tree_slot(v: &[u8]) -> Result<(PageId, KeyId)> {
    if v.len() != 12 {
        return Err(corrupt_entry());
    }
    let root = PageId::from_raw(u64::from_le_bytes(v[..8].try_into().expect("8")))
        .ok_or_else(corrupt_entry)?;
    Ok((root, u32_of(&v[8..])?))
}

fn corrupt_entry() -> TxnError {
    TxnError::Storage(TreeError::Buffer(Error::Tampered(Tamper::Value)))
}

/// Gestor de transacciones de un nodo, dueño del almacén.
#[derive(Debug)]
pub struct TxnManager<D> {
    store: Store<D>,
    status: BTree,
    versions: BTree,
    /// Árboles ya buscados en el árbol de estado, con su clave local.
    tables: BTreeMap<TreeId, (BTree, KeyId)>,
    /// Número de este nodo: los bits bajos de todo lo que sale del reloj.
    node: u16,
    /// Lo que hace de este nodo una réplica de un grupo. `None`: un nodo solo.
    repl: Option<repl::Repl>,
    clock: u64,
    reserved: u64,
    last_commit: Ts,
    horizon: Ts,
    now_ms: u64,
    last_sample_ms: Option<u64>,
    active: BTreeMap<TxnId, Active>,
    finished: BTreeMap<TxnId, Status>,
    locks: LockManager,
    stats: TxnStats,
}

impl<D: Disk> TxnManager<D> {
    /// Prepara un almacén vacío: crea los árboles del sistema y reserva el reloj.
    pub fn create(store: Store<D>) -> Result<Self> {
        Self::create_as(store, 0)
    }

    /// Como [`TxnManager::create`], para el nodo número `node` de un clúster (de 1 a
    /// [`MAX_NODE`]; 0 es un nodo solo). El número no cambia nunca y no lo puede tener
    /// otro nodo del grupo: es lo que hace únicos sus identificadores.
    pub fn create_as(mut store: Store<D>, node: u16) -> Result<Self> {
        assert!(node <= MAX_NODE, "número de nodo fuera de rango");
        let status = BTree::create(&mut store, 0)?;
        let versions = BTree::create(&mut store, 0)?;
        assert_eq!(
            (status.root(), versions.root()),
            (STATUS_ROOT, VERSIONS_ROOT)
        );
        status.insert(&mut store, FORMAT_KEY, &FORMAT.to_le_bytes())?;
        status.insert(&mut store, NODE_KEY, &node.to_le_bytes())?;
        let mut m = Self::with(store, status, versions, 1, 0, node);
        m.reserve()?;
        Ok(m)
    }

    /// Abre un almacén ya preparado (por ejemplo, tras una caída). No hay nada que
    /// deshacer: las transacciones que no constan como confirmadas están abortadas.
    pub fn open(mut store: Store<D>) -> Result<Self> {
        let status = BTree::open(&store, STATUS_ROOT);
        let versions = BTree::open(&store, VERSIONS_ROOT);
        let u64_of = |v: Vec<u8>| u64::from_le_bytes(v.as_slice().try_into().expect("u64"));
        match status.get(&mut store, FORMAT_KEY)? {
            Some(v) if v == FORMAT.to_le_bytes() => {}
            Some(v) => return Err(TxnError::Format(u32_of(&v).ok())),
            None => return Err(TxnError::Format(None)),
        }
        let clock = status
            .get(&mut store, CLOCK_KEY)?
            .map(u64_of)
            .expect("almacén sin reloj: usar TxnManager::create");
        let horizon = status.get(&mut store, HORIZON_KEY)?.map_or(0, u64_of);
        let node = match status.get(&mut store, NODE_KEY)? {
            Some(v) => u16::from_le_bytes(v.as_slice().try_into().map_err(|_| corrupt_entry())?),
            None => return Err(corrupt_entry()),
        };
        let applied = status.get(&mut store, APPLIED_KEY)?;
        let mut m = Self::with(store, status, versions, clock, horizon, node);
        if let Some(v) = applied {
            let r = repl::Repl::decode(&v).ok_or_else(corrupt_entry)?;
            // Una réplica sabe exactamente hasta dónde aplicó: una instantánea suya no
            // puede ver un lote que aún no ha llegado.
            m.last_commit = r.last_ts();
            m.repl = Some(r);
        }
        Ok(m)
    }

    fn with(
        store: Store<D>,
        status: BTree,
        versions: BTree,
        clock: u64,
        horizon: Ts,
        node: u16,
    ) -> Self {
        Self {
            store,
            status,
            versions,
            tables: BTreeMap::new(),
            node,
            repl: None,
            clock,
            reserved: clock,
            // Todo lo confirmado antes de una caída tiene timestamp menor que la reserva.
            last_commit: (clock << NODE_BITS) - 1,
            horizon,
            now_ms: 0,
            last_sample_ms: None,
            active: BTreeMap::new(),
            finished: BTreeMap::new(),
            locks: LockManager::default(),
            stats: TxnStats::default(),
        }
    }

    /// Número de este nodo.
    pub fn node(&self) -> u16 {
        self.node
    }

    /// Reserva un bloque del reloj de forma duradera (como las secuencias con caché de
    /// Oracle), para no reutilizar identificadores ni timestamps tras una caída.
    fn reserve(&mut self) -> Result<()> {
        let upto = self.clock + CLOCK_BLOCK;
        assert!(upto < 1 << (64 - NODE_BITS), "reloj agotado");
        self.status
            .insert(&mut self.store, CLOCK_KEY, &upto.to_le_bytes())?;
        self.store.sync()?;
        self.reserved = upto;
        Ok(())
    }

    /// Siguiente valor del reloj, con el número del nodo en los bits bajos.
    fn tick(&mut self) -> Result<u64> {
        if self.clock >= self.reserved {
            self.reserve()?;
        }
        self.clock += 1;
        Ok(((self.clock - 1) << NODE_BITS) | u64::from(self.node))
    }

    /// Adelanta el reloj hasta `to` (el de otro nodo): lo que salga después es mayor que
    /// todo lo que aquel repartió antes.
    fn advance(&mut self, to: u64) -> Result<()> {
        if to > self.clock {
            self.clock = to;
            if self.clock >= self.reserved {
                self.reserve()?;
            }
        }
        Ok(())
    }

    /// Informa del instante actual, en milisegundos (el gestor no lee relojes: es una
    /// máquina de estados). Debe ser no decreciente.
    pub fn set_now(&mut self, ms: u64) {
        self.now_ms = self.now_ms.max(ms);
    }

    /// Mayor timestamp confirmado en o antes del instante `ms`, según las muestras que
    /// guardan los commits (0 si no hay ninguna tan antigua).
    pub fn ts_at(&mut self, ms: u64) -> Result<Ts> {
        let samples = self.status.scan(
            &mut self.store,
            &[TIME_PREFIX],
            Some(&[TIME_PREFIX + 1]),
            usize::MAX,
        )?;
        let mut best = 0;
        for (k, v) in samples {
            let ts = u64::from_be_bytes(k[1..9].try_into().expect("ts"));
            let at = u64::from_le_bytes(v.as_slice().try_into().expect("ms"));
            if at <= ms {
                best = best.max(ts);
            }
        }
        Ok(best)
    }

    /// Crea un árbol de sistema vacío fuera de toda transacción y devuelve su nombre:
    /// [`TreeId::system`] de 1, 2... en el orden en que se crean. Es duradero al volver.
    /// Solo vale al preparar un nodo, antes de replicar nada: todos los nodos de un
    /// grupo crean los mismos, en el mismo orden. Para el catálogo, usar
    /// [`TxnManager::create_tree`].
    pub fn create_table(&mut self) -> Result<TreeId> {
        let last = self
            .status
            .scan(
                &mut self.store,
                &slot(TREE_PREFIX, 0),
                Some(&slot(TREE_PREFIX, 1 << NODE_BITS)),
                usize::MAX,
            )?
            .last()
            .map_or(0, |(k, _)| {
                u64::from_be_bytes(k[1..9].try_into().expect("8"))
            });
        let id = TreeId::system(last + 1);
        let status = self.status.clone();
        let (tree, key) = self.store.atomic(|s| {
            let tree = BTree::create(s, 0)?;
            let key = s.system_key();
            status.insert(
                s,
                &slot(TREE_PREFIX, id.raw()),
                &tree_slot(tree.root(), key),
            )?;
            Ok::<_, TreeError>((tree, key))
        })?;
        self.store.sync()?;
        self.tables.insert(id, (tree, key));
        Ok(id)
    }

    /// Crea una clave de esquema dentro de `txn`: si la transacción aborta, se retira.
    /// Cada nodo crea la suya, envuelta con su clave maestra. Sin cifrado también se
    /// reparte el nombre, aunque no haya clave detrás: un nodo cifrado del mismo grupo
    /// sí la crea.
    pub fn create_key(&mut self, txn: TxnId) -> Result<KeyRef> {
        self.check_writer(txn)?;
        let id = self.tick()?;
        self.new_key(txn, id)?;
        Ok(id)
    }

    fn new_key(&mut self, txn: TxnId, id: KeyRef) -> Result<()> {
        let vk = self.next_version_key(txn);
        let (versions, status) = (self.versions.clone(), self.status.clone());
        self.store.atomic(|s| {
            let local = s.create_key(None)?;
            status.insert(s, &slot(KEY_PREFIX, id), &local.to_le_bytes())?;
            versions.insert(s, &vk, &encode_entry(&Entry::CreateKey(id)))?;
            Ok::<_, TreeError>(())
        })?;
        Ok(())
    }

    /// Retira la clave de esquema `key` dentro de `txn`. Cuando la purga alcanza el
    /// commit, la clave se destruye en cuanto no le quede ningún árbol.
    pub fn drop_key(&mut self, txn: TxnId, key: KeyRef) -> Result<()> {
        self.check_writer(txn)?;
        self.retire(txn, key)
    }

    fn retire(&mut self, txn: TxnId, key: KeyRef) -> Result<()> {
        if key == NO_KEY_REF {
            return Ok(());
        }
        let vk = self.next_version_key(txn);
        self.versions
            .insert(&mut self.store, &vk, &encode_entry(&Entry::DropKey(key)))?;
        Ok(())
    }

    /// Clave local que corresponde a la clave de esquema `key`, si este nodo la conoce.
    fn local_key(&mut self, key: KeyRef) -> Result<Option<KeyId>> {
        if key == NO_KEY_REF {
            return Ok(Some(self.store.system_key()));
        }
        match self.status.get(&mut self.store, &slot(KEY_PREFIX, key))? {
            Some(v) => Ok(Some(u32_of(&v)?)),
            None => Ok(None),
        }
    }

    /// Estado, en este nodo, de la clave de esquema `key`: sirve para saber si un
    /// borrado ya es irreversible aquí.
    pub fn key_state(&mut self, key: KeyRef) -> Result<KeyState> {
        Ok(
            match self.status.get(&mut self.store, &slot(KEY_PREFIX, key))? {
                Some(v) => self.store.key_state(u32_of(&v)?),
                None => KeyState::None,
            },
        )
    }

    /// Estado, en este nodo, de la clave propia del árbol `tree`, siga vivo o no.
    pub fn tree_key_state(&mut self, tree: TreeId) -> Result<KeyState> {
        if let Some((_, key)) = self.tree(tree)? {
            return Ok(self.store.key_state(key));
        }
        Ok(
            match self
                .status
                .get(&mut self.store, &slot(GONE_PREFIX, tree.raw()))?
            {
                Some(v) => self.store.key_state(u32_of(&v)?),
                None => KeyState::None,
            },
        )
    }

    /// Crea un árbol dentro de `txn`, con su propia clave hija de `parent` (la clave
    /// del esquema): si la transacción aborta, el árbol se libera y su clave se
    /// destruye. La creación y su entrada van en una sola mini-transacción.
    pub fn create_tree(&mut self, txn: TxnId, parent: KeyRef) -> Result<TreeId> {
        self.check_writer(txn)?;
        let id = TreeId(self.tick()?);
        self.new_tree(txn, id, parent)?;
        Ok(id)
    }

    fn new_tree(&mut self, txn: TxnId, id: TreeId, parent: KeyRef) -> Result<()> {
        let local = self.local_key(parent)?.ok_or(TxnError::Replica(
            "árbol bajo una clave que este nodo no tiene",
        ))?;
        let vk = self.next_version_key(txn);
        let (versions, status) = (self.versions.clone(), self.status.clone());
        let made = self.store.atomic(|s| {
            let tree = BTree::create_keyed(s, 0, local)?;
            let key = tree.key(s)?;
            status.insert(
                s,
                &slot(TREE_PREFIX, id.raw()),
                &tree_slot(tree.root(), key),
            )?;
            versions.insert(s, &vk, &encode_entry(&Entry::CreateTree(id, parent)))?;
            Ok::<_, TreeError>((tree, key))
        })?;
        self.tables.insert(id, made);
        Ok(())
    }

    /// Borra el árbol `root` dentro de `txn`. Con `retain`, sus páginas se liberan
    /// cuando la purga alcanza el commit, y hasta entonces las lecturas `AS OF`
    /// anteriores lo ven; sin `retain`, en la primera purga tras el commit. Quien llama
    /// garantiza que nadie más lo usa (bloqueo de metadatos exclusivo).
    pub fn drop_tree(&mut self, txn: TxnId, root: TreeId, retain: bool) -> Result<()> {
        self.check_writer(txn)?;
        self.unlink(txn, root, retain)
    }

    fn unlink(&mut self, txn: TxnId, root: TreeId, retain: bool) -> Result<()> {
        let vk = self.next_version_key(txn);
        let e = if retain {
            Entry::DropTree(root)
        } else {
            Entry::FreeTree(root)
        };
        self.versions
            .insert(&mut self.store, &vk, &encode_entry(&e))?;
        Ok(())
    }

    fn next_version_key(&mut self, txn: TxnId) -> Vec<u8> {
        let a = self.active.get_mut(&txn).expect("activa");
        let seq = a.next_seq;
        a.next_seq += 1;
        version_key(txn, seq)
    }

    /// `true` si una fila con esa clave y ese valor cabe en una tabla. Los valores
    /// grandes desbordan; lo que limita es la clave. Todos los árboles son de la misma
    /// clase de página, así que el límite es el mismo en todos.
    pub fn fits(&self, key_len: usize, value_len: usize) -> bool {
        key_len <= self.status.max_key()
            && value_len <= MAX_VALUE - REC_HDR - key_len - ROW_ENTRY_OVERHEAD
    }

    /// Deja buscado el árbol `root`, si existe.
    pub fn open_table(&mut self, root: TreeId) -> Result<()> {
        self.tree(root).map(|_| ())
    }

    /// Página raíz del árbol en este nodo, si existe: para comprobaciones.
    pub fn tree_root(&mut self, tree: TreeId) -> Result<Option<PageId>> {
        Ok(self.tree(tree)?.map(|(t, _)| t.root()))
    }

    /// Clave local con la que este nodo cifra el árbol, si lo tiene: para
    /// comprobaciones. No vale fuera de este nodo.
    pub fn tree_key(&mut self, tree: TreeId) -> Result<Option<KeyId>> {
        Ok(self.tree(tree)?.map(|(_, k)| k))
    }

    /// Todos los árboles que este nodo tiene, con su raíz.
    pub fn trees(&mut self) -> Result<Vec<(TreeId, PageId)>> {
        let rows = self.status.scan(
            &mut self.store,
            &[TREE_PREFIX],
            Some(&[TREE_PREFIX + 1]),
            usize::MAX,
        )?;
        rows.into_iter()
            .map(|(k, v)| {
                let id = u64::from_be_bytes(k[1..9].try_into().map_err(|_| corrupt_entry())?);
                let (root, _) = open_tree_slot(&v)?;
                Ok((TreeId(id), root))
            })
            .collect()
    }

    /// Empieza una transacción con una instantánea de todo lo confirmado hasta ahora.
    pub fn begin(&mut self) -> Result<TxnId> {
        let id = self.tick()?;
        self.active.insert(
            id,
            Active {
                read_ts: self.last_commit,
                next_seq: 1,
                mark: 0,
                prepared: None,
            },
        );
        Ok(id)
    }

    /// Error [`TxnError::NotActive`] si `txn` no está viva.
    pub fn ensure_active(&self, txn: TxnId) -> Result<()> {
        self.check_active(txn).map(|_| ())
    }

    /// Timestamp de la instantánea de `txn`.
    pub fn read_ts(&self, txn: TxnId) -> Option<Ts> {
        self.active.get(&txn).map(|a| a.read_ts)
    }

    /// Timestamp de commit de `txn`, si se confirmó. Sirve para saber, tras un commit que
    /// falló (un `fsync` que no volvió, o un commit en duda) y una caída, si la
    /// transacción quedó o no, sin repetirla a ciegas. Responde `None` si abortó, si no
    /// llegó a confirmarse (o aún no se sabe) o si la purga ya la olvidó (su commit es
    /// anterior al horizonte).
    pub fn commit_ts(&mut self, txn: TxnId) -> Result<Option<Ts>> {
        Ok(match self.txn_status(txn)? {
            Status::Committed(ts) => Some(ts),
            _ => None,
        })
    }

    /// Timestamp del último commit.
    pub fn last_commit(&self) -> Ts {
        self.last_commit
    }

    /// Horizonte de purga: las lecturas anteriores ya no son posibles.
    pub fn horizon(&self) -> Ts {
        self.horizon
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
        for (_, root) in self.trees()? {
            n += BTree::open(&self.store, root).check(&mut self.store)?;
        }
        Ok(n)
    }

    /// Entradas del almacén de versiones y transacciones con estado guardado, para
    /// comprobar que una purga completa no deja nada.
    pub fn residue(&mut self) -> Result<(usize, usize)> {
        let entries = self
            .versions
            .scan(&mut self.store, &[], None, usize::MAX)?
            .len();
        let statuses = self
            .status
            .scan(&mut self.store, &[], None, usize::MAX)?
            .into_iter()
            .filter(|(k, _)| k.len() == 8)
            .count();
        Ok((entries, statuses))
    }

    /// `true` si todas las filas físicas de `table` están selladas y ninguna es un
    /// borrado: lo que debe quedar tras una purga completa sin transacciones vivas.
    pub fn fully_purged(&mut self, table: TreeId) -> Result<bool> {
        let tree = self.tree_of(table)?;
        Ok(tree
            .scan(&mut self.store, &[], None, usize::MAX)?
            .iter()
            .all(|(_, rec)| {
                let h = decode_header(rec);
                !h.tombstone && matches!(h.writer, Writer::Committed(_))
            }))
    }

    /// El árbol `table` y su clave local, si este nodo lo tiene.
    fn tree(&mut self, table: TreeId) -> Result<Option<(BTree, KeyId)>> {
        if let Some(t) = self.tables.get(&table) {
            return Ok(Some(t.clone()));
        }
        let Some(v) = self
            .status
            .get(&mut self.store, &slot(TREE_PREFIX, table.raw()))?
        else {
            return Ok(None);
        };
        let (root, key) = open_tree_slot(&v)?;
        let t = (BTree::open(&self.store, root), key);
        self.tables.insert(table, t.clone());
        Ok(Some(t))
    }

    /// El árbol `table`, o [`TxnError::NoTree`].
    fn tree_of(&mut self, table: TreeId) -> Result<BTree> {
        match self.tree(table)? {
            Some((t, _)) => Ok(t),
            None => Err(TxnError::NoTree(table)),
        }
    }

    /// Estado de una transacción según el árbol de estado (o la caché).
    fn txn_status(&mut self, t: TxnId) -> Result<Status> {
        if self.active.contains_key(&t) {
            return Ok(Status::Active);
        }
        if let Some(s) = self.finished.get(&t) {
            return Ok(*s);
        }
        let s = match self.status.get(&mut self.store, &t.to_be_bytes())? {
            Some(v) if v[0] == COMMITTED => {
                Status::Committed(u64::from_le_bytes(v[1..9].try_into().expect("ts")))
            }
            // Abortada, o viva cuando el nodo cayó: lo mismo.
            _ => Status::Aborted,
        };
        self.finished.insert(t, s);
        Ok(s)
    }

    fn status_of(&mut self, writer: Writer, me: TxnId) -> Result<Status> {
        match writer {
            Writer::Committed(ts) => Ok(Status::Committed(ts)),
            Writer::Txn(t) if t == me => Ok(Status::Mine),
            Writer::Txn(t) => self.txn_status(t),
        }
    }

    /// Versión visible de `key` para `me` con timestamp de lectura `read_ts`.
    fn visible(
        &mut self,
        table: TreeId,
        key: &[u8],
        me: TxnId,
        read_ts: Ts,
    ) -> Result<Option<Vec<u8>>> {
        let tree = self.tree_of(table)?;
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
            let vk = version_key(t, s);
            let Some(entry) = self.versions.get(&mut self.store, &vk)? else {
                // La purga ya se llevó la versión: solo le pasa a una lectura anterior al
                // horizonte.
                return Err(TxnError::SnapshotTooOld {
                    asked: read_ts,
                    horizon: self.horizon,
                });
            };
            match self.open_entry(&vk, &entry)? {
                Entry::Row {
                    before: Some(b), ..
                } => *rec = b,
                Entry::Row { before: None, .. } => return Ok(None),
                // Una tabla viva no tiene versiones de clave destruida.
                Entry::Dead => return Err(corrupt_entry()),
                e => panic!("cadena de versiones apunta a {e:?}"),
            }
        }
    }

    /// Instantánea de `txn`, si está viva y no está preparada.
    fn check_active(&self, txn: TxnId) -> Result<Ts> {
        match self.active.get(&txn) {
            Some(a) if a.prepared.is_some() => Err(TxnError::InDoubt(txn)),
            Some(a) => Ok(a.read_ts),
            None => Err(TxnError::NotActive(txn)),
        }
    }

    /// Como [`Self::check_active`], para algo que escribe o bloquea filas: en un grupo,
    /// solo en el líder.
    fn check_writer(&self, txn: TxnId) -> Result<Ts> {
        let ts = self.check_active(txn)?;
        if self.repl.as_ref().is_some_and(|r| !r.leading()) {
            return Err(TxnError::ReadOnly);
        }
        Ok(ts)
    }

    /// Lectura de la instantánea, sin bloqueos.
    pub fn get(&mut self, txn: TxnId, table: TreeId, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let read_ts = self.check_active(txn)?;
        self.visible(table, key, txn, read_ts)
    }

    /// Hasta `limit` filas visibles en la instantánea con `lo <= clave < hi`.
    pub fn scan(
        &mut self,
        txn: TxnId,
        table: TreeId,
        lo: &[u8],
        hi: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let read_ts = self.check_active(txn)?;
        self.scan_at(txn, read_ts, table, lo, hi, limit)
    }

    /// Como [`TxnManager::scan`] pero con lo confirmado hasta el timestamp `ts` (lectura
    /// `AS OF`, el Flashback Query de Oracle). Más las escrituras propias de `txn`.
    pub fn scan_as_of(
        &mut self,
        txn: TxnId,
        ts: Ts,
        table: TreeId,
        lo: &[u8],
        hi: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.check_active(txn)?;
        self.check_horizon(ts)?;
        self.scan_at(txn, ts, table, lo, hi, limit)
    }

    /// Como [`TxnManager::get`] pero con lo confirmado hasta el timestamp `ts`.
    pub fn get_as_of(
        &mut self,
        txn: TxnId,
        ts: Ts,
        table: TreeId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        self.check_active(txn)?;
        self.check_horizon(ts)?;
        self.visible(table, key, txn, ts)
    }

    fn check_horizon(&self, ts: Ts) -> Result<()> {
        if ts < self.horizon {
            Err(TxnError::SnapshotTooOld {
                asked: ts,
                horizon: self.horizon,
            })
        } else {
            Ok(())
        }
    }

    fn scan_at(
        &mut self,
        txn: TxnId,
        read_ts: Ts,
        table: TreeId,
        lo: &[u8],
        hi: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let tree = self.tree_of(table)?;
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
    pub fn get_latest(&mut self, txn: TxnId, table: TreeId, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.check_active(txn)?;
        self.visible(table, key, txn, Ts::MAX)
    }

    /// Como [`TxnManager::scan`] pero con la última versión confirmada (o propia) de cada
    /// fila, sin bloquear.
    pub fn scan_latest(
        &mut self,
        txn: TxnId,
        table: TreeId,
        lo: &[u8],
        hi: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.check_active(txn)?;
        self.scan_at(txn, Ts::MAX, table, lo, hi, limit)
    }

    /// `true` si la instantánea de `txn` ve lo que escribió `writer`: es ella misma o
    /// una transacción confirmada con timestamp menor o igual que el de lectura.
    ///
    /// `writer` debe ser la autora de algo que sigue en la última versión confirmada
    /// (por ejemplo, la creadora de un índice del catálogo). Si no tiene estado, es que
    /// confirmó y la purga ya la alcanzó: su commit está por debajo del horizonte y toda
    /// instantánea viva la ve.
    pub fn sees(&mut self, txn: TxnId, writer: TxnId) -> Result<bool> {
        let read_ts = self.check_active(txn)?;
        Ok(match self.status_of(Writer::Txn(writer), txn)? {
            Status::Mine | Status::Aborted => true,
            Status::Committed(ts) => ts <= read_ts,
            Status::Active => false,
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

    fn lock(&mut self, txn: TxnId, table: TreeId, key: &[u8]) -> Result<()> {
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
    fn current_head(&mut self, txn: TxnId, table: TreeId, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let tree = self.tree_of(table)?;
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
    fn revert_one(&mut self, table: TreeId, key: &[u8], h: Header) -> Result<()> {
        let (t, s) = h.roll.expect("versión abortada sin entrada");
        let vk = version_key(t, s);
        let entry = self
            .versions
            .get(&mut self.store, &vk)?
            .expect("cadena de versiones rota");
        let Entry::Row { before, .. } = self.open_entry(&vk, &entry)? else {
            return Err(corrupt_entry());
        };
        self.restore(table, key, before.as_deref())
    }

    /// Vuelve a poner `before` en cabeza de `key` (o borra la fila si no había versión
    /// anterior). Un borrado ya sellado por debajo del horizonte no se restaura: la
    /// purga de su autora ya pasó y nadie lo volvería a quitar.
    ///
    /// Si el árbol ya no existe en este nodo no hay nada que restaurar.
    fn restore(&mut self, table: TreeId, key: &[u8], before: Option<&[u8]>) -> Result<()> {
        let Some((tree, _)) = self.tree(table)? else {
            return Ok(());
        };
        let purged_tombstone = before.is_some_and(|b| {
            let h = decode_header(b);
            h.tombstone && matches!(h.writer, Writer::Committed(ts) if ts <= self.horizon)
        });
        match before {
            Some(prev) if !purged_tombstone => tree.insert(&mut self.store, key, prev)?,
            _ => {
                tree.delete(&mut self.store, key)?;
            }
        }
        Ok(())
    }

    /// Lectura bloqueante (`SELECT ... FOR UPDATE`): última versión confirmada o propia.
    pub fn get_for_update(
        &mut self,
        txn: TxnId,
        table: TreeId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        self.check_writer(txn)?;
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
        table: TreeId,
        key: &[u8],
        payload: Option<&[u8]>,
    ) -> Result<bool> {
        self.check_writer(txn)?;
        if !self.fits(key.len(), payload.map_or(0, <[u8]>::len)) {
            return Err(TxnError::Storage(TreeError::TooLarge));
        }
        self.lock(txn, table, key)?;
        self.write_locked(txn, table, key, payload)
    }

    /// Escribe la fila sin pedir su bloqueo: quien llama ya lo tiene, o es un lote que
    /// llega del log, que no compite con nadie.
    fn write_locked(
        &mut self,
        txn: TxnId,
        table: TreeId,
        key: &[u8],
        payload: Option<&[u8]>,
    ) -> Result<bool> {
        let head = self.current_head(txn, table, key)?;
        let existed = head.as_ref().is_some_and(|r| !decode_header(r).tombstone);
        if payload.is_none() && !existed {
            return Ok(false);
        }
        let tree = self.tree_of(table)?;
        let mark = self.active[&txn].mark;
        let roll = match &head {
            // Ya escrita por la transacción después del último punto de guardado: su
            // entrada ya cubre este cambio.
            Some(rec)
                if decode_header(rec).writer == Writer::Txn(txn)
                    && decode_header(rec).roll.is_some_and(|(_, s)| s >= mark) =>
            {
                decode_header(rec).roll
            }
            // Escrita antes del punto de guardado: otra entrada con la versión propia
            // intermedia, para poder volver a ella.
            Some(rec) if decode_header(rec).writer == Writer::Txn(txn) => {
                let vk = self.next_version_key(txn);
                let seq = u32::from_be_bytes(vk[8..12].try_into().expect("4"));
                let entry = self.seal_entry(&vk, table, key, Some(rec))?;
                self.versions.insert(&mut self.store, &vk, &entry)?;
                Some((txn, seq))
            }
            _ => {
                // Primera escritura de la fila: entrada con la versión anterior, sellada
                // si su escritora ya confirmó.
                let before = match &head {
                    Some(rec) => {
                        let mut h = decode_header(rec);
                        if let Status::Committed(ts) = self.status_of(h.writer, txn)? {
                            h.writer = Writer::Committed(ts);
                        }
                        Some(with_header(rec, h))
                    }
                    None => None,
                };
                let vk = self.next_version_key(txn);
                let seq = u32::from_be_bytes(vk[8..12].try_into().expect("4"));
                let entry = self.seal_entry(&vk, table, key, before.as_deref())?;
                self.versions.insert(&mut self.store, &vk, &entry)?;
                Some((txn, seq))
            }
        };
        let header = Header {
            tombstone: payload.is_none(),
            writer: Writer::Txn(txn),
            roll,
        };
        tree.insert(
            &mut self.store,
            key,
            &encode_record(header, payload.unwrap_or(&[])),
        )?;
        Ok(existed)
    }

    /// Inserta o sustituye la fila. Puede devolver [`TxnError::Wait`] o
    /// [`TxnError::Deadlock`] antes de modificar nada.
    pub fn put(&mut self, txn: TxnId, table: TreeId, key: &[u8], value: &[u8]) -> Result<()> {
        self.write(txn, table, key, Some(value)).map(|_| ())
    }

    /// Borra la fila. Devuelve si existía (en la última versión confirmada o propia).
    pub fn delete(&mut self, txn: TxnId, table: TreeId, key: &[u8]) -> Result<bool> {
        self.write(txn, table, key, None)
    }

    /// Confirma: registra el timestamp en la tabla de estado y sincroniza el log. Si la
    /// sincronización falla, la transacción queda en duda hasta la recuperación.
    ///
    /// En un grupo, el commit es que el lote de la transacción quede confirmado en el
    /// log ([`Replicator`]); el almacén propio no se sincroniza, porque lo que se pierda
    /// en una caída se vuelve a aplicar desde el log. Puede devolver
    /// [`TxnError::ReadOnly`] (no llegó al log: la transacción sigue viva),
    /// [`TxnError::InDoubt`] o [`TxnError::Fenced`].
    pub fn commit(&mut self, txn: TxnId) -> Result<Ts> {
        self.check_active(txn)?;
        let has_writes = self.active[&txn].next_seq > 1;
        if !has_writes {
            self.active.remove(&txn);
            self.locks.release_all(txn);
            return Ok(self.last_commit);
        }
        if self.repl.is_some() {
            return self.commit_through_log(txn);
        }
        let ts = self.tick()?;
        self.mark_committed(txn, ts)?;
        self.store.sync()?;
        self.committed(txn, ts);
        Ok(ts)
    }

    /// Escribe el estado `txn → ts` y, como mucho una vez por segundo, la muestra
    /// instante → timestamp.
    fn mark_committed(&mut self, txn: TxnId, ts: Ts) -> Result<()> {
        let mut v = vec![COMMITTED];
        v.extend_from_slice(&ts.to_le_bytes());
        self.status
            .insert(&mut self.store, &txn.to_be_bytes(), &v)?;
        if self
            .last_sample_ms
            .is_none_or(|last| self.now_ms >= last + TIME_SAMPLE_MS)
        {
            let mut k = vec![TIME_PREFIX];
            k.extend_from_slice(&ts.to_be_bytes());
            self.status
                .insert(&mut self.store, &k, &self.now_ms.to_le_bytes())?;
            self.last_sample_ms = Some(self.now_ms);
        }
        Ok(())
    }

    /// Lo que cambia en memoria cuando `txn` queda confirmada con `ts`.
    fn committed(&mut self, txn: TxnId, ts: Ts) {
        self.last_commit = ts;
        self.active.remove(&txn);
        self.finished.insert(txn, Status::Committed(ts));
        self.locks.release_all(txn);
        self.stats.commits += 1;
    }

    /// `true` si la última versión de la fila la escribió `txn`. Si el árbol ya no
    /// existe en este nodo, no.
    fn heads(&mut self, txn: TxnId, table: TreeId, key: &[u8]) -> Result<bool> {
        let Some((tree, _)) = self.tree(table)? else {
            return Ok(false);
        };
        Ok(tree
            .get(&mut self.store, key)?
            .is_some_and(|rec| decode_header(&rec).writer == Writer::Txn(txn)))
    }

    /// Punto de guardado en la posición actual de `txn`.
    pub fn savepoint(&mut self, txn: TxnId) -> Result<Savepoint> {
        self.check_active(txn)?;
        let a = self.active.get_mut(&txn).expect("activa");
        a.mark = a.next_seq;
        Ok(Savepoint {
            txn,
            seq: a.next_seq,
        })
    }

    /// Deshace lo que `txn` hizo después de `sp`, de lo más nuevo a lo más viejo: las
    /// filas vuelven a su versión en ese punto, los árboles creados se liberan, las
    /// claves creadas se retiran y los borrados de árboles y claves se olvidan. Los
    /// bloqueos se conservan. Los puntos de guardado posteriores dejan de valer; `sp`
    /// sigue valiendo. Si una caída lo corta, la transacción queda abortada y la purga
    /// la deshace entera.
    pub fn rollback_to(&mut self, txn: TxnId, sp: Savepoint) -> Result<()> {
        self.check_active(txn)?;
        assert_eq!(sp.txn, txn, "punto de guardado de otra transacción");
        assert!(
            sp.seq <= self.active[&txn].next_seq,
            "punto de guardado posterior a la posición actual"
        );
        let lo = version_key(txn, sp.seq);
        let hi = (txn + 1).to_be_bytes();
        let raw = self
            .versions
            .scan(&mut self.store, &lo, Some(&hi), usize::MAX)?;
        for (vk, v) in raw.into_iter().rev() {
            match self.open_entry(&vk, &v)? {
                Entry::Row { table, key, before } => {
                    if self.heads(txn, table, &key)? {
                        self.restore(table, &key, before.as_deref())?;
                    }
                    self.versions.delete(&mut self.store, &vk)?;
                }
                Entry::CreateTree(root, _) => {
                    self.free_tree_with(root, &vk, false)?;
                    self.locks.release_space(txn, root.raw());
                }
                Entry::CreateKey(k) => self.retire_key_with(k, &vk, true)?,
                Entry::DropTree(_) | Entry::FreeTree(_) | Entry::DropKey(_) | Entry::Dead => {
                    self.versions.delete(&mut self.store, &vk)?;
                }
            }
        }
        self.active.get_mut(&txn).expect("activa").mark = sp.seq;
        self.stats.savepoint_rollbacks += 1;
        Ok(())
    }

    /// Aborta: revierte sus filas, libera los árboles que creó, borra sus entradas y
    /// suelta sus bloqueos. No guarda nada en la tabla de estado: una transacción sin
    /// estado está abortada, y si la caída corta el rollback, la purga lo termina.
    ///
    /// Una transacción preparada no se puede abortar a mano ([`TxnError::InDoubt`]):
    /// puede que su lote ya esté confirmado en otros nodos.
    pub fn rollback(&mut self, txn: TxnId) -> Result<()> {
        if self.active.get(&txn).is_some_and(|a| a.prepared.is_some()) {
            return Err(TxnError::InDoubt(txn));
        }
        self.abort(txn)
    }

    /// Aborta `txn`, esté preparada o no.
    fn abort(&mut self, txn: TxnId) -> Result<()> {
        let Some(a) = self.active.remove(&txn) else {
            return Err(TxnError::NotActive(txn));
        };
        self.finished.insert(txn, Status::Aborted);
        self.stats.rollbacks += 1;
        let result = if a.next_seq > 1 {
            self.undo(txn)
        } else {
            Ok(())
        };
        self.locks.release_all(txn);
        result
    }

    /// Forma guardada de una entrada de fila: `tipo | tabla u64 | clave u32 | sellado`,
    /// donde lo sellado con la clave de la tabla es `longitud u16 | clave de la fila |
    /// indicador | versión anterior`.
    fn seal_entry(
        &mut self,
        vk: &[u8],
        table: TreeId,
        key: &[u8],
        before: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let (_, k) = self.tree(table)?.ok_or(TxnError::NoTree(table))?;
        let mut plain = Vec::with_capacity(3 + key.len() + before.map_or(0, <[u8]>::len));
        plain.extend_from_slice(&(key.len() as u16).to_le_bytes());
        plain.extend_from_slice(key);
        match before {
            Some(b) => {
                plain.push(1);
                plain.extend_from_slice(b);
            }
            None => plain.push(0),
        }
        let sealed = self.store.seal_value(k, &row_aad(vk, table), &plain);
        let mut out = Vec::with_capacity(13 + sealed.len());
        out.push(ENTRY_ROW);
        out.extend_from_slice(&table.raw().to_le_bytes());
        out.extend_from_slice(&k.to_le_bytes());
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Lee una entrada del almacén de versiones guardada con la clave `vk`.
    fn open_entry(&mut self, vk: &[u8], b: &[u8]) -> Result<Entry> {
        let bad = corrupt_entry;
        let u64_at = |at: usize| -> Result<u64> {
            let raw = b.get(at..at + 8).ok_or_else(bad)?;
            Ok(u64::from_le_bytes(raw.try_into().expect("8")))
        };
        let pid = |at: usize| -> Result<TreeId> { TreeId::from_raw(u64_at(at)?).ok_or_else(bad) };
        let key_at = |at: usize| -> Result<KeyId> {
            let raw = b.get(at..at + 4).ok_or_else(bad)?;
            Ok(u32::from_le_bytes(raw.try_into().expect("4")))
        };
        Ok(match *b.first().ok_or_else(bad)? {
            ENTRY_ROW => {
                let table = pid(1)?;
                let k = key_at(9)?;
                let Some(plain) = self.store.open_value(k, &row_aad(vk, table), &b[13..])? else {
                    return Ok(Entry::Dead);
                };
                let kl = usize::from(u16::from_le_bytes(
                    plain.get(0..2).ok_or_else(bad)?.try_into().expect("2"),
                ));
                let key = plain.get(2..2 + kl).ok_or_else(bad)?.to_vec();
                let before = match plain.get(2 + kl) {
                    Some(1) => Some(plain[3 + kl..].to_vec()),
                    Some(0) => None,
                    _ => return Err(bad()),
                };
                Entry::Row { table, key, before }
            }
            ENTRY_CREATE_TREE => Entry::CreateTree(pid(1)?, u64_at(9)?),
            ENTRY_DROP_TREE => Entry::DropTree(pid(1)?),
            ENTRY_FREE_TREE => Entry::FreeTree(pid(1)?),
            ENTRY_CREATE_KEY => Entry::CreateKey(u64_at(1)?),
            ENTRY_DROP_KEY => Entry::DropKey(u64_at(1)?),
            _ => return Err(bad()),
        })
    }

    /// Entradas de `txn` en el almacén de versiones, en orden.
    fn entries_of(&mut self, txn: TxnId) -> Result<Vec<(Vec<u8>, Entry)>> {
        let lo = txn.to_be_bytes();
        let hi = (txn + 1).to_be_bytes();
        let raw = self
            .versions
            .scan(&mut self.store, &lo, Some(&hi), usize::MAX)?;
        raw.into_iter()
            .map(|(k, v)| {
                let e = self.open_entry(&k, &v)?;
                Ok((k, e))
            })
            .collect()
    }

    /// Deshace una transacción abortada: primero las filas (revierte las que siguen
    /// siendo suyas), después los árboles que creó. Cada paso se puede repetir tras
    /// una caída.
    fn undo(&mut self, txn: TxnId) -> Result<()> {
        let entries = self.entries_of(txn)?;
        for (vk, e) in &entries {
            match e {
                Entry::Row { table, key, before } => {
                    if self.heads(txn, *table, key)? {
                        self.restore(*table, key, before.as_deref())?;
                        self.stats.reverted_by_purge += 1;
                    }
                    self.versions.delete(&mut self.store, vk)?;
                }
                Entry::Dead => {
                    self.versions.delete(&mut self.store, vk)?;
                }
                _ => {}
            }
        }
        for (vk, e) in &entries {
            match e {
                Entry::CreateTree(root, _) => self.free_tree_with(*root, vk, false)?,
                Entry::DropTree(_) | Entry::FreeTree(_) | Entry::DropKey(_) => {
                    self.versions.delete(&mut self.store, vk)?;
                }
                Entry::Row { .. } | Entry::Dead | Entry::CreateKey(_) => {}
            }
        }
        // Las claves al final: sus árboles ya se liberaron.
        for (vk, e) in &entries {
            if let Entry::CreateKey(k) = e {
                self.retire_key_with(*k, vk, true)?;
            }
        }
        self.status.delete(&mut self.store, &txn.to_be_bytes())?;
        Ok(())
    }

    /// Retira la clave `key` y borra la entrada `vk` en una sola mini-transacción. Con
    /// `forget` (quien la creó abortó) el nodo olvida también su nombre; si no, lo
    /// conserva para poder decir después si ya se destruyó.
    fn retire_key_with(&mut self, key: KeyRef, vk: &[u8], forget: bool) -> Result<()> {
        let local = match self.status.get(&mut self.store, &slot(KEY_PREFIX, key))? {
            Some(v) => Some(u32_of(&v)?),
            None => None,
        };
        let (versions, status) = (self.versions.clone(), self.status.clone());
        self.store.atomic(|s| {
            if let Some(local) = local {
                s.retire_key(local)?;
                if forget {
                    status.delete(s, &slot(KEY_PREFIX, key))?;
                }
            }
            versions.delete(s, vk)?;
            Ok::<_, TreeError>(())
        })?;
        Ok(())
    }

    /// Libera el árbol `root` y borra la entrada `vk` en una sola mini-transacción. Si
    /// el árbol ya no está (el paso se repite tras una caída) solo borra la entrada. Con
    /// `remember` (un borrado confirmado) el nodo apunta qué clave tenía, para poder
    /// decir después si ya se destruyó.
    fn free_tree_with(&mut self, root: TreeId, vk: &[u8], remember: bool) -> Result<()> {
        let found = self.tree(root)?;
        let (versions, status) = (self.versions.clone(), self.status.clone());
        self.store.atomic(|s| {
            if let Some((tree, key)) = found.clone() {
                tree.free(s)?;
                status.delete(s, &slot(TREE_PREFIX, root.raw()))?;
                if remember {
                    status.insert(s, &slot(GONE_PREFIX, root.raw()), &key.to_le_bytes())?;
                }
            }
            versions.delete(s, vk)?;
            Ok::<_, TreeError>(())
        })?;
        self.tables.remove(&root);
        if found.is_some() {
            self.stats.trees_freed += 1;
        }
        Ok(())
    }

    /// Instantánea más vieja viva (o el último commit si no hay ninguna).
    pub fn oldest_snapshot(&self) -> Ts {
        self.active
            .values()
            .map(|a| a.read_ts)
            .min()
            .unwrap_or(self.last_commit)
    }

    /// Purga hasta `upto` (recortado a la instantánea más vieja viva): ver la
    /// documentación del módulo. Devuelve el horizonte resultante, que nunca retrocede.
    ///
    /// Primero se tratan las filas de todas las transacciones elegibles y después sus
    /// árboles: una fila de una tabla borrada se escribió antes del commit del borrado
    /// (el borrado exige un bloqueo exclusivo de metadatos), así que nunca se toca una
    /// fila de un árbol ya liberado. Cada paso se puede repetir tras una caída.
    pub fn purge(&mut self, upto: Ts) -> Result<Ts> {
        let h = upto.min(self.oldest_snapshot()).min(self.last_commit);
        if h > self.horizon {
            self.status
                .insert(&mut self.store, HORIZON_KEY, &h.to_le_bytes())?;
            self.horizon = h;
        }
        let h = self.horizon;
        let keys: Vec<Vec<u8>> = self
            .versions
            .scan(&mut self.store, &[], None, usize::MAX)?
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        // Las transacciones con entradas, y las que solo conservan su estado (una caída
        // cortó su purga después de borrar las entradas).
        let mut txns: std::collections::BTreeSet<TxnId> = keys
            .iter()
            .map(|k| u64::from_be_bytes(k[0..8].try_into().expect("8")))
            .collect();
        for (k, _) in self.status.scan(&mut self.store, &[], None, usize::MAX)? {
            if k.len() == 8 {
                txns.insert(u64::from_be_bytes(k[..].try_into().expect("8")));
            }
        }
        let mut committed = Vec::new();
        let mut immediate = Vec::new();
        for t in txns {
            match self.txn_status(t)? {
                Status::Committed(ts) if ts <= h => committed.push((t, ts)),
                Status::Committed(_) => immediate.push(t),
                Status::Aborted => {
                    self.undo(t)?;
                    self.finished.remove(&t);
                    self.stats.purged_txns += 1;
                }
                _ => {}
            }
        }
        let mut trees = Vec::new();
        let mut keys = Vec::new();
        for &(t, ts) in &committed {
            for (vk, e) in self.entries_of(t)? {
                match e {
                    Entry::Row { table, key, .. } => {
                        self.cleanout(t, ts, table, &key)?;
                        self.versions.delete(&mut self.store, &vk)?;
                    }
                    Entry::CreateTree(..) | Entry::CreateKey(_) | Entry::Dead => {
                        self.versions.delete(&mut self.store, &vk)?;
                    }
                    Entry::DropTree(root) | Entry::FreeTree(root) => trees.push((root, vk)),
                    Entry::DropKey(k) => keys.push((k, vk)),
                }
            }
        }
        // Árboles borrados sin retención por transacciones aún por encima del horizonte.
        for t in immediate {
            for (vk, e) in self.entries_of(t)? {
                if let Entry::FreeTree(root) = e {
                    trees.push((root, vk));
                }
            }
        }
        for (root, vk) in trees {
            self.free_tree_with(root, &vk, true)?;
        }
        // Las claves retiradas, después de liberar sus árboles.
        for (k, vk) in keys {
            self.retire_key_with(k, &vk, false)?;
        }
        for &(t, _) in &committed {
            self.status.delete(&mut self.store, &t.to_be_bytes())?;
            self.finished.remove(&t);
            self.stats.purged_txns += 1;
        }
        self.prune_time_samples(h)?;
        Ok(h)
    }

    /// Sella la cabeza de `key` si la escribió `t`, o la elimina si es un borrado.
    fn cleanout(&mut self, t: TxnId, ts: Ts, table: TreeId, key: &[u8]) -> Result<()> {
        // Un árbol borrado sin retención puede haberse liberado antes de que la purga
        // alcance a quien escribió en él: no queda nada que sellar.
        let Some((tree, _)) = self.tree(table)? else {
            return Ok(());
        };
        let Some(rec) = tree.get(&mut self.store, key)? else {
            return Ok(());
        };
        let mut h = decode_header(&rec);
        // La cabeza es de `t` sin sellar, o ya sellada (una versión anterior sellada que
        // un rollback volvió a poner en cabeza): el timestamp de commit es único.
        if h.writer != Writer::Txn(t) && h.writer != Writer::Committed(ts) {
            return Ok(());
        }
        if h.tombstone {
            tree.delete(&mut self.store, key)?;
            self.stats.tombstones_removed += 1;
        } else if h.writer == Writer::Txn(t) {
            // El puntero a la versión anterior se conserva: solo lo sigue una lectura
            // anterior al horizonte, que así recibe SnapshotTooOld y no un resultado
            // falso.
            h.writer = Writer::Committed(ts);
            tree.insert(&mut self.store, key, &with_header(&rec, h))?;
            self.stats.stamped += 1;
        }
        Ok(())
    }

    /// Borra las muestras de tiempo por debajo del horizonte salvo la más reciente.
    fn prune_time_samples(&mut self, h: Ts) -> Result<()> {
        let samples = self.status.scan(
            &mut self.store,
            &[TIME_PREFIX],
            Some(&[TIME_PREFIX + 1]),
            usize::MAX,
        )?;
        let old: Vec<Vec<u8>> = samples
            .into_iter()
            .map(|(k, _)| k)
            .filter(|k| u64::from_be_bytes(k[1..9].try_into().expect("ts")) < h)
            .collect();
        if let Some((_, rest)) = old.split_last() {
            for k in rest {
                self.status.delete(&mut self.store, k)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kabi_storage::{BufferConfig, KeyState};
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

    fn manager() -> (TxnManager<MemDisk>, TreeId) {
        let cfg = BufferConfig {
            base_page_size: 1024,
            classes: 1,
            memory_budget: 1 << 20,
            cooling_percent: 20,
        };
        let d = MemDisk::default;
        let enc = kabi_storage::Encryption::On {
            master: std::sync::Arc::new(kabi_storage::LocalMasterKey::new("pruebas", [7; 32])),
            entropy: kabi_storage::Entropy::seeded(kabi_env::Rng::new(2)),
        };
        let store = Store::open(cfg, vec![d()], d(), d(), d(), kabi_env::Rng::new(1), enc).unwrap();
        let mut m = TxnManager::create(store).unwrap();
        let t = m.create_table().unwrap();
        (m, t)
    }

    #[test]
    fn rollback_to_a_savepoint_restores_own_intermediate_versions() {
        let (mut m, t) = manager();
        let setup = m.begin().unwrap();
        m.put(setup, t, b"a", b"confirmada").unwrap();
        m.commit(setup).unwrap();
        let w = m.begin().unwrap();
        m.put(w, t, b"a", b"uno").unwrap();
        m.put(w, t, b"b", b"uno").unwrap();
        let sp1 = m.savepoint(w).unwrap();
        m.put(w, t, b"a", b"dos").unwrap();
        m.delete(w, t, b"b").unwrap();
        m.put(w, t, b"c", b"dos").unwrap();
        let sp2 = m.savepoint(w).unwrap();
        m.put(w, t, b"a", b"tres").unwrap();
        m.put(w, t, b"a", b"cuatro").unwrap();
        let schema = m.create_key(w).unwrap();
        let tree = m.create_tree(w, schema).unwrap();
        m.put(w, tree, b"x", b"y").unwrap();
        let key = m.tree_key(tree).unwrap().unwrap();
        let schema_key = m.local_key(schema).unwrap().unwrap();
        // Otra transacción sigue viendo lo confirmado.
        let r = m.begin().unwrap();
        assert_eq!(
            m.get(r, t, b"a").unwrap().as_deref(),
            Some(&b"confirmada"[..])
        );
        m.rollback_to(w, sp2).unwrap();
        assert_eq!(m.get(w, t, b"a").unwrap().as_deref(), Some(&b"dos"[..]));
        assert_eq!(m.store.key_state(key), KeyState::Pending, "árbol liberado");
        assert_eq!(
            m.store.key_state(schema_key),
            KeyState::Pending,
            "clave retirada"
        );
        // Quien las creó no llegó a confirmar: el nodo olvida sus nombres.
        assert_eq!(m.key_state(schema).unwrap(), KeyState::None);
        assert_eq!(m.tree_key_state(tree).unwrap(), KeyState::None);
        assert_eq!(m.tree_root(tree).unwrap(), None);
        // Volver dos veces al mismo punto, con escrituras entre medias.
        m.put(w, t, b"a", b"cinco").unwrap();
        m.rollback_to(w, sp2).unwrap();
        assert_eq!(m.get(w, t, b"a").unwrap().as_deref(), Some(&b"dos"[..]));
        m.rollback_to(w, sp1).unwrap();
        assert_eq!(m.get(w, t, b"a").unwrap().as_deref(), Some(&b"uno"[..]));
        assert_eq!(m.get(w, t, b"b").unwrap().as_deref(), Some(&b"uno"[..]));
        assert_eq!(m.get(w, t, b"c").unwrap(), None);
        assert_eq!(
            m.get(r, t, b"a").unwrap().as_deref(),
            Some(&b"confirmada"[..])
        );
        m.commit(r).unwrap();
        m.commit(w).unwrap();
        let r = m.begin().unwrap();
        assert_eq!(m.get(r, t, b"a").unwrap().as_deref(), Some(&b"uno"[..]));
        assert_eq!(m.get(r, t, b"b").unwrap().as_deref(), Some(&b"uno"[..]));
        assert_eq!(m.get(r, t, b"c").unwrap(), None);
        m.commit(r).unwrap();
        m.purge(Ts::MAX).unwrap();
        assert_eq!(m.residue().unwrap(), (0, 0));
        assert_eq!(m.stats().savepoint_rollbacks, 3);
    }

    #[test]
    fn rolling_back_past_nested_savepoints_undoes_newest_first() {
        let (mut m, t) = manager();
        let w = m.begin().unwrap();
        m.put(w, t, b"a", b"uno").unwrap();
        let sp1 = m.savepoint(w).unwrap();
        m.put(w, t, b"a", b"dos").unwrap();
        m.savepoint(w).unwrap();
        m.put(w, t, b"a", b"tres").unwrap();
        m.savepoint(w).unwrap();
        m.delete(w, t, b"a").unwrap();
        // Tres entradas posteriores a `sp1` para la misma fila.
        m.rollback_to(w, sp1).unwrap();
        assert_eq!(m.get(w, t, b"a").unwrap().as_deref(), Some(&b"uno"[..]));
        m.commit(w).unwrap();
        m.purge(Ts::MAX).unwrap();
        assert_eq!(m.residue().unwrap(), (0, 0));
    }

    #[test]
    fn a_tree_freed_by_a_savepoint_leaves_no_locks_behind() {
        let (mut m, _) = manager();
        let w = m.begin().unwrap();
        let sp = m.savepoint(w).unwrap();
        let tree = m.create_tree(w, NO_KEY_REF).unwrap();
        let root = m.tree_root(tree).unwrap();
        m.put(w, tree, b"x", b"1").unwrap();
        m.rollback_to(w, sp).unwrap();
        assert!(
            !m.locks.holds_any(w),
            "bloqueos de un árbol que ya no existe"
        );
        // Otra transacción reutiliza la página como raíz de su árbol y escribe la misma
        // clave sin esperar a `w`, que sigue viva. El árbol es otro: su nombre no se
        // repite aunque la página sí.
        let o = m.begin().unwrap();
        let again = m.create_tree(o, NO_KEY_REF).unwrap();
        assert_ne!(again, tree);
        assert_eq!(
            m.tree_root(again).unwrap(),
            root,
            "la página liberada se reutiliza"
        );
        m.put(o, again, b"x", b"2").unwrap();
        m.commit(o).unwrap();
        // El árbol liberado ya no existe para nadie.
        assert!(matches!(m.put(w, tree, b"x", b"3"), Err(TxnError::NoTree(t)) if t == tree));
        m.commit(w).unwrap();
    }

    #[test]
    fn an_aborted_transaction_with_savepoints_is_undone_whole() {
        let (mut m, t) = manager();
        let setup = m.begin().unwrap();
        m.put(setup, t, b"a", b"confirmada").unwrap();
        m.commit(setup).unwrap();
        let w = m.begin().unwrap();
        m.put(w, t, b"a", b"uno").unwrap();
        m.savepoint(w).unwrap();
        m.put(w, t, b"a", b"dos").unwrap();
        m.savepoint(w).unwrap();
        m.delete(w, t, b"a").unwrap();
        // Un lector antiguo recorre la cadena entera.
        m.rollback(w).unwrap();
        let r = m.begin().unwrap();
        assert_eq!(
            m.get(r, t, b"a").unwrap().as_deref(),
            Some(&b"confirmada"[..])
        );
        m.commit(r).unwrap();
        m.purge(Ts::MAX).unwrap();
        assert_eq!(m.residue().unwrap(), (0, 0));
    }

    #[test]
    fn readers_follow_a_committed_chain_through_intermediate_versions() {
        let (mut m, t) = manager();
        let setup = m.begin().unwrap();
        m.put(setup, t, b"a", b"vieja").unwrap();
        m.commit(setup).unwrap();
        let old = m.begin().unwrap();
        let w = m.begin().unwrap();
        m.put(w, t, b"a", b"uno").unwrap();
        m.savepoint(w).unwrap();
        m.put(w, t, b"a", b"dos").unwrap();
        m.commit(w).unwrap();
        assert_eq!(m.get(old, t, b"a").unwrap().as_deref(), Some(&b"vieja"[..]));
        let new = m.begin().unwrap();
        assert_eq!(m.get(new, t, b"a").unwrap().as_deref(), Some(&b"dos"[..]));
        m.commit(old).unwrap();
        m.commit(new).unwrap();
        m.purge(Ts::MAX).unwrap();
        assert_eq!(m.residue().unwrap(), (0, 0));
    }

    #[test]
    fn previous_versions_are_sealed_with_their_table_key() {
        let (mut m, _) = manager();
        let setup = m.begin().unwrap();
        let schema = m.create_key(setup).unwrap();
        let a = m.create_tree(setup, schema).unwrap();
        let b = m.create_tree(setup, schema).unwrap();
        m.put(setup, a, b"k", b"VALOR-ANTERIOR-SECRETO").unwrap();
        m.put(setup, b, b"k", b"otro").unwrap();
        m.commit(setup).unwrap();
        let (ka, kb) = (
            m.tree_key(a).unwrap().unwrap(),
            m.tree_key(b).unwrap().unwrap(),
        );
        assert!(ka != kb && ka != m.store.system_key());
        let w = m.begin().unwrap();
        m.put(w, a, b"k", b"nuevo").unwrap();
        m.put(w, b, b"k", b"nuevo").unwrap();
        let raw = m
            .versions
            .scan(
                &mut m.store,
                &w.to_be_bytes(),
                Some(&(w + 1).to_be_bytes()),
                10,
            )
            .unwrap();
        assert_eq!(raw.len(), 2);
        for (_, v) in &raw {
            assert!(
                !v.windows(6).any(|x| x == b"VALOR-"),
                "versión anterior en claro"
            );
            // `ENTRY_ROW | tabla u64 | clave u32 | ...`: la clave es la de su tabla, que
            // muere con ella.
            let table = u64::from_le_bytes(v[1..9].try_into().unwrap());
            let key = u32::from_le_bytes(v[9..13].try_into().unwrap());
            let want = if table == a.raw() { ka } else { kb };
            assert_eq!(key, want, "versión sellada con otra clave");
        }
        // Una entrada copiada a otra posición, o con otra tabla, no se abre.
        let (ref k0, ref v0) = raw[0];
        let (ref k1, _) = raw[1];
        assert!(m.open_entry(k0, v0).is_ok());
        assert!(m.open_entry(k1, v0).is_err());
        let mut other = v0.clone();
        other[1..9].copy_from_slice(&b.raw().to_le_bytes());
        assert!(m.open_entry(k0, &other).is_err());
        // Una lectura anterior sigue la cadena a través de lo sellado.
        let r = m.begin().unwrap();
        assert_eq!(
            m.get(r, a, b"k").unwrap().as_deref(),
            Some(&b"VALOR-ANTERIOR-SECRETO"[..])
        );
        m.commit(r).unwrap();
        m.rollback(w).unwrap();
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
    fn time_samples_map_instants_to_timestamps_and_survive_purge() {
        let (mut m, t) = manager();
        let mut at = Vec::new();
        for (i, ms) in [1_000, 1_000 + TIME_SAMPLE_MS, 1_000 + 3 * TIME_SAMPLE_MS]
            .into_iter()
            .enumerate()
        {
            m.set_now(ms);
            // El reloj nunca retrocede.
            m.set_now(ms - 1);
            let a = m.begin().unwrap();
            m.put(a, t, &[i as u8], b"v").unwrap();
            at.push((ms, m.commit(a).unwrap()));
        }
        assert_eq!(m.ts_at(999).unwrap(), 0, "antes de la primera muestra");
        for &(ms, ts) in &at {
            assert_eq!(m.ts_at(ms).unwrap(), ts);
            assert_eq!(m.ts_at(ms + 1).unwrap(), ts);
        }
        // Un commit sin avanzar el intervalo no deja muestra: cuenta la anterior.
        let a = m.begin().unwrap();
        m.put(a, t, b"x", b"v").unwrap();
        m.commit(a).unwrap();
        assert_eq!(m.ts_at(at[2].0).unwrap(), at[2].1);
        // La purga conserva la muestra más reciente bajo el horizonte.
        let h = m.purge(at[2].1).unwrap();
        assert_eq!(h, at[2].1);
        assert_eq!(m.ts_at(u64::MAX).unwrap(), at[2].1);
        assert_eq!(m.ts_at(at[2].0).unwrap(), at[2].1);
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
