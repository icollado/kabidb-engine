//! HLC, intenciones de escritura, commits en paralelo, bloqueos y detector de interbloqueos.
//!
//! Transacciones MVCC de un nodo ([`local`]), bloqueos de fila con detección de
//! interbloqueos ([`lock`]) y el lote de escritura que una transacción confirmada deja
//! para los demás nodos de su grupo ([`batch`]). Las transacciones que tocan varios
//! grupos llegan después.

pub mod batch;
pub mod local;
pub mod lock;

/// Identificador de transacción.
pub type TxnId = u64;

pub use batch::{Batch, BatchError, Op};
pub use local::{
    Applied, Confirmed, KeyRef, MAX_BATCH, MAX_NODE, META_SPACE, NO_KEY_REF, NODE_BITS, Outcome,
    ReplicateError, Replicator, Savepoint, TreeId, Ts, TxnError, TxnManager, TxnStats, node_of,
};
pub use lock::{Acquire, LockManager, LockMode};
