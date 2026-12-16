//! HLC, intenciones de escritura, commits en paralelo, bloqueos y detector de interbloqueos.
//!
//! De momento, transacciones MVCC de un nodo ([`local`]) y bloqueos de fila con
//! detección de interbloqueos ([`lock`]). Las transacciones distribuidas llegan en la
//! fase 1b.

pub mod local;
pub mod lock;

/// Identificador de transacción.
pub type TxnId = u64;

pub use local::{META_SPACE, Savepoint, Ts, TxnError, TxnManager, TxnStats};
pub use lock::{Acquire, LockManager, LockMode};
