//! Buffer manager, B+tree, almacén de versiones MVCC y checkpoints.
//!
//! Contiene el buffer manager ([`buffer`]), el B+tree ([`btree`]), el almacén con log de
//! redo, checkpoints y recuperación ([`store`]), el formato de página ([`page`]), el
//! cifrado en disco ([`crypt`]) y el CRC-32C ([`crc`]).

pub mod btree;
pub mod buffer;
pub mod crc;
pub mod crypt;
pub mod page;
pub mod store;
mod wal;

pub use btree::{BTree, PageAlloc, TreeError};
pub use buffer::{BufferConfig, BufferManager, Error, FrameId, Stats};
pub use crypt::{
    Encryption, Entropy, KeyError, KeyId, LocalMasterKey, MasterKey, NO_KEY, Sealer, Tamper,
};
pub use page::{Lsn, PageId};
pub use store::{KeyState, RecoveryStats, Store};
