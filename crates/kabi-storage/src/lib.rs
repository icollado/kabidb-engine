//! Buffer manager, B+tree, almacén de versiones MVCC y checkpoints.
//!
//! Contiene el buffer manager ([`buffer`]), el B+tree ([`btree`]), el formato de página
//! ([`page`]) y el CRC-32C ([`crc`]).

pub mod btree;
pub mod buffer;
pub mod crc;
pub mod page;

pub use btree::{BTree, PageAlloc, TreeError};
pub use buffer::{BufferConfig, BufferManager, Error, FrameId, Stats};
pub use page::{Lsn, PageId};
