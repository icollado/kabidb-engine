//! Buffer manager, B+tree, almacén de versiones MVCC y checkpoints.
//!
//! De momento contiene el prototipo de buffer manager de la fase 0 ([`buffer`]), el
//! formato de página ([`page`]) y el CRC-32C ([`crc`]).

pub mod buffer;
pub mod crc;
pub mod page;

pub use buffer::{BufferConfig, BufferManager, Error, FrameId, Stats};
pub use page::{Lsn, PageId};
