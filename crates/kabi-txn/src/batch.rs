//! El lote de escritura: lo que una transacción confirmada deja para los demás nodos.
//!
//! Es el *write set* de Galera y de MySQL Group Replication: la transacción se ejecuta
//! en el líder y solo su resultado viaja, una vez, al confirmar. Lleva el valor final de
//! cada fila que tocó y los árboles y las claves que creó o borró, con nombres que valen
//! en todos los nodos ([`TreeId`], [`KeyRef`]): nunca una página ni una clave de un nodo.
//!
//! Formato, con los enteros en little-endian:
//!
//! ```text
//! versión u8 | origen u64 | ts u64 | reloj u64 | hora u64 | operaciones...
//! operación: tipo u8 y, según el tipo:
//!   1 crear clave     clave u64
//!   2 retirar clave   clave u64
//!   3 crear árbol     árbol u64 | clave madre u64
//!   4 borrar árbol    árbol u64 | retener u8
//!   5 poner fila      árbol u64 | longitud u32 | clave | longitud u32 | valor
//!   6 borrar fila     árbol u64 | longitud u32 | clave
//! ```
//!
//! Un lote llega del log de Raft, que escribieron otros nodos: [`Batch::decode`] no se
//! fía de él. No reserva memoria por una longitud que no ha comprobado, no pasa del
//! final y exige que no sobre nada.

use crate::TxnId;
use crate::local::{KeyRef, MAX_BATCH, TreeId, Ts};
use std::fmt;

/// Versión del formato.
pub const VERSION: u8 = 1;

const CREATE_KEY: u8 = 1;
const DROP_KEY: u8 = 2;
const CREATE_TREE: u8 = 3;
const DROP_TREE: u8 = 4;
const PUT: u8 = 5;
const DELETE: u8 = 6;

/// Una operación de un lote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Crear una clave de esquema.
    CreateKey(KeyRef),
    /// Retirar una clave de esquema.
    DropKey(KeyRef),
    /// Crear un árbol bajo una clave de esquema.
    CreateTree {
        /// El árbol.
        tree: TreeId,
        /// La clave de su esquema.
        parent: KeyRef,
    },
    /// Borrar un árbol.
    DropTree {
        /// El árbol.
        tree: TreeId,
        /// Si se conserva hasta que la purga alcance el commit.
        retain: bool,
    },
    /// Poner una fila.
    Put {
        /// El árbol.
        tree: TreeId,
        /// La clave de la fila.
        key: Vec<u8>,
        /// Su valor.
        value: Vec<u8>,
    },
    /// Borrar una fila.
    Delete {
        /// El árbol.
        tree: TreeId,
        /// La clave de la fila.
        key: Vec<u8>,
    },
}

impl Op {
    /// Lo que ocupa codificada.
    pub fn size(&self) -> usize {
        match self {
            Op::CreateKey(_) | Op::DropKey(_) => 9,
            Op::CreateTree { .. } => 17,
            Op::DropTree { .. } => 10,
            Op::Put { key, value, .. } => 17 + key.len() + value.len(),
            Op::Delete { key, .. } => 13 + key.len(),
        }
    }
}

/// Lo que una transacción confirmada escribió.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    /// La transacción, con el número de su nodo en los bits bajos.
    pub origin: TxnId,
    /// Timestamp de commit.
    pub ts: Ts,
    /// Hasta dónde había llegado el reloj del líder.
    pub clock: u64,
    /// La hora del líder, en milisegundos.
    pub now_ms: u64,
    /// Las operaciones, en orden.
    pub ops: Vec<Op>,
}

/// Lo que ocupa la cabecera de un lote.
pub const HEADER: usize = 33;

/// Por qué un lote no se entiende.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchError {
    /// Es de una versión del formato que este nodo no conoce.
    Version(u8),
    /// Se acaba antes de tiempo.
    Short,
    /// Es más grande de lo que un lote puede ser.
    TooBig,
    /// Una operación de un tipo desconocido.
    Kind(u8),
    /// Un identificador que no puede ser.
    Id,
    /// Un indicador que no es 0 ni 1.
    Flag(u8),
}

impl fmt::Display for BatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BatchError::Version(v) => write!(f, "lote de la versión {v}, desconocida"),
            BatchError::Short => write!(f, "lote cortado"),
            BatchError::TooBig => write!(f, "lote demasiado grande"),
            BatchError::Kind(k) => write!(f, "operación de tipo {k}, desconocido"),
            BatchError::Id => write!(f, "identificador inválido en un lote"),
            BatchError::Flag(b) => write!(f, "indicador {b} en un lote"),
        }
    }
}

impl std::error::Error for BatchError {}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], BatchError> {
        if self.rest.len() < n {
            return Err(BatchError::Short);
        }
        let (a, b) = self.rest.split_at(n);
        self.rest = b;
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8, BatchError> {
        Ok(self.take(1)?[0])
    }

    fn u64(&mut self) -> Result<u64, BatchError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8")))
    }

    fn tree(&mut self) -> Result<TreeId, BatchError> {
        TreeId::from_raw(self.u64()?).ok_or(BatchError::Id)
    }

    /// Un bloque con su longitud delante. La longitud se comprueba contra lo que queda
    /// antes de copiar nada.
    fn block(&mut self) -> Result<Vec<u8>, BatchError> {
        let n = u32::from_le_bytes(self.take(4)?.try_into().expect("4"));
        let n = usize::try_from(n).map_err(|_| BatchError::Short)?;
        Ok(self.take(n)?.to_vec())
    }
}

fn put_block(out: &mut Vec<u8>, b: &[u8]) {
    let n = u32::try_from(b.len()).expect("un bloque de un lote cabe en 32 bits");
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(b);
}

impl Batch {
    /// Lo que ocupa codificado.
    pub fn size(&self) -> usize {
        HEADER + self.ops.iter().map(Op::size).sum::<usize>()
    }

    /// Forma que viaja por el log.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.size());
        out.push(VERSION);
        for v in [self.origin, self.ts, self.clock, self.now_ms] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for op in &self.ops {
            match op {
                Op::CreateKey(k) => {
                    out.push(CREATE_KEY);
                    out.extend_from_slice(&k.to_le_bytes());
                }
                Op::DropKey(k) => {
                    out.push(DROP_KEY);
                    out.extend_from_slice(&k.to_le_bytes());
                }
                Op::CreateTree { tree, parent } => {
                    out.push(CREATE_TREE);
                    out.extend_from_slice(&tree.raw().to_le_bytes());
                    out.extend_from_slice(&parent.to_le_bytes());
                }
                Op::DropTree { tree, retain } => {
                    out.push(DROP_TREE);
                    out.extend_from_slice(&tree.raw().to_le_bytes());
                    out.push(u8::from(*retain));
                }
                Op::Put { tree, key, value } => {
                    out.push(PUT);
                    out.extend_from_slice(&tree.raw().to_le_bytes());
                    put_block(&mut out, key);
                    put_block(&mut out, value);
                }
                Op::Delete { tree, key } => {
                    out.push(DELETE);
                    out.extend_from_slice(&tree.raw().to_le_bytes());
                    put_block(&mut out, key);
                }
            }
        }
        out
    }

    /// Lee un lote que llega del log.
    pub fn decode(bytes: &[u8]) -> Result<Self, BatchError> {
        if bytes.len() > MAX_BATCH {
            return Err(BatchError::TooBig);
        }
        let mut r = Reader { rest: bytes };
        match r.u8()? {
            VERSION => {}
            v => return Err(BatchError::Version(v)),
        }
        let origin = r.u64()?;
        let ts = r.u64()?;
        let clock = r.u64()?;
        let now_ms = r.u64()?;
        if origin == 0 {
            return Err(BatchError::Id);
        }
        let mut ops = Vec::new();
        while !r.rest.is_empty() {
            ops.push(match r.u8()? {
                CREATE_KEY => Op::CreateKey(r.key()?),
                DROP_KEY => Op::DropKey(r.key()?),
                CREATE_TREE => Op::CreateTree {
                    tree: r.tree()?,
                    parent: r.u64()?,
                },
                DROP_TREE => Op::DropTree {
                    tree: r.tree()?,
                    retain: match r.u8()? {
                        0 => false,
                        1 => true,
                        b => return Err(BatchError::Flag(b)),
                    },
                },
                PUT => Op::Put {
                    tree: r.tree()?,
                    key: r.block()?,
                    value: r.block()?,
                },
                DELETE => Op::Delete {
                    tree: r.tree()?,
                    key: r.block()?,
                },
                k => return Err(BatchError::Kind(k)),
            });
        }
        Ok(Batch {
            origin,
            ts,
            clock,
            now_ms,
            ops,
        })
    }
}

impl Reader<'_> {
    /// Una clave de esquema con nombre: la 0 (la del sistema) no se crea ni se retira.
    fn key(&mut self) -> Result<KeyRef, BatchError> {
        match self.u64()? {
            0 => Err(BatchError::Id),
            k => Ok(k),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(n: u64) -> TreeId {
        TreeId::from_raw(n).unwrap()
    }

    fn sample() -> Batch {
        Batch {
            origin: 4097,
            ts: 8193,
            clock: 3,
            now_ms: 1_700_000_000_000,
            ops: vec![
                Op::CreateKey(7),
                Op::CreateTree {
                    tree: tree(9),
                    parent: 7,
                },
                Op::CreateTree {
                    tree: tree(10),
                    parent: 0,
                },
                Op::Put {
                    tree: tree(9),
                    key: b"k".to_vec(),
                    value: b"valor".to_vec(),
                },
                Op::Put {
                    tree: tree(9),
                    key: Vec::new(),
                    value: Vec::new(),
                },
                Op::Delete {
                    tree: tree(1),
                    key: b"fuera".to_vec(),
                },
                Op::DropTree {
                    tree: tree(3),
                    retain: true,
                },
                Op::DropTree {
                    tree: tree(4),
                    retain: false,
                },
                Op::DropKey(5),
            ],
        }
    }

    #[test]
    fn a_batch_round_trips() {
        let b = sample();
        let bytes = b.encode();
        assert_eq!(bytes.len(), b.size());
        assert_eq!(Batch::decode(&bytes), Ok(b));
        let empty = Batch {
            ops: Vec::new(),
            ..sample()
        };
        assert_eq!(empty.encode().len(), HEADER);
        assert_eq!(Batch::decode(&empty.encode()), Ok(empty));
    }

    #[test]
    fn every_cut_is_refused() {
        let bytes = sample().encode();
        // Cortar entre dos operaciones deja un lote válido más corto: con eso no se
        // puede hacer nada aquí, lo impide el log (CRC y autenticación de cada entrada).
        let mut edges = vec![HEADER];
        for op in &sample().ops {
            edges.push(edges.last().unwrap() + op.size());
        }
        for n in 0..bytes.len() {
            let r = Batch::decode(&bytes[..n]);
            if edges.contains(&n) {
                assert!(r.is_ok(), "corte en {n}");
            } else {
                assert_eq!(r, Err(BatchError::Short), "corte en {n}");
            }
        }
    }

    #[test]
    fn what_cannot_be_is_refused() {
        let good = sample().encode();
        let with = |at: usize, b: u8| {
            let mut v = good.clone();
            v[at] = b;
            Batch::decode(&v)
        };
        assert_eq!(with(0, 2), Err(BatchError::Version(2)));
        assert_eq!(with(0, 0), Err(BatchError::Version(0)));
        // Primera operación: su tipo.
        assert_eq!(with(HEADER, 0), Err(BatchError::Kind(0)));
        assert_eq!(with(HEADER, 7), Err(BatchError::Kind(7)));
        // Origen 0.
        let mut v = good.clone();
        v[1..9].fill(0);
        assert_eq!(Batch::decode(&v), Err(BatchError::Id));
        // Clave 0 al crear y al retirar; árbol 0 y árbol reservado.
        let one = |op: Op| Batch {
            ops: vec![op],
            ..sample()
        };
        let zeroed = |b: Batch| {
            let mut v = b.encode();
            v[HEADER + 1..HEADER + 9].fill(0);
            Batch::decode(&v)
        };
        assert_eq!(zeroed(one(Op::CreateKey(7))), Err(BatchError::Id));
        assert_eq!(zeroed(one(Op::DropKey(7))), Err(BatchError::Id));
        for op in [
            Op::CreateTree {
                tree: tree(9),
                parent: 1,
            },
            Op::DropTree {
                tree: tree(9),
                retain: true,
            },
            Op::Put {
                tree: tree(9),
                key: Vec::new(),
                value: Vec::new(),
            },
            Op::Delete {
                tree: tree(9),
                key: Vec::new(),
            },
        ] {
            assert_eq!(zeroed(one(op.clone())), Err(BatchError::Id), "{op:?}");
            let mut v = one(op.clone()).encode();
            v[HEADER + 1..HEADER + 9].fill(0xff);
            assert_eq!(Batch::decode(&v), Err(BatchError::Id), "{op:?}");
        }
        // El indicador de retener.
        let drop = one(Op::DropTree {
            tree: tree(9),
            retain: true,
        });
        let mut v = drop.encode();
        *v.last_mut().unwrap() = 2;
        assert_eq!(Batch::decode(&v), Err(BatchError::Flag(2)));
    }

    #[test]
    fn a_lying_length_reserves_nothing() {
        // Una fila que dice medir 4 GiB y no trae nada detrás.
        let mut v = Batch {
            ops: Vec::new(),
            ..sample()
        }
        .encode();
        v.push(PUT);
        v.extend_from_slice(&9u64.to_le_bytes());
        v.extend_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(Batch::decode(&v), Err(BatchError::Short));
        // Y una clave buena seguida de un valor que miente.
        v.truncate(v.len() - 4);
        v.extend_from_slice(&1u32.to_le_bytes());
        v.push(b'k');
        v.extend_from_slice(&(u32::MAX - 1).to_le_bytes());
        v.push(0);
        assert_eq!(Batch::decode(&v), Err(BatchError::Short));
    }

    #[test]
    fn the_size_limit_is_exact() {
        let fill = |n: usize| {
            Batch {
                ops: vec![Op::Put {
                    tree: tree(9),
                    key: Vec::new(),
                    value: vec![0; n],
                }],
                ..sample()
            }
            .encode()
        };
        let most = MAX_BATCH - HEADER - 17;
        assert_eq!(fill(most).len(), MAX_BATCH);
        assert!(Batch::decode(&fill(most)).is_ok());
        assert_eq!(Batch::decode(&fill(most + 1)), Err(BatchError::TooBig));
    }
}
