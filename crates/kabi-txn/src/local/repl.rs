//! Una réplica de un grupo: preparar el lote de una transacción, aplicar lo que el log
//! confirma y abortar lo que quedó a medias cuando otro nodo toma el relevo.
//!
//! Ver la sección "Hito 25" del documento de diseño. Las reglas:
//!
//! - **Un solo orden**: [`TxnManager::apply`] recibe *todas* las entradas confirmadas
//!   del log, lleven lote o no, en orden y sin saltos. El índice aplicado se guarda en
//!   la misma mini-transacción que el commit del lote: tras una caída se sigue por donde
//!   se iba, y aplicar dos veces una entrada no hace nada.
//! - **Valla**: la primera entrada de un término nuevo aborta todo lo que las
//!   transacciones locales tenían a medias y deja el nodo sin poder escribir hasta
//!   [`TxnManager::lead`]. Un lote de un término anterior que no está ya en el log no
//!   se confirmará nunca, y lo que se leyó o bloqueó antes del relevo ya no vale.
//! - **El origen manda**: una réplica escribe las filas de un lote con el identificador
//!   de la transacción que las escribió en el líder. Así lo que el catálogo guarda
//!   (quién creó un índice) significa lo mismo en todos los nodos.
//! - **Nada a medias**: antes de aplicar un lote se deshace cualquier resto que esa
//!   transacción tuviera en este nodo (una aplicación que una caída cortó, o las
//!   intenciones del propio líder de antes de reiniciar).
//! - **Rechazo determinista**: un lote cuyo timestamp no es mayor que el último
//!   aplicado no se aplica, en ningún nodo.

use super::{
    APPLIED_KEY, Active, Entry, NODE_BITS, REC_HDR, Result, Status, TxnError, TxnManager, Writer,
    corrupt_entry, decode_header,
};
use crate::TxnId;
use crate::batch::{Batch, HEADER, Op};
use crate::local::{MAX_BATCH, Ts};
use kabi_env::Disk;
use kabi_storage::TreeError;
use std::collections::BTreeSet;
use std::fmt;

/// Una entrada confirmada del log de Raft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied<'a> {
    /// Su posición en el log.
    pub index: u64,
    /// El término en que se creó.
    pub term: u64,
    /// El lote que lleva, si lleva alguno (la entrada vacía de un líder nuevo y los
    /// cambios de miembros no llevan).
    pub batch: Option<&'a [u8]>,
}

/// Una entrada confirmada, tal como la devuelve un [`Replicator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmed {
    /// Su posición en el log.
    pub index: u64,
    /// El término en que se creó.
    pub term: u64,
    /// El lote que lleva, si lleva alguno.
    pub batch: Option<Vec<u8>>,
}

impl Confirmed {
    /// La entrada, para [`TxnManager::apply`].
    pub fn as_applied(&self) -> Applied<'_> {
        Applied {
            index: self.index,
            term: self.term,
            batch: self.batch.as_deref(),
        }
    }
}

/// Qué pasó al aplicar una entrada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Ya estaba aplicada.
    Old,
    /// No llevaba lote.
    Empty,
    /// La transacción quedó confirmada con ese timestamp.
    Committed(TxnId, Ts),
    /// El lote no se aplicó, en ningún nodo: su timestamp no era mayor que el último.
    /// La transacción queda abortada.
    Rejected(TxnId),
}

/// Por qué un lote no quedó confirmado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicateError {
    /// No llegó al log y no llegará: este nodo no es el líder, o aún no puede proponer.
    Refused,
    /// Llegó al log de este nodo, pero no se sabe si quedó confirmado: o aparece más
    /// adelante entre las entradas confirmadas, o no aparecerá nunca.
    Unknown,
}

/// Quien lleva un lote a los demás nodos: el grupo de Raft.
pub trait Replicator: fmt::Debug + Send {
    /// Propone el lote y espera a que quede confirmado. Devuelve, en orden, las
    /// entradas confirmadas que este nodo aún no había aplicado; la última es la del
    /// lote. Si no lo consigue dice si el lote pudo llegar al log.
    fn replicate(&mut self, batch: &[u8]) -> std::result::Result<Vec<Confirmed>, ReplicateError>;
}

/// Lo que hace de un nodo una réplica: hasta dónde ha aplicado y si manda.
#[derive(Debug)]
pub(super) struct Repl {
    link: Option<Box<dyn Replicator>>,
    /// Última entrada aplicada.
    index: u64,
    /// Su término.
    term: u64,
    /// Timestamp del último lote aplicado cuando se guardó.
    ts: Ts,
    /// Este nodo es el líder del término `term` y puede escribir.
    leading: bool,
}

impl Repl {
    fn new(ts: Ts) -> Self {
        Self {
            link: None,
            index: 0,
            term: 0,
            ts,
            leading: false,
        }
    }

    pub(super) fn leading(&self) -> bool {
        self.leading
    }

    pub(super) fn last_ts(&self) -> Ts {
        self.ts
    }

    fn encode(index: u64, term: u64, ts: Ts) -> [u8; 24] {
        let mut v = [0; 24];
        v[..8].copy_from_slice(&index.to_le_bytes());
        v[8..16].copy_from_slice(&term.to_le_bytes());
        v[16..].copy_from_slice(&ts.to_le_bytes());
        v
    }

    pub(super) fn decode(v: &[u8]) -> Option<Self> {
        if v.len() != 24 {
            return None;
        }
        let at = |i: usize| u64::from_le_bytes(v[i..i + 8].try_into().expect("8"));
        Some(Self {
            link: None,
            index: at(0),
            term: at(8),
            ts: at(16),
            leading: false,
        })
    }
}

impl<D: Disk> TxnManager<D> {
    /// Convierte el nodo en réplica de un grupo, si no lo era: desde ahora solo escribe
    /// mientras sea el líder ([`TxnManager::lead`]) y sus commits pasan por `link`. Un
    /// nodo que solo sigue al líder puede no tener `link`.
    pub fn join(&mut self, link: Option<Box<dyn Replicator>>) -> Result<()> {
        if self.repl.is_none() {
            let ts = self.last_commit;
            self.status
                .insert(&mut self.store, APPLIED_KEY, &Repl::encode(0, 0, ts))?;
            self.store.sync()?;
            self.repl = Some(Repl::new(ts));
        }
        self.repl.as_mut().expect("réplica").link = link;
        Ok(())
    }

    /// Última entrada del log aplicada (0 si ninguna o si el nodo no es una réplica).
    /// Tras abrir el almacén, el log se sigue aplicando desde la siguiente.
    pub fn applied(&self) -> u64 {
        self.repl.as_ref().map_or(0, |r| r.index)
    }

    /// Término de la última entrada aplicada.
    pub fn applied_term(&self) -> u64 {
        self.repl.as_ref().map_or(0, |r| r.term)
    }

    /// `true` si este nodo puede escribir: no está en un grupo, o es su líder.
    pub fn writable(&self) -> bool {
        self.repl.as_ref().is_none_or(Repl::leading)
    }

    /// Este nodo es el líder del término `term` y ya ha aplicado su primera entrada de
    /// ese término: desde ahora escribe. Devuelve `false`, sin cambiar nada, si lo
    /// último aplicado no es de ese término (el relevo aún no ha llegado hasta aquí, o
    /// ya hay otro).
    pub fn lead(&mut self, term: u64) -> bool {
        match &mut self.repl {
            Some(r) if r.term == term && r.index > 0 => {
                r.leading = true;
                true
            }
            _ => false,
        }
    }

    /// Deja de escribir: el nodo ya no es el líder. Lo que tenía a medias sigue vivo
    /// hasta que el log diga qué fue de ello (una entrada de otro término lo aborta).
    pub fn follow(&mut self) {
        if let Some(r) = &mut self.repl {
            r.leading = false;
        }
    }

    /// Aborta todas las transacciones locales que escribieron, tienen algún bloqueo o
    /// estaban preparadas, y deja el nodo sin poder escribir. Las que solo leían su
    /// instantánea siguen. Devuelve cuántas abortó; su siguiente operación recibe
    /// [`TxnError::NotActive`].
    pub fn fence(&mut self) -> Result<usize> {
        self.follow();
        self.abort_writers(true)
    }

    /// Aborta las transacciones locales que escribieron o estaban preparadas y, con
    /// `locks`, también las que tienen algún bloqueo.
    fn abort_writers(&mut self, locks: bool) -> Result<usize> {
        let doomed: Vec<TxnId> = self
            .active
            .iter()
            .filter(|(t, a)| {
                a.next_seq > 1 || a.prepared.is_some() || (locks && self.locks.holds_any(**t))
            })
            .map(|(t, _)| *t)
            .collect();
        for &t in &doomed {
            self.abort(t)?;
        }
        self.stats.fenced += doomed.len() as u64;
        Ok(doomed.len())
    }

    /// Transacciones preparadas de las que aún no se sabe nada.
    pub fn in_doubt(&self) -> Vec<TxnId> {
        self.active
            .iter()
            .filter(|(_, a)| a.prepared.is_some())
            .map(|(t, _)| *t)
            .collect()
    }

    /// El lote de `txn`: lo que escribió, leído de su conjunto de escritura.
    fn batch_of(&mut self, txn: TxnId, ts: Ts) -> Result<Batch> {
        let mut ops = Vec::new();
        let mut size = HEADER;
        let mut seen = BTreeSet::new();
        for (_, e) in self.entries_of(txn)? {
            let op = match e {
                Entry::Row { table, key, .. } => {
                    // Una fila reescrita después de un punto de guardado tiene más de
                    // una entrada: viaja una vez, con su valor final.
                    if !seen.insert((table, key.clone())) {
                        continue;
                    }
                    let tree = self.tree_of(table)?;
                    let rec = tree.get(&mut self.store, &key)?.ok_or_else(corrupt_entry)?;
                    let h = decode_header(&rec);
                    if h.writer != Writer::Txn(txn) {
                        return Err(corrupt_entry());
                    }
                    if h.tombstone {
                        Op::Delete { tree: table, key }
                    } else {
                        Op::Put {
                            tree: table,
                            key,
                            value: rec[REC_HDR..].to_vec(),
                        }
                    }
                }
                Entry::CreateTree(tree, parent) => Op::CreateTree { tree, parent },
                Entry::DropTree(tree) => Op::DropTree { tree, retain: true },
                Entry::FreeTree(tree) => Op::DropTree {
                    tree,
                    retain: false,
                },
                Entry::CreateKey(k) => Op::CreateKey(k),
                Entry::DropKey(k) => Op::DropKey(k),
                Entry::Dead => return Err(corrupt_entry()),
            };
            size += op.size();
            if size > MAX_BATCH {
                return Err(TxnError::TooBig { size });
            }
            ops.push(op);
        }
        Ok(Batch {
            origin: txn,
            ts,
            clock: self.clock,
            now_ms: self.now_ms,
            ops,
        })
    }

    /// Prepara `txn`: le pone timestamp y devuelve su lote. Desde aquí la transacción
    /// no admite nada más hasta que [`TxnManager::apply`] reciba el lote (queda
    /// confirmada), un cambio de término la aborte o [`TxnManager::abandon`] la
    /// devuelva a como estaba. La usa [`TxnManager::commit`]; es pública para quien
    /// maneja el log a mano.
    pub fn prepare(&mut self, txn: TxnId) -> Result<Vec<u8>> {
        self.check_writer(txn)?;
        // El timestamp después de leer el lote: si no cabe, no se gasta nada.
        let mut batch = self.batch_of(txn, 0)?;
        batch.ts = self.tick()?;
        batch.clock = self.clock;
        self.active.get_mut(&txn).expect("activa").prepared = Some(batch.ts);
        Ok(batch.encode())
    }

    /// El lote de `txn` no llegó al log y no llegará: la transacción deja de estar
    /// preparada y sigue viva. Solo quien sabe eso con certeza puede llamarla.
    pub fn abandon(&mut self, txn: TxnId) {
        if let Some(a) = self.active.get_mut(&txn) {
            a.prepared = None;
        }
    }

    pub(super) fn commit_through_log(&mut self, txn: TxnId) -> Result<Ts> {
        let bytes = self.prepare(txn)?;
        let sent = match &mut self.repl.as_mut().expect("réplica").link {
            Some(link) => link.replicate(&bytes),
            None => Err(ReplicateError::Refused),
        };
        match sent {
            Ok(entries) => {
                for e in &entries {
                    self.apply(e.as_applied())?;
                }
            }
            Err(ReplicateError::Refused) => {
                self.abandon(txn);
                return Err(TxnError::ReadOnly);
            }
            Err(ReplicateError::Unknown) => return Err(TxnError::InDoubt(txn)),
        }
        if self.active.contains_key(&txn) {
            // El replicador no devolvió el lote entre lo confirmado.
            return Err(TxnError::InDoubt(txn));
        }
        match self.txn_status(txn)? {
            Status::Committed(ts) => Ok(ts),
            _ => Err(TxnError::Fenced(txn)),
        }
    }

    /// Guarda que se aplicó hasta `index`.
    fn mark_applied(&mut self, index: u64, term: u64) -> Result<()> {
        let ts = self.last_commit;
        self.status
            .insert(&mut self.store, APPLIED_KEY, &Repl::encode(index, term, ts))?;
        let r = self.repl.as_mut().expect("réplica");
        (r.index, r.term, r.ts) = (index, term, ts);
        Ok(())
    }

    /// Aplica una entrada confirmada del log. Hay que darle todas, en orden: una
    /// anterior a la última aplicada se ignora y un salto es un error. Si falla, el
    /// nodo tiene que pararse y reabrir el almacén: al volver a recibir la entrada, lo
    /// que quedó a medias se deshace antes de repetirla.
    pub fn apply(&mut self, e: Applied<'_>) -> Result<Outcome> {
        if self.repl.is_none() {
            self.join(None)?;
        }
        let (index, term) = {
            let r = self.repl.as_ref().expect("réplica");
            (r.index, r.term)
        };
        if e.index <= index {
            return Ok(Outcome::Old);
        }
        if e.index != index + 1 {
            return Err(TxnError::Replica("falta una entrada del log"));
        }
        if e.term < term {
            return Err(TxnError::Replica("una entrada de un término anterior"));
        }
        let batch = match e.batch {
            Some(bytes) => Some(
                Batch::decode(bytes)
                    .map_err(|_| TxnError::Replica("un lote que no se entiende"))?,
            ),
            None => None,
        };
        if e.term > term {
            self.fence()?;
        }
        let Some(batch) = batch else {
            self.mark_applied(e.index, e.term)?;
            return Ok(Outcome::Empty);
        };
        let origin = batch.origin;
        let mine = self.active.get(&origin).and_then(|a| a.prepared);
        if batch.ts <= self.last_commit {
            if self.active.contains_key(&origin) {
                self.abort(origin)?;
            }
            self.mark_applied(e.index, e.term)?;
            self.stats.rejected += 1;
            return Ok(Outcome::Rejected(origin));
        }
        if mine == Some(batch.ts) {
            self.stats.confirmed += 1;
        } else {
            self.replay(&batch)?;
            self.stats.replayed += 1;
        }
        self.advance(batch.clock)?;
        self.now_ms = self.now_ms.max(batch.now_ms);
        // El estado de la transacción y el índice aplicado, juntos: o los dos o ninguno.
        let before = self.last_sample_ms;
        let status = self.status.clone();
        let (now_ms, sample) = (
            self.now_ms,
            before.is_none_or(|last| self.now_ms >= last + super::TIME_SAMPLE_MS),
        );
        self.store.atomic(|s| {
            let mut v = vec![super::COMMITTED];
            v.extend_from_slice(&batch.ts.to_le_bytes());
            status.insert(s, &origin.to_be_bytes(), &v)?;
            if sample {
                let mut k = vec![super::TIME_PREFIX];
                k.extend_from_slice(&batch.ts.to_be_bytes());
                status.insert(s, &k, &now_ms.to_le_bytes())?;
            }
            status.insert(s, APPLIED_KEY, &Repl::encode(e.index, e.term, batch.ts))?;
            Ok::<_, TreeError>(())
        })?;
        if sample {
            self.last_sample_ms = Some(now_ms);
        }
        self.committed(origin, batch.ts);
        let r = self.repl.as_mut().expect("réplica");
        (r.index, r.term, r.ts) = (e.index, e.term, batch.ts);
        Ok(Outcome::Committed(origin, batch.ts))
    }

    /// Escribe en este nodo lo que el lote dice, como la transacción de origen. Deja la
    /// transacción viva, a falta de su estado.
    fn replay(&mut self, batch: &Batch) -> Result<()> {
        let origin = batch.origin;
        // Un lote que no es de una transacción preparada aquí llega de otro líder (o de
        // antes de reiniciar): este nodo no manda, y nada de lo que sus transacciones
        // hubieran escrito puede quedar debajo de lo que el lote escribe. En un nodo que
        // sigue al líder no hay ninguna; los lectores siguen con su instantánea.
        self.follow();
        self.abort_writers(false)?;
        // Restos de una aplicación que una caída cortó, o de cuando este nodo era el
        // líder: fuera antes de empezar.
        if !self.entries_of(origin)?.is_empty() {
            self.undo(origin)?;
            self.stats.leftovers += 1;
        }
        self.finished.remove(&origin);
        self.active.insert(
            origin,
            Active {
                read_ts: self.last_commit,
                next_seq: 1,
                mark: 0,
                prepared: None,
            },
        );
        for op in &batch.ops {
            match op {
                Op::CreateKey(k) => self.new_key(origin, *k)?,
                Op::DropKey(k) => self.retire(origin, *k)?,
                Op::CreateTree { tree, parent } => {
                    if self.tree(*tree)?.is_some() {
                        return Err(TxnError::Replica("el lote crea un árbol que ya existe"));
                    }
                    self.new_tree(origin, *tree, *parent)?;
                }
                Op::DropTree { tree, retain } => self.unlink(origin, *tree, *retain)?,
                Op::Put { tree, key, value } => {
                    if !self.fits(key.len(), value.len()) {
                        return Err(TxnError::Replica("el lote trae una fila que no cabe"));
                    }
                    self.write_locked(origin, *tree, key, Some(value))
                        .map_err(replica)?;
                }
                Op::Delete { tree, key } => {
                    self.write_locked(origin, *tree, key, None)
                        .map_err(replica)?;
                }
            }
        }
        Ok(())
    }
}

/// Número de nodo de un identificador salido de un reloj.
pub fn node_of(id: u64) -> u16 {
    (id & ((1 << NODE_BITS) - 1)) as u16
}

/// Un lote que nombra un árbol que este nodo no tiene no se puede aplicar.
fn replica(e: TxnError) -> TxnError {
    match e {
        TxnError::NoTree(_) => TxnError::Replica("el lote escribe en un árbol que no existe"),
        e => e,
    }
}
