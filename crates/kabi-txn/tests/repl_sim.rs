//! Simulación determinista de un grupo de réplicas que aplican los lotes de un líder.
//!
//! Tres nodos, cada uno con su almacén, su número y sus claves (unos cifrados y otros
//! no). El "log de Raft" es una lista de entradas ya confirmadas; cada nodo la aplica a
//! su ritmo. En el líder, varias sesiones intercalan transacciones: filas, árboles y
//! claves de esquema creados y borrados, puntos de guardado, `ROLLBACK`. Al confirmar,
//! el replicador de la simulación decide qué pasa con el lote: queda confirmado, se
//! rechaza sin llegar al log, o el líder se queda sin saberlo (y el lote está en el log,
//! o se perdió). Además hay relevos de líder, caídas que pierden lo no sincronizado
//! (también a media aplicación de un lote), checkpoints, purgas con horizontes al azar
//! y lectores en cualquier nodo.
//!
//! El modelo guarda el estado tras cada entrada del log. Se comprueba que:
//!
//! - un nodo que ha aplicado hasta una entrada tiene exactamente las filas del modelo
//!   en esa entrada, en la tabla de sistema y en cada árbol vivo;
//! - la instantánea de un lector no cambia mientras el nodo sigue aplicando, ni con un
//!   relevo, y su timestamp es el del último lote aplicado cuando empezó;
//! - una lectura `AS OF` en cualquier nodo devuelve lo que el modelo tenía entonces;
//! - un nodo que no es el líder no escribe;
//! - tras un relevo, lo que el líder anterior tenía a medias está abortado, y un lote
//!   perdido no deja rastro; uno que quedó en el log se confirma en todos;
//! - una caída y volver a aplicar dejan lo mismo que aplicar una vez;
//! - al final, con todo aplicado y purgado, los nodos tienen los mismos árboles y las
//!   mismas filas, ninguna versión ni estado pendiente, cada página en un árbol vivo o
//!   en la lista de libres, y las claves justas.
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una sola.

use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BTree, BufferConfig, PageId, Store};
use kabi_txn::local::{STATUS_ROOT, VERSIONS_ROOT};
use kabi_txn::{
    Applied, Batch, Confirmed, KeyRef, LockMode, META_SPACE, NO_KEY_REF, Outcome, ReplicateError,
    Replicator, Savepoint, TreeId, Ts, TxnError, TxnId, TxnManager, node_of,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

const NODES: usize = 3;
const STEPS: usize = 3000;
const SECTOR: usize = 64;
/// La tabla de sistema: sus filas y las marcadoras de los árboles vivos.
const T0: TreeId = TreeId::system(1);

type Key = (TreeId, Vec<u8>);
type Map = BTreeMap<Key, Vec<u8>>;
/// Lo que una transacción ha escrito: `None` es un borrado.
type Own = BTreeMap<Key, Option<Vec<u8>>>;

/// Estado confirmado tras una entrada del log.
#[derive(Debug, Clone)]
struct State {
    ts: Ts,
    rows: Map,
}

/// Clave de la fila marcadora de un árbol; su valor es la clave de su esquema.
fn marker(tree: TreeId) -> Vec<u8> {
    let mut k = vec![b'T'];
    k.extend_from_slice(&tree.raw().to_be_bytes());
    k
}

/// Árboles vivos en un estado, con la clave de su esquema.
fn live(rows: &Map) -> Vec<(TreeId, KeyRef)> {
    rows.iter()
        .filter(|((t, k), _)| *t == T0 && k.first() == Some(&b'T'))
        .map(|((_, k), v)| {
            let tree = TreeId::from_raw(u64::from_be_bytes(k[1..9].try_into().expect("8")))
                .expect("árbol");
            (tree, u64::from_le_bytes(v[..].try_into().expect("clave")))
        })
        .collect()
}

fn overlay(map: &mut Map, own: &Own) {
    for (k, v) in own {
        match v {
            Some(v) => {
                map.insert(k.clone(), v.clone());
            }
            None => {
                map.remove(k);
            }
        }
    }
}

/// Filas de un árbol en un mapa.
fn rows_of(map: &Map, tree: TreeId) -> Vec<(Vec<u8>, Vec<u8>)> {
    map.range((tree, Vec::new())..)
        .take_while(|((t, _), _)| *t == tree)
        .map(|((_, k), v)| (k.clone(), v.clone()))
        .collect()
}

/// Qué hará el replicador con el próximo lote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Plan {
    Confirm,
    Refuse,
    /// El líder no lo sabe, pero el lote está en el log.
    Keep,
    /// El líder no lo sabe, y el lote se perdió.
    Lose,
}

#[derive(Debug)]
struct Net {
    /// Entradas confirmadas: término y lote.
    log: Vec<(u64, Option<Vec<u8>>)>,
    term: u64,
    plan: Plan,
    /// Hasta dónde ha aplicado el líder.
    from: u64,
    /// Lotes entregados al replicador.
    calls: u64,
}

#[derive(Debug)]
struct Link(Arc<Mutex<Net>>);

impl Replicator for Link {
    fn replicate(&mut self, batch: &[u8]) -> Result<Vec<Confirmed>, ReplicateError> {
        let mut n = self.0.lock().expect("red");
        n.calls += 1;
        let term = n.term;
        match n.plan {
            Plan::Refuse => Err(ReplicateError::Refused),
            Plan::Lose => Err(ReplicateError::Unknown),
            Plan::Keep => {
                n.log.push((term, Some(batch.to_vec())));
                Err(ReplicateError::Unknown)
            }
            Plan::Confirm => {
                n.log.push((term, Some(batch.to_vec())));
                Ok((n.from as usize..n.log.len())
                    .map(|i| Confirmed {
                        index: i as u64 + 1,
                        term: n.log[i].0,
                        batch: n.log[i].1.clone(),
                    })
                    .collect())
            }
        }
    }
}

/// Clave maestra de un nodo (ninguna: sin cifrar) y registro de sus nonces.
#[derive(Debug)]
struct Keys {
    master: Option<Arc<kabi_storage::LocalMasterKey>>,
    audit: kabi_storage::crypt::NonceAudit,
}

impl Keys {
    fn new(rng: &mut Rng) -> Self {
        let master = rng.chance(0.7).then(|| {
            let mut k = [0u8; 32];
            for c in k.chunks_mut(8) {
                c.copy_from_slice(&rng.next_u64().to_le_bytes());
            }
            Arc::new(kabi_storage::LocalMasterKey::new("sim", k))
        });
        Self {
            master,
            audit: Default::default(),
        }
    }

    fn enc(&self, rng: &mut Rng) -> kabi_storage::Encryption {
        match &self.master {
            None => kabi_storage::Encryption::Off,
            Some(m) => kabi_storage::Encryption::On {
                master: m.clone(),
                entropy: kabi_storage::Entropy::audited(rng.fork(), self.audit.clone()),
            },
        }
    }
}

struct Node {
    cfg: BufferConfig,
    keys: Keys,
    m: Option<TxnManager<SimDisk>>,
    /// Transacciones que este nodo tenía a medias cuando dejó de ser el líder, y si
    /// habían escrito o bloqueado algo.
    zombies: Vec<(TxnId, bool)>,
    /// Contadores de los gestores anteriores a cada caída.
    past: kabi_txn::TxnStats,
}

#[derive(Debug, Default)]
struct Session {
    txn: Option<TxnId>,
    own: Own,
    savepoints: Vec<(Savepoint, Own)>,
    /// Ha escrito o bloqueado algo.
    touched: bool,
    /// Preparada sin saber qué fue de su lote.
    doubt: bool,
}

/// Un lector: en qué nodo, su transacción y hasta dónde había aplicado el nodo.
#[derive(Debug, Clone, Copy)]
struct Reader {
    node: usize,
    txn: TxnId,
    index: usize,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Totals {
    commits: u64,
    refused: u64,
    kept: u64,
    lost: u64,
    empty_batches: u64,
    handovers: u64,
    crashes: u64,
    leader_crashes: u64,
    applied: u64,
    reapplied: u64,
    replayed: u64,
    confirmed: u64,
    leftovers: u64,
    fenced: u64,
    zombies: u64,
    survivors: u64,
    read_only_refusals: u64,
    reader_checks: u64,
    as_of_reads: u64,
    too_old: u64,
    purges: u64,
    trees_created: u64,
    trees_dropped: u64,
    trees_freed: u64,
    keys_created: u64,
    savepoint_rollbacks: u64,
    waits: u64,
    verifies: u64,
    digest: u64,
}

impl Totals {
    fn add(&mut self, o: &Totals) {
        self.commits += o.commits;
        self.refused += o.refused;
        self.kept += o.kept;
        self.lost += o.lost;
        self.empty_batches += o.empty_batches;
        self.handovers += o.handovers;
        self.crashes += o.crashes;
        self.leader_crashes += o.leader_crashes;
        self.applied += o.applied;
        self.reapplied += o.reapplied;
        self.replayed += o.replayed;
        self.confirmed += o.confirmed;
        self.leftovers += o.leftovers;
        self.fenced += o.fenced;
        self.zombies += o.zombies;
        self.survivors += o.survivors;
        self.read_only_refusals += o.read_only_refusals;
        self.reader_checks += o.reader_checks;
        self.as_of_reads += o.as_of_reads;
        self.too_old += o.too_old;
        self.purges += o.purges;
        self.trees_created += o.trees_created;
        self.trees_dropped += o.trees_dropped;
        self.trees_freed += o.trees_freed;
        self.keys_created += o.keys_created;
        self.savepoint_rollbacks += o.savepoint_rollbacks;
        self.waits += o.waits;
        self.verifies += o.verifies;
        self.digest ^= o.digest;
    }
}

struct Sim {
    rng: Rng,
    net: Arc<Mutex<Net>>,
    nodes: Vec<Node>,
    leader: usize,
    sessions: Vec<Session>,
    readers: Vec<Reader>,
    /// `states[i]`: el estado tras la entrada `i` del log (`states[0]`: el inicial).
    states: Vec<State>,
    /// Árboles que alguna transacción borró sin retención: pueden faltar antes de que
    /// la purga alcance su borrado.
    unretained: BTreeSet<TreeId>,
    t: Totals,
}

impl Sim {
    fn new(seed: u64) -> Self {
        let mut rng = Rng::new(seed);
        let mut nodes = Vec::new();
        let mut first_ts = None;
        for id in 1..=NODES as u16 {
            let base = 512 << rng.below(2);
            let cfg = BufferConfig {
                base_page_size: base,
                classes: 1,
                memory_budget: base * rng.range(96, 192) as usize,
                cooling_percent: rng.range(5, 40) as u8,
            };
            let keys = Keys::new(&mut rng);
            let d = SimDisk::new;
            let store = Store::open(
                cfg.clone(),
                vec![d()],
                d(),
                d(),
                d(),
                rng.fork(),
                keys.enc(&mut rng),
            )
            .expect("abrir");
            let mut m = TxnManager::create_as(store, id).expect("crear");
            assert_eq!(m.create_table().expect("tabla"), T0);
            m.join(None).expect("réplica");
            assert_eq!(m.node(), id);
            // Todos los nodos parten del mismo punto.
            assert_eq!(*first_ts.get_or_insert(m.last_commit()), m.last_commit());
            nodes.push(Node {
                cfg,
                keys,
                m: Some(m),
                zombies: Vec::new(),
                past: Default::default(),
            });
        }
        let net = Arc::new(Mutex::new(Net {
            log: Vec::new(),
            term: 0,
            plan: Plan::Confirm,
            from: 0,
            calls: 0,
        }));
        let sessions = (0..rng.range(2, 5)).map(|_| Session::default()).collect();
        let mut sim = Self {
            rng,
            net,
            nodes,
            leader: 0,
            sessions,
            readers: Vec::new(),
            states: vec![State {
                ts: first_ts.expect("nodos"),
                rows: Map::new(),
            }],
            unretained: BTreeSet::new(),
            t: Totals::default(),
        };
        let first = sim.rng.below(NODES as u64) as usize;
        sim.elect(first);
        sim
    }

    fn m(&mut self, n: usize) -> &mut TxnManager<SimDisk> {
        self.nodes[n].m.as_mut().expect("gestor")
    }

    fn lm(&mut self) -> &mut TxnManager<SimDisk> {
        let l = self.leader;
        self.m(l)
    }

    fn log_len(&self) -> usize {
        self.net.lock().expect("red").log.len()
    }

    fn applied(&mut self, n: usize) -> usize {
        self.m(n).applied() as usize
    }

    /// Aplica en el nodo `n` las siguientes `count` entradas del log.
    fn deliver(&mut self, n: usize, count: usize) {
        for _ in 0..count {
            let at = self.applied(n);
            let Some((term, batch)) = self.net.lock().expect("red").log.get(at).cloned() else {
                return;
            };
            let before = self.m(n).applied_term();
            let entry = Applied {
                index: at as u64 + 1,
                term,
                batch: batch.as_deref(),
            };
            let out = self
                .m(n)
                .apply(entry)
                .unwrap_or_else(|e| panic!("aplicar {} en el nodo {n}: {e}", at + 1));
            // Aplicarla otra vez no hace nada.
            if self.rng.chance(0.05) {
                assert_eq!(self.m(n).apply(entry).expect("repetir"), Outcome::Old);
            }
            assert_eq!(self.applied(n), at + 1);
            self.t.applied += 1;
            match (&batch, out) {
                (None, Outcome::Empty) => {}
                (Some(b), Outcome::Committed(origin, ts)) => {
                    let b = Batch::decode(b).expect("lote");
                    assert_eq!((origin, ts), (b.origin, b.ts));
                    assert_eq!(self.states[at + 1].ts, ts);
                    assert_eq!(self.m(n).last_commit(), ts);
                    assert_eq!(self.m(n).commit_ts(origin).expect("estado"), Some(ts));
                    // Una sesión del líder que no sabía qué fue de su lote: ya lo sabe.
                    if n == self.leader {
                        for s in &mut self.sessions {
                            if s.txn == Some(origin) {
                                assert!(s.doubt, "lote de una sesión que no estaba en duda");
                                *s = Session::default();
                            }
                        }
                    }
                }
                (b, out) => panic!("entrada {} ({:?}) → {out:?}", at + 1, b.is_some()),
            }
            if term > before {
                self.after_fence(n);
            }
        }
    }

    /// El nodo `n` acaba de aplicar la primera entrada de un término nuevo: lo que tenía
    /// a medias de cuando mandaba está abortado.
    fn after_fence(&mut self, n: usize) {
        assert!(
            !self.m(n).writable(),
            "manda tras un relevo sin que se lo digan"
        );
        for (txn, touched) in std::mem::take(&mut self.nodes[n].zombies) {
            if touched {
                assert!(
                    matches!(self.m(n).ensure_active(txn), Err(TxnError::NotActive(_))),
                    "la transacción {txn} sobrevive a un relevo"
                );
                // O quedó confirmada antes del relevo (su lote estaba en el log) o no
                // queda nada suyo: en ningún caso sigue en duda.
                assert!(!self.m(n).in_doubt().contains(&txn));
                self.t.zombies += 1;
            } else {
                // Solo había leído su instantánea: sigue viva.
                self.m(n).commit(txn).expect("lector tras el relevo");
                self.t.survivors += 1;
            }
        }
        assert_eq!(self.m(n).in_doubt(), Vec::<TxnId>::new());
    }

    /// Relevo: `who` pasa a ser el líder de un término nuevo.
    fn elect(&mut self, who: usize) {
        let old = self.leader;
        // Lo que las sesiones tenían en el líder anterior se queda allí.
        for s in std::mem::take(&mut self.sessions) {
            if let Some(txn) = s.txn {
                self.nodes[old].zombies.push((txn, s.touched));
            }
            self.sessions.push(Session::default());
        }
        if self.rng.chance(0.5) {
            self.m(old).follow();
        }
        let term = {
            let mut net = self.net.lock().expect("red");
            net.term += 1;
            net.term
        };
        // El nuevo aplica todo lo que había, añade su entrada vacía y la aplica.
        self.deliver(who, usize::MAX >> 1);
        assert!(!self.m(who).lead(term), "manda antes de aplicar su entrada");
        self.net.lock().expect("red").log.push((term, None));
        let last = self.states.last().expect("estado").clone();
        self.states.push(last);
        self.leader = who;
        self.deliver(who, 1);
        assert!(self.m(who).lead(term));
        assert!(!self.m(who).lead(term + 1) && !self.m(who).lead(term - 1));
        let link = Link(self.net.clone());
        self.m(who).join(Some(Box::new(link))).expect("enlace");
        assert!(self.m(who).writable());
        self.t.handovers += 1;
    }

    /// Lo que el líder tiene confirmado.
    fn leader_view(&mut self) -> Map {
        let at = self.applied(self.leader);
        self.states[at].rows.clone()
    }

    /// Abandona la transacción de la sesión `i`.
    fn give_up(&mut self, i: usize) {
        if let Some(txn) = self.sessions[i].txn {
            match self.lm().rollback(txn) {
                Ok(()) | Err(TxnError::NotActive(_)) => {}
                Err(e) => panic!("rollback: {e}"),
            }
        }
        self.sessions[i] = Session::default();
    }

    /// Resultado de una operación que puede tener que esperar: `None` si la sesión se
    /// rindió (o el gestor la abortó).
    fn settle<T>(&mut self, i: usize, r: Result<T, TxnError>) -> Option<T> {
        match r {
            Ok(v) => Some(v),
            Err(TxnError::Wait(_)) => {
                self.t.waits += 1;
                self.give_up(i);
                None
            }
            Err(TxnError::Deadlock) => {
                self.sessions[i] = Session::default();
                None
            }
            Err(e) => panic!("operación del líder: {e}"),
        }
    }

    fn step_session(&mut self, i: usize) {
        if self.sessions[i].doubt {
            return;
        }
        let Some(txn) = self.sessions[i].txn else {
            let txn = self.lm().begin().expect("begin");
            assert_eq!(usize::from(node_of(txn)), self.leader + 1);
            self.sessions[i].txn = Some(txn);
            return;
        };
        let mut view = self.leader_view();
        overlay(&mut view, &self.sessions[i].own);
        match self.rng.below(100) {
            0..40 => {
                let k = vec![b'k', self.rng.below(8) as u8];
                self.write_row(i, txn, T0, k);
            }
            40..62 => {
                // Una fila de un árbol vivo: con el bloqueo compartido de sus
                // metadatos, para que nadie lo borre a la vez.
                let trees = live(&view);
                if trees.is_empty() {
                    return;
                }
                let (tree, _) = trees[self.rng.below(trees.len() as u64) as usize];
                let r = self
                    .lm()
                    .lock_object(txn, META_SPACE, &marker(tree), LockMode::Shared);
                self.sessions[i].touched = true;
                if self.settle(i, r).is_none() {
                    return;
                }
                let k = vec![b'a' + self.rng.below(4) as u8];
                self.write_row(i, txn, tree, k);
            }
            62..70 => {
                // Pocos árboles a la vez: cada raíz ocupa memoria del buffer.
                if live(&view).len() >= 8 {
                    return;
                }
                let key = if self.rng.chance(0.5) {
                    self.t.keys_created += 1;
                    self.lm().create_key(txn).expect("clave")
                } else {
                    NO_KEY_REF
                };
                let tree = self.lm().create_tree(txn, key).expect("árbol");
                assert_eq!(usize::from(node_of(tree.raw())), self.leader + 1);
                self.lm()
                    .put(txn, T0, &marker(tree), &key.to_le_bytes())
                    .expect("marcadora");
                let s = &mut self.sessions[i];
                s.touched = true;
                s.own
                    .insert((T0, marker(tree)), Some(key.to_le_bytes().to_vec()));
                self.t.trees_created += 1;
            }
            70..75 => {
                // Borra un árbol confirmado: bloqueo exclusivo de sus metadatos.
                let trees = live(&self.leader_view());
                let trees: Vec<_> = trees
                    .into_iter()
                    .filter(|(t, _)| view.contains_key(&(T0, marker(*t))))
                    .collect();
                if trees.is_empty() {
                    return;
                }
                let (tree, key) = trees[self.rng.below(trees.len() as u64) as usize];
                let r = self
                    .lm()
                    .lock_object(txn, META_SPACE, &marker(tree), LockMode::Exclusive);
                self.sessions[i].touched = true;
                if self.settle(i, r).is_none() {
                    return;
                }
                let r = self.lm().delete(txn, T0, &marker(tree));
                let Some(existed) = self.settle(i, r) else {
                    return;
                };
                assert!(existed, "la marcadora de un árbol vivo");
                let retain = self.rng.chance(0.6);
                if !retain {
                    self.unretained.insert(tree);
                }
                self.lm().drop_tree(txn, tree, retain).expect("borrar");
                self.lm().drop_key(txn, key).expect("retirar");
                self.sessions[i].own.insert((T0, marker(tree)), None);
                self.t.trees_dropped += 1;
            }
            75..81 => {
                let sp = self.lm().savepoint(txn).expect("punto");
                let own = self.sessions[i].own.clone();
                self.sessions[i].savepoints.push((sp, own));
            }
            81..86 => {
                let n = self.sessions[i].savepoints.len();
                if n == 0 {
                    return;
                }
                let at = self.rng.below(n as u64) as usize;
                let (sp, own) = self.sessions[i].savepoints[at].clone();
                self.lm().rollback_to(txn, sp).expect("volver");
                let s = &mut self.sessions[i];
                s.savepoints.truncate(at + 1);
                s.own = own;
                self.t.savepoint_rollbacks += 1;
            }
            86..90 => self.give_up(i),
            _ => self.commit(i, txn),
        }
    }

    fn write_row(&mut self, i: usize, txn: TxnId, tree: TreeId, k: Vec<u8>) {
        self.sessions[i].touched = true;
        if self.rng.chance(0.25) {
            let mut view = self.leader_view();
            overlay(&mut view, &self.sessions[i].own);
            let r = self.lm().delete(txn, tree, &k);
            if let Some(existed) = self.settle(i, r) {
                // Ve lo último confirmado en el líder más lo suyo.
                assert_eq!(existed, view.contains_key(&(tree, k.clone())), "DELETE");
                if existed {
                    self.sessions[i].own.insert((tree, k), None);
                }
            }
        } else {
            let v = vec![self.rng.below(250) as u8; self.rng.below(60) as usize];
            let r = self.lm().put(txn, tree, &k, &v);
            if self.settle(i, r).is_some() {
                self.sessions[i].own.insert((tree, k), Some(v));
            }
        }
    }

    fn commit(&mut self, i: usize, txn: TxnId) {
        let plan = match self.rng.below(100) {
            0..78 => Plan::Confirm,
            78..86 => Plan::Refuse,
            86..94 => Plan::Keep,
            _ => Plan::Lose,
        };
        let (calls, len) = {
            let from = self.applied(self.leader) as u64;
            let mut net = self.net.lock().expect("red");
            net.plan = plan;
            net.from = from;
            (net.calls, net.log.len())
        };
        let r = self.lm().commit(txn);
        let (called, grew) = {
            let net = self.net.lock().expect("red");
            (net.calls > calls, net.log.len() > len)
        };
        if !called {
            // No había escrito nada: no hay lote.
            r.expect("commit sin escrituras");
            assert!(self.sessions[i].own.is_empty());
            self.sessions[i] = Session::default();
            return;
        }
        if grew {
            // El lote está en el log: el modelo avanza, lo sepa el líder o no.
            let bytes = self.net.lock().expect("red").log[len]
                .1
                .clone()
                .expect("lote");
            let b = Batch::decode(&bytes).expect("lote");
            assert_eq!(b.origin, txn);
            let mut rows = self.states.last().expect("estado").rows.clone();
            overlay(&mut rows, &self.sessions[i].own);
            assert!(b.ts > self.states.last().expect("estado").ts, "timestamp");
            if b.ops.is_empty() {
                self.t.empty_batches += 1;
            }
            self.states.push(State { ts: b.ts, rows });
        }
        match (plan, r) {
            (Plan::Confirm, Ok(ts)) => {
                assert_eq!(ts, self.states.last().expect("estado").ts);
                assert_eq!(self.applied(self.leader), self.log_len());
                self.sessions[i] = Session::default();
                self.t.commits += 1;
            }
            (Plan::Refuse, Err(TxnError::ReadOnly)) => {
                // No llegó al log: la transacción sigue viva, como estaba.
                self.lm().ensure_active(txn).expect("viva tras el rechazo");
                self.t.refused += 1;
            }
            (Plan::Keep | Plan::Lose, Err(TxnError::InDoubt(t))) => {
                assert_eq!(t, txn);
                self.sessions[i].doubt = true;
                assert!(self.lm().in_doubt().contains(&txn));
                // Ni se puede seguir con ella ni deshacerla a mano.
                assert!(matches!(self.lm().rollback(txn), Err(TxnError::InDoubt(_))));
                assert!(matches!(
                    self.lm().put(txn, T0, b"x", b"y"),
                    Err(TxnError::InDoubt(_))
                ));
                assert_eq!(self.lm().commit_ts(txn).expect("estado"), None);
                if plan == Plan::Keep {
                    self.t.kept += 1;
                } else {
                    self.t.lost += 1;
                }
            }
            (plan, r) => panic!("commit con {plan:?} → {r:?}"),
        }
        // Las sesiones en duda cuyo lote ya aplicó el líder se limpian en `deliver`; las
        // que el replicador devolvió junto a este commit, aquí.
        let leader = self.leader;
        for s in &mut self.sessions {
            if s.doubt
                && let Some(t) = s.txn
                && self.nodes[leader]
                    .m
                    .as_mut()
                    .expect("gestor")
                    .commit_ts(t)
                    .expect("estado")
                    .is_some()
            {
                *s = Session::default();
            }
        }
    }

    /// Un nodo que no es el líder no escribe ni bloquea filas.
    fn try_write_on_follower(&mut self) {
        let n = (self.leader + 1 + self.rng.below(NODES as u64 - 1) as usize) % NODES;
        if self.m(n).writable() {
            // Fue el líder y aún no le ha llegado el relevo.
            return;
        }
        let txn = self.m(n).begin().expect("begin");
        assert!(matches!(
            self.m(n).put(txn, T0, b"k", b"v"),
            Err(TxnError::ReadOnly)
        ));
        assert!(matches!(
            self.m(n).get_for_update(txn, T0, b"k"),
            Err(TxnError::ReadOnly)
        ));
        assert!(matches!(self.m(n).create_key(txn), Err(TxnError::ReadOnly)));
        assert!(matches!(
            self.m(n).create_tree(txn, NO_KEY_REF),
            Err(TxnError::ReadOnly)
        ));
        self.m(n).commit(txn).expect("commit de un lector");
        self.t.read_only_refusals += 1;
    }

    /// Compara lo que `txn` ve en el nodo `n` con el estado `index` del modelo.
    fn check_snapshot(&mut self, n: usize, txn: TxnId, index: usize) {
        let want = self.states[index].clone();
        assert_eq!(self.m(n).read_ts(txn), Some(want.ts), "instantánea");
        let got = self
            .m(n)
            .scan(txn, T0, &[], None, usize::MAX)
            .expect("leer la tabla de sistema");
        assert_eq!(got, rows_of(&want.rows, T0), "nodo {n}, entrada {index}");
        let now = self.applied(n);
        let still: BTreeSet<TreeId> = live(&self.states[now].rows)
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        for (tree, _) in live(&want.rows) {
            match self.m(n).scan(txn, tree, &[], None, usize::MAX) {
                Ok(got) => assert_eq!(got, rows_of(&want.rows, tree), "árbol {tree}"),
                // Un árbol borrado sin retención después de la instantánea ya no está.
                // Uno borrado con retención sigue ahí para quien lo veía.
                Err(TxnError::NoTree(_))
                    if !still.contains(&tree) && self.unretained.contains(&tree) => {}
                Err(e) => panic!("leer el árbol {tree} en el nodo {n}: {e}"),
            }
        }
    }

    fn step_reader(&mut self) {
        if !self.readers.is_empty() && self.rng.chance(0.6) {
            let at = self.rng.below(self.readers.len() as u64) as usize;
            let Reader { node, txn, index } = self.readers[at];
            self.check_snapshot(node, txn, index);
            self.t.reader_checks += 1;
            if self.rng.chance(0.4) {
                self.m(node).commit(txn).expect("commit de un lector");
                self.readers.remove(at);
            }
            return;
        }
        if self.readers.len() < 4 {
            let node = self.rng.below(NODES as u64) as usize;
            let txn = self.m(node).begin().expect("begin");
            let index = self.applied(node);
            self.check_snapshot(node, txn, index);
            self.readers.push(Reader { node, txn, index });
        }
    }

    fn as_of(&mut self) {
        let n = self.rng.below(NODES as u64) as usize;
        let upto = self.applied(n);
        let index = self.rng.below(upto as u64 + 1) as usize;
        let want = self.states[index].clone();
        let txn = self.m(n).begin().expect("begin");
        let horizon = self.m(n).horizon();
        match self
            .m(n)
            .scan_as_of(txn, want.ts, T0, &[], None, usize::MAX)
        {
            Ok(got) => {
                assert!(want.ts >= horizon);
                // Varias entradas comparten timestamp (las vacías): vale la última.
                let last = self.states[..=upto]
                    .iter()
                    .rfind(|s| s.ts == want.ts)
                    .expect("estado");
                assert_eq!(got, rows_of(&last.rows, T0), "AS OF {} en {n}", want.ts);
                self.t.as_of_reads += 1;
            }
            Err(TxnError::SnapshotTooOld { .. }) => {
                assert!(want.ts < horizon);
                self.t.too_old += 1;
            }
            Err(e) => panic!("AS OF: {e}"),
        }
        self.m(n).commit(txn).expect("commit de un lector");
    }

    /// Lo último confirmado en el nodo `n` es lo del modelo hasta donde ha aplicado.
    fn verify(&mut self, n: usize) {
        let at = self.applied(n);
        let want = self.states[at].rows.clone();
        let txn = self.m(n).begin().expect("begin");
        let got = self
            .m(n)
            .scan(txn, T0, &[], None, usize::MAX)
            .expect("leer");
        assert_eq!(got, rows_of(&want, T0), "nodo {n} en la entrada {at}");
        let known: BTreeSet<TreeId> = self
            .m(n)
            .trees()
            .expect("árboles")
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        for (tree, _) in live(&want) {
            assert!(known.contains(&tree), "falta el árbol {tree} en {n}");
            let got = self
                .m(n)
                .scan(txn, tree, &[], None, usize::MAX)
                .expect("leer un árbol");
            assert_eq!(got, rows_of(&want, tree), "árbol {tree} en {n}");
        }
        self.m(n).commit(txn).expect("commit de un lector");
        self.t.verifies += 1;
    }

    fn purge(&mut self, n: usize) {
        let upto = if self.rng.chance(0.3) {
            Ts::MAX
        } else {
            let upto = self.applied(n) as u64;
            let at = self.rng.below(upto + 1) as usize;
            self.states[at].ts
        };
        self.m(n).purge(upto).expect("purga");
        self.t.purges += 1;
    }

    fn crash(&mut self, n: usize) {
        let mut m = self.nodes[n].m.take().expect("gestor");
        let before = m.applied();
        absorb(&mut self.nodes[n].past, m.stats());
        // A veces con todo sincronizado: el nodo vuelve exactamente donde estaba.
        if self.rng.chance(0.2) {
            m.store_mut().sync().expect("sincronizar");
        }
        let (mut data, mut dw, mut wal, mut control) = m.into_store().into_disks();
        for disk in data.iter_mut().chain([&mut dw, &mut wal, &mut control]) {
            if self.rng.chance(0.5) {
                disk.crash_reordered(&mut self.rng, SECTOR);
            } else {
                disk.crash(&mut self.rng);
            }
        }
        let enc = self.nodes[n].keys.enc(&mut self.rng);
        let store = Store::open(
            self.nodes[n].cfg.clone(),
            data,
            dw,
            wal,
            control,
            self.rng.fork(),
            enc,
        )
        .unwrap_or_else(|e| panic!("la recuperación falla: {e}"));
        let m = TxnManager::open(store).unwrap_or_else(|e| panic!("abrir tras caída: {e}"));
        assert_eq!(usize::from(m.node()), n + 1);
        assert!(m.applied() <= before, "aplicó más de lo que había aplicado");
        assert!(!m.writable(), "un nodo recién abierto no manda");
        self.t.reapplied += before - m.applied();
        self.nodes[n].m = Some(m);
        self.nodes[n].zombies.clear();
        self.readers.retain(|r| r.node != n);
        self.m(n).check().expect("estructura tras recuperar");
        // Su instantánea es exactamente la de lo que tiene aplicado.
        let at = self.applied(n);
        assert_eq!(self.m(n).last_commit(), self.states[at].ts);
        self.verify(n);
        self.t.crashes += 1;
        if n == self.leader {
            // Sus sesiones se pierden. Lo que estaba en duda y en el log se confirmará
            // al aplicarlo; lo demás no existe.
            for s in &mut self.sessions {
                *s = Session::default();
            }
            self.t.leader_crashes += 1;
            let who = self.rng.below(NODES as u64) as usize;
            self.elect(who);
        }
    }

    fn step(&mut self) {
        match self.rng.below(1000) {
            0..600 => {
                let i = self.rng.below(self.sessions.len() as u64) as usize;
                self.step_session(i);
            }
            600..760 => {
                let n = self.rng.below(NODES as u64) as usize;
                let count = self.rng.range(1, 6) as usize;
                self.deliver(n, count);
            }
            760..820 => self.step_reader(),
            820..850 => self.as_of(),
            850..890 => {
                let n = self.rng.below(NODES as u64) as usize;
                self.verify(n);
            }
            890..930 => {
                let n = self.rng.below(NODES as u64) as usize;
                self.purge(n);
            }
            930..950 => {
                let n = self.rng.below(NODES as u64) as usize;
                self.m(n).store_mut().checkpoint().expect("checkpoint");
            }
            950..965 => self.try_write_on_follower(),
            965..977 => {
                let n = self.rng.below(NODES as u64) as usize;
                self.crash(n);
            }
            977..992 => {
                let i = self.rng.below(self.sessions.len() as u64) as usize;
                self.step_session(i);
            }
            _ => {
                let who = self.rng.below(NODES as u64) as usize;
                self.elect(who);
            }
        }
    }

    /// Todo aplicado, nada vivo, todo purgado: los nodos son iguales.
    fn settle_all(&mut self) {
        // Un último relevo: lo que quedara a medias en cualquier nodo se aborta.
        let who = self.rng.below(NODES as u64) as usize;
        self.elect(who);
        for r in std::mem::take(&mut self.readers) {
            self.m(r.node).commit(r.txn).expect("commit de un lector");
        }
        let end = self.log_len();
        let want = self.states[end].clone();
        let trees: BTreeSet<TreeId> = std::iter::once(T0)
            .chain(live(&want.rows).into_iter().map(|(t, _)| t))
            .collect();
        let with_key = live(&want.rows)
            .iter()
            .filter(|(_, k)| *k != NO_KEY_REF)
            .count();
        for n in 0..NODES {
            self.deliver(n, usize::MAX >> 1);
            assert_eq!(self.applied(n), end);
            assert_eq!(self.m(n).in_doubt(), Vec::<TxnId>::new());
            self.verify(n);
            self.m(n).purge(Ts::MAX).expect("purga final");
            self.verify(n);
            let m = self.m(n);
            assert_eq!(m.last_commit(), want.ts);
            assert_eq!(m.residue().expect("resto"), (0, 0), "versiones sin purgar");
            let known: Vec<(TreeId, PageId)> = m.trees().expect("árboles");
            assert_eq!(
                known.iter().map(|(t, _)| *t).collect::<BTreeSet<_>>(),
                trees,
                "árboles del nodo {n}"
            );
            for &t in &trees {
                assert!(m.fully_purged(t).expect("purgado"), "árbol {t} sin limpiar");
            }
            m.check().expect("estructura");
            // Una clave por árbol vivo y una por esquema vivo, y ninguna más.
            if m.store_mut().encrypted() {
                assert_eq!(
                    m.store_mut().live_keys().len(),
                    trees.len() - 1 + with_key,
                    "claves vivas en el nodo {n}"
                );
            }
            // Cada página, en un solo sitio: un árbol vivo o la lista de libres.
            let store = m.store_mut();
            let mut owner: BTreeMap<PageId, PageId> = BTreeMap::new();
            let roots = [STATUS_ROOT, VERSIONS_ROOT]
                .into_iter()
                .chain(known.iter().map(|(_, r)| *r));
            for root in roots {
                let tree = BTree::open(store, root);
                for p in tree.pages(store).expect("páginas") {
                    if let Some(prev) = owner.insert(p, root) {
                        panic!("{p:?} está en los árboles {prev:?} y {root:?}");
                    }
                }
            }
            for &p in store.free_pages() {
                if let Some(prev) = owner.insert(p, PageId::new(0, 1)) {
                    panic!("{p:?} está libre y en el árbol {prev:?}");
                }
            }
            let all: BTreeSet<PageId> = (1..=store.high_water(0))
                .map(|n| PageId::new(0, n))
                .collect();
            let seen: BTreeSet<PageId> = owner.keys().copied().collect();
            assert_eq!(all, seen, "páginas perdidas en el nodo {n}");
        }
    }

    fn run(mut self) -> Totals {
        for _ in 0..STEPS {
            self.step();
        }
        self.settle_all();
        for n in 0..NODES {
            let mut s = std::mem::take(&mut self.nodes[n].past);
            absorb(&mut s, self.m(n).stats());
            self.t.replayed += s.replayed;
            self.t.confirmed += s.confirmed;
            self.t.leftovers += s.leftovers;
            self.t.fenced += s.fenced;
            self.t.trees_freed += s.trees_freed;
            assert_eq!(s.rejected, 0, "un lote rechazado por su timestamp");
        }
        // Huella de la ejecución: el log entero y el último estado.
        let net = self.net.lock().expect("red");
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        let mut mix = |b: &[u8]| {
            for &x in b {
                h = (h ^ u64::from(x)).wrapping_mul(0x0100_0000_01b3);
            }
        };
        for (term, batch) in &net.log {
            mix(&term.to_le_bytes());
            mix(batch.as_deref().unwrap_or(&[]));
        }
        self.t.digest = h;
        self.t
    }
}

fn absorb(into: &mut kabi_txn::TxnStats, s: &kabi_txn::TxnStats) {
    into.replayed += s.replayed;
    into.confirmed += s.confirmed;
    into.rejected += s.rejected;
    into.leftovers += s.leftovers;
    into.fenced += s.fenced;
    into.trees_freed += s.trees_freed;
}

#[test]
fn same_seed_same_execution() {
    for seed in [1, 2] {
        let a = Sim::new(seed).run();
        let b = Sim::new(seed).run();
        assert_eq!(a, b);
    }
}

#[test]
fn replicas_apply_the_same_and_end_up_equal() {
    let seeds: Vec<u64> = match std::env::var("KABI_SIM_SEED") {
        Ok(s) => vec![s.parse().expect("KABI_SIM_SEED numérico")],
        Err(_) => {
            let n = std::env::var("KABI_SIM_SEEDS")
                .map_or(64, |s| s.parse().expect("KABI_SIM_SEEDS numérico"));
            (0..n).collect()
        }
    };
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let previous_hook = std::panic::take_hook();
    if seeds.len() > 1 {
        std::panic::set_hook(Box::new(|_| {}));
    }
    let results: Vec<(Totals, Vec<(u64, String)>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let chunk: Vec<u64> = seeds.iter().copied().skip(t).step_by(threads).collect();
                scope.spawn(move || {
                    let mut total = Totals::default();
                    let mut failures = Vec::new();
                    for seed in chunk {
                        match std::panic::catch_unwind(|| Sim::new(seed).run()) {
                            Ok(t) => total.add(&t),
                            Err(e) => {
                                let msg = e
                                    .downcast_ref::<String>()
                                    .cloned()
                                    .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                                    .unwrap_or_default();
                                failures.push((seed, msg));
                            }
                        }
                    }
                    (total, failures)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("hilo"))
            .collect()
    });
    std::panic::set_hook(previous_hook);
    let mut total = Totals::default();
    let mut failures = Vec::new();
    for (t, f) in results {
        total.add(&t);
        failures.extend(f);
    }
    failures.sort();
    eprintln!("semillas: {}, {total:?}", seeds.len());
    if let Some((seed, msg)) = failures.first() {
        panic!(
            "{} de {} semillas fallan; primera: {seed}: {msg}\nrepetir con KABI_SIM_SEED={seed}",
            failures.len(),
            seeds.len()
        );
    }
    if seeds.len() >= 32 {
        assert!(total.commits > 0 && total.refused > 0 && total.kept > 0 && total.lost > 0);
        assert!(total.handovers > 0 && total.crashes > 0 && total.leader_crashes > 0);
        assert!(total.replayed > 0 && total.confirmed > 0 && total.reapplied > 0);
        assert!(total.leftovers > 0, "ninguna aplicación a medias");
        assert!(total.fenced > 0 && total.zombies > 0 && total.survivors > 0);
        assert!(total.reader_checks > 0 && total.as_of_reads > 0 && total.too_old > 0);
        assert!(total.trees_created > 0 && total.trees_dropped > 0 && total.trees_freed > 0);
        assert!(total.keys_created > 0 && total.savepoint_rollbacks > 0);
        assert!(total.read_only_refusals > 0 && total.waits > 0 && total.purges > 0);
    }
}
