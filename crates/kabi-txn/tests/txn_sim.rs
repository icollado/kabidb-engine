//! Simulación determinista de transacciones MVCC concurrentes con caídas.
//!
//! Varias sesiones intercalan al azar transacciones sobre pocas claves (para forzar
//! conflictos): lecturas de la instantánea, recorridos, `FOR UPDATE`, escrituras,
//! borrados, `COMMIT` y `ROLLBACK`. Una operación que debe esperar se repite más tarde
//! (o la sesión se rinde, como un `innodb_lock_wait_timeout`). Además hay checkpoints,
//! `fsync` fallidos y caídas que pierden escrituras no sincronizadas en los cuatro
//! discos.
//!
//! El modelo guarda el estado confirmado tras cada commit, indexado por su timestamp.
//! Se comprueba que:
//!
//! - una lectura de la instantánea devuelve el estado confirmado en su timestamp de
//!   lectura más las escrituras propias (aislamiento de instantánea, sin lecturas sucias);
//! - `FOR UPDATE`, `DELETE` y `UPDATE` ven la última versión confirmada más las propias;
//! - los commits se aplican en orden de timestamp sin perder escrituras;
//! - tras una caída, el estado es exactamente el de los commits confirmados (más, si
//!   un `fsync` de commit falló, quizá esa transacción entera): nada de transacciones a
//!   medias ni de las que estaban vivas.
//!
//!
//! Además, la purga corre a menudo con horizontes al azar, hay lecturas `AS OF` contra
//! el historial del modelo (y `SnapshotTooOld` por debajo del horizonte), valores que
//! desbordan y árboles creados dentro de transacciones (con filas propias; si la
//! transacción aborta, se liberan) y borrados después por otras (se liberan al purgar).
//! Cada árbol vivo tiene una fila marcadora en la primera tabla, así que el modelo sabe
//! cuáles existen. De vez en cuando, y tras la mitad de las caídas, se abortan las sesiones, se purga
//! todo y se comprueba que no queda nada en el almacén de versiones ni en la tabla de
//! estado, que todas las filas están selladas y sin borrados, y que toda página está en
//! un árbol vivo o en la lista de libres.
//!
//! Cada árbol creado en una transacción tiene su propia clave; tras purgarlo todo, el
//! directorio de claves contiene exactamente las de los árboles vivos.
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una sola.

use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BTree, BufferConfig, PageId, Store};
use kabi_txn::local::{STATUS_ROOT, VERSIONS_ROOT};
use kabi_txn::{NO_KEY_REF, Savepoint, TreeId, Ts, TxnError, TxnId, TxnManager};
use std::collections::{BTreeMap, BTreeSet};

const STEPS: usize = 2000;
const SECTOR: usize = 64;

type Key = (TreeId, Vec<u8>);
type Map = BTreeMap<Key, Vec<u8>>;
/// Lo que una transacción ha escrito: `None` es un borrado.
type Own = BTreeMap<Key, Option<Vec<u8>>>;

#[derive(Debug, Clone)]
enum Pending {
    Put(TreeId, Vec<u8>, Vec<u8>),
    Del(TreeId, Vec<u8>),
    ForUpdate(TreeId, Vec<u8>),
    /// Borra la fila marcadora de un árbol y, si existía, el árbol.
    DropTree(TreeId),
}

#[derive(Debug, Default)]
struct Session {
    txn: Option<TxnId>,
    read_ts: Ts,
    own: BTreeMap<Key, Option<Vec<u8>>>,
    pending: Option<Pending>,
    /// Árboles creados por la transacción (solo ella escribe en ellos).
    own_trees: Vec<TreeId>,
    /// Puntos de guardado, del más viejo al más nuevo, con lo que la transacción había
    /// escrito y cuántos árboles había creado en ese punto.
    savepoints: Vec<(Savepoint, Own, usize)>,
}

impl Session {
    fn clear(&mut self) {
        *self = Session::default();
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Totals {
    commits: u64,
    rollbacks: u64,
    waits: u64,
    deadlocks: u64,
    give_ups: u64,
    chain_steps: u64,
    reverted_on_write: u64,
    crashes: u64,
    io_failures: u64,
    ambiguous_kept: u64,
    ambiguous_lost: u64,
    purges: u64,
    as_of_reads: u64,
    too_old: u64,
    full_checks: u64,
    trees_created: u64,
    purged_txns: u64,
    stamped: u64,
    tombstones_removed: u64,
    reverted_by_purge: u64,
    trees_freed: u64,
    savepoints: u64,
    savepoint_rollbacks: u64,
    savepoint_releases: u64,
    statements_undone: u64,
}

impl Totals {
    fn add(&mut self, o: &Totals) {
        self.commits += o.commits;
        self.rollbacks += o.rollbacks;
        self.waits += o.waits;
        self.deadlocks += o.deadlocks;
        self.give_ups += o.give_ups;
        self.chain_steps += o.chain_steps;
        self.reverted_on_write += o.reverted_on_write;
        self.crashes += o.crashes;
        self.io_failures += o.io_failures;
        self.ambiguous_kept += o.ambiguous_kept;
        self.ambiguous_lost += o.ambiguous_lost;
        self.purges += o.purges;
        self.as_of_reads += o.as_of_reads;
        self.too_old += o.too_old;
        self.full_checks += o.full_checks;
        self.trees_created += o.trees_created;
        self.purged_txns += o.purged_txns;
        self.stamped += o.stamped;
        self.tombstones_removed += o.tombstones_removed;
        self.reverted_by_purge += o.reverted_by_purge;
        self.trees_freed += o.trees_freed;
        self.savepoints += o.savepoints;
        self.savepoint_rollbacks += o.savepoint_rollbacks;
        self.savepoint_releases += o.savepoint_releases;
        self.statements_undone += o.statements_undone;
    }

    fn absorb(&mut self, s: &kabi_txn::TxnStats) {
        self.commits += s.commits;
        self.rollbacks += s.rollbacks;
        self.waits += s.waits;
        self.deadlocks += s.deadlocks;
        self.chain_steps += s.chain_steps;
        self.reverted_on_write += s.reverted_on_write;
        self.purged_txns += s.purged_txns;
        self.stamped += s.stamped;
        self.tombstones_removed += s.tombstones_removed;
        self.reverted_by_purge += s.reverted_by_purge;
        self.trees_freed += s.trees_freed;
        self.savepoint_rollbacks += s.savepoint_rollbacks;
    }
}

/// Clave de la fila marcadora del árbol `root`.
fn marker(root: TreeId) -> Vec<u8> {
    let mut k = vec![b'T'];
    k.extend_from_slice(&root.raw().to_be_bytes());
    k
}

/// Clave maestra de la simulación (ninguna: almacén sin cifrar) y registro de todos
/// los nonces emitidos, que no se pueden repetir en toda la simulación.
#[derive(Debug)]
struct Keys {
    master: Option<std::sync::Arc<kabi_storage::LocalMasterKey>>,
    audit: kabi_storage::crypt::NonceAudit,
}

impl Keys {
    fn new(rng: &mut Rng) -> Self {
        let master = rng.chance(0.8).then(|| {
            let mut k = [0u8; 32];
            for c in k.chunks_mut(8) {
                c.copy_from_slice(&rng.next_u64().to_le_bytes());
            }
            std::sync::Arc::new(kabi_storage::LocalMasterKey::new("sim", k))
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

struct Sim {
    rng: Rng,
    cfg: BufferConfig,
    crypt_keys: Keys,
    m: Option<TxnManager<SimDisk>>,
    tables: Vec<TreeId>,
    keys: u64,
    sessions: Vec<Session>,
    /// Estado confirmado tras cada commit, por timestamp.
    history: Vec<(Ts, Map)>,
    /// Estado si el commit cuyo `fsync` falló llegó a ser duradero.
    ambiguous: Option<Map>,
    /// Horizonte de purga: no hay lecturas `AS OF` por debajo.
    horizon: Ts,
    t: Totals,
}

fn apply(map: &mut Map, own: &BTreeMap<Key, Option<Vec<u8>>>) {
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

impl Sim {
    fn new(seed: u64) -> Self {
        let mut rng = Rng::new(seed);
        let base = 512 << rng.below(2);
        let cfg = BufferConfig {
            base_page_size: base,
            classes: 1,
            memory_budget: base * rng.range(32, 96) as usize,
            cooling_percent: rng.range(5, 40) as u8,
        };
        let d = SimDisk::new;
        let sim_keys = Keys::new(&mut rng);
        let store = Store::open(
            cfg.clone(),
            vec![d()],
            d(),
            d(),
            d(),
            rng.fork(),
            sim_keys.enc(&mut rng),
        )
        .expect("abrir");
        let mut m = TxnManager::create(store).expect("crear");
        let tables = (0..rng.range(1, 3))
            .map(|_| m.create_table().expect("tabla"))
            .collect();
        let sessions = (0..rng.range(2, 6)).map(|_| Session::default()).collect();
        let keys = rng.range(3, 30);
        Self {
            rng,
            cfg,
            crypt_keys: sim_keys,
            m: Some(m),
            tables,
            keys,
            sessions,
            history: vec![(0, Map::new())],
            ambiguous: None,
            horizon: 0,
            t: Totals::default(),
        }
    }

    fn m(&mut self) -> &mut TxnManager<SimDisk> {
        self.m.as_mut().expect("gestor abierto")
    }

    fn latest(&self) -> &Map {
        &self.history.last().expect("historia").1
    }

    fn snapshot(&self, ts: Ts) -> &Map {
        &self
            .history
            .iter()
            .rev()
            .find(|(t, _)| *t <= ts)
            .expect("instantánea")
            .1
    }

    fn random_key(&mut self) -> Key {
        let t = self.tables[self.rng.below(self.tables.len() as u64) as usize];
        let n = self.rng.below(self.keys);
        let mut k = vec![b'k'; 1 + (n % 5) as usize];
        k.extend_from_slice(&n.to_be_bytes());
        (t, k)
    }

    /// Lo que ve `s` en `k`: sus escrituras o, si no, `base`.
    fn expected(s: &Session, base: &Map, k: &Key) -> Option<Vec<u8>> {
        match s.own.get(k) {
            Some(v) => v.clone(),
            None => base.get(k).cloned(),
        }
    }

    fn step_session(&mut self, i: usize) -> Result<(), TxnError> {
        if self.sessions[i].txn.is_none() {
            let txn = self.m().begin()?;
            let read_ts = self.m().read_ts(txn).expect("activa");
            self.sessions[i] = Session {
                txn: Some(txn),
                read_ts,
                ..Session::default()
            };
            return Ok(());
        }
        let txn = self.sessions[i].txn.expect("transacción");
        if let Some(op) = self.sessions[i].pending.take() {
            if self.rng.chance(0.1) {
                // Se rinde, como un innodb_lock_wait_timeout.
                self.t.give_ups += 1;
                self.m().rollback(txn)?;
                self.sessions[i].clear();
                return Ok(());
            }
            return self.do_locking(i, op);
        }
        if self.rng.chance(0.06) {
            return self.savepoint_op(i);
        }
        match self.rng.below(100) {
            0..25 => {
                let k = self.random_key();
                let got = self.m().get(txn, k.0, &k.1)?;
                let s = &self.sessions[i];
                let want = Self::expected(s, self.snapshot(s.read_ts), &k);
                assert_eq!(got, want, "lectura de la instantánea de {k:?}");
            }
            25..35 => {
                let t = self.tables[self.rng.below(self.tables.len() as u64) as usize];
                let got = self.m().scan(txn, t, &[], None, usize::MAX)?;
                let s = &self.sessions[i];
                let mut view: Map = self.snapshot(s.read_ts).clone();
                apply(&mut view, &s.own);
                let want: Vec<_> = view
                    .into_iter()
                    .filter(|((tt, _), _)| *tt == t)
                    .map(|((_, k), v)| (k, v))
                    .collect();
                assert_eq!(got, want, "recorrido de la instantánea");
            }
            35..60 => {
                let k = self.random_key();
                let len = if self.rng.chance(0.05) {
                    let base = self.cfg.base_page_size as u64;
                    self.rng.range(base, base * 3) as usize
                } else {
                    self.rng.below(24) as usize
                };
                let v = vec![self.rng.next_u64() as u8; len];
                self.do_locking(i, Pending::Put(k.0, k.1, v))?;
            }
            60..68 => {
                let k = self.random_key();
                self.do_locking(i, Pending::Del(k.0, k.1))?;
            }
            68..78 => {
                let k = self.random_key();
                self.do_locking(i, Pending::ForUpdate(k.0, k.1))?;
            }
            78..90 => self.commit(i)?,
            90..92 => {
                self.m().rollback(txn)?;
                self.sessions[i].clear();
            }
            92..94 => {
                // Árbol nuevo dentro de la transacción, con su fila marcadora, como una
                // sentencia atómica: si la marcadora espera (la tiene bloqueada quien
                // liberó un árbol con esa misma raíz al volver a un punto de guardado),
                // la sentencia se deshace entera.
                let parent = NO_KEY_REF;
                let sp = self.m().savepoint(txn)?;
                let root = self.m().create_tree(txn, parent)?;
                let t0 = self.tables[0];
                match self.m().put(txn, t0, &marker(root), b"") {
                    Err(TxnError::Wait(_)) => {
                        self.m().rollback_to(txn, sp)?;
                        self.t.statements_undone += 1;
                        return Ok(());
                    }
                    // El gestor ya abortó la transacción entera.
                    Err(TxnError::Deadlock) => {
                        self.sessions[i].clear();
                        return Ok(());
                    }
                    r => r?,
                }
                self.t.trees_created += 1;
                let s = &mut self.sessions[i];
                s.own.insert((t0, marker(root)), Some(Vec::new()));
                s.own_trees.push(root);
            }
            94..96 => {
                // Escribe en un árbol propio (su contenido no se modela).
                let trees = self.sessions[i].own_trees.clone();
                if let Some(&root) = trees.get(self.rng.below(trees.len().max(1) as u64) as usize) {
                    let k = self.random_key().1;
                    let v = vec![7; self.rng.below(40) as usize];
                    if self.rng.chance(0.3) {
                        self.m().delete(txn, root, &k)?;
                    } else {
                        self.m().put(txn, root, &k, &v)?;
                    }
                }
            }
            96..97 => {
                // Borra un árbol confirmado por otra transacción.
                let t0 = self.tables[0];
                let live: Vec<TreeId> = self
                    .latest()
                    .keys()
                    .filter(|(t, k)| *t == t0 && k.first() == Some(&b'T'))
                    .map(|(_, k)| {
                        TreeId::from_raw(u64::from_be_bytes(k[1..9].try_into().expect("8")))
                            .expect("raíz")
                    })
                    .collect();
                if !live.is_empty() {
                    let root = live[self.rng.below(live.len() as u64) as usize];
                    self.do_locking(i, Pending::DropTree(root))?;
                }
            }
            _ => {
                // Lectura AS OF: lo confirmado en `ts` más lo propio.
                let t = self.tables[self.rng.below(self.tables.len() as u64) as usize];
                let floor = self.horizon.max(self.history[0].0);
                let last = self.history.last().expect("historia").0;
                if self.horizon > 0 && self.rng.chance(0.1) {
                    let ts = self.rng.below(self.horizon);
                    match self.m().scan_as_of(txn, ts, t, &[], None, usize::MAX) {
                        Err(TxnError::SnapshotTooOld { .. }) => self.t.too_old += 1,
                        r => panic!("AS OF {ts} bajo el horizonte {}: {r:?}", self.horizon),
                    }
                    return Ok(());
                }
                if floor > last {
                    return Ok(());
                }
                let ts = self.rng.range(floor, last + 1);
                let got = self.m().scan_as_of(txn, ts, t, &[], None, usize::MAX)?;
                let s = &self.sessions[i];
                let mut view: Map = self.snapshot(ts).clone();
                apply(&mut view, &s.own);
                let want: Vec<_> = view
                    .into_iter()
                    .filter(|((tt, _), _)| *tt == t)
                    .map(|((_, k), v)| (k, v))
                    .collect();
                assert_eq!(got, want, "AS OF {ts}");
                self.t.as_of_reads += 1;
            }
        }
        Ok(())
    }

    /// `SAVEPOINT`, `ROLLBACK TO` o `RELEASE` sobre un punto de guardado al azar. Volver
    /// a uno deja lo propio como estaba entonces y libera los árboles creados después;
    /// el resto de comprobaciones (lecturas, caídas, purga, páginas y claves) lo vigila.
    fn savepoint_op(&mut self, i: usize) -> Result<(), TxnError> {
        let txn = self.sessions[i].txn.expect("transacción");
        let n = self.sessions[i].savepoints.len();
        if n == 0 || self.rng.chance(0.4) {
            let sp = self.m().savepoint(txn)?;
            let s = &mut self.sessions[i];
            let snap = (sp, s.own.clone(), s.own_trees.len());
            s.savepoints.push(snap);
            self.t.savepoints += 1;
            return Ok(());
        }
        let at = self.rng.below(n as u64) as usize;
        if self.rng.chance(0.75) {
            let (sp, own, trees) = self.sessions[i].savepoints[at].clone();
            self.m().rollback_to(txn, sp)?;
            let s = &mut self.sessions[i];
            s.own = own;
            s.own_trees.truncate(trees);
            s.savepoints.truncate(at + 1);
        } else {
            self.sessions[i].savepoints.truncate(at);
            self.t.savepoint_releases += 1;
        }
        Ok(())
    }

    /// Purga con un horizonte al azar.
    fn purge(&mut self) -> Result<(), TxnError> {
        let last = self.m().last_commit();
        let upto = if self.rng.chance(0.3) {
            Ts::MAX
        } else {
            self.rng.below(last + 1)
        };
        let oldest = self
            .sessions
            .iter()
            .filter(|s| s.txn.is_some())
            .map(|s| s.read_ts)
            .min();
        let h = self.m().purge(upto)?;
        assert!(h >= self.horizon, "el horizonte retrocede");
        assert!(
            oldest.is_none_or(|o| h <= o),
            "el horizonte {h} pasa una instantánea viva {oldest:?}"
        );
        self.horizon = h;
        self.t.purges += 1;
        Ok(())
    }

    /// Aborta las sesiones, purga todo y comprueba que no queda nada.
    fn full_check(&mut self) -> Result<(), TxnError> {
        for i in 0..self.sessions.len() {
            if let Some(txn) = self.sessions[i].txn {
                self.m().rollback(txn)?;
            }
            self.sessions[i].clear();
        }
        let h = self.m().purge(Ts::MAX)?;
        assert_eq!(h, self.m().last_commit(), "sin sesiones, se purga todo");
        self.horizon = h;
        assert_eq!(self.m().residue()?, (0, 0), "residuo tras purgar todo");
        let tables = self.tables.clone();
        for &t in &tables {
            assert!(self.m().fully_purged(t)?, "filas sin sellar o borrados");
        }
        // Cada página, en un solo sitio: árboles vivos o lista de libres.
        let t0 = self.tables[0];
        let mut trees: Vec<TreeId> = tables.clone();
        trees.extend(
            self.latest()
                .keys()
                .filter(|(t, k)| *t == t0 && k.first() == Some(&b'T'))
                .map(|(_, k)| {
                    TreeId::from_raw(u64::from_be_bytes(k[1..9].try_into().expect("8")))
                        .expect("árbol")
                }),
        );
        // El gestor tiene exactamente los árboles que el modelo cree vivos.
        let known: BTreeSet<TreeId> = self.m().trees()?.into_iter().map(|(t, _)| t).collect();
        assert_eq!(known, trees.iter().copied().collect(), "árboles del nodo");
        // Cada árbol creado en una transacción tiene su clave, y no queda ninguna más:
        // las de los árboles liberados (purgados o abortados) se destruyeron.
        let system = self.m().store_mut().system_key();
        let mut tree_keys = BTreeSet::new();
        let mut roots = vec![STATUS_ROOT, VERSIONS_ROOT];
        for &tree in &trees {
            let k = self.m().tree_key(tree)?.expect("árbol vivo");
            if !tables.contains(&tree) {
                assert!(k == system || tree_keys.insert(k), "clave {k} repetida");
            }
            roots.push(self.m().tree_root(tree)?.expect("árbol vivo"));
        }
        if self.m().store_mut().encrypted() {
            assert!(!tree_keys.contains(&system));
            assert_eq!(self.m().store_mut().live_keys(), tree_keys, "claves vivas");
        }
        let store = self.m().store_mut();
        let mut owner: BTreeMap<PageId, PageId> = BTreeMap::new();
        for root in roots {
            let tree = BTree::open(store, root);
            for p in tree.pages(store)? {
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
        assert_eq!(
            all.difference(&seen).collect::<Vec<_>>(),
            Vec::<&PageId>::new(),
            "páginas perdidas"
        );
        assert!(seen.is_subset(&all), "páginas por encima del máximo");
        self.t.full_checks += 1;
        Ok(())
    }

    fn do_locking(&mut self, i: usize, op: Pending) -> Result<(), TxnError> {
        let txn = self.sessions[i].txn.expect("transacción");
        let r = match &op {
            Pending::Put(t, k, v) => self.m().put(txn, *t, k, v).map(|()| None),
            Pending::Del(t, k) => self.m().delete(txn, *t, k).map(|b| Some(Ok(b))),
            Pending::ForUpdate(t, k) => self.m().get_for_update(txn, *t, k).map(|v| Some(Err(v))),
            Pending::DropTree(root) => {
                let t0 = self.tables[0];
                match self.m().delete(txn, t0, &marker(*root)) {
                    Ok(true) => self
                        .m()
                        .drop_tree(txn, *root, true)
                        .map(|()| Some(Ok(true))),
                    r => r.map(|b| Some(Ok(b))),
                }
            }
        };
        let result = match r {
            Ok(r) => r,
            Err(TxnError::Wait(_)) => {
                self.sessions[i].pending = Some(op);
                return Ok(());
            }
            Err(TxnError::Deadlock) => {
                self.sessions[i].clear();
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let latest = self.latest().clone();
        let s = &mut self.sessions[i];
        match (op, result) {
            (Pending::Put(t, k, v), None) => {
                s.own.insert((t, k), Some(v));
            }
            (Pending::Del(t, k), Some(Ok(existed))) => {
                let key = (t, k);
                let want = Self::expected(s, &latest, &key).is_some();
                assert_eq!(existed, want, "DELETE de {key:?}");
                if existed {
                    s.own.insert(key, None);
                }
            }
            (Pending::DropTree(root), Some(Ok(existed))) => {
                let key = (self.tables[0], marker(root));
                assert_eq!(existed, Self::expected(s, &latest, &key).is_some());
                if existed {
                    s.own.insert(key, None);
                }
            }
            (Pending::ForUpdate(t, k), Some(Err(got))) => {
                let key = (t, k);
                assert_eq!(
                    got,
                    Self::expected(s, &latest, &key),
                    "FOR UPDATE de {key:?}"
                );
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn commit(&mut self, i: usize) -> Result<(), TxnError> {
        let txn = self.sessions[i].txn.expect("transacción");
        let mut next = self.latest().clone();
        apply(&mut next, &self.sessions[i].own);
        match self.m().commit(txn) {
            Ok(ts) => {
                if !self.sessions[i].own.is_empty() {
                    assert!(
                        ts > self.history.last().expect("historia").0,
                        "timestamp de commit"
                    );
                    self.history.push((ts, next));
                }
                self.sessions[i].clear();
                Ok(())
            }
            Err(e) => {
                if !self.sessions[i].own.is_empty() {
                    self.ambiguous = Some(next);
                }
                Err(e)
            }
        }
    }

    fn crash(&mut self) {
        self.t.crashes += 1;
        let m = self.m.take().expect("abierto");
        self.t.absorb(m.stats());
        let (mut data, mut dw, mut wal, mut control) = m.into_store().into_disks();
        for disk in data.iter_mut().chain([&mut dw, &mut wal, &mut control]) {
            if self.rng.chance(0.5) {
                disk.crash_reordered(&mut self.rng, SECTOR);
            } else {
                disk.crash(&mut self.rng);
            }
        }
        let store = Store::open(
            self.cfg.clone(),
            data,
            dw,
            wal,
            control,
            self.rng.fork(),
            self.crypt_keys.enc(&mut self.rng),
        )
        .unwrap_or_else(|e| panic!("la recuperación falla: {e}"));
        let mut m = TxnManager::open(store).unwrap_or_else(|e| panic!("abrir tras caída: {e}"));
        for &t in &self.tables {
            m.open_table(t).expect("tabla tras recuperar");
        }
        m.check().expect("estructura tras recuperar");
        let txn = m.begin().expect("begin tras recuperar");
        let mut got = Map::new();
        for &t in &self.tables {
            for (k, v) in m.scan(txn, t, &[], None, usize::MAX).expect("scan") {
                got.insert((t, k), v);
            }
        }
        m.rollback(txn).expect("rollback");
        let latest = self.latest().clone();
        if got != latest {
            match self.ambiguous.take() {
                Some(a) if a == got => self.t.ambiguous_kept += 1,
                _ => panic!(
                    "tras la caída el estado no es el confirmado ({} filas esperadas, {} recuperadas)",
                    latest.len(),
                    got.len()
                ),
            }
        } else if self.ambiguous.take().is_some() {
            self.t.ambiguous_lost += 1;
        }
        self.horizon = m.horizon();
        let last = m.last_commit();
        self.m = Some(m);
        self.history = vec![(last, got)];
        for s in &mut self.sessions {
            s.clear();
        }
        // La mitad de las veces se purga todo en el acto; la otra mitad, las versiones
        // de las transacciones que estaban vivas se revierten al escribir encima.
        if !self.rng.chance(0.5) {
            return;
        }
        if let Err(e) = self.full_check() {
            match e {
                TxnError::Storage(_) => {
                    self.t.io_failures += 1;
                    self.crash();
                }
                e => panic!("error inesperado al purgar tras la caída: {e}"),
            }
        }
    }

    fn step(&mut self) -> Result<(), TxnError> {
        match self.rng.below(1000) {
            0..30 => {
                self.m().store_mut().checkpoint()?;
            }
            30..45 => {
                let which = self.rng.below(4);
                let store = self.m().store_mut();
                let disk = match which {
                    0 => store.data_disk_mut(0),
                    1 => store.doublewrite_disk_mut(),
                    2 => store.wal_disk_mut(),
                    _ => store.control_disk_mut(),
                };
                disk.fail_next_sync();
            }
            45..55 => self.crash(),
            55..75 => self.purge()?,
            75..78 => self.full_check()?,
            _ => {
                let i = self.rng.below(self.sessions.len() as u64) as usize;
                self.step_session(i)?;
            }
        }
        Ok(())
    }

    fn run(mut self) -> Totals {
        for _ in 0..STEPS {
            if let Err(e) = self.step() {
                match e {
                    TxnError::Storage(_) => {
                        self.t.io_failures += 1;
                        self.crash();
                    }
                    e => panic!("error inesperado: {e}"),
                }
            }
        }
        // Cierre: se abortan las transacciones vivas y todo lo confirmado debe sobrevivir.
        for i in 0..self.sessions.len() {
            if let Some(txn) = self.sessions[i].txn
                && self.m().rollback(txn).is_err()
            {
                break;
            }
        }
        self.crash();
        let m = self.m.take().expect("abierto");
        self.t.absorb(m.stats());
        self.t
    }
}

#[test]
fn same_seed_same_execution() {
    for seed in [1, 2] {
        let a = Sim::new(seed).run();
        let b = Sim::new(seed).run();
        assert_eq!(
            (a.commits, a.waits, a.deadlocks, a.crashes),
            (b.commits, b.waits, b.deadlocks, b.crashes)
        );
    }
}

#[test]
fn transactions_are_isolated_and_durable() {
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
        assert!(total.commits > 0 && total.waits > 0 && total.deadlocks > 0);
        assert!(total.chain_steps > 0 && total.reverted_on_write > 0);
        assert!(total.crashes > 0 && total.io_failures > 0);
        assert!(total.purges > 0 && total.as_of_reads > 0 && total.too_old > 0);
        assert!(total.stamped > 0 && total.tombstones_removed > 0);
        assert!(total.reverted_by_purge > 0 && total.trees_freed > 0);
        assert!(total.savepoints > 0 && total.savepoint_rollbacks > 0);
        assert!(total.savepoint_releases > 0);
    }
}
