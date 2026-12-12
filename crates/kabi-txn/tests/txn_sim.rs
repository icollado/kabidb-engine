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
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una sola.

use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BufferConfig, PageId, Store};
use kabi_txn::{Ts, TxnError, TxnId, TxnManager};
use std::collections::BTreeMap;

const STEPS: usize = 2000;
const SECTOR: usize = 64;

type Key = (PageId, Vec<u8>);
type Map = BTreeMap<Key, Vec<u8>>;

#[derive(Debug, Clone)]
enum Pending {
    Put(PageId, Vec<u8>, Vec<u8>),
    Del(PageId, Vec<u8>),
    ForUpdate(PageId, Vec<u8>),
}

#[derive(Debug, Default)]
struct Session {
    txn: Option<TxnId>,
    read_ts: Ts,
    own: BTreeMap<Key, Option<Vec<u8>>>,
    pending: Option<Pending>,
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
    }

    fn absorb(&mut self, s: &kabi_txn::TxnStats) {
        self.commits += s.commits;
        self.rollbacks += s.rollbacks;
        self.waits += s.waits;
        self.deadlocks += s.deadlocks;
        self.chain_steps += s.chain_steps;
        self.reverted_on_write += s.reverted_on_write;
    }
}

struct Sim {
    rng: Rng,
    cfg: BufferConfig,
    m: Option<TxnManager<SimDisk>>,
    tables: Vec<PageId>,
    keys: u64,
    sessions: Vec<Session>,
    /// Estado confirmado tras cada commit, por timestamp.
    history: Vec<(Ts, Map)>,
    /// Estado si el commit cuyo `fsync` falló llegó a ser duradero.
    ambiguous: Option<Map>,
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
        let store = Store::open(cfg.clone(), vec![d()], d(), d(), d(), rng.fork()).expect("abrir");
        let mut m = TxnManager::create(store).expect("crear");
        let tables = (0..rng.range(1, 3))
            .map(|_| m.create_table().expect("tabla"))
            .collect();
        let sessions = (0..rng.range(2, 6)).map(|_| Session::default()).collect();
        let keys = rng.range(3, 30);
        Self {
            rng,
            cfg,
            m: Some(m),
            tables,
            keys,
            sessions,
            history: vec![(0, Map::new())],
            ambiguous: None,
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
                let v = vec![self.rng.next_u64() as u8; self.rng.below(24) as usize];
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
            78..92 => self.commit(i)?,
            _ => {
                self.m().rollback(txn)?;
                self.sessions[i].clear();
            }
        }
        Ok(())
    }

    fn do_locking(&mut self, i: usize, op: Pending) -> Result<(), TxnError> {
        let txn = self.sessions[i].txn.expect("transacción");
        let r = match &op {
            Pending::Put(t, k, v) => self.m().put(txn, *t, k, v).map(|()| None),
            Pending::Del(t, k) => self.m().delete(txn, *t, k).map(|b| Some(Ok(b))),
            Pending::ForUpdate(t, k) => self.m().get_for_update(txn, *t, k).map(|v| Some(Err(v))),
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
        let store = Store::open(self.cfg.clone(), data, dw, wal, control, self.rng.fork())
            .unwrap_or_else(|e| panic!("la recuperación falla: {e}"));
        let mut m = TxnManager::open(store).unwrap_or_else(|e| panic!("abrir tras caída: {e}"));
        for &t in &self.tables {
            m.open_table(t);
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
        self.m = Some(m);
        self.history = vec![(0, got)];
        for s in &mut self.sessions {
            s.clear();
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
            if let Some(txn) = self.sessions[i].txn {
                if self.m().rollback(txn).is_err() {
                    break;
                }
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
    }
}
