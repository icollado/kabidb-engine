//! Simulación determinista del B+tree sobre el almacén (log de redo, doublewrite,
//! checkpoints y recuperación), contra un `BTreeMap` de referencia.
//!
//! Cada semilla elige tamaño de página, un presupuesto de memoria pequeño (para que el
//! buffer manager enfríe y desaloje sin parar) y una distribución de claves, y mezcla
//! inserciones, sustituciones, borrados, lecturas y recorridos por rango con `sync`,
//! checkpoints, `fsync` fallidos y caídas. En cada caída, los cuatro discos (datos,
//! doublewrite, log y control) pierden lo no sincronizado, en orden o reordenado y roto
//! por sectores.
//!
//! Se comprueba que:
//!
//! - sin caídas, cada lectura y cada recorrido coinciden con el modelo;
//! - tras una caída, el árbol contiene exactamente lo confirmado por el último `sync`
//!   más un prefijo de las operaciones posteriores (nunca huecos ni cambios inventados);
//! - la estructura del árbol es válida tras cada recuperación;
//! - la recuperación nunca encuentra una página rota sin copia para rehacerla.
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una sola.

use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BTree, BufferConfig, Error, PageId, Store, TreeError};
use std::collections::BTreeMap;

const STEPS: usize = 3000;
const SECTOR: usize = 64;

type Map = BTreeMap<Vec<u8>, Vec<u8>>;

#[derive(Debug, Clone)]
enum Op {
    Put(Vec<u8>, Vec<u8>),
    Del(Vec<u8>),
}

fn apply(m: &mut Map, op: &Op) {
    match op {
        Op::Put(k, v) => {
            m.insert(k.clone(), v.clone());
        }
        Op::Del(k) => {
            m.remove(k);
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Totals {
    crashes: u64,
    sync_failures: u64,
    records: u64,
    images: u64,
    deltas: u64,
    repaired: u64,
    lost_pending: u64,
    evicted: u64,
}

impl Totals {
    fn add(&mut self, o: &Totals) {
        self.crashes += o.crashes;
        self.sync_failures += o.sync_failures;
        self.records += o.records;
        self.images += o.images;
        self.deltas += o.deltas;
        self.repaired += o.repaired;
        self.lost_pending += o.lost_pending;
        self.evicted += o.evicted;
    }
}

struct Sim {
    rng: Rng,
    cfg: BufferConfig,
    store: Option<Store<SimDisk>>,
    tree: BTree,
    committed: Map,
    pending: Vec<Op>,
    current: Map,
    key_space: u64,
    t: Totals,
}

impl Sim {
    fn new(seed: u64) -> Self {
        let mut rng = Rng::new(seed);
        let base = 256 << rng.below(3); // 256, 512 o 1024 bytes
        let cfg = BufferConfig {
            base_page_size: base,
            classes: 1,
            // El pool debe poder contener un camino entero raíz → hoja más los nodos
            // fijados de una partición: con páginas de 256 B el árbol pasa de 8 niveles.
            memory_budget: base * rng.range(24, 64) as usize,
            cooling_percent: rng.range(5, 40) as u8,
        };
        let d = SimDisk::new;
        let mut store =
            Store::open(cfg.clone(), vec![d()], d(), d(), d(), rng.fork()).expect("abrir");
        let tree = BTree::create(&mut store, 0).expect("crear árbol");
        assert_eq!(tree.root(), PageId::new(0, 1));
        store.sync().expect("sync inicial");
        let key_space = [50, 1_000, 100_000][rng.below(3) as usize];
        Self {
            rng,
            cfg,
            store: Some(store),
            tree,
            committed: Map::new(),
            pending: Vec::new(),
            current: Map::new(),
            key_space,
            t: Totals::default(),
        }
    }

    fn store(&mut self) -> &mut Store<SimDisk> {
        self.store.as_mut().expect("almacén abierto")
    }

    fn random_key(&mut self) -> Vec<u8> {
        let n = self.rng.below(self.key_space);
        let mut k = n.to_be_bytes().to_vec();
        match self.rng.below(10) {
            0 => k.resize(self.tree.max_key(), (n % 251) as u8),
            1..=3 => k.extend(std::iter::repeat_n(b'x', (n % 17) as usize)),
            _ => {}
        }
        k
    }

    fn random_value(&mut self, klen: usize) -> Vec<u8> {
        let room = self.tree.max_entry() - klen;
        let len = match self.rng.below(10) {
            0 => room,
            1 => 0,
            _ => self.rng.below(room.min(48) as u64 + 1) as usize,
        };
        let b = self.rng.next_u64() as u8;
        (0..len).map(|i| b.wrapping_add(i as u8)).collect()
    }

    fn commit(&mut self) {
        self.committed = self.current.clone();
        self.pending.clear();
    }

    /// Ejecuta un paso; devuelve error si hubo un fallo de E/S (hay que caer).
    fn step(&mut self) -> Result<(), TreeError> {
        let tree = self.tree.clone();
        match self.rng.below(1000) {
            0..400 => {
                let k = self.random_key();
                let v = self.random_value(k.len());
                tree.insert(self.store(), &k, &v)?;
                let op = Op::Put(k, v);
                apply(&mut self.current, &op);
                self.pending.push(op);
            }
            400..550 => {
                let k = self.random_key();
                let existed = tree.delete(self.store(), &k)?;
                assert_eq!(existed, self.current.contains_key(&k), "delete de {k:?}");
                let op = Op::Del(k);
                apply(&mut self.current, &op);
                self.pending.push(op);
            }
            550..700 => {
                let k = self.random_key();
                let got = tree.get(self.store(), &k)?;
                assert_eq!(got.as_ref(), self.current.get(&k), "get de {k:?}");
            }
            700..800 => {
                let mut lo = self.random_key();
                let mut hi = self.random_key();
                if lo > hi {
                    std::mem::swap(&mut lo, &mut hi);
                }
                let bounded = self.rng.chance(0.7);
                let limit = if self.rng.chance(0.5) {
                    usize::MAX
                } else {
                    self.rng.range(1, 50) as usize
                };
                let got = tree.scan(self.store(), &lo, bounded.then_some(hi.as_slice()), limit)?;
                let expected: Vec<_> = if bounded {
                    self.current.range(lo..hi).take(limit)
                } else {
                    self.current.range(lo..).take(limit)
                }
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
                assert_eq!(got, expected, "scan");
            }
            800..900 => {
                self.store().sync()?;
                self.commit();
            }
            900..940 => {
                self.store().checkpoint()?;
                self.commit();
            }
            940..960 => {
                let n = tree.check(self.store())?;
                assert_eq!(n, self.current.len(), "número de entradas");
            }
            960..985 => {
                let which = self.rng.below(4);
                let store = self.store();
                let disk = match which {
                    0 => store.data_disk_mut(0),
                    1 => store.doublewrite_disk_mut(),
                    2 => store.wal_disk_mut(),
                    _ => store.control_disk_mut(),
                };
                disk.fail_next_sync();
            }
            _ => self.crash(),
        }
        Ok(())
    }

    fn crash(&mut self) {
        self.t.crashes += 1;
        let store = self.store.take().expect("abierto");
        self.t.evicted += store.buffer().stats().evicted;
        let (mut data, mut dw, mut wal, mut control) = store.into_disks();
        for disk in data.iter_mut().chain([&mut dw, &mut wal, &mut control]) {
            if self.rng.chance(0.5) {
                disk.crash_reordered(&mut self.rng, SECTOR);
            } else {
                disk.crash(&mut self.rng);
            }
        }
        let store = Store::open(self.cfg.clone(), data, dw, wal, control, self.rng.fork())
            .unwrap_or_else(|e| panic!("la recuperación falla: {e}"));
        let r = store.recovery_stats().clone();
        self.t.records += r.records;
        self.t.images += r.images;
        self.t.deltas += r.deltas;
        self.t.repaired += r.repaired;
        self.store = Some(store);
        self.tree = BTree::open(self.store.as_ref().expect("abierto"), PageId::new(0, 1));
        let tree = self.tree.clone();
        let n = tree.check(self.store()).expect("check tras recuperar");
        let got: Map = tree
            .scan(self.store(), &[], None, usize::MAX)
            .expect("scan tras recuperar")
            .into_iter()
            .collect();
        assert_eq!(n, got.len());
        // Debe ser lo confirmado más un prefijo de lo pendiente.
        let mut candidate = self.committed.clone();
        let mut matched = (candidate == got).then_some(0);
        for (j, op) in self.pending.iter().enumerate() {
            if matched.is_some() {
                break;
            }
            apply(&mut candidate, op);
            if candidate == got {
                matched = Some(j + 1);
            }
        }
        let Some(j) = matched else {
            panic!(
                "tras la caída el árbol no es lo confirmado más un prefijo de lo pendiente \
                 ({} entradas confirmadas, {} pendientes, {} recuperadas)",
                self.committed.len(),
                self.pending.len(),
                got.len()
            );
        };
        self.t.lost_pending += (self.pending.len() - j) as u64;
        self.current = got;
        self.commit();
    }

    fn run(mut self) -> Totals {
        for _ in 0..STEPS {
            if let Err(e) = self.step() {
                match e {
                    TreeError::Buffer(Error::Io(_) | Error::Poisoned) => {
                        self.t.sync_failures += 1;
                        self.crash();
                    }
                    e => panic!("error inesperado: {e}"),
                }
            }
        }
        // Al final, todo lo confirmado debe sobrevivir a una última caída.
        if self.store().sync().is_ok() {
            self.commit();
        }
        self.crash();
        assert_eq!(self.current, self.committed);
        self.t
    }
}

#[test]
fn same_seed_same_execution() {
    for seed in [1, 2] {
        let a = Sim::new(seed).run();
        let b = Sim::new(seed).run();
        assert_eq!(
            (a.crashes, a.records, a.repaired, a.lost_pending),
            (b.crashes, b.records, b.repaired, b.lost_pending)
        );
    }
}

#[test]
fn btree_survives_crashes() {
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
        assert!(total.crashes > 0 && total.sync_failures > 0);
        assert!(total.deltas > 0 && total.images > 0 && total.lost_pending > 0);
        assert!(
            total.repaired > 0,
            "ninguna página se restauró desde el doublewrite"
        );
    }
}
