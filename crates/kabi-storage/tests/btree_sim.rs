//! Simulación determinista del B+tree contra un `BTreeMap` de referencia.
//!
//! Cada semilla elige tamaño de página, presupuesto de memoria (pequeño, para que el
//! buffer manager enfríe y desaloje sin parar) y una distribución de claves, y mezcla
//! inserciones, sustituciones, borrados, lecturas y recorridos por rango. Cada cierto
//! tiempo comprueba la estructura entera del árbol, y a veces hace checkpoint, tira el
//! proceso y reabre desde disco: tras un checkpoint sin cambios posteriores, el árbol
//! debe reaparecer idéntico.
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una sola.

use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BTree, BufferConfig, BufferManager, PageAlloc};
use std::collections::BTreeMap;

const STEPS: usize = 3000;

/// Desalojos, recalentadas, reaperturas, entradas finales y semillas fallidas de un hilo.
type SeedTotals = (u64, u64, u64, usize, Vec<(u64, String)>);

struct Sim {
    rng: Rng,
    cfg: BufferConfig,
    bm: BufferManager<SimDisk>,
    alloc: PageAlloc,
    tree: BTree,
    model: BTreeMap<Vec<u8>, Vec<u8>>,
    lsn: u64,
    key_space: u64,
    restarts: u64,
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
        let mut bm = BufferManager::new(cfg.clone(), vec![SimDisk::new()], rng.fork());
        bm.set_durable_lsn(u64::MAX); // sin WAL en este hito
        let mut alloc = PageAlloc::new(1);
        let tree = BTree::create(&mut bm, &mut alloc, 0, 1).expect("crear árbol");
        let key_space = [50, 1_000, 100_000][rng.below(3) as usize];
        Self {
            rng,
            cfg,
            bm,
            alloc,
            tree,
            model: BTreeMap::new(),
            lsn: 1,
            key_space,
            restarts: 0,
        }
    }

    fn random_key(&mut self) -> Vec<u8> {
        let n = self.rng.below(self.key_space);
        let mut k = n.to_be_bytes().to_vec();
        // Claves de longitud variable con prefijos comunes, a veces de tamaño máximo.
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

    fn step(&mut self) {
        self.lsn += 1;
        let lsn = self.lsn;
        match self.rng.below(100) {
            0..45 => {
                let k = self.random_key();
                let v = self.random_value(k.len());
                self.tree
                    .insert(&mut self.bm, &mut self.alloc, &k, &v, lsn)
                    .expect("insert");
                self.model.insert(k, v);
            }
            45..65 => {
                let k = self.random_key();
                let existed = self.tree.delete(&mut self.bm, &k, lsn).expect("delete");
                assert_eq!(existed, self.model.remove(&k).is_some(), "delete de {k:?}");
            }
            65..85 => {
                let k = self.random_key();
                let got = self.tree.get(&mut self.bm, &k).expect("get");
                assert_eq!(got.as_ref(), self.model.get(&k), "get de {k:?}");
            }
            85..97 => {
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
                let got = self
                    .tree
                    .scan(&mut self.bm, &lo, bounded.then_some(hi.as_slice()), limit)
                    .expect("scan");
                let expected: Vec<_> = if bounded {
                    self.model.range(lo..hi).take(limit)
                } else {
                    self.model.range(lo..).take(limit)
                }
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
                assert_eq!(got, expected, "scan");
            }
            97..99 => {
                let n = self.tree.check(&mut self.bm).expect("check");
                assert_eq!(n, self.model.len(), "número de entradas");
            }
            _ => self.restart(),
        }
    }

    /// Checkpoint, caída y reapertura: el árbol debe seguir entero.
    fn restart(&mut self) {
        self.bm.checkpoint().expect("checkpoint");
        let placeholder = BufferManager::new(self.cfg.clone(), vec![SimDisk::new()], Rng::new(0));
        let old = std::mem::replace(&mut self.bm, placeholder);
        let mut disks = old.into_disks();
        disks[0].crash(&mut self.rng);
        self.bm = BufferManager::new(self.cfg.clone(), disks, self.rng.fork());
        self.bm.set_durable_lsn(u64::MAX);
        self.tree = BTree::open(&self.bm, self.tree.root());
        self.restarts += 1;
        let n = self.tree.check(&mut self.bm).expect("check tras reabrir");
        assert_eq!(n, self.model.len(), "entradas tras reabrir");
    }

    fn run(mut self) -> (u64, u64, u64, usize) {
        for _ in 0..STEPS {
            self.step();
        }
        self.restart();
        let all = self
            .tree
            .scan(&mut self.bm, &[], None, usize::MAX)
            .expect("scan final");
        assert!(
            all.iter().map(|(k, v)| (k, v)).eq(self.model.iter()),
            "contenido final"
        );
        let s = self.bm.stats();
        (s.evicted, s.reheated, self.restarts, self.model.len())
    }
}

#[test]
fn btree_matches_model() {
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
    let results: Vec<SeedTotals> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let chunk: Vec<u64> = seeds.iter().copied().skip(t).step_by(threads).collect();
                scope.spawn(move || {
                    let (mut ev, mut rh, mut rs, mut n) = (0, 0, 0, 0);
                    let mut failures = Vec::new();
                    for seed in chunk {
                        match std::panic::catch_unwind(|| Sim::new(seed).run()) {
                            Ok((a, b, c, d)) => {
                                ev += a;
                                rh += b;
                                rs += c;
                                n += d;
                            }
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
                    (ev, rh, rs, n, failures)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("hilo"))
            .collect()
    });
    std::panic::set_hook(previous_hook);
    let (mut ev, mut rh, mut rs, mut n) = (0, 0, 0, 0);
    let mut failures = Vec::new();
    for (a, b, c, d, f) in results {
        ev += a;
        rh += b;
        rs += c;
        n += d;
        failures.extend(f);
    }
    failures.sort();
    eprintln!(
        "semillas: {}, desalojos: {ev}, recalentadas: {rh}, reaperturas: {rs}, entradas finales: {n}",
        seeds.len()
    );
    if let Some((seed, msg)) = failures.first() {
        panic!(
            "{} de {} semillas fallan; primera: {seed}: {msg}\nrepetir con KABI_SIM_SEED={seed}",
            failures.len(),
            seeds.len()
        );
    }
}
