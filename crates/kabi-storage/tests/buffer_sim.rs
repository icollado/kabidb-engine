//! Simulación determinista del buffer manager.
//!
//! Cada semilla construye un árbol de páginas de tamaños variados con un pool de
//! memoria pequeño, para forzar enfriamiento, desalojo y swizzling continuos. Mientras,
//! inyecta checkpoints, `fsync` fallidos y caídas (con pérdida de escrituras en orden o
//! reordenadas y rotas por sectores).
//!
//! Un modelo de referencia guarda todas las versiones de cada página. Se comprueba que:
//!
//! - sin caídas, cada lectura devuelve exactamente la última versión;
//! - tras una caída, cada página es la última versión sincronizada o una posterior,
//!   nunca una anterior ni inventada;
//! - ninguna versión posterior al LSN duradero del log llega a disco (regla WAL);
//! - una página sin cambios desde el último checkpoint se lee intacta, nunca rota;
//! - una página rota se detecta siempre por su CRC, nunca se lee mal en silencio.
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una sola.

use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BufferConfig, BufferManager, Error, FrameId, Lsn, PageId};
use std::collections::BTreeMap;

const CLASSES: u8 = 3;
const BASE: usize = 256;
const MAX_SWIPS: u64 = 5;
const MAX_DEPTH: u64 = 8;
const STEPS: usize = 1500;
const SECTOR: usize = 64;

#[derive(Clone, PartialEq, Eq, Debug)]
struct Version {
    lsn: Lsn,
    payload: Vec<u8>,
    children: Vec<Option<PageId>>,
}

#[derive(Debug, Default)]
struct PageModel {
    versions: Vec<Version>,
    /// Índice de la última versión sincronizada; `None` si ninguna lo está o si una
    /// caída dejó la página rota o ausente. Sin suelo vale cualquier versión escrita
    /// alguna vez: un fichero que se alarga con ceros puede completar una página que
    /// quedó cortada al final.
    floor: Option<usize>,
    /// Alcanzada desde la raíz tras la última caída, o escrita desde entonces. Solo
    /// las páginas vivas avanzan su suelo en un checkpoint: una rota o inalcanzable no
    /// está sucia en memoria, pero su disco no tiene la última versión.
    live: bool,
}

#[derive(Debug, Default, Clone, Copy)]
struct Counters {
    crashes: u64,
    reordered_crashes: u64,
    sync_failures: u64,
    checkpoints: u64,
    corrupt: u64,
    missing: u64,
    pool_full: u64,
    loads: u64,
    writes: u64,
    reheated: u64,
    evicted: u64,
    pages: u64,
}

impl Counters {
    fn add(&mut self, o: &Counters) {
        self.crashes += o.crashes;
        self.reordered_crashes += o.reordered_crashes;
        self.sync_failures += o.sync_failures;
        self.checkpoints += o.checkpoints;
        self.corrupt += o.corrupt;
        self.missing += o.missing;
        self.pool_full += o.pool_full;
        self.loads += o.loads;
        self.writes += o.writes;
        self.reheated += o.reheated;
        self.evicted += o.evicted;
        self.pages += o.pages;
    }
}

struct Sim {
    rng: Rng,
    cfg: BufferConfig,
    bm: Option<BufferManager<SimDisk>>,
    model: BTreeMap<PageId, PageModel>,
    root: PageId,
    next_number: [u64; CLASSES as usize],
    lsn: Lsn,
    durable: Lsn,
    c: Counters,
    trace: u64,
}

fn mix(h: &mut u64, v: u64) {
    for b in v.to_le_bytes() {
        *h ^= u64::from(b);
        *h = h.wrapping_mul(0x0100_0000_01B3);
    }
}

impl Sim {
    fn new(seed: u64) -> Self {
        let mut rng = Rng::new(seed);
        let max_page = BASE << (CLASSES - 1);
        let cfg = BufferConfig {
            base_page_size: BASE,
            classes: CLASSES,
            memory_budget: rng.range(16, 48) as usize * max_page,
            cooling_percent: rng.range(5, 40) as u8,
        };
        let disks = (0..CLASSES).map(|_| SimDisk::new()).collect();
        let bm = BufferManager::new(cfg.clone(), disks, rng.fork());
        let mut sim = Self {
            rng,
            cfg,
            bm: Some(bm),
            model: BTreeMap::new(),
            root: PageId::new(0, 1),
            next_number: [1; CLASSES as usize],
            lsn: 0,
            durable: 0,
            c: Counters::default(),
            trace: 0xCBF2_9CE4_8422_2325,
        };
        sim.next_number[0] = 2;
        sim.create_root();
        // Raíz duradera desde el principio.
        sim.flush_log(true);
        sim.checkpoint().expect("primer checkpoint");
        sim
    }

    fn bm(&mut self) -> &mut BufferManager<SimDisk> {
        self.bm.as_mut().expect("buffer manager vivo")
    }

    fn next_lsn(&mut self) -> Lsn {
        self.lsn += 1;
        self.lsn
    }

    fn random_payload(&mut self, f: FrameId, lsn: Lsn) {
        let (a, b, byte) = {
            let len = self.bm().payload(f).len() as u64;
            let a = self.rng.below(len);
            let b = self.rng.range(a, len + 1).min(a + 64);
            (a as usize, b as usize, self.rng.next_u64() as u8)
        };
        let seed = self.rng.next_u64();
        let p = self.bm().payload_mut(f, lsn);
        for (i, x) in p[a..b].iter_mut().enumerate() {
            *x = byte ^ (seed.rotate_left(i as u32) as u8);
        }
    }

    fn snapshot(&self, f: FrameId) -> Version {
        let bm = self.bm.as_ref().expect("vivo");
        Version {
            lsn: bm.lsn(f),
            payload: bm.payload(f).to_vec(),
            children: (0..bm.swip_count(f)).map(|s| bm.child_id(f, s)).collect(),
        }
    }

    /// Registra la versión actual de la página `f` en el modelo.
    fn record(&mut self, f: FrameId) {
        let v = self.snapshot(f);
        let pid = self.bm().page_id(f);
        mix(&mut self.trace, pid.raw());
        mix(&mut self.trace, v.lsn);
        let page = self.model.entry(pid).or_default();
        page.versions.push(v);
        page.live = true;
    }

    fn create_root(&mut self) {
        let lsn = self.next_lsn();
        let root = self.root;
        let f = self
            .bm()
            .create(root, MAX_SWIPS as u16, lsn, 0)
            .expect("crear raíz");
        self.bm().make_root(f);
        self.random_payload(f, lsn);
        // Si la raíz se rehace tras una caída, su historial se conserva: el disco puede
        // seguir teniendo cualquier versión antigua hasta que se escriba la nueva.
        self.model.entry(root).or_default().floor = None;
        self.record(f);
        self.bm().unfix(f);
    }

    /// Sin caídas, lo que hay en memoria debe ser la última versión del modelo.
    fn verify_current(&self, f: FrameId) {
        let bm = self.bm.as_ref().expect("vivo");
        let pid = bm.page_id(f);
        let expected = self.model[&pid].versions.last().expect("versión");
        let actual = self.snapshot(f);
        assert_eq!(&actual, expected, "{pid:?} no coincide con el modelo");
    }

    fn flush_log(&mut self, all: bool) {
        self.durable = if all || self.lsn == self.durable {
            self.lsn
        } else {
            self.rng.range(self.durable, self.lsn + 1)
        };
        let d = self.durable;
        self.bm().set_durable_lsn(d);
    }

    fn checkpoint(&mut self) -> Result<(), Error> {
        self.bm().checkpoint()?;
        self.c.checkpoints += 1;
        let dirty = self.bm().dirty_pages();
        for (pid, page) in &mut self.model {
            if page.live && dirty.binary_search(pid).is_err() {
                page.floor = Some(page.versions.len() - 1);
            }
        }
        Ok(())
    }

    /// Paseo aleatorio desde la raíz; al final lee, modifica o añade una hija.
    fn walk(&mut self) -> Result<(), Error> {
        let root = self.root;
        let mut f = self.bm().fix_root(root)?;
        let depth = self.rng.below(MAX_DEPTH);
        for _ in 0..depth {
            self.verify_current(f);
            let slots: Vec<usize> = (0..self.bm().swip_count(f))
                .filter(|&s| self.bm.as_ref().expect("vivo").child_id(f, s).is_some())
                .collect();
            if slots.is_empty() {
                break;
            }
            let slot = slots[self.rng.below(slots.len() as u64) as usize];
            match self.bm().fix_child(f, slot) {
                Ok(Some(c)) => {
                    self.bm().unfix(f);
                    f = c;
                }
                Ok(None) => unreachable!("swip con hija"),
                Err(e) => {
                    self.bm().unfix(f);
                    return Err(e);
                }
            }
        }
        self.verify_current(f);
        let result = match self.rng.below(100) {
            0..40 => {
                let lsn = self.next_lsn();
                self.random_payload(f, lsn);
                self.record(f);
                Ok(())
            }
            40..70 => self.add_child(f),
            _ => Ok(()),
        };
        self.bm().unfix(f);
        result
    }

    fn add_child(&mut self, parent: FrameId) -> Result<(), Error> {
        let empty: Vec<usize> = (0..self.bm().swip_count(parent))
            .filter(|&s| {
                self.bm
                    .as_ref()
                    .expect("vivo")
                    .child_id(parent, s)
                    .is_none()
            })
            .collect();
        if empty.is_empty() {
            return Ok(());
        }
        let slot = empty[self.rng.below(empty.len() as u64) as usize];
        let class = self.rng.below(u64::from(CLASSES)) as u8;
        let swips = self.rng.below(MAX_SWIPS + 1) as u16;
        let pid = PageId::new(class, self.next_number[class as usize]);
        let lsn = self.lsn + 1;
        let child = self.bm().create(pid, swips, lsn, 0)?;
        self.next_number[class as usize] += 1;
        self.lsn = lsn;
        self.random_payload(child, lsn);
        self.bm().link_child(parent, slot, child, lsn);
        self.model.insert(pid, PageModel::default());
        self.record(child);
        self.record(parent);
        self.bm().unfix(child);
        self.c.pages += 1;
        Ok(())
    }

    fn step(&mut self) {
        let r = self.rng.below(1000);
        let result = match r {
            0..700 => self.walk(),
            700..800 => {
                self.flush_log(false);
                Ok(())
            }
            800..880 => self.checkpoint(),
            880..900 => {
                let class = self.rng.below(u64::from(CLASSES)) as u8;
                self.bm().disk_mut(class).fail_next_sync();
                Ok(())
            }
            900..915 => {
                self.crash();
                Ok(())
            }
            _ => Ok(()),
        };
        match result {
            Ok(()) => {}
            Err(Error::PoolFull) => {
                // El motor forzaría un flush del log para poder desalojar.
                self.c.pool_full += 1;
                self.flush_log(true);
            }
            Err(Error::Io(_) | Error::Poisoned) => {
                // fsync fallido: nunca se reintenta; se cae y se recupera.
                self.c.sync_failures += 1;
                self.crash();
            }
            Err(e) => panic!("error inesperado sin caída: {e}"),
        }
    }

    fn crash(&mut self) {
        self.c.crashes += 1;
        let durable_at_crash = self.durable;
        let bm = self.bm.take().expect("vivo");
        let s = bm.stats().clone();
        self.c.loads += s.loads;
        self.c.writes += s.writes;
        self.c.reheated += s.reheated;
        self.c.evicted += s.evicted;
        let mut disks = bm.into_disks();
        for d in &mut disks {
            if self.rng.chance(0.5) {
                self.c.reordered_crashes += 1;
                d.crash_reordered(&mut self.rng, SECTOR);
            } else {
                d.crash(&mut self.rng);
            }
        }
        let mut bm = BufferManager::new(self.cfg.clone(), disks, self.rng.fork());
        // Tras recuperar el log, todo lo que tiene es duradero.
        bm.set_durable_lsn(self.durable);
        self.bm = Some(bm);
        mix(&mut self.trace, 0xDEAD);
        self.recover(durable_at_crash);
    }

    /// ¿Es aceptable lo que se ha leído de `pid` tras la caída? Si es una versión,
    /// el modelo pasa a tenerla como única versión, sincronizada.
    fn accept(&mut self, pid: PageId, read: Result<Version, &Error>, durable_at_crash: Lsn) {
        let page = self.model.get_mut(&pid).expect("página conocida");
        let floor = page.floor;
        let changed_since_sync = match floor {
            None => true,
            Some(i) => i + 1 < page.versions.len(),
        };
        match read {
            Ok(v) => {
                let from = floor.unwrap_or(0);
                let Some(i) = page.versions.iter().rposition(|x| *x == v) else {
                    panic!("{pid:?}: tras la caída se lee una versión que nunca existió: {v:?}");
                };
                assert!(
                    i >= from,
                    "{pid:?}: se perdió una escritura sincronizada (versión {i} < {from})"
                );
                if Some(i) != floor {
                    assert!(
                        v.lsn <= durable_at_crash,
                        "{pid:?}: regla WAL violada: LSN {} en disco con el log duradero hasta {}",
                        v.lsn,
                        durable_at_crash
                    );
                }
                page.versions = vec![v];
                page.floor = Some(0);
                page.live = true;
            }
            Err(Error::Corrupt(_)) => {
                assert!(
                    changed_since_sync,
                    "{pid:?}: página sincronizada y sin cambios leída rota"
                );
                self.c.corrupt += 1;
                page.floor = None;
            }
            Err(Error::Missing(_)) => {
                assert!(floor.is_none(), "{pid:?}: página sincronizada desaparecida");
                self.c.missing += 1;
                page.floor = None;
            }
            Err(e) => panic!("error inesperado al recuperar {pid:?}: {e}"),
        }
    }

    fn recover(&mut self, durable_at_crash: Lsn) {
        for page in self.model.values_mut() {
            page.live = false;
        }
        let root = self.root;
        let f = match self.bm().fix_root(root) {
            Ok(f) => {
                let v = self.snapshot(f);
                self.accept(root, Ok(v), durable_at_crash);
                f
            }
            Err(e) => {
                self.accept(root, Err(&e), durable_at_crash);
                self.create_root();
                return;
            }
        };
        self.recover_children(f, durable_at_crash, 0);
        self.bm().unfix(f);
    }

    fn recover_children(&mut self, f: FrameId, durable_at_crash: Lsn, depth: usize) {
        assert!(depth < 64, "árbol con ciclo");
        for slot in 0..self.bm().swip_count(f) {
            let Some(pid) = self.bm().child_id(f, slot) else {
                continue;
            };
            let mut read = self.bm().fix_child(f, slot);
            if let Err(Error::PoolFull) = read {
                // Páginas sucias por encima del log duradero: se fuerza el flush.
                self.c.pool_full += 1;
                self.flush_log(true);
                read = self.bm().fix_child(f, slot);
            }
            match read {
                Ok(Some(c)) => {
                    let v = self.snapshot(c);
                    self.accept(pid, Ok(v), durable_at_crash);
                    self.recover_children(c, durable_at_crash, depth + 1);
                    self.bm().unfix(c);
                }
                Ok(None) => unreachable!(),
                Err(Error::Io(_) | Error::Poisoned) => {
                    unreachable!("la recuperación no sincroniza")
                }
                Err(e) => {
                    self.accept(pid, Err(&e), durable_at_crash);
                    // Reparación: la hija se pierde y la madre deja de apuntarla.
                    let lsn = self.next_lsn();
                    self.bm().clear_child(f, slot, lsn);
                    self.record(f);
                }
            }
        }
    }

    fn run(mut self) -> (Counters, u64) {
        for _ in 0..STEPS {
            self.step();
        }
        // Final: una caída más y todo lo durable debe seguir ahí.
        self.flush_log(true);
        if self.checkpoint().is_err() {
            self.c.sync_failures += 1;
        }
        self.crash();
        let s = self.bm().stats().clone();
        self.c.loads += s.loads;
        self.c.writes += s.writes;
        (self.c, self.trace)
    }
}

fn run_seed(seed: u64) -> (Counters, u64) {
    Sim::new(seed).run()
}

#[test]
fn same_seed_same_execution() {
    for seed in [1, 2, 3] {
        assert_eq!(run_seed(seed).1, run_seed(seed).1, "semilla {seed}");
    }
}

#[test]
fn buffer_manager_survives_simulated_faults() {
    let seeds: Vec<u64> = match std::env::var("KABI_SIM_SEED") {
        Ok(s) => vec![s.parse().expect("KABI_SIM_SEED numérico")],
        Err(_) => {
            let n = std::env::var("KABI_SIM_SEEDS")
                .map_or(64, |s| s.parse().expect("KABI_SIM_SEEDS numérico"));
            (0..n).collect()
        }
    };
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let chunks: Vec<Vec<u64>> = (0..threads)
        .map(|t| seeds.iter().copied().skip(t).step_by(threads).collect())
        .collect();
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let results: Vec<(Counters, Vec<(u64, String)>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = chunks
            .iter()
            .map(|chunk| {
                scope.spawn(move || {
                    let mut total = Counters::default();
                    let mut failures = Vec::new();
                    for &seed in chunk {
                        match std::panic::catch_unwind(|| run_seed(seed)) {
                            Ok((c, _)) => total.add(&c),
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

    let mut total = Counters::default();
    let mut failures = Vec::new();
    for (c, f) in results {
        total.add(&c);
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
        assert!(total.crashes > 0 && total.reordered_crashes > 0);
        assert!(total.sync_failures > 0 && total.corrupt > 0);
        assert!(total.evicted > 0 && total.reheated > 0 && total.loads > 0);
    }
}
