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
//! - la recuperación nunca encuentra una página rota sin copia para rehacerla;
//! - toda página hasta la más alta asignada está exactamente en un sitio: en el árbol
//!   principal, en un árbol secundario o en la lista de libres (sin fugas ni páginas
//!   libres y usadas a la vez), también tras cada caída.
//!
//! En el 80 % de las semillas el almacén va cifrado, y cada nonce emitido se anota para
//! comprobar que ninguno se repite en toda la simulación. En algunas caídas un atacante
//! cambia, sobre una copia de los discos, un byte de algo que el almacén leerá seguro (la
//! raíz, el primer registro del log tras el checkpoint o un registro de control) y
//! rehace el CRC para que no parezca una caída: debe detectarse como manipulación
//! (`Error::Tampered`), nunca aceptarse ni repararse en silencio.
//!
//! Los valores grandes desbordan a cadenas de páginas; los borrados por rangos fuerzan
//! fusiones y que el árbol pierda niveles. Los árboles secundarios se crean junto con
//! la entrada del árbol principal que guarda su raíz, y se liberan junto con su borrado,
//! en un grupo atómico.
//!
//! Cada árbol secundario tiene su propia clave, hija de una clave de esquema o de la
//! del sistema; liberarlo la destruye. Se comprueba que el directorio de claves del
//! almacén contiene exactamente las claves de los árboles vivos, que una clave
//! destruida queda `Shredded` tras el siguiente checkpoint, y que un forense que tiene
//! la clave maestra y los discos tras una caída (ver `forensics`) no puede leer ninguna
//! página cifrada con una clave ya destruida, aunque siga en disco.
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una sola.

use kabi_env::Disk;
use kabi_sim::{Rng, SimDisk};
use kabi_storage::crc::{crc32c, crc32c_parts};
use kabi_storage::{BTree, BufferConfig, Error, KeyId, KeyState, NO_KEY, PageId, Store, TreeError};
use std::collections::{BTreeMap, BTreeSet};

mod forensics;

const STEPS: usize = 3000;
const SECTOR: usize = 64;
/// Prefijo de las entradas que guardan la raíz de un árbol secundario.
const SIDE: [u8; 4] = [0xFF; 4];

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
    overflow_values: u64,
    side_trees: u64,
    freed_trees: u64,
    max_free: u64,
    attacks: u64,
    keys_shredded: u64,
    forensics: u64,
    forensic_reads: u64,
    forensic_blocked: u64,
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
        self.overflow_values += o.overflow_values;
        self.side_trees += o.side_trees;
        self.freed_trees += o.freed_trees;
        self.max_free = self.max_free.max(o.max_free);
        self.attacks += o.attacks;
        self.keys_shredded += o.keys_shredded;
        self.forensics += o.forensics;
        self.forensic_reads += o.forensic_reads;
        self.forensic_blocked += o.forensic_blocked;
    }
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
    store: Option<Store<SimDisk>>,
    tree: BTree,
    committed: Map,
    pending: Vec<Op>,
    current: Map,
    key_space: u64,
    /// Clave de esquema de la que cuelgan parte de los árboles secundarios.
    schema_key: KeyId,
    /// Claves de árboles secundarios liberados.
    freed_keys: BTreeSet<KeyId>,
    /// Copia antigua de las páginas del disco de datos: lo que quedaría en un SSD o en
    /// una copia del disco aunque el almacén ponga a cero las páginas liberadas.
    remnants: Vec<Vec<u8>>,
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
        let sim_keys = Keys::new(&mut rng);
        let mut store = Store::open(
            cfg.clone(),
            vec![d()],
            d(),
            d(),
            d(),
            rng.fork(),
            sim_keys.enc(&mut rng),
        )
        .expect("abrir");
        let tree = BTree::create(&mut store, 0).expect("crear árbol");
        assert_eq!(tree.root(), PageId::new(0, 1));
        let schema_key = store.create_key(None).expect("clave de esquema");
        store.sync().expect("sync inicial");
        let key_space = [50, 1_000, 100_000][rng.below(3) as usize];
        Self {
            rng,
            cfg,
            crypt_keys: sim_keys,
            store: Some(store),
            tree,
            committed: Map::new(),
            pending: Vec::new(),
            current: Map::new(),
            key_space,
            schema_key,
            freed_keys: BTreeSet::new(),
            remnants: Vec::new(),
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
        k.truncate(self.tree.max_key());
        k
    }

    fn random_value(&mut self, klen: usize) -> Vec<u8> {
        let room = self.tree.max_inline() - klen;
        let len = match self.rng.below(20) {
            0 | 1 => room,
            2 => 0,
            3 => {
                self.t.overflow_values += 1;
                self.rng
                    .range(room as u64 + 1, self.cfg.base_page_size as u64 * 5)
                    as usize
            }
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
            800..830 => {
                // Borrado por rango: vacía hojas enteras.
                let lo = self.random_key();
                let n = self.rng.range(1, 60) as usize;
                let keys: Vec<Vec<u8>> = self
                    .current
                    .range(lo..)
                    .take(n)
                    .map(|(k, _)| k.clone())
                    .filter(|k| !k.starts_with(&SIDE))
                    .collect();
                for k in keys {
                    assert!(tree.delete(self.store(), &k)?);
                    let op = Op::Del(k);
                    apply(&mut self.current, &op);
                    self.pending.push(op);
                }
            }
            830..845 => {
                // Árbol secundario nuevo, con su raíz guardada en el principal.
                let id = self.rng.below(8) as u8;
                let mut key = SIDE.to_vec();
                key.push(id);
                if self.current.contains_key(&key) {
                    return Ok(());
                }
                let parent = if self.rng.chance(0.7) {
                    self.schema_key
                } else {
                    self.store().system_key()
                };
                let root = self.store().atomic(|s| {
                    let side = BTree::create_keyed(s, 0, parent)?;
                    let root = side.root().raw().to_be_bytes().to_vec();
                    tree.insert(s, &key, &root)?;
                    Ok::<_, TreeError>(root)
                })?;
                self.t.side_trees += 1;
                let op = Op::Put(key, root);
                apply(&mut self.current, &op);
                self.pending.push(op);
            }
            845..880 => {
                // Escribe o borra en un árbol secundario (su contenido no se modela).
                let sides = self.sides();
                if sides.is_empty() {
                    return Ok(());
                }
                let side = sides[self.rng.below(sides.len() as u64) as usize].1.clone();
                let k = self.random_key();
                if self.rng.chance(0.3) {
                    side.delete(self.store(), &k)?;
                } else {
                    let v = self.random_value(k.len());
                    side.insert(self.store(), &k, &v)?;
                }
            }
            880..888 => {
                // Libera un árbol secundario junto con la entrada que lo apunta.
                let sides = self.sides();
                if sides.is_empty() {
                    return Ok(());
                }
                let (key, side) = sides[self.rng.below(sides.len() as u64) as usize].clone();
                let side_key = side.key(self.store())?;
                self.store().atomic(|s| {
                    side.check(s)?;
                    side.free(s)?;
                    assert!(tree.delete(s, &key)?);
                    Ok::<_, TreeError>(())
                })?;
                self.t.freed_trees += 1;
                if side_key != NO_KEY {
                    self.freed_keys.insert(side_key);
                }
                let op = Op::Del(key);
                apply(&mut self.current, &op);
                self.pending.push(op);
            }
            888..900 => {
                self.store().sync()?;
                self.commit();
            }
            900..940 => {
                self.store().checkpoint()?;
                self.commit();
                if self.crypt_keys.master.is_some() && self.rng.chance(0.2) {
                    let size = self.cfg.base_page_size;
                    let disk = self.store().data_disk_mut(0);
                    let mut b = vec![0; disk.len() as usize];
                    disk.read_at(0, &mut b).expect("leer");
                    self.remnants = b.chunks_exact(size).map(<[u8]>::to_vec).collect();
                }
                // Tras un checkpoint no queda nada pendiente: toda clave destruida lo
                // está del todo.
                let live = self.check_keys()?;
                for &k in self.freed_keys.clone().difference(&live) {
                    match self.store().key_state(k) {
                        KeyState::Shredded => self.t.keys_shredded += 1,
                        // Una creación perdida en una caída: el número se reutilizó o
                        // aún no existe.
                        KeyState::None => {}
                        s => panic!("clave {k} liberada y {s:?} tras el checkpoint"),
                    }
                }
            }
            940..960 => {
                let n = tree.check(self.store())?;
                assert_eq!(n, self.current.len(), "número de entradas");
                self.check_pages()?;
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

    /// Árboles secundarios vivos según el árbol principal.
    fn sides(&mut self) -> Vec<(Vec<u8>, BTree)> {
        let entries: Vec<(Vec<u8>, Vec<u8>)> = self
            .current
            .range(SIDE.to_vec()..)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        entries
            .into_iter()
            .map(|(k, v)| {
                let raw = u64::from_be_bytes(v.try_into().expect("raíz de 8 bytes"));
                let root = PageId::from_raw(raw).expect("raíz válida");
                (k, BTree::open(self.store(), root))
            })
            .collect()
    }

    /// El directorio de claves tiene exactamente la clave de esquema y las de los árboles
    /// secundarios vivos, una por árbol. Devuelve esas claves.
    fn check_keys(&mut self) -> Result<BTreeSet<KeyId>, TreeError> {
        let mut live = BTreeSet::new();
        if !self.store().encrypted() {
            return Ok(live);
        }
        live.insert(self.schema_key);
        let system = self.store().system_key();
        for (k, side) in self.sides() {
            let key = side.key(self.store())?;
            assert_ne!(key, system, "el árbol {k:?} no tiene clave propia");
            assert!(live.insert(key), "clave {key} compartida");
        }
        assert_eq!(self.store().live_keys(), live, "directorio de claves");
        for &k in self.freed_keys.clone().difference(&live) {
            let s = self.store().key_state(k);
            assert!(
                matches!(s, KeyState::Pending | KeyState::Shredded | KeyState::None),
                "clave {k} de un árbol liberado en estado {s:?}"
            );
        }
        Ok(live)
    }

    /// Forense con la clave maestra sobre los discos tras una caída: ninguna página
    /// cifrada con una clave ya destruida se puede leer.
    fn forensic(
        &mut self,
        shredded: &BTreeSet<KeyId>,
        data: &SimDisk,
        dw: &SimDisk,
        wal: &SimDisk,
        control: &SimDisk,
    ) {
        let read = |d: &SimDisk| {
            let mut b = vec![0; d.len() as usize];
            d.read_at(0, &mut b).expect("leer");
            b
        };
        let master = self.crypt_keys.master.clone().expect("cifrado");
        let f = forensics::Forensics::run(&master, &read(control), &read(wal));
        self.t.forensics += 1;
        let size = self.cfg.base_page_size;
        let mut pages: Vec<Vec<u8>> = read(data).chunks_exact(size).map(<[u8]>::to_vec).collect();
        let dwb = read(dw);
        let mut at = 0;
        while let Some(len) = dwb.get(at..at + 4) {
            let n = u32::from_le_bytes(len.try_into().expect("4")) as usize;
            let Some(img) = dwb.get(at + 4..at + 4 + n) else {
                break;
            };
            if n == 0 {
                break;
            }
            pages.push(img.to_vec());
            at += 4 + n;
        }
        pages.extend(self.remnants.iter().cloned());
        for p in pages {
            let key = u32::from_le_bytes(p[32..36].try_into().expect("4"));
            if shredded.contains(&key) {
                assert!(
                    !f.reads_page(&p),
                    "el forense lee una página de la clave destruida {key}"
                );
                self.t.forensic_blocked += 1;
            } else if key == 1 && f.reads_page(&p) {
                self.t.forensic_reads += 1;
            }
        }
    }

    /// Cada página hasta la más alta está en un solo sitio: un árbol o la lista de libres.
    fn check_pages(&mut self) -> Result<(), TreeError> {
        self.check_keys()?;
        let tree = self.tree.clone();
        let mut owner: BTreeMap<PageId, String> = BTreeMap::new();
        let mut trees = vec![("principal".to_string(), tree)];
        for (k, side) in self.sides() {
            trees.push((format!("secundario {k:?}"), side));
        }
        for (name, t) in trees {
            for p in t.pages(self.store())? {
                if let Some(prev) = owner.insert(p, name.clone()) {
                    panic!("{p:?} está en {prev} y en {name}");
                }
            }
        }
        let free: Vec<PageId> = self.store().free_pages().iter().copied().collect();
        self.t.max_free = self.t.max_free.max(free.len() as u64);
        for p in free {
            if let Some(prev) = owner.insert(p, "libres".into()) {
                panic!("{p:?} está libre y en {prev}");
            }
        }
        let hw = self.store().high_water(0);
        let all: BTreeSet<PageId> = (1..=hw).map(|n| PageId::new(0, n)).collect();
        let seen: BTreeSet<PageId> = owner.keys().copied().collect();
        let leaked: Vec<_> = all.difference(&seen).collect();
        let beyond: Vec<_> = seen.difference(&all).collect();
        assert!(
            leaked.is_empty() && beyond.is_empty(),
            "páginas perdidas {leaked:?}, por encima del máximo {beyond:?}"
        );
        Ok(())
    }

    /// Atacante sobre una copia de los discos tras una caída: ver la documentación del
    /// módulo. Las posiciones salen de los formatos de `page.rs`, `wal.rs` y `store.rs`.
    fn attack(&mut self, data: &[SimDisk], dw: &SimDisk, wal: &SimDisk, control: &SimDisk) {
        const PAGE_CRC_AT: usize = 60;
        const CONTROL_START: usize = 8192;
        const CONTROL_SLOT: usize = 88;
        const WAL_FRAME: usize = 36;
        const WAL_TAG: usize = 16;
        let read = |d: &SimDisk| {
            let mut b = vec![0; d.len() as usize];
            d.read_at(0, &mut b).expect("leer");
            b
        };
        let (mut data, mut wal, mut control) = (data.to_vec(), wal.clone(), control.clone());
        let ctl = read(&control);
        // Registro de control vigente: CRC válido y mayor secuencia.
        let newest = (0..2)
            .map(|i| CONTROL_START + i * CONTROL_SLOT)
            .filter(|&at| at + CONTROL_SLOT <= ctl.len())
            .filter(|&at| {
                let crc = u32::from_le_bytes(ctl[at..at + 4].try_into().unwrap());
                crc == crc32c(&ctl[at + 8..at + CONTROL_SLOT])
            })
            .max_by_key(|&at| u64::from_le_bytes(ctl[at + 8..at + 16].try_into().unwrap()));
        let Some(slot) = newest else { return };
        let log = read(&wal);
        let start = u64::from_le_bytes(ctl[slot + 16..slot + 24].try_into().unwrap()) as usize;
        let first_record = log.get(start..start + WAL_FRAME).and_then(|f| {
            let n = u32::from_le_bytes(f[0..4].try_into().unwrap()) as usize;
            let whole = log.get(start..start + WAL_FRAME + n + WAL_TAG)?;
            let crc = u32::from_le_bytes(whole[4..8].try_into().unwrap());
            (crc == crc32c(&whole[8..])).then_some(n)
        });
        let size = self.cfg.base_page_size;
        let target = self.rng.below(3);
        match target {
            0 if data[0].len() >= size as u64 => {
                let mut page = read(&data[0])[..size].to_vec();
                let at = self.rng.range(0, size as u64) as usize;
                if (PAGE_CRC_AT..PAGE_CRC_AT + 4).contains(&at) {
                    return;
                }
                page[at] ^= 1 << self.rng.below(8);
                let crc = crc32c_parts(&[&page[..PAGE_CRC_AT], &page[PAGE_CRC_AT + 4..]]);
                page[PAGE_CRC_AT..PAGE_CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
                data[0].write_at(0, &page).expect("escribir");
            }
            1 if first_record.is_some() => {
                let n = first_record.expect("registro");
                let mut frame = log[start..start + WAL_FRAME + n + WAL_TAG].to_vec();
                let at = self.rng.range(8, frame.len() as u64) as usize;
                frame[at] ^= 1 << self.rng.below(8);
                let crc = crc32c(&frame[8..]);
                frame[4..8].copy_from_slice(&crc.to_le_bytes());
                wal.write_at(start as u64, &frame).expect("escribir");
            }
            2 => {
                let mut b = ctl[slot..slot + CONTROL_SLOT].to_vec();
                // Cualquier byte salvo la secuencia (8..16): bajarla haría que se
                // usara el otro registro, que es válido.
                let at = self.rng.range(16, CONTROL_SLOT as u64) as usize;
                b[at] ^= 1 << self.rng.below(8);
                let crc = crc32c(&b[8..]);
                b[0..4].copy_from_slice(&crc.to_le_bytes());
                control.write_at(slot as u64, &b).expect("escribir");
            }
            _ => return,
        }
        self.t.attacks += 1;
        let dw = dw.clone();
        let result = Store::open(
            self.cfg.clone(),
            data,
            dw,
            wal,
            control,
            self.rng.fork(),
            self.crypt_keys.enc(&mut self.rng),
        );
        let err = match result {
            Err(e) => e,
            Ok(mut store) => {
                let tree = BTree::open(&store, PageId::new(0, 1));
                match tree.check(&mut store) {
                    Err(TreeError::Buffer(e)) => e,
                    other => panic!("manipulación {target} aceptada: {other:?}"),
                }
            }
        };
        assert!(
            matches!(err, Error::Tampered(_)),
            "manipulación no detectada como tal: {err}"
        );
    }

    fn crash(&mut self) {
        self.t.crashes += 1;
        let store = self.store.take().expect("abierto");
        self.t.evicted += store.buffer().stats().evicted;
        let shredded: BTreeSet<KeyId> = self
            .freed_keys
            .iter()
            .copied()
            .filter(|&k| store.key_state(k) == KeyState::Shredded)
            .collect();
        let (mut data, mut dw, mut wal, mut control) = store.into_disks();
        for disk in data.iter_mut().chain([&mut dw, &mut wal, &mut control]) {
            if self.rng.chance(0.5) {
                disk.crash_reordered(&mut self.rng, SECTOR);
            } else {
                disk.crash(&mut self.rng);
            }
        }
        if self.crypt_keys.master.is_some() && self.rng.chance(0.1) {
            self.attack(&data, &dw, &wal, &control);
        }
        if self.crypt_keys.master.is_some() && self.rng.chance(0.05) {
            self.forensic(&shredded, &data[0], &dw, &wal, &control);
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
        let r = store.recovery_stats().clone();
        self.t.records += r.records;
        self.t.images += r.images;
        self.t.deltas += r.deltas;
        self.t.repaired += r.repaired;
        self.store = Some(store);
        // Una clave cuya creación se perdió en la caída deja libre su número, que se
        // puede reutilizar: solo se siguen las destruidas de verdad.
        let freed = std::mem::take(&mut self.freed_keys);
        self.freed_keys = freed
            .into_iter()
            .filter(|&k| self.store().key_state(k) == KeyState::Shredded)
            .collect();
        assert!(
            shredded.is_subset(&self.freed_keys),
            "una clave destruida revive"
        );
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
        for (_, side) in self.sides() {
            side.check(self.store())
                .expect("check de un árbol secundario");
        }
        if let Err(e) = self.check_pages() {
            panic!("contabilidad de páginas tras recuperar: {e}");
        }
    }

    fn run(mut self) -> Totals {
        for _step in 0..STEPS {
            if std::env::var("KABI_SIM_TRACE").is_ok() {
                eprintln!("paso {_step}");
            }
            if let Err(e) = self.step() {
                match e {
                    TreeError::Buffer(Error::Io(_) | Error::Poisoned) => {
                        self.t.sync_failures += 1;
                        self.crash();
                    }
                    e => panic!("error inesperado: {e:?}"),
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
        assert!(total.overflow_values > 0 && total.freed_trees > 0 && total.max_free > 0);
        assert!(total.keys_shredded > 0, "ninguna clave destruida del todo");
        assert!(
            total.forensics > 0 && total.forensic_reads > 0 && total.forensic_blocked > 0,
            "el forense no llegó a probar nada"
        );
    }
}
