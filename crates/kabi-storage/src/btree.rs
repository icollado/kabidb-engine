//! B+tree sobre el buffer manager.
//!
//! Claves y valores son bytes; el orden es el lexicográfico de los bytes (la codificación
//! de claves de `kabi-types` hará que ese orden coincida con el de SQL).
//!
//! # Formato de nodo
//!
//! Los datos de la página (lo que sigue a los *swips*) son una página con slots:
//!
//! ```text
//! | cabecera 16 B | slots 8 B cada uno → ...libre... ← montón de claves y valores |
//! ```
//!
//! - Cabecera: tipo (1 hoja, 2 interno), número de claves, inicio del montón y bytes
//!   usados en el montón (para saber cuánto se recupera compactando).
//! - Slot: offset `u32`, longitud de la clave `u16`, longitud del valor `u16`.
//! - Hoja: cada slot es una entrada clave → valor. No tiene *swips*.
//! - Interno: `n` claves separadoras y `n + 1` hijas en los *swips* `0..=n`. La hija `i`
//!   contiene las claves `k` con `sep[i-1] <= k < sep[i]`. Las hijas son *swips* del
//!   buffer manager, así que bajar por el árbol en caliente no consulta ninguna tabla.
//!
//! # Algoritmo
//!
//! Las inserciones parten de forma preventiva: al bajar, cualquier nodo sin sitio para
//! la entrada se parte antes de entrar en él, así que nunca hay que subir. La raíz no
//! cambia de `PageId`: cuando se llena, su contenido pasa a una hija nueva y la raíz se
//! reformatea como nodo interno.
//!
//! # Límites de esta versión
//!
//! - Los borrados no fusionan nodos; una hoja puede quedar vacía.
//! - Una entrada ocupa como mucho un cuarto de página (sin páginas de desbordamiento).
//! - Como en LeanStore, un nodo con hijas en memoria no se puede enfriar: el pool debe
//!   poder contener un camino entero de la raíz a una hoja, más tres nodos fijados al
//!   partir. Con páginas de producción (64 KiB) eso son unos pocos megabytes.
//!
//! # Durabilidad
//!
//! Cada operación que modifica páginas es una mini-transacción del log
//! ([`crate::wal`]): una inserción o un borrado en hoja se registra como cambio pequeño;
//! una partición, como imagen de las páginas que toca. Ver [`crate::store`].

use crate::buffer::{self, BufferManager, FrameId};
use crate::page::{self, HEADER, PageId, SWIP};
use crate::store::Store;
use crate::wal::Redo;
use kabi_env::Disk;
use std::cmp::Ordering;
use std::fmt;

const LEAF: u8 = 1;
const INNER: u8 = 2;
const NODE_HDR: usize = 16;
const SLOT: usize = 8;

/// Errores del B+tree.
#[derive(Debug)]
pub enum TreeError {
    /// Clave o entrada mayor de lo que admite el árbol.
    TooLarge,
    /// Error del buffer manager.
    Buffer(buffer::Error),
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TreeError::TooLarge => write!(f, "clave o valor demasiado grande"),
            TreeError::Buffer(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for TreeError {}

impl From<buffer::Error> for TreeError {
    fn from(e: buffer::Error) -> Self {
        TreeError::Buffer(e)
    }
}

/// Resultado del B+tree.
pub type Result<T> = std::result::Result<T, TreeError>;

/// Reparte números de página nuevos por clase. Tras una caída, [`Store`] lo reconstruye a
/// partir del tamaño de los ficheros y de las páginas que aparecen en el log.
#[derive(Debug, Clone)]
pub struct PageAlloc {
    next: Vec<u64>,
}

impl PageAlloc {
    /// Asignador vacío para `classes` clases.
    pub fn new(classes: u8) -> Self {
        Self {
            next: vec![1; usize::from(classes)],
        }
    }

    /// Fija el próximo número de la clase `class`.
    pub(crate) fn set_next(&mut self, class: u8, next: u64) {
        self.next[usize::from(class)] = next;
    }

    /// Página nueva de la clase `class`.
    pub fn allocate(&mut self, class: u8) -> PageId {
        let n = &mut self.next[usize::from(class)];
        let pid = PageId::new(class, *n);
        *n += 1;
        pid
    }
}

// ---- nodo: funciones sobre los datos de la página ----

fn get_u16(p: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([p[at], p[at + 1]]))
}

fn get_u32(p: &[u8], at: usize) -> usize {
    u32::from_le_bytes(p[at..at + 4].try_into().expect("4 bytes")) as usize
}

fn put_u16(p: &mut [u8], at: usize, v: usize) {
    p[at..at + 2].copy_from_slice(&(v as u16).to_le_bytes());
}

fn put_u32(p: &mut [u8], at: usize, v: usize) {
    p[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes());
}

fn kind(p: &[u8]) -> u8 {
    p[0]
}

fn count(p: &[u8]) -> usize {
    get_u16(p, 2)
}

fn free_end(p: &[u8]) -> usize {
    get_u32(p, 4)
}

fn heap_used(p: &[u8]) -> usize {
    get_u32(p, 8)
}

fn init(p: &mut [u8], k: u8) {
    p[..NODE_HDR].fill(0);
    p[0] = k;
    let len = p.len();
    put_u32(p, 4, len);
}

fn slot(p: &[u8], i: usize) -> (usize, usize, usize) {
    let at = NODE_HDR + i * SLOT;
    (get_u32(p, at), get_u16(p, at + 4), get_u16(p, at + 6))
}

fn key(p: &[u8], i: usize) -> &[u8] {
    let (off, kl, _) = slot(p, i);
    &p[off..off + kl]
}

fn val(p: &[u8], i: usize) -> &[u8] {
    let (off, kl, vl) = slot(p, i);
    &p[off + kl..off + kl + vl]
}

fn free_total(p: &[u8]) -> usize {
    p.len() - NODE_HDR - count(p) * SLOT - heap_used(p)
}

fn search(p: &[u8], k: &[u8]) -> std::result::Result<usize, usize> {
    let (mut lo, mut hi) = (0, count(p));
    while lo < hi {
        let mid = (lo + hi) / 2;
        match key(p, mid).cmp(k) {
            Ordering::Less => lo = mid + 1,
            Ordering::Greater => hi = mid,
            Ordering::Equal => return Ok(mid),
        }
    }
    Err(lo)
}

/// Hija de un nodo interno que contiene `k`.
fn child_index(p: &[u8], k: &[u8]) -> usize {
    match search(p, k) {
        Ok(i) => i + 1,
        Err(i) => i,
    }
}

fn entries(p: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    (0..count(p))
        .map(|i| (key(p, i).to_vec(), val(p, i).to_vec()))
        .collect()
}

fn rebuild(p: &mut [u8], k: u8, items: &[(Vec<u8>, Vec<u8>)]) {
    init(p, k);
    for (i, (key, val)) in items.iter().enumerate() {
        insert_at(p, i, key, val);
    }
}

fn insert_at(p: &mut [u8], i: usize, k: &[u8], v: &[u8]) {
    let size = k.len() + v.len();
    assert!(free_total(p) >= size + SLOT, "nodo sin sitio");
    let n = count(p);
    if free_end(p) < NODE_HDR + (n + 1) * SLOT + size {
        let items = entries(p);
        rebuild(p, kind(p), &items);
    }
    let off = free_end(p) - size;
    p[off..off + k.len()].copy_from_slice(k);
    p[off + k.len()..off + size].copy_from_slice(v);
    let at = NODE_HDR + i * SLOT;
    p.copy_within(at..NODE_HDR + n * SLOT, at + SLOT);
    put_u32(p, at, off);
    put_u16(p, at + 4, k.len());
    put_u16(p, at + 6, v.len());
    put_u16(p, 2, n + 1);
    put_u32(p, 4, off);
    let used = heap_used(p) + size;
    put_u32(p, 8, used);
}

fn remove_at(p: &mut [u8], i: usize) {
    let n = count(p);
    let (_, kl, vl) = slot(p, i);
    let at = NODE_HDR + i * SLOT;
    p.copy_within(at + SLOT..NODE_HDR + n * SLOT, at);
    put_u16(p, 2, n - 1);
    let used = heap_used(p) - kl - vl;
    put_u32(p, 8, used);
}

/// Inserta o sustituye `k → v` en una hoja. Mismo código en la operación normal y en el
/// redo, para que la recuperación reproduzca la página byte a byte.
fn leaf_put(p: &mut [u8], k: &[u8], v: &[u8]) {
    match search(p, k) {
        Ok(i) => {
            remove_at(p, i);
            insert_at(p, i, k, v);
        }
        Err(i) => insert_at(p, i, k, v),
    }
}

fn leaf_del(p: &mut [u8], k: &[u8]) -> bool {
    match search(p, k) {
        Ok(i) => {
            remove_at(p, i);
            true
        }
        Err(_) => false,
    }
}

/// Aplica un cambio pequeño del log a una página completa (cabecera incluida).
pub(crate) fn redo_apply(buf: &mut [u8], change: &Redo) {
    let start = page::swip_at(page::swip_count(buf));
    let p = &mut buf[start..];
    match change {
        Redo::Put { key, val, .. } => leaf_put(p, key, val),
        Redo::Del { key, .. } => {
            leaf_del(p, key);
        }
        Redo::Image { .. } => unreachable!("las imágenes no se aplican aquí"),
    }
}

fn image<D: Disk>(bm: &BufferManager<D>, f: FrameId) -> Redo {
    Redo::Image {
        pid: bm.page_id(f),
        data: bm.page_image(f),
    }
}

/// Ejecuta `op`; si el pool está lleno de páginas sucias por delante del log, sincroniza
/// el log (para poder desalojarlas) y reintenta una vez. Las operaciones del árbol solo
/// fallan por memoria antes de modificar nada, así que reintentar es seguro.
fn retry<D: Disk, T>(
    store: &mut Store<D>,
    mut op: impl FnMut(&mut Store<D>) -> Result<T>,
) -> Result<T> {
    store.check_alive()?;
    match op(store) {
        Err(TreeError::Buffer(buffer::Error::PoolFull)) => {
            store.sync()?;
            op(store)
        }
        r => r,
    }
}

/// B+tree cuya raíz es una página fija del almacén.
#[derive(Debug, Clone)]
pub struct BTree {
    root: PageId,
    fanout: u16,
    max_key: usize,
    max_entry: usize,
}

impl BTree {
    fn sizes(size: usize, root: PageId) -> Self {
        let fanout = (size / 64).clamp(4, 1024) as u16;
        let leaf_cap = size - HEADER;
        let inner_cap = size - HEADER - usize::from(fanout) * SWIP;
        let max_entry = (leaf_cap - NODE_HDR) / 4 - SLOT;
        let max_key = max_entry.min((inner_cap - NODE_HDR) / 4 - SLOT);
        Self {
            root,
            fanout,
            max_key,
            max_entry,
        }
    }

    /// Crea un árbol vacío con páginas de la clase `class`.
    pub fn create<D: Disk>(store: &mut Store<D>, class: u8) -> Result<Self> {
        retry(store, |store| {
            let lsn = store.next_lsn();
            let root = store.alloc.allocate(class);
            let tree = Self::sizes(store.bm.page_size(class), root);
            let f = store.bm.create(root, 0, lsn)?;
            init(store.bm.payload_mut(f, lsn), LEAF);
            store.bm.make_root(f);
            let img = image(&store.bm, f);
            store.bm.unfix(f);
            store.log(lsn, vec![img])?;
            Ok(tree)
        })
    }

    /// Abre un árbol existente a partir de su raíz.
    pub fn open<D: Disk>(store: &Store<D>, root: PageId) -> Self {
        Self::sizes(store.bm.page_size(root.class()), root)
    }

    /// Página raíz.
    pub fn root(&self) -> PageId {
        self.root
    }

    /// Longitud máxima de una clave.
    pub fn max_key(&self) -> usize {
        self.max_key
    }

    /// Tamaño máximo de clave más valor.
    pub fn max_entry(&self) -> usize {
        self.max_entry
    }

    fn check_size(&self, k: &[u8], v: &[u8]) -> Result<()> {
        if k.len() > self.max_key || k.len() + v.len() > self.max_entry {
            Err(TreeError::TooLarge)
        } else {
            Ok(())
        }
    }

    /// Valor de `k`, si existe.
    pub fn get<D: Disk>(&self, store: &mut Store<D>, k: &[u8]) -> Result<Option<Vec<u8>>> {
        retry(store, |store| {
            let bm = &mut store.bm;
            let leaf = self.find_leaf(bm, k)?;
            let p = bm.payload(leaf);
            let out = search(p, k).ok().map(|i| val(p, i).to_vec());
            bm.unfix(leaf);
            Ok(out)
        })
    }

    /// Baja hasta la hoja que contendría `k` y la devuelve fijada.
    fn find_leaf<D: Disk>(&self, bm: &mut BufferManager<D>, k: &[u8]) -> Result<FrameId> {
        let mut f = bm.fix_root(self.root)?;
        let mut depth = 0;
        while kind(bm.payload(f)) == INNER {
            depth += 1;
            assert!(depth < 64, "árbol con ciclo o demasiado profundo");
            let i = child_index(bm.payload(f), k);
            let c = fix(bm, f, i);
            bm.unfix(f);
            f = c?;
        }
        Ok(f)
    }

    /// Inserta `k → v`, o sustituye el valor si `k` ya existe. Es duradero cuando
    /// [`Store::sync`] devuelve un LSN posterior.
    pub fn insert<D: Disk>(&self, store: &mut Store<D>, k: &[u8], v: &[u8]) -> Result<()> {
        self.check_size(k, v)?;
        retry(store, |store| self.insert_once(store, k, v))
    }

    fn insert_once<D: Disk>(&self, store: &mut Store<D>, k: &[u8], v: &[u8]) -> Result<()> {
        let need = k.len() + v.len() + SLOT;
        let mut f = store.bm.fix_root(self.root)?;
        if !self.has_room(&store.bm, f, need) {
            if let Err(e) = self.split_root(store, f) {
                store.bm.unfix(f);
                return Err(e);
            }
        }
        for depth in 0.. {
            assert!(depth < 64, "árbol con ciclo o demasiado profundo");
            if kind(store.bm.payload(f)) == LEAF {
                let lsn = store.next_lsn();
                leaf_put(store.bm.payload_mut(f, lsn), k, v);
                let pid = store.bm.page_id(f);
                store.bm.unfix(f);
                let change = Redo::Put {
                    pid,
                    key: k.to_vec(),
                    val: v.to_vec(),
                };
                store.log(lsn, vec![change])?;
                return Ok(());
            }
            let mut i = child_index(store.bm.payload(f), k);
            let mut c = match fix(&mut store.bm, f, i) {
                Ok(c) => c,
                Err(e) => {
                    store.bm.unfix(f);
                    return Err(e);
                }
            };
            while !self.has_room(&store.bm, c, need) {
                let sep = match self.split_child(store, f, i, c) {
                    Ok(sep) => sep,
                    Err(e) => {
                        store.bm.unfix(c);
                        store.bm.unfix(f);
                        return Err(e);
                    }
                };
                if k >= sep.as_slice() {
                    store.bm.unfix(c);
                    i += 1;
                    c = match fix(&mut store.bm, f, i) {
                        Ok(c) => c,
                        Err(e) => {
                            store.bm.unfix(f);
                            return Err(e);
                        }
                    };
                }
            }
            store.bm.unfix(f);
            f = c;
        }
        unreachable!()
    }

    /// Borra `k`. Devuelve si existía.
    pub fn delete<D: Disk>(&self, store: &mut Store<D>, k: &[u8]) -> Result<bool> {
        retry(store, |store| {
            let leaf = self.find_leaf(&mut store.bm, k)?;
            if search(store.bm.payload(leaf), k).is_err() {
                store.bm.unfix(leaf);
                return Ok(false);
            }
            let lsn = store.next_lsn();
            leaf_del(store.bm.payload_mut(leaf, lsn), k);
            let pid = store.bm.page_id(leaf);
            store.bm.unfix(leaf);
            store.log(
                lsn,
                vec![Redo::Del {
                    pid,
                    key: k.to_vec(),
                }],
            )?;
            Ok(true)
        })
    }

    /// Hasta `limit` entradas con `lo <= clave < hi` (`hi = None`: sin cota), en orden.
    pub fn scan<D: Disk>(
        &self,
        store: &mut Store<D>,
        lo: &[u8],
        hi: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        retry(store, |store| {
            let mut out = Vec::new();
            if limit == 0 {
                return Ok(out);
            }
            let bm = &mut store.bm;
            let root = bm.fix_root(self.root)?;
            let r = scan_node(bm, root, lo, hi, limit, &mut out, 0);
            bm.unfix(root);
            r.map(|_| out)
        })
    }

    /// Comprueba la estructura del árbol: claves ordenadas y dentro de las cotas de sus
    /// separadores, hojas a la misma profundidad. Devuelve el número de entradas.
    pub fn check<D: Disk>(&self, store: &mut Store<D>) -> Result<usize> {
        retry(store, |store| {
            let bm = &mut store.bm;
            let root = bm.fix_root(self.root)?;
            let mut leaf_depth = None;
            let r = check_node(bm, root, None, None, 0, &mut leaf_depth);
            bm.unfix(root);
            r
        })
    }

    fn has_room<D: Disk>(&self, bm: &BufferManager<D>, f: FrameId, need: usize) -> bool {
        let p = bm.payload(f);
        if kind(p) == LEAF {
            free_total(p) >= need
        } else {
            count(p) + 2 <= usize::from(self.fanout) && free_total(p) >= self.max_key + SLOT
        }
    }

    /// Parte la hija `c` (en la posición `i` de `parent`) y devuelve el separador. Es
    /// una mini-transacción con la imagen de las tres páginas.
    fn split_child<D: Disk>(
        &self,
        store: &mut Store<D>,
        parent: FrameId,
        i: usize,
        c: FrameId,
    ) -> Result<Vec<u8>> {
        let lsn = store.next_lsn();
        let swips = store.bm.swip_count(c) as u16;
        let pid = store.alloc.allocate(self.root.class());
        let bm = &mut store.bm;
        let n = bm.create(pid, swips, lsn)?;
        let k = kind(bm.payload(c));
        let items = entries(bm.payload(c));
        let total: usize = items.iter().map(|(a, b)| a.len() + b.len() + SLOT).sum();
        let mut acc = 0;
        let mut m = items.len();
        for (j, (a, b)) in items.iter().enumerate() {
            acc += a.len() + b.len() + SLOT;
            if acc * 2 >= total {
                m = j + 1;
                break;
            }
        }
        let sep;
        if k == LEAF {
            let m = m.clamp(1, items.len() - 1);
            sep = items[m].0.clone();
            rebuild(bm.payload_mut(c, lsn), LEAF, &items[..m]);
            rebuild(bm.payload_mut(n, lsn), LEAF, &items[m..]);
        } else {
            let m = m.min(items.len() - 1);
            sep = items[m].0.clone();
            rebuild(bm.payload_mut(c, lsn), INNER, &items[..m]);
            rebuild(bm.payload_mut(n, lsn), INNER, &items[m + 1..]);
            for j in 0..items.len() - m {
                bm.move_swip(c, m + 1 + j, n, j, lsn);
            }
        }
        // Hueco en la madre: desplazar sus hijas i+1.. una posición.
        let pn = count(bm.payload(parent));
        for s in (i + 1..=pn).rev() {
            bm.move_swip(parent, s, parent, s + 1, lsn);
        }
        bm.link_child(parent, i + 1, n, lsn);
        insert_at(bm.payload_mut(parent, lsn), i, &sep, &[]);
        let changes = vec![image(bm, c), image(bm, n), image(bm, parent)];
        bm.unfix(n);
        store.log(lsn, changes)?;
        Ok(sep)
    }

    /// La raíz conserva su `PageId`: su contenido pasa a una hija nueva y la raíz se
    /// convierte en un nodo interno con esa única hija (una mini-transacción); después
    /// la hija se parte (otra).
    fn split_root<D: Disk>(&self, store: &mut Store<D>, root: FrameId) -> Result<()> {
        let lsn = store.next_lsn();
        let swips = store.bm.swip_count(root);
        let pid = store.alloc.allocate(self.root.class());
        let bm = &mut store.bm;
        let a = bm.create(pid, swips as u16, lsn)?;
        let data = bm.payload(root).to_vec();
        bm.payload_mut(a, lsn).copy_from_slice(&data);
        for s in 0..swips {
            if bm.child_id(root, s).is_some() {
                bm.move_swip(root, s, a, s, lsn);
            }
        }
        bm.reformat(root, self.fanout, lsn);
        init(bm.payload_mut(root, lsn), INNER);
        bm.link_child(root, 0, a, lsn);
        let changes = vec![image(bm, root), image(bm, a)];
        let r = store
            .log(lsn, changes)
            .map_err(TreeError::from)
            .and_then(|()| self.split_child(store, root, 0, a));
        store.bm.unfix(a);
        r.map(|_| ())
    }
}

fn fix<D: Disk>(bm: &mut BufferManager<D>, f: FrameId, i: usize) -> Result<FrameId> {
    match bm.fix_child(f, i)? {
        Some(c) => Ok(c),
        None => Err(TreeError::Buffer(buffer::Error::Corrupt(bm.page_id(f)))),
    }
}

/// Devuelve `true` cuando ya no hace falta seguir (límite o cota alcanzados).
fn scan_node<D: Disk>(
    bm: &mut BufferManager<D>,
    f: FrameId,
    lo: &[u8],
    hi: Option<&[u8]>,
    limit: usize,
    out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    depth: usize,
) -> Result<bool> {
    assert!(depth < 64, "árbol con ciclo o demasiado profundo");
    let p = bm.payload(f);
    if kind(p) == LEAF {
        let start = search(p, lo).unwrap_or_else(|i| i);
        for i in start..count(p) {
            if hi.is_some_and(|h| key(p, i) >= h) {
                return Ok(true);
            }
            out.push((key(p, i).to_vec(), val(p, i).to_vec()));
            if out.len() >= limit {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    let n = count(p);
    for ci in child_index(p, lo)..=n {
        if ci > 0 && hi.is_some_and(|h| key(bm.payload(f), ci - 1) >= h) {
            return Ok(true);
        }
        let c = fix(bm, f, ci)?;
        let r = scan_node(bm, c, lo, hi, limit, out, depth + 1);
        bm.unfix(c);
        if r? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn check_node<D: Disk>(
    bm: &mut BufferManager<D>,
    f: FrameId,
    lo: Option<Vec<u8>>,
    hi: Option<Vec<u8>>,
    depth: usize,
    leaf_depth: &mut Option<usize>,
) -> Result<usize> {
    assert!(depth < 64, "árbol con ciclo o demasiado profundo");
    let p = bm.payload(f);
    let n = count(p);
    let keys: Vec<Vec<u8>> = (0..n).map(|i| key(p, i).to_vec()).collect();
    assert!(keys.windows(2).all(|w| w[0] < w[1]), "claves desordenadas");
    if let (Some(lo), Some(first)) = (&lo, keys.first()) {
        assert!(first >= lo, "clave por debajo de su cota");
    }
    if let (Some(hi), Some(last)) = (&hi, keys.last()) {
        assert!(last < hi, "clave por encima de su cota");
    }
    assert!(
        free_end(p) >= NODE_HDR + n * SLOT && heap_used(p) <= p.len() - free_end(p),
        "cabecera de nodo incoherente"
    );
    if kind(p) == LEAF {
        assert_eq!(bm.swip_count(f), 0, "hoja con swips");
        match leaf_depth {
            Some(d) => assert_eq!(*d, depth, "hojas a distinta profundidad"),
            None => *leaf_depth = Some(depth),
        }
        return Ok(n);
    }
    assert_eq!(kind(p), INNER, "tipo de nodo desconocido");
    for s in 0..bm.swip_count(f) {
        assert_eq!(bm.child_id(f, s).is_some(), s <= n, "swip {s} incoherente");
    }
    let mut total = 0;
    for ci in 0..=n {
        let clo = if ci == 0 {
            lo.clone()
        } else {
            Some(keys[ci - 1].clone())
        };
        let chi = if ci == n {
            hi.clone()
        } else {
            Some(keys[ci].clone())
        };
        let c = fix(bm, f, ci)?;
        let r = check_node(bm, c, clo, chi, depth + 1, leaf_depth);
        bm.unfix(c);
        total += r?;
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::BufferConfig;
    use kabi_env::Rng;
    use std::collections::BTreeMap;
    use std::io;

    /// Disco en memoria mínimo para las pruebas unitarias.
    #[derive(Debug, Default)]
    struct MemDisk(Vec<u8>);

    impl Disk for MemDisk {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let o = offset as usize;
            buf.copy_from_slice(&self.0[o..o + buf.len()]);
            Ok(())
        }
        fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            let o = offset as usize;
            if self.0.len() < o + data.len() {
                self.0.resize(o + data.len(), 0);
            }
            self.0[o..o + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn set_len(&mut self, len: u64) -> io::Result<()> {
            self.0.resize(len as usize, 0);
            Ok(())
        }
        fn sync(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn setup(budget_pages: usize) -> Store<MemDisk> {
        let cfg = BufferConfig {
            base_page_size: 512,
            classes: 1,
            memory_budget: budget_pages * 512,
            cooling_percent: 20,
        };
        let d = MemDisk::default;
        Store::open(cfg, vec![d()], d(), d(), d(), Rng::new(1)).unwrap()
    }

    #[test]
    fn node_insert_remove_compact() {
        let mut p = vec![0u8; 256];
        init(&mut p, LEAF);
        for i in 0..10u8 {
            insert_at(&mut p, usize::from(i), &[i], &[i; 10]);
        }
        for _ in 0..5 {
            remove_at(&mut p, 0);
        }
        // Obliga a compactar: queda sitio en total pero no contiguo.
        while free_total(&p) >= 30 + SLOT {
            let n = count(&p);
            insert_at(&mut p, n, &[100 + n as u8], &[7; 29]);
        }
        assert_eq!(key(&p, 0), &[5]);
        assert_eq!(val(&p, 0), &[5; 10]);
        assert_eq!(search(&p, &[9]), Ok(4));
    }

    #[test]
    fn many_inserts_with_tiny_pool() {
        let mut store = setup(12);
        let tree = BTree::create(&mut store, 0).unwrap();
        let mut model = BTreeMap::new();
        let mut rng = Rng::new(7);
        for n in 2..5000u32 {
            let k = rng.below(2000).to_be_bytes().to_vec();
            if rng.chance(0.2) {
                assert_eq!(
                    tree.delete(&mut store, &k).unwrap(),
                    model.remove(&k).is_some()
                );
            } else {
                let v = vec![n as u8; rng.below(40) as usize];
                tree.insert(&mut store, &k, &v).unwrap();
                model.insert(k, v);
            }
        }
        assert_eq!(tree.check(&mut store).unwrap(), model.len());
        for (k, v) in &model {
            assert_eq!(tree.get(&mut store, k).unwrap().as_ref(), Some(v));
        }
        let all = tree.scan(&mut store, &[], None, usize::MAX).unwrap();
        assert_eq!(all, model.into_iter().collect::<Vec<_>>());
        assert!(
            store.buffer().stats().evicted > 0,
            "el pool debía desalojar"
        );
    }
}
