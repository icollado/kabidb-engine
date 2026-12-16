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
//! Los borrados también actúan al bajar: una hija con tres cuartos libres se fusiona
//! con una hermana si juntas caben en tres cuartos de página, y una hoja que se queda
//! vacía sale de su madre en el acto. La página sobrante pasa a la lista de libres del
//! almacén. Cuando la raíz se queda con una sola hija, absorbe su contenido y el árbol
//! pierde un nivel (la raíz sigue sin cambiar de `PageId`). Es la política de InnoDB
//! (`btr_compress` al bajar de `MERGE_THRESHOLD`) y de SQL Server; Oracle no fusiona
//! sola y deja la tarea a `COALESCE`, y Db2 fusiona en línea con `MINPCTUSED`.
//!
//! # Valores grandes
//!
//! Cada valor guardado en una hoja lleva un byte de formato. Si la clave y el valor caben
//! en un cuarto de página, el valor va en la hoja; si no, va entero a una cadena de
//! páginas de desbordamiento y en la hoja queda un puntero de 20 bytes (primera página,
//! longitud y CRC-32C del valor), como el formato `DYNAMIC` de InnoDB. La cadena se
//! escribe, se sustituye y se libera en la misma mini-transacción que la entrada que la
//! apunta. Las páginas de la cadena son páginas sueltas del buffer manager. Una cadena
//! se escribe entera en memoria antes de registrarse, así que un valor debe caber en el
//! pool.
//!
//! # Límites de esta versión
//!
//! - Las claves no desbordan: miden como mucho un cuarto de página menos el puntero.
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
use crate::crc::crc32c;
use crate::crypt::KeyId;
use crate::page::{self, HEADER, PageId, SWIP};
use crate::store::Store;
use crate::wal::Redo;
use kabi_env::Disk;
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;

const LEAF: u8 = 1;
const INNER: u8 = 2;
const NODE_HDR: usize = 16;
const SLOT: usize = 8;
/// Primer byte de un valor guardado: el valor sigue en la hoja.
const VAL_INLINE: u8 = 0;
/// Primer byte de un valor guardado: sigue un puntero a la cadena de desbordamiento.
const VAL_OVERFLOW: u8 = 1;
/// Byte de formato más el puntero (primera página u64, longitud u64, CRC u32).
const PTR_LEN: usize = 21;
/// Cabecera de una página de desbordamiento: siguiente página u64 y bytes usados u32.
const OVF_HDR: usize = 12;
/// Valor más largo que admite el árbol (como `LONGBLOB`).
pub const MAX_VALUE: usize = u32::MAX as usize;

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

    /// Próximo número de la clase `class`.
    pub(crate) fn next(&self, class: u8) -> u64 {
        self.next[usize::from(class)]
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

fn node_used(p: &[u8]) -> usize {
    NODE_HDR + count(p) * SLOT + heap_used(p)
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

/// Reescribe el nodo con `items`. Todo lo demás queda a cero: un valor borrado o
/// sustituido no sobrevive en el hueco libre de la página (borrado seguro).
fn rebuild(p: &mut [u8], k: u8, items: &[(Vec<u8>, Vec<u8>)]) {
    p.fill(0);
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
    let (off, kl, vl) = slot(p, i);
    // Borrado seguro: la entrada no queda en el hueco libre.
    p[off..off + kl + vl].fill(0);
    let at = NODE_HDR + i * SLOT;
    p.copy_within(at + SLOT..NODE_HDR + n * SLOT, at);
    p[NODE_HDR + (n - 1) * SLOT..NODE_HDR + n * SLOT].fill(0);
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
        _ => unreachable!("no es un cambio de hoja"),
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
        let max_key = (max_entry - PTR_LEN).min((inner_cap - NODE_HDR) / 4 - SLOT);
        Self {
            root,
            fanout,
            max_key,
            max_entry,
        }
    }

    /// Crea un árbol vacío con páginas de la clase `class`, cifrado con la clave del
    /// sistema. Es lo que usan los árboles del sistema y del catálogo.
    pub fn create<D: Disk>(store: &mut Store<D>, class: u8) -> Result<Self> {
        let key = store.system_key();
        Self::create_with(store, class, key)
    }

    /// Crea un árbol vacío con su propia clave, envuelta con `parent` (la clave de su
    /// esquema, o la del sistema). La clave se crea en la misma mini-transacción que la
    /// raíz y se destruye al liberar el árbol ([`Self::free`]). Sin cifrado es lo mismo
    /// que [`Self::create`].
    pub fn create_keyed<D: Disk>(store: &mut Store<D>, class: u8, parent: KeyId) -> Result<Self> {
        if !store.encrypted() {
            return Self::create(store, class);
        }
        store.atomic(|s| {
            let key = s.create_key(Some(parent))?;
            Self::create_with(s, class, key)
        })
    }

    fn create_with<D: Disk>(store: &mut Store<D>, class: u8, key: KeyId) -> Result<Self> {
        retry(store, |store| {
            let lsn = store.next_lsn();
            let root = store.allocate(class);
            let tree = Self::sizes(store.bm.page_size(class), root);
            let f = match store.bm.create(root, 0, lsn, key) {
                Ok(f) => f,
                Err(e) => {
                    store.unallocate(root);
                    return Err(e.into());
                }
            };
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

    /// Clave con la que se cifra el árbol (la de su raíz).
    pub fn key<D: Disk>(&self, store: &mut Store<D>) -> Result<KeyId> {
        retry(store, |store| {
            let f = store.bm.fix_root(self.root)?;
            let key = store.bm.page_key(f);
            store.bm.unfix(f);
            Ok(key)
        })
    }

    /// Longitud máxima de una clave.
    pub fn max_key(&self) -> usize {
        self.max_key
    }

    /// Tamaño máximo de clave más valor que se guarda en la hoja sin desbordar.
    pub fn max_inline(&self) -> usize {
        self.max_entry - 1
    }

    fn check_size(&self, k: &[u8], v: &[u8]) -> Result<()> {
        if k.len() > self.max_key || v.len() > MAX_VALUE {
            Err(TreeError::TooLarge)
        } else {
            Ok(())
        }
    }

    /// Forma guardada de `v` si cabe en la hoja.
    fn inline(&self, k: &[u8], v: &[u8]) -> Option<Vec<u8>> {
        (1 + k.len() + v.len() <= self.max_entry).then(|| {
            let mut out = Vec::with_capacity(1 + v.len());
            out.push(VAL_INLINE);
            out.extend_from_slice(v);
            out
        })
    }

    fn corrupt(&self) -> TreeError {
        TreeError::Buffer(buffer::Error::Corrupt(self.root))
    }

    /// Valor de una forma guardada, leyendo la cadena de desbordamiento si hace falta.
    fn resolve<D: Disk>(&self, store: &mut Store<D>, stored: &[u8]) -> Result<Vec<u8>> {
        match stored.first() {
            Some(&VAL_INLINE) => Ok(stored[1..].to_vec()),
            Some(&VAL_OVERFLOW) => self.read_chain(store, stored, true).map(|(v, _)| v),
            _ => Err(self.corrupt()),
        }
    }

    /// Recorre una cadena de desbordamiento: su valor (si `data`) y sus páginas.
    fn read_chain<D: Disk>(
        &self,
        store: &mut Store<D>,
        ptr: &[u8],
        data: bool,
    ) -> Result<(Vec<u8>, Vec<PageId>)> {
        if ptr.len() != PTR_LEN || ptr[0] != VAL_OVERFLOW {
            return Err(self.corrupt());
        }
        let first = page::get_u64(ptr, 1);
        let len = page::get_u64(ptr, 9);
        let crc = u32::from_le_bytes(ptr[17..21].try_into().expect("4"));
        let cap = (store.bm.page_size(self.root.class()) - HEADER - OVF_HDR) as u64;
        let max_pages = len.div_ceil(cap).max(1) as usize;
        let mut out = Vec::new();
        let mut pids = Vec::new();
        let mut next = first;
        while next != 0 {
            let pid = PageId::from_raw(next)
                .filter(|p| p.class() == self.root.class() && pids.len() < max_pages)
                .ok_or_else(|| self.corrupt())?;
            let f = store.bm.fix_detached(pid)?;
            let p = store.bm.payload(f);
            next = page::get_u64(p, 0);
            let used = get_u32(p, 8);
            let ok = OVF_HDR + used <= p.len();
            if ok && data {
                out.extend_from_slice(&p[OVF_HDR..OVF_HDR + used]);
            }
            store.bm.unfix(f);
            if !ok {
                return Err(TreeError::Buffer(buffer::Error::Corrupt(pid)));
            }
            pids.push(pid);
        }
        if data && (out.len() as u64 != len || crc32c(&out) != crc) {
            return Err(self.corrupt());
        }
        Ok((out, pids))
    }

    /// Escribe `v` en una cadena nueva de páginas sueltas y devuelve el puntero. Las
    /// imágenes van al log con el LSN actual; debe llamarse dentro de un grupo atómico
    /// junto con la entrada que apunta a la cadena.
    fn write_chain<D: Disk>(&self, store: &mut Store<D>, v: &[u8]) -> Result<Vec<u8>> {
        let key = self.key(store)?;
        let class = self.root.class();
        let cap = store.bm.page_size(class) - HEADER - OVF_HDR;
        let chunks: Vec<&[u8]> = v.chunks(cap).collect();
        let lsn = store.next_lsn();
        let pids: Vec<PageId> = chunks.iter().map(|_| store.allocate(class)).collect();
        let mut changes = Vec::with_capacity(pids.len());
        for (j, chunk) in chunks.iter().enumerate() {
            let mut created = store.bm.create_detached(pids[j], lsn, key);
            if matches!(created, Err(buffer::Error::PoolFull)) {
                // Hacer duradero el log permite desalojar las páginas sucias ajenas al
                // grupo; las del grupo siguen en memoria hasta que termine.
                created = store
                    .sync()
                    .and_then(|_| store.bm.create_detached(pids[j], lsn, key));
            }
            let f = match created {
                Ok(f) => f,
                Err(e) => {
                    // Páginas ya reservadas y creadas sin registrar: no se puede deshacer.
                    store.poison();
                    return Err(e.into());
                }
            };
            let next = pids.get(j + 1).map_or(0, |p| p.raw());
            let p = store.bm.payload_mut(f, lsn);
            page::put_u64(p, 0, next);
            put_u32(p, 8, chunk.len());
            p[OVF_HDR..OVF_HDR + chunk.len()].copy_from_slice(chunk);
            changes.push(image(&store.bm, f));
            store.bm.unfix(f);
        }
        if let Err(e) = store.log(lsn, changes) {
            store.poison();
            return Err(e.into());
        }
        let mut ptr = Vec::with_capacity(PTR_LEN);
        ptr.push(VAL_OVERFLOW);
        ptr.extend_from_slice(&pids[0].raw().to_le_bytes());
        ptr.extend_from_slice(&(v.len() as u64).to_le_bytes());
        ptr.extend_from_slice(&crc32c(v).to_le_bytes());
        Ok(ptr)
    }

    /// Forma guardada del valor de `k`.
    fn get_stored<D: Disk>(&self, store: &mut Store<D>, k: &[u8]) -> Result<Option<Vec<u8>>> {
        let bm = &mut store.bm;
        let leaf = self.find_leaf(bm, k)?;
        let p = bm.payload(leaf);
        let out = search(p, k).ok().map(|i| val(p, i).to_vec());
        bm.unfix(leaf);
        Ok(out)
    }

    /// Valor de `k`, si existe.
    pub fn get<D: Disk>(&self, store: &mut Store<D>, k: &[u8]) -> Result<Option<Vec<u8>>> {
        retry(store, |store| match self.get_stored(store, k)? {
            Some(stored) => self.resolve(store, &stored).map(Some),
            None => Ok(None),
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
        if let Some(stored) = self.inline(k, v) {
            let Some(old) = retry(store, |s| self.insert_once(s, k, &stored, None))? else {
                return Ok(());
            };
            // Sustituye un valor desbordado: su cadena se libera en la misma operación.
            let (_, pids) = retry(store, |s| self.read_chain(s, &old, false))?;
            return store.atomic(|s| {
                if retry(s, |s| self.insert_once(s, k, &stored, Some(&old)))?.is_some() {
                    return Err(self.corrupt());
                }
                free_pages(s, pids)
            });
        }
        let old =
            retry(store, |s| self.get_stored(s, k))?.filter(|o| o.first() == Some(&VAL_OVERFLOW));
        let pids = match &old {
            Some(o) => retry(store, |s| self.read_chain(s, o, false))?.1,
            None => Vec::new(),
        };
        store.atomic(|s| {
            let ptr = self.write_chain(s, v)?;
            if retry(s, |s| self.insert_once(s, k, &ptr, old.as_deref()))?.is_some() {
                return Err(self.corrupt());
            }
            free_pages(s, pids)
        })
    }

    /// Inserta la forma guardada `v`. Si `k` tiene un valor desbordado distinto de
    /// `allow`, no lo toca y lo devuelve: liberar su cadena exige leerla antes.
    fn insert_once<D: Disk>(
        &self,
        store: &mut Store<D>,
        k: &[u8],
        v: &[u8],
        allow: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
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
                let p = store.bm.payload(f);
                if let Ok(i) = search(p, k) {
                    let cur = val(p, i);
                    if cur.first() == Some(&VAL_OVERFLOW) && allow != Some(cur) {
                        let cur = cur.to_vec();
                        store.bm.unfix(f);
                        return Ok(Some(cur));
                    }
                }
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
                return Ok(None);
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
        match retry(store, |s| self.delete_once(s, k, None))? {
            Removed::Missing => Ok(false),
            Removed::Done => Ok(true),
            Removed::Overflow(ptr) => {
                let (_, pids) = retry(store, |s| self.read_chain(s, &ptr, false))?;
                store.atomic(
                    |s| match retry(s, |s| self.delete_once(s, k, Some(&ptr)))? {
                        Removed::Done => free_pages(s, pids).map(|()| true),
                        _ => Err(self.corrupt()),
                    },
                )
            }
        }
    }

    /// Borra `k` fusionando por el camino (ver la documentación del módulo). Si el valor
    /// está desbordado y no es `allow`, no lo borra y devuelve el puntero.
    fn delete_once<D: Disk>(
        &self,
        store: &mut Store<D>,
        k: &[u8],
        allow: Option<&[u8]>,
    ) -> Result<Removed> {
        let mut f = store.bm.fix_root(self.root)?;
        for depth in 0.. {
            assert!(depth < 64, "árbol con ciclo o demasiado profundo");
            if kind(store.bm.payload(f)) == LEAF {
                let r = self.leaf_delete(store, f, k, allow);
                store.bm.unfix(f);
                return r;
            }
            let n = count(store.bm.payload(f));
            if n == 0 && store.bm.page_id(f) == self.root {
                if let Err(e) = self.collapse_root(store, f) {
                    store.bm.unfix(f);
                    return Err(e);
                }
                continue;
            }
            let mut i = child_index(store.bm.payload(f), k);
            let mut c = match fix(&mut store.bm, f, i) {
                Ok(c) => c,
                Err(e) => {
                    store.bm.unfix(f);
                    return Err(e);
                }
            };
            if n >= 1 && self.underfull(&store.bm, c) {
                let s = if i < n { i + 1 } else { i - 1 };
                let sib = match fix(&mut store.bm, f, s) {
                    Ok(sib) => sib,
                    Err(e) => {
                        store.bm.unfix(c);
                        store.bm.unfix(f);
                        return Err(e);
                    }
                };
                let (l, a, b) = if s > i { (i, c, sib) } else { (s, sib, c) };
                if self.can_merge(&store.bm, f, l, a, b) {
                    let r = self.merge(store, f, l, a, b);
                    if let Err(e) = r {
                        store.bm.unfix(a);
                        store.bm.unfix(f);
                        return Err(e);
                    }
                    c = a;
                    i = l;
                } else {
                    store.bm.unfix(sib);
                }
            }
            if kind(store.bm.payload(c)) == LEAF {
                let r = self.leaf_delete(store, c, k, allow);
                let empty = count(store.bm.payload(c)) == 0;
                if matches!(r, Ok(Removed::Done)) && empty && count(store.bm.payload(f)) >= 1 {
                    let r2 = self.remove_child(store, f, i, c);
                    store.bm.unfix(f);
                    return r2.and(r);
                }
                store.bm.unfix(c);
                store.bm.unfix(f);
                return r;
            }
            store.bm.unfix(f);
            f = c;
        }
        unreachable!()
    }

    fn leaf_delete<D: Disk>(
        &self,
        store: &mut Store<D>,
        leaf: FrameId,
        k: &[u8],
        allow: Option<&[u8]>,
    ) -> Result<Removed> {
        let p = store.bm.payload(leaf);
        let Ok(i) = search(p, k) else {
            return Ok(Removed::Missing);
        };
        let cur = val(p, i);
        if cur.first() == Some(&VAL_OVERFLOW) && allow != Some(cur) {
            return Ok(Removed::Overflow(cur.to_vec()));
        }
        let lsn = store.next_lsn();
        leaf_del(store.bm.payload_mut(leaf, lsn), k);
        let pid = store.bm.page_id(leaf);
        store.log(
            lsn,
            vec![Redo::Del {
                pid,
                key: k.to_vec(),
            }],
        )?;
        Ok(Removed::Done)
    }

    /// Una hija está infrautilizada cuando ocupa como mucho un cuarto de su página.
    fn underfull<D: Disk>(&self, bm: &BufferManager<D>, f: FrameId) -> bool {
        let p = bm.payload(f);
        node_used(p) * 4 <= p.len()
    }

    /// Las hijas `a` (posición `l`) y `b` (posición `l + 1`) de `f` caben juntas en tres
    /// cuartos de página, con sitio para seguir insertando sin partir enseguida.
    fn can_merge<D: Disk>(
        &self,
        bm: &BufferManager<D>,
        f: FrameId,
        l: usize,
        a: FrameId,
        b: FrameId,
    ) -> bool {
        let (pa, pb) = (bm.payload(a), bm.payload(b));
        let mut bytes = node_used(pa) + node_used(pb) - NODE_HDR;
        if kind(pa) == LEAF {
            return bytes * 4 <= pa.len() * 3;
        }
        bytes += key(bm.payload(f), l).len() + SLOT;
        let n = count(pa) + count(pb) + 1;
        n + 2 <= usize::from(self.fanout)
            && bytes + self.max_key + SLOT <= pa.len()
            && bytes * 4 <= pa.len() * 3
    }

    /// Fusiona la hija `b` (posición `l + 1` de `f`) en `a` (posición `l`) y libera `b`.
    /// `a` sigue fijada; `b` deja de existir. Una mini-transacción.
    fn merge<D: Disk>(
        &self,
        store: &mut Store<D>,
        f: FrameId,
        l: usize,
        a: FrameId,
        b: FrameId,
    ) -> Result<()> {
        let lsn = store.next_lsn();
        let bm = &mut store.bm;
        let na = count(bm.payload(a));
        let mut items = entries(bm.payload(a));
        if kind(bm.payload(a)) == LEAF {
            items.extend(entries(bm.payload(b)));
            rebuild(bm.payload_mut(a, lsn), LEAF, &items);
        } else {
            let nb = count(bm.payload(b));
            items.push((key(bm.payload(f), l).to_vec(), Vec::new()));
            items.extend(entries(bm.payload(b)));
            rebuild(bm.payload_mut(a, lsn), INNER, &items);
            for j in 0..=nb {
                bm.move_swip(b, j, a, na + 1 + j, lsn);
            }
        }
        let freed = bm.page_id(b);
        bm.unfix(b);
        self.drop_child(bm, f, l + 1, l, lsn);
        let changes = vec![image(bm, a), image(bm, f), store.release_page(freed)];
        store.log(lsn, changes)?;
        Ok(())
    }

    /// Saca de `f` la hoja vacía `c` (posición `i`) y la libera. Consume `c`.
    fn remove_child<D: Disk>(
        &self,
        store: &mut Store<D>,
        f: FrameId,
        i: usize,
        c: FrameId,
    ) -> Result<()> {
        let lsn = store.next_lsn();
        let bm = &mut store.bm;
        let freed = bm.page_id(c);
        bm.unfix(c);
        self.drop_child(bm, f, i, i.saturating_sub(1), lsn);
        let changes = vec![image(bm, f), store.release_page(freed)];
        store.log(lsn, changes)?;
        Ok(())
    }

    /// Vacía el *swip* `slot` de `f` (su hija, sin fijar, se descarta), quita el
    /// separador `sep` y desplaza las hijas siguientes una posición.
    fn drop_child<D: Disk>(
        &self,
        bm: &mut BufferManager<D>,
        f: FrameId,
        slot: usize,
        sep: usize,
        lsn: page::Lsn,
    ) {
        let n = count(bm.payload(f));
        bm.clear_child(f, slot, lsn);
        remove_at(bm.payload_mut(f, lsn), sep);
        for s in slot + 1..=n {
            bm.move_swip(f, s, f, s - 1, lsn);
        }
    }

    /// La raíz, interna y con una sola hija, absorbe el contenido de esa hija, que se
    /// libera: el árbol pierde un nivel. Una mini-transacción.
    fn collapse_root<D: Disk>(&self, store: &mut Store<D>, root: FrameId) -> Result<()> {
        let a = fix(&mut store.bm, root, 0)?;
        let lsn = store.next_lsn();
        let freed = store.bm.page_id(a);
        store.bm.absorb_child(root, a, lsn);
        let changes = vec![image(&store.bm, root), store.release_page(freed)];
        store.log(lsn, changes)?;
        Ok(())
    }

    /// Todas las páginas del árbol: nodos y cadenas de desbordamiento.
    pub fn pages<D: Disk>(&self, store: &mut Store<D>) -> Result<Vec<PageId>> {
        retry(store, |store| {
            let mut nodes = Vec::new();
            let mut ptrs = Vec::new();
            let root = store.bm.fix_root(self.root)?;
            let r = collect_node(&mut store.bm, root, &mut nodes, &mut ptrs, 0);
            store.bm.unfix(root);
            r?;
            for ptr in ptrs {
                nodes.extend(self.read_chain(store, &ptr, false)?.1);
            }
            Ok(nodes)
        })
    }

    /// Libera todas las páginas del árbol y destruye su clave, si es propia, en una
    /// mini-transacción (o dentro del grupo atómico abierto). El árbol deja de existir.
    pub fn free<D: Disk>(self, store: &mut Store<D>) -> Result<()> {
        let key = self.key(store)?;
        let pids = self.pages(store)?;
        store.atomic(|s| {
            free_pages(s, pids)?;
            s.destroy_key(key)?;
            Ok(())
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
            r?;
            for (_, v) in &mut out {
                *v = self.resolve(store, v)?;
            }
            Ok(out)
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
        let pid = store.allocate(self.root.class());
        let key = store.bm.page_key(parent);
        let n = match store.bm.create(pid, swips, lsn, key) {
            Ok(n) => n,
            Err(e) => {
                store.unallocate(pid);
                return Err(e.into());
            }
        };
        let bm = &mut store.bm;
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
        let pid = store.allocate(self.root.class());
        let key = store.bm.page_key(root);
        let a = match store.bm.create(pid, swips as u16, lsn, key) {
            Ok(a) => a,
            Err(e) => {
                store.unallocate(pid);
                return Err(e.into());
            }
        };
        let bm = &mut store.bm;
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

/// Resultado de un intento de borrado.
enum Removed {
    Missing,
    Done,
    /// El valor está desbordado: hay que leer su cadena antes de borrarlo.
    Overflow(Vec<u8>),
}

/// Libera páginas que ya no tienen referencias: descarta sus marcos y registra un
/// `Free` por página con el LSN actual.
fn free_pages<D: Disk>(store: &mut Store<D>, pids: Vec<PageId>) -> Result<()> {
    if pids.is_empty() {
        return Ok(());
    }
    let lsn = store.next_lsn();
    let set: BTreeSet<PageId> = pids.into_iter().collect();
    store.bm.discard_pages(&set);
    let changes = set.iter().map(|&p| store.release_page(p)).collect();
    store.log(lsn, changes)?;
    Ok(())
}

fn collect_node<D: Disk>(
    bm: &mut BufferManager<D>,
    f: FrameId,
    nodes: &mut Vec<PageId>,
    ptrs: &mut Vec<Vec<u8>>,
    depth: usize,
) -> Result<()> {
    assert!(depth < 64, "árbol con ciclo o demasiado profundo");
    nodes.push(bm.page_id(f));
    let p = bm.payload(f);
    let n = count(p);
    if kind(p) == LEAF {
        for i in 0..n {
            if val(p, i).first() == Some(&VAL_OVERFLOW) {
                ptrs.push(val(p, i).to_vec());
            }
        }
        return Ok(());
    }
    for ci in 0..=n {
        let c = fix(bm, f, ci)?;
        let r = collect_node(bm, c, nodes, ptrs, depth + 1);
        bm.unfix(c);
        r?;
    }
    Ok(())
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
        let enc = crate::Encryption::On {
            master: std::sync::Arc::new(crate::LocalMasterKey::new("pruebas", [7; 32])),
            entropy: crate::Entropy::seeded(Rng::new(2)),
        };
        Store::open(cfg, vec![d()], d(), d(), d(), Rng::new(1), enc).unwrap()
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

    fn occurrences(hay: &[u8], needle: &[u8]) -> usize {
        hay.windows(needle.len()).filter(|w| *w == needle).count()
    }

    #[test]
    fn removed_and_replaced_entries_leave_no_trace_in_the_node() {
        let mut p = vec![0u8; 512];
        init(&mut p, LEAF);
        for i in 0..6u8 {
            leaf_put(&mut p, &[i], format!("SECRETO-{i}").as_bytes());
        }
        assert!(leaf_del(&mut p, &[2]));
        leaf_put(&mut p, &[3], b"nuevo");
        assert_eq!(
            occurrences(&p, b"SECRETO-2"),
            0,
            "borrado en el hueco libre"
        );
        assert_eq!(
            occurrences(&p, b"SECRETO-3"),
            0,
            "sustituido en el hueco libre"
        );
        assert_eq!(occurrences(&p, b"SECRETO-4"), 1);
        // Tras los slots vivos no queda ninguno viejo.
        let live = NODE_HDR + count(&p) * SLOT;
        assert!(p[live..live + 2 * SLOT].iter().all(|&b| b == 0));
    }

    #[test]
    fn splits_do_not_leave_copies_behind() {
        let cfg = BufferConfig {
            base_page_size: 512,
            classes: 1,
            memory_budget: 64 * 512,
            cooling_percent: 20,
        };
        let d = MemDisk::default;
        let mut store = Store::open(
            cfg,
            vec![d()],
            d(),
            d(),
            d(),
            Rng::new(1),
            crate::Encryption::Off,
        )
        .unwrap();
        let tree = BTree::create(&mut store, 0).unwrap();
        for i in 0..200u32 {
            let v = format!("TESTIGO-{i:05}-");
            tree.insert(&mut store, &i.to_be_bytes(), v.as_bytes())
                .unwrap();
        }
        for i in (0..200u32).step_by(3) {
            tree.delete(&mut store, &i.to_be_bytes()).unwrap();
        }
        store.sync().unwrap();
        store.checkpoint().unwrap();
        let (data, ..) = store.into_disks();
        for i in 0..200u32 {
            let want = usize::from(i % 3 != 0);
            let v = format!("TESTIGO-{i:05}-");
            assert_eq!(occurrences(&data[0].0, v.as_bytes()), want, "valor {i}");
        }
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
