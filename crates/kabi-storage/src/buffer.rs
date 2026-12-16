//! Buffer manager al estilo LeanStore, con páginas de tamaño variable como Umbra.
//!
//! # Idea
//!
//! Los gestores clásicos traducen cada acceso `PageId → marco` en una tabla hash
//! compartida. Aquí no hay tabla: las páginas forman un árbol y cada página guarda las
//! referencias a sus hijas (*swips*). Cuando una hija está en memoria, su *swip* se
//! **swizzlea**: deja de contener el `PageId` y pasa a contener el índice del marco, con
//! el bit 63 encendido. Bajar por el árbol en caliente cuesta lo mismo que seguir un
//! puntero.
//!
//! # Desalojo
//!
//! 1. Se elige una página al azar. Si tiene hijas en memoria, se baja a una de ellas,
//!    porque una página solo se puede enfriar cuando todas sus hijas están frías.
//! 2. Se **enfría**: su *swip* en la madre vuelve a contener el `PageId` y la página pasa
//!    a la cola FIFO de enfriamiento, sin salir de memoria.
//! 3. Si alguien vuelve a necesitarla mientras se enfría, se recupera de la cola sin
//!    leer disco.
//! 4. Al llegar al frente de la cola, se escribe si está sucia y se libera su marco.
//!
//! # Modelo de ejecución
//!
//! Un `BufferManager` pertenece a un solo núcleo (diseño *thread-per-core*), así que no
//! hay latches. Los marcos se fijan con [`BufferManager::fix_child`] y se sueltan con
//! [`BufferManager::unfix`]; un marco fijado nunca se enfría.
//!
//! # Durabilidad
//!
//! El log (en el motor completo, el de Raft) es el WAL. Regla WAL: una página con LSN
//! `L` solo se escribe en disco cuando el log es duradero hasta `L`
//! ([`BufferManager::set_durable_lsn`]). Una escritura sin `sync` basta para desalojar;
//! [`BufferManager::checkpoint`] escribe las páginas sucias permitidas y sincroniza. Una
//! página rota por una caída se detecta por su CRC ([`Error::Corrupt`]) y se repara
//! desde otra réplica o desde el log, fuera de este módulo.
//!
//! # Cifrado
//!
//! Con [`BufferManager::with_crypto`], cada página se cifra al escribirla y se descifra
//! y autentica al leerla ([`crate::page`]); en memoria está en claro, como en los cuatro
//! grandes motores. Una página con el CRC bien y la autenticación mal es
//! [`Error::Tampered`]: no se repara, se informa.
//!
//! # Límites del prototipo
//!
//! - E/S síncrona; io_uring y escrituras en segundo plano vendrán con `kabi-runtime`.
//! - La asignación de páginas (qué números están libres) la lleva quien llama.
//! - Los marcos se piden al asignador de memoria; Umbra reserva memoria virtual por clase.

use crate::crypt::{Crypto, KeyError, KeyId, Tamper};
use crate::page::{self, HOT, Invalid, Lsn, PageId};
use kabi_env::{Disk, Rng};
use std::collections::{BTreeMap, VecDeque};
use std::{fmt, io};

/// Configuración del buffer manager.
#[derive(Debug, Clone)]
pub struct BufferConfig {
    /// Tamaño de las páginas de clase 0. Potencia de dos, al menos 128 bytes.
    pub base_page_size: usize,
    /// Número de clases de tamaño; habrá un disco por clase.
    pub classes: u8,
    /// Memoria máxima para marcos, en bytes.
    pub memory_budget: usize,
    /// Porcentaje del presupuesto que se intenta mantener en la cola de enfriamiento.
    pub cooling_percent: u8,
}

/// Índice de un marco en memoria. Solo es válido mientras el marco está fijado.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct FrameId(u32);

/// Errores del buffer manager.
#[derive(Debug)]
pub enum Error {
    /// Fallo de E/S. Si fue al escribir o sincronizar, el gestor queda envenenado.
    Io(io::Error),
    /// La página está en disco pero rota o es de otra posición.
    Corrupt(PageId),
    /// La página nunca llegó a disco.
    Missing(PageId),
    /// No hay memoria: todo está fijado o sucio por encima del LSN duradero.
    PoolFull,
    /// Un `write` o `sync` falló antes; hay que reiniciar y recuperar, no reintentar.
    Poisoned,
    /// Datos autenticados que no cuadran: manipulación o clave incorrecta. Es un
    /// incidente de seguridad y no se repara solo.
    Tampered(Tamper),
    /// Problema con las claves al abrir.
    Key(KeyError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "error de E/S: {e}"),
            Error::Corrupt(p) => write!(f, "página {p:?} corrupta"),
            Error::Missing(p) => write!(f, "página {p:?} ausente en disco"),
            Error::PoolFull => write!(f, "buffer pool lleno"),
            Error::Poisoned => write!(f, "buffer manager envenenado por un fallo de E/S"),
            Error::Tampered(t) => write!(f, "datos manipulados o clave incorrecta: {t}"),
            Error::Key(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

/// Resultado del buffer manager.
pub type Result<T> = std::result::Result<T, Error>;

/// Contadores de actividad.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stats {
    /// Páginas leídas de disco.
    pub loads: u64,
    /// Páginas escritas en disco.
    pub writes: u64,
    /// Páginas enviadas a la cola de enfriamiento.
    pub cooled: u64,
    /// Páginas recuperadas de la cola de enfriamiento sin leer disco.
    pub reheated: u64,
    /// Marcos liberados.
    pub evicted: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Hot,
    Cooling,
}

#[derive(Debug)]
struct Frame {
    buf: Box<[u8]>,
    pid: PageId,
    fixes: u32,
    dirty: bool,
    state: State,
    /// Madre y posición del *swip* que apunta aquí, mientras está caliente.
    parent: Option<(FrameId, usize)>,
    /// Hijas cuyo *swip* en esta página está swizzleado.
    hot_children: u32,
    root: bool,
    /// Página suelta, sin madre ni raíz (desbordamiento): mientras nadie la fija está
    /// en la etapa de enfriamiento.
    detached: bool,
    /// Generación de la entrada vigente en la cola de enfriamiento.
    generation: u64,
}

/// Buffer manager de un núcleo. Ver la documentación del módulo.
#[derive(Debug)]
pub struct BufferManager<D> {
    cfg: BufferConfig,
    disks: Vec<D>,
    doublewrite: Option<D>,
    crypto: Option<Crypto>,
    rng: Rng,
    frames: Vec<Option<Frame>>,
    free: Vec<u32>,
    used: usize,
    roots: BTreeMap<PageId, FrameId>,
    /// Páginas sueltas fijadas.
    detached: BTreeMap<PageId, FrameId>,
    cooling: BTreeMap<PageId, FrameId>,
    cooling_queue: VecDeque<(FrameId, u64)>,
    cooling_bytes: usize,
    next_generation: u64,
    durable_lsn: Lsn,
    poisoned: bool,
    stats: Stats,
}

impl<D: Disk> BufferManager<D> {
    /// Crea un buffer manager vacío con un disco por clase de tamaño.
    pub fn new(cfg: BufferConfig, disks: Vec<D>, rng: Rng) -> Self {
        assert!(
            cfg.base_page_size >= 128 && cfg.base_page_size.is_power_of_two(),
            "tamaño de página base inválido"
        );
        assert!((1..=page::MAX_CLASSES).contains(&cfg.classes));
        assert_eq!(disks.len(), usize::from(cfg.classes), "un disco por clase");
        assert!(cfg.cooling_percent < 100);
        Self {
            cfg,
            disks,
            doublewrite: None,
            crypto: None,
            rng,
            frames: Vec::new(),
            free: Vec::new(),
            used: 0,
            roots: BTreeMap::new(),
            detached: BTreeMap::new(),
            cooling: BTreeMap::new(),
            cooling_queue: VecDeque::new(),
            cooling_bytes: 0,
            next_generation: 0,
            durable_lsn: 0,
            poisoned: false,
            stats: Stats::default(),
        }
    }

    /// Tamaño de las páginas de la clase `class`.
    pub fn page_size(&self, class: u8) -> usize {
        self.cfg.base_page_size << class
    }

    /// Bytes de memoria ocupados por marcos.
    pub fn memory_used(&self) -> usize {
        self.used
    }

    /// Contadores de actividad.
    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// Activa el doublewrite (como InnoDB): antes de sobrescribir páginas en su sitio,
    /// se escriben y sincronizan en `disk`; tras una caída, una página rota se restaura
    /// desde allí. El formato es una secuencia de `longitud u32 LE | página tal como va
    /// a disco` (cifrada si el gestor cifra).
    pub fn with_doublewrite(mut self, disk: D) -> Self {
        self.doublewrite = Some(disk);
        self
    }

    /// Cifra las páginas al escribirlas y las descifra al leerlas.
    pub fn with_crypto(mut self, crypto: Crypto) -> Self {
        self.crypto = Some(crypto);
        self
    }

    /// Devuelve los discos de datos, por ejemplo para simular una caída.
    pub fn into_disks(self) -> Vec<D> {
        self.disks
    }

    /// Devuelve los discos de datos y el de doublewrite.
    pub fn into_parts(self) -> (Vec<D>, Option<D>) {
        (self.disks, self.doublewrite)
    }

    /// Disco de doublewrite, si lo hay.
    pub fn doublewrite_mut(&mut self) -> Option<&mut D> {
        self.doublewrite.as_mut()
    }

    /// Disco de la clase `class`.
    pub fn disk_mut(&mut self, class: u8) -> &mut D {
        &mut self.disks[usize::from(class)]
    }

    /// Informa de que el log es duradero hasta `lsn`. Nunca retrocede.
    pub fn set_durable_lsn(&mut self, lsn: Lsn) {
        assert!(
            lsn >= self.durable_lsn,
            "el LSN duradero no puede retroceder"
        );
        self.durable_lsn = lsn;
    }

    /// Crea en memoria la página `pid`, vacía, sucia y fijada, sin leer disco, cifrada
    /// con la clave `key` ([`crate::crypt::NO_KEY`] sin cifrado). Sirve para páginas
    /// nuevas y para rehacer una página corrupta. La página debe enlazarse con
    /// [`Self::link_child`] o declararse raíz con [`Self::make_root`] antes de soltarla.
    pub fn create(&mut self, pid: PageId, swips: u16, lsn: Lsn, key: KeyId) -> Result<FrameId> {
        self.check_alive()?;
        assert!(pid.class() < self.cfg.classes, "clase sin disco");
        assert!(
            !self.roots.contains_key(&pid)
                && !self.cooling.contains_key(&pid)
                && !self.detached.contains_key(&pid),
            "{pid:?} ya está en memoria"
        );
        let size = self.page_size(pid.class());
        self.ensure_space(size)?;
        let mut buf = vec![0; size].into_boxed_slice();
        page::format(&mut buf, pid, swips, lsn, key);
        Ok(self.install(Frame {
            buf,
            pid,
            fixes: 1,
            dirty: true,
            state: State::Hot,
            parent: None,
            hot_children: 0,
            root: false,
            detached: false,
            generation: 0,
        }))
    }

    /// Declara raíz una página creada con [`Self::create`]. Las raíces no se desalojan.
    pub fn make_root(&mut self, f: FrameId) {
        let frame = self.frame_mut(f);
        assert!(
            frame.parent.is_none() && !frame.root,
            "la página ya tiene madre"
        );
        frame.root = true;
        let pid = frame.pid;
        self.roots.insert(pid, f);
    }

    /// Fija la raíz `pid`, leyéndola de disco si hace falta.
    pub fn fix_root(&mut self, pid: PageId) -> Result<FrameId> {
        self.check_alive()?;
        if let Some(&f) = self.roots.get(&pid) {
            self.frame_mut(f).fixes += 1;
            return Ok(f);
        }
        assert!(!self.cooling.contains_key(&pid), "{pid:?} no es una raíz");
        let f = self.load(pid, None)?;
        self.frame_mut(f).root = true;
        self.roots.insert(pid, f);
        Ok(f)
    }

    /// Fija la hija del *swip* `slot` de `parent`, que debe estar fijada. `None` si el
    /// *swip* está vacío.
    pub fn fix_child(&mut self, parent: FrameId, slot: usize) -> Result<Option<FrameId>> {
        self.check_alive()?;
        assert!(self.frame(parent).fixes > 0, "la madre debe estar fijada");
        let raw = self.swip(parent, slot);
        if raw == 0 {
            return Ok(None);
        }
        if raw & HOT != 0 {
            let f = FrameId((raw & !HOT) as u32);
            self.frame_mut(f).fixes += 1;
            return Ok(Some(f));
        }
        let pid = PageId::from_raw(raw).expect("swip frío válido");
        if let Some(f) = self.cooling.remove(&pid) {
            self.stats.reheated += 1;
            let size = self.frame(f).buf.len();
            self.cooling_bytes -= size;
            let frame = self.frame_mut(f);
            debug_assert_eq!(frame.hot_children, 0);
            frame.state = State::Hot;
            frame.fixes += 1;
            self.attach(parent, slot, f);
            return Ok(Some(f));
        }
        self.load(pid, Some((parent, slot))).map(Some)
    }

    /// Suelta un marco fijado.
    pub fn unfix(&mut self, f: FrameId) {
        let frame = self.frame_mut(f);
        assert!(frame.fixes > 0, "unfix de un marco sin fijar");
        assert!(
            frame.root || frame.parent.is_some() || frame.detached,
            "página {:?} soltada sin madre ni raíz",
            frame.pid
        );
        frame.fixes -= 1;
        if frame.detached && frame.fixes == 0 {
            self.cool_detached(f);
        }
    }

    /// Crea en memoria la página suelta `pid` (sin *swips*), vacía, sucia y fijada. Las
    /// páginas sueltas no cuelgan de ninguna madre: sirven para el desbordamiento de
    /// valores grandes. Al soltarla pasa directamente a la etapa de enfriamiento.
    pub fn create_detached(&mut self, pid: PageId, lsn: Lsn, key: KeyId) -> Result<FrameId> {
        let f = self.create(pid, 0, lsn, key)?;
        self.frame_mut(f).detached = true;
        self.detached.insert(pid, f);
        Ok(f)
    }

    /// Fija la página suelta `pid`, leyéndola de disco si hace falta.
    pub fn fix_detached(&mut self, pid: PageId) -> Result<FrameId> {
        self.check_alive()?;
        assert!(!self.roots.contains_key(&pid), "{pid:?} es una raíz");
        if let Some(&f) = self.detached.get(&pid) {
            self.frame_mut(f).fixes += 1;
            return Ok(f);
        }
        let f = match self.cooling.remove(&pid) {
            Some(f) => {
                self.stats.reheated += 1;
                let size = self.frame(f).buf.len();
                self.cooling_bytes -= size;
                let frame = self.frame_mut(f);
                assert!(frame.detached, "{pid:?} no es una página suelta");
                frame.state = State::Hot;
                frame.fixes += 1;
                f
            }
            None => {
                let f = self.load(pid, None)?;
                self.frame_mut(f).detached = true;
                f
            }
        };
        self.detached.insert(pid, f);
        Ok(f)
    }

    /// Descarta sin escribirla una raíz o una página suelta fijada una sola vez y sin
    /// hijas en memoria: la página se ha liberado y su contenido ya no importa.
    pub fn discard(&mut self, f: FrameId) {
        let frame = self.frame(f);
        assert!(
            frame.fixes == 1 && frame.hot_children == 0,
            "la página está en uso"
        );
        assert!(
            frame.root || frame.detached,
            "solo raíces o páginas sueltas"
        );
        let (pid, root) = (frame.pid, frame.root);
        if root {
            self.roots.remove(&pid);
        } else {
            self.detached.remove(&pid);
        }
        self.release(f);
    }

    /// Enlaza `child`, recién creada y fijada, en el *swip* vacío `slot` de `parent`.
    pub fn link_child(&mut self, parent: FrameId, slot: usize, child: FrameId, lsn: Lsn) {
        assert_eq!(self.swip(parent, slot), 0, "el swip no está vacío");
        let c = self.frame(child);
        assert!(c.fixes > 0 && c.parent.is_none() && !c.root);
        self.mark_dirty(parent, lsn);
        self.attach(parent, slot, child);
    }

    /// Vacía el *swip* `slot` de `parent`. Si la hija está en memoria se descarta sin
    /// escribirla; no debe estar fijada ni tener hijas en memoria.
    pub fn clear_child(&mut self, parent: FrameId, slot: usize, lsn: Lsn) {
        let raw = self.swip(parent, slot);
        let resident = if raw & HOT != 0 {
            Some(FrameId((raw & !HOT) as u32))
        } else {
            PageId::from_raw(raw).and_then(|pid| self.cooling.get(&pid).copied())
        };
        if let Some(f) = resident {
            let c = self.frame(f);
            assert!(c.fixes == 0 && c.hot_children == 0, "la hija está en uso");
            if c.state == State::Hot {
                self.frame_mut(parent).hot_children -= 1;
            }
            self.release(f);
        }
        self.mark_dirty(parent, lsn);
        let at = page::swip_at(slot);
        page::put_u64(&mut self.frame_mut(parent).buf, at, 0);
    }

    /// Mueve el *swip* `src_slot` de `src` al *swip* vacío `dst_slot` de `dst` (puede ser
    /// la misma página). Si la hija está en memoria, se actualiza su madre. Ambas páginas
    /// deben estar fijadas y quedan sucias con `lsn`.
    pub fn move_swip(
        &mut self,
        src: FrameId,
        src_slot: usize,
        dst: FrameId,
        dst_slot: usize,
        lsn: Lsn,
    ) {
        assert_eq!(
            self.swip(dst, dst_slot),
            0,
            "el swip de destino no está vacío"
        );
        let raw = self.swip(src, src_slot);
        self.mark_dirty(src, lsn);
        self.mark_dirty(dst, lsn);
        page::put_u64(&mut self.frame_mut(src).buf, page::swip_at(src_slot), 0);
        page::put_u64(&mut self.frame_mut(dst).buf, page::swip_at(dst_slot), raw);
        if raw & HOT != 0 {
            let child = FrameId((raw & !HOT) as u32);
            self.frame_mut(child).parent = Some((dst, dst_slot));
            self.frame_mut(src).hot_children -= 1;
            self.frame_mut(dst).hot_children += 1;
        }
    }

    /// `parent` toma el contenido entero de `child`, su única hija (en el *swip* 0),
    /// *swips* incluidos, y `child` se descarta sin escribirla. Ambas deben estar
    /// fijadas; `child` una sola vez. Sirve para que la raíz de un árbol absorba a su
    /// única hija sin cambiar de `PageId`.
    pub fn absorb_child(&mut self, parent: FrameId, child: FrameId, lsn: Lsn) {
        assert_eq!(
            self.swip(parent, 0),
            HOT | u64::from(child.0),
            "no es la hija del swip 0"
        );
        assert_eq!(
            self.frame(parent).hot_children,
            1,
            "la madre tiene más hijas"
        );
        let c = self.frame(child);
        assert_eq!(c.fixes, 1, "la hija está en uso");
        let mut buf = c.buf.clone();
        let hot = c.hot_children;
        let n = page::swip_count(&buf);
        for s in 0..n {
            let raw = page::get_u64(&buf, page::swip_at(s));
            if raw & HOT != 0 {
                self.frame_mut(FrameId((raw & !HOT) as u32)).parent = Some((parent, s));
            }
        }
        self.mark_dirty(parent, lsn);
        let p = self.frame_mut(parent);
        page::set_id(&mut buf, p.pid);
        page::set_lsn(&mut buf, lsn);
        p.buf = buf;
        p.hot_children = hot;
        let c = self.frame_mut(child);
        c.hot_children = 0;
        c.parent = None;
        c.fixes = 0;
        self.release(child);
    }

    /// Vacía la página y le da `swips` *swips*. Todos sus *swips* deben estar vacíos.
    pub fn reformat(&mut self, f: FrameId, swips: u16, lsn: Lsn) {
        let n = self.swip_count(f);
        assert!(
            (0..n).all(|s| self.swip(f, s) == 0),
            "la página aún tiene hijas"
        );
        self.mark_dirty(f, lsn);
        let frame = self.frame_mut(f);
        let pid = frame.pid;
        let key = page::key(&frame.buf);
        frame.buf.fill(0);
        page::format(&mut frame.buf, pid, swips, lsn, key);
    }

    /// Descarta sin escribirlos los marcos de las páginas `pids` que estén en memoria
    /// (páginas liberadas). Ninguna puede estar fijada, y una página caliente solo puede
    /// colgar de otra del mismo conjunto.
    pub fn discard_pages(&mut self, pids: &std::collections::BTreeSet<PageId>) {
        let victims: Vec<FrameId> = (0..self.frames.len() as u32)
            .map(FrameId)
            .filter(|&f| {
                self.frames[f.0 as usize]
                    .as_ref()
                    .is_some_and(|fr| pids.contains(&fr.pid))
            })
            .collect();
        for &f in &victims {
            let frame = self.frame(f);
            assert_eq!(frame.fixes, 0, "{:?} está fijada", frame.pid);
            if let Some((parent, _)) = frame.parent {
                assert!(
                    pids.contains(&self.frame(parent).pid),
                    "{:?} cuelga de una página que no se libera",
                    frame.pid
                );
            }
        }
        for f in victims {
            let frame = self.frame(f);
            let (pid, root, detached) = (frame.pid, frame.root, frame.detached);
            if root {
                self.roots.remove(&pid);
            }
            if detached {
                self.detached.remove(&pid);
            }
            self.release(f);
        }
    }

    /// Pone a cero en disco las páginas `pids` (liberadas y fuera de memoria) y vacía el
    /// doublewrite, y sincroniza: borrado seguro de lo que ya no usa nadie. Solo tras un
    /// checkpoint duradero, cuando la recuperación ya no necesita nada de eso.
    pub(crate) fn scrub(&mut self, pids: &[PageId]) -> Result<()> {
        self.check_alive()?;
        let mut classes = Vec::new();
        for &pid in pids {
            debug_assert!(
                !self.frames.iter().flatten().any(|f| f.pid == pid),
                "{pid:?} en memoria"
            );
            let offset = self.offset(pid);
            let size = self.page_size(pid.class());
            let disk = &mut self.disks[usize::from(pid.class())];
            if offset + size as u64 > disk.len() {
                continue;
            }
            if let Err(e) = disk.write_at(offset, &vec![0; size]) {
                self.poisoned = true;
                return Err(Error::Io(e));
            }
            if !classes.contains(&pid.class()) {
                classes.push(pid.class());
            }
        }
        for class in classes {
            if let Err(e) = self.disks[usize::from(class)].sync() {
                self.poisoned = true;
                return Err(Error::Io(e));
            }
        }
        if let Some(dw) = &mut self.doublewrite
            && dw.len() > 0
            && let Err(e) = dw.set_len(0).and_then(|()| dw.sync())
        {
            self.poisoned = true;
            return Err(Error::Io(e));
        }
        Ok(())
    }

    /// Copia de la página tal como iría a disco (con los *swips* desswizzleados), en
    /// claro y sin CRC. Es la imagen completa que se guarda en el log, que se cifra
    /// aparte.
    pub(crate) fn page_image(&self, f: FrameId) -> Vec<u8> {
        let mut image = self.frame(f).buf.to_vec();
        for slot in 0..page::swip_count(&image) {
            let at = page::swip_at(slot);
            let raw = page::get_u64(&image, at);
            if raw & HOT != 0 {
                let child = self.frame(FrameId((raw & !HOT) as u32)).pid;
                page::put_u64(&mut image, at, child.raw());
            }
        }
        image
    }

    /// `PageId` del marco.
    pub fn page_id(&self, f: FrameId) -> PageId {
        self.frame(f).pid
    }

    /// Clave con la que se cifra la página.
    pub fn page_key(&self, f: FrameId) -> KeyId {
        page::key(&self.frame(f).buf)
    }

    /// `true` si alguna página en memoria se cifra con `key`.
    pub(crate) fn uses_key(&self, key: KeyId) -> bool {
        self.frames
            .iter()
            .flatten()
            .any(|f| page::key(&f.buf) == key)
    }

    /// LSN de la última modificación de la página.
    pub fn lsn(&self, f: FrameId) -> Lsn {
        page::lsn(&self.frame(f).buf)
    }

    /// Número de *swips* de la página.
    pub fn swip_count(&self, f: FrameId) -> usize {
        page::swip_count(&self.frame(f).buf)
    }

    /// Página hija del *swip* `slot`, esté o no en memoria.
    pub fn child_id(&self, f: FrameId, slot: usize) -> Option<PageId> {
        let raw = self.swip(f, slot);
        if raw & HOT != 0 {
            Some(self.frame(FrameId((raw & !HOT) as u32)).pid)
        } else {
            PageId::from_raw(raw)
        }
    }

    /// Datos de la página (lo que sigue a los *swips*).
    pub fn payload(&self, f: FrameId) -> &[u8] {
        let frame = self.frame(f);
        let start = page::swip_at(page::swip_count(&frame.buf));
        &frame.buf[start..]
    }

    /// Datos de la página para modificarlos con el LSN `lsn`, que no puede ser menor que
    /// el de la página.
    pub fn payload_mut(&mut self, f: FrameId, lsn: Lsn) -> &mut [u8] {
        self.mark_dirty(f, lsn);
        let frame = self.frame_mut(f);
        let start = page::swip_at(page::swip_count(&frame.buf));
        &mut frame.buf[start..]
    }

    /// Páginas en memoria con cambios sin escribir, ordenadas.
    pub fn dirty_pages(&self) -> Vec<PageId> {
        let mut out: Vec<_> = self
            .frames
            .iter()
            .flatten()
            .filter(|f| f.dirty)
            .map(|f| f.pid)
            .collect();
        out.sort();
        out
    }

    /// Escribe las páginas sucias con LSN duradero y sincroniza todos los discos. Si
    /// algo falla, el gestor queda envenenado.
    pub fn checkpoint(&mut self) -> Result<()> {
        self.check_alive()?;
        let durable = self.durable_lsn;
        let targets: Vec<FrameId> = (0..self.frames.len() as u32)
            .map(FrameId)
            .filter(|&f| {
                self.frames[f.0 as usize]
                    .as_ref()
                    .is_some_and(|fr| fr.dirty && page::lsn(&fr.buf) <= durable)
            })
            .collect();
        for batch in targets.chunks(64) {
            self.write_batch(batch)?;
        }
        for i in 0..self.disks.len() {
            if let Err(e) = self.disks[i].sync() {
                self.poisoned = true;
                return Err(Error::Io(e));
            }
        }
        Ok(())
    }

    // ---- interno ----

    fn check_alive(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::Poisoned)
        } else {
            Ok(())
        }
    }

    fn frame(&self, f: FrameId) -> &Frame {
        self.frames[f.0 as usize].as_ref().expect("marco vivo")
    }

    fn frame_mut(&mut self, f: FrameId) -> &mut Frame {
        self.frames[f.0 as usize].as_mut().expect("marco vivo")
    }

    fn swip(&self, f: FrameId, slot: usize) -> u64 {
        let buf = &self.frame(f).buf;
        assert!(slot < page::swip_count(buf), "swip {slot} fuera de rango");
        page::get_u64(buf, page::swip_at(slot))
    }

    fn mark_dirty(&mut self, f: FrameId, lsn: Lsn) {
        let frame = self.frame_mut(f);
        assert!(frame.fixes > 0, "modificación de una página sin fijar");
        assert!(
            lsn >= page::lsn(&frame.buf),
            "el LSN de una página no puede retroceder"
        );
        page::set_lsn(&mut frame.buf, lsn);
        frame.dirty = true;
    }

    /// Swizzlea el *swip* de `parent` para que apunte a `child`.
    fn attach(&mut self, parent: FrameId, slot: usize, child: FrameId) {
        self.frame_mut(child).parent = Some((parent, slot));
        let p = self.frame_mut(parent);
        p.hot_children += 1;
        page::put_u64(&mut p.buf, page::swip_at(slot), HOT | u64::from(child.0));
    }

    fn install(&mut self, frame: Frame) -> FrameId {
        self.used += frame.buf.len();
        match self.free.pop() {
            Some(i) => {
                self.frames[i as usize] = Some(frame);
                FrameId(i)
            }
            None => {
                self.frames.push(Some(frame));
                FrameId(self.frames.len() as u32 - 1)
            }
        }
    }

    fn release(&mut self, f: FrameId) {
        let frame = self.frames[f.0 as usize].take().expect("marco vivo");
        if frame.state == State::Cooling {
            self.cooling.remove(&frame.pid);
            self.cooling_bytes -= frame.buf.len();
        }
        self.used -= frame.buf.len();
        self.free.push(f.0);
    }

    fn offset(&self, pid: PageId) -> u64 {
        (pid.number() - 1) * self.page_size(pid.class()) as u64
    }

    fn load(&mut self, pid: PageId, parent: Option<(FrameId, usize)>) -> Result<FrameId> {
        assert!(pid.class() < self.cfg.classes, "clase sin disco");
        let size = self.page_size(pid.class());
        self.ensure_space(size)?;
        let offset = self.offset(pid);
        let disk = &self.disks[usize::from(pid.class())];
        if offset + size as u64 > disk.len() {
            return Err(Error::Missing(pid));
        }
        let mut buf = vec![0; size].into_boxed_slice();
        disk.read_at(offset, &mut buf).map_err(Error::Io)?;
        let keys = self.crypto.as_ref().map(|c| &*c.ring);
        match page::check(&mut buf, pid, keys) {
            Ok(()) => {}
            Err(Invalid::Missing) => return Err(Error::Missing(pid)),
            Err(Invalid::Corrupt) => return Err(Error::Corrupt(pid)),
            // Un árbol vivo nunca apunta a una página de clave destruida.
            Err(Invalid::Tampered | Invalid::Shredded) => {
                return Err(Error::Tampered(Tamper::Page(pid)));
            }
        }
        self.stats.loads += 1;
        let f = self.install(Frame {
            buf,
            pid,
            fixes: 1,
            dirty: false,
            state: State::Hot,
            parent: None,
            hot_children: 0,
            root: false,
            detached: false,
            generation: 0,
        });
        if let Some((p, slot)) = parent {
            self.attach(p, slot, f);
        }
        Ok(f)
    }

    /// Escribe las páginas en su sitio, pasando antes por el doublewrite si lo hay. Con
    /// doublewrite sincroniza también los datos, para que la zona se pueda reutilizar en
    /// el siguiente lote sin perder la copia de una escritura aún no duradera.
    fn write_batch(&mut self, frames: &[FrameId]) -> Result<()> {
        let mut images: Vec<(PageId, Vec<u8>)> = frames
            .iter()
            .map(|&f| (self.frame(f).pid, self.page_image(f)))
            .collect();
        for (_, image) in &mut images {
            page::seal(image, self.crypto.as_mut());
        }
        if let Some(dw) = &mut self.doublewrite {
            let mut area = Vec::new();
            for (_, image) in &images {
                area.extend_from_slice(&(image.len() as u32).to_le_bytes());
                area.extend_from_slice(image);
            }
            if let Err(e) = dw.write_at(0, &area).and_then(|()| dw.sync()) {
                self.poisoned = true;
                return Err(Error::Io(e));
            }
        }
        let mut classes = Vec::new();
        for (pid, image) in &images {
            let offset = self.offset(*pid);
            if let Err(e) = self.disks[usize::from(pid.class())].write_at(offset, image) {
                self.poisoned = true;
                return Err(Error::Io(e));
            }
            if !classes.contains(&pid.class()) {
                classes.push(pid.class());
            }
        }
        if self.doublewrite.is_some() {
            for class in classes {
                if let Err(e) = self.disks[usize::from(class)].sync() {
                    self.poisoned = true;
                    return Err(Error::Io(e));
                }
            }
        }
        for &f in frames {
            self.frame_mut(f).dirty = false;
        }
        self.stats.writes += frames.len() as u64;
        Ok(())
    }

    /// Libera memoria hasta que quepan `size` bytes más.
    fn ensure_space(&mut self, size: usize) -> Result<()> {
        let target = self.cfg.memory_budget / 100 * usize::from(self.cfg.cooling_percent);
        while self.used + size > self.cfg.memory_budget {
            if self.cooling_bytes < target && self.cool_one() {
                continue;
            }
            if self.evict_one()? || self.cool_one() {
                continue;
            }
            return Err(Error::PoolFull);
        }
        Ok(())
    }

    /// Enfría una página caliente elegida al azar. `false` si no hay ninguna enfriable.
    fn cool_one(&mut self) -> bool {
        let n = self.frames.len();
        if n == 0 {
            return false;
        }
        let random = n.min(16);
        for attempt in 0..random + n {
            // Primero muestreo al azar, como LeanStore; si falla, barrido completo para
            // no dar el pool por lleno sin motivo.
            let mut i = if attempt < random {
                self.rng.below(n as u64) as usize
            } else {
                attempt - random
            };
            if self.frames[i].is_none() {
                continue;
            }
            // Bajar mientras la página tenga hijas calientes.
            for step in 0.. {
                assert!(step <= n, "ciclo de swips calientes");
                let frame = self.frames[i].as_ref().expect("marco vivo");
                if frame.hot_children == 0 {
                    break;
                }
                let hot: Vec<u64> = (0..page::swip_count(&frame.buf))
                    .map(|s| page::get_u64(&frame.buf, page::swip_at(s)))
                    .filter(|raw| raw & HOT != 0)
                    .collect();
                debug_assert_eq!(hot.len(), frame.hot_children as usize);
                let pick = hot[self.rng.below(hot.len() as u64) as usize];
                i = (pick & !HOT) as usize;
            }
            let frame = self.frames[i].as_ref().expect("marco vivo");
            if frame.state == State::Hot
                && frame.fixes == 0
                && !frame.root
                && frame.parent.is_some()
            {
                self.cool(FrameId(i as u32));
                return true;
            }
        }
        false
    }

    fn cool(&mut self, f: FrameId) {
        self.next_generation += 1;
        let generation = self.next_generation;
        let frame = self.frame_mut(f);
        let (parent, slot) = frame.parent.take().expect("página con madre");
        frame.state = State::Cooling;
        frame.generation = generation;
        let (pid, size) = (frame.pid, frame.buf.len());
        let p = self.frame_mut(parent);
        p.hot_children -= 1;
        page::put_u64(&mut p.buf, page::swip_at(slot), pid.raw());
        self.cooling.insert(pid, f);
        self.cooling_queue.push_back((f, generation));
        self.cooling_bytes += size;
        self.stats.cooled += 1;
    }

    /// Una página suelta que nadie fija pasa a la etapa de enfriamiento.
    fn cool_detached(&mut self, f: FrameId) {
        self.next_generation += 1;
        let generation = self.next_generation;
        let frame = self.frame_mut(f);
        frame.state = State::Cooling;
        frame.generation = generation;
        let (pid, size) = (frame.pid, frame.buf.len());
        self.detached.remove(&pid);
        self.cooling.insert(pid, f);
        self.cooling_queue.push_back((f, generation));
        self.cooling_bytes += size;
        self.stats.cooled += 1;
    }

    /// Libera la primera página de la cola que se pueda escribir. `false` si ninguna.
    fn evict_one(&mut self) -> Result<bool> {
        for _ in 0..self.cooling_queue.len() {
            let (f, generation) = self.cooling_queue.pop_front().expect("cola no vacía");
            let Some(frame) = self.frames[f.0 as usize].as_ref() else {
                continue;
            };
            if frame.state != State::Cooling || frame.generation != generation {
                continue; // entrada caducada: la página se recalentó
            }
            if frame.dirty {
                if page::lsn(&frame.buf) > self.durable_lsn {
                    // Regla WAL: aún no se puede escribir.
                    self.cooling_queue.push_back((f, generation));
                    continue;
                }
                self.write_batch(&[f])?;
            }
            self.release(f);
            self.stats.evicted += 1;
            return Ok(true);
        }
        Ok(false)
    }
}
