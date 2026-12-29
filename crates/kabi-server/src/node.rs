//! El nodo en disco: su directorio, su clave maestra y el motor abierto sobre ellos. Ver
//! "Diseño del hito 8a".
//!
//! ```text
//! <dir>/
//!   kabid.lock          lo tiene bloqueado el servidor en marcha
//!   data/               páginas, doublewrite, WAL y fichero de control
//!   keys/master.key     clave maestra: 32 bytes aleatorios
//! ```
//!
//! Sin la clave maestra no hay forma de abrir los datos, y con otra tampoco.

use kabi_catalog::Database;
use kabi_env::Rng;
use kabi_runtime::FileDisk;
use kabi_sql::{Engine, Failure, MIN_PASSWORD};
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Tamaño de página: el de InnoDB.
const PAGE_SIZE: usize = 16 << 10;
/// Memoria para páginas si la configuración no dice otra cosa.
pub const DEFAULT_MEMORY: usize = 256 << 20;
/// Memoria mínima: unas pocas páginas no bastan para trabajar.
pub const MIN_MEMORY: usize = 4 << 20;
const KEY_LEN: usize = 32;
/// Caracteres de la contraseña que se genera para `root`.
const GENERATED_PASSWORD: usize = 24;

/// Configuración con la que nace un nodo: todo comentado, con los valores por defecto.
const CONF: &str = "\
# Configuración de kabid. Cada línea es `clave = valor`.

# Dirección y puerto. Por defecto solo la propia máquina.
# listen = 127.0.0.1:3306

# Memoria para páginas, en MiB.
# memory_mb = 256

# Conexiones a la vez.
# max_connections = 151

# Certificado y clave de TLS, en PEM. Los de `tls/` son propios, generados al
# inicializar: para que los clientes puedan verificar el servidor, ponga aquí uno
# emitido por su autoridad.
# tls_cert = tls/server.crt
# tls_key = tls/server.key

# Segundos entre checkpoints (de 1 a 3600). Tras una caída se repasa, como mucho, lo
# escrito desde el último.
# checkpoint_seconds = 60

# Horas que se conservan las versiones viejas de las filas y las tablas borradas (de 1
# a 8760): durante ese tiempo se puede leer el pasado y recuperar una tabla.
# retention_hours = 24

# Recalcular solas las estadísticas de las tablas que cambian (on u off).
# auto_analyze = on
";

/// Por qué no se pudo inicializar o abrir un nodo.
#[derive(Debug)]
pub enum NodeError {
    /// Fallo de E/S sobre un fichero del nodo.
    Io(PathBuf, io::Error),
    /// El directorio ya tiene algo: no se inicializa encima.
    NotEmpty(PathBuf),
    /// El directorio no es un nodo inicializado.
    NotInitialized(PathBuf),
    /// Otro servidor tiene abierto el directorio.
    Locked(PathBuf),
    /// La clave maestra no vale: falta, no mide lo que debe o la pueden leer otros.
    Key(PathBuf, String),
    /// La contraseña de `root` no vale.
    Password(String),
    /// El almacén o el catálogo no se abren (también con una clave que no es la suya).
    Engine(String),
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeError::Io(p, e) => write!(f, "{}: {e}", p.display()),
            NodeError::NotEmpty(p) => write!(f, "{} no está vacío", p.display()),
            NodeError::NotInitialized(p) => {
                write!(f, "{} no es un nodo: use `kabid init`", p.display())
            }
            NodeError::Locked(p) => write!(f, "otro servidor tiene abierto {}", p.display()),
            NodeError::Key(p, why) => write!(f, "clave maestra {}: {why}", p.display()),
            NodeError::Password(why) => write!(f, "contraseña de root: {why}"),
            NodeError::Engine(why) => write!(f, "no se pudo abrir la base de datos: {why}"),
        }
    }
}

impl std::error::Error for NodeError {}

type Res<T> = Result<T, NodeError>;

fn io_at<T>(path: &Path, r: io::Result<T>) -> Res<T> {
    r.map_err(|e| NodeError::Io(path.to_path_buf(), e))
}

/// Milisegundos desde 1970.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Crea un directorio solo para su dueño.
fn private_dir(path: &Path) -> Res<()> {
    io_at(path, fs::create_dir_all(path))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        io_at(
            path,
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)),
        )?;
    }
    #[cfg(windows)]
    io_at(path, crate::acl::restrict(path, true))?;
    Ok(())
}

/// Crea un fichero nuevo, solo para su dueño, con ese contenido ya en disco.
fn private_file(path: &Path, content: &[u8]) -> Res<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = io_at(path, options.open(path))?;
    io_at(path, f.write_all(content))?;
    io_at(path, f.sync_all())?;
    // En Windows ya nace con la lista de su carpeta, que es privada; se fija también en
    // el fichero para que no dependa de ella.
    #[cfg(windows)]
    io_at(path, crate::acl::restrict(path, false))?;
    Ok(())
}

fn key_path(dir: &Path) -> PathBuf {
    dir.join("keys").join("master.key")
}

/// Lee la clave maestra. En Windows `owner` es otra cuenta que puede tenerla además
/// de quien la lee: la del servicio, cuando la lee un administrador.
fn read_key(dir: &Path, owner: Option<&str>) -> Res<[u8; KEY_LEN]> {
    #[cfg(not(windows))]
    let _ = owner;
    let path = key_path(dir);
    let mut f = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(NodeError::Key(path, "no existe".to_string()));
        }
        Err(e) => return Err(NodeError::Io(path, e)),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = io_at(&path, f.metadata())?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(NodeError::Key(
                path,
                "la pueden leer otros usuarios (chmod 600)".to_string(),
            ));
        }
    }
    #[cfg(windows)]
    if let Err(why) = io_at(&path, crate::acl::check_for(&path, owner))? {
        return Err(NodeError::Key(path, why));
    }
    let mut bytes = Vec::new();
    io_at(&path, f.read_to_end(&mut bytes))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| NodeError::Key(path, "no mide 32 bytes".to_string()))
}

/// Un nodo abierto.
#[derive(Debug)]
pub struct Node {
    /// El motor.
    pub engine: Engine<FileDisk>,
    dir: PathBuf,
    /// Bloqueo del directorio: se suelta al cerrar el fichero.
    _lock: File,
}

fn lock(dir: &Path) -> Res<File> {
    let path = dir.join("kabid.lock");
    let f = io_at(
        &path,
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path),
    )?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(_) => Err(NodeError::Locked(dir.to_path_buf())),
    }
}

/// Abre los ficheros del almacén con esa clave maestra.
fn store(dir: &Path, key: [u8; KEY_LEN], memory: usize) -> Res<Store<FileDisk>> {
    let data = dir.join("data");
    let disk = |name: &str| {
        let path = data.join(name);
        io_at(&path, FileDisk::open(&path))
    };
    let cfg = BufferConfig {
        base_page_size: PAGE_SIZE,
        classes: 1,
        memory_budget: memory.max(MIN_MEMORY),
        cooling_percent: 10,
    };
    // Solo decide qué páginas salen de memoria: no es criptografía.
    let mut seed = [0u8; 8];
    Entropy::System.fill(&mut seed);
    let enc = Encryption::On {
        master: Arc::new(LocalMasterKey::new("local:keys/master.key", key)),
        entropy: Entropy::System,
    };
    Store::open(
        cfg,
        vec![disk("pages.kdb")?],
        disk("doublewrite.kdb")?,
        disk("wal.kdb")?,
        disk("control.kdb")?,
        Rng::new(u64::from_le_bytes(seed)),
        enc,
    )
    .map_err(|e| NodeError::Engine(format!("{e:?}")))
}

/// Contraseña aleatoria, de la fuente criptográfica del sistema.
fn generate_password() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut out = String::new();
    while out.len() < GENERATED_PASSWORD {
        let mut b = [0u8; 1];
        Entropy::System.fill(&mut b);
        // Sin sesgo: los bytes que pasan del último múltiplo se descartan.
        let limit = 256 - 256 % ALPHABET.len();
        if usize::from(b[0]) < limit {
            out.push(ALPHABET[usize::from(b[0]) % ALPHABET.len()] as char);
        }
    }
    out
}

/// Inicializa un nodo en `dir`, que tiene que estar vacío o no existir. Con
/// `root_password`, esa es la contraseña de `root@localhost`; sin ella se genera una y
/// se devuelve: es la única vez que se puede ver.
pub fn init(dir: &Path, root_password: Option<&str>) -> Res<Option<String>> {
    if let Some(p) = root_password
        && (p.chars().count() < MIN_PASSWORD || p.contains('\0'))
    {
        return Err(NodeError::Password(format!(
            "necesita al menos {MIN_PASSWORD} caracteres"
        )));
    }
    if dir.exists() {
        let mut entries = io_at(dir, fs::read_dir(dir))?;
        if entries.next().is_some() {
            return Err(NodeError::NotEmpty(dir.to_path_buf()));
        }
    }
    private_dir(dir)?;
    let _lock = lock(dir)?;
    private_dir(&dir.join("keys"))?;
    private_dir(&dir.join("data"))?;
    let mut key = [0u8; KEY_LEN];
    Entropy::System.fill(&mut key);
    private_file(&key_path(dir), &key)?;
    // El certificado de TLS, propio: se sustituye por uno de verdad en `kabid.conf`.
    private_dir(&dir.join("tls"))?;
    crate::server::generate_certificate(dir).map_err(|e| NodeError::Engine(e.to_string()))?;
    private_file(&dir.join("kabid.conf"), CONF.as_bytes())?;
    let store = store(dir, key, MIN_MEMORY)?;
    let db = Database::create(store).map_err(|e| NodeError::Engine(e.to_string()))?;
    let mut engine = Engine::new(db);
    engine.set_now(now_ms());
    let generated = match root_password {
        Some(_) => None,
        None => Some(generate_password()),
    };
    let password = root_password
        .or(generated.as_deref())
        .expect("una de las dos");
    let mut s = engine.session();
    let quoted = password.replace('\\', "\\\\").replace('\'', "''");
    let sql = format!("alter user 'root'@'localhost' identified by '{quoted}'");
    engine.execute(&mut s, &sql, &[]).map_err(|e| match e {
        Failure::Error(e) => NodeError::Password(e.message),
        Failure::Wait(_) => NodeError::Engine("espera inesperada".into()),
    })?;
    engine.close(s);
    close(engine)?;
    Ok(generated)
}

/// La cuenta con la que corre el proceso: la de un fichero que acaba de crear en el
/// nodo, que se borra enseguida. Así no hace falta ninguna llamada fuera de `std`.
#[cfg(unix)]
fn own_uid(dir: &Path) -> Res<u32> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let probe = dir.join(format!(".quien-{}", std::process::id()));
    let _ = fs::remove_file(&probe);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let f = io_at(&probe, options.open(&probe))?;
    let uid = f.metadata().map(|m| m.uid());
    drop(f);
    let _ = fs::remove_file(&probe);
    io_at(&probe, uid)
}

/// Fichero del nodo donde queda apuntado cada restablecimiento de `root`.
pub const RESETS: &str = "resets.log";

/// Apunta en el nodo que se va a restablecer `root`. Va antes de cambiar nada: si no
/// se puede dejar rastro, no se cambia.
fn note_reset(dir: &Path) -> Res<()> {
    let path = dir.join(RESETS);
    // Un fichero que nace de otra cuenta (de `root`, con un `sudo` a secas) dejaría al
    // servicio sin poder apuntar el siguiente: se ejecuta como el dueño del nodo. Se
    // mira quién ejecuta, no de quién es el fichero: si ya existía es del dueño, lo
    // abra quien lo abra.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let key = key_path(dir);
        let owner = io_at(&key, fs::metadata(&key))?.uid();
        if own_uid(dir)? != owner {
            return Err(NodeError::Key(
                key,
                "es de otra cuenta: ejecute la orden como el dueño del nodo".to_string(),
            ));
        }
    }
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = io_at(&path, options.open(&path))?;
    let line = format!(
        "{} contraseña de root@localhost restablecida con `kabid reset-root`\n",
        crate::log::stamp(now_ms())
    );
    io_at(&path, f.write_all(line.as_bytes()))?;
    io_at(&path, f.sync_all())
}

/// Devuelve la entrada a `root@localhost` cuando se ha perdido su contraseña: genera
/// una nueva y la devuelve, y es la única vez que se puede ver. La cuenta queda sin
/// bloqueos y con todos los permisos, exista o no; los datos y las demás cuentas no se
/// tocan.
///
/// Solo con el servidor parado: si otro proceso tiene el nodo, se le espera hasta
/// `wait` y, si sigue, no se hace nada. No pide la contraseña anterior: lo puede hacer
/// quien puede leer la clave maestra, que ya tiene los datos en sus manos. En Windows,
/// `owner` es la cuenta del servicio dueño del nodo, cuando lo ejecuta un
/// administrador.
pub fn reset_root(dir: &Path, wait: Duration, owner: Option<&str>) -> Res<String> {
    if !dir.join("data").join("control.kdb").exists() {
        return Err(NodeError::NotInitialized(dir.to_path_buf()));
    }
    let since = Instant::now();
    let lock = loop {
        match lock(dir) {
            Err(NodeError::Locked(_)) if since.elapsed() < wait => {
                std::thread::sleep(Duration::from_millis(100));
            }
            r => break r?,
        }
    };
    let mut node = Node::with_lock(dir, MIN_MEMORY, lock, owner)?;
    note_reset(dir)?;
    let password = generate_password();
    node.engine.restore_root(&password).map_err(|e| match e {
        Failure::Error(e) => NodeError::Password(e.message),
        Failure::Wait(_) => NodeError::Engine("espera inesperada".into()),
    })?;
    node.shutdown()?;
    Ok(password)
}

/// Deja el almacén en disco con un checkpoint.
fn close(mut engine: Engine<FileDisk>) -> Res<()> {
    engine
        .database()
        .txn_manager()
        .store_mut()
        .checkpoint()
        .map_err(|e| NodeError::Engine(format!("{e:?}")))
}

impl Node {
    /// Abre el nodo de `dir` con `memory` bytes para páginas. Se recupera solo de una
    /// caída.
    pub fn open(dir: &Path, memory: usize) -> Res<Node> {
        if !dir.join("data").join("control.kdb").exists() {
            return Err(NodeError::NotInitialized(dir.to_path_buf()));
        }
        let lock = lock(dir)?;
        Node::with_lock(dir, memory, lock, None)
    }

    fn with_lock(dir: &Path, memory: usize, lock: File, owner: Option<&str>) -> Res<Node> {
        let key = read_key(dir, owner)?;
        let store = store(dir, key, memory)?;
        let db = Database::open(store).map_err(|e| NodeError::Engine(e.to_string()))?;
        let mut engine = Engine::new(db);
        engine.set_now(now_ms());
        Ok(Node {
            engine,
            dir: dir.to_path_buf(),
            _lock: lock,
        })
    }

    /// Directorio del nodo.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Parada ordenada: un checkpoint, y se suelta el directorio.
    pub fn shutdown(self) -> Res<()> {
        close(self.engine)
    }
}
