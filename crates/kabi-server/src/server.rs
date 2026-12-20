//! El servidor: escucha TCP, TLS y el bucle que atiende las conexiones. Ver "Diseño del
//! hito 8b".
//!
//! **Un hilo del motor** tiene el nodo y todas las conexiones, y es el único que toca
//! datos. Un hilo acepta conexiones, y cada conexión tiene un hilo que lee de su socket
//! y otro que escribe: solo mueven bytes. Todo llega al hilo del motor por una cola.
//!
//! TLS lo lleva el hilo del motor con `rustls`, que no hace E/S: los bytes del socket
//! entran en TLS y lo que sale en claro va a la conexión ([`crate::conn`]).

use crate::conn::{Cancel, Connection, Peek, Step, Verdict};
use crate::maintenance::{Maintenance, Settings};
use crate::node::{DEFAULT_MEMORY, Node, NodeError, now_ms};
use kabi_sql::{Door, Process, Session, Watch};
use kabi_storage::Entropy;
use kabi_wire::packet::write_message;
use kabi_wire::reply::Error;
use kabi_wire::tls::Fingerprint;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

/// Configuración del servidor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Dirección y puerto donde escucha.
    pub listen: SocketAddr,
    /// Memoria para páginas, en bytes.
    pub memory: usize,
    /// Conexiones a la vez.
    pub max_connections: usize,
    /// Conexiones a la vez que aún no se han autenticado.
    pub max_unauthenticated: usize,
    /// Certificado del servidor, en PEM.
    pub tls_cert: PathBuf,
    /// Su clave privada, en PEM.
    pub tls_key: PathBuf,
    /// Tiempo que tiene un cliente para autenticarse.
    pub handshake_timeout: Duration,
    /// Tiempo que una sentencia espera un bloqueo.
    pub lock_wait_timeout: Duration,
    /// Las tareas de fondo: cada cuánto y con qué retención.
    pub maintenance: Settings,
}

impl Config {
    /// La configuración por defecto de un nodo en `dir`: solo escucha en la propia
    /// máquina.
    pub fn default_for(dir: &Path) -> Config {
        Config {
            listen: SocketAddr::from(([127, 0, 0, 1], 3306)),
            memory: DEFAULT_MEMORY,
            max_connections: 151,
            max_unauthenticated: 32,
            tls_cert: dir.join("tls").join("server.crt"),
            tls_key: dir.join("tls").join("server.key"),
            handshake_timeout: Duration::from_secs(10),
            lock_wait_timeout: Duration::from_secs(50),
            maintenance: Settings::default(),
        }
    }

    /// Lee `kabid.conf` del directorio del nodo, si existe: líneas `clave = valor`, con
    /// `#` para los comentarios. Una clave desconocida o un valor que no vale es un
    /// error: nada se ignora.
    pub fn load(dir: &Path) -> Result<Config, String> {
        let mut c = Config::default_for(dir);
        let path = dir.join("kabid.conf");
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(c),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let bad = |why: &str| format!("{}:{}: {why}", path.display(), n + 1);
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| bad("se esperaba clave = valor"))?;
            let (key, value) = (key.trim(), value.trim());
            let number = |min: usize| match value.parse::<usize>() {
                Ok(v) if v >= min => Ok(v),
                _ => Err(bad(&format!("{key} necesita un número de al menos {min}"))),
            };
            let between = |min: u64, max: u64| match value.parse::<u64>() {
                Ok(v) if (min..=max).contains(&v) => Ok(v),
                _ => Err(bad(&format!("{key} necesita un número de {min} a {max}"))),
            };
            let file = |v: &str| match Path::new(v).is_absolute() {
                true => PathBuf::from(v),
                false => dir.join(v),
            };
            match key {
                "listen" => {
                    c.listen = value
                        .parse()
                        .map_err(|_| bad("listen necesita dirección:puerto"))?;
                }
                "memory_mb" => c.memory = number(4)?.saturating_mul(1 << 20),
                "max_connections" => c.max_connections = number(1)?,
                "tls_cert" => c.tls_cert = file(value),
                "tls_key" => c.tls_key = file(value),
                "checkpoint_seconds" => c.maintenance.checkpoint_every = between(1, 3600)? * 1000,
                "retention_hours" => c.maintenance.retention = between(1, 8760)? * 3_600_000,
                "auto_analyze" => {
                    c.maintenance.auto_analyze = match value {
                        "on" => true,
                        "off" => false,
                        _ => return Err(bad("auto_analyze necesita on u off")),
                    }
                }
                _ => return Err(bad(&format!("clave desconocida: {key}"))),
            }
        }
        Ok(c)
    }
}

/// Por qué no arrancó el servidor.
#[derive(Debug)]
pub enum ServerError {
    Node(NodeError),
    /// El certificado o su clave no se pudieron leer o no valen.
    Tls(String),
    /// No se pudo escuchar en la dirección pedida.
    Listen(SocketAddr, io::Error),
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerError::Node(e) => e.fmt(f),
            ServerError::Tls(why) => write!(f, "TLS: {why}"),
            ServerError::Listen(addr, e) => write!(f, "no se puede escuchar en {addr}: {e}"),
        }
    }
}

impl std::error::Error for ServerError {}

/// Genera un certificado propio para `localhost` en `<dir>/tls`. La clave privada queda
/// solo para su dueño.
pub fn generate_certificate(dir: &Path) -> Result<(), ServerError> {
    let tls = |e: String| ServerError::Tls(e);
    let names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    let made = rcgen::generate_simple_self_signed(names).map_err(|e| tls(e.to_string()))?;
    let folder = dir.join("tls");
    std::fs::create_dir_all(&folder).map_err(|e| tls(format!("{}: {e}", folder.display())))?;
    let cert = folder.join("server.crt");
    std::fs::write(&cert, made.cert.pem()).map_err(|e| tls(format!("{}: {e}", cert.display())))?;
    let key = folder.join("server.key");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options
        .open(&key)
        .map_err(|e| tls(format!("{}: {e}", key.display())))?;
    f.write_all(made.signing_key.serialize_pem().as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| tls(format!("{}: {e}", key.display())))
}

/// Configuración de TLS con ese certificado y esa clave: TLS 1.2 y 1.3, con las
/// primitivas de `aws-lc-rs`.
pub fn tls_config(cert: &Path, key: &Path) -> Result<Arc<rustls::ServerConfig>, ServerError> {
    let tls = |what: &Path, e: String| ServerError::Tls(format!("{}: {e}", what.display()));
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| tls(cert, e.to_string()))?
        .collect::<Result<_, _>>()
        .map_err(|e| tls(cert, e.to_string()))?;
    if certs.is_empty() {
        return Err(tls(cert, "no contiene ningún certificado".to_string()));
    }
    let key_der = PrivateKeyDer::from_pem_file(key).map_err(|e| tls(key, e.to_string()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| tls(cert, e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key_der)
        .map_err(|e| tls(key, e.to_string()))?;
    Ok(Arc::new(config))
}

/// Huella SHA-256 del certificado del servidor: lo que un cliente compara y fija la
/// primera vez que se conecta, como la huella de una clave de SSH.
pub fn fingerprint(cert: &Path) -> Result<Fingerprint, ServerError> {
    let tls = |e: String| ServerError::Tls(format!("{}: {e}", cert.display()));
    let first = CertificateDer::pem_file_iter(cert)
        .map_err(|e| tls(e.to_string()))?
        .next()
        .ok_or_else(|| tls("no contiene ningún certificado".to_string()))?
        .map_err(|e| tls(e.to_string()))?;
    Ok(Fingerprint::of(&first))
}

/// Lo que llega al hilo del motor.
enum Event {
    Accepted(TcpStream, SocketAddr),
    Data(u64, Vec<u8>),
    Closed(u64),
}

/// Un cliente conectado.
struct Client {
    conn: Connection,
    tls: Option<Box<rustls::ServerConnection>>,
    /// TLS aún se está negociando.
    negotiating: bool,
    /// Bytes para el hilo que escribe en su socket.
    out: Sender<Vec<u8>>,
    opened: Instant,
    /// Última vez que envió algo.
    last: Instant,
    /// Desde cuándo espera a otra transacción.
    waiting: Option<Instant>,
    /// Tiene bytes guardados sin leer: llegaron mientras el motor ejecutaba la
    /// sentencia de otro.
    fed: bool,
    /// Su siguiente orden ya se miró por si era un `KILL` para esa conexión.
    peeked: Option<u64>,
    /// TLS falló con esos bytes: hay que cerrarla.
    broken: bool,
}

/// Lo que hace falta para aceptar una conexión.
struct Hall<'a> {
    config: &'a Config,
    tls: &'a Arc<rustls::ServerConfig>,
    sender: &'a Sender<Event>,
    next_id: &'a mut u64,
}

/// Autenticaciones que se atienden en cada pregunta del motor durante una sentencia:
/// una avalancha de intentos no la para más que eso.
const LOGINS_PER_ASK: usize = 1;

/// Cada cuánto se mira, durante una sentencia, quién no se ha autenticado a tiempo.
const SWEEP: Duration = Duration::from_millis(100);

/// Quien vigila una sentencia en curso (ver "Diseño del hito 12" y "Diseño del hito
/// 14"). Mientras el motor la ejecuta nadie más atiende la cola, así que lo hace él
/// cuando el motor le ofrece su puerta:
///
/// - acepta las conexiones nuevas, negocia su TLS y las autentica por la puerta;
/// - descifra lo que llega de las conexiones ya autenticadas y lo deja en ellas **sin
///   ejecutarlo**. Solo mira si su siguiente orden es un `KILL` para la conexión que
///   está ejecutando.
///
/// Todo lo demás espera su turno.
struct Front<'a> {
    events: &'a Receiver<Event>,
    /// Lo que no se puede adelantar: se atiende después, en su orden.
    backlog: &'a mut VecDeque<Event>,
    /// Conexiones con algo en `backlog`: lo suyo ya no se adelanta.
    held: &'a mut HashSet<u64>,
    /// Las demás conexiones (la que ejecuta no está).
    clients: &'a mut HashMap<u64, Client>,
    /// Conexiones con bytes guardados, por orden de llegada.
    fed: &'a mut VecDeque<u64>,
    hall: Hall<'a>,
    /// La conexión que ejecuta.
    running: u64,
    /// Su cliente ha cerrado el socket.
    gone: bool,
    epoch: Instant,
    /// Última vez que se miró quién no se ha autenticado a tiempo.
    swept: Instant,
    /// Conexión cuya siguiente orden es un `KILL` para la que ejecuta.
    wants: Option<u64>,
}

impl Front<'_> {
    /// Atiende la cola sin esperar, con la puerta del motor.
    fn drain(&mut self, door: &mut dyn Door) {
        let mut logins = 0;
        while logins < LOGINS_PER_ASK {
            let Ok(event) = self.events.try_recv() else {
                break;
            };
            let (id, bytes) = match event {
                Event::Accepted(stream, peer) => {
                    // La que ejecuta no está entre las demás, y cuenta.
                    admit(&mut self.hall, self.clients, 1, stream, peer);
                    continue;
                }
                Event::Data(id, bytes) => (id, Some(bytes)),
                Event::Closed(id) => (id, None),
            };
            let again = |bytes: Option<Vec<u8>>| match bytes {
                Some(bytes) => Event::Data(id, bytes),
                None => Event::Closed(id),
            };
            if id == self.running {
                self.gone |= bytes.is_none();
            }
            if id == self.running || self.held.contains(&id) {
                self.held.insert(id);
                self.backlog.push_back(again(bytes));
                continue;
            }
            let Some(c) = self.clients.get_mut(&id) else {
                // Ya no está: se retiró sin haberse autenticado.
                continue;
            };
            match (c.conn.authenticated(), bytes) {
                (true, Some(bytes)) if !c.broken => {
                    absorb(c, &bytes);
                    if !c.fed {
                        c.fed = true;
                        self.fed.push_back(id);
                    }
                }
                // Cerrar una sesión deshace su transacción: eso toca datos, y espera.
                (true, bytes) => {
                    self.held.insert(id);
                    self.backlog.push_back(again(bytes));
                }
                (false, Some(bytes)) => {
                    logins += 1;
                    self.usher(id, &bytes, door);
                }
                // Sin sesión no hay nada que deshacer: se retira ya.
                (false, None) => {
                    self.clients.remove(&id);
                }
            }
        }
    }

    /// Bytes de una conexión que aún no se ha autenticado: su TLS y su saludo, por la
    /// puerta. Lo que envíe detrás de autenticarse se queda guardado en ella.
    fn usher(&mut self, id: u64, bytes: &[u8], door: &mut dyn Door) {
        let Some(c) = self.clients.get_mut(&id) else {
            return;
        };
        c.last = Instant::now();
        let mut step = match c.tls.is_some() {
            true => secure(c, bytes, |conn, plain| conn.login(&mut *door, plain)),
            false => c.conn.login(&mut *door, bytes),
        };
        flush(c);
        if step == Step::StartTls {
            step = start_tls(c, self.hall.tls, |conn, plain| conn.login(door, plain));
            flush(c);
        }
        if step == Step::Close {
            // No llegó a tener sesión. Al soltarla, su hilo de escritura envía lo que
            // quede (el error) y cierra el socket.
            self.clients.remove(&id);
        } else if c.conn.authenticated() && !c.fed {
            // Ya dentro: si envió órdenes detrás, se atienden en su turno.
            c.fed = true;
            self.fed.push_back(id);
        }
    }

    /// Mira la siguiente orden de las conexiones con bytes guardados. Un `KILL` para
    /// la que ejecuta se apunta, para cuando el motor pregunte. Un `SHOW PROCESSLIST`,
    /// un `SET` de sesión o un ping se responden por la puerta, uno por pregunta. Lo
    /// demás espera su turno.
    fn look(&mut self, door: &mut dyn Door) {
        if self.fed.is_empty() {
            return;
        }
        let target = self.running;
        let ids: Vec<u64> = self.fed.iter().copied().collect();
        for id in ids {
            let Some(c) = self.clients.get(&id) else {
                continue;
            };
            // Cada orden se mira una vez por sentencia.
            if c.broken || c.peeked == Some(target) {
                continue;
            }
            match c.conn.peek() {
                Peek::Processlist { .. } | Peek::Set | Peek::Ping => {
                    let others = self
                        .clients
                        .iter()
                        .filter(|(other, _)| **other != id)
                        .map(|(_, c)| process(c))
                        .collect();
                    if let Some(c) = self.clients.get_mut(&id) {
                        c.conn.glance(door, others);
                        flush(c);
                    }
                    // Su siguiente orden se mirará en la próxima pregunta.
                    return;
                }
                peek => {
                    if let Some(c) = self.clients.get_mut(&id) {
                        c.peeked = Some(target);
                    }
                    if matches!(peek, Peek::Kill { id: t, .. } if t == target) {
                        self.wants = Some(id);
                        return;
                    }
                }
            }
        }
    }

    /// Retira a quien no se ha autenticado a tiempo.
    fn sweep(&mut self) {
        let now = Instant::now();
        if now.duration_since(self.swept) < SWEEP {
            return;
        }
        self.swept = now;
        let limit = self.hall.config.handshake_timeout;
        self.clients
            .retain(|_, c| c.conn.authenticated() || now.duration_since(c.opened) <= limit);
    }
}

impl Watch for Front<'_> {
    fn now_ms(&mut self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn attend(&mut self, door: &mut dyn Door) {
        self.drain(door);
        self.sweep();
        self.look(door);
    }

    fn abandoned(&mut self) -> bool {
        self.gone
    }

    fn killer(&mut self) -> Option<&Session> {
        // Cada petición se enseña una vez: si no puede cortarla, no vuelve a preguntar.
        let id = self.wants.take()?;
        self.clients.get(&id)?.conn.session()
    }

    fn processes(&mut self) -> Vec<Process> {
        self.clients.values().map(process).collect()
    }
}

/// Una conexión, para `SHOW PROCESSLIST`.
fn process(c: &Client) -> Process {
    let since = match (c.conn.authenticated(), c.waiting) {
        (false, _) => c.opened,
        (true, Some(since)) => since,
        (true, None) => c.last,
    };
    let p = Process::new(
        u64::from(c.conn.id()),
        c.conn.host(),
        c.conn.session(),
        since.elapsed().as_secs(),
    );
    match c.conn.waiting() {
        true => p.waiting(c.conn.waiting_text()),
        false => p,
    }
}

/// Bytes de una conexión que llegan mientras el motor ejecuta la sentencia de otra: se
/// descifran y se guardan en ella, sin ejecutar nada.
fn absorb(c: &mut Client, bytes: &[u8]) {
    c.last = Instant::now();
    // Con bytes nuevos, su siguiente orden puede ser otra: se vuelve a mirar.
    c.peeked = None;
    match decrypt(c, bytes) {
        Ok(plain) => c.conn.feed(&plain),
        Err(()) => c.broken = true,
    }
    flush(c);
}

/// El servidor en marcha.
pub struct Server {
    node: Node,
    config: Config,
    tls: Arc<rustls::ServerConfig>,
    addr: SocketAddr,
    clients: HashMap<u64, Client>,
    events: Receiver<Event>,
    /// Lo que llegó durante una sentencia y no se pudo adelantar.
    backlog: VecDeque<Event>,
    held: HashSet<u64>,
    /// Conexiones con bytes guardados durante una sentencia de otra.
    fed: VecDeque<u64>,
    sender: Sender<Event>,
    stop: Arc<AtomicBool>,
    next_id: u64,
    started: Instant,
    maintenance: Maintenance,
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Server({}, {} clientes)", self.addr, self.clients.len())
    }
}

/// Host con el que se elige la cuenta: la propia máquina es `localhost`.
fn host_of(addr: &SocketAddr) -> String {
    let ip = match addr.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        ip => ip,
    };
    if ip.is_loopback() {
        "localhost".to_string()
    } else {
        ip.to_string()
    }
}

/// Reto de autenticación: bytes aleatorios de la fuente del sistema, sin ceros (el
/// saludo lo envía terminado en cero).
fn nonce() -> [u8; 20] {
    nonce_from(|bytes| Entropy::System.fill(bytes))
}

/// El reto, con los bytes que da `fill`: los que salen a cero se piden otra vez.
fn nonce_from(mut fill: impl FnMut(&mut [u8])) -> [u8; 20] {
    let mut n = [0u8; 20];
    fill(&mut n);
    for b in &mut n {
        while *b == 0 {
            let mut one = [0u8; 1];
            fill(&mut one);
            *b = one[0];
        }
    }
    n
}

/// Rechaza una conexión con un error, sin atenderla.
fn refuse(mut stream: TcpStream, code: u16, message: &str) {
    let mut m = Vec::new();
    Error::new(code, message).encode(&mut m);
    let mut wire = Vec::new();
    write_message(&m, &mut 0, &mut wire);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let _ = stream.write_all(&wire);
    let _ = stream.shutdown(Shutdown::Both);
}

impl Server {
    /// Arranca sobre un nodo abierto: carga el certificado y empieza a escuchar.
    pub fn start(node: Node, config: Config) -> Result<Server, ServerError> {
        let tls = tls_config(&config.tls_cert, &config.tls_key)?;
        let listener =
            TcpListener::bind(config.listen).map_err(|e| ServerError::Listen(config.listen, e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| ServerError::Listen(config.listen, e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| ServerError::Listen(addr, e))?;
        let (sender, events) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, flag) = (sender.clone(), Arc::clone(&stop));
        thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        if tx.send(Event::Accepted(stream, peer)).is_err() {
                            return;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(100)),
                }
            }
        });
        Ok(Server {
            started: Instant::now(),
            maintenance: Maintenance::new(config.maintenance, 0),
            node,
            config,
            tls,
            addr,
            clients: HashMap::new(),
            events,
            backlog: VecDeque::new(),
            held: HashSet::new(),
            fed: VecDeque::new(),
            sender,
            stop,
            next_id: 0,
        })
    }

    /// Dirección en la que escucha (con el puerto que le tocó si se pidió el 0).
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Ponerlo a `true` para el servidor: [`Server::run`] termina con una parada
    /// ordenada.
    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    /// Atiende a los clientes hasta que se pide parar. Entonces cierra las conexiones
    /// (sus transacciones se deshacen) y deja el nodo en disco con un checkpoint.
    pub fn run(mut self) -> Result<(), ServerError> {
        while !self.stop.load(Ordering::Relaxed) {
            self.node.engine.set_now(now_ms());
            self.settle();
            let first = match self.next_queued() {
                Some(event) => Some(event),
                None => match self.events.recv_timeout(Duration::from_millis(50)) {
                    Ok(event) => Some(event),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => break,
                },
            };
            if let Some(event) = first {
                self.node.engine.set_now(now_ms());
                self.handle(event);
                // Lo que ya esté en la cola, antes de mirar los relojes.
                loop {
                    self.settle();
                    match self.next_queued().or_else(|| self.events.try_recv().ok()) {
                        Some(event) => self.handle(event),
                        None => break,
                    }
                }
                self.resume_waiters();
                self.settle();
            }
            self.node.engine.set_now(now_ms());
            self.tick();
            // Las tareas de fondo, entre sentencias. Lo que suelten (bloqueos de una
            // purga, por ejemplo) puede dejar pasar a quien esperaba.
            let now = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let log = self.maintenance.run(&mut self.node.engine, now, now_ms());
            for line in log {
                crate::log::line(&line);
            }
        }
        let ids: Vec<u64> = self.clients.keys().copied().collect();
        for id in ids {
            self.close(id);
        }
        self.node.shutdown().map_err(ServerError::Node)
    }

    /// Lo siguiente de lo que una sentencia en curso dejó sin atender.
    fn next_queued(&mut self) -> Option<Event> {
        let event = self.backlog.pop_front();
        if self.backlog.is_empty() {
            self.held.clear();
        }
        event
    }

    /// Atiende a las conexiones cuyos bytes se guardaron mientras el motor ejecutaba
    /// la sentencia de otra. Lo que ejecuten ahora puede guardar los de otras.
    fn settle(&mut self) {
        while let Some(id) = self.fed.pop_front() {
            let Some(c) = self.clients.get_mut(&id) else {
                continue;
            };
            c.fed = false;
            match c.broken {
                true => self.close(id),
                false => self.data(id, &[]),
            }
        }
    }

    /// Hace algo con una conexión y el motor. Mientras dura, la conexión no está entre
    /// las demás y un [`Front`] vigila las sentencias que ejecute.
    fn drive(
        &mut self,
        id: u64,
        f: impl FnOnce(&mut Client, &mut Node, &mut dyn Watch) -> Step,
    ) -> Option<Step> {
        let mut c = self.clients.remove(&id)?;
        // Va a leer su siguiente orden: lo que se miró ya no vale.
        c.peeked = None;
        let mut front = Front {
            events: &self.events,
            backlog: &mut self.backlog,
            held: &mut self.held,
            clients: &mut self.clients,
            fed: &mut self.fed,
            hall: Hall {
                config: &self.config,
                tls: &self.tls,
                sender: &self.sender,
                next_id: &mut self.next_id,
            },
            running: id,
            gone: false,
            epoch: self.started,
            swept: Instant::now(),
            wants: None,
        };
        let step = f(&mut c, &mut self.node, &mut front);
        self.clients.insert(id, c);
        Some(step)
    }

    /// Un `KILL` de la conexión `by` a la conexión `target`.
    fn kill(&mut self, by: u64, target: u64, query: bool) {
        let session = |id: u64| self.clients.get(&id).and_then(|c| c.conn.session());
        let allowed = match (session(by), session(target)) {
            (Some(b), Some(t)) => self.node.engine.may_kill(b, t),
            _ => false,
        };
        // Una que no existe y una que no puede cortar se dicen igual: no se revela qué
        // conexiones hay.
        let verdict = match (allowed, by == target) {
            (false, _) => Verdict::Unknown,
            (true, true) => Verdict::Own,
            (true, false) => Verdict::Done,
        };
        if verdict == Verdict::Done {
            let waiting = self.clients.get(&target).is_some_and(|c| c.conn.waiting());
            if !query {
                self.close(target);
            } else if waiting {
                let step = self.drive(target, |c, node, watch| {
                    c.conn.cancel_wait(&mut node.engine, Cancel::Killed, watch)
                });
                if let Some(step) = step {
                    self.after(target, step);
                }
                self.resume_waiters();
            }
        }
        let step = self.drive(by, |c, node, watch| {
            c.conn.killed(&mut node.engine, verdict, watch)
        });
        match (step, verdict == Verdict::Own && !query) {
            // Se cortó a sí misma entera: se le dice y se cierra.
            (Some(_), true) => self.close(by),
            (Some(step), false) => self.after(by, step),
            (None, _) => {}
        }
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Accepted(stream, peer) => self.accept(stream, peer),
            Event::Data(id, bytes) => self.data(id, &bytes),
            Event::Closed(id) => self.close(id),
        }
    }

    fn accept(&mut self, stream: TcpStream, peer: SocketAddr) {
        let mut hall = Hall {
            config: &self.config,
            tls: &self.tls,
            sender: &self.sender,
            next_id: &mut self.next_id,
        };
        admit(&mut hall, &mut self.clients, 0, stream, peer);
    }

    fn data(&mut self, id: u64, bytes: &[u8]) {
        let step = self.drive(id, |c, node, watch| {
            if !bytes.is_empty() {
                c.last = Instant::now();
            }
            match c.tls.is_some() {
                true => secure(c, bytes, |conn, plain| {
                    conn.receive_watched(&mut node.engine, plain, watch)
                }),
                false => c.conn.receive_watched(&mut node.engine, bytes, watch),
            }
        });
        if let Some(step) = step {
            self.after(id, step);
        }
    }

    /// Envía lo pendiente y hace lo que la conexión pide.
    fn after(&mut self, id: u64, mut step: Step) {
        let Some(c) = self.clients.get_mut(&id) else {
            return;
        };
        flush(c);
        if step == Step::StartTls {
            // En el saludo no se ejecuta nada: no hay sentencia que vigilar.
            let engine = &mut self.node.engine;
            step = start_tls(c, &self.tls, |conn, plain| conn.receive(engine, plain));
            flush(c);
        }
        match step {
            Step::Wait(_) => c.waiting = Some(Instant::now()),
            Step::Close => self.close(id),
            Step::Kill { id: target, query } => {
                c.waiting = None;
                self.kill(id, target, query);
            }
            _ => c.waiting = None,
        }
    }

    /// Vuelve a intentar las sentencias que esperaban a otra transacción, mientras
    /// alguna avance.
    fn resume_waiters(&mut self) {
        loop {
            let mut progress = false;
            let ids: Vec<u64> = self
                .clients
                .iter()
                .filter(|(_, c)| c.waiting.is_some())
                .map(|(id, _)| *id)
                .collect();
            for id in ids {
                let Some(since) = self.clients.get(&id).map(|c| c.waiting) else {
                    continue;
                };
                let Some(step) = self.drive(id, |c, node, watch| {
                    c.conn.resume_watched(&mut node.engine, watch)
                }) else {
                    continue;
                };
                progress |= !matches!(step, Step::Wait(_));
                self.after(id, step);
                // Sigue esperando desde que empezó, no desde ahora.
                if let Some(c) = self.clients.get_mut(&id)
                    && c.waiting.is_some()
                {
                    c.waiting = since;
                }
            }
            if !progress {
                return;
            }
        }
    }

    /// Los relojes: quien no se autentica a tiempo, quien espera demasiado un bloqueo y
    /// quien lleva demasiado sin decir nada.
    fn tick(&mut self) {
        let now = Instant::now();
        let ids: Vec<u64> = self.clients.keys().copied().collect();
        let mut cancelled = false;
        for id in ids {
            let Some(c) = self.clients.get_mut(&id) else {
                continue;
            };
            if !c.conn.authenticated() {
                if now.duration_since(c.opened) > self.config.handshake_timeout {
                    self.close(id);
                }
                continue;
            }
            if let Some(since) = c.waiting {
                if now.duration_since(since) > self.config.lock_wait_timeout {
                    let step = self.drive(id, |c, node, watch| {
                        c.conn.cancel_wait(&mut node.engine, Cancel::Timeout, watch)
                    });
                    if let Some(step) = step {
                        self.after(id, step);
                    }
                    cancelled = true;
                }
                continue;
            }
            let idle = c.conn.session().map_or(28_800, |s| s.wait_timeout());
            if now.duration_since(c.last) > Duration::from_secs(idle) {
                self.close(id);
            }
        }
        if cancelled {
            self.resume_waiters();
        }
    }

    /// Cierra una conexión: su transacción se deshace y, al soltar la cola de salida,
    /// su hilo de escritura envía lo que quede y cierra el socket.
    fn close(&mut self, id: u64) {
        if let Some(mut c) = self.clients.remove(&id) {
            flush(&mut c);
            c.conn.close(&mut self.node.engine);
            self.resume_waiters();
        }
    }
}

/// Acepta una conexión nueva, si cabe: le envía el saludo y la deja entre `clients`.
/// `apart` son las conexiones que hay y no están entre ellas.
fn admit(
    hall: &mut Hall<'_>,
    clients: &mut HashMap<u64, Client>,
    apart: usize,
    stream: TcpStream,
    peer: SocketAddr,
) {
    // `ER_CON_COUNT_ERROR`.
    if clients.len() + apart >= hall.config.max_connections {
        return refuse(stream, 1040, "demasiadas conexiones");
    }
    let unauthenticated = clients.values().filter(|c| !c.conn.authenticated()).count();
    if unauthenticated >= hall.config.max_unauthenticated {
        return refuse(stream, 1040, "demasiadas conexiones sin autenticar");
    }
    // En algunos sistemas el socket aceptado hereda el modo sin bloqueo del que
    // escucha: los hilos que leen y escriben lo necesitan con bloqueo.
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let _ = stream.set_nodelay(true);
    let (Ok(mut reader), Ok(mut writer)) = (stream.try_clone(), stream.try_clone()) else {
        return;
    };
    *hall.next_id += 1;
    let id = *hall.next_id;
    let events = hall.sender.clone();
    thread::spawn(move || {
        let mut buf = vec![0u8; 16 << 10];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if events.send(Event::Data(id, buf[..n].to_vec())).is_err() {
                        return;
                    }
                }
            }
        }
        let _ = events.send(Event::Closed(id));
    });
    let (out, bytes) = mpsc::channel::<Vec<u8>>();
    thread::spawn(move || {
        for chunk in bytes {
            if writer.write_all(&chunk).is_err() {
                break;
            }
        }
        // Sin más que escribir: se cierra el socket, y el hilo que lee termina.
        let _ = writer.shutdown(Shutdown::Both);
    });
    let conn = Connection::new(id as u32, nonce(), &host_of(&peer), true);
    let now = Instant::now();
    let mut client = Client {
        conn,
        tls: None,
        negotiating: false,
        out,
        opened: now,
        last: now,
        waiting: None,
        fed: false,
        peeked: None,
        broken: false,
    };
    flush(&mut client);
    clients.insert(id, client);
}

/// La conexión pidió pasar a TLS: lo empieza con lo que llegó detrás del
/// `SSLRequest`, que es ya el saludo TLS.
fn start_tls(
    c: &mut Client,
    config: &Arc<rustls::ServerConfig>,
    deliver: impl FnOnce(&mut Connection, &[u8]) -> Step,
) -> Step {
    let early = c.conn.take_tls_bytes();
    let Ok(mut tls) = rustls::ServerConnection::new(Arc::clone(config)) else {
        return Step::Close;
    };
    // Sin su límite de 64 KiB: un resultado se le da entero y sale entero. Lo que cabe
    // en memoria ya lo acota el resultado mismo.
    tls.set_buffer_limit(None);
    c.tls = Some(Box::new(tls));
    c.negotiating = true;
    secure(c, &early, deliver)
}

/// Bytes cifrados que llegan del socket: pasan por TLS y lo que sale en claro se
/// entrega a la conexión con `deliver`.
fn secure(
    c: &mut Client,
    bytes: &[u8],
    deliver: impl FnOnce(&mut Connection, &[u8]) -> Step,
) -> Step {
    let Ok(plain) = decrypt(c, bytes) else {
        // Lo que TLS tenga que decir del error (una alerta) aún se envía.
        return Step::Close;
    };
    let Some(tls) = &c.tls else {
        return Step::Close;
    };
    if c.negotiating && !tls.is_handshaking() {
        c.negotiating = false;
        c.conn.tls_started();
    }
    if c.negotiating {
        return Step::Continue;
    }
    deliver(&mut c.conn, &plain)
}

/// Lo que traen en claro esos bytes del socket. Sin TLS, ellos mismos.
fn decrypt(c: &mut Client, mut bytes: &[u8]) -> Result<Vec<u8>, ()> {
    let Some(tls) = &mut c.tls else {
        return Ok(bytes.to_vec());
    };
    let mut plain = Vec::new();
    while !bytes.is_empty() {
        if tls.read_tls(&mut bytes).is_err() || tls.process_new_packets().is_err() {
            return Err(());
        }
        let mut chunk = [0u8; 4096];
        loop {
            match tls.reader().read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => plain.extend_from_slice(&chunk[..n]),
            }
        }
    }
    Ok(plain)
}

/// Envía al cliente lo que la conexión tenga para él, por TLS si ya lo hay.
fn flush(c: &mut Client) {
    let out = c.conn.take_output();
    let Some(tls) = &mut c.tls else {
        if !out.is_empty() {
            let _ = c.out.send(out);
        }
        return;
    };
    if !out.is_empty() {
        let _ = tls.writer().write_all(&out);
    }
    let mut wire = Vec::new();
    while tls.wants_write() {
        if tls.write_tls(&mut wire).is_err() {
            break;
        }
    }
    if !wire.is_empty() {
        let _ = c.out.send(wire);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_nonces() {
        let host = |addr: &str| host_of(&addr.parse().unwrap());
        // La propia máquina es `localhost`, se llegue por donde se llegue.
        assert_eq!(host("127.0.0.1:5000"), "localhost");
        assert_eq!(host("127.9.9.9:1"), "localhost");
        assert_eq!(host("[::1]:5000"), "localhost");
        assert_eq!(host("[::ffff:127.0.0.1]:5000"), "localhost");
        // Las demás, su dirección; una IPv4 que llega por un socket IPv6, como IPv4.
        assert_eq!(host("10.1.2.3:5000"), "10.1.2.3");
        assert_eq!(host("[::ffff:10.1.2.3]:5000"), "10.1.2.3");
        assert_eq!(host("[2001:db8::1]:5000"), "2001:db8::1");
        // El reto no lleva ceros y no se repite.
        let a = nonce();
        assert!(a.iter().all(|b| *b != 0));
        assert_ne!(a, nonce());
        // Una fuente que da ceros: cada cero se pide otra vez hasta que no lo es.
        let mut calls = 0u8;
        let n = nonce_from(|bytes| {
            calls += 1;
            bytes.fill(if calls.is_multiple_of(3) { calls } else { 0 });
        });
        assert!(n.iter().all(|b| *b != 0), "{n:?}");
    }
}
