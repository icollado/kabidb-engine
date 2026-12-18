//! El servidor: escucha TCP, TLS y el bucle que atiende las conexiones. Ver "Diseño del
//! hito 8b".
//!
//! **Un hilo del motor** tiene el nodo y todas las conexiones, y es el único que toca
//! datos. Un hilo acepta conexiones, y cada conexión tiene un hilo que lee de su socket
//! y otro que escribe: solo mueven bytes. Todo llega al hilo del motor por una cola.
//!
//! TLS lo lleva el hilo del motor con `rustls`, que no hace E/S: los bytes del socket
//! entran en TLS y lo que sale en claro va a la conexión ([`crate::conn`]).

use crate::conn::{Connection, Step};
use crate::maintenance::{Maintenance, Settings};
use crate::node::{DEFAULT_MEMORY, Node, NodeError, now_ms};
use kabi_storage::Entropy;
use kabi_wire::packet::write_message;
use kabi_wire::reply::Error;
use kabi_wire::tls::Fingerprint;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashMap;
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
}

/// El servidor en marcha.
pub struct Server {
    node: Node,
    config: Config,
    tls: Arc<rustls::ServerConfig>,
    addr: SocketAddr,
    clients: HashMap<u64, Client>,
    events: Receiver<Event>,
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
            match self.events.recv_timeout(Duration::from_millis(50)) {
                Ok(event) => {
                    self.node.engine.set_now(now_ms());
                    self.handle(event);
                    // Lo que ya esté en la cola, antes de mirar los relojes.
                    while let Ok(event) = self.events.try_recv() {
                        self.handle(event);
                    }
                    self.resume_waiters();
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            self.node.engine.set_now(now_ms());
            self.tick();
            // Las tareas de fondo, entre sentencias. Lo que suelten (bloqueos de una
            // purga, por ejemplo) puede dejar pasar a quien esperaba.
            let now = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let log = self.maintenance.run(&mut self.node.engine, now, now_ms());
            for line in log {
                eprintln!("kabid: {line}");
            }
        }
        let ids: Vec<u64> = self.clients.keys().copied().collect();
        for id in ids {
            self.close(id);
        }
        self.node.shutdown().map_err(ServerError::Node)
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Accepted(stream, peer) => self.accept(stream, peer),
            Event::Data(id, bytes) => self.data(id, &bytes),
            Event::Closed(id) => self.close(id),
        }
    }

    fn accept(&mut self, stream: TcpStream, peer: SocketAddr) {
        // `ER_CON_COUNT_ERROR`.
        if self.clients.len() >= self.config.max_connections {
            return refuse(stream, 1040, "demasiadas conexiones");
        }
        let unauthenticated = self
            .clients
            .values()
            .filter(|c| !c.conn.authenticated())
            .count();
        if unauthenticated >= self.config.max_unauthenticated {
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
        self.next_id += 1;
        let id = self.next_id;
        let events = self.sender.clone();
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
        };
        flush(&mut client);
        self.clients.insert(id, client);
    }

    fn data(&mut self, id: u64, bytes: &[u8]) {
        let Some(c) = self.clients.get_mut(&id) else {
            return;
        };
        c.last = Instant::now();
        let step = match c.tls.is_some() {
            true => secure(c, &mut self.node, bytes),
            false => c.conn.receive(&mut self.node.engine, bytes),
        };
        self.after(id, step);
    }

    /// Envía lo pendiente y hace lo que la conexión pide.
    fn after(&mut self, id: u64, mut step: Step) {
        let Some(c) = self.clients.get_mut(&id) else {
            return;
        };
        flush(c);
        if step == Step::StartTls {
            // Lo que llegó detrás del `SSLRequest` es ya el saludo TLS.
            let early = c.conn.take_tls_bytes();
            let mut tls = match rustls::ServerConnection::new(Arc::clone(&self.tls)) {
                Ok(t) => t,
                Err(_) => return self.close(id),
            };
            // Sin su límite de 64 KiB: un resultado se le da entero y sale entero. Lo
            // que cabe en memoria ya lo acota el resultado mismo.
            tls.set_buffer_limit(None);
            c.tls = Some(Box::new(tls));
            c.negotiating = true;
            step = secure(c, &mut self.node, &early);
            flush(c);
        }
        match step {
            Step::Wait(_) => c.waiting = Some(Instant::now()),
            Step::Close => self.close(id),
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
                let Some(c) = self.clients.get_mut(&id) else {
                    continue;
                };
                let since = c.waiting;
                let step = c.conn.resume(&mut self.node.engine);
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
                    let step = c.conn.cancel_wait(&mut self.node.engine);
                    self.after(id, step);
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

/// Bytes cifrados que llegan del socket: pasan por TLS y lo que sale en claro va a la
/// conexión.
fn secure(c: &mut Client, node: &mut Node, mut bytes: &[u8]) -> Step {
    let Some(tls) = &mut c.tls else {
        return Step::Close;
    };
    let mut plain = Vec::new();
    while !bytes.is_empty() {
        if tls.read_tls(&mut bytes).is_err() || tls.process_new_packets().is_err() {
            // Lo que TLS tenga que decir del error (una alerta) aún se envía.
            return Step::Close;
        }
        let mut chunk = [0u8; 4096];
        loop {
            match tls.reader().read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => plain.extend_from_slice(&chunk[..n]),
            }
        }
    }
    if c.negotiating && !tls.is_handshaking() {
        c.negotiating = false;
        c.conn.tls_started();
    }
    if c.negotiating {
        return Step::Continue;
    }
    c.conn.receive(&mut node.engine, &plain)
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
