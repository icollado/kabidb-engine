//! El servidor de verdad, en un puerto libre, con clientes TCP hechos con el códec y
//! `rustls` (hito 8b).

use kabi_server::node::{self, MIN_MEMORY, Node};
use kabi_server::server::{Config, Server, tls_config};
use kabi_wire::auth::{PLUGIN, scramble};
use kabi_wire::caps::{self, Caps};
use kabi_wire::command::Command;
use kabi_wire::handshake::{Handshake, Hello, Response, decode_more_data};
use kabi_wire::packet::{Framer, write_message};
use kabi_wire::reply::Reply;
use kabi_wire::value::decode_text_row;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const PW: &str = "correct horse battery";
const CLIENT: u32 = caps::PROTOCOL_41
    | caps::PLUGIN_AUTH
    | caps::SECURE_CONNECTION
    | caps::PLUGIN_AUTH_LENENC_CLIENT_DATA
    | caps::TRANSACTIONS
    | caps::DEPRECATE_EOF;

/// Directorio temporal que se borra al terminar.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("kabid-server-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        Dir(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Un servidor en marcha en su hilo.
struct Running {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    dir: PathBuf,
}

impl Running {
    fn start(dir: &Path, tune: impl FnOnce(&mut Config)) -> Running {
        let mut config = Config::default_for(dir);
        config.listen = "127.0.0.1:0".parse().unwrap();
        config.memory = MIN_MEMORY;
        tune(&mut config);
        let node = Node::open(dir, config.memory).unwrap();
        let server = Server::start(node, config).unwrap();
        let (addr, stop) = (server.local_addr(), server.stop_handle());
        let thread = thread::spawn(move || server.run().unwrap());
        Running {
            addr,
            stop,
            thread: Some(thread),
            dir: dir.to_path_buf(),
        }
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop();
    }
}

enum Io {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

/// Cliente TCP.
struct Client {
    io: Io,
    caps: Caps,
    seq: u8,
    framer: Framer,
    nonce: [u8; 20],
}

type Rows = Vec<Vec<Option<String>>>;

impl Client {
    /// Conecta y lee el primer mensaje: el saludo, o el error de un servidor lleno.
    fn connect(addr: SocketAddr) -> Result<Client, u16> {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut c = Client {
            io: Io::Plain(stream),
            caps: Caps(CLIENT),
            seq: 0,
            framer: Framer::new(1 << 26),
            nonce: [0; 20],
        };
        let first = c.read().expect("saludo");
        if first[0] == 0xFF {
            let Reply::Error(e) = Reply::decode(&first, c.caps).unwrap() else {
                unreachable!()
            };
            return Err(e.code);
        }
        let hello = Handshake::decode(&first).unwrap();
        assert!(hello.caps.has(caps::SSL));
        c.nonce = hello.nonce;
        Ok(c)
    }

    /// El siguiente mensaje del servidor; `None` si cerró.
    fn read(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(m) = self.framer.next(&mut self.seq).unwrap() {
                return Some(m);
            }
            let mut buf = [0u8; 8192];
            let n = match &mut self.io {
                Io::Plain(s) => s.read(&mut buf),
                Io::Tls(s) => s.read(&mut buf),
            };
            match n {
                Ok(0) | Err(_) => return None,
                Ok(n) => self.framer.feed(&buf[..n]),
            }
        }
    }

    /// `true` si el servidor aún no le ha enviado nada que no haya leído.
    fn silent(&mut self) -> bool {
        let s = match &mut self.io {
            Io::Plain(s) => &*s,
            Io::Tls(s) => &s.sock,
        };
        s.set_nonblocking(true).unwrap();
        let quiet =
            matches!(s.peek(&mut [0u8; 1]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock);
        s.set_nonblocking(false).unwrap();
        quiet
    }

    fn write(&mut self, message: &[u8]) {
        let mut wire = Vec::new();
        write_message(message, &mut self.seq, &mut wire);
        let r = match &mut self.io {
            Io::Plain(s) => s.write_all(&wire),
            Io::Tls(s) => s.write_all(&wire).and_then(|()| s.flush()),
        };
        // Si el servidor ya cerró, se ve al leer.
        let _ = r;
    }

    /// Pasa a TLS, verificando el certificado del nodo. El `SSLRequest` y el saludo TLS
    /// salen en la misma escritura, como puede llegarle a un servidor de verdad.
    fn start_tls(&mut self, dir: &Path) {
        self.caps = Caps(self.caps.0 | caps::SSL);
        let mut ssl = Vec::new();
        Hello {
            caps: self.caps,
            max_packet: 1 << 24,
            charset: 255,
        }
        .encode_ssl_request(&mut ssl);
        let mut wire = Vec::new();
        write_message(&ssl, &mut self.seq, &mut wire);
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(dir.join("tls/server.crt")).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from("localhost").unwrap();
        let mut tls = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        tls.write_tls(&mut wire).unwrap();
        let Io::Plain(stream) = &mut self.io else {
            panic!("ya hay TLS");
        };
        stream.write_all(&wire).unwrap();
        let stream = stream.try_clone().unwrap();
        self.io = Io::Tls(Box::new(rustls::StreamOwned::new(tls, stream)));
    }

    /// Entra con la respuesta al reto y, si el servidor la pide, la contraseña. Devuelve
    /// qué camino fue (3 la rápida, 4 la completa, 0 sin contraseña) o el error.
    fn login(&mut self, user: &str, password: &str) -> Result<u8, u16> {
        let r = Response {
            hello: Hello {
                caps: self.caps,
                max_packet: 1 << 24,
                charset: 255,
            },
            user: user.to_string(),
            auth: scramble(password.as_bytes(), &self.nonce),
            database: None,
            plugin: Some(PLUGIN.to_string()),
            attrs: Vec::new(),
            zstd_level: None,
        };
        let mut m = Vec::new();
        r.encode(&mut m);
        self.write(&m);
        let mut path = 0;
        loop {
            let got = self.read().ok_or(0u16)?;
            if let Ok(data) = decode_more_data(&got) {
                path = data[0];
                if path == 4 {
                    let mut pw = password.as_bytes().to_vec();
                    pw.push(0);
                    self.write(&pw);
                }
                continue;
            }
            return match Reply::decode(&got, self.caps).unwrap() {
                Reply::Ok(_) => Ok(path),
                Reply::Error(e) => Err(e.code),
                other => panic!("{other:?}"),
            };
        }
    }

    /// Envía una sentencia sin esperar la respuesta.
    fn send_query(&mut self, sql: &str) {
        let mut m = Vec::new();
        Command::Query {
            sql: sql.to_string(),
            attrs: Vec::new(),
        }
        .encode(self.caps, &mut m);
        self.seq = 0;
        self.write(&m);
    }

    /// Lee la respuesta a una sentencia: sus filas (ninguna si no las da) o su error.
    fn result(&mut self) -> Result<Rows, u16> {
        let first = self.read().ok_or(0u16)?;
        match first[0] {
            0x00 => return Ok(Vec::new()),
            0xFF => {
                let Reply::Error(e) = Reply::decode(&first, self.caps).unwrap() else {
                    unreachable!()
                };
                return Err(e.code);
            }
            _ => {}
        }
        let columns = usize::from(first[0]);
        for _ in 0..columns {
            self.read().ok_or(0u16)?;
        }
        let mut rows = Vec::new();
        loop {
            let m = self.read().ok_or(0u16)?;
            if m[0] == 0xFE && m.len() < 9 {
                return Ok(rows);
            }
            let row = decode_text_row(&m, columns).unwrap();
            rows.push(
                row.into_iter()
                    .map(|v| v.map(|b| String::from_utf8(b).unwrap()))
                    .collect(),
            );
        }
    }

    fn query(&mut self, sql: &str) -> Result<Rows, u16> {
        self.send_query(sql);
        self.result()
    }

    fn ok(&mut self, sql: &str) {
        self.query(sql)
            .unwrap_or_else(|e| panic!("{sql}: error {e}"));
    }

    fn one(&mut self, sql: &str) -> String {
        self.query(sql)
            .unwrap_or_else(|e| panic!("{sql}: error {e}"))[0][0]
            .clone()
            .unwrap_or_else(|| "NULL".to_string())
    }
}

/// Un nodo recién inicializado y un servidor sobre él.
fn server(tune: impl FnOnce(&mut Config)) -> (Dir, Running) {
    let dir = Dir::new();
    node::init(&dir.0, Some(PW)).unwrap();
    let running = Running::start(&dir.0, tune);
    (dir, running)
}

/// Cliente de `root` con TLS.
fn root(s: &Running) -> Client {
    let mut c = Client::connect(s.addr).unwrap();
    c.start_tls(&s.dir);
    c.login("root", PW).unwrap();
    c
}

#[test]
fn clients_connect_with_and_without_tls() {
    let (_dir, s) = server(|_| {});
    // Sin TLS y sin haber entrado antes: la contraseña no se acepta.
    let mut plain = Client::connect(s.addr).unwrap();
    assert_eq!(plain.login("root", PW), Err(3159));
    assert_eq!(plain.read(), None);
    // Con TLS, la primera vez va la contraseña.
    let mut c = Client::connect(s.addr).unwrap();
    c.start_tls(&s.dir);
    assert_eq!(c.login("root", PW), Ok(4));
    assert_eq!(c.one("select current_user()"), "root@localhost");
    c.ok("create database app");
    c.ok("use app");
    c.ok("create table t (id int primary key, v varchar(20))");
    c.ok("insert into t values (1, 'uno'), (2, null)");
    assert_eq!(
        c.query("select id, v from t order by id").unwrap(),
        [
            [Some("1".to_string()), Some("uno".to_string())],
            [Some("2".to_string()), None]
        ]
    );
    assert_eq!(c.query("select * from nope"), Err(1146));
    // Un resultado grande cruza muchos registros de TLS.
    c.ok("create table big (id int primary key, v varchar(3000))");
    let long = "x".repeat(3000);
    for i in 0..100 {
        c.ok(&format!("insert into big values ({i}, '{long}')"));
    }
    let rows = c.query("select v from big").unwrap();
    assert_eq!(rows.len(), 100);
    assert!(rows.iter().all(|r| r[0].as_deref() == Some(long.as_str())));
    // Desde ahora basta la respuesta al reto, también sin TLS.
    let mut plain = Client::connect(s.addr).unwrap();
    assert_eq!(plain.login("root", PW), Ok(3));
    assert_eq!(plain.one("select count(*) from app.t"), "2");
    let mut tls = Client::connect(s.addr).unwrap();
    tls.start_tls(&s.dir);
    assert_eq!(tls.login("root", PW), Ok(3));
    // Contraseña equivocada, con TLS.
    let mut bad = Client::connect(s.addr).unwrap();
    bad.start_tls(&s.dir);
    assert_eq!(bad.login("root", "no es esta, ni de lejos"), Err(1045));
    assert_eq!(bad.read(), None);
    // Las conexiones abiertas siguen bien.
    assert_eq!(c.one("select 1 + 1"), "2");
    assert_eq!(tls.one("select v from app.t where id = 1"), "uno");
}

#[test]
fn bad_tls_closes_the_connection() {
    let (_dir, s) = server(|_| {});
    // Un SSLRequest y, detrás, algo que no es TLS: ni se interpreta ni tumba el servidor.
    let mut c = Client::connect(s.addr).unwrap();
    let mut ssl = Vec::new();
    Hello {
        caps: Caps(CLIENT | caps::SSL),
        max_packet: 1 << 24,
        charset: 255,
    }
    .encode_ssl_request(&mut ssl);
    c.write(&ssl);
    let mut query = Vec::new();
    Command::Query {
        sql: "create database colada".into(),
        attrs: Vec::new(),
    }
    .encode(c.caps, &mut query);
    c.write(&query);
    // Lo que responde es una alerta de TLS, no un mensaje del protocolo, y cierra.
    let Io::Plain(stream) = &mut c.io else {
        unreachable!()
    };
    let mut alert = Vec::new();
    stream.read_to_end(&mut alert).unwrap();
    assert!(alert.first().is_none_or(|b| *b == 0x15), "{alert:?}");
    // Un cliente que no se fía del certificado no llega a hablar.
    let mut c = Client::connect(s.addr).unwrap();
    let other = Dir::new();
    node::init(&other.0, Some(PW)).unwrap();
    c.start_tls(&other.0);
    assert!(c.login("root", PW).is_err());
    let mut ok = root(&s);
    assert_eq!(
        ok.one("select count(*) from information_schema.schemata"),
        "1"
    );
}

#[test]
fn statements_wait_for_locks() {
    let (_dir, s) = server(|c| c.lock_wait_timeout = Duration::from_millis(600));
    let mut a = root(&s);
    a.ok("create database app");
    a.ok("create table app.t (id int primary key, v int)");
    a.ok("insert into app.t values (1, 0)");
    let mut b = root(&s);
    a.ok("begin");
    a.ok("update app.t set v = 1 where id = 1");
    // B quiere la misma fila: espera, y al confirmar A termina.
    b.send_query("update app.t set v = v + 10 where id = 1");
    thread::sleep(Duration::from_millis(150));
    a.ok("commit");
    assert_eq!(b.result(), Ok(Vec::new()));
    assert_eq!(a.one("select v from app.t"), "11");
    // Si A no suelta la fila, B deja de esperar con el error 1205 y puede seguir.
    a.ok("begin");
    a.ok("update app.t set v = 2 where id = 1");
    let before = Instant::now();
    assert_eq!(b.query("update app.t set v = 99 where id = 1"), Err(1205));
    let waited = before.elapsed();
    assert!(
        waited >= Duration::from_millis(600) && waited < Duration::from_secs(5),
        "{waited:?}"
    );
    assert_eq!(b.one("select 1"), "1");
    // Y si A se va sin confirmar, su transacción se deshace y B pasa.
    b.send_query("update app.t set v = 50 where id = 1");
    thread::sleep(Duration::from_millis(100));
    drop(a);
    assert_eq!(b.result(), Ok(Vec::new()));
    assert_eq!(b.one("select v from app.t"), "50");
}

#[test]
fn limits_and_timeouts() {
    let (_dir, s) = server(|c| {
        c.max_connections = 3;
        c.max_unauthenticated = 2;
        c.handshake_timeout = Duration::from_millis(400);
    });
    // Dos que no se autentican ocupan el cupo de los que aún no han entrado, aunque
    // quede sitio en el total.
    let mut silent = Client::connect(s.addr).unwrap();
    let _other = Client::connect(s.addr).unwrap();
    assert_eq!(Client::connect(s.addr).err(), Some(1040));
    // Quien no se autentica a tiempo se queda sin conexión.
    assert_eq!(silent.read(), None);
    thread::sleep(Duration::from_millis(200));
    // Ya hay sitio: hasta tres en total.
    let mut a = root(&s);
    let mut b = root(&s);
    let mut c = root(&s);
    assert_eq!(Client::connect(s.addr).err(), Some(1040));
    assert_eq!(b.one("select 1"), "1");
    drop(b);
    thread::sleep(Duration::from_millis(200));
    let mut d = root(&s);
    assert_eq!(d.one("select 2"), "2");
    // `wait_timeout`: una conexión que calla más de ese tiempo se cierra.
    c.ok("set wait_timeout = 1");
    thread::sleep(Duration::from_millis(1600));
    assert_eq!(c.query("select 1"), Err(0));
    assert_eq!(a.one("select 3"), "3");
}

#[test]
fn shutdown_and_restart() {
    let (dir, mut s) = server(|_| {});
    let mut a = root(&s);
    a.ok("create database app");
    a.ok("create table app.t (id int primary key)");
    a.ok("insert into app.t values (1)");
    a.ok("begin");
    a.ok("insert into app.t values (2)");
    s.stop();
    // La conexión se cerró y lo que no se confirmó no está.
    assert_eq!(a.query("select 1"), Err(0));
    let mut s = Running::start(&dir.0, |_| {});
    let mut b = root(&s);
    assert_eq!(b.one("select count(*) from app.t"), "1");
    // Tras reiniciar, la vía rápida vuelve a necesitar una entrada con TLS.
    drop(b);
    let mut plain = Client::connect(s.addr).unwrap();
    assert_eq!(plain.login("root", PW), Ok(3));
    s.stop();
    let s = Running::start(&dir.0, |_| {});
    let mut plain = Client::connect(s.addr).unwrap();
    assert_eq!(plain.login("root", PW), Err(3159));
    // Mientras hay un servidor, el directorio está tomado.
    assert!(Node::open(&dir.0, MIN_MEMORY).is_err());
}

#[test]
fn configuration_file() {
    let dir = Dir::new();
    node::init(&dir.0, Some(PW)).unwrap();
    // El fichero con el que nace un nodo es todo comentarios: los valores por defecto.
    let default = Config::default_for(&dir.0);
    assert_eq!(Config::load(&dir.0), Ok(default.clone()));
    assert_eq!(default.listen.to_string(), "127.0.0.1:3306");
    assert_eq!((default.max_connections, default.memory), (151, 256 << 20));
    let conf = dir.0.join("kabid.conf");
    // Una ruta completa, como se escribe en cada sistema.
    let absolute = if cfg!(windows) {
        r"C:\etc\x.crt"
    } else {
        "/etc/x.crt"
    };
    fs::write(
        &conf,
        format!(
            "# comentario\n listen = 0.0.0.0:4000 # abierto\nmemory_mb=64\n\nmax_connections = 10\ntls_cert = {absolute}\ntls_key = mi.key\n"
        ),
    )
    .unwrap();
    let c = Config::load(&dir.0).unwrap();
    assert_eq!(c.listen.to_string(), "0.0.0.0:4000");
    assert_eq!((c.memory, c.max_connections), (64 << 20, 10));
    // Las tareas de fondo: por defecto, y cambiadas.
    assert_eq!(c.maintenance, default.maintenance);
    fs::write(
        &conf,
        "checkpoint_seconds = 5\nretention_hours = 48\nauto_analyze = off\n",
    )
    .unwrap();
    let m = Config::load(&dir.0).unwrap().maintenance;
    assert_eq!(
        (m.checkpoint_every, m.retention, m.auto_analyze),
        (5000, 48 * 3_600_000, false)
    );
    assert_eq!((m.purge_every, m.analyze_every), (60_000, 10_000));
    fs::write(
        &conf,
        "auto_analyze = on\ncheckpoint_seconds = 3600\nretention_hours = 8760\n",
    )
    .unwrap();
    let m = Config::load(&dir.0).unwrap().maintenance;
    assert_eq!(
        (m.checkpoint_every, m.retention, m.auto_analyze),
        (3_600_000, 8760 * 3_600_000, true)
    );
    for bad in [
        "checkpoint_seconds = 0",
        "checkpoint_seconds = 3601",
        "retention_hours = 0",
        "retention_hours = 8761",
        "auto_analyze = 1",
        "auto_analyze = ",
    ] {
        fs::write(&conf, bad).unwrap();
        assert!(Config::load(&dir.0).is_err(), "{bad}");
    }
    assert_eq!(c.tls_cert, PathBuf::from(absolute));
    // Un fichero de certificado sin ningún certificado no vale.
    let empty = dir.0.join("vacio.crt");
    fs::write(&empty, "").unwrap();
    let e = kabi_server::server::tls_config(&empty, &default.tls_key)
        .err()
        .unwrap();
    assert!(e.to_string().contains("ningún certificado"), "{e}");
    assert_eq!(c.tls_key, dir.0.join("mi.key"));
    // Nada se ignora: una clave desconocida o un valor que no vale es un error.
    for bad in [
        "port = 3306",
        "listen = localhost",
        "memory_mb = 2",
        "memory_mb = mucha",
        "max_connections = 0",
        "listen 127.0.0.1:1",
    ] {
        fs::write(&conf, bad).unwrap();
        let e = Config::load(&dir.0).unwrap_err();
        assert!(e.contains("kabid.conf:1"), "{bad}: {e}");
    }
    // Sin fichero, los valores por defecto.
    fs::remove_file(&conf).unwrap();
    assert_eq!(Config::load(&dir.0), Ok(default.clone()));
    // El certificado y su clave tienen que existir y valer.
    assert!(tls_config(&default.tls_cert, &default.tls_key).is_ok());
    assert!(tls_config(&dir.0.join("nope.crt"), &default.tls_key).is_err());
    assert!(tls_config(&default.tls_cert, &default.tls_cert).is_err());
    assert!(tls_config(&default.tls_key, &default.tls_key).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&default.tls_key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn background_tasks_run_while_serving() {
    let (_dir, s) = server(|c| {
        c.maintenance.analyze_every = 100;
        c.maintenance.checkpoint_every = 100;
        c.maintenance.purge_every = 100;
    });
    let mut a = root(&s);
    a.ok("create database app");
    a.ok("create table app.t (id int auto_increment primary key, n int)");
    let rows = "select table_rows from information_schema.tables where table_name = 't'";
    let before = a.one(rows);
    let values = vec!["(1)"; 300].join(",");
    a.ok(&format!("insert into app.t (n) values {values}"));
    a.ok(&format!("insert into app.t (n) values {values}"));
    // Nadie pide un `ANALYZE`: las estadísticas llegan solas.
    thread::sleep(Duration::from_millis(800));
    assert_ne!(before, "600");
    assert_eq!(a.one(rows), "600");
    // Con una transacción abierta y sus bloqueos, las tareas siguen sin estorbar.
    a.ok("begin");
    a.ok("update app.t set n = 2");
    thread::sleep(Duration::from_millis(500));
    a.ok("commit");
    thread::sleep(Duration::from_millis(500));
    assert_eq!(a.one("select count(*) from app.t where n = 2"), "600");
    assert_eq!(a.one(rows), "600");
}

#[test]
fn the_certificate_has_a_fingerprint() {
    let dir = Dir::new();
    kabi_server::server::generate_certificate(&dir.0).unwrap();
    let cert = dir.0.join("tls/server.crt");
    let print = kabi_server::server::fingerprint(&cert).unwrap();
    // Es el SHA-256 del certificado en DER: lo que ve un cliente al conectarse.
    let der = CertificateDer::pem_file_iter(&cert)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(print, kabi_wire::tls::Fingerprint::of(&der));
    assert_eq!(print.to_string().len(), 7 + 64);
    // Otro certificado, otra huella.
    let other = Dir::new();
    kabi_server::server::generate_certificate(&other.0).unwrap();
    let second = kabi_server::server::fingerprint(&other.0.join("tls/server.crt")).unwrap();
    assert_ne!(print, second);
    // Con una cadena, la huella es la del primero: el del servidor.
    let chain = dir.0.join("cadena.crt");
    let both = fs::read_to_string(&cert).unwrap()
        + &fs::read_to_string(other.0.join("tls/server.crt")).unwrap();
    fs::write(&chain, both).unwrap();
    assert_eq!(kabi_server::server::fingerprint(&chain).unwrap(), print);
    // Un fichero sin certificado, o que no existe.
    let empty = dir.0.join("vacio.crt");
    fs::write(&empty, "nada").unwrap();
    let e = kabi_server::server::fingerprint(&empty)
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("ningún certificado") && e.contains("vacio.crt"),
        "{e}"
    );
    assert!(kabi_server::server::fingerprint(&dir.0.join("no.crt")).is_err());
}

/// Una tabla de `n` filas y una consulta sobre ella que no acaba en mucho rato: tres
/// veces la tabla, con una condición que no se puede resolver con un índice y que
/// ninguna fila cumple.
fn slow(c: &mut Client, n: usize) -> &'static str {
    c.ok("create database if not exists app");
    c.ok("create table app.big (x int primary key)");
    let values: Vec<String> = (0..n).map(|i| format!("({i})")).collect();
    c.ok(&format!("insert into app.big values {}", values.join(",")));
    "select count(*) from app.big a join app.big b join app.big c where a.x + b.x + c.x < 0"
}

fn id_of(c: &mut Client) -> String {
    c.one("select connection_id()")
}

/// Hito 12: una sentencia en curso se corta desde otra conexión, aunque el motor esté
/// ocupado con ella.
#[test]
fn a_running_statement_is_killed_from_another_connection() {
    let (_dir, s) = server(|_| {});
    let mut a = root(&s);
    let sql = slow(&mut a, 400);
    let id = id_of(&mut a);
    let mut b = root(&s);
    assert_ne!(id_of(&mut b), id);
    a.ok("begin");
    a.ok("insert into app.big values (-1)");
    a.send_query(sql);
    // Lo que A envía con su consulta ya en curso espera a que acabe, y no se pierde.
    thread::sleep(Duration::from_millis(150));
    a.send_query("select 7");
    thread::sleep(Duration::from_millis(150));
    let before = Instant::now();
    assert_eq!(b.query(&format!("kill query {id}")), Ok(Vec::new()));
    // A recibe el error 1317 enseguida, no cuando la consulta habría acabado.
    a.seq = 1;
    assert_eq!(a.result(), Err(1317));
    a.seq = 1;
    assert_eq!(a.result(), Ok(vec![vec![Some("7".to_string())]]));
    let waited = before.elapsed();
    assert!(waited < Duration::from_secs(5), "{waited:?}");
    // Solo se deshizo esa sentencia: la conexión y su transacción siguen.
    assert_eq!(a.one("select count(*) from app.big where x < 0"), "1");
    a.ok("commit");
    // Lo que B envió mientras tanto se atendió después, en su orden.
    assert_eq!(b.one("select count(*) from app.big where x < 0"), "1");
    // Cortar la sentencia de una conexión que no hace nada no cambia nada.
    assert_eq!(b.query(&format!("kill query {id}")), Ok(Vec::new()));
    assert_eq!(a.one("select 1"), "1");
    // Y otra vez: la misma conexión corta a la misma, sin transacción de por medio.
    a.send_query(sql);
    thread::sleep(Duration::from_millis(300));
    assert!(a.silent(), "la consulta sigue en curso");
    assert_eq!(b.query(&format!("kill query {id}")), Ok(Vec::new()));
    assert_eq!(a.result(), Err(1317));
    assert_eq!(a.one("select count(*) from app.big"), "401");
}

/// Las órdenes que llegan mientras otra conexión ejecuta no se pierden ni se
/// adelantan: solo un `KILL` para la que ejecuta tiene efecto antes de tiempo.
#[test]
fn other_connections_wait_their_turn_during_a_statement() {
    let (_dir, s) = server(|_| {});
    let mut a = root(&s);
    let sql = slow(&mut a, 400);
    let id = id_of(&mut a);
    a.ok("create table app.log (n int primary key)");
    let mut b = root(&s);
    let mut c = root(&s);
    let mut d = root(&s);
    let leaver = root(&s);
    a.send_query(sql);
    thread::sleep(Duration::from_millis(200));
    // Que otro cliente se vaya no corta la consulta de A.
    drop(leaver);
    // B escribe; C corta a una conexión que no existe.
    b.send_query("insert into app.log values (1)");
    c.send_query("kill query 999999");
    thread::sleep(Duration::from_millis(200));
    // Nada de eso ha parado a A, ni ha tenido aún respuesta: A sigue ejecutando hasta
    // que D la corta.
    assert!(a.silent() && b.silent() && c.silent());
    d.send_query(&format!("kill query {id}"));
    assert_eq!(a.result(), Err(1317));
    assert_eq!(b.result(), Ok(Vec::new()));
    assert_eq!(c.result(), Err(1094));
    assert_eq!(d.result(), Ok(Vec::new()));
    assert_eq!(a.one("select count(*) from app.log"), "1");
}

/// Quién puede cortar a quién: cada cuenta, a las suyas; a las de otra, solo con
/// `CREATE USER` global. Y lo que no se puede cortar no se distingue de lo que no
/// existe.
#[test]
fn killing_needs_the_same_account_or_a_privilege() {
    let (dir, s) = server(|_| {});
    let mut r = root(&s);
    let sql = slow(&mut r, 400);
    r.ok(&format!("create user ana identified by '{PW}'"));
    r.ok(&format!("create user luis identified by '{PW}'"));
    r.ok(&format!("create user jefa identified by '{PW}'"));
    r.ok("grant select on app.* to ana");
    r.ok("grant create user on *.* to jefa");
    let login = |user: &str| {
        let mut c = Client::connect(s.addr).unwrap();
        c.start_tls(&dir.0);
        c.login(user, PW).unwrap();
        c
    };
    let mut ana = login("ana");
    let mut luis = login("luis");
    let mut jefa = login("jefa");
    let id = id_of(&mut ana);
    // Luis no puede: para él esa conexión no existe, haga algo o no.
    assert_eq!(luis.query(&format!("kill query {id}")), Err(1094));
    assert_eq!(luis.query(&format!("kill {id}")), Err(1094));
    ana.send_query(sql);
    thread::sleep(Duration::from_millis(200));
    luis.send_query(&format!("kill query {id}"));
    thread::sleep(Duration::from_millis(300));
    // La consulta de Ana sigue; la corta quien tiene el permiso.
    assert!(ana.silent() && luis.silent());
    jefa.send_query(&format!("kill query {id}"));
    assert_eq!(ana.result(), Err(1317));
    assert_eq!(luis.result(), Err(1094));
    assert_eq!(jefa.result(), Ok(Vec::new()));
    // Ana corta a otra conexión suya.
    let mut ana2 = login("ana");
    let id2 = id_of(&mut ana2);
    ana2.send_query(sql);
    thread::sleep(Duration::from_millis(200));
    assert_eq!(ana.query(&format!("kill query {id2}")), Ok(Vec::new()));
    assert_eq!(ana2.result(), Err(1317));
}

/// `KILL CONNECTION` cierra la conexión y deshace su transacción; `KILL QUERY` corta
/// también una espera de un bloqueo; y una conexión se puede cortar a sí misma.
#[test]
fn kill_connection_lock_waits_and_oneself() {
    let (_dir, s) = server(|_| {});
    let mut a = root(&s);
    a.ok("create database app");
    a.ok("create table app.t (id int primary key, v int)");
    a.ok("insert into app.t values (1, 0)");
    let mut b = root(&s);
    let mut c = root(&s);
    let (ida, idb) = (id_of(&mut a), id_of(&mut b));
    a.ok("begin");
    a.ok("update app.t set v = 1 where id = 1");
    // B espera la fila de A: cortar su sentencia la saca de la espera con 1317.
    b.send_query("update app.t set v = 2 where id = 1");
    thread::sleep(Duration::from_millis(150));
    let before = Instant::now();
    assert_eq!(c.query(&format!("kill query {idb}")), Ok(Vec::new()));
    assert_eq!(b.result(), Err(1317));
    assert!(before.elapsed() < Duration::from_secs(5));
    assert_eq!(b.one("select 1"), "1");
    // B vuelve a esperar y ahora se corta la conexión de A: su transacción se deshace
    // y B pasa.
    b.send_query("update app.t set v = 3 where id = 1");
    thread::sleep(Duration::from_millis(150));
    assert_eq!(c.query(&format!("kill connection {ida}")), Ok(Vec::new()));
    assert_eq!(b.result(), Ok(Vec::new()));
    assert_eq!(b.one("select v from app.t"), "3");
    a.send_query("select 1");
    assert_eq!(a.read(), None, "la conexión cortada está cerrada");
    assert_eq!(c.query(&format!("kill {ida}")), Err(1094));
    // A sí misma: su sentencia es la interrumpida; entera, además se cierra.
    assert_eq!(b.query(&format!("kill query {idb}")), Err(1317));
    assert_eq!(b.one("select 1"), "1");
    assert_eq!(b.query(&format!("kill {idb}")), Err(1317));
    b.send_query("select 1");
    assert_eq!(b.read(), None);
    // Una expresión en vez del número aún no se admite, y no se ignora.
    assert_eq!(c.query("kill query connection_id()"), Err(1235));
}

/// `max_execution_time` corta las consultas que tardan más, y solo las consultas.
#[test]
fn max_execution_time_stops_long_selects() {
    let (_dir, s) = server(|_| {});
    let mut a = root(&s);
    let sql = slow(&mut a, 400);
    assert_eq!(a.one("select @@max_execution_time"), "0");
    a.ok("set max_execution_time = 300");
    let before = Instant::now();
    assert_eq!(a.query(sql), Err(3024));
    let took = before.elapsed();
    assert!(
        took >= Duration::from_millis(300) && took < Duration::from_secs(5),
        "{took:?}"
    );
    // La conexión sigue, y una consulta corta no se entera.
    assert_eq!(a.one("select count(*) from app.big"), "400");
    assert_eq!(a.query("set max_execution_time = -1"), Err(1232));
    a.ok("set max_execution_time = default");
    assert_eq!(a.one("select @@max_execution_time"), "0");
}

/// Si el cliente se va con su consulta en curso, nadie va a leer el resultado: se
/// corta sola y el servidor atiende a los demás.
#[test]
fn a_statement_stops_when_its_client_leaves() {
    let (_dir, s) = server(|_| {});
    let mut a = root(&s);
    let sql = slow(&mut a, 1500);
    let mut b = root(&s);
    a.ok("begin");
    a.ok("insert into app.big values (-1)");
    a.send_query(sql);
    thread::sleep(Duration::from_millis(300));
    b.send_query("select count(*) from app.big");
    thread::sleep(Duration::from_millis(200));
    assert!(b.silent(), "el motor sigue con la consulta de A");
    drop(a);
    // Sin el corte, esa consulta tardaría mucho más que lo que espera B.
    assert_eq!(b.result(), Ok(vec![vec![Some("1500".to_string())]]));
}

/// Hito 14: mientras el motor ejecuta una sentencia larga, una conexión nueva entra
/// (con su TLS y su contraseña), ve qué lo tiene ocupado y lo corta.
#[test]
fn a_new_connection_enters_looks_and_kills_during_a_statement() {
    let (_dir, s) = server(|_| {});
    let mut a = root(&s);
    let sql = slow(&mut a, 400);
    let id = id_of(&mut a);
    a.ok(&format!("create user ana identified by '{PW}'"));
    a.ok("use app");
    a.send_query(sql);
    thread::sleep(Duration::from_millis(200));
    // Entra con el motor ocupado: la primera vez, con la contraseña completa.
    let mut ana = Client::connect(s.addr).unwrap();
    ana.start_tls(&s.dir);
    assert_eq!(ana.login("ana", PW), Ok(4));
    // Y otra de `root`. Una contraseña equivocada se rechaza igual que siempre.
    let mut b = root(&s);
    let mut wrong = Client::connect(s.addr).unwrap();
    wrong.start_tls(&s.dir);
    assert_eq!(wrong.login("root", "no es esta"), Err(1045));
    // Sin TLS no se acepta la contraseña, tampoco ahora.
    let mut plain = Client::connect(s.addr).unwrap();
    assert_eq!(plain.login("ana", "otra cosa"), Err(3159));
    assert!(a.silent(), "la consulta sigue en curso");
    // `SHOW PROCESSLIST` se responde ya, sin esperar a que acabe: `root` ve la
    // sentencia en curso, con quién, cuánto lleva y su texto.
    let rows = b.query("show processlist").unwrap();
    assert!(a.silent(), "la consulta sigue en curso");
    let text = |r: &Vec<Option<String>>| -> Vec<String> {
        r.iter()
            .map(|v| v.clone().unwrap_or_else(|| "NULL".to_string()))
            .collect()
    };
    let running: Vec<Vec<String>> = rows.iter().map(text).filter(|r| r[0] == id).collect();
    assert_eq!(running.len(), 1, "{rows:?}");
    let r = &running[0];
    assert_eq!(
        (r[1].as_str(), r[2].as_str(), r[3].as_str(), r[4].as_str()),
        ("root", "localhost", "app", "Query")
    );
    assert_eq!(r[6], "ejecutando");
    assert!(r[7].starts_with("SELECT COUNT(*) FROM"), "{}", r[7]);
    assert_eq!(r[7].chars().count(), 100);
    // Están todas: la que ejecuta, la que pregunta y la de ana, que no hace nada.
    assert_eq!(rows.len(), 3, "{rows:?}");
    let full = b.query("show full processlist").unwrap();
    assert!(full.iter().map(text).any(|r| r[7].ends_with("< 0)")));
    // Ana solo ve la suya: la de `root` no la puede cortar, y no sabe que existe.
    let rows = ana.query("show processlist").unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(text(&rows[0])[1], "ana");
    // Su `KILL` no corta nada; la respuesta le llega cuando le toca.
    ana.send_query(&format!("kill query {id}"));
    // Lo que un cliente envía nada más conectar se responde ya: un `SET` de sesión.
    b.ok("set names utf8mb4");
    b.ok("set @x = 5, autocommit = 0");
    assert_eq!(b.query("set nope = 1"), Err(1193));
    assert!(a.silent(), "la consulta sigue en curso");
    // Cualquier otra orden espera su turno.
    b.send_query("select @x + 2");
    ana.send_query("select 8");
    thread::sleep(Duration::from_millis(200));
    assert!(a.silent() && b.silent() && ana.silent());
    // Con el identificador que ha visto en la lista, otra conexión nueva la corta.
    let mut c = root(&s);
    let before = Instant::now();
    assert_eq!(c.query(&format!("kill query {}", r[0])), Ok(Vec::new()));
    assert_eq!(a.result(), Err(1317));
    assert!(before.elapsed() < Duration::from_secs(5));
    assert_eq!(b.result(), Ok(vec![vec![Some("7".to_string())]]));
    ana.seq = 1;
    assert_eq!(ana.result(), Err(1094));
    ana.seq = 1;
    assert_eq!(ana.result(), Ok(vec![vec![Some("8".to_string())]]));
    // Las sesiones que entraron durante la sentencia son como las demás.
    assert_eq!(ana.one("select current_user()"), "ana@%");
    assert_eq!(a.one("select count(*) from app.big"), "400");
    // Con el motor libre la lista es la misma, y nadie ejecuta más que quien pregunta.
    let rows = c.query("show processlist").unwrap();
    assert_eq!(rows.len(), 4, "{rows:?}");
    let busy = rows.iter().map(text).filter(|r| r[4] == "Query").count();
    assert_eq!(busy, 1);
}

/// Hito 14: los límites de conexiones valen también durante una sentencia larga.
#[test]
fn limits_hold_during_a_statement() {
    let (_dir, s) = server(|c| {
        c.max_connections = 4;
        c.max_unauthenticated = 2;
        c.handshake_timeout = Duration::from_millis(500);
    });
    let mut a = root(&s);
    let sql = slow(&mut a, 400);
    let id = id_of(&mut a);
    a.send_query(sql);
    thread::sleep(Duration::from_millis(200));
    // Dos que no se autentican ocupan su cupo; la tercera no entra.
    let mut silent = Client::connect(s.addr).unwrap();
    let leaver = Client::connect(s.addr).unwrap();
    assert_eq!(Client::connect(s.addr).err(), Some(1040));
    // La que se va sin autenticarse deja su sitio ya, sin esperar a la sentencia.
    drop(leaver);
    thread::sleep(Duration::from_millis(100));
    let mut b = Client::connect(s.addr).unwrap();
    // Quien no se autentica a tiempo se queda sin conexión, con el motor ocupado.
    let before = Instant::now();
    assert_eq!(silent.read(), None);
    assert!(before.elapsed() < Duration::from_secs(3));
    assert!(a.silent(), "la consulta sigue en curso");
    b.start_tls(&s.dir);
    b.login("root", PW).unwrap();
    // Hasta cuatro en total, contando la que ejecuta.
    let mut c = root(&s);
    let _d = root(&s);
    assert_eq!(Client::connect(s.addr).err(), Some(1040));
    // Una avalancha de `SHOW PROCESSLIST` no impide cortar la sentencia.
    for _ in 0..50 {
        b.send_query("show processlist");
    }
    assert_eq!(c.query(&format!("kill query {id}")), Ok(Vec::new()));
    assert_eq!(a.result(), Err(1317));
    for _ in 0..50 {
        b.seq = 1;
        assert!(!b.result().unwrap().is_empty());
    }
}

/// Hito 14: la lista dice quién espera un bloqueo, con qué sentencia y desde cuándo,
/// con el motor libre y con el motor ocupado.
#[test]
fn a_connection_that_waits_for_a_lock_is_seen_in_the_list() {
    let (_dir, s) = server(|_| {});
    let mut a = root(&s);
    let sql = slow(&mut a, 400);
    a.ok(&format!("create user ana identified by '{PW}'"));
    let mut b = root(&s);
    let mut c = root(&s);
    let mut d = root(&s);
    let mut ana = Client::connect(s.addr).unwrap();
    ana.start_tls(&s.dir);
    ana.login("ana", PW).unwrap();
    let (ida, idb, idd) = (id_of(&mut a), id_of(&mut b), id_of(&mut d));
    // El tiempo de la lista es el que lleva cada una como está, no el que lleva
    // abierta: estas llevan abiertas más de cinco segundos.
    thread::sleep(Duration::from_millis(5000));
    b.ok("use app");
    a.ok("begin");
    a.ok("update app.big set x = -5 where x = 5");
    let waiting = "update big set x = -6 where x = 5";
    b.send_query(waiting);
    thread::sleep(Duration::from_millis(1200));
    let list = |c: &mut Client, sql: &str| -> Vec<Vec<String>> {
        c.query(sql)
            .unwrap()
            .iter()
            .map(|r| {
                r.iter()
                    .map(|v| v.clone().unwrap_or_else(|| "NULL".to_string()))
                    .collect()
            })
            .collect()
    };
    let check = |rows: &[Vec<String>]| {
        let of = |id: &str| rows.iter().find(|r| r[0] == id).unwrap().clone();
        // B espera, con su sentencia, desde hace más de un segundo.
        let r = of(&idb);
        assert_eq!(
            r[1..5],
            ["root", "localhost", "app", "Query"].map(String::from)
        );
        assert_eq!(
            (r[6].as_str(), r[7].as_str()),
            ("esperando un bloqueo", waiting)
        );
        let time: u64 = r[5].parse().unwrap();
        assert!((1..5).contains(&time), "{time}");
        // A no hace nada, aunque tenga una transacción abierta.
        let r = of(&ida);
        assert_eq!((r[3].as_str(), r[4].as_str()), ("NULL", "Sleep"));
        assert_eq!((r[6].as_str(), r[7].as_str()), ("", "NULL"));
        let time: u64 = r[5].parse().unwrap();
        assert!((1..5).contains(&time), "{time}");
    };
    // Con el motor libre.
    let rows = list(&mut c, "show processlist");
    assert_eq!(rows.len(), 5, "{rows:?}");
    check(&rows);
    // Ana no ve a ninguna de ellas.
    assert_eq!(list(&mut ana, "show processlist").len(), 1);
    // Con el motor ocupado en la sentencia de D, lo mismo, y además la de D.
    d.send_query(sql);
    thread::sleep(Duration::from_millis(200));
    let rows = list(&mut c, "show full processlist");
    assert!(d.silent(), "la consulta sigue en curso");
    assert_eq!(rows.len(), 5, "{rows:?}");
    check(&rows);
    let r = rows.iter().find(|r| r[0] == idd).unwrap();
    assert_eq!((r[4].as_str(), r[6].as_str()), ("Query", "ejecutando"));
    assert!(r[7].starts_with("SELECT COUNT(*)") && r[7].ends_with("< 0)"));
    assert_eq!(list(&mut ana, "show processlist").len(), 1);
    assert!(d.silent(), "la consulta sigue en curso");
    // Con lo que ha visto, corta a las dos.
    assert_eq!(c.query(&format!("kill query {idd}")), Ok(Vec::new()));
    assert_eq!(d.result(), Err(1317));
    assert_eq!(c.query(&format!("kill query {idb}")), Ok(Vec::new()));
    assert_eq!(b.result(), Err(1317));
    a.ok("rollback");
}
