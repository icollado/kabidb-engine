//! El driver contra el servidor de verdad, en un puerto libre (hito 9a).

use kabi_client::{Client, Error, Fingerprint, Options, Refusal, Tls, Trust, Value, probe};
use kabi_server::node::{self, MIN_MEMORY, Node};
use kabi_server::server::{self, Config, Server};
use kabi_types::Decimal;
use kabi_types::temporal::{parse_date, parse_datetime};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const PW: &str = "correct horse battery";

/// Un servidor en marcha sobre un directorio temporal.
struct Running {
    dir: PathBuf,
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    fn start() -> Running {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("kabi-client-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        node::init(&dir, Some(PW)).unwrap();
        let mut config = Config::default_for(&dir);
        config.listen = "127.0.0.1:0".parse().unwrap();
        config.memory = MIN_MEMORY;
        let node = Node::open(&dir, config.memory).unwrap();
        let server = Server::start(node, config).unwrap();
        let (addr, stop) = (server.local_addr(), server.stop_handle());
        let thread = thread::spawn(move || server.run().unwrap());
        Running {
            dir,
            addr,
            stop,
            thread: Some(thread),
        }
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }

    fn cert(&self) -> PathBuf {
        self.dir.join("tls/server.crt")
    }

    fn roots(&self) -> Tls {
        Tls::Verify(Trust::Roots(fs::read(self.cert()).unwrap()))
    }

    fn pin(&self) -> Fingerprint {
        server::fingerprint(&self.cert()).unwrap()
    }

    fn options(&self, tls: Tls) -> Options {
        let mut o = Options::new("127.0.0.1", "root", PW, tls);
        o.port = self.addr.port();
        o
    }

    fn root(&self) -> Client<kabi_client::Net> {
        Client::connect(&self.options(self.roots())).unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn text(s: &str) -> Value {
    Value::Bytes(s.as_bytes().to_vec())
}

fn code(r: Result<impl std::fmt::Debug, Error>) -> u16 {
    match r {
        Err(Error::Server { code, .. }) => code,
        other => panic!("se esperaba un error del servidor: {other:?}"),
    }
}

#[test]
fn the_server_proves_who_it_is() {
    let s = Running::start();
    // Con el certificado del nodo como raíz, por dirección y por nombre.
    let mut c = s.root();
    assert!(c.is_secure());
    assert!(c.server_version().ends_with("-kabidb"));
    assert_ne!(c.connection_id(), 0);
    assert_eq!(
        c.query("select current_user()").unwrap().rows,
        [[text("root@localhost")]]
    );
    let mut o = s.options(s.roots());
    o.host = "localhost".to_string();
    assert!(Client::connect(&o).unwrap().is_secure());

    // La huella que enseña el servidor es la que ve quien pregunta sin identificarse.
    let seen = probe("127.0.0.1", s.addr.port(), Duration::from_secs(10)).unwrap();
    assert_eq!(seen.fingerprint, s.pin());
    assert_eq!(Fingerprint::of(&seen.certificate), s.pin());
    assert!(seen.version.ends_with("-kabidb"));
    // Con la huella fijada se entra, y el nombre da igual.
    let pinned = Tls::Verify(Trust::Pin(s.pin()));
    let mut c = Client::connect(&s.options(pinned.clone())).unwrap();
    assert!(c.is_secure());
    assert_eq!(c.query("select 1 + 1").unwrap().rows, [[Value::Int(2)]]);

    // Otra huella: no se entra, y el servidor no ve ni el usuario.
    let mut other = s.pin();
    other.0[31] ^= 1;
    let r = Client::connect(&s.options(Tls::Verify(Trust::Pin(other))));
    assert!(
        matches!(&r, Err(Error::Tls(m)) if m.contains("huella")),
        "{r:?}"
    );
    // Otro certificado raíz: tampoco.
    let elsewhere = s.dir.join("otro");
    server::generate_certificate(&elsewhere).unwrap();
    let wrong = Tls::Verify(Trust::Roots(
        fs::read(elsewhere.join("tls/server.crt")).unwrap(),
    ));
    let r = Client::connect(&s.options(wrong));
    assert!(matches!(r, Err(Error::Tls(_))), "{r:?}");
    // Raíces que no son certificados.
    let r = Client::connect(&s.options(Tls::Verify(Trust::Roots(b"nada".to_vec()))));
    assert!(
        matches!(&r, Err(Error::Usage(m)) if m.contains("raíz")),
        "{r:?}"
    );

    // Un nombre que el certificado no cubre: con raíces no se entra; con la huella
    // sí, porque la huella ya dice qué clave es.
    // Se llega por la forma IPv6 de 127.0.0.1, que Windows no encamina a un puerto IPv4.
    #[cfg(not(windows))]
    {
        let mut o = s.options(s.roots());
        o.host = "::ffff:127.0.0.1".to_string();
        let r = Client::connect(&o);
        assert!(matches!(r, Err(Error::Tls(_))), "{r:?}");
        o.tls = pinned.clone();
        assert!(Client::connect(&o).unwrap().is_secure());
    }

    // Contraseña equivocada: lo dice el servidor.
    let mut o = s.options(pinned);
    o.password = "no es esta, ni de lejos".into();
    assert_eq!(code(Client::connect(&o)), 1045);
    // El esquema inicial.
    c.query("create database app").unwrap();
    let mut o = s.options(s.roots());
    o.database = Some("app".to_string());
    let mut c = Client::connect(&o).unwrap();
    assert_eq!(c.query("select database()").unwrap().rows, [[text("app")]]);
    o.database = Some("nope".to_string());
    assert_eq!(code(Client::connect(&o)), 1049);
}

#[test]
fn the_password_never_travels_in_the_clear() {
    let s = Running::start();
    // Sin TLS y sin haber entrado antes, el servidor pide la contraseña: el driver se
    // niega a enviarla.
    let r = Client::connect(&s.options(Tls::Off));
    assert_eq!(r.err(), Some(Error::Refused(Refusal::PasswordWithoutTls)));
    // Tras entrar por TLS basta la respuesta al reto, también en claro.
    drop(s.root());
    let mut plain = Client::connect(&s.options(Tls::Off)).unwrap();
    assert!(!plain.is_secure());
    assert_eq!(
        plain.query("select 40 + 2").unwrap().rows,
        [[Value::Int(42)]]
    );
    // Con otra contraseña la respuesta al reto no vale y el servidor pide la completa.
    let mut o = s.options(Tls::Off);
    o.password = "no es esta, ni de lejos".into();
    let r = Client::connect(&o);
    assert_eq!(r.err(), Some(Error::Refused(Refusal::PasswordWithoutTls)));
}

#[test]
fn values_arrive_in_their_type() {
    let s = Running::start();
    let mut c = s.root();
    c.query("create database app").unwrap();
    c.use_database("app").unwrap();
    c.query(
        "create table t (id int primary key, big bigint unsigned, x double, \
         d decimal(10,2), v varchar(20), day date, at datetime(3), n int)",
    )
    .unwrap();
    let out = c
        .query(
            "insert into t values \
             (1, 18446744073709551615, 1.5, 12.30, 'uno', '2026-12-18', '2026-12-18 10:20:30.125', null), \
             (-2, 0, -0.25, -7.00, '', '1999-01-01', '2000-02-29 00:00:00', 7)",
        )
        .unwrap();
    assert_eq!((out.affected, out.columns.len(), out.rows.len()), (2, 0, 0));
    let expected = vec![
        vec![
            Value::Int(-2),
            Value::UInt(0),
            Value::Double(-0.25),
            Value::Decimal(Decimal::parse("-7.00").unwrap()),
            text(""),
            Value::Date(parse_date("1999-01-01").unwrap()),
            Value::DateTime(parse_datetime("2000-02-29 00:00:00", 6).unwrap()),
            Value::Int(7),
        ],
        vec![
            Value::Int(1),
            Value::UInt(u64::MAX),
            Value::Double(1.5),
            Value::Decimal(Decimal::parse("12.30").unwrap()),
            text("uno"),
            Value::Date(parse_date("2026-12-18").unwrap()),
            Value::DateTime(parse_datetime("2026-12-18 10:20:30.125", 6).unwrap()),
            Value::Null,
        ],
    ];
    // Lo mismo por el protocolo de texto y por el binario.
    let sql = "select id, big, x, d, v, day, at, n from t order by id";
    let by_text = c.query(sql).unwrap();
    assert_eq!(by_text.rows, expected);
    let names: Vec<&str> = by_text.columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["id", "big", "x", "d", "v", "day", "at", "n"]);
    let all = c.prepare(sql).unwrap();
    assert_eq!(all.params(), 0);
    let by_binary = c.execute(&all, &[]).unwrap();
    assert_eq!(by_binary.rows, expected);
    assert_eq!(by_binary.columns, by_text.columns);

    // Marcadores: cada valor viaja en su tipo.
    let one = c
        .prepare("select v from t where id = ? and big = ? and v = ?")
        .unwrap();
    assert_eq!(one.params(), 3);
    let args = [Value::Int(1), Value::UInt(u64::MAX), text("uno")];
    assert_eq!(c.execute(&one, &args).unwrap().rows, [[text("uno")]]);
    // Los valores que no casan con los marcadores no se envían.
    let r = c.execute(&one, &args[..2]);
    assert!(
        matches!(&r, Err(Error::Usage(m)) if m.contains("3 marcadores")),
        "{r:?}"
    );
    assert_eq!(c.execute(&one, &args).unwrap().rows.len(), 1);
    let insert = c.prepare("insert into t (id, v) values (?, ?)").unwrap();
    let out = c
        .execute(&insert, &[Value::Int(50), text("x'; drop table t; --")])
        .unwrap();
    assert_eq!(out.affected, 1);
    assert_eq!(
        c.query("select v from t where id = 50").unwrap().rows,
        [[text("x'; drop table t; --")]]
    );
    // Una sentencia soltada ya no existe.
    c.close(one).unwrap();
    assert_eq!(code(c.execute(&one, &args)), 1243);
    assert_eq!(c.execute(&all, &[]).unwrap().rows.len(), 3);
}

#[test]
fn results_have_limits() {
    let s = Running::start();
    let mut c = s.root();
    c.query("create database app").unwrap();
    c.use_database("app").unwrap();
    c.query("create table big (id int primary key, v varchar(3000))")
        .unwrap();
    let long = "x".repeat(3000);
    for i in 0..60 {
        c.query(&format!("insert into big values ({i}, '{long}')"))
            .unwrap();
    }
    // Las primeras filas, y la conexión queda lista para la siguiente sentencia.
    let out = c.query_limit("select id from big order by id", 5).unwrap();
    assert!(out.truncated);
    let ids: Vec<Value> = out.rows.into_iter().flatten().collect();
    assert_eq!(ids, (0..5).map(Value::Int).collect::<Vec<_>>());
    let out = c.query_limit("select id from big", 60).unwrap();
    assert_eq!((out.rows.len(), out.truncated), (60, false));
    let out = c.query_limit("select id from big", 0).unwrap();
    assert_eq!(
        (out.rows.len(), out.truncated, out.columns.len()),
        (0, true, 1)
    );
    let all = c.prepare("select v from big where id >= ?").unwrap();
    let out = c.execute_limit(&all, &[Value::Int(10)], 7).unwrap();
    assert_eq!((out.rows.len(), out.truncated), (7, true));
    let out = c.query("select v from big").unwrap();
    assert_eq!((out.rows.len(), out.truncated), (60, false));
    assert!(out.rows.iter().all(|r| r == &[text(&long)]));

    // Un resultado mayor que el límite es un error, y la conexión no se reutiliza.
    let mut o = s.options(s.roots());
    o.max_result = 100_000;
    o.database = Some("app".to_string());
    let mut small = Client::connect(&o).unwrap();
    assert_eq!(small.query("select id from big").unwrap().rows.len(), 60);
    assert_eq!(
        small
            .query_limit("select v from big", 10)
            .unwrap()
            .rows
            .len(),
        10
    );
    assert_eq!(
        small.query("select v from big").err(),
        Some(Error::TooLarge)
    );
    assert!(small.is_broken());
    assert_eq!(small.query("select 1").err(), Some(Error::Closed));
    assert_eq!(small.ping().err(), Some(Error::Closed));
}

#[test]
fn a_server_error_keeps_the_connection() {
    let mut s = Running::start();
    let mut c = s.root();
    match c.query("select * from nope.t") {
        Err(Error::Server {
            code,
            state,
            message,
        }) => {
            assert_eq!((code, state.as_str()), (1049, "42000"), "{message}");
            assert!(!message.is_empty());
        }
        other => panic!("{other:?}"),
    }
    assert!(!c.is_broken());
    assert_eq!(code(c.prepare("select from")), 1064);
    assert_eq!(code(c.use_database("nope")), 1049);
    c.ping().unwrap();
    c.query("create database app").unwrap();
    c.use_database("app").unwrap();
    c.query("create table t (id int primary key)").unwrap();
    // El estado de la transacción llega con cada respuesta, y el del autocommit.
    assert!(!c.in_transaction());
    assert!(c.autocommit());
    c.query("set autocommit = 0").unwrap();
    assert!(!c.autocommit());
    c.query("select id from t").unwrap();
    assert!(!c.autocommit());
    c.query("rollback").unwrap();
    c.query("set autocommit = 1").unwrap();
    assert!(c.autocommit());
    assert!(!c.in_transaction());
    c.query("begin").unwrap();
    c.query("insert into t values (1)").unwrap();
    assert!(c.in_transaction());
    // `reset` deshace la transacción y suelta las sentencias preparadas.
    let stmt = c.prepare("select id from t").unwrap();
    c.reset().unwrap();
    assert!(!c.in_transaction());
    assert_eq!(code(c.execute(&stmt, &[])), 1243);
    assert_eq!(c.query("select database()").unwrap().rows, [[Value::Null]]);
    assert_eq!(
        c.query("select count(*) from app.t").unwrap().rows,
        [[Value::Int(0)]]
    );

    // Despedirse cierra la sesión en el servidor.
    let other = s.root();
    let id = other.connection_id();
    assert_ne!(id, c.connection_id());
    other.quit();

    // Opciones que no valen: no se llega a conectar.
    for (user, database, program) in [
        ("ro\0ot", None, "p"),
        ("root", Some("a\0b"), "p"),
        ("root", None, "p\0"),
        ("", None, "p"),
    ] {
        let mut o = s.options(s.roots());
        o.user = user.to_string();
        o.database = database.map(str::to_string);
        o.program = program.to_string();
        let r = Client::connect(&o);
        assert!(matches!(r, Err(Error::Usage(_))), "{r:?}");
    }
    // Nadie escucha: error de red.
    let mut o = s.options(s.roots());
    let port = o.port;
    s.stop();
    assert!(matches!(c.query("select 1"), Err(Error::Io(_))));
    assert_eq!(c.query("select 1").err(), Some(Error::Closed));
    o.port = port;
    o.connect_timeout = Duration::from_secs(2);
    // Las opciones se comprueban antes de tocar la red.
    let mut bad = o.clone();
    bad.user = String::new();
    assert!(matches!(Client::connect(&bad), Err(Error::Usage(_))));
    assert!(matches!(Client::connect(&o), Err(Error::Io(_))));
    assert!(matches!(
        probe("127.0.0.1", port, Duration::from_secs(2)),
        Err(Error::Io(_))
    ));
}

/// Un servidor que no ofrece TLS: `probe` no le envía nada.
#[test]
fn probe_needs_tls() {
    use kabi_wire::caps::{self, Caps};
    use kabi_wire::handshake::Handshake;
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut m = Vec::new();
        Handshake {
            version: "8.4.0-sin-tls".to_string(),
            connection_id: 1,
            nonce: [5; 20],
            caps: Caps(
                caps::PROTOCOL_41
                    | caps::PLUGIN_AUTH
                    | caps::SECURE_CONNECTION
                    | caps::PLUGIN_AUTH_LENENC_CLIENT_DATA
                    | caps::DEPRECATE_EOF,
            ),
            charset: 255,
            status: 0,
            plugin: "caching_sha2_password".to_string(),
        }
        .encode(&mut m);
        let mut wire = Vec::new();
        kabi_wire::packet::write_message(&m, &mut 0, &mut wire);
        sock.write_all(&wire).unwrap();
        // Lo que escriba el cliente hasta que cierre.
        let mut got = Vec::new();
        let _ = sock.read_to_end(&mut got);
        got
    });
    let r = probe("127.0.0.1", port, Duration::from_secs(5));
    assert_eq!(r.err(), Some(Error::Refused(Refusal::NoTls)));
    assert!(server.join().unwrap().is_empty());
}
