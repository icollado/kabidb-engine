//! Las reglas de seguridad del driver, una a una, contra un servidor de guion: responde
//! lo que la prueba le ha escrito, diga lo que diga el driver (hito 9a).

use kabi_client::{
    Client, Error, Fingerprint, MAX_COLUMNS, Options, Password, Refusal, Tls, Transport, Trust,
    Value,
};
use kabi_wire::caps::{self, Caps, status};
use kabi_wire::codec::put_lenenc;
use kabi_wire::column::{Column, flag, ty};
use kabi_wire::command::PrepareOk;
use kabi_wire::handshake::{AuthSwitch, Handshake, Hello, Response};
use kabi_wire::packet::write_message;
use kabi_wire::reply::{Error as ErrPacket, Ok as OkPacket};
use kabi_wire::value::text_row;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;

const PW: &str = "una contraseña bien larga";
const SERVER: u32 = caps::PROTOCOL_41
    | caps::TRANSACTIONS
    | caps::SECURE_CONNECTION
    | caps::PLUGIN_AUTH
    | caps::CONNECT_ATTRS
    | caps::PLUGIN_AUTH_LENENC_CLIENT_DATA
    | caps::DEPRECATE_EOF
    | caps::SSL;
const PLUGIN: &str = "caching_sha2_password";

#[derive(Debug, Default)]
struct Log {
    clear: Vec<u8>,
    secret: Vec<u8>,
    reads: usize,
}

impl Log {
    fn written(&self) -> usize {
        self.clear.len() + self.secret.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum TlsMode {
    Works,
    Fails,
    /// Dice que negoció, pero el canal no queda cifrado.
    Lies,
}

/// Servidor de guion: suelta un trozo al empezar y otro tras cada escritura.
#[derive(Debug)]
struct Script {
    ready: VecDeque<u8>,
    later: VecDeque<Vec<u8>>,
    tls: TlsMode,
    secure: bool,
    log: Rc<RefCell<Log>>,
}

impl Transport for Script {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.log.borrow_mut().reads += 1;
        let n = buf.len().min(self.ready.len());
        for b in &mut buf[..n] {
            *b = self.ready.pop_front().unwrap();
        }
        Ok(n)
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut log = self.log.borrow_mut();
        match self.secure {
            true => log.secret.extend_from_slice(bytes),
            false => log.clear.extend_from_slice(bytes),
        }
        self.ready
            .extend(self.later.pop_front().unwrap_or_default());
        Ok(())
    }

    fn start_tls(&mut self) -> Result<(), Error> {
        match self.tls {
            TlsMode::Works => self.secure = true,
            TlsMode::Fails => return Err(Error::Tls("certificado desconocido".to_string())),
            TlsMode::Lies => {}
        }
        Ok(())
    }

    fn secure(&self) -> bool {
        self.secure
    }
}

/// Mensajes en el cable, con secuencias a partir de `seq`.
fn wire(mut seq: u8, messages: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for m in messages {
        write_message(m, &mut seq, &mut out);
    }
    out
}

fn hello_with(caps: u32, plugin: &str) -> Vec<u8> {
    let mut m = Vec::new();
    Handshake {
        version: "8.4.0-guion".to_string(),
        connection_id: 77,
        nonce: [9; 20],
        caps: Caps(caps),
        charset: 255,
        status: status::AUTOCOMMIT,
        plugin: plugin.to_string(),
    }
    .encode(&mut m);
    m
}

fn hello() -> Vec<u8> {
    hello_with(SERVER, PLUGIN)
}

fn ok_with(status: u16, eof: bool) -> Vec<u8> {
    let mut m = Vec::new();
    OkPacket {
        eof,
        affected: 3,
        last_insert_id: 9,
        status,
        warnings: 2,
        ..OkPacket::default()
    }
    .encode(Caps(SERVER), &mut m);
    m
}

fn ok() -> Vec<u8> {
    ok_with(status::AUTOCOMMIT, false)
}

fn end() -> Vec<u8> {
    ok_with(status::AUTOCOMMIT, true)
}

fn err(code: u16) -> Vec<u8> {
    let mut m = Vec::new();
    ErrPacket::new(code, "no").encode(&mut m);
    m
}

fn more(data: u8) -> Vec<u8> {
    vec![1, data]
}

fn column(name: &str, t: u8, flags: u16) -> Vec<u8> {
    let mut m = Vec::new();
    Column {
        name: name.to_string(),
        ty: t,
        flags,
        ..Column::default()
    }
    .encode(&mut m);
    m
}

fn count(n: u64) -> Vec<u8> {
    let mut m = Vec::new();
    put_lenenc(&mut m, n);
    m
}

fn row(values: &[&str]) -> Vec<u8> {
    let values: Vec<Value> = values
        .iter()
        .map(|v| Value::Bytes(v.as_bytes().to_vec()))
        .collect();
    text_row(&values, &vec![0; values.len()])
}

fn verify() -> Tls {
    Tls::Verify(Trust::Pin(Fingerprint([0; 32])))
}

fn options(tls: Tls) -> Options {
    Options::new("servidor", "ana", PW, tls)
}

type Started = (Result<Client<Script>, Error>, Rc<RefCell<Log>>);

/// Abre una sesión contra un guion: `chunks[0]` es lo que el servidor dice al empezar y
/// cada uno de los demás, lo que responde a una escritura del driver.
fn start_with(o: &Options, tls: TlsMode, chunks: Vec<Vec<u8>>) -> Started {
    let log = Rc::new(RefCell::new(Log::default()));
    let mut later: VecDeque<Vec<u8>> = chunks.into();
    let script = Script {
        ready: later.pop_front().unwrap_or_default().into(),
        later,
        tls,
        secure: false,
        log: log.clone(),
    };
    (Client::start(script, o), log)
}

fn start(tls: Tls, chunks: Vec<Vec<u8>>) -> Started {
    start_with(&options(tls), TlsMode::Works, chunks)
}

/// Una sesión abierta sin TLS con la autenticación rápida; `replies` son las respuestas
/// a las órdenes que vengan.
fn session(replies: Vec<Vec<u8>>) -> (Client<Script>, Rc<RefCell<Log>>) {
    session_with(&options(Tls::Off), replies)
}

fn session_with(o: &Options, replies: Vec<Vec<u8>>) -> (Client<Script>, Rc<RefCell<Log>>) {
    let mut chunks = vec![wire(0, &[hello()]), wire(2, &[more(3), ok()])];
    chunks.extend(replies);
    let (c, log) = start_with(o, TlsMode::Works, chunks);
    (c.unwrap(), log)
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn refused(r: Result<Client<Script>, Error>) -> Refusal {
    match r {
        Err(Error::Refused(r)) => r,
        other => panic!("se esperaba un rechazo: {:?}", other.err()),
    }
}

fn protocol<T: std::fmt::Debug>(r: Result<T, Error>, what: &str) {
    assert!(
        matches!(&r, Err(Error::Protocol(m)) if m.contains(what)),
        "{r:?}"
    );
}

#[test]
fn nothing_is_sent_to_a_server_without_tls() {
    // Se exige TLS y el servidor no lo ofrece: ni un byte.
    let (r, log) = start(
        verify(),
        vec![wire(0, &[hello_with(SERVER & !caps::SSL, PLUGIN)])],
    );
    assert_eq!(refused(r), Refusal::NoTls);
    assert_eq!(log.borrow().written(), 0);
    // Sin exigirlo, se entra en claro.
    let chunks = vec![
        wire(0, &[hello_with(SERVER & !caps::SSL, PLUGIN)]),
        wire(2, &[more(3), ok()]),
    ];
    let (r, log) = start(Tls::Off, chunks);
    let c = r.unwrap();
    assert!(!c.is_secure());
    assert_eq!((c.server_version(), c.connection_id()), ("8.4.0-guion", 77));
    assert!(log.borrow().secret.is_empty());

    // Con TLS: antes de cifrar solo va el `SSLRequest`, que no dice quién entra.
    let chunks = vec![wire(0, &[hello()]), Vec::new(), wire(3, &[more(3), ok()])];
    let (r, log) = start(verify(), chunks);
    assert!(r.unwrap().is_secure());
    let log = log.borrow();
    let mut want = Vec::new();
    let asked = Hello {
        caps: Caps(
            caps::PROTOCOL_41
                | caps::PLUGIN_AUTH
                | caps::SECURE_CONNECTION
                | caps::PLUGIN_AUTH_LENENC_CLIENT_DATA
                | caps::DEPRECATE_EOF
                | caps::TRANSACTIONS
                | caps::CONNECT_ATTRS
                | caps::SSL,
        ),
        max_packet: 64 << 20,
        charset: 255,
    };
    asked.encode_ssl_request(&mut want);
    assert_eq!(log.clear, wire(1, &[want]));
    // Lo demás va cifrado: quién es, con la respuesta al reto y no la contraseña.
    let sent = Response::decode(&log.secret[4..]).unwrap();
    assert_eq!(sent.hello, asked);
    assert_eq!((sent.user.as_str(), sent.database), ("ana", None));
    assert_eq!(sent.plugin.as_deref(), Some(PLUGIN));
    assert_eq!(
        sent.auth,
        kabi_wire::auth::scramble(PW.as_bytes(), &[9; 20])
    );
    assert!(
        sent.attrs
            .contains(&("program_name".to_string(), "kabi-client".to_string()))
    );
    assert!(
        sent.attrs
            .contains(&("_client_name".to_string(), "kabi-client".to_string()))
    );
    assert!(!has(&log.secret, PW.as_bytes()));
    assert_eq!(log.secret[3], 2);
}

#[test]
fn capabilities_follow_the_options_and_the_server() {
    // El esquema inicial solo si se pide; los atributos solo si el servidor los lee.
    let mut o = options(Tls::Off);
    o.database = Some("app".to_string());
    o.program = "kabidb".to_string();
    o.max_result = (1 << 32) + 7;
    let chunks = vec![
        wire(0, &[hello_with(SERVER & !caps::CONNECT_ATTRS, PLUGIN)]),
        wire(2, &[ok()]),
    ];
    let (r, log) = start_with(&o, TlsMode::Works, chunks);
    r.unwrap();
    let sent = Response::decode(&log.borrow().clear[4..]).unwrap();
    assert_eq!(
        sent.hello.caps.0,
        caps::PROTOCOL_41
            | caps::PLUGIN_AUTH
            | caps::SECURE_CONNECTION
            | caps::PLUGIN_AUTH_LENENC_CLIENT_DATA
            | caps::DEPRECATE_EOF
            | caps::TRANSACTIONS
            | caps::CONNECT_WITH_DB
    );
    assert_eq!(sent.hello.max_packet, 1 << 30);
    assert_eq!(sent.database.as_deref(), Some("app"));
    assert!(sent.attrs.is_empty());
    let (_, log) = session_with(&o, vec![]);
    let sent = Response::decode(&log.borrow().clear[4..]).unwrap();
    assert!(
        sent.attrs
            .contains(&("program_name".to_string(), "kabidb".to_string()))
    );
    assert_eq!(log.borrow().clear[3], 1);

    // Un servidor sin lo imprescindible, o que no saluda.
    for missing in [caps::DEPRECATE_EOF, caps::PLUGIN_AUTH, caps::PROTOCOL_41] {
        let (r, log) = start(
            Tls::Off,
            vec![wire(0, &[hello_with(SERVER & !missing, PLUGIN)])],
        );
        protocol(r, "capacidades");
        assert_eq!(log.borrow().written(), 0);
    }
    let (r, _) = start(Tls::Off, vec![wire(0, &[vec![10, 1, 2]])]);
    assert!(matches!(r, Err(Error::Protocol(_))));
    let (r, _) = start(Tls::Off, vec![wire(0, &[Vec::new()])]);
    assert!(matches!(r, Err(Error::Protocol(_))));
    let (r, _) = start(Tls::Off, vec![wire(1, &[hello()])]);
    protocol(r, "secuencia");
    let (r, _) = start(Tls::Off, vec![Vec::new()]);
    assert!(matches!(&r, Err(Error::Io(m)) if m.contains("cerró")));
    // Un servidor lleno responde con un error en vez de saludar.
    let (r, log) = start(verify(), vec![wire(0, &[err(1040)])]);
    assert!(matches!(r, Err(Error::Server { code: 1040, ref state, .. }) if state == "08004"));
    assert_eq!(log.borrow().written(), 0);
    // Un saludo enorme no se espera: se corta al ver su cabecera.
    let (r, log) = start(Tls::Off, vec![vec![0x01, 0x00, 0x01, 0x00]]);
    assert_eq!(r.err(), Some(Error::TooLarge));
    assert_eq!(log.borrow().reads, 1);
    let mut fits = wire(0, &[vec![0xFF; 64 << 10]]);
    fits.truncate(4);
    let (r, _) = start(Tls::Off, vec![fits]);
    assert!(matches!(r, Err(Error::Io(_))));
}

#[test]
fn only_one_authentication_method() {
    // El servidor saluda con otro método: no se le dice ni el usuario.
    for tls in [verify(), Tls::Off] {
        let (r, log) = start(
            tls,
            vec![wire(0, &[hello_with(SERVER, "mysql_native_password")])],
        );
        assert_eq!(
            refused(r),
            Refusal::AuthMethod("mysql_native_password".to_string())
        );
        assert_eq!(log.borrow().written(), 0);
    }
    // O pide cambiar después, que es como un servidor falso pide la contraseña en
    // claro: tampoco, ni siquiera con el canal cifrado.
    let mut switch = Vec::new();
    AuthSwitch {
        plugin: "mysql_clear_password".to_string(),
        data: Vec::new(),
    }
    .encode(&mut switch);
    for (tls, chunks) in [
        (
            Tls::Off,
            vec![wire(0, &[hello()]), wire(2, std::slice::from_ref(&switch))],
        ),
        (
            verify(),
            vec![
                wire(0, &[hello()]),
                Vec::new(),
                wire(3, std::slice::from_ref(&switch)),
            ],
        ),
    ] {
        let (r, log) = start(tls, chunks);
        assert_eq!(
            refused(r),
            Refusal::AuthMethod("mysql_clear_password".to_string())
        );
        let log = log.borrow();
        assert!(!has(&log.clear, PW.as_bytes()) && !has(&log.secret, PW.as_bytes()));
    }
    // Aunque diga que cambia al mismo método.
    let mut same = Vec::new();
    AuthSwitch {
        plugin: PLUGIN.to_string(),
        data: vec![1; 20],
    }
    .encode(&mut same);
    let (r, _) = start(Tls::Off, vec![wire(0, &[hello()]), wire(2, &[same])]);
    assert_eq!(refused(r), Refusal::AuthMethod(PLUGIN.to_string()));
}

#[test]
fn the_password_only_travels_encrypted_and_only_once() {
    // Sin TLS el servidor pide la contraseña: no.
    let chunks = vec![wire(0, &[hello()]), wire(2, &[more(4)]), wire(4, &[ok()])];
    let (r, log) = start(Tls::Off, chunks);
    assert_eq!(refused(r), Refusal::PasswordWithoutTls);
    assert!(!has(&log.borrow().clear, PW.as_bytes()));
    // Con TLS sí, terminada en un byte nulo.
    let chunks = vec![
        wire(0, &[hello()]),
        Vec::new(),
        wire(3, &[more(4)]),
        wire(5, &[ok()]),
    ];
    let (r, log) = start(verify(), chunks);
    assert!(r.is_ok());
    {
        let log = log.borrow();
        let mut pw = PW.as_bytes().to_vec();
        pw.push(0);
        assert!(log.secret.ends_with(&wire(4, &[pw])));
        assert!(!has(&log.clear, PW.as_bytes()));
    }
    // TLS falla, o el transporte dice que negoció y el canal no está cifrado: no se
    // envía nada más.
    for (mode, what) in [(TlsMode::Fails, "certificado"), (TlsMode::Lies, "cifrado")] {
        let chunks = vec![
            wire(0, &[hello()]),
            Vec::new(),
            wire(3, &[more(4)]),
            wire(5, &[ok()]),
        ];
        let (r, log) = start_with(&options(verify()), mode, chunks);
        assert!(
            matches!(&r, Err(Error::Tls(m)) if m.contains(what)),
            "{:?}",
            r.err()
        );
        assert_eq!(log.borrow().written(), 36);
    }
    // El servidor solo dice una vez cómo va: tras «rápida» no puede pedir la
    // contraseña, ni pedirla dos veces.
    for first in [3, 4] {
        let chunks = match first {
            3 => vec![
                wire(0, &[hello()]),
                Vec::new(),
                wire(3, &[more(3), more(4)]),
            ],
            _ => vec![
                wire(0, &[hello()]),
                Vec::new(),
                wire(3, &[more(4)]),
                wire(5, &[more(4)]),
                wire(7, &[ok()]),
            ],
        };
        let (r, log) = start(verify(), chunks);
        protocol(r, "autenticarse");
        let log = log.borrow();
        let sent = log
            .secret
            .windows(PW.len())
            .filter(|w| *w == PW.as_bytes())
            .count();
        assert_eq!(sent, usize::from(first == 4));
    }
    // Datos de autenticación que no son ni una cosa ni otra.
    for data in [vec![1, 2], vec![1], vec![1, 3, 0], vec![1, 4, 4]] {
        let chunks = vec![
            wire(0, &[hello()]),
            Vec::new(),
            wire(3, &[data]),
            wire(5, &[ok()]),
        ];
        let (r, log) = start(verify(), chunks);
        protocol(r, "inesperados");
        assert!(!has(&log.borrow().secret, PW.as_bytes()));
    }
    for junk in [vec![7], vec![0xFB], Vec::new()] {
        let (r, _) = start(Tls::Off, vec![wire(0, &[hello()]), wire(2, &[junk])]);
        assert!(matches!(r, Err(Error::Protocol(_))));
    }
    // El servidor rechaza la contraseña.
    let (r, _) = start(Tls::Off, vec![wire(0, &[hello()]), wire(2, &[err(1045)])]);
    assert!(matches!(r, Err(Error::Server { code: 1045, .. })));
    // La contraseña no se imprime.
    let o = options(Tls::Off);
    assert!(!format!("{o:?}").contains(PW));
    assert_eq!(format!("{:?}", Password::new(PW)), "Password(***)");
    assert_eq!(Password::from(PW.to_string()), Password::from(PW));
}

#[test]
fn a_server_cannot_ask_for_files() {
    let mut ask = vec![0xFB];
    ask.extend_from_slice(b"/etc/passwd");
    let (mut c, log) = session(vec![wire(1, &[ask]), wire(3, &[ok()])]);
    assert_eq!(
        c.query("select 1").err(),
        Some(Error::Refused(Refusal::LocalFile))
    );
    // Y la conexión no se vuelve a usar.
    assert!(c.is_broken());
    let written = log.borrow().written();
    assert_eq!(c.query("select 1").err(), Some(Error::Closed));
    assert_eq!(c.ping().err(), Some(Error::Closed));
    assert_eq!(c.prepare("select 1").err(), Some(Error::Closed));
    assert_eq!(c.use_database("a").err(), Some(Error::Closed));
    assert_eq!(c.reset().err(), Some(Error::Closed));
    c.quit();
    assert_eq!(log.borrow().written(), written);
    // Una conexión sana sí se despide.
    let (c, log) = session(vec![]);
    c.quit();
    assert!(log.borrow().clear.ends_with(&wire(0, &[vec![0x01]])));
    // El driver no anuncia que sepa enviar ficheros ni varias sentencias.
    let sent = Response::decode(&log.borrow().clear[4..]).unwrap();
    assert!(!sent.hello.caps.has(caps::LOCAL_FILES));
    assert!(!sent.hello.caps.has(caps::MULTI_STATEMENTS));
    assert!(!sent.hello.caps.has(caps::MULTI_RESULTS));
}

#[test]
fn results_are_read_as_the_protocol_says() {
    let int = column("n", ty::LONG, 0);
    let result = |rows: &[Vec<u8>]| {
        let mut m = vec![count(2), int.clone(), column("v", ty::VAR_STRING, 0)];
        m.extend_from_slice(rows);
        m.push(end());
        wire(1, &m)
    };
    let (mut c, log) = session(vec![
        result(&[row(&["1", "a"]), row(&["2", "b"]), row(&["3", "c"])]),
        result(&[row(&["1", "a"]), row(&["2", "b"]), row(&["3", "c"])]),
        wire(1, &[ok_with(status::IN_TRANS, false)]),
        wire(1, &[err(1146)]),
        wire(1, &[count(1), int.clone(), row(&["1"]), err(1317)]),
        wire(1, &[ok()]),
    ]);
    let out = c.query("select").unwrap();
    assert_eq!(out.rows.len(), 3);
    assert_eq!(out.rows[2], [Value::Int(3), Value::Bytes(b"c".to_vec())]);
    assert_eq!((out.columns.len(), out.columns[1].name.as_str()), (2, "v"));
    assert_eq!((out.warnings, out.truncated, out.affected), (2, false, 0));
    // Las órdenes empiezan en la secuencia 0.
    let sent = log.borrow().clear.len();
    assert_eq!(
        log.borrow().clear[sent - 11..],
        wire(0, &[b"\x03select".to_vec()])
    );
    // Con límite: las primeras, y se dice que había más.
    let out = c.query_limit("select", 2).unwrap();
    assert_eq!((out.rows.len(), out.truncated), (2, true));
    assert_eq!(out.rows[1][0], Value::Int(2));
    // Sin filas: lo que dice el OK.
    assert!(!c.in_transaction());
    let out = c.query("update").unwrap();
    assert_eq!((out.affected, out.last_insert_id, out.warnings), (3, 9, 2));
    assert!(out.columns.is_empty() && out.rows.is_empty() && !out.truncated);
    assert!(c.in_transaction());
    // Un error del servidor, al principio o a media respuesta, no rompe la conexión.
    assert!(matches!(
        c.query("select"),
        Err(Error::Server { code: 1146, .. })
    ));
    assert!(matches!(
        c.query("select"),
        Err(Error::Server { code: 1317, .. })
    ));
    assert!(!c.is_broken());
    c.ping().unwrap();
    assert!(!c.in_transaction());

    // Lo que no es del protocolo rompe la conexión.
    type Case = (&'static str, Vec<Vec<u8>>);
    let cases: Vec<Case> = vec![
        // Cero columnas se lee como un OK, y no lo es.
        ("", vec![count(0), end()]),
        ("columnas", vec![count(MAX_COLUMNS + 1)]),
        ("columnas", vec![vec![2, 0]]),
        (
            "más resultados",
            vec![ok_with(status::MORE_RESULTS_EXISTS, false)],
        ),
        (
            "más resultados",
            vec![
                count(1),
                int.clone(),
                ok_with(status::MORE_RESULTS_EXISTS, true),
            ],
        ),
        ("fila vacía", vec![count(1), int.clone(), Vec::new()]),
        ("", vec![count(1), int.clone(), row(&["1", "2"]), end()]),
        ("", vec![count(1), vec![1, 2, 3], end()]),
        ("", vec![Vec::new()]),
    ];
    for (what, messages) in cases {
        let (mut c, _) = session(vec![wire(1, &messages)]);
        protocol(c.query("select"), what);
        assert!(c.is_broken(), "{what}");
    }
    // El número máximo de columnas sí vale.
    let mut wide = vec![count(MAX_COLUMNS)];
    wide.extend(std::iter::repeat_n(int.clone(), MAX_COLUMNS as usize));
    wide.push(end());
    let (mut c, _) = session(vec![wire(1, &wide)]);
    assert_eq!(
        c.query("select").unwrap().columns.len(),
        MAX_COLUMNS as usize
    );
    // Secuencia equivocada, respuestas que nadie pidió y un servidor que cierra.
    let (mut c, _) = session(vec![wire(2, &[ok()])]);
    protocol(c.ping(), "secuencia");
    let (mut c, _) = session(vec![wire(1, &[ok(), ok()])]);
    c.ping().unwrap();
    protocol(c.ping(), "nadie pidió");
    let (mut c, _) = session(vec![]);
    assert!(matches!(c.ping(), Err(Error::Io(_))));
    assert!(c.is_broken());
    for reply in [count(1), vec![0xFE, 0, 0, 2, 0, 0, 0], Vec::new()] {
        let (mut c, _) = session(vec![wire(1, &[reply])]);
        assert!(matches!(c.ping(), Err(Error::Protocol(_))));
        assert!(c.is_broken());
    }
}

#[test]
fn text_becomes_typed_values() {
    let columns = vec![
        column("a", ty::LONGLONG, 0),
        column("b", ty::LONGLONG, flag::UNSIGNED),
        column("c", ty::DOUBLE, 0),
        column("d", ty::NEWDECIMAL, 0),
        column("e", ty::DATE, 0),
        column("f", ty::DATETIME, 0),
        column("g", ty::TIME, 0),
        column("h", ty::VAR_STRING, 0),
        column("i", ty::TINY, 0),
        column("j", ty::YEAR, flag::UNSIGNED),
        column("k", ty::TIMESTAMP, 0),
        column("l", ty::FLOAT, 0),
    ];
    let good = [
        "-5",
        "18446744073709551615",
        "1.5",
        "2.50",
        "2026-12-18",
        "2026-12-18 01:02:03.5",
        "-01:00:00",
        "12",
        "-128",
        "2026",
        "2026-12-18 01:02:03",
        "0.25",
    ];
    // Lo que no se entiende como su tipo llega tal cual, sin perderse.
    let odd = [
        "x",
        "-1",
        "inf",
        "1,5",
        "0000-00-00",
        "ayer",
        "25h",
        "\u{f1}",
        "",
        "MMXXVI",
        "nunca",
        "NaN",
    ];
    let mut m = vec![count(columns.len() as u64)];
    m.extend(columns);
    m.push(row(&good));
    m.push(row(&odd));
    let mut nulls = vec![0xFB; 12];
    nulls[7] = 0;
    m.push(nulls);
    m.push(end());
    let (mut c, _) = session(vec![wire(1, &m)]);
    let out = c.query("select").unwrap();
    use kabi_types::temporal::{parse_date, parse_datetime};
    assert_eq!(
        out.rows[0],
        [
            Value::Int(-5),
            Value::UInt(u64::MAX),
            Value::Double(1.5),
            Value::Decimal(kabi_types::Decimal::parse("2.50").unwrap()),
            Value::Date(parse_date("2026-12-18").unwrap()),
            Value::DateTime(parse_datetime("2026-12-18 01:02:03.5", 6).unwrap()),
            Value::Time(-3_600_000_000),
            Value::Bytes(b"12".to_vec()),
            Value::Int(-128),
            Value::UInt(2026),
            Value::DateTime(parse_datetime("2026-12-18 01:02:03", 6).unwrap()),
            Value::Double(0.25),
        ]
    );
    let raw: Vec<Value> = odd
        .iter()
        .map(|v| Value::Bytes(v.as_bytes().to_vec()))
        .collect();
    assert_eq!(out.rows[1], raw);
    let mut nulls = vec![Value::Null; 12];
    nulls[7] = Value::Bytes(Vec::new());
    assert_eq!(out.rows[2], nulls);
}

#[test]
fn a_result_cannot_use_more_memory_than_the_limit() {
    let int = column("n", ty::LONG, 0);
    let result = |rows: usize| {
        let mut m = vec![count(1), int.clone()];
        m.extend(std::iter::repeat_n(row(&["7"]), rows));
        m.push(end());
        wire(1, &m)
    };
    // Cada fila cuenta lo que ocupa en memoria, no solo sus bytes en el cable.
    let value = size_of::<Value>() + size_of::<Vec<Value>>() + 2;
    let fixed = int.len() + size_of::<Column>();
    let mut o = options(Tls::Off);
    o.max_result = fixed + 10 * value;
    let (mut c, _) = session_with(&o, vec![result(10), result(11), result(0)]);
    assert_eq!(c.query("select").unwrap().rows.len(), 10);
    assert_eq!(c.query("select").err(), Some(Error::TooLarge));
    assert!(c.is_broken());
    assert_eq!(c.query("select").err(), Some(Error::Closed));
    // Las filas que se tiran por el límite de filas no cuentan.
    let (mut c, _) = session_with(&o, vec![result(500), result(1)]);
    let out = c.query_limit("select", 10).unwrap();
    assert_eq!((out.rows.len(), out.truncated), (10, true));
    assert_eq!(c.query("select").unwrap().rows.len(), 1);
    // Las columnas también cuentan.
    o.max_result = fixed - 1;
    let (mut c, _) = session_with(&o, vec![result(0)]);
    assert_eq!(c.query("select").err(), Some(Error::TooLarge));
    o.max_result = fixed;
    let (mut c, _) = session_with(&o, vec![result(0)]);
    assert!(c.query("select").unwrap().rows.is_empty());
    // Un mensaje mayor que el límite se corta al ver su cabecera, sin esperarlo. Antes
    // de entrar el límite es otro: el del saludo.
    o.max_result = 1000;
    let (mut c, log) = session_with(&o, vec![vec![0xE9, 0x03, 0x00, 0x01]]);
    let reads = log.borrow().reads;
    assert_eq!(c.query("select").err(), Some(Error::TooLarge));
    assert_eq!(log.borrow().reads, reads + 1);
    let (mut c, _) = session_with(&o, vec![vec![0xE8, 0x03, 0x00, 0x01]]);
    assert!(matches!(c.query("select"), Err(Error::Io(_))));
}

#[test]
fn a_long_value_is_a_row_and_not_the_end() {
    // Una fila que empieza por `0xFE` lleva un valor de 16 MiB o más: no es el final.
    let big = "x".repeat((16 << 20) + 5);
    let text = column("v", ty::VAR_STRING, 0);
    let (mut c, _) = session(vec![wire(1, &[count(1), text, row(&[&big]), end()])]);
    let out = c.query("select").unwrap();
    assert_eq!(out.rows, [[Value::Bytes(big.into_bytes())]]);
}

#[test]
fn prepared_statements() {
    let mut ok3 = Vec::new();
    PrepareOk {
        id: 5,
        columns: 1,
        params: 2,
        warnings: 0,
    }
    .encode(&mut ok3);
    let def = column("?", ty::VAR_STRING, 0);
    let int = column("n", ty::LONGLONG, 0);
    let mut binary = vec![0, 0];
    binary.extend_from_slice(&7i64.to_le_bytes());
    let (mut c, log) = session(vec![
        wire(1, &[ok3.clone(), def.clone(), def.clone(), int.clone()]),
        wire(
            1,
            &[count(1), int.clone(), binary.clone(), binary.clone(), end()],
        ),
        wire(1, &[count(1), int.clone(), binary.clone(), binary, end()]),
        Vec::new(),
        wire(1, &[err(1064)]),
    ]);
    let s = c.prepare("select ? + ?").unwrap();
    assert_eq!(s.params(), 2);
    let args = [Value::Int(3), Value::Int(4)];
    let out = c.execute(&s, &args).unwrap();
    assert_eq!(out.rows, [[Value::Int(7)], [Value::Int(7)]]);
    let out = c.execute_limit(&s, &args, 1).unwrap();
    assert_eq!((out.rows.len(), out.truncated), (1, true));
    // Valores que no casan: no se envía nada y la conexión sigue.
    let written = log.borrow().written();
    for bad in [&args[..1], &[][..]] {
        let r = c.execute(&s, bad);
        assert!(matches!(r, Err(Error::Usage(_))), "{r:?}");
    }
    let r = c.execute(&s, &[Value::Int(1), Value::Double(f64::NAN)]);
    assert!(matches!(r, Err(Error::Usage(_))), "{r:?}");
    assert_eq!(log.borrow().written(), written);
    assert!(!c.is_broken());
    // Soltarla no espera respuesta: la orden lleva su identificador.
    c.close(s).unwrap();
    assert!(
        log.borrow()
            .clear
            .ends_with(&wire(0, &[vec![0x19, 5, 0, 0, 0]]))
    );
    assert!(matches!(
        c.prepare("select"),
        Err(Error::Server { code: 1064, .. })
    ));
    assert!(!c.is_broken());

    // Las definiciones que anuncia tienen que llegar, y ser definiciones.
    let (mut c, _) = session(vec![wire(1, &[ok3.clone(), def.clone(), def.clone()])]);
    assert!(matches!(c.prepare("select"), Err(Error::Io(_))));
    let (mut c, _) = session(vec![wire(1, &[ok3, def.clone(), vec![1, 2], int])]);
    assert!(matches!(c.prepare("select"), Err(Error::Protocol(_))));
    assert!(c.is_broken());
    let (mut c, _) = session(vec![wire(1, &[vec![9, 9]])]);
    assert!(matches!(c.prepare("select"), Err(Error::Protocol(_))));
}

#[test]
fn options_are_checked_before_anything_is_sent() {
    for (user, database, program) in [
        ("a\0na", None, "p"),
        ("ana", Some("a\0pp"), "p"),
        ("ana", None, "p\0"),
        ("", None, "p"),
    ] {
        let mut o = options(Tls::Off);
        o.user = user.to_string();
        o.database = database.map(str::to_string);
        o.program = program.to_string();
        let (r, log) = start_with(&o, TlsMode::Works, vec![wire(0, &[hello()])]);
        assert!(matches!(r, Err(Error::Usage(_))), "{:?}", r.err());
        assert_eq!((log.borrow().written(), log.borrow().reads), (0, 0));
    }
    let o = Options::new("h", "u", "p", Tls::Off);
    assert_eq!(
        (o.port, o.max_result, o.read_timeout),
        (3306, 64 << 20, None)
    );
    assert_eq!(o.connect_timeout, std::time::Duration::from_secs(10));
    assert_eq!(
        (o.program.as_str(), o.database.as_ref()),
        ("kabi-client", None)
    );
}
