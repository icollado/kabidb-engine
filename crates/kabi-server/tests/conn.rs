//! La conexión, con un cliente de prueba hecho con el mismo códec (hito 7c).

use kabi_catalog::Database;
use kabi_server::conn::{Connection, MAX_HANDSHAKE, Step, VERSION};
use kabi_sim::{Rng, SimDisk};
use kabi_sql::Engine;
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_types::Value;
use kabi_wire::auth::{PLUGIN, scramble};
use kabi_wire::caps::{self, Caps, status};
use kabi_wire::column::{Column, ty};
use kabi_wire::command::{Command, Execute, PrepareOk};
use kabi_wire::handshake::{AuthSwitch, Handshake, Hello, Response, decode_more_data};
use kabi_wire::packet::{Framer, write_message};
use kabi_wire::reply::{Error, Ok as OkPacket, Reply};
use kabi_wire::value::{decode_binary_row, decode_text_row};
use std::sync::Arc;

const PW: &str = "correct horse battery";
const NONCE: [u8; 20] = *b"abcdefghijklmnopqrst";
const CLIENT: u32 = caps::PROTOCOL_41
    | caps::PLUGIN_AUTH
    | caps::SECURE_CONNECTION
    | caps::PLUGIN_AUTH_LENENC_CLIENT_DATA
    | caps::CONNECT_WITH_DB
    | caps::TRANSACTIONS
    | caps::DEPRECATE_EOF;

fn engine() -> Engine<SimDisk> {
    let mut rng = Rng::new(1);
    let cfg = BufferConfig {
        base_page_size: 1024,
        classes: 1,
        memory_budget: 1 << 20,
        cooling_percent: 20,
    };
    let enc = Encryption::On {
        master: Arc::new(LocalMasterKey::new("pruebas", [7; 32])),
        entropy: Entropy::seeded(rng.fork()),
    };
    let d = SimDisk::new;
    let store = Store::open(cfg, vec![d()], d(), d(), d(), rng.fork(), enc).unwrap();
    let mut e = Engine::new(Database::create(store).unwrap());
    e.set_password_iterations(1000);
    e.set_entropy(Entropy::seeded(rng.fork()));
    let mut s = e.session();
    for sql in [
        "create database app",
        "use app",
        "create table t (id int auto_increment primary key, name varchar(10), price decimal(6,2),
           born datetime(3))",
        "insert into t (name, price, born) values ('a', 1.50, '2024-02-29 10:20:30.123'),
           (null, null, null)",
        &format!("create user ana identified by '{PW}'"),
        "grant all on app.* to ana",
    ] {
        e.execute(&mut s, sql, &[])
            .unwrap_or_else(|x| panic!("{sql}: {x}"));
    }
    e.close(s);
    e
}

/// Un cliente y su conexión.
struct Client {
    c: Connection,
    caps: Caps,
    seq: u8,
    framer: Framer,
    /// Lo último que dijo la conexión que hay que hacer.
    step: Step,
}

impl Client {
    /// Conecta y lee el saludo.
    fn connect(id: u32, tls: bool) -> (Client, Handshake) {
        let c = Connection::new(id, NONCE, "localhost", tls);
        let mut client = Client {
            c,
            caps: Caps(CLIENT),
            seq: 0,
            framer: Framer::new(1 << 26),
            step: Step::Continue,
        };
        let hello = client.read();
        assert_eq!(hello.len(), 1);
        (client, Handshake::decode(&hello[0]).unwrap())
    }

    /// Mensajes que la conexión ha enviado.
    fn read(&mut self) -> Vec<Vec<u8>> {
        let out = self.c.take_output();
        self.framer.feed(&out);
        let mut messages = Vec::new();
        while let Some(m) = self
            .framer
            .next(&mut self.seq)
            .expect("paquetes del servidor")
        {
            messages.push(m);
        }
        assert_eq!(self.framer.pending(), 0);
        messages
    }

    /// Envía un mensaje y devuelve lo que responde la conexión.
    fn send(&mut self, e: &mut Engine<SimDisk>, message: &[u8]) -> Vec<Vec<u8>> {
        let mut wire = Vec::new();
        write_message(message, &mut self.seq, &mut wire);
        self.step = self.c.receive(e, &wire);
        self.read()
    }

    /// Envía una orden: empieza una secuencia.
    fn command(&mut self, e: &mut Engine<SimDisk>, c: &Command) -> Vec<Vec<u8>> {
        let mut m = Vec::new();
        c.encode(self.caps, &mut m);
        self.seq = 0;
        self.send(e, &m)
    }

    fn response(&self, user: &str, auth: Vec<u8>, database: Option<&str>) -> Vec<u8> {
        let r = Response {
            hello: Hello {
                caps: self.caps,
                max_packet: 1 << 24,
                charset: 255,
            },
            user: user.to_string(),
            auth,
            database: database.map(str::to_string),
            plugin: Some(PLUGIN.to_string()),
            attrs: Vec::new(),
            zstd_level: None,
        };
        let mut m = Vec::new();
        r.encode(&mut m);
        m
    }

    /// Pasa a TLS: envía el `SSLRequest` y el transporte confirma.
    fn start_tls(&mut self, e: &mut Engine<SimDisk>) {
        self.caps = Caps(self.caps.0 | caps::SSL);
        let mut m = Vec::new();
        Hello {
            caps: self.caps,
            max_packet: 1 << 24,
            charset: 255,
        }
        .encode_ssl_request(&mut m);
        assert_eq!(self.send(e, &m), Vec::<Vec<u8>>::new());
        assert_eq!(self.step, Step::StartTls);
        self.c.tls_started();
    }

    /// Entra como `root`, que no tiene contraseña.
    fn root(e: &mut Engine<SimDisk>) -> Client {
        let (mut c, _) = Client::connect(1, false);
        let m = c.response("root", Vec::new(), Some("app"));
        let got = c.send(e, &m);
        assert_eq!(c.ok(&got).status, status::AUTOCOMMIT);
        assert!(c.c.authenticated());
        c
    }

    fn reply(&self, messages: &[Vec<u8>]) -> Reply {
        assert_eq!(messages.len(), 1, "{messages:?}");
        Reply::decode(&messages[0], self.caps).unwrap()
    }

    fn ok(&self, messages: &[Vec<u8>]) -> OkPacket {
        match self.reply(messages) {
            Reply::Ok(ok) => ok,
            other => panic!("se esperaba OK: {other:?}"),
        }
    }

    fn error(&self, messages: &[Vec<u8>]) -> Error {
        match self.reply(messages) {
            Reply::Error(e) => e,
            other => panic!("se esperaba un error: {other:?}"),
        }
    }

    /// Ejecuta una sentencia y devuelve sus columnas y sus filas en texto.
    fn query(
        &mut self,
        e: &mut Engine<SimDisk>,
        sql: &str,
    ) -> (Vec<Column>, Vec<Vec<Option<String>>>) {
        let got = self.command(
            e,
            &Command::Query {
                sql: sql.to_string(),
                attrs: Vec::new(),
            },
        );
        let (columns, rows) = self.resultset(&got);
        let rows = rows
            .iter()
            .map(|r| {
                decode_text_row(r, columns.len())
                    .unwrap()
                    .into_iter()
                    .map(|v| v.map(|b| String::from_utf8(b).unwrap()))
                    .collect()
            })
            .collect();
        (columns, rows)
    }

    /// Parte un resultado en sus columnas y sus filas sin decodificar.
    fn resultset(&self, m: &[Vec<u8>]) -> (Vec<Column>, Vec<Vec<u8>>) {
        let n = usize::from(m[0][0]);
        assert_eq!(m[0].len(), 1, "{m:?}");
        let columns: Vec<Column> = m[1..=n]
            .iter()
            .map(|c| Column::decode(c).unwrap())
            .collect();
        let mut at = 1 + n;
        if !self.caps.has(caps::DEPRECATE_EOF) {
            assert!(matches!(
                Reply::decode(&m[at], self.caps),
                Ok(Reply::Eof(_))
            ));
            at += 1;
        }
        let rows = m[at..m.len() - 1].to_vec();
        match Reply::decode(&m[m.len() - 1], self.caps).unwrap() {
            Reply::Ok(ok) => assert!(ok.eof),
            Reply::Eof(_) => assert!(!self.caps.has(caps::DEPRECATE_EOF)),
            other => panic!("fin del resultado: {other:?}"),
        }
        (columns, rows)
    }
}

fn texts(rows: &[Vec<Option<String>>]) -> Vec<String> {
    rows.iter()
        .map(|r| {
            r.iter()
                .map(|v| v.clone().unwrap_or_else(|| "NULL".to_string()))
                .collect::<Vec<_>>()
                .join("|")
        })
        .collect()
}

#[test]
fn greeting() {
    for tls in [false, true] {
        let (c, hello) = Client::connect(77, tls);
        assert_eq!(hello.version, VERSION);
        assert_eq!(hello.connection_id, 77);
        assert_eq!(hello.nonce, NONCE);
        assert_eq!(hello.plugin, PLUGIN);
        assert_eq!(hello.charset, 255);
        assert_eq!(hello.caps.has(caps::SSL), tls);
        for cap in [
            caps::PROTOCOL_41,
            caps::PLUGIN_AUTH,
            caps::SECURE_CONNECTION,
            caps::DEPRECATE_EOF,
            caps::CONNECT_WITH_DB,
            caps::PLUGIN_AUTH_LENENC_CLIENT_DATA,
        ] {
            assert!(hello.caps.has(cap));
        }
        // Lo que no se implementa no se anuncia.
        for cap in [
            caps::COMPRESS,
            caps::MULTI_STATEMENTS,
            caps::SESSION_TRACK,
            caps::LOCAL_FILES,
        ] {
            assert!(!hello.caps.has(cap));
        }
        assert!(!c.c.authenticated());
    }
}

#[test]
fn queries_and_results() {
    let mut e = engine();
    let mut c = Client::root(&mut e);
    let (columns, rows) = c.query(
        &mut e,
        "select id, name, price, born, id * 1.5 x from t order by id",
    );
    let names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["id", "name", "price", "born", "x"]);
    let types: Vec<u8> = columns.iter().map(|c| c.ty).collect();
    assert_eq!(
        types,
        [
            ty::LONGLONG,
            ty::VAR_STRING,
            ty::NEWDECIMAL,
            ty::DATETIME,
            ty::NEWDECIMAL
        ]
    );
    assert_eq!(
        (columns[1].charset, columns[2].decimals, columns[3].decimals),
        (255, 2, 3)
    );
    assert_eq!(
        texts(&rows),
        [
            "1|a|1.50|2024-02-29 10:20:30.123|1.5",
            "2|NULL|NULL|NULL|3.0"
        ]
    );
    assert_eq!(
        texts(&c.query(&mut e, "select 1 where false").1),
        Vec::<String>::new()
    );
    // Un entero sin signo lleva su marca: sin ella el cliente lo leería con signo.
    let (columns, rows) = c.query(
        &mut e,
        "select cast(18446744073709551615 as unsigned) u, -1 s",
    );
    assert_eq!(texts(&rows), ["18446744073709551615|-1"]);
    let unsigned = |c: &Column| c.flags & kabi_wire::column::flag::UNSIGNED != 0;
    assert_eq!(
        (unsigned(&columns[0]), unsigned(&columns[1])),
        (true, false)
    );
    // Sentencias sin filas: afectadas, último identificador y estado.
    let ins = Command::Query {
        sql: "insert into t (name) values ('c'), ('d')".into(),
        attrs: Vec::new(),
    };
    let got = c.command(&mut e, &ins);
    let ok = c.ok(&got);
    assert_eq!(
        (ok.affected, ok.last_insert_id, ok.status),
        (2, 3, status::AUTOCOMMIT)
    );
    let q = |sql: &str| Command::Query {
        sql: sql.into(),
        attrs: Vec::new(),
    };
    let got = c.command(&mut e, &q("begin"));
    assert_eq!(c.ok(&got).status, status::AUTOCOMMIT | status::IN_TRANS);
    let got = c.command(&mut e, &q("set unique_checks = 0"));
    assert_eq!(c.ok(&got).warnings, 1);
    let got = c.command(&mut e, &q("rollback"));
    assert_eq!(c.ok(&got).status, status::AUTOCOMMIT);
    let got = c.command(&mut e, &q("set autocommit = 0"));
    assert_eq!(c.ok(&got).status, 0);
    // Errores, con su SQLSTATE: la conexión sigue.
    for (sql, code, state) in [
        ("selec 1", 1064, "42000"),
        ("select * from nope", 1146, "42S02"),
        ("insert into t (id) values (1)", 1062, "23000"),
        (
            "select 1 from t where id = (select id from t)",
            1242,
            "21000",
        ),
        ("select 1; select 2", 1064, "42000"),
    ] {
        let got = c.command(&mut e, &q(sql));
        let err = c.error(&got);
        assert_eq!(
            (err.code, &err.state[..]),
            (code, state.as_bytes()),
            "{sql}"
        );
    }
    assert_eq!(texts(&c.query(&mut e, "select count(*) from t").1), ["4"]);
    // Otras órdenes.
    let got = c.command(&mut e, &Command::Ping);
    c.ok(&got);
    let got = c.command(&mut e, &Command::InitDb("information_schema".into()));
    c.ok(&got);
    assert_eq!(
        texts(&c.query(&mut e, "select database()").1),
        ["information_schema"]
    );
    let got = c.command(&mut e, &Command::InitDb("no`pe".into()));
    assert_eq!(c.error(&got).code, 1049);
    let got = c.command(&mut e, &Command::SetOption(1));
    c.ok(&got);
    let got = c.command(&mut e, &Command::SetOption(0));
    assert_eq!(c.error(&got).code, 1235);
    for code in [0x04, 0x12, 0x18, 0x1C, 0x11, 0xEE] {
        let got = c.command(&mut e, &Command::Unsupported(code));
        let want = if code == 0x11 { 1835 } else { 1047 };
        assert_eq!(c.error(&got).code, want, "{code:#x}");
    }
    // Una orden mal formada no cierra la conexión.
    c.seq = 0;
    let got = c.send(&mut e, &[0x19, 1, 0]);
    assert_eq!(c.error(&got).code, 1835);
    c.seq = 0;
    let got = c.send(&mut e, &[]);
    assert_eq!(c.error(&got).code, 1835);
    assert_eq!(c.step, Step::Continue);
    // COM_RESET_CONNECTION: la sesión vuelve a como entró, con la misma cuenta.
    c.command(&mut e, &q("use app"));
    c.command(&mut e, &q("set @v = 5"));
    c.command(&mut e, &q("prepare p from 'select 1'"));
    c.command(&mut e, &q("insert into t (name) values ('sin confirmar')"));
    let got = c.command(&mut e, &Command::ResetConnection);
    assert_eq!(c.ok(&got).status, status::AUTOCOMMIT);
    assert_eq!(
        texts(&c.query(&mut e, "select @v, database(), current_user()").1),
        ["NULL|NULL|root@localhost"]
    );
    assert_eq!(
        texts(&c.query(&mut e, "select count(*) from app.t").1),
        ["4"]
    );
    let got = c.command(&mut e, &q("execute p"));
    assert_eq!(c.error(&got).code, 1243);
    // COM_QUIT cierra sin responder y deshace lo que estuviera a medias.
    c.command(&mut e, &q("begin"));
    c.command(&mut e, &q("delete from app.t"));
    assert_eq!(c.command(&mut e, &Command::Quit), Vec::<Vec<u8>>::new());
    assert_eq!(c.step, Step::Close);
    assert_eq!(c.send(&mut e, &[0x0E]), Vec::<Vec<u8>>::new());
    assert_eq!(c.step, Step::Close);
    let mut other = Client::root(&mut e);
    assert_eq!(
        texts(&other.query(&mut e, "select count(*) from t").1),
        ["4"]
    );
}

#[test]
fn clients_without_deprecate_eof() {
    let mut e = engine();
    let (mut c, _) = Client::connect(1, false);
    c.caps = Caps(CLIENT & !caps::DEPRECATE_EOF);
    let m = c.response("root", Vec::new(), Some("app"));
    let got = c.send(&mut e, &m);
    c.ok(&got);
    // Un EOF tras las columnas y otro tras las filas.
    let got = c.command(
        &mut e,
        &Command::Query {
            sql: "select id from t".into(),
            attrs: Vec::new(),
        },
    );
    assert_eq!(got.len(), 1 + 1 + 1 + 2 + 1);
    assert_eq!(got[2], [0xFE, 0, 0, 2, 0]);
    assert_eq!(got[5], [0xFE, 0, 0, 2, 0]);
    let (columns, rows) = c.resultset(&got);
    assert_eq!((columns.len(), rows.len()), (1, 2));
    let got = c.command(&mut e, &Command::SetOption(1));
    assert!(matches!(c.reply(&got), Reply::Eof(_)));
}

#[test]
fn prepared_statements() {
    let mut e = engine();
    let mut c = Client::root(&mut e);
    let got = c.command(
        &mut e,
        &Command::StmtPrepare(
            "select id, name, price, born from t where id >= ? and id <> ?".into(),
        ),
    );
    // La respuesta, las definiciones de los dos parámetros y, sin DEPRECATE_EOF, un EOF.
    assert_eq!(got.len(), 3);
    let ok = PrepareOk::decode(&got[0]).unwrap();
    assert_eq!((ok.params, ok.columns), (2, 0));
    assert_eq!(Column::decode(&got[1]).unwrap().name, "?");
    let exec = |c: &mut Client, e: &mut Engine<SimDisk>, id: u32, values: &[Value]| {
        let body = Execute::encode(values, c.caps).unwrap();
        c.command(e, &Command::StmtExecute { id, body })
    };
    let got = exec(&mut c, &mut e, ok.id, &[Value::Int(1), Value::Int(9)]);
    let (columns, rows) = c.resultset(&got);
    let kinds: Vec<(u8, bool)> = columns.iter().map(|c| (c.ty, false)).collect();
    let rows: Vec<Vec<Value>> = rows
        .iter()
        .map(|r| decode_binary_row(r, &kinds).unwrap())
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0][0], Value::Int(1));
    assert_eq!(rows[0][1], Value::Bytes(b"a".to_vec()));
    assert_eq!(
        rows[0][2].clone(),
        Value::Decimal(kabi_types::Decimal::parse("1.50").unwrap())
    );
    assert!(matches!(&rows[0][3], Value::DateTime(d) if d.micros % 1_000_000 == 123_000));
    assert_eq!(rows[1][1..], [Value::Null, Value::Null, Value::Null]);
    // Otros valores, la misma sentencia; y un valor de texto donde va un número.
    let got = exec(&mut c, &mut e, ok.id, &[Value::Int(2), Value::Int(2)]);
    assert_eq!(c.resultset(&got).1.len(), 0);
    let got = exec(
        &mut c,
        &mut e,
        ok.id,
        &[Value::Bytes(b"2".to_vec()), Value::Null],
    );
    assert_eq!(c.resultset(&got).1.len(), 0);
    // Sin tipos nuevos valen los de la ejecución anterior.
    let again = [0, 1, 0, 0, 0, 0b10, 0, 1, b'1'];
    let got = c.command(
        &mut e,
        &Command::StmtExecute {
            id: ok.id,
            body: again.to_vec(),
        },
    );
    assert_eq!(c.resultset(&got).1.len(), 0);
    // Errores: número de parámetros, cursores, cuerpo mal formado, identificador.
    let got = exec(&mut c, &mut e, ok.id, &[Value::Int(1)]);
    assert_eq!(c.error(&got).code, 1835);
    let mut cursor = Execute::encode(&[Value::Int(1), Value::Int(1)], c.caps).unwrap();
    cursor[0] = 1;
    let got = c.command(
        &mut e,
        &Command::StmtExecute {
            id: ok.id,
            body: cursor,
        },
    );
    assert_eq!(c.error(&got).code, 1235);
    let got = exec(&mut c, &mut e, ok.id + 9, &[]);
    assert_eq!(c.error(&got).code, 1243);
    // Una que escribe, y una que no se analiza.
    let got = c.command(
        &mut e,
        &Command::StmtPrepare("insert into t (name) values (?)".into()),
    );
    let ins = PrepareOk::decode(&got[0]).unwrap();
    let got = exec(&mut c, &mut e, ins.id, &[Value::Bytes(b"z".to_vec())]);
    let done = c.ok(&got);
    assert_eq!((done.affected, done.last_insert_id), (1, 3));
    let got = c.command(&mut e, &Command::StmtPrepare("selec".into()));
    assert_eq!(c.error(&got).code, 1064);
    let got = c.command(&mut e, &Command::StmtPrepare("select 1".into()));
    assert_eq!(got.len(), 1);
    // RESET responde; CLOSE no, y la sentencia deja de existir.
    let got = c.command(&mut e, &Command::StmtReset(ok.id));
    c.ok(&got);
    let got = c.command(&mut e, &Command::StmtReset(999));
    assert_eq!(c.error(&got).code, 1243);
    assert_eq!(
        c.command(&mut e, &Command::StmtClose(ok.id)),
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(c.step, Step::Continue);
    let got = exec(&mut c, &mut e, ok.id, &[Value::Int(1), Value::Int(1)]);
    assert_eq!(c.error(&got).code, 1243);
    // COM_RESET_CONNECTION olvida las demás.
    c.command(&mut e, &Command::ResetConnection);
    let got = exec(&mut c, &mut e, ins.id, &[Value::Bytes(b"y".to_vec())]);
    assert_eq!(c.error(&got).code, 1243);
}

#[test]
fn password_authentication() {
    let mut e = engine();
    // La primera vez hace falta la contraseña, y solo viaja con TLS.
    let (mut c, hello) = Client::connect(1, true);
    c.start_tls(&mut e);
    let m = c.response("ana", scramble(PW.as_bytes(), &hello.nonce), Some("app"));
    let got = c.send(&mut e, &m);
    assert_eq!(decode_more_data(&got[0]), Ok(&[4u8][..]));
    assert!(!c.c.authenticated());
    let mut pw = PW.as_bytes().to_vec();
    pw.push(0);
    let got = c.send(&mut e, &pw);
    c.ok(&got);
    assert!(c.c.authenticated());
    assert_eq!(
        texts(&c.query(&mut e, "select current_user(), database()").1),
        ["ana@%|app"]
    );
    // Desde entonces basta la respuesta al reto, también sin TLS.
    let (mut c, hello) = Client::connect(2, false);
    let m = c.response("ana", scramble(PW.as_bytes(), &hello.nonce), None);
    let got = c.send(&mut e, &m);
    assert_eq!(got.len(), 2);
    assert_eq!(decode_more_data(&got[0]), Ok(&[3u8][..]));
    c.ok(&got[1..]);
    assert_eq!(texts(&c.query(&mut e, "select database()").1), ["NULL"]);
    // Un reto distinto da otra respuesta: la de antes no sirve.
    let other: [u8; 20] = *b"tsrqponmlkjihgfedcba";
    let mut conn = Connection::new(3, other, "localhost", false);
    conn.take_output();
    let mut wire = Vec::new();
    write_message(&m, &mut 1, &mut wire);
    conn.receive(&mut e, &wire);
    let out = conn.take_output();
    assert_eq!(decode_more_data(&out[4..]), Ok(&[4u8][..]));
    assert!(!conn.authenticated());
}

#[test]
fn the_password_never_travels_without_tls() {
    let mut e = engine();
    for attempt in [PW.as_bytes().to_vec(), vec![2]] {
        let (mut c, hello) = Client::connect(1, false);
        let m = c.response("ana", scramble(PW.as_bytes(), &hello.nonce), None);
        let got = c.send(&mut e, &m);
        assert_eq!(decode_more_data(&got[0]), Ok(&[4u8][..]));
        // La contraseña en claro, o la petición de la clave RSA: las dos se rechazan.
        let got = c.send(&mut e, &attempt);
        assert_eq!(c.error(&got).code, 3159);
        assert_eq!(c.step, Step::Close);
        assert!(!c.c.authenticated());
    }
    // Y no cuentan como fallos: la cuenta no se bloquea por esto.
    let (mut c, hello) = Client::connect(1, true);
    c.start_tls(&mut e);
    let m = c.response("ana", scramble(PW.as_bytes(), &hello.nonce), None);
    c.send(&mut e, &m);
    let mut pw = PW.as_bytes().to_vec();
    pw.push(0);
    let got = c.send(&mut e, &pw);
    c.ok(&got);
}

/// Intenta entrar con TLS y la contraseña completa. Devuelve el código del error, o 0.
fn full(e: &mut Engine<SimDisk>, user: &str, password: &str) -> u16 {
    let (mut c, hello) = Client::connect(1, true);
    c.start_tls(e);
    let m = c.response(user, scramble(password.as_bytes(), &hello.nonce), None);
    let got = c.send(e, &m);
    if got.len() == 2 {
        return 0;
    }
    if decode_more_data(&got[0]).is_err() {
        return c.error(&got).code;
    }
    let mut pw = password.as_bytes().to_vec();
    pw.push(0);
    let got = c.send(e, &pw);
    match c.reply(&got) {
        Reply::Ok(_) => 0,
        Reply::Error(err) => {
            assert_eq!(c.step, Step::Close);
            err.code
        }
        other => panic!("{other:?}"),
    }
}

/// Intenta entrar sin TLS, solo con la respuesta al reto: 3 si basta, 4 si hace falta la
/// contraseña, o el código del error.
fn fast(e: &mut Engine<SimDisk>, user: &str, password: &str) -> u16 {
    let (mut c, hello) = Client::connect(1, false);
    let m = c.response(user, scramble(password.as_bytes(), &hello.nonce), None);
    let got = c.send(e, &m);
    match decode_more_data(&got[0]) {
        Ok(data) => u16::from(data[0]),
        Err(_) => c.error(&got).code,
    }
}

#[test]
fn wrong_passwords_and_lockout() {
    let mut e = engine();
    e.set_now(1_000_000);
    // Contraseña equivocada y usuario que no existe: lo mismo, paso a paso.
    assert_eq!(full(&mut e, "ana", "no es esta, ni de lejos"), 1045);
    assert_eq!(full(&mut e, "nadie", PW), 1045);
    assert_eq!(fast(&mut e, "nadie", PW), 4);
    assert_eq!(fast(&mut e, "ana", PW), 4);
    assert_eq!(full(&mut e, "ana", PW), 0);
    assert_eq!(fast(&mut e, "ana", PW), 3);
    // Una respuesta equivocada al reto pide la contraseña, y cuenta como fallo.
    for _ in 0..4 {
        assert_eq!(fast(&mut e, "ana", "otra distinta, larga"), 4);
    }
    assert_eq!(fast(&mut e, "ana", PW), 3);
    for _ in 0..5 {
        assert_eq!(fast(&mut e, "ana", "otra distinta, larga"), 4);
    }
    // Bloqueada: ni la respuesta buena ni la contraseña buena.
    assert_eq!(fast(&mut e, "ana", PW), 3955);
    assert_eq!(full(&mut e, "ana", PW), 3955);
    e.set_now(1_000_000 + 15 * 60_000);
    assert_eq!(fast(&mut e, "ana", PW), 3);
    // Bloqueada a mano.
    let mut root = Client::root(&mut e);
    root.query(&mut e, "select 1");
    let run = |c: &mut Client, e: &mut Engine<SimDisk>, sql: &str| {
        let got = c.command(
            e,
            &Command::Query {
                sql: sql.into(),
                attrs: Vec::new(),
            },
        );
        c.ok(&got);
    };
    run(&mut root, &mut e, "alter user ana account lock");
    assert_eq!(fast(&mut e, "ana", PW), 3118);
    assert_eq!(full(&mut e, "ana", PW), 3118);
    run(&mut root, &mut e, "alter user ana account unlock");
    assert_eq!(fast(&mut e, "ana", PW), 3);
    // Al cambiar la contraseña, la respuesta con la vieja deja de bastar al momento...
    let new = "una nueva y bien larga";
    run(
        &mut root,
        &mut e,
        &format!("set password for ana = '{new}'"),
    );
    assert_eq!(fast(&mut e, "ana", PW), 4);
    assert_eq!(full(&mut e, "ana", PW), 1045);
    assert_eq!(fast(&mut e, "ana", new), 4);
    assert_eq!(full(&mut e, "ana", new), 0);
    assert_eq!(fast(&mut e, "ana", new), 3);
    // ...también si el cambio se confirma más tarde, con entradas por medio.
    run(&mut root, &mut e, "begin");
    run(&mut root, &mut e, &format!("set password for ana = '{PW}'"));
    assert_eq!(full(&mut e, "ana", new), 0);
    assert_eq!(fast(&mut e, "ana", new), 3);
    run(&mut root, &mut e, "commit");
    assert_eq!(fast(&mut e, "ana", new), 4);
    assert_eq!(full(&mut e, "ana", new), 1045);
    assert_eq!(full(&mut e, "ana", PW), 0);
    // Una cuenta borrada no entra por la vía rápida.
    assert_eq!(fast(&mut e, "ana", PW), 3);
    run(&mut root, &mut e, "drop user ana");
    assert_eq!(fast(&mut e, "ana", PW), 4);
    assert_eq!(full(&mut e, "ana", PW), 1045);
}

#[test]
fn other_authentication_methods_are_switched() {
    let mut e = engine();
    assert_eq!(full(&mut e, "ana", PW), 0);
    // Un cliente que responde con `mysql_native_password`: se le pide este método.
    let (mut c, _) = Client::connect(1, false);
    let mut m = c.response("ana", vec![9; 20], Some("app"));
    let at = m
        .windows(PLUGIN.len())
        .position(|w| w == PLUGIN.as_bytes())
        .unwrap();
    m.truncate(at);
    m.extend_from_slice(b"mysql_native_password\0");
    let got = c.send(&mut e, &m);
    let switch = AuthSwitch::decode(&got[0]).unwrap();
    assert_eq!(switch.plugin, PLUGIN);
    assert_eq!(switch.data, [&NONCE[..], &[0]].concat());
    let got = c.send(&mut e, &scramble(PW.as_bytes(), &NONCE));
    assert_eq!(decode_more_data(&got[0]), Ok(&[3u8][..]));
    c.ok(&got[1..]);
    assert_eq!(texts(&c.query(&mut e, "select database()").1), ["app"]);
}

#[test]
fn the_initial_schema() {
    let mut e = engine();
    let (mut c, _) = Client::connect(1, false);
    let m = c.response("root", Vec::new(), Some("nope"));
    let got = c.send(&mut e, &m);
    assert_eq!(c.error(&got).code, 1049);
    assert_eq!(c.step, Step::Close);
    assert!(!c.c.authenticated());
    // Un nombre con comillas no rompe nada.
    let (mut c, _) = Client::connect(1, false);
    let m = c.response("root", Vec::new(), Some("a`; drop database app; -- "));
    let got = c.send(&mut e, &m);
    // `ER_WRONG_COLUMN_NAME`: no es un nombre válido, y no se ejecuta como texto.
    assert_eq!(c.error(&got).code, 1166);
    assert_eq!(c.step, Step::Close);
    let mut ok = Client::root(&mut e);
    assert_eq!(texts(&ok.query(&mut e, "select count(*) from t").1), ["2"]);
}

#[test]
fn nothing_runs_before_authentication() {
    let mut e = engine();
    let count = |e: &mut Engine<SimDisk>| {
        let mut c = Client::root(e);
        texts(&c.query(e, "select count(*) from t").1)
    };
    // Una orden en vez de la respuesta al saludo.
    let (mut c, _) = Client::connect(1, false);
    let mut m = Vec::new();
    Command::Query {
        sql: "delete from app.t".into(),
        attrs: Vec::new(),
    }
    .encode(c.caps, &mut m);
    let got = c.send(&mut e, &m);
    assert_eq!(c.error(&got).code, 1043);
    assert_eq!(c.step, Step::Close);
    // Tras el error la conexión está cerrada: un saludo bueno detrás ya no entra.
    let m2 = c.response("root", Vec::new(), None);
    assert_eq!(c.send(&mut e, &m2), Vec::<Vec<u8>>::new());
    assert_eq!(c.step, Step::Close);
    assert!(!c.c.authenticated());
    // Una orden mientras se espera la contraseña.
    let (mut c, hello) = Client::connect(1, true);
    c.start_tls(&mut e);
    let r = c.response("ana", scramble(PW.as_bytes(), &hello.nonce), None);
    c.send(&mut e, &r);
    let got = c.send(&mut e, &m);
    assert_eq!(c.error(&got).code, 1045);
    assert!(!c.c.authenticated());
    assert_eq!(count(&mut e), ["2"]);
    // Bytes detrás del SSLRequest: son para TLS, nunca se leen como protocolo. Aunque
    // sean una respuesta al saludo bien formada, no autentican ni antes ni después.
    let (mut c, _) = Client::connect(1, true);
    c.caps = Caps(c.caps.0 | caps::SSL);
    let mut ssl = Vec::new();
    Hello {
        caps: c.caps,
        max_packet: 1 << 24,
        charset: 255,
    }
    .encode_ssl_request(&mut ssl);
    let mut wire = Vec::new();
    let mut seq = 1;
    write_message(&ssl, &mut seq, &mut wire);
    let ssl_len = wire.len();
    write_message(&c.response("root", Vec::new(), None), &mut seq, &mut wire);
    assert_eq!(c.c.receive(&mut e, &wire), Step::StartTls);
    assert_eq!(c.c.take_output(), Vec::<u8>::new());
    // Más bytes mientras TLS no ha terminado: siguen sin leerse.
    assert_eq!(c.c.receive(&mut e, &wire[ssl_len..]), Step::Continue);
    assert!(!c.c.authenticated());
    let for_tls = c.c.take_tls_bytes();
    assert_eq!(for_tls, [&wire[ssl_len..], &wire[ssl_len..]].concat());
    assert_eq!(c.c.take_tls_bytes(), Vec::<u8>::new());
    // Lo que quede sin recoger se descarta al pasar al canal seguro.
    c.c.receive(&mut e, &wire[ssl_len..]);
    c.c.tls_started();
    assert_eq!(c.c.receive(&mut e, &[]), Step::Continue);
    assert_eq!(c.c.take_output(), Vec::<u8>::new());
    assert!(!c.c.authenticated());
    assert_eq!(c.c.take_tls_bytes(), Vec::<u8>::new());
    // SSLRequest donde no hay TLS, dos veces, o anunciar TLS y seguir en claro.
    let (mut c, _) = Client::connect(1, false);
    let got = c.send(&mut e, &ssl);
    assert_eq!(c.error(&got).code, 1043);
    let (mut c, _) = Client::connect(1, true);
    c.start_tls(&mut e);
    let got = c.send(&mut e, &ssl);
    assert_eq!(c.error(&got).code, 1043);
    let (mut c, _) = Client::connect(1, true);
    c.caps = Caps(c.caps.0 | caps::SSL);
    let m = c.response("root", Vec::new(), None);
    let got = c.send(&mut e, &m);
    assert_eq!(c.error(&got).code, 1043);
    // Sin CLIENT_PLUGIN_AUTH o sin el protocolo 4.1.
    for missing in [caps::PLUGIN_AUTH, caps::PROTOCOL_41] {
        let (mut c, _) = Client::connect(1, false);
        c.caps = Caps(CLIENT & !missing);
        let m = c.response("root", Vec::new(), None);
        let got = c.send(&mut e, &m);
        c.caps = Caps(CLIENT);
        assert_eq!(c.error(&got).code, 1043);
        assert_eq!(c.step, Step::Close);
    }
    // Secuencia equivocada y mensaje demasiado grande antes de entrar.
    let (mut c, _) = Client::connect(1, false);
    c.seq = 5;
    let m = c.response("root", Vec::new(), None);
    c.c.receive(&mut e, &{
        let mut w = Vec::new();
        write_message(&m, &mut 5, &mut w);
        w
    });
    c.seq = 1;
    let got = c.read();
    assert_eq!(c.error(&got).code, 1156);
    let (mut c, _) = Client::connect(1, false);
    let big = ((MAX_HANDSHAKE + 1) as u32).to_le_bytes();
    assert_eq!(
        c.c.receive(&mut e, &[big[0], big[1], big[2], 1]),
        Step::Close
    );
    let got = c.read();
    assert_eq!(c.error(&got).code, 1153);
    // Ya dentro, el límite es el de una sentencia.
    let mut c = Client::root(&mut e);
    let long = format!("select '{}'", "x".repeat(MAX_HANDSHAKE));
    assert_eq!(
        c.query(&mut e, &long).1[0][0].as_ref().unwrap().len(),
        MAX_HANDSHAKE
    );
    assert_eq!(count(&mut e), ["2"]);
}

#[test]
fn a_statement_that_waits_is_resumed() {
    let mut e = engine();
    let mut a = Client::root(&mut e);
    let mut b = Client::root(&mut e);
    let q = |sql: &str| Command::Query {
        sql: sql.into(),
        attrs: Vec::new(),
    };
    a.command(&mut e, &q("begin"));
    let got = a.command(&mut e, &q("update t set name = 'de a' where id = 1"));
    a.ok(&got);
    // B quiere la misma fila: espera a la transacción de A, sin responder todavía.
    let got = b.command(&mut e, &q("update t set name = 'de b' where id = 1"));
    assert_eq!(got, Vec::<Vec<u8>>::new());
    let Step::Wait(holder) = b.step else {
        panic!("se esperaba una espera: {:?}", b.step);
    };
    assert_eq!(Some(holder), a.c.session().unwrap().txn());
    // Lo que B envíe mientras tanto espera su turno.
    let mut wire = Vec::new();
    let mut ping = Vec::new();
    Command::Ping.encode(b.caps, &mut ping);
    write_message(&ping, &mut 0, &mut wire);
    assert_eq!(b.c.receive(&mut e, &wire), Step::Continue);
    assert_eq!(b.c.take_output(), Vec::<u8>::new());
    // Reanudar antes de tiempo vuelve a esperar.
    assert_eq!(b.c.resume(&mut e), Step::Wait(holder));
    let got = a.command(&mut e, &q("commit"));
    a.ok(&got);
    // Ahora sí: la respuesta a la sentencia y, detrás, la del ping.
    assert_eq!(b.c.resume(&mut e), Step::Continue);
    let out = b.c.take_output();
    let mut replies = Vec::new();
    let mut rest = &out[..];
    while !rest.is_empty() {
        let n = usize::from(rest[0]);
        // Cada respuesta sigue la secuencia de su orden.
        assert_eq!((rest[1], rest[2], rest[3]), (0, 0, 1));
        replies.push(rest[4..4 + n].to_vec());
        rest = &rest[4 + n..];
    }
    assert_eq!(replies.len(), 2);
    assert_eq!(b.ok(&replies[..1]).affected, 1);
    assert_eq!(b.ok(&replies[1..]).affected, 0);
    assert_eq!(
        texts(&a.query(&mut e, "select name from t where id = 1").1),
        ["de b"]
    );
}
