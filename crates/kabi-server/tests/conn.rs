//! La conexión, con un cliente de prueba hecho con el mismo códec (hito 7c).

use kabi_catalog::Database;
use kabi_server::conn::{Cancel, Connection, MAX_HANDSHAKE, PEEK, Peek, Step, VERSION, Verdict};
use kabi_sim::{Rng, SimDisk};
use kabi_sql::{Door, Engine, Process, Session, Unwatched, Watch};
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_types::Value;
use kabi_wire::auth::{PLUGIN, scramble};
use kabi_wire::caps::{self, Caps, status};
use kabi_wire::column::{Column, flag, ty};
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
        Client::root_as(e, 1)
    }

    /// Entra como `root` en la conexión con ese identificador.
    fn root_as(e: &mut Engine<SimDisk>, id: u32) -> Client {
        let (mut c, _) = Client::connect(id, false);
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
    // El nombre nunca pasa por un texto SQL: es un esquema que no existe, sin más.
    assert_eq!(c.error(&got).code, 1049);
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

/// Una orden, en los bytes que viajan.
fn wire(c: &Command, caps: Caps) -> Vec<u8> {
    let mut m = Vec::new();
    c.encode(caps, &mut m);
    let mut out = Vec::new();
    write_message(&m, &mut 0, &mut out);
    out
}

fn q(sql: &str) -> Command {
    Command::Query {
        sql: sql.into(),
        attrs: Vec::new(),
    }
}

/// Los mensajes que hay en la salida.
fn replies(out: &[u8]) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    let mut rest = out;
    while !rest.is_empty() {
        let n = usize::from(rest[0]);
        assert_eq!((rest[1], rest[2]), (0, 0));
        assert_ne!(
            rest[3], 0,
            "una respuesta nunca lleva la secuencia de la orden"
        );
        all.push(rest[4..4 + n].to_vec());
        rest = &rest[4 + n..];
    }
    all
}

/// Hito 12: el identificador de la conexión es el del saludo, y es el que ve
/// `CONNECTION_ID()`.
#[test]
fn the_connection_id_is_the_one_in_the_greeting() {
    let mut e = engine();
    // Sesiones que no llegan a conexión no desplazan los identificadores.
    let extra = e.session();
    e.close(extra);
    let (mut c, hello) = Client::connect(77, false);
    assert_eq!(hello.connection_id, 77);
    assert_eq!(c.c.id(), 77);
    let m = c.response("root", Vec::new(), Some("app"));
    let got = c.send(&mut e, &m);
    c.ok(&got);
    assert_eq!(c.c.session().unwrap().id(), 77);
    assert_eq!(texts(&c.query(&mut e, "select connection_id()").1), ["77"]);
}

/// Hito 12: las columnas que salen tal cual de una tabla dicen de cuál.
#[test]
fn columns_carry_their_origin() {
    let mut e = engine();
    let mut c = Client::root(&mut e);
    let (cols, _) = c.query(
        &mut e,
        "select id, name as n, price + 1, x.price from t as x where id = 1",
    );
    let names = |c: &Column| {
        [
            c.schema.clone(),
            c.table.clone(),
            c.org_table.clone(),
            c.name.clone(),
            c.org_name.clone(),
        ]
    };
    assert_eq!(names(&cols[0]), ["app", "x", "t", "id", "id"]);
    assert_eq!(names(&cols[1]), ["app", "x", "t", "n", "name"]);
    let expr = "(`price` + 1)";
    assert_eq!(names(&cols[2]), ["", "", "", expr, expr]);
    assert_eq!(names(&cols[3]), ["app", "x", "t", "price", "price"]);
    let keys = flag::PRI_KEY | flag::UNIQUE_KEY | flag::AUTO_INCREMENT;
    assert_eq!(cols[0].flags & keys, flag::PRI_KEY | flag::AUTO_INCREMENT);
    for c in &cols[1..] {
        assert_eq!(c.flags & keys, 0, "{c:?}");
    }
    // `NOT NULL` no se dice nunca: un `JOIN` externo puede dejarla a `NULL`.
    assert!(cols.iter().all(|c| c.flags & flag::NOT_NULL == 0));
    // Un índice único de una sola columna la marca.
    let got = c.command(&mut e, &q("create unique index by_name on t (name)"));
    c.ok(&got);
    let (cols, _) = c.query(&mut e, "select name, price from t");
    assert_eq!(cols[0].flags & keys, flag::UNIQUE_KEY);
    assert_eq!(cols[1].flags & keys, 0);
}

/// Hito 12: un `KILL` no lo resuelve la conexión: lo pide y espera el veredicto.
#[test]
fn kill_asks_whoever_owns_the_connections() {
    let mut e = engine();
    let mut b = Client::root_as(&mut e, 9);
    let w = &mut Unwatched;
    // La orden no responde todavía: dice a quién quiere cortar.
    assert_eq!(b.command(&mut e, &q("kill query 7")), Vec::<Vec<u8>>::new());
    assert_eq!(b.step, Step::Kill { id: 7, query: true });
    // Lo que llegue mientras tanto espera su turno.
    let ping = wire(&Command::Ping, b.caps);
    assert_eq!(b.c.receive(&mut e, &ping), Step::Continue);
    assert_eq!(b.c.take_output(), Vec::<u8>::new());
    assert_eq!(b.c.peek_kill(), None);
    // Con el veredicto llega la respuesta, y detrás la del ping.
    assert_eq!(b.c.killed(&mut e, Verdict::Done, w), Step::Continue);
    let got = replies(&b.c.take_output());
    assert_eq!(got.len(), 2);
    b.ok(&got[..1]);
    b.ok(&got[1..]);
    // Mientras espera un veredicto no ha leído lo siguiente, aunque sea otro `KILL`.
    assert_eq!(b.command(&mut e, &q("kill 7")), Vec::<Vec<u8>>::new());
    b.c.feed(&wire(&q("kill 8"), b.caps));
    assert_eq!(b.c.peek_kill(), None);
    assert_eq!(
        b.c.killed(&mut e, Verdict::Done, w),
        Step::Kill {
            id: 8,
            query: false
        }
    );
    assert_eq!(b.c.killed(&mut e, Verdict::Done, w), Step::Continue);
    assert_eq!(replies(&b.c.take_output()).len(), 2);
    // Un veredicto que nadie esperaba no dice nada.
    assert_eq!(b.c.killed(&mut e, Verdict::Unknown, w), Step::Continue);
    assert_eq!(b.c.take_output(), Vec::<u8>::new());
    // Sin `QUERY` es la conexión entera; y cada veredicto tiene su error.
    for (sql, query, verdict, code) in [
        ("kill 5", false, Verdict::Unknown, 1094),
        ("kill connection 5", false, Verdict::Unknown, 1094),
        ("kill query 9", true, Verdict::Own, 1317),
    ] {
        assert_eq!(b.command(&mut e, &q(sql)), Vec::<Vec<u8>>::new(), "{sql}");
        let id = if sql.ends_with('9') { 9 } else { 5 };
        assert_eq!(b.step, Step::Kill { id, query }, "{sql}");
        assert_eq!(b.c.killed(&mut e, verdict, w), Step::Continue);
        let got = replies(&b.c.take_output());
        let err = b.error(&got);
        assert_eq!(err.code, code, "{sql}");
        if code != 1317 {
            assert!(err.message.contains('5'), "{}", err.message);
        }
    }
    // También por una sentencia preparada del protocolo.
    let got = b.command(&mut e, &Command::StmtPrepare("kill query 3".into()));
    let ok = PrepareOk::decode(&got[0]).unwrap();
    let body = Execute::encode(&[], b.caps).unwrap();
    let got = b.command(&mut e, &Command::StmtExecute { id: ok.id, body });
    assert_eq!(got, Vec::<Vec<u8>>::new());
    assert_eq!(b.step, Step::Kill { id: 3, query: true });
    assert_eq!(b.c.killed(&mut e, Verdict::Done, w), Step::Continue);
    let got = replies(&b.c.take_output());
    b.ok(&got);
}

/// Hito 12: una espera de un bloqueo se corta con 1317 (y se agota con 1205).
#[test]
fn a_lock_wait_is_cancelled_with_its_reason() {
    let mut e = engine();
    let mut a = Client::root_as(&mut e, 1);
    let mut b = Client::root_as(&mut e, 2);
    let w = &mut Unwatched;
    a.command(&mut e, &q("begin"));
    let got = a.command(&mut e, &q("update t set name = 'de a' where id = 1"));
    a.ok(&got);
    assert!(!b.c.waiting());
    for (why, code) in [(Cancel::Killed, 1317), (Cancel::Timeout, 1205)] {
        let got = b.command(&mut e, &q("update t set name = 'de b' where id = 1"));
        assert_eq!(got, Vec::<Vec<u8>>::new());
        assert!(matches!(b.step, Step::Wait(_)));
        assert!(b.c.waiting());
        assert_eq!(b.c.cancel_wait(&mut e, why, w), Step::Continue);
        assert!(!b.c.waiting());
        let got = replies(&b.c.take_output());
        assert_eq!(b.error(&got).code, code);
    }
    // Sin nada esperando, cancelar no dice nada.
    assert_eq!(b.c.cancel_wait(&mut e, Cancel::Killed, w), Step::Continue);
    assert_eq!(b.c.take_output(), Vec::<u8>::new());
    // La sentencia cortada no cambió nada, y la conexión sigue.
    let got = a.command(&mut e, &q("commit"));
    a.ok(&got);
    assert_eq!(
        texts(&b.query(&mut e, "select name from t where id = 1").1),
        ["de a"]
    );
}

/// Hito 12: mirar la siguiente orden por si es un `KILL`, sin leerla ni ejecutarla.
#[test]
fn peeking_at_the_next_command() {
    let mut e = engine();
    let mut b = Client::root_as(&mut e, 2);
    let caps = b.caps;
    let cases: [(&str, Option<(u64, bool)>); 10] = [
        ("kill query 7", Some((7, true))),
        ("/* urgente */ kill 9", Some((9, false))),
        ("  KiLl 3", Some((3, false))),
        ("\n\tkill connection 12 ;", Some((12, false))),
        ("select 1", None),
        ("killer 7", None),
        ("kill", None),
        ("kill @x", None),
        ("/* kill 7 */ select 1", None),
        ("", None),
    ];
    for (sql, want) in cases {
        let bytes = wire(&q(sql), caps);
        // A medias no se sabe qué es.
        b.c.feed(&bytes[..bytes.len() - 1]);
        assert_eq!(b.c.peek_kill(), None, "{sql:?}");
        b.c.feed(&bytes[bytes.len() - 1..]);
        assert_eq!(b.c.peek_kill(), want, "{sql:?}");
        // Mirar no consume ni responde.
        assert_eq!(b.c.peek_kill(), want, "{sql:?}");
        assert_eq!(b.c.take_output(), Vec::<u8>::new());
        // Al leerla de verdad se ejecuta como siempre.
        let step = b.c.receive(&mut e, &[]);
        match want {
            Some((id, query)) => {
                assert_eq!(step, Step::Kill { id, query });
                b.c.killed(&mut e, Verdict::Done, &mut Unwatched);
            }
            None => assert_eq!(step, Step::Continue),
        }
        assert!(!replies(&b.c.take_output()).is_empty(), "{sql:?}");
        assert_eq!(b.c.peek_kill(), None);
    }
    // Una orden larga no se mira: no es así un `KILL`. Si lo fuera, se atiende cuando
    // le toca, como cualquier otra.
    let long = format!("kill{}7", " ".repeat(200));
    b.c.feed(&wire(&q(&long), caps));
    assert_eq!(b.c.peek_kill(), None);
    assert_eq!(
        b.c.receive(&mut e, &[]),
        Step::Kill {
            id: 7,
            query: false
        }
    );
    b.c.killed(&mut e, Verdict::Done, &mut Unwatched);
    b.c.take_output();
    // Justo en el límite sí se mira.
    for (spaces, seen) in [(PEEK - 6, true), (PEEK - 5, false)] {
        let sql = format!("kill{}7", " ".repeat(spaces));
        b.c.feed(&wire(&q(&sql), caps));
        assert_eq!(b.c.peek_kill().is_some(), seen, "{spaces}");
        b.c.receive(&mut e, &[]);
        b.c.killed(&mut e, Verdict::Done, &mut Unwatched);
        b.c.take_output();
    }
    // Un cliente que envía atributos con sus consultas (el de MySQL lo hace): el
    // texto no empieza donde en los demás.
    let (mut m, _) = Client::connect(4, false);
    m.caps = Caps(CLIENT | caps::QUERY_ATTRIBUTES);
    let hello = m.response("root", Vec::new(), Some("app"));
    let got = m.send(&mut e, &hello);
    m.ok(&got);
    m.c.feed(&wire(&q("kill query 2"), m.caps));
    assert_eq!(m.c.peek_kill(), Some((2, true)));
    // Solo cuenta la siguiente: un `KILL` detrás de otra orden espera.
    let mut both = wire(&Command::Ping, caps);
    both.extend(wire(&q("kill 7"), caps));
    b.c.feed(&both);
    assert_eq!(b.c.peek_kill(), None);
    assert_eq!(
        b.c.receive(&mut e, &[]),
        Step::Kill {
            id: 7,
            query: false
        }
    );
    b.c.killed(&mut e, Verdict::Done, &mut Unwatched);
    b.c.take_output();
    // Otra orden que lleve ese texto no es un `KILL`.
    b.c.feed(&wire(&Command::StmtPrepare("kill 7".into()), caps));
    assert_eq!(b.c.peek_kill(), None);
    b.c.receive(&mut e, &[]);
    b.c.take_output();
    // Una conexión que espera un bloqueo aún no ha leído lo siguiente.
    let mut a = Client::root_as(&mut e, 1);
    a.command(&mut e, &q("begin"));
    a.command(&mut e, &q("update t set name = 'x' where id = 1"));
    b.command(&mut e, &q("update t set name = 'y' where id = 1"));
    assert!(b.c.waiting());
    b.c.feed(&wire(&q("kill 7"), caps));
    assert_eq!(b.c.peek_kill(), None);
    // Antes de autenticarse no se guarda nada: no hay orden que mirar.
    let (mut c, _) = Client::connect(3, false);
    c.c.feed(&wire(&q("kill 7"), caps));
    assert_eq!(c.c.peek_kill(), None);
    let m = c.response("root", Vec::new(), Some("app"));
    let got = c.send(&mut e, &m);
    c.ok(&got);
    assert_eq!(c.c.peek_kill(), None);
}

/// Un vigilante que enseña a quien quiere cortar a la primera pregunta.
struct Killer(Session);

impl Watch for Killer {
    fn now_ms(&mut self) -> u64 {
        0
    }

    fn killer(&mut self) -> Option<&Session> {
        Some(&self.0)
    }
}

/// Hito 12: quien vigila corta la sentencia que la conexión está ejecutando.
#[test]
fn a_watched_connection_is_interrupted() {
    let mut e = engine();
    let mut a = Client::root_as(&mut e, 1);
    let values: Vec<String> = (0..40).map(|i| format!("({i})")).collect();
    a.command(&mut e, &q("create table big (x int primary key)"));
    let got = a.command(
        &mut e,
        &q(&format!("insert into big values {}", values.join(","))),
    );
    assert_eq!(a.ok(&got).affected, 40);
    let slow = "select count(*) from big a join big b join big c where a.x + b.x + c.x < 0";
    let mut w = Killer(e.session());
    for binary in [false, true] {
        let bytes = match binary {
            false => wire(&q(slow), a.caps),
            true => {
                let got = a.command(&mut e, &Command::StmtPrepare(slow.into()));
                let ok = PrepareOk::decode(&got[0]).unwrap();
                let body = Execute::encode(&[], a.caps).unwrap();
                wire(&Command::StmtExecute { id: ok.id, body }, a.caps)
            }
        };
        assert_eq!(a.c.receive_watched(&mut e, &bytes, &mut w), Step::Continue);
        let got = replies(&a.c.take_output());
        assert_eq!(a.error(&got).code, 1317, "binario: {binary}");
    }
    // Sin vigilante acaba, y la conexión sigue como si nada.
    assert_eq!(texts(&a.query(&mut e, slow).1), ["0"]);
    // Quien no puede cortarla no la corta.
    let mut ana = e.authenticate("ana", "localhost", PW).unwrap();
    ana.set_id(50);
    let mut w = Killer(ana);
    assert_eq!(
        a.c.receive_watched(&mut e, &wire(&q(slow), a.caps), &mut w),
        Step::Continue
    );
    let got = replies(&a.c.take_output());
    assert!(got.len() > 1, "un resultado, no un error: {got:?}");
}

/// Los bytes de un mensaje con esa secuencia.
fn framed(message: &[u8], mut seq: u8) -> Vec<u8> {
    let mut out = Vec::new();
    write_message(message, &mut seq, &mut out);
    out
}

/// Hito 14: con el motor ocupado, la conexión atiende el saludo y nada más.
#[test]
fn login_attends_the_handshake_and_nothing_else() {
    let mut e = engine();
    let count = |e: &mut Engine<SimDisk>| {
        let mut c = Client::root(e);
        texts(&c.query(e, "select count(*) from t").1)
    };
    // El saludo y, pegada detrás, una orden: entra, y la orden se queda sin leer.
    let (mut c, _) = Client::connect(7, false);
    let hello = c.response("root", Vec::new(), Some("app"));
    let mut bytes = framed(&hello, 1);
    bytes.extend(wire(&q("delete from t"), c.caps));
    // A trozos: con medio saludo no pasa nada.
    assert_eq!(c.c.login(&mut e, &bytes[..10]), Step::Continue);
    assert!(!c.c.authenticated());
    assert_eq!(c.c.take_output(), Vec::<u8>::new());
    assert_eq!(c.c.login(&mut e, &bytes[10..]), Step::Continue);
    assert!(c.c.authenticated());
    assert_eq!(c.c.session().map(Session::id), Some(7));
    c.seq = 2;
    let got = c.read();
    c.ok(&got);
    assert_eq!(count(&mut e), ["2"]);
    // Ya dentro, `login` solo guarda lo que llega.
    assert_eq!(
        c.c.login(&mut e, &wire(&q("select 1"), c.caps)),
        Step::Continue
    );
    assert_eq!(c.c.take_output(), Vec::<u8>::new());
    assert_eq!(count(&mut e), ["2"]);
    // Cuando le toca, lo ejecuta todo y en su orden.
    assert_eq!(c.c.receive(&mut e, &[]), Step::Continue);
    let got = replies(&c.c.take_output());
    assert_eq!(c.ok(&got[..1]).affected, 2);
    assert!(got.len() > 1);
    assert_eq!(count(&mut e), ["0"]);
    // Con TLS y contraseña: el paso a TLS, la rápida que no vale y la completa.
    let (mut c, hello) = Client::connect(8, true);
    c.caps = Caps(c.caps.0 | caps::SSL);
    let mut m = Vec::new();
    Hello {
        caps: c.caps,
        max_packet: 1 << 24,
        charset: 255,
    }
    .encode_ssl_request(&mut m);
    assert_eq!(c.c.login(&mut e, &framed(&m, 1)), Step::StartTls);
    // Hasta que el canal sea seguro no se lee nada.
    let answer = c.response("ana", scramble(PW.as_bytes(), &hello.nonce), Some("app"));
    assert_eq!(c.c.login(&mut e, &framed(&answer, 2)), Step::Continue);
    assert_eq!(c.c.take_output(), Vec::<u8>::new());
    c.c.tls_started();
    assert_eq!(c.c.login(&mut e, &framed(&answer, 2)), Step::Continue);
    c.seq = 3;
    let got = c.read();
    assert_eq!(decode_more_data(&got[0]), Ok(&[4u8][..]));
    let mut pw = PW.as_bytes().to_vec();
    pw.push(0);
    assert_eq!(c.c.login(&mut e, &framed(&pw, 4)), Step::Continue);
    c.seq = 5;
    let got = c.read();
    c.ok(&got);
    assert!(c.c.authenticated());
    assert_eq!(
        texts(&c.query(&mut e, "select current_user(), database()").1),
        ["ana@%|app"]
    );
    // Lo que no vale se rechaza igual que con el motor libre, y cierra.
    let (plain, _) = Client::connect(10, false);
    for (message, code) in [
        (plain.response("ana", vec![1; 32], None), None),
        (plain.response("root", Vec::new(), Some("nope")), Some(1049)),
        (vec![3, b'x'], Some(1043)),
    ] {
        let (mut bad, _) = Client::connect(9, false);
        let step = bad.c.login(&mut e, &framed(&message, 1));
        bad.seq = 2;
        let got = bad.read();
        match code {
            Some(code) => {
                assert_eq!(step, Step::Close);
                assert_eq!(bad.error(&got).code, code);
                // Cerrada, ya no atiende nada.
                assert_eq!(bad.c.login(&mut e, &framed(&message, 1)), Step::Close);
            }
            // Pide la contraseña, que sin TLS no se acepta.
            None => {
                assert_eq!(decode_more_data(&got[0]), Ok(&[4u8][..]));
                assert_eq!(bad.c.login(&mut e, &framed(&pw, 3)), Step::Close);
                bad.seq = 4;
                let got = bad.read();
                assert_eq!(bad.error(&got).code, 3159);
            }
        }
        assert!(!bad.c.authenticated());
    }
    // Un mensaje fuera de orden, también.
    let (mut bad, _) = Client::connect(9, false);
    assert_eq!(bad.c.login(&mut e, &framed(&answer, 5)), Step::Close);
}

/// Un vigilante con otra conexión: le da sus bytes cuando el motor ofrece la puerta.
struct Lobby {
    conn: Connection,
    /// Lo que llega en cada ofrecimiento de la puerta, por orden.
    arrivals: Vec<Vec<u8>>,
    offers: usize,
    steps: Vec<Step>,
    glanced: Vec<bool>,
    others: Vec<Process>,
}

impl Watch for Lobby {
    fn now_ms(&mut self) -> u64 {
        // Tres segundos después de empezar.
        if self.offers == 0 { 0 } else { 3_000 }
    }

    fn killer(&mut self) -> Option<&Session> {
        None
    }

    fn attend(&mut self, door: &mut dyn Door) {
        self.offers += 1;
        if self.arrivals.is_empty() {
            return;
        }
        let bytes = self.arrivals.remove(0);
        match self.conn.authenticated() {
            false => self.steps.push(self.conn.login(door, &bytes)),
            true => {
                self.conn.feed(&bytes);
                let others = self.others.clone();
                self.glanced.push(self.conn.glance(door, others));
            }
        }
    }
}

/// Hito 14: una conexión entra y ve qué tiene ocupado al motor mientras otra ejecuta.
#[test]
fn a_connection_enters_and_looks_while_another_executes() {
    let mut e = engine();
    let mut a = Client::root_as(&mut e, 1);
    let values: Vec<String> = (0..40).map(|i| format!("({i})")).collect();
    a.command(&mut e, &q("create table big (x int primary key)"));
    a.command(
        &mut e,
        &q(&format!("insert into big values {}", values.join(","))),
    );
    let slow = "select count(*) from big a join big b join big c where a.x + b.x + c.x < 0";
    let (mut b, _) = Client::connect(2, false);
    let hello = framed(&b.response("root", Vec::new(), None), 1);
    let caps = b.caps;
    let idle = e.session();
    let mut w = Lobby {
        conn: std::mem::replace(&mut b.c, Connection::new(99, NONCE, "localhost", false)),
        arrivals: vec![
            hello,
            wire(&q("show processlist"), caps),
            // Una orden cualquiera no se atiende por la puerta, ni lo que venga detrás.
            wire(&q("delete from app.t"), caps),
            wire(&q("show full processlist"), caps),
        ],
        offers: 0,
        steps: Vec::new(),
        glanced: Vec::new(),
        others: vec![Process::new(5, "10.0.0.5", Some(&idle), 9)],
    };
    assert_eq!(
        a.c.receive_watched(&mut e, &wire(&q(slow), a.caps), &mut w),
        Step::Continue
    );
    // La sentencia acaba como siempre.
    let got = replies(&a.c.take_output());
    assert!(got.len() > 1, "{got:?}");
    assert_eq!(w.steps, [Step::Continue]);
    assert_eq!(w.glanced, [true, false, false]);
    b.c = w.conn;
    assert!(b.c.authenticated());
    // Lo que recibió entretanto: el OK de entrar y la lista, con la sentencia en curso.
    let got = replies(&b.c.take_output());
    b.ok(&got[..1]);
    let (columns, rows) = b.resultset(&got[1..]);
    assert_eq!(columns.len(), 8);
    let rows: Vec<Vec<Option<String>>> = rows
        .iter()
        .map(|r| {
            decode_text_row(r, 8)
                .unwrap()
                .into_iter()
                .map(|v| v.map(|b| String::from_utf8(b).unwrap()))
                .collect()
        })
        .collect();
    let shown = "SELECT COUNT(*) FROM ((`big` AS `a` INNER JOIN `big` AS `b`) INNER JOIN `big` AS \
                 `c`) WHERE (((`a`.`x` + `b`.`x`) + `c`.`x`) < 0)";
    let cut: String = shown.chars().take(100).collect();
    assert_eq!(
        texts(&rows),
        [
            format!("1|root|localhost|app|Query|3|ejecutando|{cut}"),
            "2|root|localhost|NULL|Query|0|ejecutando|SHOW PROCESSLIST".to_string(),
            "5|root|10.0.0.5|NULL|Sleep|9||NULL".to_string(),
        ]
    );
    // Lo demás esperó su turno: ahora se ejecuta, en su orden.
    let mut c = Client::root(&mut e);
    assert_eq!(texts(&c.query(&mut e, "select count(*) from t").1), ["2"]);
    assert_eq!(b.c.receive(&mut e, &[]), Step::Continue);
    let got = replies(&b.c.take_output());
    assert_eq!(b.ok(&got[..1]).affected, 2);
    let (_, rows) = b.resultset(&got[1..]);
    // Aquí nadie vigila: solo sale ella.
    assert_eq!(rows.len(), 1);
}

/// Hito 14: qué órdenes se reconocen sin leerlas.
#[test]
fn peeking_at_show_processlist() {
    let mut e = engine();
    let mut b = Client::root_as(&mut e, 2);
    let caps = b.caps;
    for (sql, want) in [
        ("show processlist", Peek::Processlist { full: false }),
        ("SHOW FULL PROCESSLIST;", Peek::Processlist { full: true }),
        ("kill query 7", Peek::Kill { id: 7, query: true }),
        ("set names utf8mb4", Peek::Set),
        ("SET autocommit = 1, @a = 7", Peek::Set),
        ("set nope = 1", Peek::Set),
        ("show processlists", Peek::Other),
        ("show tables", Peek::Other),
        ("select 'show processlist'", Peek::Other),
    ] {
        b.c.feed(&wire(&q(sql), caps));
        assert_eq!(b.c.peek(), want, "{sql}");
        // Solo la lista se responde por la puerta; lo demás ni se toca.
        let answered = b.c.glance(&mut e, Vec::new());
        assert_eq!(
            answered,
            matches!(want, Peek::Processlist { .. } | Peek::Set),
            "{sql}"
        );
        if answered {
            let got = replies(&b.c.take_output());
            match (want, sql) {
                (Peek::Set, "set nope = 1") => assert_eq!(b.error(&got).code, 1193),
                (Peek::Set, _) => {
                    b.ok(&got);
                }
                _ => assert_eq!(b.resultset(&got).1.len(), 1),
            }
            assert_eq!(b.c.peek(), Peek::Other);
        } else {
            assert_eq!(b.c.take_output(), Vec::<u8>::new());
            assert_eq!(b.c.peek(), want);
            b.c.receive(&mut e, &[]);
            if let Peek::Kill { .. } = want {
                b.c.killed(&mut e, Verdict::Done, &mut Unwatched);
            }
            b.c.take_output();
        }
    }
    // El `SET` cambió la sesión.
    assert_eq!(
        texts(&b.query(&mut e, "select @a, @@autocommit").1),
        ["7|1"]
    );
    // Un ping se responde sin más.
    b.c.feed(&wire(&Command::Ping, caps));
    assert_eq!(b.c.peek(), Peek::Ping);
    assert!(b.c.glance(&mut e, Vec::new()));
    let got = replies(&b.c.take_output());
    b.ok(&got);
    assert_eq!(b.c.peek(), Peek::Other);
    // Con una transacción abierta, un `SET` espera su turno: podría confirmarla.
    b.command(&mut e, &q("begin"));
    b.command(&mut e, &q("insert into t (name) values ('x')"));
    b.c.feed(&wire(&q("set autocommit = 1"), caps));
    assert_eq!(b.c.peek(), Peek::Other);
    assert!(!b.c.glance(&mut e, Vec::new()));
    assert_eq!(b.c.take_output(), Vec::<u8>::new());
    b.c.receive(&mut e, &[]);
    b.c.take_output();
    b.command(&mut e, &q("rollback"));
    // La contraseña caducada recibe su error, también por la puerta.
    let mut root = Client::root(&mut e);
    root.command(
        &mut e,
        &q(&format!(
            "create user vieja identified by '{PW}' password expire"
        )),
    );
    let (mut v, hello) = Client::connect(3, true);
    v.start_tls(&mut e);
    let m = v.response("vieja", scramble(PW.as_bytes(), &hello.nonce), None);
    v.send(&mut e, &m);
    let mut pw = PW.as_bytes().to_vec();
    pw.push(0);
    let got = v.send(&mut e, &pw);
    v.ok(&got);
    v.c.feed(&wire(&q("show processlist"), v.caps));
    assert!(v.c.glance(&mut e, Vec::new()));
    let got = replies(&v.c.take_output());
    assert_eq!(v.error(&got).code, 1820);
    // Antes de autenticarse no hay nada que mirar ni que responder.
    let (mut c, _) = Client::connect(4, false);
    c.c.feed(&wire(&q("show processlist"), caps));
    assert_eq!(c.c.peek(), Peek::Other);
    assert!(!c.c.glance(&mut e, Vec::new()));
}
