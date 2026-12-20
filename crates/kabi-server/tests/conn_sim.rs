//! Simulación de la conexión.
//!
//! Cada semilla abre muchas conexiones contra el mismo motor:
//!
//! - **Clientes honrados**, con o sin TLS, que entran con su contraseña o con la
//!   respuesta al reto y envían órdenes. Sus bytes llegan en trozos de cualquier
//!   tamaño. Cada resultado tiene que ser el que da el motor directamente, y entrar
//!   tiene que ir por el camino que toca: sin TLS y sin haber entrado antes, no se entra.
//! - **Atacantes** que no conocen ninguna contraseña: envían saludos, respuestas y
//!   órdenes con bytes cambiados, cortados o añadidos. La conexión nunca entra en
//!   pánico, nunca los da por autenticados y nunca ejecuta nada suyo.
//!
//! - **Cortes** (hito 12). Un cliente honrado a veces envía un `KILL`: la conexión no lo
//!   resuelve, lo pide y espera el veredicto. Y a veces alguien pide cortar su
//!   sentencia mientras se ejecuta: si es de su cuenta o tiene el permiso, da el error
//!   1317 y no deja nada; si no, el resultado es el de siempre. Un atacante nunca
//!   llega a pedir un `KILL`.
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una sola.

use kabi_catalog::Database;
use kabi_server::conn::{Connection, Step, Verdict};
use kabi_sim::{Rng, SimDisk};
use kabi_sql::{Door, Engine, Outcome, Session, Unwatched, Watch};
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_types::Value;
use kabi_wire::auth::{PLUGIN, scramble};
use kabi_wire::caps::{self, Caps};
use kabi_wire::column::Column;
use kabi_wire::command::{Command, Execute, PrepareOk};
use kabi_wire::handshake::{Hello, Response, decode_more_data};
use kabi_wire::packet::{Framer, write_message};
use kabi_wire::reply::Reply;
use kabi_wire::value::{binary_row, decode_text_row, text_row};
use std::collections::BTreeSet;
use std::sync::Arc;

const USERS: [(&str, &str); 2] = [
    ("root", "la de root, bien larga"),
    ("ana", "la de ana, bien larga."),
];
const CLIENT: u32 = caps::PROTOCOL_41
    | caps::PLUGIN_AUTH
    | caps::SECURE_CONNECTION
    | caps::PLUGIN_AUTH_LENENC_CLIENT_DATA
    | caps::CONNECT_WITH_DB
    | caps::TRANSACTIONS;

#[derive(Debug, Default)]
struct Totals {
    honest: u64,
    fast: u64,
    full: u64,
    refused: u64,
    statements: u64,
    rows: u64,
    attacks: u64,
    attack_bytes: u64,
    /// Órdenes `KILL` de clientes honrados.
    kills: u64,
    /// Sentencias cortadas mientras se ejecutaban, y las que alguien sin permiso
    /// quiso cortar.
    cuts: u64,
    spared: u64,
    /// Conexiones que entraron, y listas que vieron, mientras otra ejecutaba.
    entered_inside: u64,
    glances: u64,
}

/// Quien vigila una sentencia y, mientras, atiende a una conexión nueva por la puerta
/// del motor (hito 14): le llegan a trozos el paso a TLS, la respuesta al saludo, la
/// contraseña si hace falta, un `SHOW PROCESSLIST` y una consulta.
struct Lobby {
    conn: Connection,
    user: &'static str,
    units: Vec<Vec<u8>>,
    /// Unidad que se está entregando y cuánto de ella ha llegado.
    at: usize,
    off: usize,
    rng: Rng,
    /// Entró, y vio la lista, con el motor ocupado.
    entered: bool,
    glanced: bool,
}

impl Watch for Lobby {
    fn now_ms(&mut self) -> u64 {
        0
    }

    fn killer(&mut self) -> Option<&Session> {
        None
    }

    fn attend(&mut self, door: &mut dyn Door) {
        let Some(unit) = self.units.get(self.at) else {
            return;
        };
        let left = (unit.len() - self.off) as u64;
        let n = self.rng.range(1, left + 1) as usize;
        let bytes = &unit[self.off..self.off + n];
        if self.conn.authenticated() {
            // Ya dentro, lo que llega se guarda; solo la lista se responde.
            self.conn.feed(bytes);
            // La lista es la tercera orden: antes van el `SET` y el ping.
            let list = self.at == self.units.len() - 2;
            self.glanced |= self.conn.glance(door, Vec::new()) && list;
        } else {
            match self.conn.login(door, bytes) {
                Step::StartTls => self.conn.tls_started(),
                Step::Continue => {}
                other => panic!("entrar por la puerta: {other:?}"),
            }
            self.entered |= self.conn.authenticated();
        }
        self.off += n;
        if self.off == unit.len() {
            self.at += 1;
            self.off = 0;
        }
    }
}

/// Quien vigila una sentencia: esa sesión pide cortarla.
struct Killer(Session);

impl Watch for Killer {
    fn now_ms(&mut self) -> u64 {
        0
    }

    fn killer(&mut self) -> Option<&Session> {
        Some(&self.0)
    }
}

struct Sim {
    rng: Rng,
    e: Engine<SimDisk>,
    /// Sesión directa de `root`, para comparar.
    direct: Session,
    /// Cuentas que ya entraron con su contraseña.
    cached: BTreeSet<&'static str>,
    next_id: u32,
    inserted: i64,
    t: Totals,
}

fn text(rows: &[Vec<Value>], decimals: &[u8]) -> Vec<Vec<u8>> {
    rows.iter().map(|r| text_row(r, decimals)).collect()
}

impl Sim {
    fn new(seed: u64) -> Sim {
        let mut rng = Rng::new(seed);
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
        e.set_password_iterations(1);
        e.set_entropy(Entropy::seeded(rng.fork()));
        // La tabla es pequeña: se pregunta al vigilante en cada fila.
        e.set_quantum(1);
        let mut direct = e.session();
        for sql in [
            "create database app".to_string(),
            "use app".to_string(),
            "create table t (id int auto_increment primary key, name varchar(12), price decimal(8,2),
               born datetime(2))"
                .to_string(),
            "insert into t (name, price, born) values ('a', 1.50, '2024-02-29 10:20:30.12'),
               (null, null, null)"
                .to_string(),
            format!("alter user root@localhost identified by '{}'", USERS[0].1),
            format!("create user ana identified by '{}' failed_login_attempts 0", USERS[1].1),
            "grant all on app.* to ana".to_string(),
        ] {
            e.execute(&mut direct, &sql, &[]).unwrap_or_else(|x| panic!("{sql}: {x}"));
        }
        Sim {
            rng,
            e,
            direct,
            cached: BTreeSet::new(),
            next_id: 0,
            inserted: 0,
            t: Totals::default(),
        }
    }

    fn nonce(&mut self) -> [u8; 20] {
        let mut n = [0u8; 20];
        for b in &mut n {
            *b = self.rng.range(1, 256) as u8;
        }
        n
    }

    fn connect(&mut self, tls: bool) -> (Connection, [u8; 20]) {
        self.next_id += 1;
        let nonce = self.nonce();
        let mut c = Connection::new(self.next_id, nonce, "localhost", tls);
        assert!(!c.take_output().is_empty());
        (c, nonce)
    }

    /// Entrega unos bytes en trozos al azar y devuelve los mensajes de respuesta y el
    /// último paso.
    fn deliver(&mut self, c: &mut Connection, wire: &[u8], seq: &mut u8) -> (Vec<Vec<u8>>, Step) {
        self.deliver_watched(c, wire, seq, &mut Unwatched)
    }

    /// Como [`Sim::deliver`], con quien vigila las sentencias que se ejecuten.
    fn deliver_watched(
        &mut self,
        c: &mut Connection,
        wire: &[u8],
        seq: &mut u8,
        watch: &mut dyn Watch,
    ) -> (Vec<Vec<u8>>, Step) {
        let mut step = Step::Continue;
        let mut at = 0;
        let mut out = Vec::new();
        while at < wire.len() {
            let n = self.rng.range(1, 30).min((wire.len() - at) as u64) as usize;
            step = c.receive_watched(&mut self.e, &wire[at..at + n], watch);
            at += n;
            out.extend(c.take_output());
            if step == Step::Close {
                break;
            }
        }
        let mut f = Framer::new(1 << 26);
        f.feed(&out);
        let mut messages = Vec::new();
        while let Some(m) = f.next(seq).expect("paquetes del servidor") {
            messages.push(m);
        }
        assert_eq!(f.pending(), 0);
        (messages, step)
    }

    fn send(&mut self, c: &mut Connection, message: &[u8], seq: &mut u8) -> (Vec<Vec<u8>>, Step) {
        let mut wire = Vec::new();
        write_message(message, seq, &mut wire);
        self.deliver(c, &wire, seq)
    }

    fn response(caps: Caps, user: &str, auth: Vec<u8>) -> Vec<u8> {
        let r = Response {
            hello: Hello {
                caps,
                max_packet: 1 << 24,
                charset: 255,
            },
            user: user.to_string(),
            auth,
            database: Some("app".to_string()),
            plugin: Some(PLUGIN.to_string()),
            attrs: Vec::new(),
            zstd_level: None,
        };
        let mut m = Vec::new();
        r.encode(&mut m);
        m
    }

    fn honest(&mut self) {
        let tls = self.rng.chance(0.5);
        let (user, password) = USERS[self.rng.below(2) as usize];
        let (mut c, nonce) = self.connect(tls);
        let mut caps = Caps(CLIENT);
        if self.rng.chance(0.5) {
            caps = Caps(caps.0 | caps::DEPRECATE_EOF);
        }
        let mut seq = 1;
        if tls {
            caps = Caps(caps.0 | caps::SSL);
            let mut m = Vec::new();
            Hello {
                caps,
                max_packet: 1 << 24,
                charset: 255,
            }
            .encode_ssl_request(&mut m);
            let (got, step) = self.send(&mut c, &m, &mut seq);
            assert!(got.is_empty() && step == Step::StartTls);
            c.tls_started();
        }
        let m = Self::response(caps, user, scramble(password.as_bytes(), &nonce));
        let (got, step) = self.send(&mut c, &m, &mut seq);
        let data = decode_more_data(&got[0]).expect("datos de autenticación");
        if self.cached.contains(user) {
            // Ya entró con su contraseña: basta la respuesta al reto.
            assert_eq!((data, got.len()), (&[3u8][..], 2));
            self.t.fast += 1;
        } else {
            assert_eq!((data, got.len(), step), (&[4u8][..], 1, Step::Continue));
            let mut pw = password.as_bytes().to_vec();
            pw.push(0);
            let (got, step) = self.send(&mut c, &pw, &mut seq);
            if !tls {
                // Sin TLS la contraseña no se acepta.
                assert!(
                    matches!(Reply::decode(&got[0], caps), Ok(Reply::Error(e)) if e.code == 3159)
                );
                assert!(step == Step::Close && !c.authenticated());
                self.t.refused += 1;
                c.close(&mut self.e);
                return;
            }
            assert!(
                matches!(Reply::decode(&got[0], caps), Ok(Reply::Ok(_))),
                "{got:?}"
            );
            self.cached.insert(user);
            self.t.full += 1;
        }
        assert!(c.authenticated());
        self.t.honest += 1;
        for _ in 0..self.rng.range(1, 8) {
            if self.rng.chance(0.15) {
                self.kill(&mut c, caps);
            } else {
                self.statement(&mut c, caps, user);
            }
        }
        c.close(&mut self.e);
    }

    /// Un `KILL` por la conexión: no lo resuelve ella. Dice a quién quiere cortar,
    /// espera el veredicto y responde según sea.
    fn kill(&mut self, c: &mut Connection, caps: Caps) {
        let id = self.rng.below(1000);
        let query = self.rng.chance(0.5);
        let sql = format!("kill {}{id}", if query { "query " } else { "" });
        let mut m = Vec::new();
        Command::Query {
            sql,
            attrs: Vec::new(),
        }
        .encode(caps, &mut m);
        let mut wire = Vec::new();
        write_message(&m, &mut 0, &mut wire);
        let mut seq = 1;
        let (got, step) = if self.rng.chance(0.5) {
            // Llega mientras el motor ejecuta la sentencia de otro: se guarda sin
            // ejecutar, y se puede mirar qué es cuando está entera.
            let cut = self.rng.range(1, wire.len() as u64) as usize;
            c.feed(&wire[..cut]);
            if cut < wire.len() {
                assert_eq!(c.peek_kill(), None);
                c.feed(&wire[cut..]);
            }
            assert_eq!(c.peek_kill(), Some((id, query)));
            assert!(c.take_output().is_empty());
            (Vec::new(), c.receive(&mut self.e, &[]))
        } else {
            self.deliver(c, &wire, &mut seq)
        };
        assert!(got.is_empty(), "{got:?}");
        assert_eq!(step, Step::Kill { id, query });
        assert!(c.take_output().is_empty());
        let (verdict, code) = [
            (Verdict::Done, None),
            (Verdict::Unknown, Some(1094)),
            (Verdict::Own, Some(1317)),
        ][self.rng.below(3) as usize];
        assert_eq!(
            c.killed(&mut self.e, verdict, &mut Unwatched),
            Step::Continue
        );
        let mut f = Framer::new(1 << 16);
        f.feed(&c.take_output());
        let reply = f
            .next(&mut seq)
            .expect("paquete")
            .expect("la respuesta al KILL");
        assert_eq!(f.pending(), 0);
        match (Reply::decode(&reply, caps), code) {
            (Ok(Reply::Ok(_)), None) => {}
            (Ok(Reply::Error(e)), Some(code)) if e.code == code => {}
            other => panic!("respuesta a un KILL: {other:?}"),
        }
        assert!(c.authenticated());
        self.t.kills += 1;
    }

    /// Una conexión nueva que va a llegar mientras otra ejecuta.
    fn lobby(&mut self) -> Lobby {
        let (user, password) = USERS[self.rng.below(2) as usize];
        let (conn, nonce) = self.connect(true);
        let caps = Caps(CLIENT | caps::DEPRECATE_EOF | caps::SSL);
        let framed = |m: &[u8], mut seq: u8| {
            let mut wire = Vec::new();
            write_message(m, &mut seq, &mut wire);
            wire
        };
        let mut ssl = Vec::new();
        Hello {
            caps,
            max_packet: 1 << 24,
            charset: 255,
        }
        .encode_ssl_request(&mut ssl);
        let answer = Self::response(caps, user, scramble(password.as_bytes(), &nonce));
        let mut units = vec![framed(&ssl, 1), framed(&answer, 2)];
        // La primera vez de la cuenta hace falta la contraseña.
        if self.cached.insert(user) {
            let mut pw = password.as_bytes().to_vec();
            pw.push(0);
            units.push(framed(&pw, 4));
        }
        // Lo que un cliente envía nada más conectar, la lista y una consulta.
        for sql in [
            Some("set names utf8mb4"),
            None,
            Some("show processlist"),
            Some("select count(*) from t"),
        ] {
            let mut m = Vec::new();
            match sql {
                Some(sql) => Command::Query {
                    sql: sql.to_string(),
                    attrs: Vec::new(),
                },
                None => Command::Ping,
            }
            .encode(caps, &mut m);
            units.push(framed(&m, 0));
        }
        Lobby {
            conn,
            user,
            units,
            at: 0,
            off: 0,
            rng: self.rng.fork(),
            entered: false,
            glanced: false,
        }
    }

    /// La sentencia acabó: lo que a la conexión nueva le faltaba por enviar llega con
    /// el motor libre. Haya llegado cuando haya llegado cada trozo, recibe lo mismo:
    /// entra, ve la lista y su consulta cuenta lo que hay. Solo cambia si en la lista
    /// estaba la sentencia en curso: la ve quien la puede cortar.
    fn settle(&mut self, mut l: Lobby, running: &str) {
        while let Some(unit) = l.units.get(l.at) {
            match l.conn.receive(&mut self.e, &unit[l.off..]) {
                Step::StartTls => l.conn.tls_started(),
                Step::Continue => {}
                other => panic!("entrar con el motor libre: {other:?}"),
            }
            l.at += 1;
            l.off = 0;
        }
        assert_eq!(l.conn.receive(&mut self.e, &[]), Step::Continue);
        assert!(l.conn.authenticated());
        let out = l.conn.take_output();
        let mut messages = Vec::new();
        let mut rest = &out[..];
        while !rest.is_empty() {
            let n = usize::from(rest[0]) | usize::from(rest[1]) << 8 | usize::from(rest[2]) << 16;
            messages.push(&rest[4..4 + n]);
            rest = &rest[4 + n..];
        }
        let caps = Caps(CLIENT | caps::DEPRECATE_EOF | caps::SSL);
        assert!(decode_more_data(messages[0]).is_ok());
        assert!(matches!(Reply::decode(messages[1], caps), Ok(Reply::Ok(_))));
        // El `SET` y el ping, cada uno con su OK.
        for m in &messages[2..4] {
            assert!(matches!(Reply::decode(m, caps), Ok(Reply::Ok(_))));
        }
        // La lista: ocho columnas y una fila por conexión que ve.
        assert_eq!(messages[4], [8]);
        let rows = messages.len() - 18;
        let sees = l.glanced && (l.user == "root" || l.user == running);
        assert_eq!(rows, 1 + usize::from(sees), "{} mira a {running}", l.user);
        // La consulta, que nunca se adelantó: cuenta lo que hay ahora.
        let count = &messages[messages.len() - 4..];
        assert_eq!(count[0], [1]);
        let got = decode_text_row(count[2], 1).expect("fila");
        let want = (2 + self.inserted).to_string().into_bytes();
        assert_eq!(got, [Some(want)]);
        self.t.entered_inside += u64::from(l.entered);
        self.t.glances += u64::from(l.glanced);
        l.conn.close(&mut self.e);
    }

    /// Una orden por la conexión, y lo mismo por el motor directamente.
    fn statement(&mut self, c: &mut Connection, caps: Caps, user: &str) {
        let n = self.rng.below(6) as i64;
        let sql = match self.rng.below(6) {
            0 => "select id, name, price, born from t order by id".to_string(),
            1 => "select count(*), sum(price), max(born) from t".to_string(),
            2 => format!("select name, price * 2 from t where id = {n}"),
            3 => "select database(), 1.5e0, cast('2020-01-02' as date), null".to_string(),
            4 => {
                self.inserted += 1;
                format!(
                    "insert into t (name, price) values ('s{}', {}.25)",
                    self.inserted, self.inserted
                )
            }
            _ => format!("select * from t where id > {n} order by id limit 3"),
        };
        let writes = sql.starts_with("insert");
        let binary = !writes && self.rng.chance(0.4);
        let mut seq = 0;
        // A veces alguien pide cortarla mientras se ejecuta. Puede si es de la misma
        // cuenta o es `root`, que tiene `CREATE USER`.
        let by = self
            .rng
            .chance(0.25)
            .then(|| USERS[self.rng.below(2) as usize]);
        let cut = by.is_some_and(|(k, _)| k == user || k == "root");
        // Si nadie la corta, a veces llega una conexión nueva mientras se ejecuta.
        let mut lobby = match by.is_none() && self.rng.chance(0.4) {
            true => Some(self.lobby()),
            false => None,
        };
        let mut killer = by.map(|(k, password)| {
            Killer(
                self.e
                    .authenticate(k, "localhost", password)
                    .expect("quien corta entra"),
            )
        });
        let mut nobody = Unwatched;
        let watch: &mut dyn Watch = match (&mut killer, &mut lobby) {
            (Some(k), _) => k,
            (None, Some(l)) => l,
            (None, None) => &mut nobody,
        };
        // Quien corta entró con su contraseña: desde ahora su cuenta entra por la
        // vía rápida.
        if let Some((k, _)) = by {
            self.cached.insert(k);
        }
        let got = if binary {
            let mut m = Vec::new();
            Command::StmtPrepare(sql.clone()).encode(caps, &mut m);
            let (got, _) = self.send(c, &m, &mut seq);
            let ok = PrepareOk::decode(&got[0]).expect("preparar");
            let mut m = Vec::new();
            let body = Execute::encode(&[], caps).unwrap();
            Command::StmtExecute { id: ok.id, body }.encode(caps, &mut m);
            seq = 0;
            let mut wire = Vec::new();
            write_message(&m, &mut seq, &mut wire);
            let (got, _) = self.deliver_watched(c, &wire, &mut seq, watch);
            let mut m = Vec::new();
            Command::StmtClose(ok.id).encode(caps, &mut m);
            seq = 0;
            assert!(self.send(c, &m, &mut seq).0.is_empty());
            got
        } else {
            let mut m = Vec::new();
            Command::Query {
                sql: sql.clone(),
                attrs: Vec::new(),
            }
            .encode(caps, &mut m);
            let mut wire = Vec::new();
            write_message(&m, &mut seq, &mut wire);
            self.deliver_watched(c, &wire, &mut seq, watch).0
        };
        self.t.statements += 1;
        if let Some(l) = lobby {
            self.settle(l, user);
        }
        if cut {
            // Cortada: el error 1317 y nada más. Si escribía, no escribió.
            assert!(
                matches!(Reply::decode(&got[0], caps), Ok(Reply::Error(e)) if e.code == 1317),
                "{sql}: {got:?}"
            );
            assert_eq!(got.len(), 1);
            if writes {
                self.inserted -= 1;
            }
            self.t.cuts += 1;
            return;
        }
        self.t.spared += u64::from(by.is_some());
        if writes {
            // Lo escribió la conexión: el motor directo lo ve.
            assert!(matches!(Reply::decode(&got[0], caps), Ok(Reply::Ok(ok)) if ok.affected == 1));
            return;
        }
        let Ok(Outcome::Rows { rows, .. }) = self.e.execute(&mut self.direct, &sql, &[]) else {
            panic!("el motor no da filas: {sql}");
        };
        let columns = usize::from(got[0][0]);
        let defs: Vec<Column> = got[1..=columns]
            .iter()
            .map(|m| Column::decode(m).unwrap())
            .collect();
        let eof = usize::from(!caps.has(caps::DEPRECATE_EOF));
        let sent = &got[1 + columns + eof..got.len() - 1];
        let want = if binary {
            let types: Vec<u8> = defs.iter().map(|d| d.ty).collect();
            rows.iter()
                .map(|r| binary_row(r, &types).unwrap())
                .collect()
        } else {
            let decimals: Vec<u8> = defs.iter().map(|d| d.decimals).collect();
            text(&rows, &decimals)
        };
        assert_eq!(sent, &want[..], "{sql}");
        self.t.rows += rows.len() as u64;
    }

    fn mutate(&mut self, bytes: &mut Vec<u8>) {
        for _ in 0..self.rng.below(4) {
            match self.rng.below(5) {
                0 if !bytes.is_empty() => {
                    let i = self.rng.below(bytes.len() as u64) as usize;
                    bytes[i] = self.rng.below(256) as u8;
                }
                1 if !bytes.is_empty() => {
                    let i = self.rng.below(bytes.len() as u64) as usize;
                    bytes[i] ^= 1 << self.rng.below(8);
                }
                2 => bytes.truncate(self.rng.below(bytes.len() as u64 + 1) as usize),
                3 => {
                    let i = self.rng.below(bytes.len() as u64 + 1) as usize;
                    bytes.insert(i, self.rng.below(256) as u8);
                }
                _ => {
                    let n = self.rng.below(12);
                    bytes.extend((0..n).map(|_| self.rng.below(256) as u8));
                }
            }
        }
    }

    /// Alguien que no conoce ninguna contraseña.
    fn attacker(&mut self) {
        let tls = self.rng.chance(0.5);
        let (mut c, nonce) = self.connect(tls);
        let caps = Caps(CLIENT | if self.rng.chance(0.5) { caps::SSL } else { 0 });
        let mut wire = Vec::new();
        let mut seq = 1;
        if self.rng.chance(0.4) {
            let mut m = Vec::new();
            Hello {
                caps,
                max_packet: 1 << 24,
                charset: 255,
            }
            .encode_ssl_request(&mut m);
            write_message(&m, &mut seq, &mut wire);
        }
        let user = ["root", "ana", "nadie", ""][self.rng.below(4) as usize];
        let auth = match self.rng.below(4) {
            0 => Vec::new(),
            1 => scramble(b"una que no es, larga", &nonce),
            2 => (0..32).map(|_| self.rng.below(256) as u8).collect(),
            _ => (0..self.rng.below(40))
                .map(|_| self.rng.below(256) as u8)
                .collect(),
        };
        write_message(&Self::response(caps, user, auth), &mut seq, &mut wire);
        if self.rng.chance(0.6) {
            let guess: &[u8] =
                [&b"una que no es, larga\0"[..], &[2], b"", b"\0"][self.rng.below(4) as usize];
            write_message(guess, &mut seq, &mut wire);
        }
        // Y, por si cuela, órdenes que cambiarían algo o cortarían a otros.
        for sql in [
            "delete from app.t",
            "drop database app",
            "create user x",
            "kill 1",
            "kill query 2",
        ] {
            let mut m = Vec::new();
            Command::Query {
                sql: sql.to_string(),
                attrs: Vec::new(),
            }
            .encode(caps, &mut m);
            let mut s = if self.rng.chance(0.5) { 0 } else { seq };
            write_message(&m, &mut s, &mut wire);
        }
        self.mutate(&mut wire);
        self.t.attack_bytes += wire.len() as u64;
        let mut at = 0;
        while at < wire.len() {
            let n = self.rng.range(1, 60).min((wire.len() - at) as u64) as usize;
            let step = c.receive(&mut self.e, &wire[at..at + n]);
            at += n;
            c.take_output();
            assert!(!c.authenticated(), "un atacante se autenticó");
            // Tampoco se le guarda nada para luego, ni se mira qué pide.
            if self.rng.chance(0.2) {
                c.feed(&[7, 0, 0, 0, 3, b'k', b'i', b'l', b'l', b' ', b'1']);
            }
            assert_eq!(c.peek_kill(), None);
            match step {
                Step::Close => break,
                Step::StartTls if self.rng.chance(0.7) => c.tls_started(),
                Step::Wait(_) | Step::Kill { .. } => panic!("un atacante ejecutó algo"),
                Step::StartTls | Step::Continue => {}
            }
        }
        assert!(c.session().is_none());
        c.close(&mut self.e);
        self.t.attacks += 1;
    }

    fn run(mut self) -> Totals {
        for _ in 0..60 {
            if self.rng.chance(0.4) {
                self.honest();
            } else {
                self.attacker();
            }
        }
        // Lo único que cambió es lo que escribieron los clientes honrados.
        let Ok(Outcome::Rows { rows, .. }) =
            self.e
                .execute(&mut self.direct, "select count(*) from app.t", &[])
        else {
            panic!("la tabla ya no está");
        };
        assert_eq!(rows[0][0], Value::Int(2 + self.inserted));
        let Ok(Outcome::Rows { rows, .. }) =
            self.e.execute(&mut self.direct, "show grants for x", &[])
        else {
            return self.t;
        };
        panic!("un atacante creó una cuenta: {rows:?}");
    }
}

#[test]
fn connections_serve_honest_clients_and_resist_the_rest() {
    let seeds: Vec<u64> = match std::env::var("KABI_SIM_SEED") {
        Ok(s) => vec![s.parse().expect("KABI_SIM_SEED numérico")],
        Err(_) => {
            let n = std::env::var("KABI_SIM_SEEDS")
                .map_or(64, |s| s.parse().expect("KABI_SIM_SEEDS numérico"));
            (0..n).collect()
        }
    };
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let totals: Vec<Totals> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let chunk: Vec<u64> = seeds.iter().copied().skip(t).step_by(threads).collect();
                scope.spawn(move || {
                    let mut total = Totals::default();
                    for seed in chunk {
                        let r = std::panic::catch_unwind(|| Sim::new(seed).run());
                        let t = r.unwrap_or_else(|_| {
                            panic!("la semilla {seed} falla; repetir con KABI_SIM_SEED={seed}")
                        });
                        total.honest += t.honest;
                        total.fast += t.fast;
                        total.full += t.full;
                        total.refused += t.refused;
                        total.statements += t.statements;
                        total.rows += t.rows;
                        total.attacks += t.attacks;
                        total.attack_bytes += t.attack_bytes;
                        total.kills += t.kills;
                        total.cuts += t.cuts;
                        total.spared += t.spared;
                        total.entered_inside += t.entered_inside;
                        total.glances += t.glances;
                        total.entered_inside += t.entered_inside;
                        total.glances += t.glances;
                    }
                    total
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("hilo"))
            .collect()
    });
    let mut total = Totals::default();
    for t in totals {
        total.honest += t.honest;
        total.fast += t.fast;
        total.full += t.full;
        total.refused += t.refused;
        total.statements += t.statements;
        total.rows += t.rows;
        total.attacks += t.attacks;
        total.attack_bytes += t.attack_bytes;
        total.kills += t.kills;
        total.cuts += t.cuts;
        total.spared += t.spared;
        total.entered_inside += t.entered_inside;
        total.glances += t.glances;
    }
    eprintln!("semillas: {}, {total:?}", seeds.len());
    if seeds.len() >= 32 {
        assert!(total.fast > 0 && total.full > 0 && total.refused > 0);
        assert!(total.statements > 0 && total.rows > 0 && total.attacks > 0);
        assert!(total.kills > 0 && total.cuts > 0 && total.spared > 0);
        assert!(total.entered_inside > 0 && total.glances > 0);
    }
}
