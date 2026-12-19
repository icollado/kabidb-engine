//! Simulación del driver.
//!
//! Cada semilla abre muchas sesiones contra el mismo motor, sin red:
//!
//! - **Servidor honrado**: el driver habla con la `Connection` de verdad del servidor.
//!   Los bytes van y vienen en trozos de cualquier tamaño. Entrar tiene que ir por el
//!   camino que toca (con TLS, sin TLS o no entrar), y cada resultado tiene que ser el
//!   que da el motor directamente, con cada valor en su tipo.
//! - **Servidor malicioso**: lo que el servidor honrado respondió en una sesión se le
//!   repite al driver con bytes cambiados, cortados o añadidos, o se le dan bytes al
//!   azar. El driver nunca entra en pánico, nunca escribe la contraseña por un canal
//!   sin cifrar, no escribe nada antes de TLS salvo el `SSLRequest`, no guarda más de
//!   lo que su límite permite y, tras un error, no vuelve a usar la conexión.
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una sola.

use kabi_catalog::Database;
use kabi_client::{Client, Error, Fingerprint, Options, Outcome, Refusal, Tls, Transport, Trust};
use kabi_server::conn::{Connection, Step};
use kabi_sim::{Rng, SimDisk};
use kabi_sql::{Engine, Session};
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_types::Value;
use std::cell::RefCell;
use std::collections::{BTreeSet, VecDeque};
use std::io;
use std::rc::Rc;
use std::sync::Arc;

const USERS: [(&str, &str); 2] = [
    ("root", "la de root, bien larga"),
    ("ana", "la de ana, bien larga."),
];
const WRONG: &str = "esta no es la de nadie";
/// Lo que ocupa un `SSLRequest` en el cable: 4 bytes de cabecera y 32 de mensaje.
const SSL_REQUEST: usize = 36;

#[derive(Debug, Default)]
struct Totals {
    sessions: u64,
    fast: u64,
    full: u64,
    no_tls: u64,
    no_password: u64,
    wrong: u64,
    statements: u64,
    rows: u64,
    truncated: u64,
    too_large: u64,
    replays: u64,
    attacks: u64,
    attack_logins: u64,
    attack_errors: u64,
}

impl Totals {
    fn add(&mut self, o: &Totals) {
        self.sessions += o.sessions;
        self.fast += o.fast;
        self.full += o.full;
        self.no_tls += o.no_tls;
        self.no_password += o.no_password;
        self.wrong += o.wrong;
        self.statements += o.statements;
        self.rows += o.rows;
        self.truncated += o.truncated;
        self.too_large += o.too_large;
        self.replays += o.replays;
        self.attacks += o.attacks;
        self.attack_logins += o.attack_logins;
        self.attack_errors += o.attack_errors;
    }
}

/// Lo que pasó por el cable en una sesión.
#[derive(Debug, Default)]
struct Log {
    /// Lo que el driver escribió con el canal sin cifrar.
    clear: Vec<u8>,
    /// Lo que escribió con el canal cifrado.
    secret: Vec<u8>,
    /// Lo que el servidor respondió.
    served: Vec<u8>,
    /// Cuántos bytes respondió al saludar y después de cada escritura del driver.
    cuts: Vec<usize>,
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Transporte hacia la `Connection` del servidor.
struct Pipe {
    e: Rc<RefCell<Engine<SimDisk>>>,
    rng: Rng,
    conn: Option<Connection>,
    inbox: VecDeque<u8>,
    tls_asked: bool,
    secure: bool,
    log: Rc<RefCell<Log>>,
}

impl Pipe {
    fn collect(&mut self) -> usize {
        let out = self.conn.as_mut().expect("conexión").take_output();
        self.log.borrow_mut().served.extend_from_slice(&out);
        let n = out.len();
        self.inbox.extend(out);
        n
    }
}

impl Transport for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (self.rng.range(1, 40) as usize)
            .min(buf.len())
            .min(self.inbox.len());
        for b in &mut buf[..n] {
            *b = self.inbox.pop_front().expect("byte");
        }
        Ok(n)
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        {
            let mut log = self.log.borrow_mut();
            match self.secure {
                true => log.secret.extend_from_slice(bytes),
                false => log.clear.extend_from_slice(bytes),
            }
        }
        let mut at = 0;
        let mut served = 0;
        while at < bytes.len() {
            let n = (self.rng.range(1, 30) as usize).min(bytes.len() - at);
            let conn = self.conn.as_mut().expect("conexión");
            let step = conn.receive(&mut self.e.borrow_mut(), &bytes[at..at + n]);
            at += n;
            served += self.collect();
            match step {
                Step::Continue => {}
                Step::StartTls => self.tls_asked = true,
                Step::Close => break,
                Step::Wait(_) => panic!("una sola sesión no espera a nadie"),
                Step::Kill { .. } => panic!("nadie pide un KILL"),
            }
        }
        self.log.borrow_mut().cuts.push(served);
        Ok(())
    }

    fn start_tls(&mut self) -> Result<(), Error> {
        assert!(self.tls_asked && !self.secure);
        self.conn.as_mut().expect("conexión").tls_started();
        self.secure = true;
        Ok(())
    }

    fn secure(&self) -> bool {
        self.secure
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        if let Some(c) = self.conn.take() {
            c.close(&mut self.e.borrow_mut());
        }
    }
}

/// Un servidor que responde lo que tiene escrito, diga lo que diga el driver. Suelta un
/// trozo al saludar y otro tras cada escritura del driver, como uno de verdad; cuando
/// no le quedan cortes, lo suelta todo.
struct Evil {
    script: VecDeque<u8>,
    /// Bytes que ya se pueden leer.
    ready: usize,
    cuts: VecDeque<usize>,
    rng: Rng,
    tls_works: bool,
    secure: bool,
    log: Rc<RefCell<Log>>,
}

impl Evil {
    fn release(&mut self) {
        let more = self.cuts.pop_front().unwrap_or(usize::MAX);
        self.ready = self.ready.saturating_add(more).min(self.script.len());
    }
}

impl Transport for Evil {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (self.rng.range(1, 600) as usize)
            .min(buf.len())
            .min(self.ready);
        for b in &mut buf[..n] {
            *b = self.script.pop_front().expect("byte");
        }
        self.ready -= n;
        Ok(n)
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut log = self.log.borrow_mut();
        match self.secure {
            true => log.secret.extend_from_slice(bytes),
            false => log.clear.extend_from_slice(bytes),
        }
        drop(log);
        self.release();
        Ok(())
    }

    fn start_tls(&mut self) -> Result<(), Error> {
        if !self.tls_works {
            return Err(Error::Tls("el certificado no vale".to_string()));
        }
        self.secure = true;
        Ok(())
    }

    fn secure(&self) -> bool {
        self.secure
    }
}

/// Una llamada al driver.
#[derive(Debug, Clone)]
enum Op {
    Query(String, usize),
    Prepared(String, Vec<Value>, usize),
    Ping,
    Use(&'static str),
}

fn apply<T: Transport>(c: &mut Client<T>, op: &Op) -> Result<Outcome, Error> {
    match op {
        Op::Query(sql, limit) => c.query_limit(sql, *limit),
        Op::Prepared(sql, values, limit) => {
            let s = c.prepare(sql)?;
            let out = c.execute_limit(&s, values, *limit)?;
            c.close(s)?;
            Ok(out)
        }
        Op::Ping => c.ping().map(|()| Outcome::default()),
        Op::Use(schema) => c.use_database(schema).map(|()| Outcome::default()),
    }
}

/// Una sesión que se puede repetir contra un servidor malicioso.
struct Recorded {
    options: Options,
    /// La contraseña que se usó.
    password: &'static str,
    served: Vec<u8>,
    cuts: Vec<usize>,
    login: Result<(), Error>,
    calls: Vec<(Op, Result<Outcome, Error>)>,
}

struct Sim {
    rng: Rng,
    e: Rc<RefCell<Engine<SimDisk>>>,
    /// Sesión directa de `root`, para comparar.
    direct: Session,
    /// Cuentas que ya entraron con su contraseña.
    cached: BTreeSet<&'static str>,
    next_id: u32,
    inserted: i64,
    t: Totals,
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
        let mut direct = e.session();
        for sql in [
            "create database app".to_string(),
            "use app".to_string(),
            "create table t (id int auto_increment primary key, name varchar(12), price decimal(8,2),
               born datetime(2), day date, big bigint unsigned, x double)"
                .to_string(),
            "insert into t (name, price, born, day, big, x) values
               ('a', 1.50, '2024-02-29 10:20:30.12', '2024-02-29', 18446744073709551615, -0.5),
               (null, null, null, null, null, null)"
                .to_string(),
            format!("alter user root@localhost identified by '{}'", USERS[0].1),
            format!("create user ana identified by '{}' failed_login_attempts 0", USERS[1].1),
            "grant all on app.* to ana".to_string(),
        ] {
            e.execute(&mut direct, &sql, &[]).unwrap_or_else(|x| panic!("{sql}: {x}"));
        }
        Sim {
            rng,
            e: Rc::new(RefCell::new(e)),
            direct,
            cached: BTreeSet::new(),
            next_id: 0,
            inserted: 0,
            t: Totals::default(),
        }
    }

    /// La llamada siguiente de una sesión.
    fn op(&mut self) -> Op {
        let n = self.rng.below(6) as i64;
        let limit = match self.rng.below(3) {
            0 => self.rng.below(4) as usize,
            _ => usize::MAX,
        };
        let all = "select id, name, price, born, day, big, x from t order by id";
        match self.rng.below(10) {
            0 => Op::Query(all.to_string(), limit),
            1 => Op::Query("select count(*), sum(price), max(born) from t".to_string(), limit),
            2 => Op::Query(format!("select name, price * 2 from t where id = {n}"), limit),
            3 => Op::Query(
                "select database(), 1.5e0, cast('2020-01-02' as date), null".to_string(),
                limit,
            ),
            4 => {
                self.inserted += 1;
                let i = self.inserted;
                Op::Query(
                    format!("insert into t (name, price, big) values ('s{i}', {i}.25, {i})"),
                    limit,
                )
            }
            5 => Op::Prepared(all.to_string(), Vec::new(), limit),
            6 => Op::Prepared(
                "select id, name, price, born, big from t where id > ? and (name <> ? or name is null) \
                 order by id"
                    .to_string(),
                vec![Value::Int(n), Value::Bytes(b"s2".to_vec())],
                limit,
            ),
            7 => Op::Query("select * from nope".to_string(), limit),
            8 if self.rng.chance(0.5) => Op::Ping,
            8 => Op::Use("app"),
            _ => Op::Query(format!("select * from t where id > {n} order by id limit 3"), limit),
        }
    }

    /// Lo que el motor da directamente a esa llamada.
    fn expected(&mut self, op: &Op) -> Result<Outcome, u16> {
        let (sql, values, limit) = match op {
            Op::Query(sql, limit) => (sql, &[][..], *limit),
            Op::Prepared(sql, values, limit) => (sql, &values[..], *limit),
            Op::Ping | Op::Use(_) => return Ok(Outcome::default()),
        };
        if sql.starts_with("insert") {
            // Lo escribe la sesión: el motor directo no lo repite.
            return Ok(Outcome {
                affected: 1,
                ..Outcome::default()
            });
        }
        match self.e.borrow_mut().execute(&mut self.direct, sql, values) {
            Ok(kabi_sql::Outcome::Rows { rows, .. }) => Ok(Outcome {
                truncated: rows.len() > limit,
                rows: rows.into_iter().take(limit).collect(),
                ..Outcome::default()
            }),
            Ok(kabi_sql::Outcome::Done { affected }) => Ok(Outcome {
                affected,
                ..Outcome::default()
            }),
            Err(kabi_sql::Failure::Error(e)) => Err(e.code),
            Err(kabi_sql::Failure::Wait(_)) => panic!("el motor directo no espera a nadie"),
            Ok(kabi_sql::Outcome::Kill { .. }) => panic!("nadie pide un KILL"),
        }
    }

    /// Una sesión contra el servidor de verdad.
    fn honest(&mut self) -> Recorded {
        let server_tls = self.rng.chance(0.8);
        let verify = self.rng.chance(0.7);
        let which = self.rng.below(2) as usize;
        let (user, right) = USERS[which];
        // Solo `ana` se equivoca: sus fallos no bloquean la cuenta.
        let password = if which == 1 && self.rng.chance(0.15) {
            WRONG
        } else {
            right
        };
        let tls = match verify {
            true => Tls::Verify(Trust::Pin(Fingerprint([0; 32]))),
            false => Tls::Off,
        };
        let mut options = Options::new("localhost", user, password, tls);
        options.database = Some("app".to_string());
        if self.rng.chance(0.2) {
            options.max_result = self.rng.range(300, 2500) as usize;
        }
        self.next_id += 1;
        let mut nonce = [0u8; 20];
        for b in &mut nonce {
            *b = self.rng.range(1, 256) as u8;
        }
        let log = Rc::new(RefCell::new(Log::default()));
        let mut pipe = Pipe {
            e: self.e.clone(),
            rng: self.rng.fork(),
            conn: Some(Connection::new(
                self.next_id,
                nonce,
                "localhost",
                server_tls,
            )),
            inbox: VecDeque::new(),
            tls_asked: false,
            secure: false,
            log: log.clone(),
        };
        let hello = pipe.collect();
        log.borrow_mut().cuts.push(hello);
        let started = Client::start(pipe, &options);
        self.t.sessions += 1;

        // La contraseña nunca va en claro, y antes de TLS solo va el `SSLRequest`.
        {
            let log = log.borrow();
            assert!(!contains(&log.clear, password.as_bytes()));
            if verify {
                let sent = if server_tls { SSL_REQUEST } else { 0 };
                assert_eq!(log.clear.len(), sent);
                assert!(!contains(&log.clear, user.as_bytes()));
            } else {
                assert!(log.secret.is_empty());
            }
        }
        let want = if verify && !server_tls {
            self.t.no_tls += 1;
            Err(Error::Refused(Refusal::NoTls))
        } else if !verify && !(password == right && self.cached.contains(user)) {
            self.t.no_password += 1;
            Err(Error::Refused(Refusal::PasswordWithoutTls))
        } else if password != right {
            self.t.wrong += 1;
            Err(Error::Server {
                code: 1045,
                state: "28000".to_string(),
                message: String::new(),
            })
        } else {
            Ok(())
        };
        let mut rec = Recorded {
            options,
            password,
            served: Vec::new(),
            cuts: Vec::new(),
            login: want.clone(),
            calls: Vec::new(),
        };
        let mut c = match (started, want) {
            (Ok(c), Ok(())) => c,
            (
                Err(Error::Server {
                    code,
                    state,
                    message,
                }),
                Err(Error::Server { .. }),
            ) => {
                assert_eq!((code, state.as_str()), (1045, "28000"));
                rec.login = Err(Error::Server {
                    code,
                    state,
                    message,
                });
                rec.served.clone_from(&log.borrow().served);
                rec.cuts.clone_from(&log.borrow().cuts);
                return rec;
            }
            (Err(got), Err(want)) => {
                assert_eq!(got, want);
                rec.served.clone_from(&log.borrow().served);
                rec.cuts.clone_from(&log.borrow().cuts);
                return rec;
            }
            (got, want) => panic!("al entrar se esperaba {want:?} y fue {:?}", got.err()),
        };
        // Entró: con la contraseña la primera vez, por TLS, y después con el reto.
        assert_eq!(c.is_secure(), verify);
        assert_eq!(c.connection_id(), self.next_id);
        assert!(c.server_version().ends_with("-kabidb"));
        let sent_password = contains(&log.borrow().secret, right.as_bytes());
        if self.cached.insert(user) {
            assert!(sent_password);
            self.t.full += 1;
        } else {
            assert!(!sent_password);
            self.t.fast += 1;
        }

        for _ in 0..self.rng.range(1, 8) {
            let op = self.op();
            let got = apply(&mut c, &op);
            let want = self.expected(&op);
            self.t.statements += 1;
            rec.calls.push((op.clone(), got.clone()));
            match (got, want) {
                (Ok(got), Ok(want)) => {
                    assert_eq!(got.rows, want.rows, "{op:?}");
                    assert_eq!(got.truncated, want.truncated, "{op:?}");
                    assert_eq!(got.affected, want.affected, "{op:?}");
                    assert_eq!(
                        got.columns.is_empty(),
                        matches!(op, Op::Ping | Op::Use(_)) || want.affected == 1
                    );
                    assert_eq!(got.last_insert_id != 0, want.affected == 1, "{op:?}");
                    self.t.rows += got.rows.len() as u64;
                    self.t.truncated += u64::from(got.truncated);
                }
                (Err(Error::Server { code, .. }), Err(want)) => assert_eq!(code, want, "{op:?}"),
                (Err(Error::TooLarge), Ok(_)) => {
                    // Solo con un límite pequeño; la conexión ya no sirve.
                    assert!(rec.options.max_result < 2500, "{op:?}");
                    assert!(c.is_broken());
                    let written = log.borrow().secret.len() + log.borrow().clear.len();
                    assert_eq!(c.ping(), Err(Error::Closed));
                    assert_eq!(
                        written,
                        log.borrow().secret.len() + log.borrow().clear.len()
                    );
                    self.t.too_large += 1;
                    break;
                }
                (got, want) => panic!("{op:?}: se esperaba {want:?} y fue {got:?}"),
            }
            assert!(!c.is_broken());
        }
        drop(c);
        rec.served.clone_from(&log.borrow().served);
        rec.cuts.clone_from(&log.borrow().cuts);
        rec
    }

    fn mutate(&mut self, bytes: &mut Vec<u8>) {
        for _ in 0..self.rng.range(1, 4) {
            match self.rng.below(6) {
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
                4 if !bytes.is_empty() => {
                    // Repite un trozo.
                    let i = self.rng.below(bytes.len() as u64) as usize;
                    let n = (self.rng.range(1, 60) as usize).min(bytes.len() - i);
                    let again = bytes[i..i + n].to_vec();
                    bytes.splice(i..i, again);
                }
                _ => {
                    let n = self.rng.below(12);
                    bytes.extend((0..n).map(|_| self.rng.below(256) as u8));
                }
            }
        }
    }

    /// La misma sesión contra un servidor que responde lo que quiere.
    fn attack(&mut self, rec: &Recorded) {
        let kind = self.rng.below(10);
        let mut script = rec.served.clone();
        match kind {
            0 => {}
            1 => {
                let n = self.rng.below(300);
                script = (0..n).map(|_| self.rng.below(256) as u8).collect();
            }
            _ => self.mutate(&mut script),
        }
        let faithful = script == rec.served;
        let verify = matches!(rec.options.tls, Tls::Verify(_));
        let log = Rc::new(RefCell::new(Log::default()));
        // A veces lo suelta todo de golpe: respuestas que nadie ha pedido todavía.
        let cuts = match faithful || self.rng.chance(0.7) {
            true => rec.cuts.clone(),
            false => Vec::new(),
        };
        let mut evil = Evil {
            script: script.into(),
            ready: 0,
            cuts: cuts.into(),
            rng: self.rng.fork(),
            tls_works: faithful || self.rng.chance(0.8),
            secure: false,
            log: log.clone(),
        };
        evil.release();
        let written = |log: &Rc<RefCell<Log>>| {
            let log = log.borrow();
            log.clear.len() + log.secret.len()
        };
        let started = Client::start(evil, &rec.options);
        {
            let log = log.borrow();
            assert!(!contains(&log.clear, rec.password.as_bytes()));
            if verify {
                assert!(matches!(log.clear.len(), 0 | SSL_REQUEST));
            } else {
                assert!(log.secret.is_empty());
            }
        }
        if faithful {
            self.t.replays += 1;
        } else {
            self.t.attacks += 1;
        }
        let mut c = match started {
            Ok(c) => c,
            Err(e) => {
                if faithful {
                    assert_eq!(Err(e), rec.login);
                } else {
                    self.t.attack_errors += 1;
                }
                return;
            }
        };
        if faithful {
            assert_eq!(rec.login, Ok(()));
        } else {
            self.t.attack_logins += 1;
        }
        for (op, recorded) in &rec.calls {
            let before = written(&log);
            let was_broken = c.is_broken();
            let got = apply(&mut c, op);
            if faithful {
                // Los mismos bytes dan lo mismo.
                assert_eq!(&got, recorded, "{op:?}");
                continue;
            }
            if was_broken {
                // Una conexión rota no se vuelve a usar.
                assert_eq!(got, Err(Error::Closed));
                assert_eq!(before, written(&log));
                continue;
            }
            match got {
                Ok(out) => {
                    let limit = match op {
                        Op::Query(_, n) | Op::Prepared(_, _, n) => *n,
                        _ => 0,
                    };
                    assert!(out.rows.len() <= limit);
                    let held: usize = out
                        .rows
                        .iter()
                        .map(|r| size_of::<Vec<Value>>() + r.len() * size_of::<Value>())
                        .sum();
                    assert!(held <= rec.options.max_result);
                    assert!(out.columns.len() <= kabi_client::MAX_COLUMNS as usize);
                }
                // Un servidor falso puede cambiar los marcadores de una sentencia: los
                // valores no casan y no se envían.
                Err(Error::Server { .. } | Error::Usage(_)) => assert!(!c.is_broken()),
                Err(_) => {
                    assert!(c.is_broken());
                    self.t.attack_errors += 1;
                }
            }
        }
        assert!(!contains(&log.borrow().clear, rec.password.as_bytes()));
    }

    fn run(mut self) -> Totals {
        for _ in 0..self.rng.range(8, 20) {
            let rec = self.honest();
            for _ in 0..self.rng.range(1, 4) {
                self.attack(&rec);
            }
        }
        // El motor sigue bien después de todo.
        let n = self
            .e
            .borrow_mut()
            .execute(&mut self.direct, "select count(*) from t", &[]);
        assert!(matches!(n, Ok(kabi_sql::Outcome::Rows { .. })));
        self.t
    }
}

#[test]
fn the_driver_serves_honest_servers_and_resists_the_rest() {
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
                        total.add(&r.unwrap_or_else(|_| {
                            panic!("la semilla {seed} falla; repetir con KABI_SIM_SEED={seed}")
                        }));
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
    for t in &totals {
        total.add(t);
    }
    eprintln!("semillas: {}, {total:?}", seeds.len());
    if seeds.len() >= 32 {
        assert!(total.fast > 0 && total.full > 0 && total.wrong > 0);
        assert!(total.no_tls > 0 && total.no_password > 0);
        assert!(total.statements > 0 && total.rows > 0 && total.truncated > 0);
        assert!(total.too_large > 0 && total.replays > 0);
        assert!(total.attacks > 0 && total.attack_logins > 0 && total.attack_errors > 0);
    }
}
