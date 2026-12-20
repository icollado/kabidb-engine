//! La puerta del motor y `SHOW PROCESSLIST` (hito 14): entrar mientras otra sentencia
//! sigue en curso, y ver qué tiene ocupado al motor.

use kabi_catalog::Database;
use kabi_sim::{Rng, SimDisk};
use kabi_sql::{
    DEFAULT_MAX_FAILURES, Door, Engine, Failure, INFO_SHOWN, Outcome, Process, Session, Watch,
    discreet,
};
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_types::Value;
use std::sync::Arc;

const PW: &str = "correct horse battery";
/// Filas de la tabla `big`.
const N: usize = 40;
/// `N³` filas de trabajo y una de resultado.
const SLOW: &str = "select count(*) from big a join big b join big c where a.x + b.x + c.x < 0";
/// Como la enseña el motor: su texto normalizado.
const SLOW_SHOWN: &str = "SELECT COUNT(*) FROM ((`big` AS `a` INNER JOIN `big` AS `b`) INNER JOIN \
                          `big` AS `c`) WHERE (((`a`.`x` + `b`.`x`) + `c`.`x`) < 0)";

fn engine() -> (Engine<SimDisk>, Session) {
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
    let values: Vec<String> = (0..N).map(|i| format!("({i}, 0)")).collect();
    for sql in [
        "create database app".to_string(),
        "create database otra".to_string(),
        "use app".to_string(),
        "create table big (x int primary key, v int)".to_string(),
        format!("insert into big values {}", values.join(",")),
        format!("create user ana identified by '{PW}'"),
        format!("create user luis identified by '{PW}'"),
        format!("create user jefa identified by '{PW}'"),
        format!("create user sola identified by '{PW}'"),
        format!("create user ana@'10.0.0.8' identified by '{PW}'"),
        format!("create user vieja identified by '{PW}' password expire"),
        "grant all on app.* to ana, luis".to_string(),
        "grant create user on *.* to jefa".to_string(),
    ] {
        e.execute(&mut s, &sql, &[])
            .unwrap_or_else(|x| panic!("{sql}: {x}"));
    }
    (e, s)
}

fn login(e: &mut Engine<SimDisk>, user: &str) -> Session {
    let mut s = e
        .authenticate(user, "localhost", PW)
        .unwrap_or_else(|x| panic!("{user}: {x}"));
    e.execute(&mut s, "use app", &[]).unwrap();
    s
}

/// Lo que hace el vigilante con la puerta.
type Act<'a> = Box<dyn FnMut(&mut dyn Door) + 'a>;

/// Un vigilante que usa la puerta la vez número `at` que el motor se la ofrece.
struct Usher<'a> {
    offers: usize,
    at: usize,
    act: Option<Act<'a>>,
    /// Su reloj: lo que marca al empezar la sentencia y lo que marca después.
    clock: (u64, u64),
    looked: bool,
    others: Vec<Process>,
}

impl<'a> Usher<'a> {
    fn new(at: usize, act: impl FnMut(&mut dyn Door) + 'a) -> Self {
        Usher {
            offers: 0,
            at,
            act: Some(Box::new(act)),
            clock: (0, 0),
            looked: false,
            others: Vec::new(),
        }
    }
}

impl Watch for Usher<'_> {
    fn now_ms(&mut self) -> u64 {
        let first = !std::mem::replace(&mut self.looked, true);
        if first { self.clock.0 } else { self.clock.1 }
    }

    fn killer(&mut self) -> Option<&Session> {
        None
    }

    fn attend(&mut self, door: &mut dyn Door) {
        self.offers += 1;
        if self.offers == self.at
            && let Some(mut act) = self.act.take()
        {
            act(door);
        }
    }

    fn processes(&mut self) -> Vec<Process> {
        self.others.clone()
    }
}

fn code<T: std::fmt::Debug>(r: Result<T, Failure>) -> u16 {
    match r {
        Err(Failure::Error(e)) => e.code,
        other => panic!("se esperaba un error: {other:?}"),
    }
}

fn table(r: Result<Outcome, Failure>) -> Vec<Vec<String>> {
    match r {
        Ok(Outcome::Rows { rows, .. }) => rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(|v| match v {
                        Value::Int(n) => n.to_string(),
                        Value::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
                        Value::Null => "NULL".to_string(),
                        v => format!("{v:?}"),
                    })
                    .collect()
            })
            .collect(),
        other => panic!("{other:?}"),
    }
}

fn one(e: &mut Engine<SimDisk>, s: &mut Session, sql: &str) -> String {
    table(e.execute(s, sql, &[]))[0][0].clone()
}

#[test]
fn accounts_enter_through_the_door_while_a_statement_runs() {
    let (mut e, _root) = engine();
    let mut ana = login(&mut e, "ana");
    let expected = one(&mut e, &mut ana, SLOW);
    let mut entered: Vec<Session> = Vec::new();
    let mut codes: Vec<u16> = Vec::new();
    let mut w = Usher::new(2, |door| {
        // Con su contraseña, y con el esquema con el que quiere empezar.
        let mut luis = door.authenticate("luis", "localhost", PW).unwrap();
        door.choose(&mut luis, "APP").unwrap();
        entered.push(luis);
        // Sin esquema inicial, y con uno que no existe o que no puede usar.
        let mut sola = door.authenticate("sola", "localhost", PW).unwrap();
        codes.push(code(door.choose(&mut sola, "nope")));
        codes.push(code(door.choose(&mut sola, "app")));
        entered.push(sola);
        // La contraseña caducada entra, pero no elige esquema: solo puede cambiarla.
        let mut vieja = door.authenticate("vieja", "localhost", PW).unwrap();
        codes.push(code(door.choose(&mut vieja, "app")));
        // Quien no existe y quien se equivoca reciben lo mismo.
        codes.push(code(door.authenticate("nadie", "localhost", PW)));
        codes.push(code(door.authenticate("ana", "localhost", "otra cosa")));
        // La rápida, con una respuesta que no casa: hace falta la completa.
        assert!(matches!(
            door.fast_authenticate("luis", "localhost", &[1; 20], &[2; 32]),
            Ok(None)
        ));
    });
    let got = table(e.execute_watched(&mut ana, SLOW, &[], &mut w));
    assert!(w.offers >= 2, "{}", w.offers);
    drop(w);
    // La sentencia en curso no se entera.
    assert_eq!(got, [[expected]]);
    assert_eq!(codes, [1049, 1044, 1820, 1045, 1045]);
    // Las sesiones abiertas por la puerta son sesiones de verdad, cada una la suya.
    let mut sola = entered.pop().unwrap();
    let mut luis = entered.pop().unwrap();
    assert_ne!(luis.id(), sola.id());
    assert_ne!(luis.id(), ana.id());
    assert_eq!(one(&mut e, &mut luis, "select database()"), "app");
    assert_eq!(one(&mut e, &mut luis, "select current_user()"), "luis@%");
    assert_eq!(one(&mut e, &mut luis, "select count(*) from big"), "40");
    assert_eq!(one(&mut e, &mut sola, "select database()"), "NULL");
    assert_eq!(one(&mut e, &mut sola, "select current_user()"), "sola@%");
    // Y los fallos de acceso quedaron apuntados: el de la contraseña de ana y el de
    // la respuesta rápida de luis, que ya había entrado con la suya.
    let failures =
        |e: &mut Engine<SimDisk>, user: &str| e.database().login_state(user, "%").unwrap().failures;
    assert_eq!(failures(&mut e, "ana"), 1);
    assert_eq!(failures(&mut e, "luis"), 1);
    assert_eq!(failures(&mut e, "sola"), 0);
}

#[test]
fn failures_at_the_door_lock_the_account_by_the_watchers_clock() {
    let (mut e, _root) = engine();
    let mut ana = login(&mut e, "ana");
    e.set_now(1_000_000);
    let mut codes: Vec<u16> = Vec::new();
    let mut w = Usher::new(1, |door| {
        for _ in 0..DEFAULT_MAX_FAILURES {
            codes.push(code(door.authenticate("luis", "localhost", "mala")));
        }
        // Bloqueada: ni con la buena.
        codes.push(code(door.authenticate("luis", "localhost", PW)));
    });
    // La sentencia lleva 60 s en curso cuando llegan los intentos.
    w.clock = (500, 60_500);
    e.execute_watched(&mut ana, SLOW, &[], &mut w).unwrap();
    drop(w);
    assert_eq!(codes, [1045, 1045, 1045, 1045, 1045, 3955]);
    // El bloqueo empezó cuando falló, no cuando empezó la sentencia: dura 15 minutos
    // desde el segundo 60.
    e.set_now(1_000_000 + 60_000 + 15 * 60_000 - 1);
    assert_eq!(code(e.authenticate("luis", "localhost", PW)), 3955);
    // Y por la puerta se ve pasar: una sentencia que empieza un minuto antes de que
    // acabe el bloqueo y lleva dos en curso.
    e.set_now(1_000_000 + 15 * 60_000);
    let mut inside = None;
    let mut w = Usher::new(1, |door| {
        inside = Some(door.authenticate("luis", "localhost", PW).map(|s| s.id()));
    });
    w.clock = (7, 7);
    e.execute_watched(&mut ana, SLOW, &[], &mut w).unwrap();
    drop(w);
    assert_eq!(code(inside.take().unwrap()), 3955);
    let mut w = Usher::new(1, |door| {
        inside = Some(door.authenticate("luis", "localhost", PW).map(|s| s.id()));
    });
    w.clock = (7, 7 + 120_000);
    e.execute_watched(&mut ana, SLOW, &[], &mut w).unwrap();
    drop(w);
    assert!(inside.unwrap().is_ok());
}

fn show(e: &mut Engine<SimDisk>, s: &mut Session, sql: &str, others: &[Process]) -> Vec<String> {
    let mut w = Usher::new(0, |_| {});
    w.others = others.to_vec();
    table(e.execute_watched(s, sql, &[], &mut w))
        .iter()
        .map(|row| row.join("|"))
        .collect()
}

#[test]
fn show_processlist_shows_what_the_session_may_kill() {
    let (mut e, _root) = engine();
    let mut ana = login(&mut e, "ana");
    ana.set_id(3);
    let mut ana2 = login(&mut e, "ana");
    ana2.set_id(8);
    let mut luis = login(&mut e, "luis");
    luis.set_id(7);
    let mut jefa = e.authenticate("jefa", "10.0.0.9", PW).unwrap();
    jefa.set_id(5);
    // Otra cuenta con el mismo nombre de usuario: no es la misma.
    let far = e.authenticate("ana", "10.0.0.8", PW).unwrap();
    assert_eq!(one(&mut e, &mut ana, "select current_user()"), "ana@%");
    // Sola, con sus columnas.
    let r = e.execute(&mut ana, "show processlist", &[]);
    let Ok(Outcome::Rows { columns, .. }) = &r else {
        panic!("{r:?}");
    };
    let names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "Id", "User", "Host", "db", "Command", "Time", "State", "Info"
        ]
    );
    assert_eq!(
        table(r)[0].join("|"),
        "3|ana|localhost|app|Query|0|ejecutando|SHOW PROCESSLIST"
    );
    assert_eq!(
        show(&mut e, &mut jefa, "show full processlist", &[]),
        ["5|jefa|10.0.0.9|NULL|Query|0|ejecutando|SHOW FULL PROCESSLIST"]
    );
    // Con más conexiones.
    let long = format!("select '{}' from big for update", "x".repeat(200));
    let secret = "create user nueva identified by 'una muy larga y buena'";
    let others = [
        Process::new(9, "10.0.0.1", None, 2),
        Process::new(8, "localhost", Some(&ana2), 30).waiting(Some(&long)),
        Process::new(7, "10.0.0.7", Some(&luis), 12),
        Process::new(11, "h", Some(&luis), 1).waiting(Some(secret)),
        Process::new(12, "h", Some(&luis), 1).waiting(Some("esto no es sql")),
        Process::new(13, "h", Some(&luis), 4).waiting(None),
        Process::new(14, "h", Some(&luis), 4).waiting(Some("delete from big")),
        // La misma que pregunta no sale dos veces.
        Process::new(3, "localhost", Some(&ana), 99),
        Process::new(5, "10.0.0.9", Some(&jefa), 99),
        Process::new(15, "10.0.0.8", Some(&far), 6),
    ];
    let cut: String = long.chars().take(INFO_SHOWN).collect();
    assert_eq!(cut.len(), 100);
    // Ana ve las suyas, por orden; el texto, recortado.
    assert_eq!(
        show(&mut e, &mut ana, "show processlist", &others),
        [
            "3|ana|localhost|app|Query|0|ejecutando|SHOW PROCESSLIST".to_string(),
            format!("8|ana|localhost|app|Query|30|esperando un bloqueo|{cut}"),
        ]
    );
    assert_eq!(
        show(&mut e, &mut ana, "show full processlist", &others)[1],
        format!("8|ana|localhost|app|Query|30|esperando un bloqueo|{long}")
    );
    // Quien tiene `CREATE USER` en `*.*` las ve todas, también la que aún no ha
    // entrado. Lo que lleva una contraseña, o no se sabe si la lleva, no se enseña.
    assert_eq!(
        show(&mut e, &mut jefa, "show processlist", &others),
        [
            "3|ana|localhost|app|Sleep|99||NULL".to_string(),
            "5|jefa|10.0.0.9|NULL|Query|0|ejecutando|SHOW PROCESSLIST".to_string(),
            "7|luis|10.0.0.7|app|Sleep|12||NULL".to_string(),
            format!("8|ana|localhost|app|Query|30|esperando un bloqueo|{cut}"),
            "9|unauthenticated user|10.0.0.1|NULL|Connect|2|entrando|NULL".to_string(),
            "11|luis|h|app|Query|1|esperando un bloqueo|NULL".to_string(),
            "12|luis|h|app|Query|1|esperando un bloqueo|NULL".to_string(),
            "13|luis|h|app|Query|4|esperando un bloqueo|NULL".to_string(),
            "14|luis|h|app|Query|4|esperando un bloqueo|delete from big".to_string(),
            "15|ana|10.0.0.8|NULL|Sleep|6||NULL".to_string(),
        ]
    );
    // Un permiso menor no basta, ni tenerlo sobre un esquema.
    assert_eq!(
        show(&mut e, &mut luis, "show processlist", &others).len(),
        5
    );
    // La contraseña caducada no ve nada.
    let mut vieja = e.authenticate("vieja", "localhost", PW).unwrap();
    assert_eq!(code(e.execute(&mut vieja, "show processlist", &[])), 1820);
}

#[test]
fn the_door_answers_show_processlist_with_the_running_statement() {
    let (mut e, _root) = engine();
    let mut ana = login(&mut e, "ana");
    ana.set_id(3);
    let mut ana2 = login(&mut e, "ana");
    ana2.set_id(8);
    let mut luis = login(&mut e, "luis");
    luis.set_id(7);
    let mut jefa = login(&mut e, "jefa");
    jefa.set_id(5);
    let mut vieja = e.authenticate("vieja", "localhost", PW).unwrap();
    let idle = Process::new(8, "localhost", Some(&ana2), 1);
    let mut seen: Vec<Vec<String>> = Vec::new();
    let mut expired = 0;
    let mut w = Usher::new(1, |door| {
        let ask = |door: &mut dyn Door, s: &mut Session, full: bool, others: Vec<Process>| {
            table(door.processlist(s, full, others))
                .iter()
                .map(|row| row.join("|"))
                .collect::<Vec<String>>()
        };
        seen.push(ask(door, &mut luis, false, vec![idle.clone()]));
        seen.push(ask(door, &mut jefa, true, vec![idle.clone()]));
        seen.push(ask(door, &mut ana2, false, Vec::new()));
        expired = code(door.processlist(&mut vieja, false, Vec::new()));
    });
    // La sentencia lleva 5,9 s en curso.
    w.clock = (100, 6_000);
    e.execute_watched(&mut ana, SLOW, &[], &mut w).unwrap();
    drop(w);
    let cut: String = SLOW_SHOWN.chars().take(INFO_SHOWN).collect();
    assert_eq!(
        seen,
        [
            // Luis no ve la de otra cuenta, ni la que ejecuta ni la que no hace nada.
            vec!["7|luis|localhost|app|Query|0|ejecutando|SHOW PROCESSLIST".to_string()],
            vec![
                format!("3|ana|localhost|app|Query|5|ejecutando|{SLOW_SHOWN}"),
                "5|jefa|localhost|app|Query|0|ejecutando|SHOW FULL PROCESSLIST".to_string(),
                "8|ana|localhost|app|Sleep|1||NULL".to_string(),
            ],
            // Otra conexión de la misma cuenta sí la ve.
            vec![
                format!("3|ana|localhost|app|Query|5|ejecutando|{cut}"),
                "8|ana|localhost|app|Query|0|ejecutando|SHOW PROCESSLIST".to_string(),
            ],
        ]
    );
    assert_eq!(expired, 1820);
    // Con el motor libre la puerta es el motor mismo, y nadie ejecuta nada.
    assert_eq!(
        table(e.processlist(&mut jefa, false, vec![idle]))
            .iter()
            .map(|row| row.join("|"))
            .collect::<Vec<String>>(),
        [
            "5|jefa|localhost|app|Query|0|ejecutando|SHOW PROCESSLIST",
            "8|ana|localhost|app|Sleep|1||NULL",
        ]
    );
    let mut s = e.authenticate("luis", "localhost", PW).unwrap();
    e.choose(&mut s, "app").unwrap();
    assert_eq!(one(&mut e, &mut s, "select database()"), "app");
}

#[test]
fn what_may_be_shown_of_a_statement() {
    for sql in [
        "select 1",
        "update t set v = 'identified by'",
        "create user ana",
        "alter user ana account lock",
        "drop user ana",
        "show processlist",
    ] {
        assert_eq!(discreet(sql), Some(sql), "{sql}");
    }
    for sql in [
        "create user ana identified by 'una muy larga y buena'",
        "create user ana, bea identified by 'una muy larga y buena'",
        "alter user ana identified by 'una muy larga y buena'",
        "set password = 'una muy larga y buena'",
        "set password for ana = 'una muy larga y buena'",
        "prepare p from 'select 1'",
        "esto no es sql",
        "",
    ] {
        assert_eq!(discreet(sql), None, "{sql}");
    }
}

#[test]
fn the_door_runs_the_sets_of_a_session_without_a_transaction() {
    let (mut e, _root) = engine();
    let mut ana = login(&mut e, "ana");
    let mut luis = login(&mut e, "luis");
    let mut busy = login(&mut e, "luis");
    e.execute(&mut busy, "set autocommit = 0", &[]).unwrap();
    e.execute(&mut busy, "insert into big values (1000, 0)", &[])
        .unwrap();
    let open = busy.txn();
    assert!(open.is_some());
    let mut vieja = e.authenticate("vieja", "localhost", PW).unwrap();
    let mut codes: Vec<u16> = Vec::new();
    let mut w = Usher::new(1, |door| {
        // Lo que un cliente envía nada más conectar.
        for sql in [
            "set names utf8mb4",
            "SET AUTOCOMMIT = 0",
            "set @a = 2 + 3, max_execution_time = 7",
        ] {
            assert_eq!(
                door.set(&mut luis, sql).unwrap(),
                Outcome::Done { affected: 0 },
                "{sql}"
            );
        }
        for sql in [
            // Los errores de siempre.
            "set nope = 1",
            "set global max_execution_time = 1",
            "set @a = ?",
            "set @a = ",
            // Nada que no sea un `SET` pasa por aquí.
            "select 1",
            "delete from big",
            "commit",
        ] {
            codes.push(code(door.set(&mut luis, sql)));
        }
        // Con una transacción abierta, tampoco un `SET`: podría confirmarla.
        codes.push(code(door.set(&mut busy, "set autocommit = 1")));
        codes.push(code(door.set(&mut busy, "set @a = 1")));
        // La contraseña caducada solo puede cambiarla.
        codes.push(code(door.set(&mut vieja, "set @a = 1")));
    });
    e.execute_watched(&mut ana, SLOW, &[], &mut w).unwrap();
    drop(w);
    assert_eq!(
        codes,
        [1193, 1235, 1210, 1064, 1040, 1040, 1040, 1040, 1040, 1820]
    );
    // La sesión cambió como si el motor hubiera estado libre.
    assert_eq!(
        table(e.execute(
            &mut luis,
            "select @a, @@max_execution_time, @@autocommit",
            &[]
        )),
        [["5", "7", "0"]]
    );
    // Y la transacción abierta sigue como estaba.
    assert_eq!(busy.txn(), open);
    assert_eq!(one(&mut e, &mut busy, "select @@autocommit"), "0");
    e.execute(&mut busy, "rollback", &[]).unwrap();
    assert_eq!(one(&mut e, &mut ana, "select count(*) from big"), "40");
    // Con el motor libre la puerta es el motor: lo mismo.
    e.set(&mut ana, "set @b = 9").unwrap();
    assert_eq!(one(&mut e, &mut ana, "select @b"), "9");
    assert_eq!(code(e.set(&mut ana, "select 1")), 1040);
}
