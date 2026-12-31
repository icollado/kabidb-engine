//! Cortar una sentencia en curso, `max_execution_time` y la procedencia de las columnas
//! (hito 12).

use kabi_catalog::Database;
use kabi_sim::{Rng, SimDisk};
use kabi_sql::{Engine, Failure, INTERRUPTED, Origin, Outcome, QUANTUM, Session, TIMED_OUT, Watch};
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_types::Value;
use std::sync::Arc;

const PW: &str = "correct horse battery";
/// Filas de la tabla `big`.
const N: usize = 60;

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
        "use app".to_string(),
        "create table big (x int primary key, v int)".to_string(),
        format!("insert into big values {}", values.join(",")),
        format!("create user ana identified by '{PW}'"),
        format!("create user luis identified by '{PW}'"),
        format!("create user jefa identified by '{PW}'"),
        "create role jefes".to_string(),
        "grant all on app.* to ana, luis".to_string(),
        "grant create user on *.* to jefa".to_string(),
        "grant create user on *.* to jefes".to_string(),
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

/// Un vigilante de prueba: su reloj avanza `step` cada vez que se le mira, y enseña a
/// `killer` cuando se le ha preguntado `after` veces.
#[derive(Default)]
struct Script {
    now: u64,
    step: u64,
    /// Veces que el motor ha preguntado si alguien quiere cortar.
    asks: usize,
    killer: Option<Session>,
    after: usize,
    /// Veces que se ha enseñado al que quiere cortar.
    shown: usize,
    /// El cliente se va cuando se ha preguntado esas veces.
    gone_after: Option<usize>,
}

impl Watch for Script {
    fn now_ms(&mut self) -> u64 {
        self.now += self.step;
        self.now
    }

    fn abandoned(&mut self) -> bool {
        self.gone_after.is_some_and(|n| self.asks >= n)
    }

    fn killer(&mut self) -> Option<&Session> {
        self.asks += 1;
        if self.asks > self.after && self.killer.is_some() {
            self.shown += 1;
            return self.killer.as_ref();
        }
        None
    }
}

fn code(r: Result<Outcome, Failure>) -> u16 {
    match r {
        Err(Failure::Error(e)) => e.code,
        other => panic!("se esperaba un error: {other:?}"),
    }
}

fn one(e: &mut Engine<SimDisk>, s: &mut Session, sql: &str) -> String {
    match e.execute(s, sql, &[]) {
        Ok(Outcome::Rows { rows, .. }) => match &rows[0][0] {
            Value::Int(n) => n.to_string(),
            Value::UInt(n) => n.to_string(),
            Value::Decimal(d) => d.to_string(),
            Value::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
            v => format!("{v:?}"),
        },
        other => panic!("{sql}: {other:?}"),
    }
}

/// Tres veces la tabla, con una condición que ninguna fila cumple: `N³` filas de
/// trabajo y ninguna de resultado.
const SLOW: &str = "select count(*) from big a join big b join big c where a.x + b.x + c.x < 0";

#[test]
fn the_engine_hands_kill_to_whoever_owns_the_connections() {
    let (mut e, mut s) = engine();
    for (sql, query, id) in [
        ("kill 7", false, 7),
        ("kill connection 8", false, 8),
        ("kill query 9", true, 9),
    ] {
        assert_eq!(
            e.execute(&mut s, sql, &[]).unwrap(),
            Outcome::Kill { query, id },
            "{sql}"
        );
    }
    // También preparada, y sin abrir una transacción.
    e.execute(&mut s, "prepare k from 'kill query 5'", &[])
        .unwrap();
    assert_eq!(
        e.execute(&mut s, "execute k", &[]).unwrap(),
        Outcome::Kill { query: true, id: 5 }
    );
    assert_eq!(s.txn(), None);
    // El identificador de la sesión lo pone quien tiene las conexiones.
    s.set_id(4242);
    assert_eq!(s.id(), 4242);
    assert_eq!(one(&mut e, &mut s, "select connection_id()"), "4242");
}

#[test]
fn who_may_kill_whom() {
    let (mut e, mut root) = engine();
    let ana = login(&mut e, "ana");
    let ana2 = login(&mut e, "ana");
    let luis = login(&mut e, "luis");
    let mut jefa = login(&mut e, "jefa");
    // Las conexiones de la misma cuenta, siempre; las de otra, no.
    assert!(e.may_kill(&ana, &ana2));
    assert!(e.may_kill(&ana, &ana));
    assert!(!e.may_kill(&ana, &luis));
    assert!(!e.may_kill(&luis, &ana));
    assert!(!e.may_kill(&ana, &root));
    // Con `CREATE USER` global, las de cualquiera.
    assert!(e.may_kill(&jefa, &ana));
    assert!(e.may_kill(&root, &luis));
    // Un permiso de otro nivel o de otro tipo no vale.
    e.execute(&mut root, "grant all on app.* to luis", &[])
        .unwrap();
    e.execute(&mut root, "grant select on *.* to luis", &[])
        .unwrap();
    assert!(!e.may_kill(&luis, &ana));
    // Se mira en lo último confirmado: quitarlo tiene efecto con la sesión abierta.
    e.execute(&mut root, "revoke create user on *.* from jefa", &[])
        .unwrap();
    assert!(!e.may_kill(&jefa, &ana));
    // Por un rol, solo si está activo.
    e.execute(&mut root, "grant jefes to jefa", &[]).unwrap();
    assert!(!e.may_kill(&jefa, &ana));
    e.execute(&mut jefa, "set role jefes", &[]).unwrap();
    assert!(e.may_kill(&jefa, &ana));
    e.execute(&mut root, "revoke jefes from jefa", &[]).unwrap();
    assert!(!e.may_kill(&jefa, &ana));
    // Una cuenta borrada ya no puede con las de otros.
    e.execute(&mut root, "grant create user on *.* to luis", &[])
        .unwrap();
    assert!(e.may_kill(&luis, &ana));
    e.execute(&mut root, "drop user luis", &[]).unwrap();
    assert!(!e.may_kill(&luis, &ana));
    // Con la contraseña caducada solo se puede cambiarla.
    e.execute(&mut root, "alter user ana password expire", &[])
        .unwrap();
    let expired = e.authenticate("ana", "localhost", PW).unwrap();
    assert!(!e.may_kill(&expired, &ana));
    // Comprobarlo no deja nada abierto.
    assert_eq!(ana.txn(), None);
}

#[test]
fn a_watched_statement_is_interrupted_and_undone() {
    let (mut e, _root) = engine();
    let mut ana = login(&mut e, "ana");
    // Sin nadie que corte, la consulta acaba, y el motor ha preguntado cada
    // `QUANTUM` filas de trabajo.
    let mut w = Script::default();
    let r = e.execute_watched(&mut ana, SLOW, &[], &mut w).unwrap();
    assert!(matches!(r, Outcome::Rows { .. }));
    let asks = w.asks;
    assert!(
        (N * N * N / QUANTUM..=2 * (N * N * N + N * N + N) / QUANTUM + 2).contains(&asks),
        "{asks}"
    );
    // Una sentencia con menos trabajo que eso no pregunta nunca.
    let mut w = Script::default();
    e.execute_watched(&mut ana, "select count(*) from big", &[], &mut w)
        .unwrap();
    assert_eq!(w.asks, 0);
    // Otra conexión de la misma cuenta la corta: error 1317 a la primera pregunta.
    let mut w = Script {
        killer: Some(login(&mut e, "ana")),
        after: 3,
        ..Script::default()
    };
    assert_eq!(
        code(e.execute_watched(&mut ana, SLOW, &[], &mut w)),
        INTERRUPTED
    );
    assert_eq!((w.asks, w.shown), (4, 1));
    assert_eq!(ana.txn(), None);
    // Quien no puede cortarla no cambia nada, por mucho que insista.
    let mut w = Script {
        killer: Some(login(&mut e, "luis")),
        ..Script::default()
    };
    let r = e.execute_watched(&mut ana, SLOW, &[], &mut w).unwrap();
    assert!(matches!(r, Outcome::Rows { .. }));
    assert_eq!((w.asks, w.shown), (asks, asks));
    // Quien tiene el permiso, sí.
    let mut w = Script {
        killer: Some(login(&mut e, "jefa")),
        ..Script::default()
    };
    assert_eq!(
        code(e.execute_watched(&mut ana, SLOW, &[], &mut w)),
        INTERRUPTED
    );
    assert_eq!(w.asks, 1);
    // Y si su cliente se va, nadie va a leer el resultado: se corta sola, también si
    // escribe.
    for sql in [
        SLOW,
        "insert into big select a.x + 1000 * b.x + 100, 0 from big a join big b",
    ] {
        let mut w = Script {
            gone_after: Some(2),
            ..Script::default()
        };
        assert_eq!(
            code(e.execute_watched(&mut ana, sql, &[], &mut w)),
            INTERRUPTED,
            "{sql}"
        );
        assert_eq!(w.asks, 2);
    }
    assert_eq!(
        one(&mut e, &mut ana, "select count(*) from big"),
        N.to_string()
    );
    // Una cuenta con el mismo usuario y otro host es otra cuenta.
    let mut root = e.session();
    for sql in [
        format!("create user ana@'10.1.1.1' identified by '{PW}'"),
        "grant all on app.* to ana@'10.1.1.1'".to_string(),
    ] {
        e.execute(&mut root, &sql, &[]).unwrap();
    }
    let far = e.authenticate("ana", "10.1.1.1", PW).unwrap();
    assert!(!e.may_kill(&far, &ana) && !e.may_kill(&ana, &far));
    let mut w = Script {
        killer: Some(far),
        ..Script::default()
    };
    e.execute_watched(&mut ana, SLOW, &[], &mut w).unwrap();
}

#[test]
fn an_interrupted_write_changes_nothing() {
    let (mut e, mut root) = engine();
    let mut ana = login(&mut e, "ana");
    let values: Vec<String> = (0..3000).map(|i| format!("({i}, 0)")).collect();
    e.execute(
        &mut root,
        "create table wide (x int primary key, v int)",
        &[],
    )
    .unwrap();
    e.execute(
        &mut root,
        &format!("insert into wide values {}", values.join(",")),
        &[],
    )
    .unwrap();
    e.execute(&mut root, "grant all on app.* to ana", &[])
        .unwrap();
    e.execute(&mut ana, "set sql_safe_updates = 0", &[])
        .unwrap();
    // Dentro de una transacción: lo anterior a la sentencia cortada se conserva.
    e.execute(&mut ana, "begin", &[]).unwrap();
    e.execute(&mut ana, "update wide set v = 7 where x = 0", &[])
        .unwrap();
    for sql in [
        "update wide set v = v + 1",
        "delete from wide",
        "insert into wide select x + 5000, v from wide",
    ] {
        let mut w = Script {
            killer: Some(login(&mut e, "ana")),
            after: 1,
            ..Script::default()
        };
        assert_eq!(
            code(e.execute_watched(&mut ana, sql, &[], &mut w)),
            INTERRUPTED,
            "{sql}"
        );
        assert!(ana.txn().is_some(), "la transacción sigue: {sql}");
        assert_eq!(one(&mut e, &mut ana, "select count(*) from wide"), "3000");
        assert_eq!(one(&mut e, &mut ana, "select sum(v) from wide"), "7");
    }
    e.execute(&mut ana, "commit", &[]).unwrap();
    assert_eq!(one(&mut e, &mut root, "select sum(v) from wide"), "7");
    // Con `autocommit`, la sentencia cortada era toda la transacción.
    let mut w = Script {
        killer: Some(login(&mut e, "ana")),
        after: 1,
        ..Script::default()
    };
    assert_eq!(
        code(e.execute_watched(&mut ana, "update wide set v = v + 1", &[], &mut w)),
        INTERRUPTED
    );
    assert_eq!(ana.txn(), None);
    assert_eq!(one(&mut e, &mut root, "select sum(v) from wide"), "7");
    // Y la misma sentencia, sin que nadie la corte, sí cambia las filas.
    let mut w = Script::default();
    e.execute_watched(&mut ana, "update wide set v = v + 1", &[], &mut w)
        .unwrap();
    assert!(w.asks >= 3000 / QUANTUM, "{}", w.asks);
    assert_eq!(one(&mut e, &mut root, "select sum(v) from wide"), "3007");
}

#[test]
fn max_execution_time() {
    let (mut e, _root) = engine();
    let mut ana = login(&mut e, "ana");
    assert_eq!(one(&mut e, &mut ana, "select @@max_execution_time"), "0");
    // Sin límite, el reloj no corta nada. Se mira al empezar y una vez por pregunta:
    // con él cuenta el tiempo de los bloqueos de cuenta de quien entra entretanto.
    let mut w = Script {
        step: 10,
        ..Script::default()
    };
    e.execute_watched(&mut ana, SLOW, &[], &mut w).unwrap();
    assert!(w.asks > 0);
    assert_eq!(w.now, 10 * (w.asks as u64 + 1));
    // Con 35 ms y un reloj que avanza 10 cada vez que se mira: se mira al empezar
    // (10) y la consulta se corta la cuarta vez que se pregunta (50 ≥ 10 + 35).
    e.execute(&mut ana, "set max_execution_time = 35", &[])
        .unwrap();
    assert_eq!(one(&mut e, &mut ana, "select @@max_execution_time"), "35");
    let mut w = Script {
        step: 10,
        ..Script::default()
    };
    assert_eq!(
        code(e.execute_watched(&mut ana, SLOW, &[], &mut w)),
        TIMED_OUT
    );
    assert_eq!((w.now, w.asks), (50, 3));
    // Justo en el límite ya se corta: 45 ≥ 10 + 35 no, 50 sí; con 30, a la tercera.
    e.execute(&mut ana, "set max_execution_time = 30", &[])
        .unwrap();
    let mut w = Script {
        step: 10,
        ..Script::default()
    };
    assert_eq!(
        code(e.execute_watched(&mut ana, SLOW, &[], &mut w)),
        TIMED_OUT
    );
    assert_eq!((w.now, w.asks), (40, 2));
    // Una consulta preparada también; una sentencia que escribe, nunca.
    e.execute(&mut ana, "prepare q from 'select count(*) from big a join big b join big c where a.x + b.x + c.x < ?'", &[]).unwrap();
    e.execute(&mut ana, "set @z = 0", &[]).unwrap();
    let mut w = Script {
        step: 10,
        ..Script::default()
    };
    assert_eq!(
        code(e.execute_watched(&mut ana, "execute q using @z", &[], &mut w)),
        TIMED_OUT
    );
    e.execute(&mut ana, "set sql_safe_updates = 0", &[])
        .unwrap();
    let mut w = Script {
        step: 1000,
        ..Script::default()
    };
    let values: Vec<String> = (0..3000).map(|i| format!("({i}, 0)")).collect();
    for sql in [
        "create table wide (x int primary key, v int)".to_string(),
        format!("insert into wide values {}", values.join(",")),
    ] {
        e.execute(&mut ana, &sql, &[]).unwrap();
    }
    e.execute_watched(&mut ana, "update wide set v = v + 1", &[], &mut w)
        .unwrap();
    // El reloj pasó de sobra del límite y no la cortó.
    assert!(w.asks >= 2, "{}", w.asks);
    assert!(w.now > 30);
    // Valores: un entero que no sea negativo; `DEFAULT` y 0 quitan el límite.
    for bad in ["-1", "'x'", "1.5", "null"] {
        let sql = format!("set max_execution_time = {bad}");
        assert_eq!(code(e.execute(&mut ana, &sql, &[])), 1232, "{sql}");
    }
    assert_eq!(one(&mut e, &mut ana, "select @@max_execution_time"), "30");
    e.execute(&mut ana, "set max_execution_time = default", &[])
        .unwrap();
    assert_eq!(one(&mut e, &mut ana, "select @@max_execution_time"), "0");
    e.execute(&mut ana, "set max_execution_time = 7", &[])
        .unwrap();
    e.execute(&mut ana, "set max_execution_time = 0", &[])
        .unwrap();
    assert_eq!(one(&mut e, &mut ana, "select @@max_execution_time"), "0");
    let mut w = Script {
        step: 1_000_000,
        ..Script::default()
    };
    e.execute_watched(&mut ana, SLOW, &[], &mut w).unwrap();
}

fn origins(e: &mut Engine<SimDisk>, s: &mut Session, sql: &str) -> Vec<Option<Origin>> {
    match e.execute(s, sql, &[]) {
        Ok(Outcome::Rows { columns, .. }) => columns.into_iter().map(|c| c.origin).collect(),
        other => panic!("{sql}: {other:?}"),
    }
}

#[test]
fn result_columns_say_where_they_come_from() {
    let (mut e, mut s) = engine();
    for sql in [
        "create table p (id int auto_increment primary key, code varchar(8) not null unique,
           name varchar(20), a int, b int, unique key ab (a, b), key by_b (b))",
        "insert into p (code, name) values ('x', 'equis')",
        "create table other.q (k int, p_id int, primary key (k, p_id))",
    ] {
        if sql.contains("other.q") {
            e.execute(&mut s, "create database other", &[]).unwrap();
        }
        e.execute(&mut s, sql, &[])
            .unwrap_or_else(|x| panic!("{sql}: {x}"));
    }
    let col = |table: &str, alias: &str, column: &str| Origin {
        schema: "app".to_string(),
        table: table.to_string(),
        alias: alias.to_string(),
        column: column.to_string(),
        primary: false,
        unique: false,
        auto_increment: false,
    };
    let id = |alias: &str| Origin {
        primary: true,
        auto_increment: true,
        ..col("p", alias, "id")
    };
    let code = |alias: &str| Origin {
        unique: true,
        ..col("p", alias, "code")
    };
    // `*`, con alias de columna y sin él: la procedencia es la columna real.
    assert_eq!(
        origins(&mut e, &mut s, "select * from p"),
        [
            Some(id("p")),
            Some(code("p")),
            Some(col("p", "p", "name")),
            // Un índice único de dos columnas no hace única a ninguna de las dos, ni
            // uno que no es único a la suya.
            Some(col("p", "p", "a")),
            Some(col("p", "p", "b")),
        ]
    );
    assert_eq!(
        origins(
            &mut e,
            &mut s,
            "select name as n, t.id, upper(name), id + 0, 1, (select 1) from p as t"
        ),
        [
            Some(col("p", "t", "name")),
            Some(id("t")),
            None,
            None,
            None,
            None
        ]
    );
    // Por un `JOIN`, cada columna dice su tabla; una clave de varias columnas marca
    // todas.
    let q = |column: &str| Origin {
        schema: "other".to_string(),
        primary: true,
        ..col("q", "q", column)
    };
    assert_eq!(
        origins(
            &mut e,
            &mut s,
            "select q.k, p.code, q.p_id from p left join other.q on q.p_id = p.id"
        ),
        [Some(q("k")), Some(code("p")), Some(q("p_id"))]
    );
    // Ordenar, filtrar, limitar o agrupar por ella no cambia de dónde viene.
    assert_eq!(
        origins(
            &mut e,
            &mut s,
            "select code, count(*) from p where id > 0 group by code order by code limit 1"
        ),
        [Some(code("p")), None]
    );
    // Lo que no sale tal cual de una tabla no dice nada: tablas derivadas, uniones,
    // `information_schema`, y la columna de la consulta de fuera en una subconsulta.
    for sql in [
        "select id from (select id from p) d",
        "select id from p union select id from p",
        "select schema_name from information_schema.schemata",
        "select (select p.id) from p",
        "show tables",
    ] {
        let got = origins(&mut e, &mut s, sql);
        assert!(got.iter().all(Option::is_none), "{sql}: {got:?}");
    }
}

/// Veces que el motor pregunta al vigilante al ejecutar `sql`, preguntando cada
/// `quantum` filas de trabajo.
fn asks(e: &mut Engine<SimDisk>, s: &mut Session, quantum: usize, sql: &str) -> usize {
    e.set_quantum(quantum);
    let mut w = Script::default();
    e.execute_watched(s, sql, &[], &mut w)
        .unwrap_or_else(|x| panic!("{sql}: {x}"));
    e.set_quantum(QUANTUM);
    w.asks
}

/// Cada bucle del ejecutor cuenta su trabajo: ninguno puede dar vueltas sin que se
/// pueda cortar. Las tablas son `five` (5 filas) y `seven` (7).
#[test]
fn every_loop_counts_its_work() {
    let (mut e, mut s) = engine();
    for sql in [
        "create table five (x int primary key, v int)",
        "insert into five values (1, 1), (2, 2), (3, 3), (4, 4), (5, 5)",
        "create table seven (y int primary key, w int)",
        "insert into seven values (1, 1), (2, 2), (3, 3), (4, 4), (5, 5), (6, 6), (7, 7)",
        "set sql_safe_updates = 0",
    ] {
        e.execute(&mut s, sql, &[])
            .unwrap_or_else(|x| panic!("{sql}: {x}"));
    }
    let cases = [
        // Sin tablas: la consulta y su fila.
        ("select 1", 2),
        // Una lectura: ella, cada fila que mira y cada fila que da.
        ("select * from five", 11),
        ("select * from five where v > 3", 8),
        // Un `JOIN` por la clave: por cada fila de la izquierda, una lectura de una
        // fila y su cruce.
        ("select * from five join seven on y = x", 27),
        // Un producto: el lado derecho se lee una vez y se cruza en memoria.
        ("select * from five join seven", 55),
        // Una condición del `ON` con una subconsulta: un filtro sobre el lado derecho.
        (
            "select * from five join seven on y = x and exists (select 1 from five f where f.x = y)",
            48,
        ),
        // Un filtro que no baja a la lectura (lleva una subconsulta): cada fila que
        // filtra, y cada ejecución de la subconsulta.
        (
            "select * from five where exists (select 1 from seven where y = x)",
            31,
        ),
        // Una subconsulta por fila, con su grupo.
        (
            "select (select count(*) from seven where w > v) from five",
            61,
        ),
        // Una operación entre consultas: cada lado, y comparar sus filas.
        ("select x from five intersect select y from seven", 27),
        // Una expresión recursiva: cada vuelta lee la tabla de trabajo y da sus filas.
        (
            "with recursive n (i) as (select 1 union all select i + 1 from n where i < 3) select * from n",
            19,
        ),
        // Una función de ventana: ordenar las filas; y un marco que no empieza al
        // principio se recalcula en cada fila.
        ("select x, row_number() over (order by v) from five", 12),
        (
            "select x, sum(v) over (order by x rows between 1 preceding and current row) from five",
            17,
        ),
        // Un acumulado no se recalcula: no cuesta más que numerar las filas.
        ("select x, sum(v) over (order by x) from five", 12),
        // Las sentencias que escriben: leer las filas y cambiar cada una.
        ("update five set v = v + 1", 10),
        ("update five set v = v + 1 where x = 3", 2),
        ("insert into five values (10, 1), (11, 1), (12, 1)", 3),
        ("insert into five select y + 100, w from seven", 22),
        ("delete from five where x >= 100", 14),
        // Agrupar (8 filas, 5 grupos), filtrar los grupos y dar cada uno.
        (
            "select v, count(*) from five group by v having count(*) > 0",
            24,
        ),
        ("select count(*) from five", 11),
        // Un grupo sin filas también cuenta: la lectura, el grupo y su fila.
        ("select count(*) from five where x > 1000", 3),
        // Por el planificador: la consulta, calcular lo de cada fila y escribirla.
        ("update five join seven on y = x set v = w", 44),
        (
            "delete from five where x in (select y from seven where w > 5)",
            27,
        ),
        (
            "delete five from five join seven on y = x where w > 100",
            10,
        ),
        ("delete from five", 16),
    ];
    let got: Vec<(&str, usize)> = cases
        .iter()
        .map(|(sql, _)| (*sql, asks(&mut e, &mut s, 1, sql)))
        .collect();
    assert_eq!(got, cases);
    // Se pregunta justo al llegar a las filas de trabajo fijadas, y la cuenta vuelve a
    // empezar: 11 de trabajo son una pregunta cada 11, ninguna cada 12 y dos cada 5.
    e.execute(
        &mut s,
        "insert into five values (1, 1), (2, 2), (3, 3), (4, 4), (5, 5)",
        &[],
    )
    .unwrap();
    for (quantum, want) in [(11, 1), (12, 0), (5, 2), (6, 1), (0, 11)] {
        assert_eq!(
            asks(&mut e, &mut s, quantum, "select * from five"),
            want,
            "{quantum}"
        );
    }
    // Un cruce en memoria cuenta todas sus filas de una vez (7 por cada fila de la
    // izquierda) y un grupo, las suyas (35): 86 de trabajo en total.
    for (quantum, want) in [(20, 3), (30, 2), (40, 2), (86, 1), (87, 0)] {
        assert_eq!(
            asks(
                &mut e,
                &mut s,
                quantum,
                "select count(*) from five join seven"
            ),
            want,
            "{quantum}"
        );
    }
}
