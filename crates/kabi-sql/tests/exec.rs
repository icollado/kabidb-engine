//! Ejecución de sentencias: sesiones, DDL y DML de una tabla (hito 6b).

use kabi_catalog::Database;
use kabi_sim::{Rng, SimDisk};
use kabi_sql::{Engine, Failure, Outcome, Session};
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_types::{Date, Decimal, Value};
use std::sync::Arc;

fn cfg() -> BufferConfig {
    BufferConfig {
        base_page_size: 1024,
        classes: 1,
        memory_budget: 1 << 20,
        cooling_percent: 20,
    }
}

fn enc(rng: &mut Rng) -> Encryption {
    Encryption::On {
        master: Arc::new(LocalMasterKey::new("pruebas", [7; 32])),
        entropy: Entropy::seeded(rng.fork()),
    }
}

/// Cierra y vuelve a abrir la base de datos sobre los mismos discos.
fn reopen(e: Engine<SimDisk>) -> Engine<SimDisk> {
    let mut rng = Rng::new(2);
    let (data, dw, wal, control) = e.into_database().into_store().into_disks();
    let store = Store::open(cfg(), data, dw, wal, control, rng.fork(), enc(&mut rng)).unwrap();
    Engine::new(Database::open(store).unwrap())
}

fn engine() -> Engine<SimDisk> {
    let mut rng = Rng::new(1);
    let d = SimDisk::new;
    let store = Store::open(cfg(), vec![d()], d(), d(), d(), rng.fork(), enc(&mut rng)).unwrap();
    let mut e = Engine::new(Database::create(store).unwrap());
    // 2026-12-17 10:20:30.123456 UTC.
    e.set_now(1_797_502_830_123);
    e
}

struct T {
    e: Engine<SimDisk>,
    s: Session,
}

fn int(n: i64) -> Value {
    Value::Int(n)
}

fn s(v: &str) -> Value {
    Value::Bytes(v.as_bytes().to_vec())
}

impl T {
    fn new() -> T {
        let mut e = engine();
        let s = e.session();
        let mut t = T { e, s };
        t.ok("create database app");
        t.ok("use app");
        t
    }

    fn run(&mut self, sql: &str) -> Result<Outcome, Failure> {
        self.e.execute(&mut self.s, sql, &[])
    }

    /// Filas afectadas.
    fn ok(&mut self, sql: &str) -> u64 {
        match self.run(sql) {
            Ok(Outcome::Done { affected }) => affected,
            other => panic!("{sql}: {other:?}"),
        }
    }

    fn rows(&mut self, sql: &str) -> Vec<Vec<Value>> {
        match self.run(sql) {
            Ok(Outcome::Rows { rows, .. }) => rows,
            other => panic!("{sql}: {other:?}"),
        }
    }

    fn names(&mut self, sql: &str) -> Vec<String> {
        match self.run(sql) {
            Ok(Outcome::Rows { columns, .. }) => columns.into_iter().map(|c| c.name).collect(),
            other => panic!("{sql}: {other:?}"),
        }
    }

    /// Código del error.
    fn err(&mut self, sql: &str) -> u16 {
        match self.run(sql) {
            Err(Failure::Error(e)) => e.code,
            other => panic!("{sql}: se esperaba un error, da {other:?}"),
        }
    }

    /// Primera columna de cada fila, como enteros.
    fn ints(&mut self, sql: &str) -> Vec<i64> {
        self.rows(sql)
            .into_iter()
            .map(|r| match &r[0] {
                Value::Int(n) => *n,
                Value::UInt(n) => *n as i64,
                v => panic!("{sql}: {v:?}"),
            })
            .collect()
    }
}

fn people() -> T {
    let mut t = T::new();
    t.ok("create table people (
            id int primary key,
            name varchar(20) not null,
            age int,
            city varchar(20) default 'Bilbao',
            key by_city (city, age),
            unique key by_name (name))");
    assert_eq!(
        t.ok(
            "insert into people values (1, 'Ana', 30, 'Bilbao'), (2, 'Bea', 25, 'Vitoria'),
              (3, 'Carlos', 41, 'Bilbao'), (4, 'Dani', null, default), (5, 'Eva', 25, 'Donostia')"
        ),
        5
    );
    t
}

#[test]
fn select_without_a_table() {
    let mut t = T::new();
    assert_eq!(
        t.rows("select 1 + 1, 'a', null"),
        [[int(2), s("a"), Value::Null]]
    );
    assert_eq!(
        t.names("select 1 + 1, 2 as dos, 'x' y"),
        ["(1 + 1)", "dos", "y"]
    );
    assert!(t.rows("select 1 where 1 = 0").is_empty());
    assert_eq!(
        t.rows("select database(), connection_id()"),
        [[s("app"), int(1)]]
    );
    assert_eq!(t.err("select *"), 1096);
    assert_eq!(t.err("select a"), 1054);
}

#[test]
fn now_is_the_statement_clock() {
    let mut t = T::new();
    let r = t.rows("select now(), now(3), curdate(), unix_timestamp()");
    let Value::DateTime(dt) = &r[0][0] else {
        panic!()
    };
    assert_eq!(
        (dt.date, dt.micros),
        (Date::new(2026, 12, 17).unwrap(), 37_230_000_000)
    );
    let Value::DateTime(dt3) = &r[0][1] else {
        panic!()
    };
    assert_eq!(dt3.micros, 37_230_123_000);
    assert_eq!(r[0][2], Value::Date(Date::new(2026, 12, 17).unwrap()));
    assert_eq!(r[0][3], int(1_797_502_830));
    assert_eq!(t.err("select rand()"), 1235);
    assert_eq!(t.err("select now(7)"), 1426);
}

#[test]
fn select_filters_orders_and_limits() {
    let mut t = people();
    assert_eq!(t.ints("select id from people"), [1, 2, 3, 4, 5]);
    assert_eq!(
        t.ints("select id from people where age > 25 order by age desc"),
        [3, 1]
    );
    assert_eq!(t.ints("select id from people where age is null"), [4]);
    assert_eq!(
        t.ints("select id from people order by age, id desc"),
        [4, 5, 2, 1, 3]
    );
    assert_eq!(
        t.ints("select id from people order by name desc limit 2"),
        [5, 4]
    );
    assert_eq!(
        t.ints("select id from people order by id limit 2 offset 3"),
        [4, 5]
    );
    assert_eq!(
        t.ints("select id from people order by id limit 1, 2"),
        [2, 3]
    );
    assert_eq!(
        t.ints("select id from people where name like '%a' order by 1"),
        [1, 2, 5]
    );
    assert_eq!(
        t.ints("select id * 10 as x from people order by x desc limit 1"),
        [50]
    );
    // En ORDER BY, un alias gana a la columna del mismo nombre.
    assert_eq!(
        t.ints("select age as id, id as n from people where age is not null order by id, n"),
        [25, 25, 30, 41]
    );
    assert_eq!(
        t.rows("select p.name, p.age from app.people p where p.id = 2"),
        [[s("Bea"), int(25)]]
    );
    assert_eq!(
        t.names("select *, people.*, id + 1 from people limit 0"),
        [
            "id",
            "name",
            "age",
            "city",
            "id",
            "name",
            "age",
            "city",
            "(`id` + 1)"
        ]
    );
    // La colación de la columna decide: sin acentos ni mayúsculas.
    assert_eq!(t.ints("select id from people where name = 'ANA'"), [1]);
    assert_eq!(
        t.ints("select id from people where city = 'bilbao' order by id"),
        [1, 3, 4]
    );
}

#[test]
fn name_errors() {
    let mut t = people();
    assert_eq!(t.err("select nope from people"), 1054);
    assert_eq!(t.err("select x.id from people"), 1054);
    assert_eq!(t.err("select people.id from people p"), 1054);
    assert_eq!(t.err("select other.people.id from people"), 1054);
    assert_eq!(t.err("select x.* from people"), 1051);
    assert_eq!(t.err("select id from nope"), 1146);
    assert_eq!(t.err("select id from nope.people"), 1049);
    assert_eq!(t.err("select id from people order by 9"), 1054);
    assert_eq!(t.err("select id from people limit ?"), 1210);
    let mut fresh = engine();
    let mut s2 = fresh.session();
    let e = fresh.execute(&mut s2, "select 1 from t", &[]).unwrap_err();
    assert!(matches!(e, Failure::Error(e) if e.code == 1046));
}

/// El acceso por índice da lo mismo que el recorrido: el `WHERE` se vuelve a evaluar.
#[test]
fn index_access_agrees_with_the_filter() {
    let mut t = people();
    let cases = [
        ("id = 3", vec![3]),
        ("3 = id", vec![3]),
        ("id > 3", vec![4, 5]),
        ("id >= 3 and id < 5", vec![3, 4]),
        ("id between 2 and 3", vec![2, 3]),
        ("id = 3 and name = 'x'", vec![]),
        ("id = '3'", vec![3]),
        ("id = 3.0", vec![3]),
        ("id = 2.5", vec![]),
        ("id = 99999999999", vec![]),
        ("id < 2.5", vec![1, 2]),
        ("city = 'Bilbao'", vec![1, 3, 4]),
        ("city = 'Bilbao' and age > 30", vec![3]),
        ("city = 'Bilbao' and age = 30", vec![1]),
        ("age = 25", vec![2, 5]),
        ("name = 'Eva'", vec![5]),
        ("name = 'eva' collate utf8mb4_0900_bin", vec![]),
        ("name > 'C'", vec![3, 4, 5]),
        ("id = 1 or id = 2", vec![1, 2]),
        ("not id = 1 and id < 3", vec![2]),
        ("id = null", vec![]),
        ("id <=> 2", vec![2]),
        ("id not between 2 and 4", vec![1, 5]),
        ("not (id between 2 and 4)", vec![1, 5]),
        ("id < 4 and id > 1", vec![2, 3]),
        ("4 > id and 1 < id", vec![2, 3]),
    ];
    for (w, want) in cases {
        assert_eq!(
            t.ints(&format!("select id from people where {w} order by id")),
            want,
            "{w}"
        );
    }
}

#[test]
fn insert_forms() {
    let mut t = people();
    assert_eq!(t.ok("insert into people (id, name) values (6, 'Fer')"), 1);
    assert_eq!(
        t.rows("select age, city from people where id = 6"),
        [[Value::Null, s("Bilbao")]]
    );
    assert_eq!(
        t.ok("insert into people set id = 7, name = 'Gus', city = null"),
        1
    );
    assert_eq!(
        t.rows("select city from people where id = 7"),
        [[Value::Null]]
    );
    // Conversión al tipo de la columna.
    assert_eq!(t.ok("insert into people values ('8', 800, 25.4, 5)"), 1);
    assert_eq!(
        t.rows("select id, name, age, city from people where id = 8"),
        [[int(8), s("800"), int(25), s("5")]]
    );
    assert_eq!(t.err("insert into people (id) values (9)"), 1364);
    assert_eq!(t.err("insert into people values (9, 'x')"), 1136);
    assert_eq!(t.err("insert into people (id, id) values (9, 9)"), 1110);
    assert_eq!(t.err("insert into people (id, nope) values (9, 9)"), 1054);
    assert_eq!(
        t.err("insert into people (id, name) values (9, null)"),
        1048
    );
    assert_eq!(t.err("insert into people (id, name) values (1, 'x')"), 1062);
    assert_eq!(
        t.err("insert into people (id, name) values (9, 'ana')"),
        1062
    );
    assert_eq!(
        t.err("insert into people (id, name) values ('x', 'y')"),
        1366
    );
    assert_eq!(
        t.err("insert into people (id, name) values (99999999999, 'y')"),
        1264
    );
    assert_eq!(
        t.err("insert into people (id, name) values (9, 'abcdefghijklmnopqrstuvwxyz')"),
        1406
    );
    assert_eq!(t.err("insert into people (id, name) values (9, id)"), 1054);
}

/// Una sentencia que falla a medias no deja nada.
#[test]
fn statements_are_atomic() {
    let mut t = people();
    assert_eq!(
        t.err("insert into people (id, name) values (10, 'J'), (11, 'K'), (1, 'L')"),
        1062
    );
    assert_eq!(
        t.ints("select id from people where id >= 10"),
        Vec::<i64>::new()
    );
    assert_eq!(t.err("update people set id = id + 1"), 1062);
    assert_eq!(t.ints("select id from people"), [1, 2, 3, 4, 5]);
    // Dentro de una transacción solo se deshace la sentencia.
    t.ok("begin");
    t.ok("insert into people (id, name) values (10, 'J')");
    assert_eq!(
        t.err("insert into people (id, name) values (11, 'K'), (10, 'L')"),
        1062
    );
    t.ok("commit");
    assert_eq!(t.ints("select id from people where id >= 10"), [10]);
}

#[test]
fn insert_ignore_replace_and_on_duplicate() {
    let mut t = people();
    assert_eq!(
        t.ok("insert ignore into people (id, name) values (1, 'X'), (6, 'Fer'), (7, 'ana')"),
        1
    );
    assert_eq!(t.s.warnings().len(), 2);
    assert_eq!(t.s.warnings()[0].code, 1062);
    assert_eq!(t.ints("select id from people where id > 5"), [6]);
    // REPLACE borra las filas que chocan: aquí una por la primaria y otra por el nombre.
    assert_eq!(t.ok("replace into people (id, name) values (1, 'Bea')"), 3);
    assert_eq!(
        t.rows("select id, name, age from people where id < 3"),
        [[int(1), s("Bea"), Value::Null]]
    );
    assert_eq!(t.ok("replace into people (id, name) values (20, 'Zoe')"), 1);
    // ON DUPLICATE KEY UPDATE: 2 si cambia, 0 si no, 1 si inserta.
    assert_eq!(
        t.ok("insert into people (id, name) values (3, 'x') on duplicate key update age = age + 1"),
        2
    );
    assert_eq!(
        t.rows("select name, age from people where id = 3"),
        [[s("Carlos"), int(42)]]
    );
    assert_eq!(
        t.ok("insert into people (id, name) values (3, 'x') on duplicate key update age = 42"),
        0
    );
    assert_eq!(
        t.ok("insert into people (id, name) values (30, 'Yago') on duplicate key update age = 1"),
        1
    );
    assert_eq!(t.ok("insert into people (id, name) values (31, 'yago') on duplicate key update age = 9, city = default"), 2);
    assert_eq!(
        t.rows("select id, age, city from people where name = 'Yago'"),
        [[int(30), int(9), s("Bilbao")]]
    );
}

#[test]
fn insert_select() {
    let mut t = people();
    t.ok("create table names (n varchar(30) primary key, a bigint)");
    assert_eq!(
        t.ok("insert into names select name, age from people where age is not null"),
        4
    );
    assert_eq!(
        t.ok("insert into names (a, n) select id, city from people where id = 5"),
        1
    );
    assert_eq!(
        t.rows("select n, a from names order by a desc limit 2"),
        [[s("Carlos"), int(41)], [s("Ana"), int(30)]]
    );
    assert_eq!(t.err("insert into names select name from people"), 1136);
    // Sobre sí misma: lee todo antes de escribir.
    assert_eq!(
        t.ok("insert into people (id, name) select id + 100, concat(name, '2') from people"),
        5
    );
}

#[test]
fn update_forms() {
    let mut t = people();
    assert_eq!(
        t.ok("update people set age = age + 1 where city = 'Bilbao'"),
        2
    );
    assert_eq!(
        t.ints("select age from people where id in (1, 3) order by id"),
        [31, 42]
    );
    // Cuenta las filas que cambian de verdad.
    assert_eq!(
        t.ok("update people set city = 'Bilbao' where id in (1, 2)"),
        1
    );
    // Cada asignación ve las anteriores.
    assert_eq!(
        t.ok("update people set age = 1, city = age where id = 5"),
        1
    );
    assert_eq!(
        t.rows("select age, city from people where id = 5"),
        [[int(1), s("1")]]
    );
    assert_eq!(
        t.ok("update people p set p.city = default, age = null where p.id = 5"),
        1
    );
    assert_eq!(
        t.rows("select age, city from people where id = 5"),
        [[Value::Null, s("Bilbao")]]
    );
    // Cambiar la clave primaria.
    assert_eq!(t.ok("update people set id = id + 10 where id >= 4"), 2);
    assert_eq!(t.ints("select id from people"), [1, 2, 3, 14, 15]);
    assert_eq!(
        t.ok("update people set age = 0 order by id desc limit 2"),
        2
    );
    assert_eq!(
        t.ints("select id from people where age = 0 order by id"),
        [14, 15]
    );
    assert_eq!(t.ok("update people set age = 5 where id = 99"), 0);
    assert_eq!(t.err("update people set nope = 1"), 1054);
    assert_eq!(t.err("update people set name = null where id = 1"), 1048);
    assert_eq!(t.err("update people set age = 'x' where id = 1"), 1366);
    assert_eq!(t.err("update people set name = 'Bea' where id = 1"), 1062);
    // En modo estricto, una conversión dudosa en el WHERE de un UPDATE es un error.
    assert_eq!(t.err("update people set age = 1 where name = 5"), 1292);
}

#[test]
fn delete_forms() {
    let mut t = people();
    assert_eq!(t.ok("delete from people where age = 25"), 2);
    assert_eq!(t.ints("select id from people"), [1, 3, 4]);
    assert_eq!(t.ok("delete from people order by id desc limit 1"), 1);
    assert_eq!(t.ok("delete from people p where p.id = 99"), 0);
    assert_eq!(t.ok("delete from people"), 2);
    assert!(t.rows("select * from people").is_empty());
}

#[test]
fn transactions_and_savepoints() {
    let mut t = people();
    t.ok("begin");
    t.ok("delete from people where id = 1");
    t.ok("savepoint a");
    t.ok("delete from people where id = 2");
    t.ok("rollback to a");
    assert_eq!(t.ints("select id from people"), [2, 3, 4, 5]);
    t.ok("rollback");
    assert_eq!(t.ints("select id from people").len(), 5);
    assert_eq!(t.err("rollback to a"), 1305);
    // autocommit = 0 abre la transacción con la primera sentencia.
    t.ok("set autocommit = 0");
    assert_eq!(t.rows("select @@autocommit"), [[int(0)]]);
    t.ok("rollback");
    t.ok("delete from people where id = 1");
    assert!(t.s.txn().is_some());
    t.ok("rollback");
    assert_eq!(t.ints("select id from people").len(), 5);
    t.ok("delete from people where id = 1");
    // Encender autocommit confirma.
    t.ok("set autocommit = 1");
    assert!(t.s.txn().is_none());
    assert_eq!(t.ints("select id from people").len(), 4);
    assert_eq!(t.rows("select @@autocommit"), [[int(1)]]);
}

/// El DDL es transaccional: no confirma la transacción y se deshace con ella.
#[test]
fn ddl_is_transactional() {
    let mut t = people();
    t.ok("begin");
    t.ok("delete from people where id = 1");
    t.ok("create table extra (a int primary key)");
    t.ok("insert into extra values (1)");
    t.ok("alter table people add column note varchar(10)");
    t.ok("rollback");
    assert_eq!(t.err("select * from extra"), 1146);
    assert_eq!(t.ints("select id from people").len(), 5);
    assert_eq!(t.err("select note from people"), 1054);
}

#[test]
fn two_sessions_see_snapshots_and_wait_for_locks() {
    let mut t = people();
    let mut b = t.e.session();
    t.e.execute(&mut b, "use app", &[]).unwrap();
    t.ok("begin");
    t.ok("update people set age = 99 where id = 1");
    // La otra sesión no ve lo no confirmado...
    let r =
        t.e.execute(&mut b, "select age from people where id = 1", &[])
            .unwrap();
    assert_eq!(
        r,
        Outcome::Rows {
            columns: match &r {
                Outcome::Rows { columns, .. } => columns.clone(),
                _ => vec![],
            },
            rows: vec![vec![int(30)]]
        }
    );
    // ...y si quiere escribir la misma fila, espera.
    let w =
        t.e.execute(&mut b, "update people set age = 1 where id = 1", &[])
            .unwrap_err();
    assert!(
        matches!(w, Failure::Wait(h) if Some(h) == t.s.txn()),
        "{w:?}"
    );
    assert!(b.txn().is_none());
    t.ok("commit");
    assert!(matches!(
        t.e.execute(&mut b, "update people set age = 1 where id = 1", &[]),
        Ok(Outcome::Done { affected: 1 })
    ));
    assert_eq!(t.ints("select age from people where id = 1"), [1]);
}

/// Un UPDATE mira la última versión de cada fila con ella bloqueada.
#[test]
fn update_rechecks_the_latest_row() {
    let mut t = people();
    let mut b = t.e.session();
    t.e.execute(&mut b, "use app", &[]).unwrap();
    t.e.execute(&mut b, "begin", &[]).unwrap();
    t.e.execute(&mut b, "select 1 from people", &[]).unwrap();
    t.ok("update people set age = 50 where id = 2");
    // La instantánea de b ve age = 25, pero la fila confirmada ya no cumple.
    let r =
        t.e.execute(&mut b, "update people set city = 'X' where age = 25", &[])
            .unwrap();
    assert_eq!(r, Outcome::Done { affected: 1 });
    t.e.execute(&mut b, "commit", &[]).unwrap();
    assert_eq!(t.ints("select id from people where city = 'X'"), [5]);
}

#[test]
fn select_for_update_locks() {
    let mut t = people();
    let mut b = t.e.session();
    t.e.execute(&mut b, "use app", &[]).unwrap();
    t.ok("begin");
    assert_eq!(
        t.ints("select id from people where city = 'Bilbao' order by id for update"),
        [1, 3, 4]
    );
    let w =
        t.e.execute(&mut b, "delete from people where id = 3", &[])
            .unwrap_err();
    assert!(matches!(w, Failure::Wait(_)));
    assert!(matches!(
        t.e.execute(&mut b, "delete from people where id = 2", &[]),
        Ok(Outcome::Done { affected: 1 })
    ));
    assert_eq!(t.err("select id from people for update nowait"), 1235);
}

#[test]
fn parameters_and_user_variables() {
    let mut t = people();
    let r =
        t.e.execute(
            &mut t.s,
            "select id from people where age = ? and city = ? limit ?",
            &[int(25), s("Vitoria"), int(5)],
        )
        .unwrap();
    assert!(matches!(r, Outcome::Rows { rows, .. } if rows == [[int(2)]]));
    let e = t.e.execute(&mut t.s, "select ?", &[]).unwrap_err();
    assert!(matches!(e, Failure::Error(e) if e.code == 1210));
    t.e.execute(
        &mut t.s,
        "insert into people (id, name, age) values (?, ?, ?)",
        &[int(-6), s("Neg"), Value::Null],
    )
    .unwrap();
    assert_eq!(t.ints("select id from people where id < 0"), [-6]);
    t.ok("set @a = 25, @B := 'Bil' ");
    assert_eq!(
        t.ints("select id from people where age = @a order by id"),
        [2, 5]
    );
    assert_eq!(
        t.rows("select @B, @b, @nope"),
        [[s("Bil"), s("Bil"), Value::Null]]
    );
    assert_eq!(t.err("select @@nope"), 1193);
}

#[test]
fn create_table_details() {
    let mut t = T::new();
    t.ok("create table t (
            a int not null,
            b decimal(6,2) default 1.5,
            c varchar(5) collate utf8mb4_0900_bin unique,
            d date default '2024-02-29',
            e int check (e > 0),
            primary key (a),
            key (b), key (b, a))");
    t.ok("insert into t (a, c, e) values (1, 'x', 5)");
    assert_eq!(
        t.rows("select b, d from t"),
        [[
            Value::Decimal(Decimal::parse("1.50").unwrap()),
            Value::Date(Date::new(2024, 2, 29).unwrap())
        ]]
    );
    assert_eq!(t.err("insert into t (a, c, e) values (2, 'X', 0)"), 3819);
    assert_eq!(t.ok("insert into t (a, c, e) values (2, 'X', 1)"), 1);
    assert_eq!(t.err("insert into t (a, c) values (3, 'x')"), 1062);
    // Los índices sin nombre toman el de su primera columna.
    t.ok("drop index b on t");
    t.ok("drop index b_2 on t");
    assert_eq!(t.err("drop index b_3 on t"), 1091);
    assert_eq!(t.ok("create table if not exists t (z int)"), 0);
    assert_eq!(t.s.warnings()[0].code, 1050);
    assert_eq!(t.err("create table t (z int)"), 1050);
    assert_eq!(
        t.err("create table u (a int primary key, b int primary key)"),
        1068
    );
    assert_eq!(t.err("create table u (a int default 'x')"), 1067);
    assert_eq!(t.err("create table u (a int not null default null)"), 1067);
    assert_eq!(t.err("create table u (a tinyint default 300)"), 1067);
    assert_eq!(t.err("create table u (a int default (rand()))"), 1235);
    assert_eq!(t.err("create table u (a int, b int default (a + 1))"), 1067);
    assert_eq!(t.err("create table u (a int default (now()))"), 1067);
    assert_eq!(t.err("create table u (a int, a int)"), 1060);
    // Las columnas de la clave primaria son NOT NULL aunque no se diga.
    t.ok("create table u (a int, b int, primary key (a))");
    assert_eq!(t.err("insert into u values (null, 1)"), 1048);
}

#[test]
fn foreign_keys_through_sql() {
    let mut t = T::new();
    t.ok("create table parent (id int primary key, v int)");
    // Un REFERENCES de columna crea la clave (MySQL lo ignoraría).
    t.ok("create table child (id int primary key, p int references parent (id) on delete cascade)");
    t.ok("insert into parent values (1, 1), (2, 2)");
    assert_eq!(t.err("insert into child values (1, 9)"), 1452);
    t.ok("insert into child values (1, 1), (2, 1), (3, 2), (4, null)");
    assert_eq!(t.err("update parent set id = 5 where id = 2"), 1451);
    assert_eq!(t.ok("delete from parent where id = 1"), 1);
    assert_eq!(t.ints("select id from child"), [3, 4]);
    assert_eq!(t.err("drop table parent"), 3730);
    t.ok("alter table child drop foreign key child_ibfk_1");
    t.ok("insert into child values (9, 99)");
    assert_eq!(
        t.err("alter table child add constraint f foreign key (p) references parent (id)"),
        1452
    );
    t.ok("alter table child add constraint f foreign key (p) references parent (id) not valid");
    assert_eq!(t.err("alter table child validate constraint f"), 1452);
    t.ok("delete from child where id = 9");
    t.ok("alter table child validate constraint f");
    t.ok("alter table child alter constraint f not enforced");
    t.ok("insert into child values (9, 99)");
    assert_eq!(t.err("alter table child drop constraint nope"), 3940);
    t.ok("alter table child drop constraint f");
}

#[test]
fn alter_drop_and_flashback() {
    let mut t = people();
    t.ok("alter table people add column note varchar(10) default 'n', add index by_age (age)");
    assert_eq!(t.rows("select note from people where id = 1"), [[s("n")]]);
    t.ok("alter table people add constraint adult check (age >= 18) not valid");
    assert_eq!(
        t.err("insert into people (id, name, age) values (9, 'Niño', 5)"),
        3819
    );
    t.ok("alter table people alter check adult not enforced, drop column note, drop index by_age");
    t.ok("insert into people (id, name, age) values (9, 'Niño', 5)");
    assert_eq!(t.err("alter table people alter check adult enforced"), 3819);
    t.ok("alter table people drop check adult");
    t.ok("create index i on people (age desc)");
    assert_eq!(t.err("create index i on people (age)"), 1061);
    t.ok("drop table people");
    assert_eq!(t.err("select 1 from people"), 1146);
    t.ok("flashback table people to before drop");
    assert_eq!(t.ints("select id from people").len(), 6);
    t.ok("drop table people");
    t.ok("undrop table people");
    assert_eq!(t.ok("drop table if exists people, nope"), 0);
    assert_eq!(t.s.warnings().len(), 1);
    assert_eq!(t.err("drop table nope"), 1146);
    assert_eq!(t.err("alter table people rename to q"), 1235);
}

#[test]
fn schemas() {
    let mut t = T::new();
    assert_eq!(t.err("create database app"), 1007);
    assert_eq!(t.ok("create database if not exists app"), 0);
    assert_eq!(t.err("use nope"), 1049);
    t.ok("create schema other");
    t.ok("create table other.t (a int primary key)");
    t.ok("insert into other.t values (1)");
    assert_eq!(t.ints("select a from other.t"), [1]);
    t.ok("use OTHER");
    assert_eq!(t.s.schema(), Some("other"));
    assert_eq!(t.ints("select t.a from t"), [1]);
    t.ok("drop database other");
    assert_eq!(t.s.schema(), None);
    assert_eq!(t.err("select 1 from t"), 1046);
    assert_eq!(t.err("drop database other"), 1049);
    assert_eq!(t.ok("drop database if exists other"), 0);
    assert_eq!(t.err("create database x collate utf8mb4_0900_bin"), 1235);
}

#[test]
fn pending_execution_is_refused() {
    let mut t = people();
    for sql in [
        "select 1 from people having 1 = 1",
        "select p.id from people p join people q on q.id = p.id for update",
        "select count(*) from people for update",
        "set global max_connections = 5",
        "set sql_mode = ''",
        "set names utf8mb4 collate utf8mb4_0900_bin",
        "start transaction read only",
        "export schema app target 'mysql' to datasource d",
        "update people set age = 1 where id in (select 1)",
        "delete from people where exists (select 1)",
    ] {
        assert_eq!(t.err(sql), 1235, "{sql}");
    }
}

#[test]
fn auto_increment() {
    let mut t = T::new();
    t.ok("create table t (id int auto_increment primary key, v varchar(5))");
    assert_eq!(t.ok("insert into t (v) values ('a'), ('b')"), 2);
    assert_eq!(t.s.last_insert_id(), 1);
    // NULL y 0 también piden el siguiente; DEFAULT, igual.
    t.ok("insert into t values (null, 'c'), (0, 'd'), (default, 'e')");
    assert_eq!(t.ints("select id from t"), [1, 2, 3, 4, 5]);
    assert_eq!(t.rows("select last_insert_id()"), [[int(3)]]);
    // Un valor a mano adelanta el contador.
    t.ok("insert into t values (10, 'x')");
    assert_eq!(t.s.last_insert_id(), 3);
    t.ok("insert into t (v) values ('y')");
    assert_eq!(t.ints("select id from t where id > 5"), [10, 11]);
    // Uno menor no lo atrasa.
    t.ok("insert into t values (7, 'z')");
    t.ok("insert into t (v) values ('w')");
    assert_eq!(t.ints("select id from t where id > 5"), [7, 10, 11, 12]);
}

/// Como en InnoDB, un valor consumido no vuelve aunque la transacción se deshaga.
#[test]
fn auto_increment_is_not_transactional() {
    let mut t = T::new();
    t.ok("create table t (id bigint unsigned auto_increment, v int, key (id))");
    t.ok("begin");
    t.ok("insert into t (v) values (1), (2)");
    t.ok("rollback");
    t.ok("insert into t (v) values (3)");
    assert_eq!(t.ints("select id from t"), [3]);
    // Una sentencia que falla también consume.
    t.ok("create unique index u on t (v)");
    assert_eq!(t.err("insert into t (v) values (9), (3)"), 1062);
    t.ok("insert into t (v) values (4)");
    assert_eq!(t.ints("select id from t order by id"), [3, 6]);
    // Un UPDATE a un valor mayor adelanta el contador.
    t.ok("update t set id = 50 where v = 4");
    t.ok("insert into t (v) values (5)");
    assert_eq!(t.ints("select id from t where v = 5"), [51]);
}

/// Tras reabrir, el contador sigue después de lo reservado: nunca repite.
#[test]
fn auto_increment_survives_reopen() {
    let mut t = T::new();
    t.ok("create table t (id int auto_increment primary key, v int) auto_increment = 100");
    t.ok("insert into t (v) values (1), (2)");
    t.ok("delete from t where id = 101");
    let mut e = reopen(t.e);
    let mut s = e.session();
    e.execute(&mut s, "use app", &[]).unwrap();
    e.execute(&mut s, "insert into t (v) values (3)", &[])
        .unwrap();
    let Ok(Outcome::Rows { rows, .. }) = e.execute(&mut s, "select id from t order by id", &[])
    else {
        panic!()
    };
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0], [int(100)]);
    let Value::Int(n) = rows[1][0] else { panic!() };
    // Se salta lo que quedaba reservado, pero sin repetir el 101 borrado.
    assert!(
        n > 101 && n <= 101 + kabi_catalog::AUTO_CHUNK as i64 + 1,
        "{n}"
    );
    let txn = e.database().begin().unwrap();
    e.database().verify(txn).unwrap();
}

#[test]
fn auto_increment_rules() {
    let mut t = T::new();
    assert_eq!(t.err("create table t (id int auto_increment)"), 1075);
    assert_eq!(
        t.err("create table t (a int, id int auto_increment, primary key (a, id))"),
        1075
    );
    assert_eq!(
        t.err("create table t (a int auto_increment primary key, b int auto_increment, key (b))"),
        1075
    );
    assert_eq!(
        t.err("create table t (id varchar(5) auto_increment primary key)"),
        1063
    );
    assert_eq!(
        t.err("create table t (id int auto_increment default 5 primary key)"),
        1063
    );
    t.ok("create table t (a int primary key, id tinyint auto_increment, key k (id, a))");
    assert_eq!(t.err("alter table t drop index k"), 1075);
    assert_eq!(t.err("alter table t add column z int auto_increment"), 1075);
    // Es NOT NULL aunque no se diga.
    t.ok("insert into t values (9, 5)");
    assert_eq!(t.err("update t set id = null where a = 9"), 1048);
    t.ok("delete from t");
    // El contador no pasa del máximo de la columna.
    t.ok("insert into t values (1, 126)");
    t.ok("insert into t (a) values (2)");
    assert_eq!(t.err("insert into t (a) values (3)"), 1467);
    assert_eq!(t.ints("select id from t order by a"), [126, 127]);
    // SERIAL es BIGINT UNSIGNED NOT NULL AUTO_INCREMENT UNIQUE.
    t.ok("create table s (id serial, v int)");
    t.ok("insert into s (v) values (1), (2)");
    assert_eq!(t.ints("select id from s"), [1, 2]);
}

/// `DEFAULT CURRENT_TIMESTAMP` y otros `DEFAULT (expr)` se evalúan en cada sentencia.
#[test]
fn expression_defaults() {
    let micros = |v: &Value| match v {
        Value::DateTime(dt) => dt.micros,
        v => panic!("{v:?}"),
    };
    let mut t = T::new();
    t.ok("create table e (
            id int primary key,
            created datetime(3) not null default current_timestamp(3),
            day date default (curdate()),
            n int default (1 + 2))");
    t.ok("insert into e (id) values (1)");
    t.e.set_now(1_797_502_830_123 + 5_000);
    t.ok("insert into e (id, created) values (2, default)");
    let r = t.rows("select created, day, n from e order by id");
    assert_eq!(micros(&r[0][0]), 37_230_123_000);
    assert_eq!(micros(&r[1][0]), 37_235_123_000);
    assert_eq!(r[0][1], Value::Date(Date::new(2026, 12, 17).unwrap()));
    assert_eq!(r[0][2], int(3));
    // UPDATE ... = DEFAULT usa el reloj de su sentencia.
    t.e.set_now(1_797_502_830_123 + 9_000);
    assert_eq!(t.ok("update e set created = default where id = 1"), 1);
    assert_eq!(
        micros(&t.rows("select created from e where id = 1")[0][0]),
        37_239_123_000
    );
    // En un ADD COLUMN, las filas que ya existen toman el valor de ese momento.
    t.ok("alter table e add column added datetime not null default now()");
    t.e.set_now(1_797_502_830_123 + 60_000);
    t.ok("insert into e (id) values (3)");
    let added: Vec<u64> = t
        .rows("select added from e order by id")
        .iter()
        .map(|r| micros(&r[0]))
        .collect();
    assert_eq!(added, [37_239_000_000, 37_239_000_000, 37_290_000_000]);
    // La expresión se guarda en el catálogo.
    let mut e = reopen(t.e);
    e.set_now(1_797_502_830_123 + 120_000);
    let mut s2 = e.session();
    e.execute(&mut s2, "use app", &[]).unwrap();
    e.execute(&mut s2, "insert into e (id) values (4)", &[])
        .unwrap();
    let Ok(Outcome::Rows { rows, .. }) =
        e.execute(&mut s2, "select created, n from e where id = 4", &[])
    else {
        panic!()
    };
    assert_eq!(
        (micros(&rows[0][0]), &rows[0][1]),
        (37_350_123_000, &int(3))
    );
    let txn = e.database().begin().unwrap();
    e.database().verify(txn).unwrap();
}

/// Como MySQL: BEGIN confirma la transacción que hubiera.
#[test]
fn begin_commits_the_open_transaction() {
    let mut t = people();
    t.ok("begin");
    t.ok("delete from people where id = 1");
    t.ok("begin");
    t.ok("delete from people where id = 2");
    t.ok("rollback");
    assert_eq!(t.ints("select id from people"), [2, 3, 4, 5]);
}

/// DELETE y SELECT ... FOR UPDATE miran la última versión de cada fila ya bloqueada.
#[test]
fn delete_and_locking_reads_recheck_the_latest_row() {
    let mut t = people();
    let mut b = t.e.session();
    for sql in ["use app", "begin", "select 1 from people"] {
        t.e.execute(&mut b, sql, &[]).unwrap();
    }
    t.ok("update people set age = 50 where id = 2");
    t.ok("update people set age = 60 where id = 5");
    // La instantánea de b ve age = 25 en las dos, pero ya no lo cumplen.
    let r =
        t.e.execute(
            &mut b,
            "select id from people where age = 25 for update",
            &[],
        )
        .unwrap();
    assert!(matches!(r, Outcome::Rows { rows, .. } if rows.is_empty()));
    let r =
        t.e.execute(&mut b, "delete from people where age = 25", &[])
            .unwrap();
    assert_eq!(r, Outcome::Done { affected: 0 });
    t.e.execute(&mut b, "commit", &[]).unwrap();
    assert_eq!(t.ints("select id from people").len(), 5);
}

#[test]
fn timestamp_columns() {
    let mut t = T::new();
    t.ok("create table ev (id int primary key, ts timestamp(3) default current_timestamp(3), d date)");
    t.ok("insert into ev (id, d) values (1, '2026-01-02 10:20:30')");
    t.ok("insert into ev values (2, '2026-01-02 03:04:05.678', now())");
    let r = t.rows("select ts, d from ev order by id");
    let Value::DateTime(a) = &r[0][0] else {
        panic!("{r:?}")
    };
    assert_eq!(
        (a.date, a.micros),
        (Date::new(2026, 12, 17).unwrap(), 37_230_123_000)
    );
    assert_eq!(r[0][1], Value::Date(Date::new(2026, 1, 2).unwrap()));
    let Value::DateTime(b) = &r[1][0] else {
        panic!("{r:?}")
    };
    assert_eq!(
        (b.date, b.micros),
        (Date::new(2026, 1, 2).unwrap(), 11_045_678_000)
    );
    assert_eq!(r[1][1], Value::Date(Date::new(2026, 12, 17).unwrap()));
    assert_eq!(
        t.ints("select id from ev where ts > '2026-06-01' order by ts"),
        [1]
    );
    assert_eq!(t.err("insert into ev values (3, 'ayer', null)"), 1292);
}

/// Decimales: el índice se usa con la constante redondeada y el filtro decide.
#[test]
fn decimal_keys() {
    let mut t = T::new();
    t.ok("create table m (d decimal(6,2) primary key, n int)");
    t.ok("insert into m values (1.00, 1), (1.01, 2), (2.50, 3), (-0.25, 4)");
    for (w, want) in [
        ("d = 1", vec![1]),
        ("d = 1.005", vec![]),
        ("d < 1.005", vec![4, 1]),
        ("d <= 1.004", vec![4, 1]),
        ("d > 1.004", vec![2, 3]),
        ("d >= 1.006", vec![2, 3]),
        ("d between -1 and 1.009", vec![4, 1]),
        ("d = '2.5'", vec![3]),
    ] {
        assert_eq!(
            t.ints(&format!("select n from m where {w} order by d")),
            want,
            "{w}"
        );
    }
}

/// El texto se ordena con su colación, no por bytes: sin mayúsculas ni acentos.
#[test]
fn text_orders_by_its_collation() {
    let mut t = people();
    t.ok("insert into people (id, name) values (6, 'bruno'), (7, 'Ángel')");
    assert_eq!(
        t.ints("select id from people order by name limit 4"),
        [1, 7, 2, 6]
    );
    assert_eq!(
        t.ints("select id from people order by name desc limit 2"),
        [5, 4]
    );
}

#[test]
fn primary_key_columns_reject_a_null_default() {
    let mut t = T::new();
    assert_eq!(
        t.err("create table u2 (a int default null, primary key (a))"),
        1067
    );
}

/// Un valor escrito a mano por encima de lo reservado se guarda: tras reabrir, el
/// contador sigue después de él.
#[test]
fn auto_increment_remembers_manual_values_across_reopen() {
    let mut t = T::new();
    t.ok("create table t (id int auto_increment primary key, v int)");
    t.ok("insert into t values (5000, 1)");
    let mut e = reopen(t.e);
    let mut s = e.session();
    e.execute(&mut s, "use app", &[]).unwrap();
    e.execute(&mut s, "insert into t (v) values (2)", &[])
        .unwrap();
    assert_eq!(s.last_insert_id(), 5001);
}
