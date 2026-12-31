//! Variables de sesión, `SHOW`, `information_schema`, sentencias preparadas,
//! `foreign_key_checks`, papelera y exportación (hito 6e).

use kabi_catalog::Database;
use kabi_sim::{Rng, SimDisk};
use kabi_sql::{Engine, Failure, Outcome, Session};
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_types::Value;
use std::sync::Arc;

struct T {
    e: Engine<SimDisk>,
    s: Session,
}

fn text(v: &Value) -> String {
    match v {
        Value::Null => "NULL".to_string(),
        Value::Int(n) => n.to_string(),
        Value::UInt(n) => n.to_string(),
        Value::Double(x) => format!("{x}"),
        Value::Decimal(d) => d.to_string(),
        Value::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        v => format!("{v:?}"),
    }
}

impl T {
    fn new() -> T {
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
        let s = e.session();
        let mut t = T { e, s };
        for sql in ["create database app", "use app"] {
            t.run(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        }
        t
    }

    fn run(&mut self, sql: &str) -> Result<Outcome, Failure> {
        self.e.execute(&mut self.s, sql, &[])
    }

    /// Filas, con las columnas separadas por `|`.
    fn rows(&mut self, sql: &str) -> Vec<String> {
        match self.run(sql) {
            Ok(Outcome::Rows { rows, .. }) => rows
                .iter()
                .map(|r| r.iter().map(text).collect::<Vec<_>>().join("|"))
                .collect(),
            other => panic!("{sql}: {other:?}"),
        }
    }

    fn ok(&mut self, sql: &str) {
        self.run(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    fn code(&mut self, sql: &str) -> u16 {
        match self.run(sql) {
            Err(Failure::Error(e)) => e.code,
            other => panic!("{sql}: se esperaba un error, da {other:?}"),
        }
    }
}

impl T {
    /// Tablas madre e hija con una clave foránea, un CHECK y varios índices.
    fn family() -> T {
        let mut t = T::new();
        for sql in [
            "create table parent (id int primary key, name varchar(20) not null default 'x',
               unique key by_name (name))",
            "create table child (id int auto_increment primary key, p int, amount decimal(8,2),
               born datetime(3) default current_timestamp(3), note text,
               key by_p (p, amount desc),
               constraint fk_p foreign key (p) references parent (id) on delete cascade,
               constraint positive check (amount > 0))",
            "insert into parent values (1, 'a'), (2, 'b')",
            "insert into child (p, amount) values (1, 5.5), (1, 7), (2, 1)",
        ] {
            t.ok(sql);
        }
        t
    }

    fn warnings(&self) -> Vec<(u16, String)> {
        self.s
            .warnings()
            .iter()
            .map(|w| (w.code, w.message.clone()))
            .collect()
    }
}

const NONE: [&str; 0] = [];

#[test]
fn system_variables() {
    let mut t = T::new();
    assert_eq!(
        t.rows("select @@version, @@autocommit, @@session.time_zone, @@global.sql_safe_updates"),
        ["8.4.0-kabidb|1|+00:00|0"]
    );
    assert_eq!(t.code("select @@nope"), 1193);
    assert_eq!(t.code("set nope = 1"), 1193);
    assert_eq!(t.code("select @@global.nope"), 1193);
    // Con efecto: se guardan y se leen.
    t.ok("set sql_safe_updates = 1, @@session.foreign_key_checks = off");
    assert_eq!(
        t.rows("select @@sql_safe_updates, @@foreign_key_checks"),
        ["1|0"]
    );
    // El valor global es el de arranque.
    assert_eq!(t.rows("select @@global.foreign_key_checks"), ["1"]);
    t.ok("set sql_safe_updates = default, foreign_key_checks = ON");
    assert_eq!(
        t.rows("select @@sql_safe_updates, @@foreign_key_checks"),
        ["0|1"]
    );
    assert_eq!(t.code("set foreign_key_checks = 2"), 1231);
    assert_eq!(t.code("set foreign_key_checks = 'yes'"), 1231);
    // Fijas: solo su valor, se escriba como se escriba.
    t.ok("set time_zone = '+00:00', time_zone = 'utc', transaction_read_only = 0");
    t.ok(
        "set sql_mode = 'STRICT_TRANS_TABLES,ONLY_FULL_GROUP_BY,NO_ZERO_IN_DATE,NO_ZERO_DATE,\
          ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION', character_set_client = utf8mb4",
    );
    t.ok("set sql_mode = default");
    t.ok("set names utf8mb4");
    for sql in [
        "set time_zone = '+02:00'",
        "set sql_mode = 'NO_AUTO_VALUE_ON_ZERO'",
        "set sql_mode = 'STRICT_TRANS_TABLES'",
        "set transaction_isolation = 'READ-COMMITTED'",
        "set character_set_results = latin1",
        "set explain_format = json",
        "set global wait_timeout = 5",
    ] {
        assert_eq!(t.code(sql), 1235, "{sql}");
    }
    assert!(t.rows("select @@sql_mode")[0].starts_with("ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES"));
    // Sin efecto todavía: se guardan y avisan, nunca en silencio.
    t.ok("set unique_checks = 0");
    assert_eq!(
        t.warnings(),
        [(1105, "unique_checks = 0 aún no tiene efecto".to_string())]
    );
    t.ok("set unique_checks = 1");
    assert_eq!(t.warnings(), []);
    t.ok("set net_read_timeout = 60");
    assert_eq!(t.warnings().len(), 1);
    // `wait_timeout` sí tiene efecto (lo aplica el servidor): no avisa.
    t.ok("set wait_timeout = 60");
    assert_eq!(t.warnings().len(), 0);
    assert_eq!(t.rows("select @@wait_timeout, @@unique_checks"), ["60|1"]);
    assert_eq!(t.code("set wait_timeout = 0"), 1232);
    assert_eq!(t.code("set wait_timeout = 'mucho'"), 1232);
    // Solo lectura.
    assert_eq!(t.code("set version = '9'"), 1238);
    assert_eq!(t.code("set max_allowed_packet = default"), 1238);
    // autocommit sigue confirmando al encenderse.
    t.ok("create table t (id int primary key)");
    t.ok("set autocommit = 0");
    assert_eq!(t.rows("select @@autocommit"), ["0"]);
    assert_eq!(t.rows("show variables like 'autocommit'"), ["autocommit|0"]);
    t.ok("insert into t values (1)");
    t.ok("set autocommit = on");
    t.ok("rollback");
    assert_eq!(t.rows("select count(*), @@autocommit from t"), ["1|1"]);
    // SHOW VARIABLES: las de la sesión o las de arranque.
    t.ok("set sql_safe_updates = 1");
    assert_eq!(
        t.rows("show variables like 'sql\\_s%'"),
        ["sql_safe_updates|1"]
    );
    assert_eq!(
        t.rows("show global variables like 'SQL_SAFE_updates'"),
        ["sql_safe_updates|0"]
    );
    assert_eq!(t.rows("show variables like 'auto%'").len(), 3);
    assert!(t.rows("show variables").len() > 25);
}

#[test]
fn safe_updates_need_a_key_or_a_limit() {
    let mut t = T::family();
    t.ok("set sql_safe_updates = 1");
    for sql in [
        "delete from child",
        "update child set note = 'x'",
        "delete from child where note = 'x'",
        "update child set note = 'x' where amount > 1",
    ] {
        assert_eq!(t.code(sql), 1175, "{sql}");
    }
    // Con una clave o con LIMIT, sí.
    t.ok("update child set note = 'x' where id = 1");
    t.ok("update child set note = 'y' where p = 2");
    t.ok("update child set note = 'z' where amount > 6 limit 5");
    t.ok("delete from child where id > 2");
    assert_eq!(
        t.rows("select id, note from child order by id"),
        ["1|x", "2|z"]
    );
    t.ok("set sql_safe_updates = 0");
    t.ok("delete from child");
}

#[test]
fn show_statements() {
    let mut t = T::family();
    assert_eq!(t.rows("show databases"), ["app", "information_schema"]);
    assert_eq!(t.rows("show schemas like 'a%'"), ["app"]);
    assert_eq!(t.rows("show tables"), ["child", "parent"]);
    assert_eq!(t.rows("show tables from app like '_ar%'"), ["parent"]);
    assert_eq!(t.rows("show tables like 'child%'"), ["child"]);
    assert_eq!(t.rows("show tables like 'CHILD'"), ["child"]);
    assert_eq!(t.rows("show tables like '%'"), ["child", "parent"]);
    assert_eq!(t.rows("show tables like 'chil'"), NONE);
    assert_eq!(t.code("show tables from nope"), 1049);
    assert_eq!(
        t.rows("show columns from child"),
        [
            "id|int|NO|PRI|NULL|auto_increment",
            "p|int|YES|MUL|NULL|",
            "amount|decimal(8,2)|YES||NULL|",
            "born|datetime(3)|YES||NOW(3)|DEFAULT_GENERATED",
            "note|text|YES||NULL|",
        ]
    );
    assert_eq!(
        t.rows("describe app.parent"),
        ["id|int|NO|PRI|NULL|", "name|varchar(20)|NO|UNI|x|"]
    );
    assert_eq!(t.code("show columns from nope"), 1146);
    // La cardinalidad sale de las estadísticas.
    assert_eq!(
        t.rows("show index from child"),
        [
            "child|0|PRIMARY|1|id|A|NULL|NULL|NULL||BTREE|||YES|NULL",
            "child|1|by_p|1|p|A|NULL|NULL|NULL|YES|BTREE|||YES|NULL",
            "child|1|by_p|2|amount|D|NULL|NULL|NULL|YES|BTREE|||YES|NULL",
        ]
    );
    t.ok("analyze table child");
    assert_eq!(
        t.rows("show index from child")[1],
        "child|1|by_p|1|p|A|2|NULL|NULL|YES|BTREE|||YES|NULL"
    );
    // SHOW CREATE TABLE da DDL que vuelve a crear la tabla, con su clave foránea.
    let ddl = t.rows("show create table child");
    let (table, text) = ddl[0].split_once('|').unwrap();
    assert_eq!(table, "child");
    assert!(
        text.starts_with("CREATE TABLE `child` (\n  `id` INT NOT NULL AUTO_INCREMENT,"),
        "{text}"
    );
    assert!(text.contains("FOREIGN KEY (`p`) REFERENCES `parent` (`id`) ON DELETE CASCADE"));
    t.ok("create database copy");
    t.ok("use copy");
    t.ok("create table parent (id int primary key)");
    for st in text.split(";\n") {
        t.ok(st);
    }
    assert_eq!(
        t.rows("show columns from child"),
        t.rows("show columns from app.child")
    );
    assert_eq!(t.rows("show create table child")[0], ddl[0]);
    // Cada esquema enseña sus tablas.
    t.ok("create table only_here (a int)");
    assert_eq!(t.rows("show tables"), ["child", "only_here", "parent"]);
    assert_eq!(t.rows("show tables from app"), ["child", "parent"]);
    // Una tabla sin clave primaria no enseña la oculta.
    assert_eq!(t.rows("show index from only_here"), NONE);
    assert_eq!(
        t.rows(
            "select count(*) from information_schema.table_constraints
              where table_name = 'only_here'"
        ),
        ["0"]
    );
    assert_eq!(t.code("insert into child (p, amount) values (9, 1)"), 1452);
    // SHOW WARNINGS enseña los de la sentencia anterior y no los borra.
    t.ok("set unique_checks = 0");
    assert_eq!(
        t.rows("show warnings"),
        ["Warning|1105|unique_checks = 0 aún no tiene efecto"]
    );
    assert_eq!(t.rows("show warnings").len(), 1);
    t.ok("select 1");
    assert_eq!(t.rows("show warnings").len(), 0);
}

#[test]
fn information_schema_is_the_catalog() {
    let mut t = T::family();
    let info = "information_schema";
    assert_eq!(
        t.rows(&format!(
            "select schema_name from {info}.schemata order by 1"
        )),
        ["app", "information_schema"]
    );
    assert_eq!(
        t.rows(&format!(
            "select table_name, table_type, engine, table_rows from {info}.tables
              where table_schema = 'app' order by 1"
        )),
        [
            "child|BASE TABLE|KabiDB|NULL",
            "parent|BASE TABLE|KabiDB|NULL"
        ]
    );
    t.ok("analyze table child");
    assert_eq!(
        t.rows(&format!(
            "select TABLE_ROWS from {info}.TABLES where TABLE_NAME = 'child'"
        )),
        ["3"]
    );
    assert_eq!(
        t.rows(&format!(
            "select column_name, ordinal_position, column_default, is_nullable, data_type,
                    character_maximum_length, numeric_precision, numeric_scale,
                    datetime_precision, collation_name, column_type, column_key, extra
               from {info}.columns where table_name = 'child' order by ordinal_position"
        )),
        [
            "id|1|NULL|NO|int|NULL|10|0|NULL|NULL|int|PRI|auto_increment",
            "p|2|NULL|YES|int|NULL|10|0|NULL|NULL|int|MUL|",
            "amount|3|NULL|YES|decimal|NULL|8|2|NULL|NULL|decimal(8,2)||",
            "born|4|NOW(3)|YES|datetime|NULL|NULL|NULL|3|NULL|datetime(3)||DEFAULT_GENERATED",
            "note|5|NULL|YES|text|NULL|NULL|NULL|NULL|utf8mb4_0900_ai_ci|text||",
        ]
    );
    assert_eq!(
        t.rows(&format!(
            "select table_name, non_unique, index_name, seq_in_index, column_name, collation,
                    cardinality, nullable from {info}.statistics order by 1, 3, 4"
        )),
        [
            "child|1|by_p|1|p|A|2|YES",
            "child|1|by_p|2|amount|D|3|YES",
            "child|0|PRIMARY|1|id|A|3|",
            "parent|0|by_name|1|name|A|NULL|",
            "parent|0|PRIMARY|1|id|A|NULL|",
        ]
    );
    assert_eq!(
        t.rows(&format!(
            "select table_name, constraint_name, constraint_type, enforced
               from {info}.table_constraints order by 1, 2"
        )),
        [
            "child|fk_p|FOREIGN KEY|YES",
            "child|positive|CHECK|YES",
            "child|PRIMARY|PRIMARY KEY|YES",
            "parent|by_name|UNIQUE|YES",
            "parent|PRIMARY|PRIMARY KEY|YES",
        ]
    );
    assert_eq!(
        t.rows(&format!(
            "select constraint_name, table_name, column_name, ordinal_position,
                    position_in_unique_constraint, referenced_table_name, referenced_column_name
               from {info}.key_column_usage order by 2, 1"
        )),
        [
            "fk_p|child|p|1|1|parent|id",
            "PRIMARY|child|id|1|NULL|NULL|NULL",
            "by_name|parent|name|1|NULL|NULL|NULL",
            "PRIMARY|parent|id|1|NULL|NULL|NULL",
        ]
    );
    assert_eq!(
        t.rows(&format!("select * from {info}.referential_constraints")),
        ["def|app|fk_p|app|PRIMARY|RESTRICT|CASCADE|child|parent|YES"]
    );
    assert_eq!(
        t.rows(&format!(
            "select constraint_name, check_clause from {info}.check_constraints"
        )),
        ["positive|(`amount` > 0)"]
    );
    // Son tablas como las demás: JOIN, agregados y subconsultas.
    assert_eq!(
        t.rows(&format!(
            "select t.table_name, count(*) from {info}.tables t
               join {info}.columns c
                 on c.table_name = t.table_name and c.table_schema = t.table_schema
              group by t.table_name order by 1"
        )),
        ["child|5", "parent|2"]
    );
    assert_eq!(
        t.rows(&format!(
            "select id from parent where exists (
               select 1 from {info}.columns c where c.column_name = parent.name) order by 1"
        )),
        NONE
    );
    t.ok("insert into parent values (3, 'AMOUNT')");
    assert_eq!(
        t.rows(&format!(
            "select id from parent where exists (
               select 1 from {info}.columns c where c.column_name = parent.name) order by 1"
        )),
        ["3"]
    );
    // Con USE, sin calificar; y ve el DDL sin confirmar de la propia sesión.
    t.ok("begin");
    t.ok("create table app.extra (a int primary key)");
    t.ok("use information_schema");
    assert_eq!(
        t.rows("select table_name from tables order by 1"),
        ["child", "extra", "parent"]
    );
    t.ok("rollback");
    assert_eq!(t.rows("select count(*) from tables"), ["2"]);
    // Solo lectura, y solo las tablas que hay.
    assert_eq!(t.code("select * from engines"), 1109);
    assert_eq!(t.code("insert into tables values (1)"), 1044);
    assert_eq!(t.code("delete from information_schema.columns"), 1044);
    assert_eq!(t.code("show columns from tables"), 1044);
    assert_eq!(t.code("create table x (a int primary key)"), 1049);
}

#[test]
fn prepared_statements() {
    let mut t = T::family();
    t.ok("prepare by_parent from
            'select id, amount from child where p = ? and amount > ? order by id'");
    t.ok("set @p = 1, @min = 6");
    assert_eq!(t.rows("execute by_parent using @p, @min"), ["2|7.00"]);
    t.ok("set @min = 0");
    assert_eq!(
        t.rows("EXECUTE BY_PARENT using @p, @min"),
        ["1|5.50", "2|7.00"]
    );
    // Una variable sin valor es NULL.
    assert_eq!(t.rows("execute by_parent using @p, @nada"), NONE);
    // El número de valores tiene que casar.
    assert_eq!(t.code("execute by_parent using @p"), 1210);
    assert_eq!(t.code("execute by_parent"), 1210);
    assert_eq!(t.code("execute nope"), 1243);
    // El valor entra como valor, nunca como texto de la sentencia.
    t.ok("prepare find from 'select count(*) from parent where name = ?'");
    t.ok("set @evil = 'a'' or ''1''=''1'");
    assert_eq!(t.rows("execute find using @evil"), ["0"]);
    // Desde una variable, y sentencias que escriben.
    t.ok("set @sql = 'insert into parent values (?, ?)'");
    t.ok("prepare ins from @sql");
    t.ok("set @id = 7, @name = 'siete'");
    t.ok("execute ins using @id, @name");
    assert_eq!(t.code("execute ins using @id, @name"), 1062);
    assert_eq!(t.rows("select name from parent where id = 7"), ["siete"]);
    assert_eq!(t.code("prepare bad from @id"), 1064);
    assert_eq!(t.code("prepare bad from @nada"), 1064);
    // Preparar otra vez con el mismo nombre la sustituye.
    t.ok("prepare find from 'select 42'");
    assert_eq!(t.rows("execute find"), ["42"]);
    // Lo que no se analiza no se prepara, ni las propias sentencias de preparar.
    assert_eq!(t.code("prepare bad from 'selec 1'"), 1064);
    assert_eq!(t.code("prepare bad from 'select 1; select 2'"), 1064);
    assert_eq!(t.code("prepare bad from 'execute find'"), 1295);
    assert_eq!(t.code("prepare bad from 'prepare x from @y'"), 1295);
    assert_eq!(t.code("prepare bad from 'deallocate prepare find'"), 1295);
    assert_eq!(t.code("execute bad"), 1243);
    t.ok("deallocate prepare find");
    t.ok("drop prepare ins");
    assert_eq!(t.code("execute find"), 1243);
    assert_eq!(t.code("deallocate prepare find"), 1243);
    // El DDL que cambia la tabla no rompe la sentencia: se planifica en cada ejecución.
    t.ok("alter table child drop column note");
    assert_eq!(t.rows("execute by_parent using @p, @min").len(), 2);
    t.ok("drop table child");
    assert_eq!(t.code("execute by_parent using @p, @min"), 1146);
}

#[test]
fn prepared_statements_by_handle() {
    let mut t = T::family();
    let (id, params) =
        t.e.prepare(&mut t.s, "select name from parent where id = ?")
            .unwrap();
    assert_eq!(params, 1);
    let run =
        |t: &mut T, id: u32, v: i64| match t.e.execute_prepared(&mut t.s, id, &[Value::Int(v)]) {
            Ok(Outcome::Rows { rows, .. }) => rows.iter().map(|r| text(&r[0])).collect::<Vec<_>>(),
            Err(Failure::Error(e)) => vec![format!("error {}", e.code)],
            other => panic!("{other:?}"),
        };
    assert_eq!(run(&mut t, id, 2), ["b"]);
    assert_eq!(run(&mut t, id, 1), ["a"]);
    assert_eq!(run(&mut t, id + 1, 1), ["error 1243"]);
    assert!(matches!(
        t.e.execute_prepared(&mut t.s, id, &[]),
        Err(Failure::Error(e)) if e.code == 1210
    ));
    let (other, none) = t.e.prepare(&mut t.s, "select 1").unwrap();
    assert_eq!((other, none), (id + 1, 0));
    let code = |r: Result<(u32, u32), Failure>| match r {
        Err(Failure::Error(e)) => e.code,
        other => panic!("{other:?}"),
    };
    assert_eq!(code(t.e.prepare(&mut t.s, "execute x")), 1295);
    assert_eq!(code(t.e.prepare(&mut t.s, "selec")), 1064);
    assert!(t.e.close_prepared(&mut t.s, id));
    assert!(!t.e.close_prepared(&mut t.s, id));
    assert_eq!(run(&mut t, id, 1), ["error 1243"]);
    // El límite cuenta las dos clases juntas; sustituir una no cuenta.
    for i in 0..kabi_sql::MAX_PREPARED - 2 {
        t.ok(&format!("prepare s{i} from 'select {i}'"));
    }
    t.e.prepare(&mut t.s, "select 2").unwrap();
    assert_eq!(t.code("prepare one_more from 'select 1'"), 1461);
    assert_eq!(code(t.e.prepare(&mut t.s, "select 3")), 1461);
    t.ok("prepare s0 from 'select 100'");
    assert_eq!(t.rows("execute s0"), ["100"]);
    // Otra sesión no las ve.
    let mut s2 = t.e.session();
    assert!(matches!(
        t.e.execute(&mut s2, "execute s0", &[]),
        Err(Failure::Error(e)) if e.code == 1243
    ));
}

#[test]
fn unchecked_writes_distrust_the_foreign_keys() {
    let mut t = T::family();
    let trusted = |t: &mut T| {
        t.rows("select trusted from information_schema.referential_constraints")[0].clone()
    };
    assert_eq!(t.code("insert into child (p, amount) values (9, 1)"), 1452);
    assert_eq!(trusted(&mut t), "YES");
    // Apagar la variable no cambia nada hasta que se escribe.
    t.ok("set foreign_key_checks = 0");
    t.ok("select * from child");
    assert_eq!(trusted(&mut t), "YES");
    // Una hija sin madre entra, y la clave deja de ser fiable.
    t.ok("insert into child (p, amount) values (9, 1)");
    assert_eq!(trusted(&mut t), "NO");
    // Para `verify` es una clave sin validar, no corrupción.
    let db = t.e.database();
    let txn = db.begin().unwrap();
    let report = db.verify(txn).unwrap();
    assert_eq!((report.foreign_keys, report.untrusted_foreign_keys), (0, 1));
    db.rollback(txn).unwrap();
    // Borrar una madre no toca a sus hijas (ni en cascada).
    t.ok("delete from parent where id = 1");
    assert_eq!(t.rows("select count(*) from child where p = 1"), ["2"]);
    // Los CHECK y las claves únicas se siguen comprobando.
    assert_eq!(t.code("insert into child (p, amount) values (2, -1)"), 3819);
    assert_eq!(t.code("insert into parent values (2, 'z')"), 1062);
    // Encendida otra vez, la clave se impone a lo que se escriba, aunque no sea fiable.
    t.ok("set foreign_key_checks = 1");
    assert_eq!(t.code("insert into child (p, amount) values (8, 1)"), 1452);
    t.ok("insert into child (p, amount) values (2, 3)");
    assert_eq!(trusted(&mut t), "NO");
    // No se puede validar mientras haya hijas sin madre.
    assert_eq!(t.code("alter table child validate constraint fk_p"), 1452);
    t.ok("delete from child where p in (1, 9)");
    t.ok("alter table child validate constraint fk_p");
    assert_eq!(trusted(&mut t), "YES");
    // Escribir en la madre sin comprobar también quita la confianza, y un ROLLBACK la
    // devuelve con lo demás.
    t.ok("set foreign_key_checks = 0");
    t.ok("begin");
    t.ok("update parent set name = 'bb' where id = 2");
    assert_eq!(trusted(&mut t), "NO");
    t.ok("rollback");
    assert_eq!(trusted(&mut t), "YES");
    // Solo se toca lo que apunta a la tabla escrita: la clave de `pair` hacia `other`
    // sigue siendo fiable aunque se escriba en `parent` sin comprobar.
    t.ok("set foreign_key_checks = 1");
    t.ok("create table other (id int primary key)");
    t.ok("create table pair (id int primary key, p int, o int,
            constraint to_parent foreign key (p) references parent (id),
            constraint to_other foreign key (o) references other (id))");
    t.ok("set foreign_key_checks = 0");
    t.ok("update parent set name = 'bbb' where id = 2");
    assert_eq!(
        t.rows(
            "select constraint_name, trusted from information_schema.referential_constraints
              order by 1"
        ),
        ["fk_p|NO", "to_other|YES", "to_parent|NO"]
    );
    t.ok("alter table child validate constraint fk_p");
    // Una tabla sin claves foráneas no cambia nada, y una que no existe da su error.
    t.ok("create table lone (id int primary key)");
    t.ok("insert into lone values (1)");
    assert_eq!(t.code("insert into nope values (1)"), 1146);
    assert_eq!(trusted(&mut t), "YES");
    // La variable es de la sesión: otra sigue comprobando.
    let mut s2 = t.e.session();
    t.e.execute(&mut s2, "use app", &[]).unwrap();
    assert!(matches!(
        t.e.execute(&mut s2, "insert into child (p, amount) values (9, 1)", &[]),
        Err(Failure::Error(e)) if e.code == 1452
    ));
}

#[test]
fn purge_empties_the_recycle_bin() {
    let mut t = T::new();
    for round in 0..2 {
        t.ok("create table t (id int primary key, v int)");
        t.ok(&format!("insert into t values ({round}, {round})"));
        t.ok("drop table t");
    }
    t.ok("create table u (id int auto_increment primary key)");
    t.ok("insert into u values (null), (null)");
    t.ok("analyze table u");
    t.ok("drop table u");
    let bin = |t: &mut T| -> Vec<String> {
        t.rows("show recyclebin")
            .iter()
            .map(|r| r.rsplit_once('|').unwrap().0.to_string())
            .collect()
    };
    assert_eq!(bin(&mut t), ["app|u", "app|t", "app|t"]);
    // PURGE TABLE saca la que lleva más tiempo: queda la del segundo borrado.
    t.ok("purge table t");
    assert_eq!(bin(&mut t), ["app|u", "app|t"]);
    t.ok("flashback table t to before drop");
    assert_eq!(t.rows("select * from t"), ["1|1"]);
    assert_eq!(t.code("purge table t"), 1146);
    assert_eq!(t.code("purge table nope"), 1146);
    // Dentro de una transacción se deshace con ella.
    t.ok("begin");
    t.ok("purge recyclebin");
    assert_eq!(bin(&mut t), NONE);
    t.ok("rollback");
    assert_eq!(bin(&mut t), ["app|u"]);
    t.ok("purge recyclebin");
    assert_eq!(bin(&mut t), NONE);
    assert_eq!(t.code("undrop table u"), 1146);
    t.ok("purge recyclebin");
    // Dos tablas con el mismo nombre en esquemas distintos: se purga la del esquema.
    t.ok("create database other");
    t.ok("create table other.same (a int primary key)");
    t.ok("drop table other.same");
    t.ok("create table same (a int primary key)");
    t.ok("drop table same");
    t.ok("purge table same");
    assert_eq!(bin(&mut t), ["other|same"]);
    assert_eq!(t.code("purge table same"), 1146);
    t.ok("purge table other.same");
    assert_eq!(bin(&mut t), NONE);
    // DROP TABLE ... PURGE no pasa por la papelera.
    t.ok("drop table t purge");
    assert_eq!(bin(&mut t), NONE);
    let db = t.e.database();
    let txn = db.begin().unwrap();
    db.verify(txn).unwrap();
}

#[test]
fn export_schema() {
    let mut t = T::family();
    let pg = t.rows("export schema app target 'postgresql:17'");
    assert!(pg.len() >= 3, "{pg:?}");
    assert!(pg.iter().any(|s| s.starts_with("CREATE TABLE")), "{pg:?}");
    assert!(
        pg.iter()
            .any(|s| s.contains("FOREIGN KEY") && s.contains("ON DELETE CASCADE"))
    );
    // Los avisos de la traducción quedan en la sesión; con DRY RUN son las filas.
    let warnings = t.warnings().len();
    let dry = t.rows("export schema app target 'postgresql:17' dry run");
    assert_eq!(dry.len(), warnings);
    assert_eq!(t.rows("show warnings").len(), warnings);
    assert!(dry.iter().all(|w| !w.starts_with("CREATE")));
    // Opciones.
    let plain = t.rows("export schema app target 'mysql' options (qualify '0', if_not_exists)");
    assert!(
        plain[0].starts_with("CREATE TABLE IF NOT EXISTS `child`"),
        "{plain:?}"
    );
    let qualified = t.rows("export schema app target 'mysql'");
    assert!(
        qualified[0].starts_with("CREATE TABLE `app`.`child`"),
        "{qualified:?}"
    );
    assert_eq!(
        t.code("export schema app target 'mysql' options (color)"),
        1210
    );
    assert_eq!(
        t.code("export schema app target 'mysql' options (qualify 'quizá')"),
        1210
    );
    assert_eq!(t.code("export schema app target 'dbase'"), 1210);
    assert_eq!(t.code("export schema nope target 'mysql'"), 1049);
    // Un esquema sin tablas no exporta nada.
    t.ok("create database empty");
    assert_eq!(t.rows("export schema empty target 'mysql'"), NONE);
    assert_eq!(
        t.rows("export schema app, empty target 'mysql'").len(),
        qualified.len()
    );
}

/// Sin comprobar claves foráneas, un `DELETE` de varias tablas tampoco las comprueba, y
/// dejan de ser fiables.
#[test]
fn unchecked_join_writes_distrust_the_foreign_keys() {
    let mut t = T::family();
    let trusted = |t: &mut T| {
        t.rows("select trusted from information_schema.referential_constraints")[0].clone()
    };
    let children = t.rows("select count(*) from child where p = 1");
    assert_ne!(children, ["0"]);
    t.ok("set foreign_key_checks = 0");
    t.ok("delete m from child c join parent m on c.p = m.id where m.id = 1");
    assert_eq!(t.rows("select count(*) from parent where id = 1"), ["0"]);
    assert_eq!(t.rows("select count(*) from child where p = 1"), children);
    assert_eq!(trusted(&mut t), "NO");
}
