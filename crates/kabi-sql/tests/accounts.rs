//! Cuentas, contraseñas, bloqueo por fallos, permisos y roles (hito 7b).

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
        // Pocas vueltas y sales con semilla: rápido y repetible.
        e.set_password_iterations(1000);
        e.set_entropy(Entropy::seeded(rng.fork()));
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

const PW: &str = "correct horse battery";

/// Sesión de otra cuenta sobre el mismo motor.
struct As<'a> {
    t: &'a mut T,
    s: Session,
}

impl As<'_> {
    fn run(&mut self, sql: &str) -> Result<Outcome, Failure> {
        self.t.e.execute(&mut self.s, sql, &[])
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

    fn rows(&mut self, sql: &str) -> Vec<String> {
        match self.run(sql) {
            Ok(Outcome::Rows { rows, .. }) => rows
                .iter()
                .map(|r| r.iter().map(text).collect::<Vec<_>>().join("|"))
                .collect(),
            other => panic!("{sql}: {other:?}"),
        }
    }
}

impl T {
    /// Código del error al entrar, o 0 si entra.
    fn login(&mut self, user: &str, host: &str, password: &str) -> u16 {
        match self.e.authenticate(user, host, password) {
            Ok(s) => {
                self.e.close(s);
                0
            }
            Err(Failure::Error(e)) => e.code,
            Err(e) => panic!("{e}"),
        }
    }

    /// Sesión de `user` desde `localhost`, con el esquema `app`.
    fn user(&mut self, user: &str) -> As<'_> {
        let s = self
            .e
            .authenticate(user, "localhost", PW)
            .unwrap_or_else(|e| panic!("{user}: {e}"));
        As { t: self, s }
    }

    /// Una tabla con datos y la cuenta `ana`, que aún no puede nada.
    fn shop() -> T {
        let mut t = T::new();
        t.ok("create table item (id int primary key, name varchar(20), price int)");
        t.ok("insert into item values (1, 'a', 10), (2, 'b', 20)");
        t.ok("create table secret (id int primary key, v int)");
        t.ok("insert into secret values (1, 42)");
        t.ok(&format!("create user ana identified by '{PW}'"));
        t
    }
}

#[test]
fn accounts_and_passwords() {
    let mut t = T::new();
    // La primera cuenta: `root` desde la propia máquina, sin contraseña.
    assert_eq!(t.login("root", "localhost", ""), 0);
    assert_eq!(t.login("root", "localhost", "algo"), 1045);
    assert_eq!(t.login("root", "10.0.0.7", ""), 1045);
    assert_eq!(
        t.rows("select current_user(), user()"),
        ["root@localhost|root@localhost"]
    );
    t.ok(&format!("create user 'ana'@'%' identified by '{PW}'"));
    assert_eq!(t.login("ana", "10.0.0.7", PW), 0);
    assert_eq!(t.login("ana", "localhost", PW), 0);
    // Contraseña equivocada o usuario que no existe: el mismo error.
    assert_eq!(t.login("ana", "localhost", "correct horse batterx"), 1045);
    assert_eq!(t.login("ana", "localhost", ""), 1045);
    assert_eq!(t.login("nadie", "localhost", PW), 1045);
    assert_eq!(t.login("ANA", "localhost", PW), 1045);
    // Ya existe; con IF NOT EXISTS es un aviso y no cambia la contraseña.
    assert_eq!(
        t.code(&format!("create user ana identified by '{PW}'")),
        1396
    );
    t.ok("create user if not exists ana identified by 'otra contraseña larga'");
    assert_eq!(t.s.warnings()[0].code, 3163);
    assert_eq!(t.login("ana", "localhost", PW), 0);
    // Una contraseña corta no vale; sin contraseña, sí (entra con la vacía).
    assert_eq!(
        t.code("create user corto identified by 'once chars.'"),
        1819
    );
    assert_eq!(t.code("create user corto identified by ''"), 1819);
    t.ok("create user libre");
    assert_eq!(t.login("libre", "localhost", ""), 0);
    assert_eq!(t.login("libre", "localhost", "x"), 1045);
    // Gana la cuenta de host más concreto, cada una con su contraseña.
    t.ok("create user 'ana'@'10.0.0.%' identified by 'la de la oficina'");
    t.ok("create user 'ana'@'10.0.0.7' identified by 'la de su puesto.'");
    assert_eq!(t.login("ana", "10.0.0.7", "la de su puesto."), 0);
    assert_eq!(t.login("ana", "10.0.0.7", "la de la oficina"), 1045);
    assert_eq!(t.login("ana", "10.0.0.8", "la de la oficina"), 0);
    assert_eq!(t.login("ana", "10.0.0.8", PW), 1045);
    assert_eq!(t.login("ana", "192.168.1.1", PW), 0);
    let mut s =
        t.e.authenticate("ana", "10.0.0.8", "la de la oficina")
            .unwrap();
    let who = t.e.execute(&mut s, "select current_user(), user()", &[]);
    assert!(matches!(who, Ok(Outcome::Rows { rows, .. })
        if text(&rows[0][0]) == "ana@10.0.0.%" && text(&rows[0][1]) == "ana@10.0.0.8"));
    // A igualdad de caracteres fijos, gana la que no tiene comodines.
    t.ok("create user 'eva'@'ab%' identified by 'la del comodín..'");
    t.ok("create user 'eva'@'ab' identified by 'la exacta, larga'");
    t.ok("create user 'eva'@'a_' identified by 'la del guion bajo'");
    assert_eq!(t.login("eva", "ab", "la exacta, larga"), 0);
    assert_eq!(t.login("eva", "ab", "la del comodín.."), 1045);
    assert_eq!(t.login("eva", "abc", "la del comodín.."), 0);
    assert_eq!(t.login("eva", "ax", "la del guion bajo"), 0);
    // Dos cuentas con la misma contraseña no guardan lo mismo: cada una su sal.
    t.ok(&format!("create user gemela identified by '{PW}'"));
    let db = t.e.database();
    let txn = db.begin().unwrap();
    let one = db
        .account(txn, "ana", "%")
        .unwrap()
        .unwrap()
        .password
        .unwrap();
    let two = db
        .account(txn, "gemela", "%")
        .unwrap()
        .unwrap()
        .password
        .unwrap();
    db.rollback(txn).unwrap();
    assert_ne!(one.salt, two.salt);
    assert_ne!(one.hash, two.hash);
    assert_eq!(
        (one.salt.len(), one.hash.len(), one.iterations),
        (16, 64, 1000)
    );
    assert!(!one.hash.windows(PW.len()).any(|w| w == PW.as_bytes()));
    // Cambiar la contraseña: la propia sin permisos, la de otro con CREATE USER.
    assert!(
        t.e.execute(&mut s, "set password = 'nueva de la oficina'", &[])
            .is_ok()
    );
    let other =
        t.e.execute(&mut s, "set password for libre = 'una cualquiera..'", &[]);
    assert!(matches!(other, Err(Failure::Error(e)) if e.code == 1227));
    // Las opciones de la cuenta, ni las propias.
    let own = t.e.execute(
        &mut s,
        "alter user 'ana'@'10.0.0.%' failed_login_attempts 0",
        &[],
    );
    assert!(matches!(own, Err(Failure::Error(e)) if e.code == 1227));
    assert_eq!(t.login("ana", "10.0.0.8", "la de la oficina"), 1045);
    assert_eq!(t.login("ana", "10.0.0.8", "nueva de la oficina"), 0);
    t.ok("alter user libre identified by 'ya tiene contraseña'");
    assert_eq!(t.login("libre", "localhost", ""), 1045);
    assert_eq!(t.login("libre", "localhost", "ya tiene contraseña"), 0);
    assert_eq!(
        t.code("alter user nadie identified by 'ya tiene contraseña'"),
        1396
    );
    t.ok("alter user if exists nadie identified by 'ya tiene contraseña'");
    assert_eq!(t.s.warnings()[0].code, 3162);
    // Borrar: la cuenta deja de entrar; una no se borra a sí misma.
    t.ok("drop user libre, 'ana'@'10.0.0.7'");
    assert_eq!(t.login("libre", "localhost", "ya tiene contraseña"), 1045);
    assert_eq!(t.login("ana", "10.0.0.7", "nueva de la oficina"), 0);
    assert_eq!(t.code("drop user libre"), 1396);
    t.ok("drop user if exists libre");
    assert_eq!(t.code("drop user root@localhost"), 1396);
    // Todo es transaccional.
    t.ok("begin");
    t.ok(&format!("create user temporal identified by '{PW}'"));
    t.ok("rollback");
    assert_eq!(t.login("temporal", "localhost", PW), 1045);
    // Lo que no se implementa se rechaza.
    for sql in [
        "create user x identified with caching_sha2_password by 'una contraseña'",
        "create user x identified by random password",
        "create user x require ssl",
        "create user x password expire interval 90 day",
        "create user x with max_queries_per_hour 5",
    ] {
        assert_eq!(t.code(sql), 1235, "{sql}");
    }
    // La contraseña no sale en el texto normalizado ni al depurar el árbol.
    let parsed = kabi_sql::parse(&format!("create user x identified by '{PW}'")).unwrap();
    assert_eq!(
        parsed.statement.to_string(),
        "CREATE USER 'x'@'%' IDENTIFIED BY '***'"
    );
    assert!(!format!("{:?}", parsed.statement).contains("horse"));
    assert_eq!(
        kabi_sql::parse(&format!("set password for x = '{PW}'"))
            .unwrap()
            .statement
            .to_string(),
        "SET PASSWORD FOR 'x'@'%' = '***'"
    );
}

#[test]
fn failed_logins_lock_the_account() {
    let mut t = T::new();
    t.e.set_now(1_000_000);
    t.ok(&format!("create user ana identified by '{PW}'"));
    // Cuatro fallos no bloquean, y entrar bien pone la cuenta a cero.
    for _ in 0..4 {
        assert_eq!(t.login("ana", "localhost", "mal"), 1045);
    }
    assert_eq!(t.login("ana", "localhost", PW), 0);
    for _ in 0..4 {
        assert_eq!(t.login("ana", "localhost", "mal"), 1045);
    }
    // El quinto seguido bloquea: ni con la contraseña buena.
    assert_eq!(t.login("ana", "localhost", "mal"), 1045);
    assert_eq!(t.login("ana", "localhost", PW), 3955);
    assert_eq!(t.login("ana", "localhost", "mal"), 3955);
    // Quince minutos después se puede volver a intentar.
    t.e.set_now(1_000_000 + 15 * 60_000 - 1);
    assert_eq!(t.login("ana", "localhost", PW), 3955);
    t.e.set_now(1_000_000 + 15 * 60_000);
    assert_eq!(t.login("ana", "localhost", "mal"), 1045);
    assert_eq!(t.login("ana", "localhost", PW), 0);
    // El bloqueo sobrevive a reabrir el motor, y ACCOUNT UNLOCK lo quita.
    for _ in 0..5 {
        t.login("ana", "localhost", "mal");
    }
    assert_eq!(t.login("ana", "localhost", PW), 3955);
    t.ok("alter user ana account unlock");
    assert_eq!(t.login("ana", "localhost", PW), 0);
    // Cambiar la contraseña también.
    for _ in 0..5 {
        t.login("ana", "localhost", "mal");
    }
    t.ok("set password for ana = 'otra contraseña larga'");
    assert_eq!(t.login("ana", "localhost", "otra contraseña larga"), 0);
    // Cada cuenta con sus límites: dos fallos, y hasta que se desbloquee a mano.
    t.ok(&format!(
        "create user bea identified by '{PW}' failed_login_attempts 2 password_lock_time unbounded"
    ));
    t.login("bea", "localhost", "mal");
    t.login("bea", "localhost", "mal");
    // Siete milenios después sigue bloqueada.
    t.e.set_now(200_000_000_000_000);
    assert_eq!(t.login("bea", "localhost", PW), 3955);
    t.ok("alter user bea account unlock");
    assert_eq!(t.login("bea", "localhost", PW), 0);
    // Días, como en MySQL.
    t.ok("alter user bea password_lock_time 1");
    t.e.set_now(0);
    t.login("bea", "localhost", "mal");
    t.login("bea", "localhost", "mal");
    t.e.set_now(24 * 3_600_000 - 1);
    assert_eq!(t.login("bea", "localhost", PW), 3955);
    t.e.set_now(24 * 3_600_000);
    assert_eq!(t.login("bea", "localhost", PW), 0);
    // Sin límite de fallos.
    t.ok("alter user bea failed_login_attempts 0");
    for _ in 0..20 {
        assert_eq!(t.login("bea", "localhost", "mal"), 1045);
    }
    assert_eq!(t.login("bea", "localhost", PW), 0);
    // Bloqueada a mano: otro error, con cualquier contraseña.
    t.ok("alter user bea account lock");
    assert_eq!(t.login("bea", "localhost", PW), 3118);
    assert_eq!(t.login("bea", "localhost", "mal"), 3118);
    t.ok("alter user bea account unlock");
    assert_eq!(t.login("bea", "localhost", PW), 0);
    // Los fallos de una cuenta no cuentan para otra.
    assert_eq!(t.login("ana", "localhost", "otra contraseña larga"), 0);
}

#[test]
fn an_expired_password_must_be_changed() {
    let mut t = T::shop();
    t.ok("grant select on app.item to ana");
    t.ok("alter user ana password expire");
    let mut ana = t.user("ana");
    for sql in [
        "select 1",
        "use app",
        "select * from app.item",
        "show grants",
    ] {
        assert_eq!(ana.code(sql), 1820, "{sql}");
    }
    assert_eq!(
        ana.code("set password for root@localhost = 'una cualquiera..'"),
        1820
    );
    assert_eq!(ana.code("set password = 'corta'"), 1819);
    ana.ok("set password = 'una nueva y larga'");
    assert_eq!(ana.rows("select count(*) from app.item"), ["2"]);
    assert_eq!(t.login("ana", "localhost", PW), 1045);
    // La siguiente sesión entra ya sin la marca.
    let s =
        t.e.authenticate("ana", "localhost", "una nueva y larga")
            .unwrap();
    let mut ana = As { t: &mut t, s };
    assert_eq!(ana.rows("select 1"), ["1"]);
}

#[test]
fn a_new_account_can_do_nothing() {
    let mut t = T::shop();
    t.ok("create table gone (id int primary key)");
    t.ok("drop table gone");
    // Poder conceder no es un permiso sobre los datos: la tabla sigue sin verse.
    t.ok("grant grant option on app.secret to ana");
    let mut ana = t.user("ana");
    assert_eq!(ana.rows("show recyclebin").len(), 0);
    assert_eq!(ana.rows("select 1 + 1"), ["2"]);
    assert_eq!(
        ana.rows("show grants"),
        ["GRANT USAGE ON `app`.`secret` TO 'ana'@'%' WITH GRANT OPTION"]
    );
    assert_eq!(ana.code("select * from app.secret"), 1146);
    // No ve nada: ni esquemas, ni tablas, ni si existen.
    assert_eq!(ana.rows("show databases"), ["information_schema"]);
    assert_eq!(ana.code("use app"), 1044);
    assert_eq!(ana.code("select * from app.item"), 1146);
    assert_eq!(ana.code("select * from app.no_existe"), 1146);
    assert_eq!(ana.code("show tables from app"), 1049);
    assert_eq!(ana.code("show columns from app.item"), 1146);
    assert_eq!(ana.code("show create table app.item"), 1146);
    assert_eq!(
        ana.rows("select count(*) from information_schema.tables"),
        ["0"]
    );
    assert_eq!(
        ana.rows("select count(*) from information_schema.columns"),
        ["0"]
    );
    assert_eq!(
        ana.rows("select schema_name from information_schema.schemata"),
        ["information_schema"]
    );
    for sql in [
        "insert into app.item values (3, 'c', 1)",
        "update app.item set price = 0",
        "delete from app.item",
        "explain select * from app.item",
        "analyze table app.item",
        "drop table app.item",
        "alter table app.item add column x int",
        "create index i on app.item (name)",
    ] {
        assert_eq!(ana.code(sql), 1146, "{sql}");
    }
    ana.ok("drop table if exists app.item");
    assert_eq!(ana.code("create table app.mine (id int primary key)"), 1142);
    assert_eq!(ana.code("create database suya"), 1044);
    assert_eq!(ana.code("drop database app"), 1044);
    assert_eq!(ana.code("export schema app target 'mysql'"), 1044);
    assert_eq!(ana.code("purge recyclebin"), 1227);
    assert_eq!(ana.code("create user otra"), 1227);
    assert_eq!(ana.code("drop user root@localhost"), 1227);
    assert_eq!(ana.code("grant select on app.item to ana"), 1146);
    assert_eq!(ana.code("grant select on app.* to ana"), 1044);
    assert_eq!(ana.code("grant select on *.* to ana"), 1227);
    assert_eq!(ana.code("show grants for root@localhost"), 1227);
    // Las cuentas y sus permisos globales: sin CREATE USER solo se ve la propia.
    let q = "select grantee, privilege_type, is_grantable, is_role, account_locked \
             from information_schema.user_privileges order by 1, 2";
    let mine = ana.rows(q);
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert!(mine[0].ends_with("|USAGE|NO|NO|NO"), "{mine:?}");
    drop(ana);
    t.ok("create role lector");
    t.ok("create user parada account lock");
    t.ok(&format!("create user jefa identified by '{PW}'"));
    t.ok("grant select, create user on *.* to jefa with grant option");
    // Con él, todas: una fila por permiso global, y `USAGE` si no tiene ninguno.
    let all = t.rows(q);
    assert_eq!(
        all[..5],
        [
            "'ana'@'%'|USAGE|NO|NO|NO",
            "'jefa'@'%'|CREATE USER|YES|NO|NO",
            "'jefa'@'%'|SELECT|YES|NO|NO",
            "'lector'@'%'|USAGE|NO|YES|YES",
            "'parada'@'%'|USAGE|NO|NO|YES",
        ]
    );
    assert_eq!(all.len(), 15, "{all:?}");
    assert!(
        all[5..]
            .iter()
            .all(|r| r.starts_with("'root'@'localhost'|") && r.ends_with("|YES|NO|NO"))
    );
    assert_eq!(all[0], mine[0]);
    {
        let mut jefa = t.user("jefa");
        assert_eq!(jefa.rows(q), all);
    }
    // Un permiso en un esquema no es global: no sale aquí.
    t.ok("grant insert on app.* to ana");
    assert_eq!(t.rows(q), all);
    for sql in [
        "drop user jefa, parada",
        "drop role lector",
        "revoke insert on app.* from ana",
    ] {
        t.ok(sql);
    }
    // Nada cambió.
    assert_eq!(t.rows("select count(*) from item"), ["2"]);
    assert_eq!(t.rows("show tables"), ["item", "secret"]);
}

#[test]
fn table_privileges() {
    let mut t = T::shop();
    t.ok("grant select on app.item to ana");
    let mut ana = t.user("ana");
    // Con algún permiso la tabla se ve; lo demás sigue sin existir para ella.
    ana.ok("use app");
    assert_eq!(ana.rows("select name from item order by id"), ["a", "b"]);
    assert_eq!(ana.rows("show tables"), ["item"]);
    assert_eq!(ana.rows("show databases"), ["app", "information_schema"]);
    assert_eq!(ana.rows("show columns from item").len(), 3);
    assert_eq!(
        ana.rows("select table_name from information_schema.tables"),
        ["item"]
    );
    assert_eq!(ana.rows("explain select * from item").len(), 1);
    assert_eq!(ana.code("select * from secret"), 1146);
    assert_eq!(ana.code("select * from item join secret using (id)"), 1146);
    assert_eq!(ana.code("select (select v from secret) from item"), 1146);
    // Ahora el error es de permiso, no de tabla inexistente.
    for sql in [
        "insert into item values (3, 'c', 1)",
        "update item set price = 0",
        "delete from item",
        "analyze table item",
        "drop table item",
        "alter table item add column x int",
        "create index i on item (name)",
        "explain update item set price = 0",
        "insert into item select * from item",
        "grant select on item to ana",
    ] {
        assert_eq!(ana.code(sql), 1142, "{sql}");
    }
    assert_eq!(ana.code("drop table if exists item"), 1142);
    // INSERT, y lo que necesitan REPLACE y ON DUPLICATE KEY UPDATE.
    drop(ana);
    t.ok("grant insert on app.item to ana");
    let mut ana = t.user("ana");
    ana.ok("use app");
    ana.ok("insert into item values (3, 'c', 30)");
    ana.ok("insert into item select id + 10, name, price from item");
    assert_eq!(ana.code("replace into item values (3, 'c', 31)"), 1142);
    assert_eq!(
        ana.code("insert into item values (3, 'c', 31) on duplicate key update price = 31"),
        1142
    );
    ana.ok("analyze table item");
    // UPDATE: leer columnas pide además SELECT, que aquí tiene.
    drop(ana);
    t.ok("grant update, delete on app.item to ana");
    t.ok("create user bea identified by 'correct horse battery'");
    t.ok("grant update, delete on app.item to bea");
    let mut ana = t.user("ana");
    ana.ok("use app");
    ana.ok("update item set price = price + 1 where id = 1");
    ana.ok("insert into item values (3, 'c', 31) on duplicate key update price = 31");
    ana.ok("replace into item values (3, 'c', 32)");
    ana.ok("delete from item where id > 10");
    assert_eq!(
        ana.rows("select price from item order by id"),
        ["11", "20", "32"]
    );
    drop(ana);
    // Sin SELECT solo se puede escribir a ciegas.
    let mut bea = t.user("bea");
    bea.ok("use app");
    for sql in [
        "update item set price = price + 1",
        "update item set price = 0 where id = 1",
        "update item set price = 0 order by id limit 1",
        "delete from item where id = 3",
        "delete from item order by id limit 1",
        "select * from item",
    ] {
        assert_eq!(bea.code(sql), 1142, "{sql}");
    }
    bea.ok("update item set price = 0");
    bea.ok("delete from item");
    drop(bea);
    assert_eq!(t.rows("select count(*) from item"), ["0"]);
    // REVOKE: quita lo que se pide; sin nada en ese nivel, 1141.
    t.ok("revoke insert, update on app.item from ana");
    assert_eq!(
        t.rows("show grants for ana"),
        ["GRANT SELECT, DELETE ON `app`.`item` TO 'ana'@'%'"]
    );
    t.ok("revoke all on app.item from ana");
    assert_eq!(
        t.rows("show grants for ana"),
        ["GRANT USAGE ON *.* TO 'ana'@'%'"]
    );
    assert_eq!(t.code("revoke select on app.item from ana"), 1141);
    assert_eq!(t.code("revoke select on app.* from ana"), 1141);
    let mut ana = t.user("ana");
    assert_eq!(ana.code("select * from app.item"), 1146);
    drop(ana);
    // A quién y sobre qué: tienen que existir.
    assert_eq!(t.code("grant select on app.item to nadie"), 1396);
    assert_eq!(t.code("grant select on app.no_existe to ana"), 1146);
    assert_eq!(t.code("grant select on item to ana, nadie"), 1396);
    assert_eq!(
        t.rows("show grants for ana"),
        ["GRANT USAGE ON *.* TO 'ana'@'%'"]
    );
    // Lo que no existe aquí no se concede en falso.
    assert_eq!(t.code("grant select (name) on app.item to ana"), 1235);
    assert_eq!(t.code("grant execute on app.* to ana"), 1235);
    assert_eq!(t.code("grant create user on app.* to ana"), 1221);
    assert_eq!(
        t.code("grant select on app.item to ana with admin option"),
        1064
    );
}

#[test]
fn schema_and_global_privileges() {
    let mut t = T::shop();
    t.ok("grant select, create, drop, alter, index, references on app.* to ana");
    let mut ana = t.user("ana");
    ana.ok("use app");
    assert_eq!(ana.rows("show tables"), ["item", "secret"]);
    assert_eq!(ana.rows("select v from secret"), ["42"]);
    assert_eq!(ana.code("insert into secret values (2, 2)"), 1142);
    // DDL en su esquema.
    ana.ok("create table mine (id int primary key, item int,
              constraint to_item foreign key (item) references item (id))");
    ana.ok("alter table mine add column note varchar(10)");
    ana.ok("create index by_note on mine (note)");
    ana.ok("drop index by_note on mine");
    ana.ok("drop table mine");
    assert_eq!(ana.rows("show recyclebin").len(), 1);
    ana.ok("flashback table mine to before drop");
    ana.ok("drop table mine");
    ana.ok("purge table mine");
    assert_eq!(ana.rows("export schema app target 'mysql'").len(), 2);
    // Recuperar pide CREATE y purgar pide DROP en el esquema: con solo leer, no.
    let s = ana.s;
    t.ok("create user lee identified by 'correct horse battery'");
    t.ok("grant select on app.* to lee");
    t.ok("create table tirada (id int primary key)");
    t.ok("drop table tirada");
    let mut lee = t.user("lee");
    lee.ok("use app");
    assert_eq!(lee.code("flashback table tirada to before drop"), 1044);
    assert_eq!(lee.code("purge table tirada"), 1044);
    assert_eq!(lee.rows("show recyclebin").len(), 0);
    drop(lee);
    assert_eq!(t.rows("show recyclebin").len(), 1);
    t.ok("purge recyclebin");
    let mut ana = As { t: &mut t, s };
    // En otro esquema, nada; y crear uno pide CREATE sobre él.
    assert_eq!(ana.code("create database otra"), 1044);
    assert_eq!(ana.code("purge recyclebin"), 1227);
    drop(ana);
    t.ok("create database otra");
    t.ok("create table otra.t (id int primary key)");
    let mut ana = t.user("ana");
    assert_eq!(ana.code("select * from otra.t"), 1146);
    assert_eq!(ana.code("use otra"), 1044);
    assert_eq!(ana.rows("show databases"), ["app", "information_schema"]);
    // Una clave foránea pide REFERENCES sobre la madre.
    drop(ana);
    t.ok("revoke references on app.* from ana");
    let mut ana = t.user("ana");
    ana.ok("use app");
    assert_eq!(
        ana.code("create table kid (id int primary key, item int, foreign key (item) references item (id))"),
        1142
    );
    ana.ok("create table kid (id int primary key, item int)");
    assert_eq!(
        ana.code("alter table kid add foreign key (item) references item (id)"),
        1142
    );
    drop(ana);
    // `ON *` es el esquema actual; ALL en un esquema no incluye CREATE USER.
    t.ok("grant all on * to ana");
    assert_eq!(
        t.rows("show grants for ana"),
        ["GRANT ALL ON `app`.* TO 'ana'@'%'"]
    );
    let mut ana = t.user("ana");
    assert_eq!(ana.code("create user otra"), 1227);
    // Para conceder hace falta GRANT OPTION en ese nivel, y tener lo que se concede.
    assert_eq!(ana.code("grant select on app.* to ana"), 1044);
    drop(ana);
    t.ok("revoke delete on app.* from ana");
    t.ok("grant grant option on app.* to ana");
    t.ok("create user bea identified by 'correct horse battery'");
    let mut ana = t.user("ana");
    ana.ok("grant select, insert on app.item to bea");
    ana.ok("grant select on app.* to bea with grant option");
    assert_eq!(ana.code("grant delete on app.item to bea"), 1142);
    assert_eq!(ana.code("grant select on otra.* to bea"), 1044);
    assert_eq!(ana.code("grant select on *.* to bea"), 1227);
    ana.ok("revoke insert on app.item from bea");
    drop(ana);
    assert_eq!(
        t.rows("show grants for bea"),
        [
            "GRANT SELECT ON `app`.* TO 'bea'@'%' WITH GRANT OPTION",
            "GRANT SELECT ON `app`.`item` TO 'bea'@'%'",
        ]
    );
    // En `*.*` igual: poder conceder y tener otro permiso no basta para conceder este.
    t.ok("create user medio identified by 'correct horse battery'");
    t.ok("grant select, grant option on *.* to medio");
    let mut medio = t.user("medio");
    medio.ok("grant select on *.* to ana");
    assert_eq!(medio.code("grant insert on *.* to ana"), 1227);
    assert_eq!(medio.code("grant select, insert on *.* to ana"), 1227);
    assert_eq!(medio.code("create user otra_mas"), 1227);
    drop(medio);
    t.ok("revoke select on *.* from ana");
    // Global: todo, incluidas las cuentas.
    t.ok("grant all on *.* to bea with grant option");
    let mut bea = t.user("bea");
    assert_eq!(
        bea.rows("show grants")[0],
        "GRANT ALL ON *.* TO 'bea'@'%' WITH GRANT OPTION"
    );
    bea.ok("create user carla");
    bea.ok("grant select on otra.t to carla");
    bea.ok("purge recyclebin");
    assert_eq!(bea.rows("select count(*) from otra.t"), ["0"]);
    assert_eq!(bea.rows("show grants for ana").len(), 1);
    drop(bea);
    // Borrar la cuenta borra sus permisos: otra con el mismo nombre empieza de cero.
    t.ok("drop user bea");
    t.ok("create user bea identified by 'correct horse battery'");
    assert_eq!(
        t.rows("show grants for bea"),
        ["GRANT USAGE ON *.* TO 'bea'@'%'"]
    );
    // Una sesión abierta de una cuenta borrada ya no puede nada.
    t.ok("grant select on app.item to bea");
    let s = t.e.authenticate("bea", "localhost", PW).unwrap();
    t.ok("drop user bea");
    let mut bea = As { t: &mut t, s };
    assert_eq!(bea.code("select * from app.item"), 1146);
}

#[test]
fn roles() {
    let mut t = T::shop();
    t.ok("create role lector, 'editor'@'%'");
    t.ok("grant select on app.* to lector");
    t.ok("grant insert, update on app.item to editor");
    t.ok("grant lector, editor to ana");
    assert_eq!(
        t.rows("show grants for ana"),
        [
            "GRANT USAGE ON *.* TO 'ana'@'%'",
            "GRANT 'lector'@'%', 'editor'@'%' TO 'ana'@'%'",
        ]
    );
    // Un rol no entra, y concedido no está activo hasta que la sesión lo activa.
    assert_eq!(t.login("lector", "localhost", ""), 1045);
    let mut ana = t.user("ana");
    assert_eq!(ana.code("select * from app.item"), 1146);
    ana.ok("set role lector");
    assert_eq!(ana.rows("select count(*) from app.item"), ["2"]);
    assert_eq!(ana.code("insert into app.item values (3, 'c', 1)"), 1142);
    ana.ok("set role all");
    ana.ok("insert into app.item values (3, 'c', 1)");
    ana.ok("set role editor");
    assert_eq!(ana.code("select * from app.item"), 1142);
    ana.ok("set role none");
    assert_eq!(ana.code("select * from app.item"), 1146);
    // Uno que no tiene concedido, o que no existe.
    assert_eq!(ana.code("set role root@localhost"), 3530);
    assert_eq!(ana.code("set role nadie"), 1396);
    // Roles por defecto: los propios sin permisos; se activan al entrar.
    ana.ok("set default role lector to ana");
    assert_eq!(ana.code("set default role lector to root@localhost"), 1227);
    assert_eq!(ana.code("set default role root@localhost to ana"), 3530);
    ana.ok("set role default");
    assert_eq!(ana.rows("select count(*) from app.item"), ["3"]);
    drop(ana);
    let mut ana = t.user("ana");
    assert_eq!(ana.rows("select count(*) from app.item"), ["3"]);
    assert_eq!(ana.code("insert into app.item values (4, 'd', 1)"), 1142);
    // Quitar el rol surte efecto en la sesión abierta, y lo quita de los de defecto.
    let s = ana.s;
    t.ok("revoke lector from ana");
    let mut ana = As { t: &mut t, s };
    assert_eq!(ana.code("select * from app.item"), 1146);
    drop(ana);
    assert_eq!(t.code("revoke lector from ana"), 3530);
    let mut ana = t.user("ana");
    assert_eq!(ana.code("select * from app.item"), 1146);
    drop(ana);
    // SET DEFAULT ROLE ALL y NONE, y borrar un rol lo quita de quien lo tenía.
    t.ok("grant lector to ana");
    t.ok("set default role all to ana");
    let mut ana = t.user("ana");
    ana.ok("insert into app.item values (4, 'd', 1)");
    assert_eq!(ana.rows("select count(*) from app.item"), ["4"]);
    drop(ana);
    t.ok("drop role editor");
    assert_eq!(
        t.rows("show grants for ana")[1],
        "GRANT 'lector'@'%' TO 'ana'@'%'"
    );
    t.ok("set default role none to ana");
    let mut ana = t.user("ana");
    assert_eq!(ana.code("select * from app.item"), 1146);
    drop(ana);
    // Errores.
    assert_eq!(t.code("grant nadie to ana"), 1396);
    assert_eq!(t.code("grant lector to nadie"), 1396);
    assert_eq!(t.code("grant lector to lector"), 3632);
    assert_eq!(t.code("create role lector"), 1396);
    t.ok("create role if not exists lector");
    assert_eq!(t.code("set role all except lector"), 1235);
    let mut ana = t.user("ana");
    assert_eq!(ana.code("grant lector to ana"), 1227);
    assert_eq!(ana.code("create role suyo"), 1227);
}

#[test]
fn prepared_statements_check_privileges_when_they_run() {
    let mut t = T::shop();
    t.ok("grant select on app.item to ana");
    let s = t.e.authenticate("ana", "localhost", PW).unwrap();
    let mut ana = As { t: &mut t, s };
    ana.ok("prepare q from 'select count(*) from app.item'");
    ana.ok("prepare w from 'delete from app.item'");
    assert_eq!(ana.rows("execute q"), ["2"]);
    assert_eq!(ana.code("execute w"), 1142);
    let s = ana.s;
    t.ok("revoke select on app.item from ana");
    t.ok("grant delete on app.item to ana");
    let mut ana = As { t: &mut t, s };
    assert_eq!(ana.code("execute q"), 1142);
    ana.ok("execute w");
    drop(ana);
    assert_eq!(t.rows("select count(*) from item"), ["0"]);
    assert_eq!(t.rows("select count(*) from secret"), ["1"]);
}

/// `kabid reset-root`: quien tiene el nodo en sus manos devuelve la entrada a
/// `root@localhost`, la dejaran como la dejaran, sin tocar a nadie más.
#[test]
fn root_is_restored_however_it_was_left() {
    const NEW: &str = "una contraseña nueva";
    let mut t = T::new();
    t.e.set_now(1_000_000);
    t.ok(&format!("alter user root@localhost identified by '{PW}'"));
    t.ok(&format!(
        "create user ana identified by '{PW}' failed_login_attempts 2 password_lock_time unbounded"
    ));
    t.ok(&format!("create user jefe identified by '{PW}'"));
    t.ok("grant all on *.* to jefe with grant option");
    t.ok("create role lector");
    t.ok("grant lector to root@localhost");

    // Una contraseña corta no vale, y no cambia nada.
    match t.e.restore_root("corta") {
        Err(Failure::Error(e)) => assert_eq!(e.code, 1819),
        other => panic!("{other:?}"),
    }
    assert_eq!(t.login("root", "localhost", PW), 0);

    // Olvidada: la vieja deja de valer y la nueva entra.
    t.e.restore_root(NEW).unwrap();
    assert_eq!(t.login("root", "localhost", PW), 1045);
    assert_eq!(t.login("root", "localhost", NEW), 0);

    // Bloqueada a mano, caducada y con el bloqueo por fallos sin fin.
    t.ok("alter user root@localhost failed_login_attempts 2 password_lock_time unbounded");
    for _ in 0..2 {
        t.login("root", "localhost", "mal");
    }
    assert_eq!(t.login("root", "localhost", NEW), 3955);
    t.user("jefe")
        .ok("alter user root@localhost account lock password expire");
    t.e.restore_root(PW).unwrap();
    let mut s = t.e.authenticate("root", "localhost", PW).unwrap();
    // No nace obligada a cambiar la contraseña.
    t.e.execute(&mut s, "create user nueva", &[]).unwrap();
    t.e.close(s);
    // Su política de bloqueo y sus roles siguen siendo los suyos.
    for _ in 0..2 {
        t.login("root", "localhost", "mal");
    }
    assert_eq!(t.login("root", "localhost", PW), 3955);
    t.e.restore_root(PW).unwrap();
    let grants = t.user("root").rows("show grants");
    assert!(grants.iter().any(|g| g.contains("lector")), "{grants:?}");

    // Sin permisos: los recupera todos, con el de conceder.
    t.user("jefe").ok("revoke all on *.* from root@localhost");
    assert_eq!(t.user("root").code("create user otra"), 1227);
    t.e.restore_root(PW).unwrap();
    let mut root = t.user("root");
    root.ok("create user otra");
    root.ok("grant all on *.* to otra with grant option");

    // Borrada: vuelve a existir.
    t.user("jefe").ok("drop user root@localhost");
    assert_eq!(t.login("root", "localhost", PW), 1045);
    t.e.restore_root(NEW).unwrap();
    assert_eq!(t.login("root", "localhost", NEW), 0);
    t.user("jefe").ok("create user mas");
    let mut s = t.e.authenticate("root", "localhost", NEW).unwrap();
    t.e.execute(&mut s, "grant all on *.* to mas with grant option", &[])
        .unwrap();
    t.e.close(s);

    // Convertida en un rol: vuelve a ser una cuenta.
    t.user("jefe").ok("drop user root@localhost");
    t.user("jefe").ok("create role root@localhost");
    assert_ne!(t.login("root", "localhost", NEW), 0);
    t.e.restore_root(NEW).unwrap();
    assert_eq!(t.login("root", "localhost", NEW), 0);

    // A las demás cuentas no les pasa nada: ni la contraseña ni sus bloqueos.
    assert_eq!(t.login("jefe", "localhost", PW), 0);
    for _ in 0..2 {
        t.login("ana", "localhost", "mal");
    }
    t.e.restore_root(PW).unwrap();
    assert_eq!(t.login("ana", "localhost", PW), 3955);
}

/// Leer una tabla no da permiso para escribirla desde un JOIN o con una subconsulta.
#[test]
fn join_writes_need_the_privilege_on_each_written_table() {
    let mut t = T::shop();
    t.ok("grant select on app.item to ana");
    t.ok("grant select on app.secret to ana");
    let mut ana = t.user("ana");
    ana.ok("use app");
    for sql in [
        "update item i join secret s on s.id = i.id set i.price = s.v",
        "delete i from item i join secret s on s.id = i.id",
        "delete from item where id in (select id from secret)",
        "update item set price = (select v from secret where id = 1)",
    ] {
        assert_eq!(ana.code(sql), 1142, "{sql}");
    }
    drop(ana);
    t.ok("grant update on app.item to ana");
    let mut ana = t.user("ana");
    ana.ok("use app");
    ana.ok("update item i join secret s on s.id = i.id set i.price = s.v");
    assert_eq!(ana.rows("select price from item order by id"), ["42", "20"]);
    ana.ok("update item set price = (select v + 1 from secret where id = 1) where id = 2");
    assert_eq!(ana.rows("select price from item order by id"), ["42", "43"]);
    // Solo la tabla para la que tiene el permiso, y solo ese permiso.
    for sql in [
        "update item i join secret s on s.id = i.id set i.price = 1, s.v = 2",
        "update item i join secret s on s.id = i.id set s.v = 2",
        "delete i from item i join secret s on s.id = i.id",
        "delete from item where id in (select id from secret)",
    ] {
        assert_eq!(ana.code(sql), 1142, "{sql}");
    }
    assert_eq!(ana.rows("select v from secret"), ["42"]);
    drop(ana);
    t.ok("grant delete on app.item to ana");
    let mut ana = t.user("ana");
    ana.ok("use app");
    assert_eq!(
        ana.code("delete i, s from item i join secret s on s.id = i.id"),
        1142
    );
    ana.ok("delete i from item i join secret s on s.id = i.id");
    assert_eq!(ana.rows("select id from item"), ["2"]);
    drop(ana);
    // Una tabla que no puede ver sigue sin existir para ella.
    t.ok("revoke select on app.secret from ana");
    let mut ana = t.user("ana");
    ana.ok("use app");
    assert_eq!(
        ana.code("update item i join secret s on s.id = i.id set i.price = 1"),
        1146
    );
    assert_eq!(
        ana.code("delete from item where id in (select id from secret)"),
        1146
    );
}
