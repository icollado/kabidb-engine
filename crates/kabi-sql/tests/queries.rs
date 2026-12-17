//! Consultas con `JOIN`, agregados, subconsultas y `UNION` (hito 6c).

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
        for sql in [
            "create database app",
            "use app",
            "create table people (id int primary key, name varchar(20) not null, age int,
               city varchar(20), key by_city (city))",
            "insert into people values (1, 'Ana', 30, 'Bilbao'), (2, 'Bea', 25, 'Vitoria'),
               (3, 'Carlos', 41, 'Bilbao'), (4, 'Dani', null, 'Bilbao'), (5, 'Eva', 25, 'Donostia')",
            "create table orders (id int primary key, person int, amount decimal(8,2) not null,
               status varchar(10) not null, key by_person (person))",
            "insert into orders values (10, 1, 10.50, 'paid'), (11, 1, 20.00, 'open'),
               (12, 2, 5.25, 'paid'), (13, 3, 100.00, 'paid'), (14, null, 1.00, 'open'),
               (15, 9, 7.00, 'paid')",
        ] {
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

    fn names(&mut self, sql: &str) -> Vec<String> {
        match self.run(sql) {
            Ok(Outcome::Rows { columns, .. }) => columns.into_iter().map(|c| c.name).collect(),
            other => panic!("{sql}: {other:?}"),
        }
    }

    fn err(&mut self, sql: &str) -> u16 {
        match self.run(sql) {
            Err(Failure::Error(e)) => e.code,
            other => panic!("{sql}: se esperaba un error, da {other:?}"),
        }
    }
}

#[test]
fn aggregates() {
    let mut t = T::new();
    assert_eq!(
        t.rows("select count(*), count(age), sum(age), avg(age), min(age), max(age) from people"),
        ["5|4|121|30.2500|25|41"]
    );
    assert_eq!(
        t.rows(
            "select sum(amount), avg(amount), sum(distinct person), count(distinct person),
                count(distinct status), min(status), max(amount) from orders"
        ),
        ["143.75|23.958333|15|4|2|open|100.00"]
    );
    // SUM de un DOUBLE es DOUBLE; de enteros, DECIMAL.
    assert_eq!(
        t.rows("select sum(age + 0e0), avg(age / 2e0), sum(age) + 1 from people"),
        ["121|15.125|122"]
    );
    // Sin filas hay un grupo: COUNT es 0 y lo demás NULL.
    assert_eq!(
        t.rows("select count(*), sum(age), avg(age), max(name) from people where id > 100"),
        ["0|NULL|NULL|NULL"]
    );
    assert!(
        t.rows("select city, count(*) from people where id > 100 group by city")
            .is_empty()
    );
    assert_eq!(
        t.rows("select count(*) + count(*), count(*) from people"),
        ["10|5"]
    );
    assert_eq!(
        t.names("select count(*), sum(age) total from people"),
        ["COUNT(*)", "total"]
    );
}

#[test]
fn group_by_and_having() {
    let mut t = T::new();
    assert_eq!(
        t.rows("select city, count(*) from people group by city order by city"),
        ["Bilbao|3", "Donostia|1", "Vitoria|1"]
    );
    // Los grupos salen en el orden en que aparecen.
    assert_eq!(
        t.rows("select age, count(*) from people group by age"),
        ["30|1", "25|2", "41|1", "NULL|1"]
    );
    assert_eq!(
        t.rows("select city, count(*) c from people group by city having c > 1"),
        ["Bilbao|3"]
    );
    assert_eq!(
        t.rows(
            "select city from people group by city having count(*) = 1 and max(age) = 25 order by 1"
        ),
        ["Donostia", "Vitoria"]
    );
    // Por posición, por alias y por expresión.
    assert_eq!(
        t.rows("select age, count(*) from people group by 1 order by age"),
        ["NULL|1", "25|2", "30|1", "41|1"]
    );
    assert_eq!(
        t.rows("select upper(city) u, count(*) from people group by u order by u"),
        ["BILBAO|3", "DONOSTIA|1", "VITORIA|1"]
    );
    assert_eq!(
        t.rows("select age > 28, count(*) from people group by age > 28 order by 1"),
        ["NULL|1", "0|2", "1|2"]
    );
    assert_eq!(
        t.rows("select age + 1, city from people group by age, city order by age + 1, city"),
        [
            "NULL|Bilbao",
            "26|Donostia",
            "26|Vitoria",
            "31|Bilbao",
            "42|Bilbao"
        ]
    );
    assert_eq!(
        t.rows("select count(*) from people group by city order by count(*) desc, city"),
        ["3", "1", "1"]
    );
    // Agrupa con la colación de la columna: sin distinguir mayúsculas.
    t.run("insert into people values (6, 'Fer', 50, 'BILBAO')")
        .unwrap();
    assert_eq!(
        t.rows("select city, count(*) from people group by city order by 2 desc limit 1"),
        ["Bilbao|4"]
    );
}

#[test]
fn only_full_group_by() {
    let mut t = T::new();
    for (sql, code) in [
        ("select name, count(*) from people", 1055),
        ("select city, name from people group by city", 1055),
        ("select * from people group by city", 1055),
        ("select city from people group by city having age > 1", 1055),
        ("select city from people group by city order by name", 1055),
        ("select age + 1 from people group by age + 2", 1055),
        ("select * from people where count(*) > 1", 1111),
        ("select sum(count(*)) from people", 1111),
        ("select city from people group by count(*)", 1111),
        ("select * from people p join orders o on count(*) = 1", 1111),
        ("select city from people group by 9", 1054),
        ("select sum(name, age) from people", 1235),
    ] {
        assert_eq!(t.err(sql), code, "{sql}");
    }
}

#[test]
fn distinct() {
    let mut t = T::new();
    assert_eq!(
        t.rows("select distinct city from people order by city"),
        ["Bilbao", "Donostia", "Vitoria"]
    );
    // Sin ORDER BY, en el orden en que aparecen.
    assert_eq!(
        t.rows("select distinct age from people"),
        ["30", "25", "41", "NULL"]
    );
    assert_eq!(
        t.rows("select distinct city, age from people where age = 25 order by 1"),
        ["Donostia|25", "Vitoria|25"]
    );
    assert_eq!(
        t.rows("select distinct status from orders order by 1 desc limit 1"),
        ["paid"]
    );
    assert_eq!(
        t.rows("select distinct upper(city) c from people order by c limit 1 offset 1"),
        ["DONOSTIA"]
    );
    assert_eq!(t.err("select distinct city from people order by age"), 3065);
}

#[test]
fn joins() {
    let mut t = T::new();
    assert_eq!(
        t.rows(
            "select p.name, o.amount from people p join orders o on o.person = p.id order by o.id"
        ),
        ["Ana|10.50", "Ana|20.00", "Bea|5.25", "Carlos|100.00"]
    );
    assert_eq!(
        t.rows("select p.name, o.id from people p left join orders o on o.person = p.id order by p.id, o.id"),
        ["Ana|10", "Ana|11", "Bea|12", "Carlos|13", "Dani|NULL", "Eva|NULL"]
    );
    assert_eq!(
        t.rows("select p.name, o.id from people p right outer join orders o on o.person = p.id order by o.id"),
        ["Ana|10", "Ana|11", "Bea|12", "Carlos|13", "NULL|14", "NULL|15"]
    );
    // Lista con comas y condición en el WHERE.
    assert_eq!(
        t.rows(
            "select p.name, o.id from people p, orders o
                where o.person = p.id and o.status = 'paid' order by o.id"
        ),
        ["Ana|10", "Bea|12", "Carlos|13"]
    );
    assert_eq!(t.rows("select count(*) from people, orders"), ["30"]);
    assert_eq!(
        t.rows("select count(*) from people cross join orders where people.id = 1"),
        ["6"]
    );
    // Una tabla consigo misma.
    assert_eq!(
        t.rows(
            "select a.name, b.name from people a join people b on b.age = a.age and b.id > a.id"
        ),
        ["Bea|Eva"]
    );
    // Tres tablas y un agregado.
    assert_eq!(
        t.rows(
            "select p.city, sum(o.amount), count(distinct q.id) from people p
                join orders o on o.person = p.id join people q on q.city = p.city
                group by p.city order by 1"
        ),
        ["Bilbao|391.50|3", "Vitoria|5.25|1"]
    );
    // JOIN anidado a la derecha.
    assert_eq!(
        t.rows("select p.id, o.id, q.id from people p
                left join (orders o join people q on q.id = o.person and q.age > 28) on o.person = p.id
                where p.id < 3 order by p.id, o.id"),
        ["1|10|1", "1|11|1", "2|NULL|NULL"]
    );
}

/// En un LEFT JOIN, una condición del ON no quita filas de la izquierda; del WHERE, sí.
#[test]
fn outer_join_on_versus_where() {
    let mut t = T::new();
    let q = |on: &str, wh: &str| {
        format!(
            "select p.name, o.id from people p left join orders o on o.person = p.id {on} {wh} order by p.id, o.id"
        )
    };
    assert_eq!(
        t.rows(&q("and o.status = 'open'", "")),
        ["Ana|11", "Bea|NULL", "Carlos|NULL", "Dani|NULL", "Eva|NULL"]
    );
    assert_eq!(t.rows(&q("", "where o.status = 'open'")), ["Ana|11"]);
    // Una condición del ON sobre la tabla de la izquierda tampoco la filtra.
    assert_eq!(
        t.rows(&q("and p.city = 'Vitoria'", "")),
        ["Ana|NULL", "Bea|12", "Carlos|NULL", "Dani|NULL", "Eva|NULL"]
    );
    assert_eq!(t.rows(&q("", "where p.city = 'Vitoria'")), ["Bea|12"]);
    // Las filas sin pareja.
    assert_eq!(
        t.rows(&q("", "where o.id is null")),
        ["Dani|NULL", "Eva|NULL"]
    );
    assert_eq!(
        t.rows("select o.id from people p right join orders o on o.person = p.id where p.id is null order by 1"),
        ["14", "15"]
    );
}

#[test]
fn join_columns_and_names() {
    let mut t = T::new();
    assert_eq!(
        t.names("select * from people p join orders o on o.person = p.id limit 0"),
        [
            "id", "name", "age", "city", "id", "person", "amount", "status"
        ]
    );
    // Un RIGHT JOIN conserva el orden escrito de las columnas.
    assert_eq!(
        t.rows("select * from people p right join orders o on o.person = p.id where o.id = 14"),
        ["NULL|NULL|NULL|NULL|14|NULL|1.00|open"]
    );
    assert_eq!(
        t.names("select o.*, p.name from people p join orders o on o.person = p.id limit 0"),
        ["id", "person", "amount", "status", "name"]
    );
    // USING: la columna común sale una vez.
    t.run("create table a (k int primary key, x int)").unwrap();
    t.run("create table b (k int primary key, y int)").unwrap();
    t.run("insert into a values (1, 10), (2, 20)").unwrap();
    t.run("insert into b values (2, 200), (3, 300)").unwrap();
    assert_eq!(t.names("select * from a join b using (k)"), ["k", "x", "y"]);
    assert_eq!(t.rows("select * from a join b using (k)"), ["2|20|200"]);
    assert_eq!(
        t.rows("select k, a.k, b.k, y from a left join b using (k) order by k"),
        ["1|1|NULL|NULL", "2|2|2|200"]
    );
    assert_eq!(
        t.rows("select k, x, y from a right join b using (k) order by k"),
        ["2|20|200", "3|NULL|300"]
    );
    for (sql, code) in [
        (
            "select id from people p join orders o on o.person = p.id",
            1052,
        ),
        ("select 1 from people p join orders o on person = id", 1052),
        (
            "select 1 from people p join orders o on o.person = p.id where id = 1",
            1052,
        ),
        (
            "select 1 from people p join orders p on 1 = 1 where p.id = 1",
            1052,
        ),
        ("select 1 from a join b using (nope)", 1054),
        (
            "select q.id from people p join orders o on o.person = p.id",
            1054,
        ),
        (
            "select 1 from people p join orders o on o.person = q.id",
            1054,
        ),
        ("select 1 from people p left join orders o", 1064),
    ] {
        assert_eq!(t.err(sql), code, "{sql}");
    }
}

#[test]
fn derived_tables() {
    let mut t = T::new();
    assert_eq!(
        t.rows("select d.city, d.n from (select city, count(*) n from people group by city) d where d.n > 1"),
        ["Bilbao|3"]
    );
    assert_eq!(
        t.rows("select p.name, t.total from people p
                join (select person, sum(amount) total from orders group by person) t on t.person = p.id
                where t.total > 20 order by p.id"),
        ["Ana|30.50", "Carlos|100.00"]
    );
    assert_eq!(t.rows("select * from (select 1 as a, 'x' as b) d"), ["1|x"]);
    assert_eq!(t.rows("select count(*) from (select distinct city from people) d, (select 1 x union select 2) e"), ["6"]);
    // No ve la consulta de fuera (no es LATERAL), y sus columnas no se pueden repetir.
    assert_eq!(
        t.err("select (select n from (select p.id as n) d) from people p"),
        1054
    );
    assert_eq!(t.err("select * from (select id, id from people) d"), 1060);
    assert_eq!(t.err("select * from people p join (select o.id from orders o where o.person = p.id) d on 1 = 1"), 1054);
}

#[test]
fn scalar_and_exists_subqueries() {
    let mut t = T::new();
    assert_eq!(
        t.rows("select name, (select count(*) from orders o where o.person = p.id) n from people p order by id"),
        ["Ana|2", "Bea|1", "Carlos|1", "Dani|0", "Eva|0"]
    );
    assert_eq!(
        t.rows("select name from people where age = (select max(age) from people)"),
        ["Carlos"]
    );
    assert_eq!(
        t.rows("select (select count(*) from people) + 1, (select name from people where id = 99)"),
        ["6|NULL"]
    );
    assert_eq!(
        t.rows(
            "select name from people p
                where exists (select 1 from orders o where o.person = p.id and o.status = 'open')"
        ),
        ["Ana"]
    );
    assert_eq!(
        t.rows(
            "select name from people p
                where not exists (select 1 from orders o where o.person = p.id) order by id"
        ),
        ["Dani", "Eva"]
    );
    // Dos niveles: la de dentro usa la de fuera del todo.
    assert_eq!(
        t.rows("select name from people p where exists (
                  select 1 from orders o where o.person = p.id and exists (
                    select 1 from people q where q.city = p.city and q.id <> p.id and o.amount > 15))
                order by id"),
        ["Ana", "Carlos"]
    );
    // En HAVING, en ORDER BY y sobre las claves de un GROUP BY.
    assert_eq!(
        t.rows(
            "select city from people group by city
                having count(*) > (select count(*) from orders where status = 'open')"
        ),
        ["Bilbao"]
    );
    assert_eq!(
        t.rows("select name from people p order by (select count(*) from orders o where o.person = p.id) desc, id limit 2"),
        ["Ana", "Bea"]
    );
    assert_eq!(
        t.rows(
            "select city, (select count(*) from orders o join people q on q.id = o.person
                              where q.city = people.city) from people group by city order by city"
        ),
        ["Bilbao|3", "Donostia|0", "Vitoria|1"]
    );
    assert_eq!(t.err("select (select id from people)"), 1242);
    assert_eq!(
        t.err("select name from people where age = (select age from people)"),
        1242
    );
    assert_eq!(
        t.err("select (select id, name from people where id = 1)"),
        1241
    );
    assert_eq!(t.err("select (select nope from orders) from people"), 1054);
    assert_eq!(t.err("select city, (select count(*) from orders o where o.person = people.id) from people group by city"), 1054);
}

/// IN con subconsulta sigue la lógica de tres valores.
#[test]
fn in_subqueries() {
    let mut t = T::new();
    assert_eq!(
        t.rows("select name from people where id in (select person from orders) order by id"),
        ["Ana", "Bea", "Carlos"]
    );
    // Con un NULL en la subconsulta, NOT IN nunca es cierto.
    assert!(
        t.rows("select name from people where id not in (select person from orders)")
            .is_empty()
    );
    assert_eq!(
        t.rows("select name from people where id not in (select person from orders where person is not null) order by id"),
        ["Dani", "Eva"]
    );
    assert_eq!(
        t.rows(
            "select 1 in (select person from orders), 7 in (select person from orders),
                7 in (select person from orders where person is not null),
                null in (select person from orders), null in (select 1 from people where 1 = 0),
                7 not in (select person from orders where person is not null)"
        ),
        ["1|NULL|0|NULL|0|1"]
    );
    // Correlacionada, y con la colación de la columna.
    assert_eq!(
        t.rows("select name from people p where 'paid' in (select status from orders o where o.person = p.id) order by id"),
        ["Ana", "Bea", "Carlos"]
    );
    assert_eq!(
        t.rows("select count(*) from people where 'BILBAO' in (select city from people)"),
        ["5"]
    );
    assert_eq!(
        t.rows("select name from people where age + 1 in (select max(age) + 1 from people)"),
        ["Carlos"]
    );
    assert_eq!(
        t.rows("select city from people group by city having max(age) in (select 41) "),
        ["Bilbao"]
    );
    assert_eq!(t.err("select 1 in (select id, name from people)"), 1241);
}

#[test]
fn unions() {
    let mut t = T::new();
    assert_eq!(
        t.rows("select id from people where id < 3 union select person from orders where person < 3 order by 1"),
        ["1", "2"]
    );
    assert_eq!(
        t.rows("select id from people where id < 3 union all select person from orders where person < 3 order by 1"),
        ["1", "1", "1", "2", "2"]
    );
    // Los tipos se unifican y las columnas toman el nombre de la primera consulta.
    assert_eq!(t.rows("select 1 as x union select 'a'"), ["1", "a"]);
    assert_eq!(t.names("select 1 as x union select 'a'"), ["x"]);
    assert_eq!(
        t.rows("select 1 union select 1.5 union select 1"),
        ["1.0", "1.5"]
    );
    assert_eq!(
        t.rows(
            "select name from people union select status from orders order by name desc limit 2"
        ),
        ["paid", "open"]
    );
    assert_eq!(
        t.rows("(select id from people order by id desc limit 2) union all (select id from orders order by id limit 1)"),
        ["5", "4", "10"]
    );
    assert_eq!(
        t.rows("select count(*) from (select city from people union select status from orders) u"),
        ["5"]
    );
    assert_eq!(
        t.rows("select 'bilbao' union select city from people where id = 1"),
        ["bilbao"]
    );
    assert_eq!(
        t.rows("select name from people where id in (select 1 union select 3) order by 1"),
        ["Ana", "Carlos"]
    );
    assert_eq!(t.rows("select 1 union all select 1 union select 1"), ["1"]);
    assert_eq!(
        t.rows("select 1 union select 1 union all select 1"),
        ["1", "1"]
    );
    assert_eq!(t.err("select 1 union select 1, 2"), 1222);
    assert_eq!(
        t.err("select id from people union select id from orders order by id + 1"),
        1054
    );
    assert_eq!(
        t.err("select id from people union select id from orders for update"),
        1235
    );
}

#[test]
fn insert_from_a_query() {
    let mut t = T::new();
    t.run("create table stats (city varchar(20) primary key, n int, total decimal(10,2))")
        .unwrap();
    let r = t
        .run(
            "insert into stats select p.city, count(distinct p.id), sum(o.amount) from people p
              left join orders o on o.person = p.id group by p.city",
        )
        .unwrap();
    assert_eq!(r, Outcome::Done { affected: 3 });
    assert_eq!(
        t.rows("select * from stats order by city"),
        ["Bilbao|3|130.50", "Donostia|1|NULL", "Vitoria|1|5.25"]
    );
}

/// Un JOIN por una columna con índice no recorre la tabla interior: la busca por su
/// clave con el valor de cada fila exterior. Sin índice, la lee una sola vez.
#[test]
fn joins_use_the_inner_index() {
    let mut t = T::new();
    t.run("create table big (id int primary key, v int, w int, key by_w (w))")
        .unwrap();
    let values: Vec<String> = (0..600)
        .map(|i| format!("({i}, {}, {})", i % 7, i % 50))
        .collect();
    t.run(&format!("insert into big values {}", values.join(", ")))
        .unwrap();
    t.run("analyze table big").unwrap();
    let read = |t: &mut T, sql: &str, want: &[&str]| {
        let before = t.e.stats();
        assert_eq!(t.rows(sql), want, "{sql}");
        let after = t.e.stats();
        (
            after.rows_read - before.rows_read,
            after.full_scans - before.full_scans,
        )
    };
    // Por la clave primaria de la interior: 5 filas de people y una de big por cada una.
    assert_eq!(
        read(
            &mut t,
            "select count(*), sum(b.v) from people p join big b on b.id = p.id",
            &["5|15"]
        ),
        (10, 1)
    );
    // La condición del JOIN escrita en el WHERE vale igual. `people` no tiene
    // estadísticas: al entrar en un join se leen sus 5 filas una vez (muestreo) y se
    // filtran en memoria; de `big` se leen las dos que casan.
    assert_eq!(
        read(
            &mut t,
            "select count(*) from people p, big b where b.id = p.id + 100 and p.id > 3",
            &["2"]
        ),
        (7, 1)
    );
    // Por un índice secundario: 12 filas de big por la fila de people que queda.
    assert_eq!(
        read(
            &mut t,
            "select count(*) from people p join big b on b.w = p.id where p.id = 2",
            &["12"]
        ),
        (17, 1)
    );
    // Subconsulta correlacionada: lo mismo.
    assert_eq!(
        read(
            &mut t,
            "select count(*) from people p where exists (select 1 from big b where b.id = p.id)",
            &["5"]
        ),
        (10, 1)
    );
    // Sin índice para la condición, la tabla interior se lee una vez, no una por fila.
    assert_eq!(
        read(
            &mut t,
            "select count(*) from people p join big b on b.v = p.id",
            &["429"]
        ),
        (605, 2)
    );
    // Una subconsulta que no depende de fuera se ejecuta una vez.
    assert_eq!(
        read(
            &mut t,
            "select count(*) from big where v = (select min(id) from people)",
            &["86"]
        ),
        (605, 2)
    );
    // Una condición del WHERE sobre la tabla de la izquierda baja a su lectura.
    assert_eq!(
        read(
            &mut t,
            "select count(*) from big b left join people p on p.id = b.v where b.id = 3",
            &["1"]
        ),
        (2, 0)
    );
}

/// Una subconsulta depende de fuera aunque solo lo haga a través de otra que lleva
/// dentro, o del lado izquierdo de un IN: no se puede ejecutar una sola vez.
#[test]
fn indirectly_correlated_subqueries_run_per_row() {
    let mut t = T::new();
    assert_eq!(
        t.rows(
            "select name from people p where exists (
                  select 1 from orders o where o.id = 10 and exists (
                    select 1 from people q where q.id = p.id and q.age > 28))
                order by id"
        ),
        ["Ana", "Carlos"]
    );
    assert_eq!(
        t.rows(
            "select name from people p where exists (
                  select 1 from orders o where o.id = 10 and p.age in (select 30))"
        ),
        ["Ana"]
    );
    assert_eq!(
        t.rows("select name, (select (select p.age + 1)) from people p where id < 3 order by id"),
        ["Ana|31", "Bea|26"]
    );
}

#[test]
fn nested_order_and_limit_are_pending() {
    let mut t = T::new();
    assert_eq!(
        t.err("(select id from people order by id limit 2) order by id desc"),
        1235
    );
    assert_eq!(t.err("(select id from people limit 2) limit 1"), 1235);
}

/// En GROUP BY, una columna de la tabla gana a un alias con su mismo nombre (en ORDER BY
/// es al revés).
#[test]
fn group_by_prefers_the_column_over_an_alias() {
    let mut t = T::new();
    // Agrupa por la columna `name`, así que `city` queda fuera del grupo.
    assert_eq!(
        t.err("select city as name, count(*) from people group by name"),
        1055
    );
    assert_eq!(
        t.rows("select city as town, count(*) from people group by town order by town"),
        ["Bilbao|3", "Donostia|1", "Vitoria|1"]
    );
}
