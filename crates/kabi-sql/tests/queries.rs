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
fn intersections_and_differences() {
    let mut t = T::new();
    // Las ciudades son Bilbao (3), Vitoria y Donostia; las personas con pedido, 1, 1, 2,
    // 3, NULL y 9.
    assert_eq!(
        t.rows("select id from people intersect select person from orders order by 1"),
        ["1", "2", "3"]
    );
    assert_eq!(
        t.rows("select id from people except select person from orders order by 1"),
        ["4", "5"]
    );
    assert_eq!(
        t.rows("select person from orders except select id from people order by 1"),
        ["NULL", "9"]
    );
    // Sin ALL, cada fila sale una vez; con ALL cuentan las repeticiones.
    assert_eq!(
        t.rows("select city from people intersect select 'Bilbao'"),
        ["Bilbao"]
    );
    assert_eq!(
        t.rows("select city from people intersect all (select 'Bilbao' union all select 'Bilbao')"),
        ["Bilbao", "Bilbao"]
    );
    assert_eq!(
        t.rows("select city from people except all select 'Bilbao' order by 1"),
        ["Bilbao", "Bilbao", "Donostia", "Vitoria"]
    );
    assert_eq!(
        t.rows("select city from people except select 'Bilbao' order by 1"),
        ["Donostia", "Vitoria"]
    );
    assert_eq!(
        t.rows("select person from orders except all select 1 order by 1"),
        ["NULL", "1", "2", "3", "9"]
    );
    // Un NULL es igual a otro, como en DISTINCT.
    assert_eq!(
        t.rows("select age from people intersect select null"),
        ["NULL"]
    );
    assert_eq!(
        t.rows("select person from orders except select null order by 1"),
        ["1", "2", "3", "9"]
    );
    // La colación decide qué es igual, y queda la fila de la izquierda.
    assert_eq!(
        t.rows("select city from people where id = 1 intersect select 'BILBAO'"),
        ["Bilbao"]
    );
    // INTERSECT liga más fuerte que UNION y EXCEPT, que van de izquierda a derecha.
    assert_eq!(
        t.rows("select 1 union select 2 intersect select 3 order by 1"),
        ["1"]
    );
    assert_eq!(
        t.rows("(select 1 union select 2) intersect select 2"),
        ["2"]
    );
    assert_eq!(t.rows("select 1 union select 2 except select 1"), ["2"]);
    assert_eq!(t.rows("select 1 except select 1 union select 1"), ["1"]);
    // Los tipos se unifican como en una unión.
    assert_eq!(t.rows("select 1 intersect select 1.0"), ["1.0"]);
    assert_eq!(t.names("select 1 as x except select 2"), ["x"]);
    // En una subconsulta, en una tabla derivada, con orden y límite.
    assert_eq!(
        t.rows("select name from people where id in (select id from people except select person from orders) order by 1"),
        ["Dani", "Eva"]
    );
    assert_eq!(
        t.rows(
            "select count(*) from (select city from people intersect select city from people) c"
        ),
        ["3"]
    );
    assert_eq!(
        t.rows("select id from people except select person from orders order by id desc limit 1"),
        ["5"]
    );
    assert_eq!(t.err("select 1 intersect select 1, 2"), 1222);
    assert_eq!(t.err("select 1 except select 1, 2"), 1222);
    assert_eq!(
        t.err("select id from people intersect select id from orders for update"),
        1235
    );
    let plan = t.rows("explain select id from people except all select person from orders");
    assert!(plan[0].contains("Except all"), "{plan:?}");
    let plan = t.rows("explain select id from people intersect select person from orders");
    assert!(plan[0].contains("Intersect distinct"), "{plan:?}");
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

#[test]
fn common_table_expressions() {
    let mut t = T::new();
    assert_eq!(
        t.rows(
            "with c as (select id, name from people where age > 26) select name from c order by 1"
        ),
        ["Ana", "Carlos"]
    );
    // Su lista de columnas las renombra.
    assert_eq!(
        t.rows("with c (i, n) as (select id, name from people) select n from c where i = 2"),
        ["Bea"]
    );
    assert_eq!(
        t.names("with c (i, n) as (select id, name from people) select * from c"),
        ["i", "n"]
    );
    // Cada una ve las anteriores, y se puede nombrar varias veces.
    assert_eq!(
        t.rows("with a as (select 1 x), b as (select x + 1 y from a) select y from b"),
        ["2"]
    );
    assert_eq!(
        t.rows("with c as (select id from people where id < 3) select count(*) from c a join c b"),
        ["4"]
    );
    assert_eq!(
        t.rows("with c as (select id from people) select a.id from c a join c b on b.id = a.id + 3 order by 1"),
        ["1", "2"]
    );
    // Tapa a la tabla del mismo nombre, salvo que se nombre con su esquema.
    assert_eq!(
        t.rows("with people as (select 7 id) select id from people"),
        ["7"]
    );
    assert_eq!(
        t.rows("with people as (select 7 id) select count(*) from app.people"),
        ["5"]
    );
    // Antes de definirse, su nombre es el de la tabla.
    assert_eq!(
        t.rows(
            "with people as (select id from people where id > 3) select id from people order by 1"
        ),
        ["4", "5"]
    );
    // En una subconsulta y en una tabla derivada; las de fuera se ven desde dentro, y
    // una de dentro tapa a la de fuera.
    assert_eq!(
        t.rows("select (with c as (select 5 v) select v from c)"),
        ["5"]
    );
    assert_eq!(
        t.rows("select v from (with c as (select 1 v) select v from c) d"),
        ["1"]
    );
    assert_eq!(
        t.rows("with c as (select 2 v) select (select v from c), (select max(v) from (select v from c) d)"),
        ["2|2"]
    );
    assert_eq!(
        t.rows("with c as (select 2 v) select (with c as (select 3 v) select v from c), (select v from c)"),
        ["3|2"]
    );
    assert_eq!(
        t.rows("with c as (select id from people) select name from people where id in (select id from c where id > 4)"),
        ["Eva"]
    );
    // Con operaciones entre consultas, orden y límite.
    assert_eq!(
        t.rows("with c as (select 1 x union select 2) select x from c except select 1"),
        ["2"]
    );
    assert_eq!(
        t.rows("with c as (select id from people order by id desc limit 2) select id from c order by id"),
        ["4", "5"]
    );
    // En un INSERT.
    t.run("create table picked (id int primary key)").unwrap();
    t.run("insert into picked with c as (select id from people where age = 25) select id from c")
        .unwrap();
    assert_eq!(t.rows("select id from picked order by 1"), ["2", "5"]);
    // No ve la consulta de fuera, como una tabla derivada.
    assert_eq!(
        t.err("select (with c as (select people.id) select * from c) from people"),
        1054
    );
    assert_eq!(t.err("with c (a) as (select 1, 2) select * from c"), 1353);
    assert_eq!(t.err("with c as (select 1 a, 2 a) select * from c"), 1060);
    assert_eq!(
        t.err("with c (a, A) as (select 1, 2) select * from c"),
        1060
    );
    assert_eq!(
        t.err("with c as (select 1), C as (select 2) select 1"),
        1066
    );
    // Una que se define después no existe todavía, y sin RECURSIVE tampoco ella misma.
    assert_eq!(
        t.err("with a as (select * from b), b as (select 1) select * from a"),
        1146
    );
    assert_eq!(t.err("with c as (select * from c) select * from c"), 1146);
    // Fuera de la consulta ya no existe.
    assert_eq!(
        t.err("select (with c as (select 1 v) select v from c), (select v from c)"),
        1146
    );
    let plan = t.rows("explain with c as (select id from people) select * from c");
    assert!(plan.join("\n").contains("Materialize CTE c"), "{plan:?}");
}

#[test]
fn recursive_table_expressions() {
    let mut t = T::new();
    assert_eq!(
        t.rows("with recursive n (i) as (select 1 union all select i + 1 from n where i < 5) select i from n"),
        ["1", "2", "3", "4", "5"]
    );
    assert_eq!(
        t.rows("with recursive n (i) as (select 1 union all select i + 1 from n where i < 100) select sum(i), count(*) from n"),
        ["5050|100"]
    );
    // Nombrada dos veces en la consulta: se calcula una vez.
    assert_eq!(
        t.rows("with recursive n (i) as (select 1 union all select i + 1 from n where i < 3) select a.i, b.i from n a join n b on b.i = a.i + 1 order by 1"),
        ["1|2", "2|3"]
    );
    // Un árbol: los que cuelgan de alguien, con su nivel y su camino.
    for sql in [
        "create table tree (id int primary key, parent int, name varchar(20), key by_parent (parent))",
        "insert into tree values (1, null, 'raíz'), (2, 1, 'a'), (3, 1, 'b'), (4, 2, 'a1'), (5, 4, 'a11'), (6, 3, 'b1')",
    ] {
        t.run(sql).unwrap();
    }
    assert_eq!(
        t.rows(
            "with recursive d (id, level, path) as (
               select id, 0, cast(name as char) from tree where parent is null
               union all
               select c.id, d.level + 1, concat(d.path, '/', c.name) from d join tree c on c.parent = d.id)
             select id, level, path from d order by path"
        ),
        ["1|0|raíz", "2|1|raíz/a", "4|2|raíz/a/a1", "5|3|raíz/a/a1/a11", "3|1|raíz/b", "6|2|raíz/b/b1"]
    );
    // Hacia arriba: de una hoja a la raíz, con la expresión a la derecha del JOIN.
    assert_eq!(
        t.rows(
            "with recursive up as (
               select id, parent from tree where id = 5
               union all
               select p.id, p.parent from tree p join up on p.id = up.parent)
             select id from up"
        ),
        ["5", "4", "2", "1"]
    );
    // Un grafo con un ciclo: UNION para porque no repite filas; UNION ALL no para.
    for sql in [
        "create table edges (a int, b int, primary key (a, b))",
        "insert into edges values (1, 2), (2, 3), (3, 1), (3, 4)",
    ] {
        t.run(sql).unwrap();
    }
    assert_eq!(
        t.rows("with recursive r (n) as (select 1 union select e.b from edges e join r on e.a = r.n) select n from r order by 1"),
        ["1", "2", "3", "4"]
    );
    assert_eq!(
        t.err("with recursive r (n) as (select 1 union all select e.b from edges e join r on e.a = r.n) select n from r"),
        3636
    );
    // El tope de vueltas es de la sesión: la última vuelta, la que no da filas, cuenta.
    t.run("set cte_max_recursion_depth = 10").unwrap();
    assert_eq!(
        t.rows("with recursive n (i) as (select 1 union all select i + 1 from n where i < 10) select count(*) from n"),
        ["10"]
    );
    assert_eq!(
        t.err("with recursive n (i) as (select 1 union all select i + 1 from n where i < 11) select count(*) from n"),
        3636
    );
    t.run("set cte_max_recursion_depth = 0").unwrap();
    assert_eq!(
        t.err("with recursive n (i) as (select 1 union all select i + 1 from n where i < 2) select * from n"),
        3636
    );
    // Sin recursión no hay vueltas que contar.
    assert_eq!(
        t.rows("with recursive n (i) as (select 1 union all select 2) select count(*) from n"),
        ["2"]
    );
    t.run("set cte_max_recursion_depth = default").unwrap();
    assert_eq!(t.rows("select @@cte_max_recursion_depth"), ["1000"]);
    // Los tipos son los de la parte ancla: lo que da la recursiva se convierte.
    assert_eq!(
        t.rows("with recursive n (i) as (select 1 union all select i + 0.5 from n where i < 3) select i from n"),
        ["1", "2", "3"]
    );
    assert_eq!(
        t.rows("with recursive s (v) as (select 'a' union all select concat(v, 'a') from s where length(v) < 3) select v from s"),
        ["a", "aa", "aaa"]
    );
    // Varias consultas ancla y varias recursivas: cada vuelta ve las filas de la anterior.
    assert_eq!(
        t.rows(
            "with recursive n (i) as (
               select 1 union all select 10
               union all select i + 1 from n where i < 3
               union all select i + 100 from n where i = 10)
             select i from n order by 1"
        ),
        ["1", "2", "3", "10", "110"]
    );
    // Con RECURSIVE, una que no se nombra a sí misma es una expresión cualquiera.
    assert_eq!(
        t.rows("with recursive c as (select 1 v), n (i) as (select v from c union all select i + 1 from n where i < 2) select i from n"),
        ["1", "2"]
    );
    // En una subconsulta que depende de fuera se calcula una sola vez.
    assert_eq!(
        t.rows("with recursive n (i) as (select 1 union all select i + 1 from n where i < 5) select name from people p where exists (select 1 from n where n.i = p.id and p.age > 26) order by 1"),
        ["Ana", "Carlos"]
    );
    // Lo que no se admite.
    let n = "with recursive n (i) as";
    assert_eq!(
        t.err(&format!("{n} (select i + 1 from n) select * from n")),
        3573
    );
    assert_eq!(
        t.err(&format!(
            "{n} (select i + 1 from n union all select 1) select * from n"
        )),
        3574
    );
    assert_eq!(
        t.err(&format!(
            "{n} (select 1 union all select i + 1 from n union all select 2) select * from n"
        )),
        3574
    );
    assert_eq!(
        t.err(&format!(
            "{n} (select 1 union all select max(i) from n) select * from n"
        )),
        3575
    );
    assert_eq!(
        t.err(&format!(
            "{n} (select 1 union all select i from n group by i) select * from n"
        )),
        3575
    );
    assert_eq!(
        t.err(&format!("{n} (select 1 union all select p.id from people p left join n on n.i = p.id) select * from n")),
        3576
    );
    assert_eq!(
        t.err(&format!("{n} (select 1 union all select n.i from n right join people p on n.i = p.id) select * from n")),
        3576
    );
    assert_eq!(
        t.err(&format!(
            "{n} (select 1 union all select a.i from n a join n b) select * from n"
        )),
        3577
    );
    assert_eq!(
        t.err(&format!("{n} (select 1 union all select 2 from dual where exists (select 1 from n)) select * from n")),
        3577
    );
    assert_eq!(
        t.err(&format!(
            "{n} (select 1 union all select i from (select i from n) d) select * from n"
        )),
        3577
    );
    assert_eq!(
        t.err(&format!("{n} (select 1 union all select i + 1 from n where i < 3 union select 9 from n) select * from n")),
        1235
    );
    assert_eq!(
        t.err(&format!(
            "{n} (select 1 union all select distinct i from n) select * from n"
        )),
        1235
    );
    assert_eq!(
        t.err(&format!(
            "{n} (select 1 intersect select i from n) select * from n"
        )),
        1235
    );
    assert_eq!(
        t.err(&format!(
            "{n} (select 1 union all select i + 1 from n where i < 3 limit 2) select * from n"
        )),
        1235
    );
    assert_eq!(
        t.err(&format!(
            "{n} (select 1 union all select i, i from n) select * from n"
        )),
        1222
    );
    let plan = t.rows(&format!(
        "explain {n} (select 1 union all select i + 1 from n where i < 3) select * from n"
    ));
    let plan = plan.join("\n");
    assert!(plan.contains("Materialize recursive CTE n"), "{plan}");
    assert!(plan.contains("Repeat until convergence"), "{plan}");
}

#[test]
fn window_functions() {
    let mut t = T::new();
    // Las edades son 30, 25, 41, NULL y 25; por ciudad, Bilbao (1, 3 y 4), Vitoria (2)
    // y Donostia (5).
    assert_eq!(
        t.rows("select id, row_number() over (order by id desc) from people order by id"),
        ["1|5", "2|4", "3|3", "4|2", "5|1"]
    );
    assert_eq!(
        t.rows("select id, row_number() over (partition by city order by id) rn from people order by id"),
        ["1|1", "2|1", "3|2", "4|3", "5|1"]
    );
    // Las filas iguales en el orden comparten puesto: RANK deja hueco y DENSE_RANK no.
    assert_eq!(
        t.rows("select id, rank() over w, dense_rank() over w from people window w as (order by age) order by id"),
        ["1|4|3", "2|2|2", "3|5|4", "4|1|1", "5|2|2"]
    );
    assert_eq!(
        t.rows("select id, percent_rank() over w, cume_dist() over w from people window w as (order by age) order by id"),
        ["1|0.75|0.8", "2|0.25|0.6", "3|1|1", "4|0|0.2", "5|0.25|0.6"]
    );
    assert_eq!(
        t.rows("select percent_rank() over (), cume_dist() over () from people where id = 1"),
        ["0|1"]
    );
    assert_eq!(
        t.rows("select ntile(2) over w, ntile(3) over w, ntile(7) over w from people window w as (order by id) order by id"),
        ["1|1|1", "1|1|2", "1|2|3", "2|2|4", "2|3|5"]
    );
    // LAG y LEAD: la fila de antes o de después en la partición, o el valor por defecto.
    assert_eq!(
        t.rows("select id, lag(id) over w, lead(id, 2, 0) over w, lag(id, 0) over w from people window w as (order by id) order by id"),
        ["1|NULL|3|1", "2|1|4|2", "3|2|5|3", "4|3|0|4", "5|4|0|5"]
    );
    assert_eq!(
        t.rows("select id, lag(name, 1, '-') over (partition by city order by id) from people order by id"),
        ["1|-", "2|-", "3|Ana", "4|Carlos", "5|-"]
    );
    // El valor por defecto se calcula en la fila actual, y un NULL de verdad se queda.
    assert_eq!(
        t.rows("select id, lead(age, 1, id * 100) over (order by id) from people order by id"),
        ["1|25", "2|41", "3|NULL", "4|25", "5|500"]
    );
    // Sin marco escrito, con ORDER BY llega hasta la última fila igual a la actual.
    assert_eq!(
        t.rows(
            "select id, first_value(name) over w,
               last_value(name) over (w rows between unbounded preceding and unbounded following),
               nth_value(name, 2) over w
             from people window w as (partition by city order by id) order by id"
        ),
        [
            "1|Ana|Dani|NULL",
            "2|Bea|Bea|NULL",
            "3|Ana|Dani|Carlos",
            "4|Ana|Dani|Carlos",
            "5|Eva|Eva|NULL"
        ]
    );
    assert_eq!(
        t.rows("select id, last_value(id) over (order by age), sum(id) over (order by age) from people order by id"),
        ["1|1|12", "2|5|11", "3|3|15", "4|4|4", "5|5|11"]
    );
    // Agregados: acumulados, por partición y sobre todas las filas.
    assert_eq!(
        t.rows("select id, sum(amount) over (order by id) from orders order by id"),
        [
            "10|10.50",
            "11|30.50",
            "12|35.75",
            "13|135.75",
            "14|136.75",
            "15|143.75"
        ]
    );
    assert_eq!(
        t.rows("select id, sum(amount) over (partition by status), count(*) over (partition by status) from orders order by id"),
        ["10|122.75|4", "11|21.00|2", "12|122.75|4", "13|122.75|4", "14|21.00|2", "15|122.75|4"]
    );
    assert_eq!(
        t.rows("select count(*) over (), count(person) over (), max(amount) over (), avg(id) over () from orders limit 1"),
        ["6|5|100.00|12.5000"]
    );
    // Marcos ROWS: cuentan filas.
    assert_eq!(
        t.rows("select id, sum(amount) over (order by id rows between 1 preceding and 1 following) from orders order by id"),
        ["10|30.50", "11|35.75", "12|125.25", "13|106.25", "14|108.00", "15|8.00"]
    );
    assert_eq!(
        t.rows("select id, max(amount) over (order by id rows 1 preceding), min(amount) over (order by id rows between current row and unbounded following) from orders order by id"),
        ["10|10.50|1.00", "11|20.00|1.00", "12|20.00|1.00", "13|100.00|1.00", "14|100.00|1.00", "15|7.00|7.00"]
    );
    // Un marco sin filas: la suma es NULL y la cuenta, cero.
    assert_eq!(
        t.rows("select id, sum(amount) over w, count(*) over w, first_value(id) over w from orders window w as (order by id rows between 2 preceding and 1 preceding) order by id limit 2"),
        ["10|NULL|0|NULL", "11|10.50|1|10"]
    );
    assert_eq!(
        t.rows("select id, count(*) over (order by id rows between 1 following and 2 following) from orders order by id"),
        ["10|2", "11|2", "12|2", "13|2", "14|1", "15|0"]
    );
    // Marcos RANGE con un número: comparan valores de la clave, y una fila con la clave
    // a NULL solo tiene en su marco a las que también la tienen.
    assert_eq!(
        t.rows("select id, sum(id) over (order by age range between 5 preceding and current row) from people order by id"),
        ["1|8", "2|7", "3|3", "4|4", "5|7"]
    );
    assert_eq!(
        t.rows("select id, sum(id) over (order by age desc range between 5 preceding and current row) from people order by id"),
        ["1|1", "2|8", "3|3", "4|4", "5|8"]
    );
    assert_eq!(
        t.rows("select id, sum(id) over (order by age range between 1 following and 10 following) from people order by id"),
        ["1|NULL", "2|1", "3|NULL", "4|4", "5|1"]
    );
    assert_eq!(
        t.rows("select id, count(*) over (order by age desc range between 11 following and unbounded following) from people order by id"),
        ["1|1", "2|1", "3|4", "4|1", "5|1"]
    );
    assert_eq!(
        t.rows("select id, count(*) over (order by amount range between 5 preceding and 5 following) from orders order by id"),
        ["10|2", "11|1", "12|3", "13|1", "14|2", "15|3"]
    );
    // Sobre una consulta agrupada: ve los grupos y sus agregados.
    assert_eq!(
        t.rows("select city, count(*), sum(count(*)) over (), rank() over (order by count(*) desc) from people group by city order by city"),
        ["Bilbao|3|5|1", "Donostia|1|5|2", "Vitoria|1|5|2"]
    );
    // En el ORDER BY, y dentro de una expresión.
    assert_eq!(
        t.rows("select id from people order by row_number() over (order by age desc, id)"),
        ["3", "1", "2", "5", "4"]
    );
    assert_eq!(
        t.rows("select row_number() over (order by id) * 10 + row_number() over (order by id) from people order by 1 limit 2"),
        ["11", "22"]
    );
    // Una ventana con nombre se hereda: quien hereda añade el orden o el marco.
    assert_eq!(
        t.rows("select id, sum(id) over (w order by id) from people window w as (partition by city) order by id"),
        ["1|1", "2|2", "3|4", "4|8", "5|5"]
    );
    assert_eq!(
        t.rows("select id, sum(id) over (v rows 1 preceding) from people window w as (partition by city), v as (w order by id) order by id"),
        ["1|1", "2|2", "3|4", "4|7", "5|5"]
    );
    // Con DISTINCT, en una tabla derivada (los primeros de cada grupo) y sin filas.
    assert_eq!(
        t.rows("select distinct count(*) over (partition by city) from people order by 1"),
        ["1", "3"]
    );
    assert_eq!(
        t.rows("select id from (select id, row_number() over (partition by city order by age desc) rn from people) d where rn = 1 order by id"),
        ["2", "3", "5"]
    );
    assert_eq!(
        t.rows("select row_number() over (), sum(id) over () from people where id > 99"),
        Vec::<String>::new()
    );
    let plan =
        t.rows("explain select row_number() over (partition by city order by id) from people");
    assert!(
        plan.join("\n")
            .contains("Window: ROW_NUMBER (1 partition key(s), 1 order key(s))"),
        "{plan:?}"
    );
}

#[test]
fn window_functions_refuse_what_they_cannot_do() {
    let mut t = T::new();
    // Solo en la lista de selección y en el ORDER BY, y no una dentro de otra.
    for sql in [
        "select id from people where row_number() over () = 1",
        "select count(*) from people group by row_number() over ()",
        "select city from people group by city having rank() over () = 1",
        "select row_number() over () rn from people group by rn",
        "select row_number() over () rn from people group by city having rn = 1",
        "select sum(row_number() over ()) over () from people",
        "select row_number() over (order by rank() over ()) from people",
        "select * from people a join people b on row_number() over () = 1",
        "update people set age = row_number() over ()",
        "delete from people where row_number() over () = 1",
    ] {
        assert_eq!(t.err(sql), 3593, "{sql}");
    }
    assert_eq!(t.err("select row_number() from people"), 1064);
    // Ventanas con nombre.
    let w = "select row_number() over";
    assert_eq!(t.err(&format!("{w} w from people")), 3579);
    assert_eq!(t.err(&format!("{w} (w) from people")), 3579);
    assert_eq!(t.err(&format!("{w} () from people window v as (w)")), 3579);
    assert_eq!(
        t.err(&format!("{w} () from people window w as (), W as ()")),
        3591
    );
    assert_eq!(
        t.err(&format!("{w} () from people window a as (b), b as (a)")),
        3580
    );
    assert_eq!(
        t.err(&format!(
            "{w} (w partition by id) from people window w as (order by id)"
        )),
        3581
    );
    assert_eq!(
        t.err(&format!(
            "{w} (w) from people window w as (rows unbounded preceding)"
        )),
        3582
    );
    assert_eq!(
        t.err(&format!(
            "{w} (w order by id) from people window w as (order by id)"
        )),
        3583
    );
    // Una ventana con nombre se comprueba aunque nadie la use.
    assert_eq!(
        t.err("select 1 from people window w as (order by nope)"),
        1054
    );
    // Marcos.
    let f = |frame: &str| format!("select sum(id) over (order by id {frame}) from people");
    assert_eq!(
        t.err(&f(
            "rows between unbounded following and unbounded following"
        )),
        3584
    );
    assert_eq!(
        t.err(&f("rows between current row and unbounded preceding")),
        3585
    );
    assert_eq!(t.err(&f("rows between current row and 1 preceding")), 3586);
    assert_eq!(t.err(&f("rows between 1 following and current row")), 3586);
    assert_eq!(
        t.err("select sum(id) over (range 1 preceding) from people"),
        3587
    );
    assert_eq!(
        t.err("select sum(id) over (order by id, age range 1 preceding) from people"),
        3587
    );
    assert_eq!(
        t.err("select sum(id) over (order by name range 1 preceding) from people"),
        3589
    );
    assert_eq!(
        t.err("select sum(id) over (order by cast('2020-01-01' as date) range 1 preceding) from people"),
        1235
    );
    // Sin número, RANGE vale con cualquier orden.
    assert_eq!(
        t.rows("select count(*) over (order by name range between current row and unbounded following) from people order by 1 desc limit 1"),
        ["5"]
    );
    // Argumentos.
    assert_eq!(t.err("select ntile(0) over () from people"), 1210);
    assert_eq!(t.err("select ntile(id) over () from people"), 1210);
    assert_eq!(t.err("select nth_value(id, 0) over () from people"), 1210);
    assert_eq!(t.err("select lag(id, -1) over () from people"), 1210);
    assert_eq!(t.err("select lag(id, null) over () from people"), 1210);
    assert_eq!(t.err("select ntile() over () from people"), 1582);
    assert_eq!(t.err("select rank(id) over () from people"), 1582);
    assert_eq!(t.err("select lag(id, 1, 2, 3) over () from people"), 1582);
    // Sobre una consulta agrupada solo ve los grupos.
    assert_eq!(
        t.err("select city, row_number() over (order by id) from people group by city"),
        1055
    );
    assert_eq!(t.err("select sum((select 1)) over () from people"), 1235);
    assert_eq!(
        t.err("with recursive n (i) as (select 1 union all select row_number() over () from n) select * from n"),
        3575
    );
}

impl T {
    /// Filas que cambió una sentencia.
    fn done(&mut self, sql: &str) -> u64 {
        match self.run(sql) {
            Ok(Outcome::Done { affected }) => affected,
            other => panic!("{sql}: {other:?}"),
        }
    }
}

#[test]
fn updates_of_several_tables() {
    let mut t = T::new();
    // Cada fila se escribe una vez, aunque el JOIN la dé varias: Ana tiene dos pedidos.
    assert_eq!(
        t.done("update people p join orders o on o.person = p.id set p.age = p.age + 1"),
        3
    );
    assert_eq!(
        t.rows("select id, age from people order by id"),
        ["1|31", "2|26", "3|42", "4|NULL", "5|25"]
    );
    // Dos tablas a la vez: una persona y sus dos pedidos.
    assert_eq!(
        t.done("update people p join orders o on o.person = p.id set p.city = 'X', o.status = 'done' where p.id = 1"),
        3
    );
    assert_eq!(t.rows("select city from people where id = 1"), ["X"]);
    assert_eq!(
        t.rows("select id from orders where status = 'done' order by id"),
        ["10", "11"]
    );
    // Lo que ya tiene ese valor no cuenta.
    assert_eq!(
        t.done("update people p join orders o on o.person = p.id set p.city = 'X', o.status = 'done' where p.id = 1"),
        0
    );
    // Cada asignación ve las anteriores, también las de la otra tabla.
    assert_eq!(
        t.done("update people p join orders o on o.person = p.id set o.amount = p.age, p.age = 0 where o.id = 12"),
        2
    );
    assert_eq!(t.rows("select amount from orders where id = 12"), ["26.00"]);
    assert_eq!(
        t.done("update people p join orders o on o.person = p.id set p.age = 7, o.amount = p.age where o.id = 13"),
        2
    );
    assert_eq!(t.rows("select amount from orders where id = 13"), ["7.00"]);
    // Con comas y la condición en el WHERE; el nombre de la tabla vale si no hay alias.
    assert_eq!(
        t.done("update people, orders set orders.status = people.name where orders.person = people.id and people.id = 3"),
        1
    );
    assert_eq!(
        t.rows("select status from orders where id = 13"),
        ["Carlos"]
    );
    // Sin calificar, si solo una tabla tiene esa columna.
    assert_eq!(
        t.done("update people p join orders o on o.person = p.id set amount = 1 where p.id = 2"),
        1
    );
    assert_eq!(
        t.err("update people p join orders o on o.person = p.id set id = 1"),
        1052
    );
    // LEFT JOIN: quien no tiene pareja no tiene fila que escribir en la otra tabla.
    assert_eq!(
        t.done("update people p left join orders o on o.person = p.id set p.city = 'solo', o.status = 'nadie' where o.id is null"),
        2
    );
    assert_eq!(
        t.rows("select id from people where city = 'solo' order by id"),
        ["4", "5"]
    );
    assert_eq!(
        t.rows("select count(*) from orders where status = 'nadie'"),
        ["0"]
    );
    // Una tabla derivada da valores, pero no se escribe.
    assert_eq!(
        t.done("update people p join (select person, count(*) n from orders group by person) c on c.person = p.id set p.age = c.n"),
        3
    );
    assert_eq!(
        t.rows("select id, age from people where id < 4 order by id"),
        ["1|2", "2|1", "3|1"]
    );
    assert_eq!(
        t.err("update people p join (select 1 as id) c on c.id = p.id set c.id = 2"),
        1288
    );
    assert_eq!(
        t.err("update people p join information_schema.tables t on t.table_name = p.name set t.table_name = 'x'"),
        1288
    );
    // La misma tabla dos veces, con dos alias: cada alias escribe sus columnas.
    assert_eq!(
        t.done("update people a join people b on b.id = a.id + 1 set a.name = 'primero', b.city = 'segundo' where a.id = 1"),
        2
    );
    assert_eq!(
        t.rows("select id, name, city from people where id < 3 order by id"),
        ["1|primero|X", "2|Bea|segundo"]
    );
    // DEFAULT, y los errores de siempre.
    assert_eq!(
        t.done(
            "update people p join orders o on o.person = p.id set o.person = default where p.id = 2"
        ),
        1
    );
    assert_eq!(t.rows("select person from orders where id = 12"), ["NULL"]);
    assert_eq!(
        t.err("update people p join orders o on o.person = p.id set o.status = default"),
        1364
    );
    assert_eq!(
        t.err("update people p join orders o on o.person = p.id set p.nope = 1"),
        1054
    );
    assert_eq!(
        t.err("update people p join orders o on o.person = p.id set o.amount = 'abc'"),
        1366
    );
    assert_eq!(
        t.err("update people p join orders o on o.person = p.id set p.age = count(*)"),
        1111
    );
    assert_eq!(
        t.err("update people p join orders o on o.person = p.id set p.age = 1 order by p.id"),
        1221
    );
    assert_eq!(
        t.err("update people p join orders o on o.person = p.id set p.age = 1 limit 1"),
        1221
    );
    // Si falla a medias, no queda nada escrito.
    assert_eq!(
        t.err("update people p join orders o on o.person = p.id set p.city = 'roto', o.amount = 1 / (o.id - 11)"),
        1365
    );
    assert_eq!(
        t.rows("select count(*) from people where city = 'roto'"),
        ["0"]
    );
    let plan = t.rows("explain update people p join orders o on o.person = p.id set p.age = 1");
    assert!(plan[0].contains("Update"), "{plan:?}");
}

#[test]
fn deletes_of_several_tables() {
    let mut t = T::new();
    // Los pedidos de la gente de Bilbao: 10 y 11 (Ana) y 13 (Carlos).
    assert_eq!(
        t.done("delete o from orders o join people p on p.id = o.person where p.city = 'Bilbao'"),
        3
    );
    assert_eq!(
        t.rows("select id from orders order by id"),
        ["12", "14", "15"]
    );
    assert_eq!(t.rows("select count(*) from people"), ["5"]);
    // De las dos tablas a la vez.
    assert_eq!(
        t.done("delete p, o from people p join orders o on o.person = p.id where p.id = 2"),
        2
    );
    assert_eq!(t.rows("select count(*) from people where id = 2"), ["0"]);
    assert_eq!(t.rows("select id from orders order by id"), ["14", "15"]);
    // La forma con USING, y los pedidos sin persona.
    assert_eq!(
        t.done(
            "delete from o using orders o left join people p on p.id = o.person where p.id is null"
        ),
        2
    );
    assert_eq!(t.rows("select count(*) from orders"), ["0"]);
    // Quien no tiene pareja en un LEFT JOIN no tiene fila que borrar en la otra tabla.
    assert_eq!(
        t.done("delete p, o from people p left join orders o on o.person = p.id where p.id = 5"),
        1
    );
    assert_eq!(t.rows("select id from people order by id"), ["1", "3", "4"]);
    // Sin alias, por el nombre de la tabla; con `.*` detrás, lo mismo.
    assert_eq!(
        t.done("delete people.* from people, (select 4 as id) d where people.id = d.id"),
        1
    );
    assert_eq!(
        t.done("delete from app.people using people where id = 3"),
        1
    );
    // Hay que nombrarla por su alias, estar en el FROM y ser una tabla.
    assert_eq!(
        t.err("delete people from people p join orders o on o.person = p.id"),
        1109
    );
    assert_eq!(t.err("delete x from people p, orders o"), 1109);
    assert_eq!(t.err("delete other.p from people p, orders o"), 1109);
    assert_eq!(t.err("delete p, P from people p, orders o"), 1066);
    assert_eq!(
        t.err("delete d from people p, (select 1 as id) d where d.id = p.id"),
        1288
    );
    assert_eq!(
        t.err("delete p from people p, orders o order by p.id"),
        1221
    );
    assert_eq!(t.err("delete p from people p, orders o limit 1"), 1221);
    let plan = t.rows("explain delete p from people p join orders o on o.person = p.id");
    assert!(plan[0].contains("Delete"), "{plan:?}");
}

#[test]
fn writes_with_subqueries() {
    let mut t = T::new();
    assert_eq!(
        t.done("delete from orders where person in (select id from people where city = 'Vitoria')"),
        1
    );
    assert_eq!(t.rows("select count(*) from orders where id = 12"), ["0"]);
    // Una subconsulta que depende de la fila, en el SET y en el WHERE.
    assert_eq!(
        t.done(
            "update people set age = (select count(*) from orders o where o.person = people.id)
             where exists (select 1 from orders o where o.person = people.id)"
        ),
        2
    );
    assert_eq!(
        t.rows("select id, age from people order by id"),
        ["1|2", "2|25", "3|1", "4|NULL", "5|25"]
    );
    // Puede leer la tabla que escribe: ve lo de antes de la sentencia.
    assert_eq!(
        t.done("update people set age = (select max(age) from people) where id < 4"),
        2
    );
    assert_eq!(
        t.rows("select id, age from people order by id"),
        ["1|25", "2|25", "3|25", "4|NULL", "5|25"]
    );
    t.run("update people set age = id * 10").unwrap();
    assert_eq!(
        t.done("delete from people where age > (select avg(age) from people)"),
        2
    );
    assert_eq!(t.rows("select id from people order by id"), ["1", "2", "3"]);
    // Con orden y límite: el pedido más caro de los de alguien que existe.
    assert_eq!(
        t.done("delete from orders where person in (select id from people) order by amount desc limit 1"),
        1
    );
    assert_eq!(
        t.rows("select id from orders order by id"),
        ["10", "11", "14", "15"]
    );
    assert_eq!(
        t.done("update orders set status = 'last' where person in (select id from people) order by id desc limit 1"),
        1
    );
    assert_eq!(
        t.rows("select id from orders where status = 'last'"),
        ["11"]
    );
    // Cada asignación ve las anteriores, como sin subconsultas.
    assert_eq!(
        t.done("update people set age = 1, name = concat('n', age), city = (select 'x') where id in (select 2)"),
        1
    );
    assert_eq!(
        t.rows("select age, name, city from people where id = 2"),
        ["1|n1|x"]
    );
    // Con alias, y una subconsulta en el ORDER BY.
    assert_eq!(
        t.done("delete from orders o where o.amount < (select 2) order by (select o.id) limit 5"),
        1
    );
    assert_eq!(t.rows("select count(*) from orders where id = 14"), ["0"]);
    assert_eq!(
        t.err("update people set age = (select id from people)"),
        1242
    );
    assert_eq!(
        t.err("delete from people where id in (select nope from orders)"),
        1054
    );
    assert_eq!(
        t.err("delete from people where id in (select 1) order by count(*)"),
        1111
    );
    // Si falla a medias, no queda nada escrito.
    assert_eq!(
        t.err("update people set name = 'roto', age = 1 / (id - (select 2))"),
        1365
    );
    assert_eq!(
        t.rows("select count(*) from people where name = 'roto'"),
        ["0"]
    );
    let plan = t.rows("explain delete from people where id in (select person from orders)");
    assert!(plan.join("\n").contains("Subquery (IN"), "{plan:?}");
}

#[test]
fn safe_updates_ask_for_a_key_in_every_written_table() {
    let mut t = T::new();
    t.run("set sql_safe_updates = 1").unwrap();
    // La tabla que se escribe se recorrería entera.
    assert_eq!(
        t.err("delete from orders where person in (select id from people)"),
        1175
    );
    assert_eq!(
        t.err("update people p join orders o on o.status = p.name set p.age = 1"),
        1175
    );
    assert_eq!(
        t.err("delete o from orders o join people p on p.id + 0 = o.person + 0 where p.id = 1"),
        1175
    );
    assert_eq!(t.rows("select count(*) from orders"), ["6"]);
    // Con LIMIT, o leyéndola por una clave, sí.
    assert_eq!(
        t.done("delete from orders where person in (select id from people where id = 2) limit 10"),
        1
    );
    assert_eq!(
        t.done("update people p join orders o on p.id = o.person set p.age = 1 where o.id = 10"),
        1
    );
    assert_eq!(
        t.done("delete o from orders o join people p on o.person = p.id where p.id = 3"),
        1
    );
    assert_eq!(
        t.done("delete from orders where id = 11 and exists (select 1 from people)"),
        1
    );
    // Con un JOIN externo el orden de las tablas es el escrito: valen las condiciones
    // de cada una.
    assert_eq!(
        t.done(
            "update people p left join orders o on o.person = p.id set p.age = 2 where p.id = 4"
        ),
        1
    );
    assert_eq!(
        t.err("update people p left join orders o on o.person = p.id set p.age = 3 where p.name = 'Dani'"),
        1175
    );
}

#[test]
fn a_join_write_sees_the_last_committed_row() {
    let mut t = T::new();
    let mut other = t.e.session();
    t.e.execute(&mut other, "use app", &[]).unwrap();
    // La transacción ya tiene su instantánea cuando otra sesión cambia la fila.
    t.run("begin").unwrap();
    assert_eq!(t.rows("select age from people where id = 1"), ["30"]);
    t.e.execute(&mut other, "update people set age = 99 where id = 1", &[])
        .unwrap();
    // La escritura bloquea la fila y parte de su última versión.
    assert_eq!(
        t.done("update people p join orders o on o.person = p.id set p.name = concat(p.name, p.age) where o.id = 10"),
        1
    );
    assert_eq!(t.rows("select name from people where id = 1"), ["Ana99"]);
    // Y si ya no cumple la condición, no se toca.
    t.e.execute(
        &mut other,
        "update orders set status = 'gone' where id = 12",
        &[],
    )
    .unwrap();
    assert_eq!(
        t.done("delete o from orders o join people p on p.id = o.person where o.status = 'paid' and p.id = 2"),
        0
    );
    t.run("commit").unwrap();
    assert_eq!(t.rows("select status from orders where id = 12"), ["gone"]);
}

/// El modo seguro mira si la sentencia busca por una clave, no el acceso que el
/// optimizador elige: en una tabla de una fila, recorrerla es más barato.
#[test]
fn safe_updates_do_not_depend_on_the_plan() {
    let mut t = T::new();
    for sql in [
        "create table one (id int primary key, v int, w int, key by_w (w))",
        "insert into one values (1, 1, 1)",
        "analyze table one",
        "set sql_safe_updates = 1",
    ] {
        t.run(sql).unwrap();
    }
    let plan = t.rows("explain select * from one where id = 1");
    assert!(plan.join("\n").contains("Table scan"), "{plan:?}");
    assert_eq!(t.done("update one set v = 2 where id = 1"), 1);
    assert_eq!(t.done("update one set v = 3 where w >= 1"), 1);
    assert_eq!(
        t.done("update one set v = 4 where id in (select 1) and id = 1"),
        1
    );
    assert_eq!(t.err("update one set v = 5 where v = 4"), 1175);
    assert_eq!(t.err("update one set v = 5 where id + 0 = 1"), 1175);
    // Un índice descendente sirve para una igualdad, no para un rango.
    t.run("create index by_v on one (v desc)").unwrap();
    assert_eq!(t.err("update one set w = 2 where v >= 4"), 1175);
    assert_eq!(t.done("update one set w = 2 where v = 4"), 1);
    assert_eq!(t.err("delete from one"), 1175);
    // En un JOIN vale la condición que une las tablas, se lean en el orden que se lean.
    for sql in [
        "create table two (id int primary key, one_id int)",
        "insert into two values (1, 1)",
        "analyze table two",
    ] {
        t.run(sql).unwrap();
    }
    assert_eq!(
        t.done("update one join two on two.one_id = one.id set one.v = 9"),
        1
    );
    assert_eq!(
        t.done("update two join one on two.one_id = one.id set one.v = 8"),
        1
    );
    assert_eq!(
        t.err("update one join two on two.one_id = one.id set two.one_id = 1, one.v = 7"),
        1175
    );
    assert_eq!(t.done("delete from one where id = 1"), 1);
}

/// Con la subconsulta solo en el orden, la sentencia también va por el planificador.
#[test]
fn an_order_with_a_subquery_goes_through_the_planner() {
    let mut t = T::new();
    assert_eq!(
        t.done("delete from orders order by (select amount) desc limit 1"),
        1
    );
    assert_eq!(t.rows("select count(*) from orders where id = 13"), ["0"]);
    assert_eq!(
        t.done("update people set age = 0 order by (select id) desc limit 2"),
        2
    );
    assert_eq!(
        t.rows("select id from people where age = 0 order by id"),
        ["4", "5"]
    );
}

/// Una fila que el JOIN da varias veces se escribe una: con los valores de la primera.
#[test]
fn a_row_joined_twice_is_written_once() {
    let mut t = T::new();
    assert_eq!(
        t.rows("select o.id from people p join orders o on o.person = p.id where p.id = 1"),
        ["10", "11"]
    );
    assert_eq!(
        t.done("update people p join orders o on o.person = p.id set p.age = o.id where p.id = 1"),
        1
    );
    assert_eq!(t.rows("select age from people where id = 1"), ["10"]);
}

/// Un valor mayor en la columna AUTO_INCREMENT adelanta el contador, también desde un
/// UPDATE de varias tablas.
#[test]
fn a_join_update_moves_the_auto_increment_counter() {
    let mut t = T::new();
    t.run("create table seq (id int auto_increment primary key, v int)")
        .unwrap();
    t.run("insert into seq (v) values (1)").unwrap();
    assert_eq!(
        t.done("update seq s join (select 50 as n) d set s.id = d.n"),
        1
    );
    t.run("insert into seq (v) values (2)").unwrap();
    assert_eq!(t.rows("select id from seq order by id"), ["50", "51"]);
}

/// Una expresión de un WITH se calcula una vez, la lean cuantos la lean.
#[test]
fn a_table_expression_is_computed_once() {
    let mut t = T::new();
    let plan = t.rows(
        "explain analyze with c as (select id from people) \
         select a.id, (select count(*) from c) from c a join c b on b.id = a.id",
    );
    let reads: Vec<&str> = plan[0]
        .lines()
        .filter(|l| l.contains("Table scan on people"))
        .collect();
    assert_eq!(reads.len(), 3, "{plan:?}");
    for line in reads {
        assert!(line.contains("actual rows=5 loops=1"), "{line}");
    }
}

/// La tabla de trabajo de una expresión recursiva cambia en cada vuelta: lo que se
/// lee de ella no se guarda, tampoco su tabla hash.
#[test]
fn the_working_table_is_read_again_every_turn() {
    let mut t = T::new();
    let sql = "with recursive r (n) as (select id from people union all \
               select r.n + 10 from (select 1 k union all select 11 union all select 21) d \
               join r on r.n = d.k) select * from r";
    let plan = t.rows(&format!("explain {sql}"));
    assert!(plan[0].contains("Hash lookup on r"), "{plan:?}");
    assert_eq!(t.rows(sql), ["1", "2", "3", "4", "5", "11", "21", "31"]);
}

/// Entre valores iguales para la colación, MIN da el primero y MAX el último, también
/// como funciones de ventana.
#[test]
fn min_and_max_of_equal_values() {
    let mut t = T::new();
    let d = "(select 'a' x union all select 'A' union all select 'á') d";
    assert_eq!(t.rows(&format!("select min(x), max(x) from {d}")), ["a|á"]);
    assert_eq!(
        t.rows(&format!(
            "select min(x) over (), max(x) over () from {d} limit 1"
        )),
        ["a|á"]
    );
}
