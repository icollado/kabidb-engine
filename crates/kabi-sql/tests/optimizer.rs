//! Estadísticas, optimizador por coste, hash join y `EXPLAIN` (hito 6d).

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

    /// El plan, línea a línea.
    fn plan(&mut self, sql: &str) -> Vec<String> {
        let rows = self.rows(&format!("explain {sql}"));
        assert_eq!(rows.len(), 1);
        rows[0].lines().map(str::to_string).collect()
    }

    /// Filas leídas del almacén y recorridos completos de una consulta.
    fn read(&mut self, sql: &str, want: &[&str]) -> (u64, u64) {
        let before = self.e.stats();
        assert_eq!(self.rows(sql), want, "{sql}");
        let after = self.e.stats();
        (
            after.rows_read - before.rows_read,
            after.full_scans - before.full_scans,
        )
    }

    /// Tabla `name (id, a, b, c)` con `n` filas: `a = id % 2`, `b = id % 100`, y
    /// `c = id % 10` sin índice.
    fn table(&mut self, name: &str, n: usize) {
        self.ok(&format!(
            "create table {name} (id int primary key, a int, b int, c int,
               key by_a (a), key by_b (b))"
        ));
        let values: Vec<String> = (0..n)
            .map(|i| format!("({i}, {}, {}, {})", i % 2, i % 100, i % 10))
            .collect();
        if n > 0 {
            self.ok(&format!("insert into {name} values {}", values.join(", ")));
        }
    }
}

#[test]
fn analyze_table_reports_and_persists() {
    let mut t = T::new();
    t.table("t", 10);
    t.table("u", 0);
    let est = |t: &mut T| t.plan("select * from t where a = 1")[0].clone();
    // Sin estadísticas: 1.000 filas, y una igualdad deja la décima parte.
    assert!(est(&mut t).ends_with("rows=100)"), "{}", est(&mut t));
    // Y una igualdad sobre la clave primaria completa, una fila.
    assert_eq!(
        t.plan("select * from t where id = 3"),
        [
            "-> Filter: (`id` = 3)  (cost=2.05 rows=1)",
            "    -> Single-row index lookup on t using PRIMARY (`id` = 3)  (cost=2.05 rows=1)",
        ]
    );
    assert_eq!(t.rows("analyze table t"), ["app.t|analyze|status|OK"]);
    assert!(est(&mut t).ends_with("rows=5)"), "{}", est(&mut t));
    assert_eq!(
        t.rows("analyze local table app.t, u"),
        ["app.t|analyze|status|OK", "app.u|analyze|status|OK"]
    );
    assert_eq!(t.code("analyze table nope"), 1146);
    assert_eq!(t.code("analyze table nope.t"), 1049);
    assert_eq!(t.code("analyze table t update histogram on a"), 1235);
    assert_eq!(t.code("analyze table t drop histogram on a"), 1235);
    assert_eq!(t.code("analyze t"), 1064);
    // Son de cuando se analizó: no cambian solas.
    t.ok("insert into t values (100, 1, 1, 1), (101, 1, 1, 1)");
    assert!(est(&mut t).ends_with("rows=5)"));
    // Se guardan en la transacción: un ROLLBACK las deshace.
    t.ok("begin");
    t.ok("analyze table t");
    assert!(est(&mut t).ends_with("rows=7)"), "{}", est(&mut t));
    t.ok("rollback");
    assert!(est(&mut t).ends_with("rows=5)"));
    // Una tabla vacía analizada cuenta como una fila, no como mil.
    assert_eq!(
        t.plan("select * from u")[0],
        "-> Table scan on u  (cost=1.05 rows=1)"
    );
}

#[test]
fn the_selective_index_wins_with_statistics() {
    let mut t = T::new();
    t.table("big", 1000);
    // Sin estadísticas los dos índices parecen iguales: se usa el primero, que lee la
    // mitad de la tabla.
    let sql = "select count(*) from big where a = 1 and b = 7";
    assert_eq!(t.read(sql, &["10"]), (500, 0));
    t.ok("analyze table big");
    assert_eq!(t.read(sql, &["10"]), (10, 0));
    assert_eq!(
        t.read("select count(*) from big where b = 7 and a = 1", &["10"]),
        (10, 0)
    );
    // Un valor que no está en el histograma: no se espera ninguna fila.
    assert_eq!(
        t.read("select count(*) from big where b = 500", &["0"]),
        (0, 0)
    );
    // Un rango que coge casi todo se lee recorriendo la tabla, no por el índice.
    assert_eq!(
        t.read("select count(*) from big where a >= 0", &["1000"]),
        (1000, 1)
    );
    assert_eq!(
        t.read("select count(*) from big where b < 95", &["950"]),
        (1000, 1)
    );
    // Uno estrecho, por el índice. El límite es inclusivo: lee también `b = 2` y el
    // filtro lo quita.
    assert_eq!(
        t.read("select count(*) from big where b < 2", &["20"]),
        (30, 0)
    );
    assert_eq!(
        t.read(
            "select count(*) from big where b between 3 and 4 and a = 0",
            &["10"]
        ),
        (20, 0)
    );
    // NOT BETWEEN no es un rango, y una columna contra otra de la misma fila no es una
    // clave.
    assert_eq!(
        t.read(
            "select count(*) from big where b not between 3 and 96",
            &["60"]
        ),
        (1000, 1)
    );
    assert_eq!(
        t.read("select count(*) from big where a = c", &["200"]),
        (1000, 1)
    );
    assert_eq!(
        t.read("select count(*) from big where 3 > b", &["30"]),
        (40, 0)
    );
    // La clave primaria completa es una fila, con o sin estadísticas.
    assert_eq!(
        t.read("select c from big where id = 77 and a = 1", &["7"]),
        (1, 0)
    );
    // UPDATE y DELETE eligen igual.
    let before = t.e.stats();
    t.ok("update big set c = 99 where a = 1 and b = 7");
    t.ok("delete from big where b = 8 and a = 0");
    let after = t.e.stats();
    assert_eq!(after.rows_read - before.rows_read, 20);
    assert_eq!(t.rows("select count(*) from big where c = 99"), ["10"]);
    assert_eq!(t.rows("select count(*) from big"), ["990"]);
}

#[test]
fn joins_run_in_the_cheapest_order() {
    let mut t = T::new();
    t.table("big", 1000);
    t.table("small", 5);
    t.ok("analyze table big, small");
    // Escrito con la grande primero: se empieza por la pequeña y se busca en la grande
    // por su índice.
    for sql in [
        "select count(*) from big b, small s where b.b = s.id",
        "select count(*) from big b join small s on b.b = s.id",
        "select count(*) from small s join big b on s.id = b.b",
    ] {
        assert_eq!(t.read(sql, &["50"]), (55, 1), "{sql}");
    }
    assert_eq!(
        t.plan("select count(*) from big b join small s on b.b = s.id"),
        [
            "-> Aggregate  (cost=118 rows=1)",
            "    -> Nested loop inner join  (cost=115 rows=50)",
            "        -> Table scan on s  (cost=5.25 rows=5)",
            "        -> Filter: (`b` = `s.id`)  (cost=108 rows=10)",
            "            -> Index lookup on b using by_b (`b` = `s.id`)  (cost=108 rows=10)",
        ]
    );
    // Una condición sobre la grande que deja una fila da la vuelta al orden.
    assert_eq!(
        t.read(
            "select s.c from small s join big b on b.b = s.id where b.id = 3",
            &["3"]
        ),
        (2, 0)
    );
    // Las columnas salen en el orden escrito, se ejecute como se ejecute.
    assert_eq!(
        t.rows("select * from big b join small s on b.b = s.id where s.id = 3 and b.id < 200"),
        ["3|1|3|3|3|1|3|3", "103|1|3|3|3|1|3|3"]
    );
    assert_eq!(
        t.rows("select * from big join small using (id) where small.id = 3"),
        ["3|1|3|3|1|3|3"]
    );
    assert_eq!(
        t.rows("select s.*, b.id from big b join small s on b.b = s.id where b.id = 104"),
        ["4|0|4|4|104"]
    );
    // Tres tablas: la del medio enlaza las otras dos.
    assert_eq!(
        t.read(
            "select count(*) from big x, big y, small s where x.id = y.b and y.b = s.id",
            &["50"]
        ),
        (105, 1)
    );
    // Las tablas de dentro de un JOIN externo también se ordenan.
    assert_eq!(
        t.read(
            "select count(*), count(z.id) from big b join small s on b.b = s.id
               left join small z on z.id = s.a + 4",
            &["50|30"]
        ),
        (60, 2)
    );
    // Una condición ON con una subconsulta filtra el resultado del grupo.
    assert_eq!(
        t.rows(
            "select count(*) from small s join big b on b.id = s.id
               and exists (select 1 from small x where x.id = b.a + 4)"
        ),
        ["3"]
    );
    // Un grupo dentro de una subconsulta que depende de fuera.
    for (op, want) in [("=", "5"), ("<>", "0")] {
        assert_eq!(
            t.rows(&format!(
                "select count(*) from small o where exists (
                   select 1 from big b join small s on s.id = b.c
                    where b.b = o.id + 10 and s.a {op} o.a)"
            )),
            [want],
            "{op}"
        );
    }
    // Lo de fuera queda detrás de las tablas del grupo ya puestas.
    assert_eq!(
        t.rows(
            "select o.id, (select count(*) from big b join small s on s.id = b.c
                            where s.c = o.id + 1 and b.a = o.a),
                    (select count(*) from big b join small s on s.id = b.c
                            where s.c = o.id + 1 and b.a <> o.a)
               from small o order by 1"
        ),
        ["0|0|100", "1|0|100", "2|0|100", "3|0|100", "4|0|0"]
    );
    // Un ON ve solo sus dos lados, estén donde estén en el FROM.
    assert_eq!(
        t.rows("select count(*) from small x, big b join small s on s.id = b.b where x.id = 0"),
        ["50"]
    );
    // Un JOIN externo no se reordena, pero sus tablas eligen acceso igual.
    assert_eq!(
        t.read(
            "select count(*), count(b.id) from small s left join big b on b.b = s.id + 98",
            &["23|20"]
        ),
        (25, 1)
    );
}

/// De una tabla sin estadísticas que entra en un join se leen las primeras filas: si
/// están todas, es pequeña y ya no se vuelve a leer; si no, se supone grande.
#[test]
fn unanalyzed_tables_are_sampled() {
    let mut t = T::new();
    t.table("big", 1000);
    t.table("small", 5);
    // 5 filas de `small` (entera), 65 de la muestra de `big` y 10 por cada una de las
    // 5 búsquedas por su índice.
    let sql = "select count(*) from big b join small s on b.b = s.id";
    assert_eq!(t.read(sql, &["50"]), (120, 1));
    assert_eq!(
        t.plan(sql)[2..],
        [
            "        -> Table scan on s  (cost=0.25 rows=5)",
            "        -> Filter: (`b` = `s.id`)  (cost=1030 rows=100)",
            "            -> Index lookup on b using by_b (`b` = `s.id`)  (cost=1030 rows=100)",
        ]
    );
    // Una consulta de una sola tabla no muestrea.
    assert_eq!(
        t.read("select count(*) from big where id < 3", &["3"]),
        (4, 0)
    );
    // Una lectura bloqueante solo vale sobre una tabla.
    assert_eq!(
        t.code("select * from (select id from small) d for update"),
        1235
    );
    assert_eq!(
        t.rows("select id from small where id > 3 for update"),
        ["4"]
    );
}

#[test]
fn hash_join_when_no_index_serves() {
    let mut t = T::new();
    t.table("big", 1000);
    t.table("small", 5);
    t.ok("analyze table big, small");
    // `c` no tiene índice: cada tabla se lee una vez.
    let sql = "select count(*) from big b join small s on b.c = s.id";
    assert_eq!(t.read(sql, &["500"]), (1005, 2));
    assert!(
        t.plan(sql)[1].contains("Inner hash join"),
        "{:?}",
        t.plan(sql)
    );
    // Con más condiciones: la tabla hash da candidatas y el filtro decide.
    assert_eq!(
        t.read(
            "select count(*) from big b join small s on b.c = s.id and b.a = s.a and b.id > s.id",
            &["495"]
        ),
        (1005, 2)
    );
    // LEFT JOIN: las filas sin pareja salen con NULL.
    assert_eq!(
        t.read(
            "select count(*), count(b.id) from small s left join big b on b.c = s.id + 8",
            &["203|200"]
        ),
        (1005, 2)
    );
    // Una tabla derivada también: antes se comparaba fila contra fila.
    let sql = "select s.id, d.n from small s join (select c, count(*) n from big group by c) d
                 on d.c = s.id order by 1";
    assert_eq!(t.rows(sql), ["0|100", "1|100", "2|100", "3|100", "4|100"]);
    assert!(t.plan(sql).iter().any(|l| l.contains("Hash lookup on d")));
    // Un NULL no es igual a nada, tampoco a otro NULL.
    t.ok("create table l (id int primary key, v int)");
    t.ok("create table r (id int primary key, v int)");
    t.ok("insert into l values (1, 1), (2, null), (3, 3), (4, 3)");
    let values: Vec<String> = (0..100)
        .map(|i| match i % 4 {
            0 => format!("({i}, null)"),
            _ => format!("({i}, {})", i % 4),
        })
        .collect();
    t.ok(&format!("insert into r values {}", values.join(", ")));
    t.ok("analyze table l, r");
    let sql = "select l.id, count(r.id) from l left join r on r.v = l.v group by l.id order by 1";
    assert!(t.plan(sql).iter().any(|x| x.contains("Left hash join")));
    assert_eq!(t.rows(sql), ["1|25", "2|0", "3|25", "4|25"]);
    assert_eq!(t.rows("select count(*) from l join r on r.v = l.v"), ["75"]);
    // Una subconsulta que depende de fuera lee su tabla una vez, no una por fila.
    assert_eq!(
        t.read(
            "select count(*) from small s where exists (select 1 from big b where b.c = s.id)",
            &["5"]
        ),
        (1005, 2)
    );
}

#[test]
fn keys_that_do_not_fit_fall_back_to_the_filter() {
    let mut t = T::new();
    t.ok("create table tiny (k tinyint primary key, v int)");
    t.ok("insert into tiny values (1, 1), (2, 2), (100, 3)");
    t.ok("create table wide (id int primary key, k bigint)");
    t.ok("insert into wide values (1, 1), (2, 300), (3, 100), (4, null), (5, -5000)");
    // 300 y -5000 no caben en un TINYINT: no son iguales a ninguna clave.
    for sql in [
        "select w.id, t.v from wide w join tiny t on t.k = w.k order by w.id",
        "select w.id, t.v from tiny t join wide w on t.k = w.k order by w.id",
        "select w.id, t.v from wide w, tiny t where t.k + 0 = w.k order by w.id",
    ] {
        assert_eq!(t.rows(sql), ["1|1", "3|3"], "{sql}");
    }
    assert_eq!(
        t.rows("select w.id, t.v from wide w left join tiny t on t.k = w.k order by w.id"),
        ["1|1", "2|NULL", "3|3", "4|NULL", "5|NULL"]
    );
    // Como límite de un rango tampoco: todas las claves son menores que 300.
    assert_eq!(
        t.rows("select count(*) from wide w join tiny t on t.k < w.k"),
        ["5"]
    );
    assert_eq!(
        t.rows("select count(*), count(t.k) from wide w left join tiny t on t.k < w.k"),
        ["8|5"]
    );
    // Con una sola fila exterior el rango se lee por el índice: 300 no cabe como
    // límite, así que se lee la tabla entera.
    t.ok("create table hundred (k tinyint primary key)");
    let values: Vec<String> = (0..100).map(|i| format!("({i})")).collect();
    t.ok(&format!("insert into hundred values {}", values.join(", ")));
    t.ok("analyze table hundred");
    let sql = "select count(h.k) from wide w left join hundred h on h.k < w.k where w.id = 2";
    assert!(
        t.plan(sql)
            .iter()
            .any(|l| l.contains("Index range scan on h"))
    );
    assert_eq!(t.rows(sql), ["100"]);
    // Una clave que no se puede evaluar en modo estricto la decide el filtro.
    t.ok("create table txt (s varchar(10))");
    t.ok("insert into txt values ('x'), ('2'), ('100 ')");
    t.ok("insert into tiny values (0, 0)");
    assert_eq!(
        t.rows("select txt.s, t.k from txt join tiny t on t.k = cast(txt.s as signed) order by 2"),
        ["x|0", "2|2", "100 |100"]
    );
    t.ok("delete from tiny where k = 0");
    // Lo mismo por una columna sin índice (tabla hash).
    assert_eq!(
        t.rows("select w.id, t.k from wide w left join tiny t on t.v = w.k order by w.id"),
        ["1|1", "2|NULL", "3|NULL", "4|NULL", "5|NULL"]
    );
    // Decimales: la clave se redondea a la escala de la columna, y el filtro compara
    // el valor exacto.
    t.ok("create table price (p decimal(5,1) primary key)");
    t.ok("insert into price values (1.2), (1.3), (2.0)");
    t.ok("create table ask (id int primary key, x decimal(6,2), n int)");
    t.ok("insert into ask values (1, 1.25, 2), (2, 1.30, 1), (3, 2.00, 7)");
    assert_eq!(
        t.rows("select a.id, p.p from ask a join price p on p.p = a.x order by 1"),
        ["2|1.3", "3|2.0"]
    );
    assert_eq!(
        t.rows("select a.id, p.p from ask a join price p on p.p = a.n order by 1"),
        ["1|2.0"]
    );
    // Texto con otra colación, o contra un número: no sirve de clave, decide el filtro.
    t.ok("create table ci (s varchar(10) collate utf8mb4_0900_ai_ci, key (s))");
    t.ok("create table bin (s varchar(10) collate utf8mb4_0900_bin, n int, key (s))");
    t.ok("insert into ci values ('a'), ('A'), ('b'), ('7')");
    t.ok("insert into bin values ('a', 7), ('B', 8)");
    assert_eq!(
        t.rows("select ci.s, bin.s from ci join bin on ci.s = bin.s order by 1, 2"),
        ["a|a"]
    );
    assert_eq!(
        t.rows("select ci.s, bin.n from ci join bin on ci.s = bin.n order by 1"),
        ["7|7"]
    );
    assert_eq!(
        t.rows("select x.s, y.s from ci x join ci y on x.s = y.s where x.s = 'a' order by 1, 2"),
        ["a|a", "a|A", "A|a", "A|A"]
    );
}

#[test]
fn explain_shows_the_plan() {
    let mut t = T::new();
    t.table("big", 1000);
    t.table("small", 5);
    t.ok("analyze table big, small");
    assert_eq!(
        t.plan("select * from big where b between 3 and 4 and c > 1"),
        [
            "-> Filter: (`b` BETWEEN 3 AND 4) AND (`c` > 1)  (cost=42 rows=17)",
            "    -> Index range scan on big using by_b (`b` >= 3, `b` <= 4)  (cost=42 rows=20)",
        ]
    );
    assert_eq!(
        t.plan("select 1"),
        ["-> No table: one row  (cost=0 rows=1)"]
    );
    let sql = "select s.id, (select count(*) from big b where b.b = s.id) n from small s
                 where exists (select 1 from big where c = 3) order by 1 limit 2";
    assert_eq!(
        t.plan(sql),
        [
            "-> Limit  (cost=5.33 rows=1.67)",
            "    -> Sort  (cost=5.33 rows=1.67)",
            "        -> Filter: 1 condition(s) after the joins  (cost=5.33 rows=1.67)",
            "            -> Table scan on s  (cost=5.25 rows=5)",
            "        -> Subquery (EXISTS; run once)  (cost=1050 rows=100)",
            "            -> Filter: (`c` = 3)  (cost=1050 rows=100)",
            "                -> Table scan on big  (cost=1050 rows=1000)",
            "        -> Subquery (scalar; dependent)  (cost=22 rows=1)",
            "            -> Aggregate  (cost=22 rows=1)",
            "                -> Filter: (`b` = `s.id`)  (cost=21.5 rows=10)",
            "                    -> Index lookup on b using by_b (`b` = `s.id`)  (cost=21.5 rows=10)",
        ]
    );
    // EXPLAIN no ejecuta la consulta; EXPLAIN ANALYZE, sí, y da lo que pasó.
    let before = t.e.stats();
    t.plan(sql);
    assert_eq!(t.e.stats(), before);
    assert_eq!(
        t.rows(&format!("explain analyze {sql}"))[0]
            .lines()
            .collect::<Vec<_>>(),
        [
            "-> Limit  (cost=5.33 rows=1.67) (actual rows=2 loops=1)",
            "    -> Sort  (cost=5.33 rows=1.67)",
            "        -> Filter: 1 condition(s) after the joins  (cost=5.33 rows=1.67)",
            "            -> Table scan on s  (cost=5.25 rows=5) (actual rows=5 loops=1, rows read=5)",
            "        -> Subquery (EXISTS; run once)  (cost=1050 rows=100)",
            "            -> Filter: (`c` = 3)  (cost=1050 rows=100) (actual rows=100 loops=1)",
            "                -> Table scan on big  (cost=1050 rows=1000) (rows read=1000)",
            "        -> Subquery (scalar; dependent)  (cost=22 rows=1)",
            "            -> Aggregate  (cost=22 rows=1) (actual rows=5 loops=5)",
            "                -> Filter: (`b` = `s.id`)  (cost=21.5 rows=10) (actual rows=50 loops=5)",
            "                    -> Index lookup on b using by_b (`b` = `s.id`)  (cost=21.5 rows=10) (rows read=50)",
        ]
    );
    assert_eq!(
        t.rows("explain format=json select * from small s join big b on b.id = s.id where s.a = 0"),
        [concat!(
            r#"{"operation":"Nested loop inner join","estimated_rows":3,"estimated_total_cost":11.55,"inputs":["#,
            r#"{"operation":"Filter: (`a` = 0)","estimated_rows":3,"estimated_total_cost":5.25,"inputs":["#,
            r#"{"operation":"Table scan on s","table_name":"s","access_type":"table_scan","estimated_rows":5,"estimated_total_cost":5.25}]},"#,
            r#"{"operation":"Filter: (`id` = `s.id`)","estimated_rows":1,"estimated_total_cost":6.15,"inputs":["#,
            r#"{"operation":"Single-row index lookup on b using PRIMARY (`id` = `s.id`)","table_name":"b","access_type":"unique_lookup","index_name":"PRIMARY","estimated_rows":1,"estimated_total_cost":6.15}]}]}"#
        )]
    );
    // Sentencias que escriben: el plan de leer sus filas. No se ejecutan.
    assert_eq!(
        t.plan("update big set c = 1 where id = 5"),
        [
            "-> Update big  (cost=2.05 rows=1)",
            "    -> Filter: (`id` = 5)  (cost=2.05 rows=1)",
            "        -> Single-row index lookup on big using PRIMARY (`id` = 5)  (cost=2.05 rows=1)",
        ]
    );
    assert_eq!(
        t.plan("delete from big where b = 5 order by id limit 2"),
        [
            "-> Delete from big  (cost=22 rows=2)",
            "    -> Limit  (cost=22 rows=2)",
            "        -> Sort  (cost=22 rows=2)",
            "            -> Filter: (`b` = 5)  (cost=21.5 rows=10)",
            "                -> Index lookup on big using by_b (`b` = 5)  (cost=21.5 rows=10)",
        ]
    );
    assert_eq!(
        t.plan("insert into small select * from big where id > 990"),
        [
            "-> Insert into small  (cost=17.8 rows=16)",
            "    -> Filter: (`id` > 990)  (cost=17.8 rows=16)",
            "        -> Index range scan on big using PRIMARY (`id` > 990)  (cost=17.8 rows=16)",
        ]
    );
    assert_eq!(
        t.plan("replace into small values (1, 1, 1, 1), (2, 2, 2, 2)"),
        [
            "-> Replace into small  (cost=0 rows=2)",
            "    -> Rows from VALUES  (cost=0 rows=2)",
        ]
    );
    assert_eq!(t.rows("select count(*) from big"), ["1000"]);
    assert_eq!(t.rows("select count(*) from small"), ["5"]);
    // Lo que la sentencia no admite, su EXPLAIN tampoco.
    assert_eq!(t.code("explain analyze update big set c = 1"), 1235);
    assert_eq!(t.code("explain analyze format=json select 1"), 1235);
    assert_eq!(t.code("explain format=traditional select 1"), 1235);
    // Con una subconsulta va por el planificador de consultas, y enseña su plan.
    let plan = t.rows("explain delete from big where id in (select id from small)");
    assert!(plan[0].contains("Delete from big"), "{plan:?}");
    assert!(plan[0].contains("Subquery (IN; run once)"), "{plan:?}");
    assert_eq!(t.code("explain update nope set c = 1"), 1146);
    assert_eq!(t.code("explain insert into nope values (1)"), 1146);
    assert_eq!(t.code("explain select * from nope"), 1146);
    // Texto con comillas y saltos de línea en JSON.
    let json = &t.rows("explain format=json select * from small where 'a\"\\\\\n' = c")[0];
    assert!(
        json.contains(r#"'a\"\\\\\u000a'"#) || json.contains(r#"\"\\"#),
        "{json}"
    );
}

#[test]
fn many_tables_are_ordered_step_by_step() {
    let mut t = T::new();
    for i in 0..10 {
        t.ok(&format!("create table t{i} (id int primary key, v int)"));
        t.ok(&format!(
            "insert into t{i} values (1, 2), (2, 3), (3, 1), (4, {i})"
        ));
    }
    // Diez tablas en cadena: cada una enlaza con la siguiente por su clave.
    let from: Vec<String> = (0..10).map(|i| format!("t{i}")).collect();
    let on: Vec<String> = (0..9).map(|i| format!("t{i}.v = t{}.id", i + 1)).collect();
    let sql = format!(
        "select t0.id, t9.id, t9.v from {} where {} order by 1",
        from.join(", "),
        on.join(" and ")
    );
    // t0.id = 4 tiene v = 0, que no enlaza con nada; las demás dan la vuelta al ciclo.
    assert_eq!(t.rows(&sql), ["1|1|2", "2|2|3", "3|3|1"]);
    let joined = format!(
        "select count(*) from t0 {}",
        (1..10)
            .map(|i| format!(" join t{i} on t{}.v = t{i}.id", i - 1))
            .collect::<String>()
    );
    assert_eq!(t.rows(&joined), ["3"]);
}
