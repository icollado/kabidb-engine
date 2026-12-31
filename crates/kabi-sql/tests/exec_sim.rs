//! Simulación de la ejecución de sentencias (hito 6b).
//!
//! Cada semilla crea una tabla y ejecuta cientos de sentencias SQL al azar contra el
//! motor y contra un modelo en memoria que no usa índices. Comprueba que coinciden:
//!
//! - **Acceso.** Los índices cambian durante la prueba (compuestos, descendentes,
//!   únicos); el `WHERE` mezcla igualdades, rangos, `BETWEEN`, `IN`, `IS NULL`, `OR`,
//!   `NOT` y constantes de otro tipo (decimales, cadenas, enteros que no caben). El
//!   acceso que elijan las reglas tiene que dar las mismas filas que recorrer la tabla.
//! - **Escritura.** `INSERT` (con `IGNORE`, `REPLACE` y `ON DUPLICATE KEY UPDATE`),
//!   `UPDATE` y `DELETE` con `ORDER BY` y `LIMIT`: mismas filas afectadas, mismo error
//!   (1062) y mismo estado. Una sentencia que falla no deja nada.
//! - **Transacciones.** `BEGIN`, `COMMIT`, `ROLLBACK`, puntos de guardado y DDL dentro
//!   de la transacción.
//! - **Consultas.** Con una segunda tabla: `JOIN` interno y externo (con y sin índice en
//!   la tabla interior), `GROUP BY` con agregados, `DISTINCT`, subconsultas escalares,
//!   `EXISTS` e `IN` (con sus `NULL`), `UNION`, `INTERSECT` y `EXCEPT`, `WITH` (también
//!   recursivo) y funciones de ventana.
//! - **Escrituras por el planificador.** `UPDATE` y `DELETE` de varias tablas, y de una
//!   con subconsultas: mismas filas afectadas y mismo estado en las dos tablas.
//! - **`AUTO_INCREMENT`.** El contador no retrocede con un `ROLLBACK` ni se repite tras
//!   reabrir la base de datos.
//!
//! - **Cortes.** Una de cada varias sentencias se ejecuta antes con alguien que pide
//!   cortarla en un punto al azar (hito 12). Si quien lo pide puede, la sentencia da el
//!   error 1317 y no deja nada: se repite entera y tiene que dar lo mismo que el
//!   modelo. Si no puede, no se entera.
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una.

use kabi_catalog::{AUTO_CHUNK, Database};
use kabi_sim::{Rng, SimDisk};
use kabi_sql::{Door, Engine, Failure, INTERRUPTED, Outcome, Session, Watch};
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_types::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

const STRINGS: [&str; 8] = ["", "a", "b", "ab", "abc", "c", "d", "e"];
const COLS: [&str; 4] = ["id", "a", "b", "s"];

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

#[derive(Debug, Clone, PartialEq)]
struct Row {
    id: i64,
    a: i64,
    b: Option<i64>,
    s: String,
}

/// Valor de una columna, comparable: `NULL` es el menor.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum V {
    Null,
    I(i64),
    S(String),
}

impl Row {
    fn get(&self, col: usize) -> V {
        match col {
            0 => V::I(self.id),
            1 => V::I(self.a),
            2 => self.b.map_or(V::Null, V::I),
            _ => V::S(self.s.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Idx {
    name: String,
    cols: Vec<(usize, bool)>,
    unique: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
struct State {
    rows: BTreeMap<i64, Row>,
    indexes: Vec<Idx>,
    /// Segunda tabla, `u (k, r, g)`: `r` apunta a un `id` de `t`, o es `NULL`.
    other: BTreeMap<i64, (Option<i64>, i64)>,
    /// Permisos de la cuenta `otra` sobre `t`: un bit por cada uno de [`PRIVS`].
    acl: u8,
}

/// Permisos de tabla que la simulación concede y quita.
const PRIVS: [&str; 4] = ["SELECT", "INSERT", "UPDATE", "DELETE"];
const OTHER_PASSWORD: &str = "la de la otra cuenta";

impl State {
    /// Fila que choca con `row` en la clave primaria o en un índice único, mirados en
    /// ese orden, sin contar la fila `except`.
    fn conflict(&self, row: &Row, except: Option<i64>) -> Option<i64> {
        if Some(row.id) != except && self.rows.contains_key(&row.id) {
            return Some(row.id);
        }
        for i in self.indexes.iter().filter(|i| i.unique) {
            let key: Vec<V> = i.cols.iter().map(|(c, _)| row.get(*c)).collect();
            if key.contains(&V::Null) {
                continue;
            }
            for o in self.rows.values() {
                if Some(o.id) != except
                    && i.cols.iter().map(|(c, _)| o.get(*c)).collect::<Vec<_>>() == key
                {
                    return Some(o.id);
                }
            }
        }
        None
    }
}

/// Constante de un predicado sobre una columna entera, con su valor doblado (para
/// comparar exactamente con los decimales `x.5`).
#[derive(Debug, Clone)]
struct Const {
    sql: String,
    twice: Option<i128>,
}

#[derive(Debug, Clone)]
enum Pred {
    /// `col op const` (o `const op col` si `flipped`).
    Cmp {
        col: usize,
        op: &'static str,
        k: Const,
        flipped: bool,
    },
    /// Comparación de `s` con una cadena, sin distinguir mayúsculas.
    Str {
        op: &'static str,
        k: String,
    },
    Between(usize, i64, i64),
    In(usize, Vec<i64>),
    IsNull(usize, bool),
    And(Box<Pred>, Box<Pred>),
    Or(Box<Pred>, Box<Pred>),
    Not(Box<Pred>),
}

fn compare(op: &str, o: std::cmp::Ordering) -> bool {
    match op {
        "=" => o.is_eq(),
        "<>" => o.is_ne(),
        "<" => o.is_lt(),
        "<=" => o.is_le(),
        ">" => o.is_gt(),
        _ => o.is_ge(),
    }
}

fn mirror(op: &'static str) -> &'static str {
    match op {
        "<" => ">",
        "<=" => ">=",
        ">" => "<",
        ">=" => "<=",
        op => op,
    }
}

impl Pred {
    fn sql(&self) -> String {
        match self {
            Pred::Cmp {
                col,
                op,
                k,
                flipped: false,
            } => format!("{} {op} {}", COLS[*col], k.sql),
            Pred::Cmp { col, op, k, .. } => format!("{} {} {}", k.sql, mirror(op), COLS[*col]),
            Pred::Str { op, k } => format!("s {op} '{k}'"),
            Pred::Between(c, lo, hi) => format!("{} between {lo} and {hi}", COLS[*c]),
            Pred::In(c, list) => format!(
                "{} in ({})",
                COLS[*c],
                list.iter()
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Pred::IsNull(c, false) => format!("{} is null", COLS[*c]),
            Pred::IsNull(c, true) => format!("{} is not null", COLS[*c]),
            Pred::And(a, b) => format!("({} and {})", a.sql(), b.sql()),
            Pred::Or(a, b) => format!("({} or {})", a.sql(), b.sql()),
            Pred::Not(a) => format!("not ({})", a.sql()),
        }
    }

    /// Lógica de tres valores: `None` es desconocido.
    fn eval(&self, r: &Row) -> Option<bool> {
        let int = |c: usize| match r.get(c) {
            V::I(n) => Some(n),
            _ => None,
        };
        match self {
            Pred::Cmp { col, op, k, .. } => {
                let (x, y) = (i128::from(int(*col)?) * 2, k.twice?);
                Some(compare(op, x.cmp(&y)))
            }
            Pred::Str { op, k } => Some(compare(op, r.s.cmp(&k.to_lowercase()))),
            Pred::Between(c, lo, hi) => {
                let x = int(*c)?;
                Some(*lo <= x && x <= *hi)
            }
            Pred::In(c, list) => Some(list.contains(&int(*c)?)),
            Pred::IsNull(c, negated) => Some((r.get(*c) == V::Null) != *negated),
            Pred::And(a, b) => match (a.eval(r), b.eval(r)) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            },
            Pred::Or(a, b) => match (a.eval(r), b.eval(r)) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            },
            Pred::Not(a) => a.eval(r).map(|b| !b),
        }
    }
}

/// Cambio de un `UPDATE` o de un `ON DUPLICATE KEY UPDATE`.
#[derive(Debug, Clone)]
enum Change {
    AddA(i64),
    SetB(Option<i64>),
    IncB,
    SetS(&'static str),
    AddId(i64),
}

impl Change {
    fn sql(&self) -> String {
        match self {
            Change::AddA(k) => format!("a = a + {k}"),
            Change::SetB(None) => "b = null".to_string(),
            Change::SetB(Some(n)) => format!("b = {n}"),
            Change::IncB => "b = b + 1".to_string(),
            Change::SetS(s) => format!("s = '{s}'"),
            Change::AddId(k) => format!("id = id + {k}"),
        }
    }

    fn apply(&self, r: &mut Row) {
        match self {
            Change::AddA(k) => r.a += k,
            Change::SetB(v) => r.b = *v,
            Change::IncB => r.b = r.b.map(|n| n + 1),
            Change::SetS(s) => r.s = (*s).to_string(),
            Change::AddId(k) => r.id += k,
        }
    }
}

/// Contador `AUTO_INCREMENT` del modelo: el mismo autómata que el del catálogo.
#[derive(Debug, Clone, Copy)]
struct Auto {
    next: u64,
    reserved: u64,
}

impl Auto {
    fn take(&mut self) -> i64 {
        let n = self.next;
        if n > self.reserved {
            self.reserved = n + AUTO_CHUNK - 1;
        }
        self.next += 1;
        n as i64
    }

    fn observe(&mut self, v: i64) {
        if v > 0 && v as u64 >= self.next {
            self.next = v as u64 + 1;
            self.reserved = self.reserved.max(v as u64);
        }
    }
}

#[derive(Debug, Default)]
struct Totals {
    statements: u64,
    selects: u64,
    rows: u64,
    duplicates: u64,
    writes: u64,
    reopens: u64,
    indexes: u64,
    queries: u64,
    analyzes: u64,
    auto_analyzes: u64,
    plans: u64,
    prepared: u64,
    catalog: u64,
    grants: u64,
    allowed: u64,
    denied: u64,
    /// Sentencias cortadas, y peticiones de corte de quien no podía.
    interrupted: u64,
    refused_kills: u64,
    /// Veces que la otra cuenta entró por la puerta en mitad de una sentencia.
    entered: u64,
}

/// Quien vigila una sentencia de la simulación: alguien pide cortarla a partir de la
/// pregunta número `after`.
struct Cut {
    killer: Session,
    after: usize,
    asks: usize,
    shown: usize,
    /// La otra cuenta entra por la puerta la vez que el motor la ofrece con ese
    /// número (hito 14).
    enter_at: Option<usize>,
    offers: usize,
    /// Veces que entró.
    entered: u64,
    /// Lo que no salió como debía.
    wrong: Option<String>,
}

impl Watch for Cut {
    fn now_ms(&mut self) -> u64 {
        0
    }

    fn killer(&mut self) -> Option<&Session> {
        self.asks += 1;
        if self.asks <= self.after {
            return None;
        }
        self.shown += 1;
        Some(&self.killer)
    }

    fn attend(&mut self, door: &mut dyn Door) {
        self.offers += 1;
        if self.enter_at != Some(self.offers) {
            return;
        }
        // Un fallo y un acierto: el acierto borra el fallo, así que nunca se bloquea.
        match door.authenticate("otra", "localhost", "no es esta") {
            Err(Failure::Error(e)) if e.code == 1045 => {}
            other => self.wrong = Some(format!("con otra contraseña: {other:?}")),
        }
        let mut other = match door.authenticate("otra", "localhost", OTHER_PASSWORD) {
            Ok(s) => s,
            Err(e) => {
                self.wrong = Some(format!("la otra cuenta no entra por la puerta: {e:?}"));
                return;
            }
        };
        self.entered += 1;
        // No ve la sentencia en curso, que es de otra cuenta: solo a sí misma.
        match door.processlist(&mut other, false, Vec::new()) {
            Ok(Outcome::Rows { rows, .. }) if rows.len() == 1 => {}
            other => self.wrong = Some(format!("lo que ve la otra cuenta: {other:?}")),
        }
        // Elegir un esquema que no hay da 1049.
        match door.choose(&mut other, "no_existe") {
            Err(Failure::Error(e)) if e.code == 1049 => {}
            other => self.wrong = Some(format!("un esquema que no existe: {other:?}")),
        }
    }
}

impl Totals {
    fn add(&mut self, o: &Totals) {
        self.statements += o.statements;
        self.selects += o.selects;
        self.rows += o.rows;
        self.duplicates += o.duplicates;
        self.writes += o.writes;
        self.reopens += o.reopens;
        self.indexes += o.indexes;
        self.queries += o.queries;
        self.analyzes += o.analyzes;
        self.auto_analyzes += o.auto_analyzes;
        self.plans += o.plans;
        self.prepared += o.prepared;
        self.catalog += o.catalog;
        self.grants += o.grants;
        self.allowed += o.allowed;
        self.denied += o.denied;
        self.interrupted += o.interrupted;
        self.refused_kills += o.refused_kills;
        self.entered += o.entered;
    }
}

struct Sim {
    rng: Rng,
    engine: Option<Engine<SimDisk>>,
    session: Session,
    /// Lo confirmado.
    committed: State,
    /// Lo que ve la sesión.
    cur: State,
    in_txn: bool,
    saves: Vec<(String, State)>,
    /// `id` es `AUTO_INCREMENT`.
    auto: Option<Auto>,
    next_index: u32,
    totals: Totals,
    log: Vec<String>,
}

impl Sim {
    fn new(seed: u64) -> Sim {
        let mut rng = Rng::new(seed);
        let mut store_rng = Rng::new(seed ^ 0x5eed);
        let d = SimDisk::new;
        let store = Store::open(
            cfg(),
            vec![d()],
            d(),
            d(),
            d(),
            store_rng.fork(),
            enc(&mut store_rng),
        )
        .unwrap();
        let mut engine = Engine::new(Database::create(store).unwrap());
        engine.set_now(1_797_502_830_123);
        engine.set_password_iterations(1);
        engine.set_entropy(Entropy::seeded(store_rng.fork()));
        // Las tablas son pequeñas: se pregunta al vigilante en cada fila.
        engine.set_quantum(1);
        let session = engine.session();
        let auto = rng.chance(0.5).then_some(Auto {
            next: 1,
            reserved: 0,
        });
        let mut sim = Sim {
            rng,
            engine: Some(engine),
            session,
            committed: State::default(),
            cur: State::default(),
            in_txn: false,
            saves: Vec::new(),
            auto,
            next_index: 0,
            totals: Totals::default(),
            log: Vec::new(),
        };
        sim.expect_done("create database app", 0);
        sim.expect_done("use app", 0);
        let id = if auto.is_some() {
            "int auto_increment primary key"
        } else {
            "int primary key"
        };
        sim.expect_done(
            &format!(
                "create table t (id {id}, a int not null, b int, \
                 s varchar(8) not null default 'x')"
            ),
            0,
        );
        // La segunda tabla, con o sin índice por la columna del `JOIN`.
        let key = if sim.rng.chance(0.5) { ", key (r)" } else { "" };
        sim.expect_done(
            &format!("create table u (k int primary key, r int, g int not null{key})"),
            0,
        );
        sim.expect_done(
            &format!("create user otra identified by '{OTHER_PASSWORD}'"),
            0,
        );
        sim
    }

    fn pick<T: Clone>(&mut self, items: &[T]) -> T {
        items[self.rng.below(items.len() as u64) as usize].clone()
    }

    fn run(&mut self, sql: &str) -> Result<Outcome, Failure> {
        self.log.push(sql.to_string());
        self.totals.statements += 1;
        // Un `INSERT` cortado gasta valores `AUTO_INCREMENT`, que no vuelven: el
        // modelo no los sabría. Lo demás no deja nada.
        let cuttable = ["select", "update", "delete", "explain analyze"]
            .iter()
            .any(|w| sql.starts_with(w));
        if cuttable && self.rng.chance(0.2) {
            // La otra cuenta no puede cortar a esta. Solo fuera de una transacción:
            // entrar lee su cuenta, y podría tener que esperar a la abierta.
            let denied = !self.in_txn && self.rng.chance(0.3);
            let after = self.rng.below(60) as usize;
            let engine = self.engine.as_mut().expect("motor");
            let killer = match denied {
                true => engine
                    .authenticate("otra", "localhost", OTHER_PASSWORD)
                    .expect("la otra cuenta entra"),
                false => engine.session(),
            };
            // Entrar lee la cuenta: fuera de una transacción, como arriba.
            let enter_at = match !self.in_txn && self.rng.chance(0.5) {
                true => Some(1 + self.rng.below(20) as usize),
                false => None,
            };
            let mut w = Cut {
                killer,
                after,
                asks: 0,
                shown: 0,
                enter_at,
                offers: 0,
                entered: 0,
                wrong: None,
            };
            let r = engine.execute_watched(&mut self.session, sql, &[], &mut w);
            if let Some(wrong) = w.wrong.take() {
                self.fail(wrong);
            }
            self.totals.entered += w.entered;
            let cut = matches!(&r, Err(Failure::Error(e)) if e.code == INTERRUPTED);
            match (cut, denied, w.shown) {
                // Cortada: no ha dejado nada. Ahora se ejecuta de verdad.
                (true, false, 1) => self.totals.interrupted += 1,
                (false, false, 0) => return r,
                (false, true, shown) => {
                    self.totals.refused_kills += shown as u64;
                    return r;
                }
                other => self.fail(format!(
                    "corte mal resuelto (cortada, sin permiso, peticiones) = {other:?}: {r:?}"
                )),
            }
        }
        self.engine
            .as_mut()
            .expect("motor")
            .execute(&mut self.session, sql, &[])
    }

    fn fail(&self, what: String) -> ! {
        let from = self.log.len().saturating_sub(25);
        panic!(
            "{what}\núltimas sentencias:\n{}",
            self.log[from..].join(";\n")
        );
    }

    fn expect_done(&mut self, sql: &str, affected: u64) {
        match self.run(sql) {
            Ok(Outcome::Done { affected: n }) if n == affected => {}
            other => self.fail(format!(
                "se esperaban {affected} filas afectadas: {other:?}"
            )),
        }
    }

    fn expect_error(&mut self, sql: &str, code: u16) {
        match self.run(sql) {
            Err(Failure::Error(e)) if e.code == code => {}
            other => self.fail(format!("se esperaba el error {code}: {other:?}")),
        }
    }

    /// Tras una sentencia que ha ido bien fuera de una transacción, queda confirmada.
    fn settle(&mut self) {
        if !self.in_txn {
            self.committed = self.cur.clone();
        }
    }

    fn konst(&mut self, col: usize) -> Const {
        let n = self.rng.below(if col == 0 { 45 } else { 14 }) as i64 - 2;
        match self.rng.below(12) {
            // `-1.5` está por debajo de -1.
            0 => Const {
                sql: format!("{n}.5"),
                twice: Some(i128::from(n) * 2 + if n < 0 { -1 } else { 1 }),
            },
            1 => Const {
                sql: format!("'{n}'"),
                twice: Some(i128::from(n) * 2),
            },
            2 => Const {
                sql: "99999999999".to_string(),
                twice: Some(99_999_999_999 * 2),
            },
            3 => Const {
                sql: "null".to_string(),
                twice: None,
            },
            4 => Const {
                sql: format!("{n}.0"),
                twice: Some(i128::from(n) * 2),
            },
            _ => Const {
                sql: n.to_string(),
                twice: Some(i128::from(n) * 2),
            },
        }
    }

    fn pred(&mut self, depth: u32) -> Pred {
        if depth > 0 && self.rng.chance(0.45) {
            let a = Box::new(self.pred(depth - 1));
            return match self.rng.below(5) {
                0..=2 => Pred::And(a, Box::new(self.pred(depth - 1))),
                3 => Pred::Or(a, Box::new(self.pred(depth - 1))),
                _ => Pred::Not(a),
            };
        }
        let col = self.rng.below(3) as usize;
        let op = self.pick(&["=", "=", "=", "<", "<=", ">", ">=", "<>"]);
        match self.rng.below(10) {
            0 => {
                let lo = self.rng.below(40) as i64;
                Pred::Between(col, lo, lo + self.rng.below(12) as i64)
            }
            1 => Pred::In(
                col,
                (0..self.rng.range(1, 4))
                    .map(|_| self.rng.below(40) as i64)
                    .collect(),
            ),
            2 => Pred::IsNull(self.rng.below(4) as usize, self.rng.chance(0.5)),
            3 | 4 => {
                let k = self.pick(&STRINGS);
                let k = if self.rng.chance(0.3) {
                    k.to_uppercase()
                } else {
                    k.to_string()
                };
                Pred::Str { op, k }
            }
            _ => Pred::Cmp {
                col,
                op,
                k: self.konst(col),
                flipped: self.rng.chance(0.2),
            },
        }
    }

    fn filter(&mut self) -> Option<Pred> {
        self.rng.chance(0.85).then(|| self.pred(2))
    }

    fn matching(&self, p: &Option<Pred>) -> Vec<Row> {
        self.cur
            .rows
            .values()
            .filter(|r| p.as_ref().is_none_or(|p| p.eval(r) == Some(true)))
            .cloned()
            .collect()
    }

    /// `ORDER BY` al azar que acaba en `id`, para que el orden sea total.
    fn order(&mut self) -> Vec<(usize, bool)> {
        let mut out = Vec::new();
        for _ in 0..self.rng.below(3) {
            out.push((self.rng.range(1, 4) as usize, self.rng.chance(0.4)));
        }
        out.push((0, self.rng.chance(0.3)));
        out
    }

    fn order_sql(order: &[(usize, bool)]) -> String {
        order
            .iter()
            .map(|(c, desc)| format!("{}{}", COLS[*c], if *desc { " desc" } else { "" }))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn sort(rows: &mut [Row], order: &[(usize, bool)]) {
        rows.sort_by(|x, y| {
            for (c, desc) in order {
                let o = x.get(*c).cmp(&y.get(*c));
                if o.is_ne() {
                    return if *desc { o.reverse() } else { o };
                }
            }
            std::cmp::Ordering::Equal
        });
    }

    fn row_of(v: &[Value]) -> Row {
        let int = |v: &Value| match v {
            Value::Int(n) => *n,
            v => panic!("entero: {v:?}"),
        };
        Row {
            id: int(&v[0]),
            a: int(&v[1]),
            b: (v[2] != Value::Null).then(|| int(&v[2])),
            s: match &v[3] {
                Value::Bytes(b) => String::from_utf8(b.clone()).expect("utf8"),
                v => panic!("texto: {v:?}"),
            },
        }
    }

    fn select(&mut self) {
        let p = self.filter();
        let mut want = self.matching(&p);
        let mut sql = "select id, a, b, s from t".to_string();
        if let Some(p) = &p {
            sql += &format!(" where {}", p.sql());
        }
        let ordered = self.rng.chance(0.6);
        if ordered {
            let order = self.order();
            Self::sort(&mut want, &order);
            sql += &format!(" order by {}", Self::order_sql(&order));
            if self.rng.chance(0.4) {
                let (n, off) = (self.rng.below(6) as usize, self.rng.below(4) as usize);
                want = want.into_iter().skip(off).take(n).collect();
                sql += &format!(" limit {n} offset {off}");
            }
        }
        let got = match self.run(&sql) {
            Ok(Outcome::Rows { rows, .. }) => rows,
            other => self.fail(format!("se esperaban filas: {other:?}")),
        };
        let mut got: Vec<Row> = got.iter().map(|r| Self::row_of(r)).collect();
        if !ordered {
            got.sort_by_key(|r| r.id);
        }
        if got != want {
            self.fail(format!(
                "filas distintas\n  motor: {got:?}\n modelo: {want:?}"
            ));
        }
        self.totals.selects += 1;
        self.totals.rows += want.len() as u64;
    }

    fn change(&mut self, with_id: bool) -> Change {
        match self.rng.below(if with_id { 6 } else { 5 }) {
            0 => Change::AddA(self.rng.below(5) as i64 - 1),
            1 => Change::SetB(self.rng.chance(0.7).then(|| self.rng.below(7) as i64)),
            2 => Change::IncB,
            3 | 4 => Change::SetS(self.pick(&STRINGS)),
            _ => Change::AddId(self.rng.below(4) as i64 + 1),
        }
    }

    fn insert(&mut self) {
        #[derive(PartialEq)]
        enum Mode {
            Plain,
            Ignore,
            Replace,
            OnDup,
        }
        let mode = match self.rng.below(8) {
            0 => Mode::Ignore,
            1 => Mode::Replace,
            2 | 3 => Mode::OnDup,
            _ => Mode::Plain,
        };
        let changes: Vec<Change> = if mode == Mode::OnDup {
            (0..self.rng.range(1, 3))
                .map(|_| self.change(false))
                .collect()
        } else {
            Vec::new()
        };
        let n = self.rng.range(1, 4);
        let mut values = Vec::new();
        let mut rows = Vec::new();
        for _ in 0..n {
            let generated = self.auto.is_some() && self.rng.chance(0.5);
            let id = if generated {
                self.auto.as_mut().expect("auto").take()
            } else {
                // De vez en cuando, un valor por encima de lo que el contador tiene
                // reservado.
                let id = if self.rng.chance(0.04) {
                    self.rng.range(100, 400) as i64
                } else {
                    self.rng.range(1, 40) as i64
                };
                if let Some(a) = &mut self.auto {
                    a.observe(id);
                }
                id
            };
            let r = Row {
                id,
                a: self.rng.below(12) as i64,
                b: self.rng.chance(0.7).then(|| self.rng.below(7) as i64),
                s: self.pick(&STRINGS).to_string(),
            };
            values.push(format!(
                "({}, {}, {}, '{}')",
                if generated {
                    self.pick(&["null", "0", "default"]).to_string()
                } else {
                    r.id.to_string()
                },
                r.a,
                r.b.map_or("null".to_string(), |b| b.to_string()),
                r.s
            ));
            rows.push(r);
        }
        let mut sql = format!(
            "{} into t (id, a, b, s) values {}",
            match mode {
                Mode::Replace => "replace",
                Mode::Ignore => "insert ignore",
                _ => "insert",
            },
            values.join(", ")
        );
        if mode == Mode::OnDup {
            let sets: Vec<String> = changes.iter().map(Change::sql).collect();
            sql += &format!(" on duplicate key update {}", sets.join(", "));
        }
        // El modelo: fila a fila, y si una falla no queda nada.
        let mut st = self.cur.clone();
        let mut affected = 0;
        let mut failed = false;
        'rows: for r in rows {
            loop {
                let Some(other) = st.conflict(&r, None) else {
                    st.rows.insert(r.id, r);
                    affected += 1;
                    break;
                };
                match mode {
                    Mode::Plain => {
                        failed = true;
                        break 'rows;
                    }
                    Mode::Ignore => break,
                    Mode::Replace => {
                        st.rows.remove(&other);
                        affected += 1;
                    }
                    Mode::OnDup => {
                        let old = st.rows[&other].clone();
                        let mut new = old.clone();
                        for c in &changes {
                            c.apply(&mut new);
                        }
                        if new != old {
                            if st.conflict(&new, Some(other)).is_some() {
                                failed = true;
                                break 'rows;
                            }
                            st.rows.insert(other, new);
                            affected += 2;
                        }
                        break;
                    }
                }
            }
        }
        if failed {
            self.expect_error(&sql, 1062);
            self.totals.duplicates += 1;
        } else {
            self.expect_done(&sql, affected);
            self.cur = st;
            self.settle();
            self.totals.writes += affected;
        }
    }

    /// Filas que toca un `UPDATE` o un `DELETE`, en su orden, y el final de su SQL.
    fn victims(&mut self, force_order: bool) -> (Vec<Row>, String) {
        let p = self.filter();
        let mut rows = self.matching(&p);
        let mut sql = String::new();
        if let Some(p) = &p {
            sql += &format!(" where {}", p.sql());
        }
        if force_order || self.rng.chance(0.4) {
            let order = self.order();
            Self::sort(&mut rows, &order);
            sql += &format!(" order by {}", Self::order_sql(&order));
            if self.rng.chance(0.5) {
                let n = self.rng.below(5) as usize;
                rows.truncate(n);
                sql += &format!(" limit {n}");
            }
        }
        (rows, sql)
    }

    fn update(&mut self) {
        let changes: Vec<Change> = (0..self.rng.range(1, 3))
            .map(|_| self.change(true))
            .collect();
        // Si puede chocar con una clave única, el orden de las filas importa: se fija.
        let (rows, tail) = self.victims(true);
        let sets: Vec<String> = changes.iter().map(Change::sql).collect();
        let sql = format!("update t set {}{tail}", sets.join(", "));
        let mut st = self.cur.clone();
        let mut affected = 0;
        let mut failed = false;
        for old in rows {
            let mut new = old.clone();
            for c in &changes {
                c.apply(&mut new);
            }
            if new == old {
                continue;
            }
            if let Some(a) = &mut self.auto {
                a.observe(new.id);
            }
            if st.conflict(&new, Some(old.id)).is_some() {
                failed = true;
                break;
            }
            st.rows.remove(&old.id);
            st.rows.insert(new.id, new);
            affected += 1;
        }
        if failed {
            self.expect_error(&sql, 1062);
            self.totals.duplicates += 1;
        } else {
            self.expect_done(&sql, affected);
            self.cur = st;
            self.settle();
            self.totals.writes += affected;
        }
    }

    fn delete(&mut self) {
        let (rows, tail) = self.victims(false);
        self.expect_done(&format!("delete from t{tail}"), rows.len() as u64);
        for r in &rows {
            self.cur.rows.remove(&r.id);
        }
        self.settle();
        self.totals.writes += rows.len() as u64;
    }

    fn ddl(&mut self) {
        if !self.cur.indexes.is_empty() && self.rng.chance(0.4) {
            let i = self.rng.below(self.cur.indexes.len() as u64) as usize;
            let name = self.cur.indexes[i].name.clone();
            self.expect_done(&format!("drop index {name} on t"), 0);
            self.cur.indexes.remove(i);
            self.settle();
            return;
        }
        if self.cur.indexes.len() >= 4 {
            return;
        }
        let mut cols: Vec<(usize, bool)> = Vec::new();
        for _ in 0..self.rng.range(1, 4) {
            let c = self.rng.below(4) as usize;
            if !cols.iter().any(|(o, _)| *o == c) {
                cols.push((c, self.rng.chance(0.3)));
            }
        }
        self.next_index += 1;
        let idx = Idx {
            name: format!("ix{}", self.next_index),
            cols,
            unique: self.rng.chance(0.35),
        };
        let sql = format!(
            "create {}index {} on t ({})",
            if idx.unique { "unique " } else { "" },
            idx.name,
            Self::order_sql(&idx.cols)
        );
        // Un índice único no se crea si ya hay claves repetidas.
        let mut st = State {
            rows: BTreeMap::new(),
            indexes: vec![idx.clone()],
            other: BTreeMap::new(),
            acl: 0,
        };
        let mut dup = false;
        for r in self.cur.rows.values() {
            if st.conflict(r, None).is_some() {
                dup = true;
                break;
            }
            st.rows.insert(r.id, r.clone());
        }
        if dup {
            self.expect_error(&sql, 1062);
            self.totals.duplicates += 1;
        } else {
            self.expect_done(&sql, 0);
            self.cur.indexes.push(idx);
            self.settle();
            self.totals.indexes += 1;
        }
    }

    fn txn(&mut self) {
        match self.rng.below(6) {
            0 | 1 if !self.in_txn => {
                self.expect_done("begin", 0);
                self.in_txn = true;
            }
            0 if self.in_txn => {
                self.expect_done("commit", 0);
                self.in_txn = false;
                self.saves.clear();
                self.committed = self.cur.clone();
            }
            1 if self.in_txn => {
                self.expect_done("rollback", 0);
                self.in_txn = false;
                self.saves.clear();
                self.cur = self.committed.clone();
            }
            2 | 3 if self.in_txn => {
                let name = self.pick(&["s1", "s2", "s3"]).to_string();
                self.expect_done(&format!("savepoint {name}"), 0);
                // Como MySQL: uno con el mismo nombre sustituye al anterior.
                self.saves.retain(|(n, _)| *n != name);
                self.saves.push((name, self.cur.clone()));
            }
            4 if self.in_txn => {
                let name = self.pick(&["s1", "s2", "s3"]).to_string();
                let sql = format!("rollback to {name}");
                match self.saves.iter().position(|(n, _)| *n == name) {
                    None => self.expect_error(&sql, 1305),
                    Some(i) => {
                        self.expect_done(&sql, 0);
                        self.cur = self.saves[i].1.clone();
                        self.saves.truncate(i + 1);
                    }
                }
            }
            _ => {}
        }
    }

    /// Cierra y vuelve a abrir la base de datos: queda lo confirmado.
    fn reopen(&mut self) {
        let engine = self.engine.take().expect("motor");
        let mut rng = Rng::new(self.rng.next_u64());
        let (data, dw, wal, control) = engine.into_database().into_store().into_disks();
        let store = Store::open(cfg(), data, dw, wal, control, rng.fork(), enc(&mut rng)).unwrap();
        let mut engine = Engine::new(Database::open(store).unwrap());
        engine.set_now(1_797_502_830_123);
        engine.set_password_iterations(1);
        engine.set_entropy(Entropy::seeded(rng.fork()));
        engine.set_quantum(1);
        self.session = engine.session();
        self.engine = Some(engine);
        self.in_txn = false;
        self.saves.clear();
        self.cur = self.committed.clone();
        if let Some(a) = &mut self.auto {
            a.next = a.reserved + 1;
        }
        self.expect_done("use app", 0);
        self.totals.reopens += 1;
    }

    fn check_all(&mut self) {
        let got = match self.run("select id, a, b, s from t") {
            Ok(Outcome::Rows { rows, .. }) => rows,
            other => self.fail(format!("se esperaban filas: {other:?}")),
        };
        let mut got: Vec<Row> = got.iter().map(|r| Self::row_of(r)).collect();
        got.sort_by_key(|r| r.id);
        let want: Vec<Row> = self.cur.rows.values().cloned().collect();
        if got != want {
            self.fail(format!(
                "estado distinto\n  motor: {got:?}\n modelo: {want:?}"
            ));
        }
    }

    /// Filas de enteros de una consulta (`SUM` da un `DECIMAL` sin decimales).
    fn ints(&mut self, sql: &str) -> Vec<Vec<Option<i64>>> {
        let rows = match self.run(sql) {
            Ok(Outcome::Rows { rows, .. }) => rows,
            other => self.fail(format!("se esperaban filas: {other:?}")),
        };
        rows.iter()
            .map(|r| {
                r.iter()
                    .map(|v| match v {
                        Value::Null => None,
                        Value::Int(n) => Some(*n),
                        Value::UInt(n) => Some(*n as i64),
                        Value::Decimal(d) => Some(d.to_i128().expect("entero") as i64),
                        v => panic!("entero: {v:?}"),
                    })
                    .collect()
            })
            .collect()
    }

    fn expect_ints(&mut self, sql: &str, want: Vec<Vec<Option<i64>>>) {
        let got = self.ints(sql);
        if got != want {
            self.fail(format!(
                "filas distintas\n  motor: {got:?}\n modelo: {want:?}"
            ));
        }
        self.totals.queries += 1;
        if self.rng.chance(0.1) {
            self.check_prepared(sql, &want);
        }
        // El plan de la misma consulta, en sus tres formas: no cambia nada.
        if self.rng.chance(0.1) {
            for how in ["", "analyze ", "format=json "] {
                match self.run(&format!("explain {how}{sql}")) {
                    Ok(Outcome::Rows { rows, .. }) if rows.len() == 1 => {}
                    other => self.fail(format!("se esperaba un plan: {other:?}")),
                }
                self.totals.plans += 1;
            }
        }
    }

    /// La misma consulta, preparada: da las mismas filas.
    fn check_prepared(&mut self, sql: &str, want: &[Vec<Option<i64>>]) {
        self.expect_done(&format!("prepare q from '{}'", sql.replace('\'', "''")), 0);
        let got = self.ints("execute q");
        if got != want {
            self.fail(format!(
                "filas distintas al preparar\n  motor: {got:?}\n modelo: {want:?}"
            ));
        }
        self.expect_done("deallocate prepare q", 0);
        self.totals.prepared += 1;
    }

    /// El catálogo visible cuenta lo mismo que el modelo, y las variables de la sesión
    /// cambian sin que cambie ningún resultado (estas tablas no tienen claves foráneas).
    fn catalog(&mut self) {
        let info = "information_schema";
        let indexes = self.cur.indexes.len() as i64;
        self.expect_ints(
            &format!(
                "select count(distinct index_name) from {info}.statistics \
                 where table_name = 't' and index_name <> 'PRIMARY'"
            ),
            vec![vec![Some(indexes)]],
        );
        self.expect_ints(
            &format!(
                "select count(*) from {info}.columns c join {info}.tables t \
                 on t.table_name = c.table_name where c.table_name = 'u'"
            ),
            vec![vec![Some(3)]],
        );
        let on = self.rng.below(2);
        self.expect_done(&format!("set foreign_key_checks = {on}"), 0);
        self.expect_ints("select @@foreign_key_checks", vec![vec![Some(on as i64)]]);
        self.totals.catalog += 1;
    }

    /// Concede o quita permisos sobre `t` a la otra cuenta. Dentro de una transacción
    /// se deshacen con ella.
    fn grant(&mut self) {
        let bits = self.rng.range(1, 16) as u8;
        let list: Vec<&str> = (0..4)
            .filter(|i| bits & (1 << i) != 0)
            .map(|i| PRIVS[i])
            .collect();
        let list = list.join(", ");
        if self.rng.chance(0.6) {
            self.expect_done(&format!("grant {list} on app.t to otra"), 0);
            self.cur.acl |= bits;
        } else if self.cur.acl == 0 {
            // No tiene nada en ese nivel.
            self.expect_error(&format!("revoke {list} on app.t from otra"), 1141);
        } else {
            self.expect_done(&format!("revoke {list} on app.t from otra"), 0);
            self.cur.acl &= !bits;
        }
        self.totals.grants += 1;
        self.settle();
    }

    /// La otra cuenta entra y prueba cada cosa: tiene que poder exactamente lo que el
    /// modelo dice. Sin ningún permiso, la tabla no existe para ella (1146); con alguno
    /// pero no el que hace falta, es un error de permiso (1142).
    fn as_other(&mut self) {
        // Ve lo confirmado; con una transacción abierta podría tener que esperarla.
        if self.in_txn {
            return;
        }
        let acl = self.committed.acl;
        let rows = self.committed.rows.len() as i64;
        let engine = self.engine.as_mut().expect("motor");
        let mut other = match engine.authenticate("otra", "localhost", OTHER_PASSWORD) {
            Ok(s) => s,
            Err(e) => self.fail(format!("la otra cuenta no entra: {e}")),
        };
        let has = |bit: usize| acl & (1 << bit) != 0;
        let refused = if acl == 0 { 1146 } else { 1142 };
        // Cada sentencia, con los permisos que necesita y lo que da si los tiene.
        let checks: [(&str, bool, Option<i64>); 6] = [
            ("select count(*) from app.t", has(0), Some(rows)),
            (
                "delete from app.t where id < -1000000",
                has(3) && has(0),
                None,
            ),
            (
                "update app.t set a = a where id < -1000000",
                has(2) && has(0),
                None,
            ),
            (
                "insert into app.t (id, a) select id, a from app.t where id < -1000000",
                has(1) && has(0),
                None,
            ),
            (
                "select count(*) from app.t x join app.t y on y.id = x.id",
                has(0),
                Some(rows),
            ),
            ("explain select * from app.t", has(0), None),
        ];
        for (sql, allowed, count) in checks {
            self.log.push(format!("-- otra: {sql}"));
            let engine = self.engine.as_mut().expect("motor");
            let got = engine.execute(&mut other, sql, &[]);
            let ok = match (&got, allowed) {
                (Ok(Outcome::Rows { rows, .. }), true) => match count {
                    Some(n) => rows.len() == 1 && rows[0][0] == Value::Int(n),
                    None => true,
                },
                (Ok(Outcome::Done { affected: 0 }), true) => count.is_none(),
                (Err(Failure::Error(e)), false) => e.code == refused,
                _ => false,
            };
            if !ok {
                self.fail(format!(
                    "la otra cuenta, con permisos {acl:04b}: {sql} da {got:?}"
                ));
            }
            if allowed {
                self.totals.allowed += 1;
            } else {
                self.totals.denied += 1;
            }
        }
        // La otra tabla nunca existe para ella.
        let engine = self.engine.as_mut().expect("motor");
        match engine.execute(&mut other, "select * from app.u", &[]) {
            Err(Failure::Error(e)) if e.code == 1146 => {}
            got => self.fail(format!("la otra cuenta ve `u`: {got:?}")),
        }
        self.engine.as_mut().expect("motor").close(other);
    }

    /// El servidor recalcula solo las estadísticas, entre dos sentencias cualesquiera y
    /// con la transacción de la sesión abierta o no: nunca falla ni espera, y los
    /// resultados no pueden cambiar.
    fn background(&mut self) {
        let min = self.rng.below(4);
        let max = self.pick(&[0, 3, 1000]);
        let db = self.engine.as_mut().expect("motor").database();
        for _ in 0..3 {
            match db.auto_analyze(min, max) {
                Ok(Some(_)) => self.totals.auto_analyzes += 1,
                Ok(None) => break,
                Err(e) => panic!("estadísticas automáticas: {e}"),
            }
        }
    }

    /// `ANALYZE TABLE`: desde aquí el optimizador decide con estadísticas, que se
    /// quedan viejas con las escrituras siguientes. Los resultados no pueden cambiar.
    fn analyze(&mut self) {
        let tables = self.pick(&["t", "u", "t, u", "u, t"]);
        match self.run(&format!("analyze table {tables}")) {
            Ok(Outcome::Rows { rows, .. }) if rows.len() == 1 + tables.matches(',').count() => {}
            other => self.fail(format!("se esperaba el resultado de ANALYZE: {other:?}")),
        }
        self.totals.analyzes += 1;
        // Las estadísticas cuentan las filas que ve la sesión.
        for (table, n) in [("t", self.cur.rows.len()), ("u", self.cur.other.len())] {
            if !tables.contains(table) {
                continue;
            }
            let plan = match self.run(&format!("explain select * from {table}")) {
                Ok(Outcome::Rows { rows, .. }) => match &rows[0][0] {
                    Value::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
                    v => panic!("texto: {v:?}"),
                },
                other => self.fail(format!("se esperaba un plan: {other:?}")),
            };
            if !plan.ends_with(&format!(" rows={})", n.max(1))) {
                self.fail(format!("el plan no cuenta {n} filas: {plan}"));
            }
        }
        self.settle();
    }

    fn write_other(&mut self) {
        if self.rng.chance(0.7) {
            let k = self.rng.range(1, 30) as i64;
            let r = self.rng.chance(0.85).then(|| self.rng.range(1, 40) as i64);
            let g = self.rng.below(4) as i64;
            let sql = format!(
                "replace into u values ({k}, {}, {g})",
                r.map_or("null".to_string(), |r| r.to_string())
            );
            let affected = 1 + u64::from(self.cur.other.contains_key(&k));
            self.expect_done(&sql, affected);
            self.cur.other.insert(k, (r, g));
        } else {
            let g = self.rng.below(4) as i64;
            let n = self.cur.other.values().filter(|(_, x)| *x == g).count();
            self.expect_done(&format!("delete from u where g = {g}"), n as u64);
            self.cur.other.retain(|_, (_, x)| *x != g);
        }
        self.settle();
    }

    /// Consultas de más de una tabla, agregados y subconsultas contra el modelo.
    fn query(&mut self) {
        let p = self.filter();
        let rows = self.matching(&p);
        let wh = p
            .as_ref()
            .map_or(String::new(), |p| format!(" where {}", p.sql()));
        let and = p
            .as_ref()
            .map_or(String::new(), |p| format!(" and {}", p.sql()));
        let other: Vec<(i64, Option<i64>, i64)> = self
            .cur
            .other
            .iter()
            .map(|(k, (r, g))| (*k, *r, *g))
            .collect();
        let some = |n: i64| Some(n);
        match self.rng.below(13) {
            // JOIN interno, con la condición en el ON o en el WHERE.
            0 | 1 => {
                let mut want = Vec::new();
                for t in &rows {
                    for (k, r, _) in &other {
                        if *r == Some(t.id) {
                            want.push(vec![some(t.id), some(*k)]);
                        }
                    }
                }
                let sql = match self.rng.below(4) {
                    0 => format!("select id, k from t join u on r = id{wh} order by id, k"),
                    1 => format!("select id, k from t, u where r = id{and} order by id, k"),
                    // Con la grande escrita al final, y por una tabla derivada.
                    2 => format!("select id, k from u join t on id = r{wh} order by id, k"),
                    _ => format!(
                        "select id, k from t join (select k, r from u) d on d.r = id{wh} \
                         order by id, k"
                    ),
                };
                self.expect_ints(&sql, want);
                // Tres tablas: `u` dos veces, enlazada consigo misma por otra columna.
                if self.rng.chance(0.4) {
                    let mut want = Vec::new();
                    for t in &rows {
                        for (k, r, g) in &other {
                            for (k2, _, _) in &other {
                                if *r == Some(t.id) && *k2 == g + 1 {
                                    want.push(vec![some(t.id), some(*k), some(*k2)]);
                                }
                            }
                        }
                    }
                    want.sort();
                    let sql = if self.rng.chance(0.5) {
                        format!(
                            "select id, u.k, y.k from u y, u, t where u.r = id and \
                             y.k = u.g + 1{and} order by 1, 2, 3"
                        )
                    } else {
                        format!(
                            "select id, u.k, y.k from t join u on u.r = id join u y \
                             on y.k = u.g + 1{wh} order by 1, 2, 3"
                        )
                    };
                    self.expect_ints(&sql, want);
                }
            }
            // LEFT JOIN: la condición sobre `u` va en el ON y no quita filas de `t`.
            2 | 3 => {
                let g = self.rng.below(4) as i64;
                let mut want = Vec::new();
                for t in &rows {
                    let ks: Vec<i64> = other
                        .iter()
                        .filter(|(_, r, x)| *r == Some(t.id) && *x == g)
                        .map(|(k, _, _)| *k)
                        .collect();
                    if ks.is_empty() {
                        want.push(vec![some(t.id), None]);
                    }
                    want.extend(ks.into_iter().map(|k| vec![some(t.id), some(k)]));
                }
                let sql = if self.rng.chance(0.5) {
                    format!(
                        "select id, k from t left join u on r = id and g = {g}{wh} order by id, k"
                    )
                } else {
                    format!(
                        "select id, k from u right join t on r = id and g = {g}{wh} order by id, k"
                    )
                };
                self.expect_ints(&sql, want);
            }
            // GROUP BY con agregados.
            4 | 5 => {
                let mut groups: BTreeMap<Option<i64>, Vec<&Row>> = BTreeMap::new();
                for t in &rows {
                    groups.entry(t.b).or_default().push(t);
                }
                let want = groups
                    .iter()
                    .map(|(b, g)| {
                        let mut distinct: Vec<i64> = g.iter().map(|t| t.a).collect();
                        distinct.sort_unstable();
                        distinct.dedup();
                        vec![
                            *b,
                            some(g.len() as i64),
                            some(g.iter().map(|t| t.a).sum()),
                            g.iter().map(|t| t.id).min(),
                            g.iter().map(|t| t.a).max(),
                            some(distinct.len() as i64),
                        ]
                    })
                    .collect();
                let sql = format!(
                    "select b, count(*), sum(a), min(id), max(a), count(distinct a) from t{wh} \
                     group by b order by b"
                );
                self.expect_ints(&sql, want);
            }
            // Subconsulta escalar correlacionada.
            6 => {
                let want = rows
                    .iter()
                    .map(|t| {
                        let n = other.iter().filter(|(_, r, _)| *r == Some(t.id)).count();
                        let max = other
                            .iter()
                            .filter(|(_, r, _)| *r == Some(t.id))
                            .map(|x| x.2)
                            .max();
                        vec![some(t.id), some(n as i64), max]
                    })
                    .collect();
                let sql = format!(
                    "select id, (select count(*) from u where r = id), \
                     (select max(g) from u where r = id) from t{wh} order by id"
                );
                self.expect_ints(&sql, want);
            }
            // EXISTS e IN, con la lógica de tres valores de NOT IN.
            7 => {
                let has = |t: &Row| other.iter().any(|(_, r, _)| *r == Some(t.a));
                let any_null = other.iter().any(|(_, r, _)| r.is_none());
                type Keep<'a> = Box<dyn Fn(&Row) -> bool + 'a>;
                let (sql, keep): (String, Keep<'_>) = match self.rng.below(4) {
                    0 => ("exists (select 1 from u where r = a)".into(), Box::new(has)),
                    1 => (
                        "not exists (select 1 from u where r = a)".into(),
                        Box::new(move |t| !has(t)),
                    ),
                    2 => ("a in (select r from u)".into(), Box::new(has)),
                    _ => (
                        "a not in (select r from u)".into(),
                        Box::new(move |t| !any_null && !has(t)),
                    ),
                };
                let want = rows
                    .iter()
                    .filter(|t| keep(t))
                    .map(|t| vec![some(t.id)])
                    .collect();
                let sql = format!("select id from t where {sql}{and} order by id");
                self.expect_ints(&sql, want);
            }
            // UNION, INTERSECT y EXCEPT, con y sin ALL: como multiconjuntos.
            8 => {
                let all = self.rng.chance(0.5);
                let op = self.rng.below(3);
                let mut left: Vec<Option<i64>> = rows.iter().map(|t| some(t.a)).collect();
                let mut right: Vec<Option<i64>> = other.iter().map(|(_, r, _)| *r).collect();
                left.sort_unstable();
                right.sort_unstable();
                if !all {
                    left.dedup();
                    right.dedup();
                }
                let mut want = Vec::new();
                match op {
                    0 => {
                        want = left;
                        want.extend(right);
                        want.sort_unstable();
                        if !all {
                            want.dedup();
                        }
                    }
                    _ => {
                        // Cada fila de la derecha empareja con una igual de la izquierda.
                        for v in left {
                            let pair = right.iter().position(|r| *r == v);
                            if let Some(i) = pair {
                                right.remove(i);
                            }
                            if pair.is_some() == (op == 1) {
                                want.push(v);
                            }
                        }
                    }
                }
                let sql = format!(
                    "select a from t{wh} {} {}select r from u order by 1",
                    ["union", "intersect", "except"][op as usize],
                    if all { "all " } else { "" }
                );
                self.expect_ints(&sql, want.into_iter().map(|v| vec![v]).collect());
            }
            // WITH: dos expresiones, una de ellas leída dos veces.
            10 => {
                let n = rows.len() as i64;
                let want = rows
                    .iter()
                    .filter(|t| other.iter().any(|(_, r, _)| *r == Some(t.id)))
                    .map(|t| vec![some(t.id), some(n)])
                    .collect();
                let sql = format!(
                    "with c as (select id from t{wh}), \
                     o as (select distinct r from u where r is not null) \
                     select c.id, (select count(*) from c) from c join o on o.r = c.id order by 1"
                );
                self.expect_ints(&sql, want);
            }
            // WITH RECURSIVE: una serie contra la tabla, y un camino por un grafo que
            // puede tener ciclos (UNION no repite filas, y por eso acaba).
            11 => {
                if self.rng.chance(0.5) {
                    let m = self.rng.range(1, 40) as i64;
                    let want = (1..=m)
                        .filter(|i| !self.cur.rows.contains_key(i))
                        .map(|i| vec![some(i)])
                        .collect();
                    let sql = format!(
                        "with recursive n (i) as (select 1 union all select i + 1 from n where i < {m}) \
                         select n.i from n left join t on t.id = n.i where t.id is null order by 1"
                    );
                    self.expect_ints(&sql, want);
                } else {
                    let start = self.rng.range(1, 30) as i64;
                    let mut seen = vec![start];
                    let mut at = start;
                    while let Some((Some(r), _)) = self.cur.other.get(&at) {
                        if seen.contains(r) {
                            break;
                        }
                        seen.push(*r);
                        at = *r;
                    }
                    seen.sort_unstable();
                    let sql = format!(
                        "with recursive w (n) as (select {start} union \
                         select u.r from u join w on u.k = w.n where u.r is not null) \
                         select n from w order by 1"
                    );
                    self.expect_ints(&sql, seen.into_iter().map(|n| vec![some(n)]).collect());
                }
            }
            // Funciones de ventana: puesto, acumulado por partición, cuenta y fila anterior.
            12 => {
                let mut by_a = rows.clone();
                by_a.sort_by_key(|t| (t.a, t.id));
                let mut want: Vec<Vec<Option<i64>>> = rows
                    .iter()
                    .map(|t| {
                        let place = by_a.iter().position(|x| x.id == t.id).expect("está");
                        let rank = rows.iter().filter(|x| x.a < t.a).count();
                        let mine = || rows.iter().filter(|x| x.b == t.b);
                        let running: i64 = mine().filter(|x| x.id <= t.id).map(|x| x.a).sum();
                        let before = rows.iter().map(|x| x.id).filter(|i| *i < t.id).max();
                        vec![
                            some(t.id),
                            some(place as i64 + 1),
                            some(rank as i64 + 1),
                            some(running),
                            some(mine().count() as i64),
                            before,
                        ]
                    })
                    .collect();
                want.sort();
                let sql = format!(
                    "select id, row_number() over (order by a, id), rank() over (order by a), \
                     sum(a) over (partition by b order by id), count(*) over (partition by b), \
                     lag(id) over (order by id) from t{wh} order by id"
                );
                self.expect_ints(&sql, want);
            }
            // DISTINCT.
            _ => {
                let mut want: Vec<(Option<i64>, i64)> =
                    rows.iter().map(|t| (t.b, t.a % 3)).collect();
                want.sort_unstable();
                want.dedup();
                let sql = format!("select distinct b, a % 3 from t{wh} order by 1, 2");
                let want = want.into_iter().map(|(b, m)| vec![b, some(m)]).collect();
                self.expect_ints(&sql, want);
            }
        }
    }

    /// Escrituras que van por el planificador de consultas: de varias tablas y con
    /// subconsultas.
    fn join_write(&mut self) {
        let p = self.filter();
        let rows = self.matching(&p);
        let wh = p
            .as_ref()
            .map_or(String::new(), |p| format!(" where {}", p.sql()));
        let and = p
            .as_ref()
            .map_or(String::new(), |p| format!(" and {}", p.sql()));
        let g = self.rng.below(4) as i64;
        let mut st = self.cur.clone();
        let mut affected = 0;
        let sql = match self.rng.below(5) {
            // UPDATE de una tabla con los valores de la otra.
            0 => {
                for (k, (_, g)) in st.other.iter_mut() {
                    if let Some(t) = rows.iter().find(|t| t.id == *k)
                        && *g != t.a
                    {
                        *g = t.a;
                        affected += 1;
                    }
                }
                format!("update u join t on t.id = u.k set u.g = t.a{wh}")
            }
            // DELETE de una de las dos tablas de un JOIN, o de las dos.
            both @ (1 | 2) => {
                let both = both == 2;
                for t in &rows {
                    if st.other.get(&t.id).is_some_and(|(_, x)| *x == g) {
                        st.rows.remove(&t.id);
                        affected += 1;
                        if both {
                            st.other.remove(&t.id);
                            affected += 1;
                        }
                    }
                }
                let targets = if both { "t, u" } else { "t" };
                format!("delete {targets} from t join u on u.k = t.id where u.g = {g}{and}")
            }
            // DELETE con una subconsulta.
            3 => {
                for t in &rows {
                    let hit = |(r, x): &(Option<i64>, i64)| *r == Some(t.id) && *x == g;
                    if self.cur.other.values().any(hit) {
                        st.rows.remove(&t.id);
                        affected += 1;
                    }
                }
                format!("delete from t where id in (select r from u where g = {g}){and}")
            }
            // UPDATE con subconsultas en el SET y en el WHERE; la del SET depende de la
            // fila.
            _ => {
                for (k, (_, g)) in st.other.iter_mut() {
                    if rows.iter().any(|t| t.id == *k) {
                        let n = self.cur.rows.values().filter(|t| t.a == *k).count() as i64;
                        if *g != n {
                            *g = n;
                            affected += 1;
                        }
                    }
                }
                format!(
                    "update u set g = (select count(*) from t where t.a = u.k) \
                     where k in (select id from t{wh})"
                )
            }
        };
        self.expect_done(&sql, affected);
        self.cur = st;
        self.settle();
        self.totals.writes += affected;
    }

    fn run_all(mut self) -> Totals {
        for step in 0..300 {
            match self.rng.below(135) {
                132..=134 => self.background(),
                126..=128 => self.grant(),
                129..=131 => self.as_other(),
                124..=125 => self.catalog(),
                120..=123 => self.analyze(),
                100..=104 => self.write_other(),
                105..=107 => self.join_write(),
                108..=119 => self.query(),
                0..=34 => self.select(),
                35..=59 => self.insert(),
                60..=74 => self.update(),
                75..=82 => self.delete(),
                83..=90 => self.ddl(),
                91..=97 => self.txn(),
                98 => self.reopen(),
                _ => self.check_all(),
            }
            if step % 50 == 49 {
                self.check_all();
            }
        }
        if self.in_txn {
            self.expect_done("commit", 0);
            self.in_txn = false;
            self.committed = self.cur.clone();
        }
        self.check_all();
        let db = self.engine.as_mut().expect("motor").database();
        let txn = db.begin().unwrap();
        db.verify(txn).unwrap();
        db.rollback(txn).unwrap();
        self.totals
    }
}

fn run_seed(seed: u64) -> Totals {
    Sim::new(seed).run_all()
}

#[test]
fn exec_sim() {
    let seeds: Vec<u64> = match std::env::var("KABI_SIM_SEED") {
        Ok(s) => vec![s.parse().expect("KABI_SIM_SEED numérico")],
        Err(_) => {
            let n = std::env::var("KABI_SIM_SEEDS")
                .map_or(64, |s| s.parse().expect("KABI_SIM_SEEDS numérico"));
            (0..n).collect()
        }
    };
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let previous_hook = std::panic::take_hook();
    if seeds.len() > 1 {
        std::panic::set_hook(Box::new(|_| {}));
    }
    let results: Vec<(Totals, Vec<(u64, String)>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let chunk: Vec<u64> = seeds.iter().copied().skip(t).step_by(threads).collect();
                std::thread::Builder::new()
                    .stack_size(kabi_sql::expr::STACK_SIZE)
                    .spawn_scoped(scope, move || {
                        let mut total = Totals::default();
                        let mut failures = Vec::new();
                        for seed in chunk {
                            match std::panic::catch_unwind(|| run_seed(seed)) {
                                Ok(t) => total.add(&t),
                                Err(e) => {
                                    let msg = e
                                        .downcast_ref::<String>()
                                        .cloned()
                                        .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                                        .unwrap_or_default();
                                    failures.push((seed, msg));
                                }
                            }
                        }
                        (total, failures)
                    })
                    .expect("hilo")
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("hilo"))
            .collect()
    });
    std::panic::set_hook(previous_hook);
    let mut total = Totals::default();
    let mut failures = Vec::new();
    for (t, f) in results {
        total.add(&t);
        failures.extend(f);
    }
    failures.sort();
    eprintln!("semillas: {}, {total:?}", seeds.len());
    if let Some((seed, msg)) = failures.first() {
        let msg: String = msg.chars().take(6000).collect();
        panic!(
            "{} de {} semillas fallan; primera: {seed}: {msg}\nrepetir con KABI_SIM_SEED={seed}",
            failures.len(),
            seeds.len()
        );
    }
    if seeds.len() >= 32 {
        assert!(total.selects > 0 && total.rows > 0 && total.writes > 0);
        assert!(total.duplicates > 0 && total.reopens > 0 && total.indexes > 0);
        assert!(
            total.queries > 0 && total.analyzes > 0 && total.auto_analyzes > 0 && total.plans > 0
        );
        assert!(total.grants > 0 && total.allowed > 0 && total.denied > 0);
        assert!(total.prepared > 0 && total.catalog > 0);
        assert!(total.interrupted > 0 && total.refused_kills > 0);
        assert!(total.entered > 0);
    }
}
