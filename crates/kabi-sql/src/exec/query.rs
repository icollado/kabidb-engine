//! Consultas: del árbol de la sentencia a un plan de operadores, y su ejecución. Ver
//! "Diseño del hito 6c".
//!
//! **Filas y entorno.** Cada operador da filas con unas columnas ([`Field`]). Una
//! expresión se evalúa sobre la fila de su operador seguida del *entorno*: las filas
//! de fuera de las que depende, de la más cercana a la más lejana. El entorno de una
//! subconsulta es la fila de la consulta que la contiene; el del lado derecho de un
//! `JOIN`, la fila del lado izquierdo. Así un `JOIN` es un bucle que ejecuta su lado
//! derecho por cada fila del izquierdo, y si el derecho es una tabla con un índice para
//! la condición, lo usa (bucle anidado con índice).
//!
//! **Nombres.** Al planificar, cada columna pasa a un nombre interno con su posición:
//! `\0o3` (columna 3 de la fila propia), `\0e1` (del entorno), `\0g0` y `\0a2` (clave
//! de grupo y agregado, tras un `GROUP BY`) y `\0q0` (resultado de una subconsulta).
//! Ningún nombre de columna puede llevar un byte nulo, así que no chocan con los del
//! usuario.

use super::access::{self, Choice, Path, Probe, Source};
use super::bind::{self, Scope};
use super::{Cx, Origin, ResultColumn, Run, fail, pending};
use crate::ast::{
    AggFunc, Expr, Ext, JoinKind, JoinOn, Lock, LockWait, OrderItem, PlainExpr, Query, Select,
    SelectItem, SetExpr, SetOp, TableRef,
};
use kabi_catalog::{Database, DbError, Rows, TableDef, TableStats, privs};
use kabi_env::Disk;
use kabi_expr::{BinOp, CastType, Ctx, Func, Lit, Schema, Ty, Typed, UnOp};
use kabi_txn::TxnId;
use kabi_types::{Collation, ColumnType, Decimal, Value, key};
use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

mod explain;
mod order;
mod window;
mod with;
mod write;

pub(crate) use write::{Change, Read, write};

pub(crate) use explain::explain;

type Row = Vec<Value>;

/// Resultado de una consulta: columnas y filas.
pub(crate) type Table = (Vec<ResultColumn>, Vec<Row>);

/// Nombre interno de una columna: su clase y su posición.
fn syn(kind: char, i: usize) -> String {
    format!("\0{kind}{i}")
}

fn col(kind: char, i: usize) -> PlainExpr {
    PlainExpr::Col(syn(kind, i))
}

fn parse_syn(name: &str) -> Option<(u8, usize)> {
    let b = name.as_bytes();
    if b.len() < 3 || b[0] != 0 {
        return None;
    }
    Some((b[1], name[2..].parse().ok()?))
}

/// Columna de un operador.
#[derive(Debug, Clone)]
pub(crate) struct Field {
    /// Identidad dentro de la sentencia: sigue a la columna por los `JOIN`.
    id: u32,
    /// Esquema de su tabla, si no tiene alias.
    schema: Option<String>,
    /// Tabla o alias.
    table: Option<String>,
    /// Nombre; las expresiones sin alias no tienen.
    name: Option<String>,
    ty: ColumnType,
    /// Columna repetida de un `USING`: no sale en `*` ni se ve sin calificar.
    hidden: bool,
    /// Columna de una tabla de la que sale tal cual.
    origin: Option<Rc<Origin>>,
}

/// Tipo de columna para un valor de tipo `ty`.
fn column_type(ty: Ty) -> ColumnType {
    match ty {
        Ty::Null | Ty::Int => ColumnType::BigInt { unsigned: false },
        Ty::UInt => ColumnType::BigInt { unsigned: true },
        Ty::Decimal(scale) => ColumnType::Decimal {
            precision: 65,
            scale,
        },
        Ty::Double => ColumnType::Double,
        Ty::Hex | Ty::Str(Collation::Binary, _) => ColumnType::VarBinary { len: u16::MAX },
        Ty::Str(collation, _) => ColumnType::VarChar {
            len: u16::MAX,
            collation,
        },
        Ty::Date => ColumnType::Date,
        Ty::DateTime(fsp) => ColumnType::DateTime { fsp },
        Ty::Time(fsp) => ColumnType::Time { fsp },
    }
}

/// Columnas a la vista de una expresión, por su nombre interno.
struct Names<'a> {
    own: &'a [ColumnType],
    /// Claves de grupo al principio de `own` (tras un `GROUP BY`).
    ngroups: usize,
    env: &'a [ColumnType],
    subs: &'a [ColumnType],
}

impl Schema for Names<'_> {
    fn column(&self, name: &str) -> Option<(usize, ColumnType)> {
        let (kind, i) = parse_syn(name)?;
        let n = self.own.len();
        match kind {
            b'o' | b'g' => Some((i, *self.own.get(i)?)),
            b'a' => Some((self.ngroups + i, *self.own.get(self.ngroups + i)?)),
            b'e' => Some((n + i, *self.env.get(i)?)),
            b'q' => Some((n + self.env.len() + i, *self.subs.get(i)?)),
            _ => None,
        }
    }
}

/// Hasta dónde del entorno llega una expresión: la mayor posición que usa, más uno.
fn reach_of(e: &PlainExpr) -> usize {
    let mut r = 0;
    e.walk(&mut |n| {
        if let PlainExpr::Col(c) = n
            && let Some((b'e', i)) = parse_syn(c)
        {
            r = r.max(i + 1);
        }
    });
    r
}

/// Expresión resuelta a nombres internos, con sus subconsultas aún sin planificar.
#[derive(Debug, Clone)]
struct Pending {
    plain: PlainExpr,
    subs: Vec<PSub>,
}

#[derive(Debug, Clone)]
enum PSub {
    Scalar(Box<Query>),
    Exists(Box<Query>),
    /// `e IN (subconsulta)`: su resultado es 1, 0 o `NULL`.
    In(Box<Pending>, Box<Query>),
}

/// Agregado visto al resolver una expresión.
#[derive(Debug, Clone, PartialEq)]
struct AggAst {
    func: AggFunc,
    distinct: bool,
    arg: Option<PlainExpr>,
}

/// Expresión lista para evaluar.
#[derive(Debug)]
struct Compiled {
    typed: Typed,
    subs: Vec<Sub>,
    /// Hasta dónde del entorno llega, contando sus subconsultas.
    reach: usize,
}

#[derive(Debug)]
enum SubKind {
    Scalar,
    Exists,
    In { lhs: Compiled, cmp: Typed },
}

#[derive(Debug)]
struct Sub {
    kind: SubKind,
    plan: QueryPlan,
    /// Filas de una subconsulta que no depende de nada de fuera: se ejecuta una vez.
    cache: RefCell<Option<Rc<Vec<Row>>>>,
}

/// De dónde salen las filas de una lectura.
#[derive(Debug)]
enum Src {
    Table {
        d: Arc<TableDef>,
        stats: Option<TableStats>,
    },
    /// Tabla derivada: no ve nada de fuera y se materializa una vez.
    Derived(Box<QueryPlan>),
    /// Tabla de `information_schema`: sus filas ya están en la lectura.
    Catalog,
    /// Expresión de un `WITH`: todas sus referencias comparten las filas.
    Cte(Rc<with::CtePlan>),
    /// Tabla de trabajo de una expresión recursiva: cambia en cada vuelta, así que
    /// nada de lo que se lee de ella se guarda.
    Work { work: with::Work, est: f64 },
}

/// Clave de un acceso: el valor con el que se compara una columna.
#[derive(Debug)]
struct Seek {
    /// Columna de la lectura.
    col: usize,
    op: BinOp,
    /// Valor, si es una constante.
    konst: Option<Value>,
    /// Expresión sobre el entorno, si no lo es.
    typed: Option<Typed>,
    /// La expresión, para `EXPLAIN`.
    text: PlainExpr,
}

/// Acceso listo para ejecutar: ver [`Path`].
#[derive(Debug)]
enum Exec {
    Full,
    Range {
        index: Option<String>,
        eq: Vec<Seek>,
        lo: Option<Box<Seek>>,
        hi: Option<Box<Seek>>,
    },
    Hash {
        keys: Vec<Seek>,
    },
}

/// Tabla hash de una lectura: posiciones de las filas con cada clave.
type HashTable = HashMap<Vec<u8>, Vec<usize>>;

/// Lectura de una tabla o de una tabla derivada.
#[derive(Debug)]
struct Scan {
    src: Src,
    /// Tabla o alias.
    label: String,
    /// Columnas, en el orden de sus filas.
    cols: Vec<(String, ColumnType)>,
    own_ids: Vec<u32>,
    /// Columnas de la misma consulta que están en su entorno (las de su izquierda).
    env_ids: Vec<u32>,
    env_types: Vec<ColumnType>,
    env_names: Vec<String>,
    /// Condiciones sobre sus filas, con nombres internos.
    conds: Vec<PlainExpr>,
    filter: Option<Typed>,
    reach: usize,
    /// Admite condiciones del `WHERE`: no está en el lado que un `LEFT JOIN` rellena
    /// con `NULL`.
    where_ok: bool,
    /// `FOR UPDATE`.
    lock: bool,
    /// Cada fila lleva detrás su clave primaria: la quiere quien va a escribirla.
    keyed: bool,
    /// Alguna de sus condiciones busca por una clave (`sql_safe_updates`).
    by_key: bool,
    /// En un grupo de tablas: alguna condición del grupo la busca por una clave, quede
    /// donde quede en el orden que se elija.
    keyable: bool,
    /// Acceso elegido y lo que se espera de él.
    choice: Choice,
    exec: Exec,
    /// Todas sus filas, si se han leído: se leen una vez por sentencia.
    rows: RefCell<Option<Rc<Rows>>>,
    /// Su tabla hash; `Some(None)` si no se pudo construir.
    hash: RefCell<Option<Option<Rc<HashTable>>>>,
    /// Filas leídas del almacén.
    reads: Cell<u64>,
}

#[derive(Debug)]
enum Node {
    /// Una fila sin columnas (`SELECT 1`).
    One,
    Scan(Box<Scan>),
    /// `JOIN`: por cada fila de `left`, las de `right` con esa fila en su entorno. Con
    /// `outer`, una fila de `left` sin pareja sale con `NULL` a la derecha.
    Apply {
        left: Box<Plan>,
        right: Box<Plan>,
        outer: bool,
    },
    Filter {
        input: Box<Plan>,
        cond: Compiled,
    },
    /// Recoloca las columnas: la `i` del resultado es la `map[i]` de `input`. Un
    /// `RIGHT JOIN` se ejecuta al revés, y un grupo de tablas, en el orden más barato.
    Project {
        input: Box<Plan>,
        map: Vec<usize>,
    },
}

#[derive(Debug)]
struct Plan {
    node: Node,
    fields: Vec<Field>,
    /// Filas que se esperan de cada ejecución.
    est: f64,
    /// Coste que se espera de todas sus ejecuciones.
    cost: f64,
    /// Ejecuciones y filas que dio.
    stat: Cell<(u64, u64)>,
}

impl Plan {
    fn new(node: Node, fields: Vec<Field>) -> Plan {
        Plan {
            node,
            fields,
            est: 0.0,
            cost: 0.0,
            stat: Cell::new((0, 0)),
        }
    }
}

fn plan_reach(p: &Plan) -> usize {
    match &p.node {
        Node::One => 0,
        Node::Scan(s) => s.reach,
        Node::Apply { left, right, .. } => {
            plan_reach(left).max(plan_reach(right).saturating_sub(left.fields.len()))
        }
        Node::Filter { input, cond } => plan_reach(input).max(cond.reach),
        Node::Project { input, .. } => plan_reach(input),
    }
}

#[derive(Debug)]
enum AggOut {
    Count,
    SumDecimal,
    SumDouble,
    AvgDecimal,
    AvgDouble,
    Min,
    Max,
}

#[derive(Debug)]
struct AggSpec {
    out: AggOut,
    distinct: bool,
    /// `None` en `COUNT(*)`.
    arg: Option<Compiled>,
}

#[derive(Debug)]
enum Key {
    /// Columna del resultado.
    Out(usize),
    Expr(Compiled),
}

#[derive(Debug)]
struct SelectPlan {
    from: Plan,
    filters: Vec<Compiled>,
    /// Claves de grupo y agregados; `None` si la consulta no agrega.
    agg: Option<(Vec<Compiled>, Vec<AggSpec>)>,
    having: Option<Compiled>,
    /// Funciones de ventana: cada una añade una columna a la fila.
    windows: Vec<window::WinPlan>,
    items: Vec<Compiled>,
    distinct: bool,
    keys: Vec<(Key, bool)>,
}

#[derive(Debug)]
enum Body {
    Select(Box<SelectPlan>),
    Set {
        op: SetOp,
        left: Box<QueryPlan>,
        right: Box<QueryPlan>,
        all: bool,
        /// Por columna, `COALESCE(izquierda, derecha)`: da el tipo común y convierte.
        unify: Vec<Typed>,
    },
}

#[derive(Debug)]
struct QueryPlan {
    body: Body,
    columns: Vec<ResultColumn>,
    /// `ORDER BY` de una unión: columnas del resultado.
    order: Vec<(usize, bool)>,
    limit: Option<(Expr, Option<Expr>)>,
    reach: usize,
    /// Filas y coste que se esperan de una ejecución.
    est: f64,
    cost: f64,
    /// Ejecuciones y filas que dio.
    stat: Cell<(u64, u64)>,
}

/// Lo que planificar y ejecutar una consulta necesitan.
struct Q<'a, 'c, D> {
    db: &'a mut Database<D>,
    cx: &'a Cx<'c>,
    txn: TxnId,
    ev: Ctx,
    /// Filas de fuera a la vista, de la más lejana a la más cercana.
    frames: Vec<Vec<Field>>,
    /// Primer marco de la consulta que se está planificando.
    block: usize,
    /// Más de cero dentro del lado que un `JOIN` externo rellena con `NULL`.
    null_side: u32,
    next_id: u32,
    /// Expresiones de los `WITH` a la vista: la última definida gana.
    ctes: Vec<with::CteDef>,
    /// Tablas derivadas, subconsultas y expresiones dentro de las que se planifica.
    nested: u32,
    /// Las funciones de ventana que se van viendo, mientras se resuelve una parte de
    /// la consulta que las admite; `None` en las demás.
    windows: RefCell<Option<window::Scope>>,
    /// En un `UPDATE` o un `DELETE`, las tablas de su `FROM`: cada una da también la
    /// clave primaria de sus filas.
    writable: Option<Vec<write::Writable>>,
}

impl<'a, 'c, D: Disk> Q<'a, 'c, D> {
    /// Estado para planificar y ejecutar una sentencia. `strict`: las conversiones que
    /// pierden algo son errores, como en las sentencias que escriben.
    fn new(db: &'a mut Database<D>, cx: &'a Cx<'c>, txn: TxnId, strict: bool) -> Self {
        Q {
            db,
            cx,
            txn,
            ev: cx.eval(strict),
            frames: Vec::new(),
            block: 0,
            null_side: 0,
            next_id: 0,
            ctes: Vec::new(),
            nested: 0,
            windows: RefCell::new(None),
            writable: None,
        }
    }
}

/// Cuenta de un `LIMIT`: un entero no negativo.
pub(crate) fn count(cx: &Cx<'_>, e: &Expr) -> Run<usize> {
    let v = match e {
        Expr::Lit(Lit::Int(n)) => Value::Int(*n),
        Expr::Lit(Lit::UInt(n)) => Value::UInt(*n),
        Expr::Ext(Ext::Param(n)) => cx.params[*n as usize].clone(),
        _ => Value::Null,
    };
    match v {
        Value::Int(n) if n >= 0 => Ok(usize::try_from(n).unwrap_or(usize::MAX)),
        Value::UInt(n) => Ok(usize::try_from(n).unwrap_or(usize::MAX)),
        _ => Err(fail(1210, "LIMIT necesita un entero no negativo")),
    }
}

/// Compara dos filas columna a columna con el orden de cada tipo.
fn cmp_rows(a: &[Value], b: &[Value], tys: &[Ty]) -> Ordering {
    for (i, ty) in tys.iter().enumerate() {
        let o = kabi_expr::order(&a[i], &b[i], *ty);
        if o.is_ne() {
            return o;
        }
    }
    Ordering::Equal
}

/// Clase de cada fila: dos filas iguales (con la colación de cada columna) tienen la
/// misma. Las clases se numeran por orden de aparición.
fn classes(keys: &[Row], tys: &[Ty]) -> (Vec<usize>, usize) {
    let mut idx: Vec<usize> = (0..keys.len()).collect();
    idx.sort_by(|a, b| cmp_rows(&keys[*a], &keys[*b], tys).then(a.cmp(b)));
    // Representante de cada fila: la primera de su clase.
    let mut first = vec![0; keys.len()];
    for (n, i) in idx.iter().enumerate() {
        first[*i] = if n > 0 && cmp_rows(&keys[idx[n - 1]], &keys[*i], tys).is_eq() {
            first[idx[n - 1]]
        } else {
            *i
        };
    }
    let mut class = vec![usize::MAX; keys.len()];
    let mut n = 0;
    for i in 0..keys.len() {
        if first[i] == i {
            class[i] = n;
            n += 1;
        } else {
            class[i] = class[first[i]];
        }
    }
    (class, n)
}

/// Qué filas quedan de una operación entre dos consultas. `class` es la clase de cada
/// fila (dos iguales tienen la misma, y un `NULL` es igual a otro, como en `DISTINCT`);
/// las `nleft` primeras son las del lado izquierdo. Lo que queda sale en el orden en
/// que estaba, y de la intersección y la diferencia solo quedan filas de la izquierda.
///
/// Con `ALL` cuentan las repeticiones: de una fila que está `l` veces a la izquierda y
/// `r` a la derecha, la intersección deja `min(l, r)` y la diferencia `l - r`.
fn set_keep(op: SetOp, all: bool, class: &[usize], n: usize, nleft: usize) -> Vec<bool> {
    // Veces que cada clase está a la derecha.
    let mut right = vec![0usize; n];
    for c in &class[nleft..] {
        right[*c] += 1;
    }
    let mut seen = vec![false; n];
    class
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let first = !std::mem::replace(&mut seen[*c], true);
            match (op, all) {
                (SetOp::Union, true) => true,
                (SetOp::Union, false) => first,
                (_, _) if i >= nleft => false,
                (SetOp::Intersect, false) => first && right[*c] > 0,
                (SetOp::Except, false) => first && right[*c] == 0,
                // Cada fila de la derecha empareja con una de la izquierda, por orden.
                (SetOp::Intersect, true) => take(&mut right[*c]),
                (SetOp::Except, true) => !take(&mut right[*c]),
            }
        })
        .collect()
}

/// Gasta una de las `n` que quedan; `false` si no quedaba ninguna.
fn take(n: &mut usize) -> bool {
    if *n == 0 {
        return false;
    }
    *n -= 1;
    true
}

fn and(conds: &[PlainExpr]) -> Option<PlainExpr> {
    let mut it = conds.iter().cloned();
    let first = it.next()?;
    Some(it.fold(first, |a, b| {
        PlainExpr::Binary(BinOp::And, Box::new(a), Box::new(b))
    }))
}

fn conjuncts<'e>(e: &'e Expr, out: &mut Vec<&'e Expr>) {
    match e {
        Expr::Binary(BinOp::And, a, b) => {
            conjuncts(a, out);
            conjuncts(b, out);
        }
        e => out.push(e),
    }
}

/// Aplica `f` a los nombres internos de una expresión y de las partes ya resueltas de
/// sus subconsultas.
fn rename(p: Pending, f: &impl Fn(u8, usize) -> Option<PlainExpr>) -> Pending {
    Pending {
        plain: p.plain.rewrite(&mut |n| match n {
            PlainExpr::Col(c) => parse_syn(c).and_then(|(k, i)| f(k, i)),
            _ => None,
        }),
        subs: p
            .subs
            .into_iter()
            .map(|s| match s {
                PSub::In(lhs, q) => PSub::In(Box::new(rename(*lhs, f)), q),
                s => s,
            })
            .collect(),
    }
}

/// Pasa una expresión resuelta sobre las filas de antes de agrupar a las de después:
/// cada clave de grupo es su columna, y lo que quede de las filas de antes es un error
/// (`ER_WRONG_FIELD_WITH_GROUP`, 1055, con `ONLY_FULL_GROUP_BY`).
fn to_post(p: Pending, groups: &[PlainExpr]) -> Run<Pending> {
    let plain = p
        .plain
        .rewrite(&mut |n| groups.iter().position(|g| g == n).map(|k| col('g', k)));
    let mut loose = false;
    plain.walk(&mut |n| {
        if let PlainExpr::Col(c) = n
            && let Some((b'o', _)) = parse_syn(c)
        {
            loose = true;
        }
    });
    if loose {
        return Err(fail(
            1055,
            "una columna que no está en el GROUP BY ni dentro de un agregado",
        ));
    }
    let subs = p
        .subs
        .into_iter()
        .map(|s| {
            Ok(match s {
                PSub::In(lhs, q) => PSub::In(Box::new(to_post(*lhs, groups)?), q),
                s => s,
            })
        })
        .collect::<Run<_>>()?;
    Ok(Pending { plain, subs })
}

impl Compiled {
    /// Fila sobre la que se evalúa: la propia, el entorno y las subconsultas.
    fn full<D: Disk>(&self, q: &mut Q<'_, '_, D>, own: &[Value], env: &[Value]) -> Run<Row> {
        let mut full = Vec::with_capacity(own.len() + env.len() + self.subs.len());
        full.extend_from_slice(own);
        full.extend_from_slice(env);
        for s in &self.subs {
            // El entorno de la subconsulta es esta fila con su entorno.
            let inner = &full[..own.len() + env.len()].to_vec();
            let v = s.eval(q, own, env, inner)?;
            full.push(v);
        }
        Ok(full)
    }

    fn eval<D: Disk>(&self, q: &mut Q<'_, '_, D>, own: &[Value], env: &[Value]) -> Run<Value> {
        if self.subs.is_empty() && self.reach == 0 {
            return Ok(self.typed.eval(own, &mut q.ev)?);
        }
        let full = self.full(q, own, env)?;
        Ok(self.typed.eval(&full, &mut q.ev)?)
    }

    fn truth<D: Disk>(&self, q: &mut Q<'_, '_, D>, own: &[Value], env: &[Value]) -> Run<bool> {
        if self.subs.is_empty() && self.reach == 0 {
            return Ok(self.typed.truth(own, &mut q.ev)? == Some(true));
        }
        let full = self.full(q, own, env)?;
        Ok(self.typed.truth(&full, &mut q.ev)? == Some(true))
    }
}

impl Sub {
    fn eval<D: Disk>(
        &self,
        q: &mut Q<'_, '_, D>,
        own: &[Value],
        env: &[Value],
        inner: &[Value],
    ) -> Run<Value> {
        let cached = self.cache.borrow().clone();
        let rows = match cached {
            Some(rows) => rows,
            None => {
                let rows = Rc::new(run_query(q, &self.plan, inner)?);
                if self.plan.reach == 0 {
                    *self.cache.borrow_mut() = Some(rows.clone());
                }
                rows
            }
        };
        match &self.kind {
            SubKind::Exists => Ok(Value::Int(i64::from(!rows.is_empty()))),
            SubKind::Scalar => match rows.as_slice() {
                [] => Ok(Value::Null),
                [row] => Ok(row[0].clone()),
                // `ER_SUBQUERY_NO_1_ROW`.
                _ => Err(fail(1242, "la subconsulta da más de una fila")),
            },
            SubKind::In { lhs, cmp } => {
                // Con la lógica de tres valores: sin filas es falso; si no hay ninguna
                // igual pero alguna comparación es desconocida, es desconocido.
                if rows.is_empty() {
                    return Ok(Value::Int(0));
                }
                let v = lhs.eval(q, own, env)?;
                let mut unknown = false;
                for row in rows.iter() {
                    match cmp.truth(&[v.clone(), row[0].clone()], &mut q.ev)? {
                        Some(true) => return Ok(Value::Int(1)),
                        Some(false) => {}
                        None => unknown = true,
                    }
                }
                Ok(if unknown { Value::Null } else { Value::Int(0) })
            }
        }
    }
}

impl<D: Disk> Q<'_, '_, D> {
    fn id(&mut self) -> u32 {
        self.next_id += 1;
        self.next_id
    }

    /// Tipos del entorno, del marco más cercano al más lejano.
    fn env_types(&self) -> Vec<ColumnType> {
        self.frames
            .iter()
            .rev()
            .flat_map(|f| f.iter().map(|x| x.ty))
            .collect()
    }

    /// Nombres del entorno, para `EXPLAIN`.
    fn env_names(&self) -> Vec<String> {
        self.frames
            .iter()
            .rev()
            .flat_map(|f| f.iter().map(Field::display))
            .collect()
    }

    /// Lectura de `src`, con lo que hay ahora a la vista como entorno.
    fn source(
        &mut self,
        src: Src,
        label: String,
        cols: Vec<(String, ColumnType)>,
        fields: Vec<Field>,
    ) -> Plan {
        let env_ids = self.frames[self.block..]
            .iter()
            .rev()
            .flat_map(|f| f.iter().map(|x| x.id))
            .collect();
        let scan = Scan {
            src,
            label,
            cols,
            own_ids: fields.iter().map(|f| f.id).collect(),
            env_ids,
            env_types: self.env_types(),
            env_names: self.env_names(),
            conds: Vec::new(),
            filter: None,
            reach: 0,
            where_ok: self.null_side == 0,
            lock: false,
            keyed: false,
            by_key: false,
            keyable: false,
            choice: Choice::default(),
            exec: Exec::Full,
            rows: RefCell::new(None),
            hash: RefCell::new(None),
            reads: Cell::new(0),
        };
        Plan::new(Node::Scan(Box::new(scan)), fields)
    }

    /// Nombre interno de una columna por su nombre: en la fila propia o, si no, en el
    /// entorno. Dos candidatas en el mismo nivel son un error (`ER_NON_UNIQ_ERROR`,
    /// 1052).
    fn resolve(
        &self,
        own: &[Field],
        schema: Option<&str>,
        table: Option<&str>,
        name: &str,
    ) -> Run<String> {
        let hit = |f: &Field| {
            let same = |a: &Option<String>, b: &str| {
                a.as_deref().is_some_and(|a| a.eq_ignore_ascii_case(b))
            };
            same(&f.name, name)
                && match table {
                    None => !f.hidden,
                    Some(t) => same(&f.table, t) && schema.is_none_or(|s| same(&f.schema, s)),
                }
        };
        let find = |fields: &[Field]| -> Run<Option<usize>> {
            let mut it = fields.iter().enumerate().filter(|(_, f)| hit(f));
            match (it.next(), it.next()) {
                (Some(_), Some(_)) => Err(fail(1052, format!("la columna '{name}' es ambigua"))),
                (first, _) => Ok(first.map(|(i, _)| i)),
            }
        };
        if let Some(i) = find(own)? {
            return Ok(syn('o', i));
        }
        let mut offset = 0;
        for frame in self.frames.iter().rev() {
            if let Some(i) = find(frame)? {
                return Ok(syn('e', offset + i));
            }
            offset += frame.len();
        }
        Err(fail(
            1054,
            match table {
                Some(t) => format!("columna desconocida '{t}.{name}'"),
                None => format!("columna desconocida '{name}'"),
            },
        ))
    }

    /// Resuelve los nombres de `e` sobre la fila `own` y el entorno. Los agregados van a
    /// `aggs`; sin ella, un agregado es un error (`ER_INVALID_GROUP_FUNC_USE`, 1111).
    fn lower(&self, e: &Expr, own: &[Field], aggs: Option<&RefCell<Vec<AggAst>>>) -> Run<Pending> {
        let mut subs: Vec<PSub> = Vec::new();
        let cx = self.cx;
        let plain = e.clone().try_rewrite(
            &mut |x| {
                if let Some(r) = bind::session_ext(cx, &x) {
                    return r;
                }
                let mut sub = |s: PSub| {
                    subs.push(s);
                    col('q', subs.len() - 1)
                };
                Ok(match x {
                    Ext::Column {
                        schema,
                        table,
                        column,
                    } => PlainExpr::Col(self.resolve(
                        own,
                        schema.as_deref(),
                        Some(&table),
                        &column,
                    )?),
                    Ext::Agg {
                        func,
                        distinct,
                        arg,
                    } => {
                        let Some(aggs) = aggs else {
                            return Err(fail(1111, "un agregado no puede ir aquí"));
                        };
                        let arg = match arg {
                            None => None,
                            Some(a) => {
                                let p = self.lower(&a, own, None)?;
                                if !p.subs.is_empty() {
                                    return Err(pending("una subconsulta dentro de un agregado"));
                                }
                                Some(p.plain)
                            }
                        };
                        let a = AggAst {
                            func,
                            distinct,
                            arg,
                        };
                        let mut aggs = aggs.borrow_mut();
                        let j = match aggs.iter().position(|o| *o == a) {
                            Some(j) => j,
                            None => {
                                aggs.push(a);
                                aggs.len() - 1
                            }
                        };
                        col('a', j)
                    }
                    Ext::Window { func, args, over } => {
                        // Mientras se resuelve, dentro no puede ir otra.
                        let Some(mut scope) = self.windows.borrow_mut().take() else {
                            return Err(window::misplaced(func));
                        };
                        let r = self.lower_window(&mut scope, func, &args, &over, own, aggs);
                        *self.windows.borrow_mut() = Some(scope);
                        col('w', r?)
                    }
                    Ext::Subquery(query) => sub(PSub::Scalar(query)),
                    Ext::Exists(query) => sub(PSub::Exists(query)),
                    Ext::InSubquery { e, query, negated } => {
                        let lhs = self.lower(&e, own, aggs)?;
                        let r = sub(PSub::In(Box::new(lhs), query));
                        if negated {
                            PlainExpr::Unary(UnOp::Not, Box::new(r))
                        } else {
                            r
                        }
                    }
                    Ext::Param(_) | Ext::UserVar(_) | Ext::SysVar { .. } => {
                        unreachable!("lo resuelve session_ext")
                    }
                })
            },
            &mut |func, args| bind::session_func(cx, func, args),
        )?;
        // Las columnas sin calificar.
        let mut error = None;
        let plain = plain.rewrite(&mut |n| match n {
            PlainExpr::Col(c) if !c.starts_with('\0') => match self.resolve(own, None, None, c) {
                Ok(s) => Some(PlainExpr::Col(s)),
                Err(e) => {
                    error.get_or_insert(e);
                    Some(n.clone())
                }
            },
            _ => None,
        });
        match error {
            Some(e) => Err(e),
            None => Ok(Pending { plain, subs }),
        }
    }

    /// Planifica las subconsultas de `p` y la enlaza sobre la fila `own`, cuyas
    /// `ngroups` primeras columnas son claves de grupo.
    fn finish(&mut self, p: Pending, own: &[Field], ngroups: usize) -> Run<Compiled> {
        let own_types: Vec<ColumnType> = own.iter().map(|f| f.ty).collect();
        let env_types = self.env_types();
        let mut reach = reach_of(&p.plain);
        let mut subs = Vec::with_capacity(p.subs.len());
        let mut sub_types = Vec::with_capacity(p.subs.len());
        let flag = ColumnType::BigInt { unsigned: false };
        for s in p.subs {
            let (query, exists, lhs) = match s {
                PSub::Scalar(q) => (q, false, None),
                PSub::Exists(q) => (q, true, None),
                PSub::In(lhs, q) => (q, false, Some(self.finish(*lhs, own, ngroups)?)),
            };
            // La subconsulta ve esta fila como su entorno más cercano.
            self.frames.push(own.to_vec());
            let null_side = std::mem::take(&mut self.null_side);
            self.nested += 1;
            let plan = self.plan_query(&query);
            self.nested -= 1;
            self.null_side = null_side;
            self.frames.pop();
            let plan = plan?;
            reach = reach.max(plan.reach.saturating_sub(own.len()));
            if !exists && plan.columns.len() != 1 {
                // `ER_OPERAND_COLUMNS`.
                return Err(fail(1241, "la subconsulta tiene que dar una columna"));
            }
            let (kind, ty) = match lhs {
                None if exists => (SubKind::Exists, flag),
                None => (SubKind::Scalar, column_type(plan.columns[0].ty)),
                Some(lhs) => {
                    reach = reach.max(lhs.reach);
                    let sides = [column_type(lhs.typed.ty()), column_type(plan.columns[0].ty)];
                    let eq =
                        PlainExpr::Binary(BinOp::Eq, Box::new(col('o', 0)), Box::new(col('o', 1)));
                    let cmp = kabi_expr::bind(
                        &eq,
                        &Names {
                            own: &sides,
                            ngroups: 0,
                            env: &[],
                            subs: &[],
                        },
                    )?;
                    (SubKind::In { lhs, cmp }, flag)
                }
            };
            subs.push(Sub {
                kind,
                plan,
                cache: RefCell::new(None),
            });
            sub_types.push(ty);
        }
        let typed = kabi_expr::bind(
            &p.plain,
            &Names {
                own: &own_types,
                ngroups,
                env: &env_types,
                subs: &sub_types,
            },
        )?;
        Ok(Compiled { typed, subs, reach })
    }

    /// Tabla de `information_schema`: sus filas salen del catálogo al planificar.
    fn catalog(&mut self, name: &crate::ast::ObjectName, alias: &Option<String>) -> Run<Plan> {
        let Some((cols, rows)) = super::show::info_table(self.db, self.cx, self.txn, &name.name)?
        else {
            // `ER_UNKNOWN_TABLE`.
            return Err(fail(
                1109,
                format!("tabla desconocida '{}' en information_schema", name.name),
            ));
        };
        let label = alias.clone().unwrap_or_else(|| name.name.clone());
        let mut fields = Vec::with_capacity(cols.len());
        for (n, ty) in &cols {
            let id = self.id();
            fields.push(Field {
                id,
                schema: alias.is_none().then(|| super::show::INFO.to_string()),
                table: Some(label.clone()),
                name: Some(n.clone()),
                ty: *ty,
                hidden: false,
                origin: None,
            });
        }
        let plan = self.source(Src::Catalog, label, cols, fields);
        if let Node::Scan(s) = &plan.node {
            let rows = rows.into_iter().map(|r| (Vec::new(), r)).collect();
            *s.rows.borrow_mut() = Some(Rc::new(rows));
        }
        Ok(plan)
    }

    fn scan(&mut self, name: &crate::ast::ObjectName, alias: &Option<String>) -> Run<Plan> {
        // Una expresión de un `WITH` tapa a la tabla del mismo nombre.
        if name.schema.is_none()
            && let Some(i) = self
                .ctes
                .iter()
                .rposition(|c| c.name().eq_ignore_ascii_case(&name.name))
        {
            return self.cte_ref(i, alias);
        }
        if self
            .cx
            .schema_of(&name.schema)?
            .eq_ignore_ascii_case(super::show::INFO)
        {
            return self.catalog(name, alias);
        }
        let (schema, d) = bind::table_of(self.db, self.cx, self.txn, name, privs::SELECT)?;
        let stats = self.db.table_stats(self.txn, &d)?;
        let scope = Scope::new(&schema, &d, alias);
        let label = alias.clone().unwrap_or_else(|| d.name.clone());
        let mut fields = Vec::with_capacity(scope.cols.len());
        for ((n, ty), (pos, c)) in scope.cols.iter().zip(d.visible()) {
            let id = self.id();
            let alone = |i: &kabi_catalog::Index| {
                i.unique && i.columns.len() == 1 && usize::from(i.columns[0].0) == pos
            };
            let origin = Origin {
                schema: schema.clone(),
                table: d.name.clone(),
                alias: label.clone(),
                column: n.clone(),
                primary: d
                    .primary
                    .columns
                    .iter()
                    .any(|(p, _)| usize::from(*p) == pos),
                unique: d.secondary.iter().any(alone),
                auto_increment: c.auto_increment,
            };
            fields.push(Field {
                id,
                schema: alias.is_none().then(|| schema.clone()),
                table: Some(label.clone()),
                name: Some(n.clone()),
                ty: *ty,
                hidden: false,
                origin: Some(Rc::new(origin)),
            });
        }
        // En una sentencia que escribe, la fila lleva detrás su clave primaria. La
        // columna no tiene nombre: no se ve en `*` ni se puede nombrar.
        let keyed = self.nested == 0 && self.writable.is_some();
        if keyed {
            let pk = self.id();
            let ids = fields.iter().map(|f| f.id).collect();
            fields.push(Field {
                id: pk,
                schema: None,
                table: Some(label.clone()),
                name: None,
                ty: ColumnType::VarBinary { len: u16::MAX },
                hidden: true,
                origin: None,
            });
            self.writable
                .as_mut()
                .expect("comprobado")
                .push(write::Writable {
                    d: d.clone(),
                    schema: schema.clone(),
                    label: label.clone(),
                    ids,
                    pk,
                });
        }
        let mut plan = self.source(Src::Table { d, stats }, label, scope.cols, fields);
        if let Node::Scan(s) = &mut plan.node {
            s.keyed = keyed;
        }
        Ok(plan)
    }

    /// Añade a `r` una condición sobre sus filas, ya en su contexto: a la lectura de la
    /// tabla si lo es y la condición no lleva subconsultas; si no, como filtro.
    fn attach(&mut self, mut r: Plan, p: Pending) -> Run<Plan> {
        if p.subs.is_empty()
            && let Node::Scan(s) = &mut r.node
        {
            s.push(p.plain)?;
            return Ok(r);
        }
        let cond = self.finish(p, &r.fields, 0)?;
        let fields = r.fields.clone();
        Ok(Plan::new(
            Node::Filter {
                input: Box::new(r),
                cond,
            },
            fields,
        ))
    }

    fn plan_ref(&mut self, t: &TableRef) -> Run<Plan> {
        match t {
            TableRef::Table { name, alias } => self.scan(name, alias),
            TableRef::Derived { query, alias } => {
                // Una tabla derivada no ve nada de fuera (no es `LATERAL`).
                let frames = std::mem::take(&mut self.frames);
                let (block, null_side) = (self.block, std::mem::take(&mut self.null_side));
                self.block = 0;
                self.nested += 1;
                let plan = self.plan_query(query);
                self.nested -= 1;
                self.frames = frames;
                self.block = block;
                self.null_side = null_side;
                let plan = plan?;
                let mut fields = Vec::with_capacity(plan.columns.len());
                for c in &plan.columns {
                    if fields.iter().any(|f: &Field| {
                        f.name
                            .as_deref()
                            .is_some_and(|n| n.eq_ignore_ascii_case(&c.name))
                    }) {
                        // `ER_DUP_FIELDNAME`.
                        return Err(fail(1060, format!("columna repetida '{}'", c.name)));
                    }
                    let id = self.id();
                    fields.push(Field {
                        id,
                        schema: None,
                        table: Some(alias.clone()),
                        name: Some(c.name.clone()),
                        ty: column_type(c.ty),
                        hidden: false,
                        origin: None,
                    });
                }
                let cols = fields
                    .iter()
                    .map(|f| (f.name.clone().unwrap_or_default(), f.ty))
                    .collect();
                Ok(self.source(Src::Derived(Box::new(plan)), alias.clone(), cols, fields))
            }
            // Un grupo de tablas con `JOIN` interno se une en el orden más barato.
            t if order::flat(t) => {
                let g = self.group_open(std::slice::from_ref(t))?;
                self.group_close(g)
            }
            TableRef::Join {
                left,
                right,
                kind,
                on,
            } => {
                // Un `RIGHT JOIN` se ejecuta al revés: el lado que se conserva va primero.
                let (first, second) = if *kind == JoinKind::Right {
                    (right, left)
                } else {
                    (left, right)
                };
                let outer = *kind != JoinKind::Inner;
                let l = self.plan_ref(first)?;
                self.frames.push(l.fields.clone());
                self.null_side += u32::from(outer);
                let r = self.join_right(&l, second, on);
                self.null_side -= u32::from(outer);
                self.frames.pop();
                let r = r?;
                let nl = l.fields.len();
                let mut fields = l.fields.clone();
                fields.extend(r.fields.iter().cloned());
                let n = fields.len();
                let plan = Plan::new(
                    Node::Apply {
                        left: Box::new(l),
                        right: Box::new(r),
                        outer,
                    },
                    fields,
                );
                if *kind != JoinKind::Right {
                    return Ok(plan);
                }
                let mut fields = plan.fields[nl..].to_vec();
                fields.extend(plan.fields[..nl].iter().cloned());
                Ok(Plan::new(
                    Node::Project {
                        input: Box::new(plan),
                        map: (nl..n).chain(0..nl).collect(),
                    },
                    fields,
                ))
            }
        }
    }

    /// Lado derecho de un `JOIN` con su condición, con el izquierdo ya en el entorno.
    fn join_right(&mut self, l: &Plan, second: &TableRef, on: &JoinOn) -> Run<Plan> {
        let mut r = self.plan_ref(second)?;
        let nl = l.fields.len();
        match on {
            JoinOn::None => {}
            JoinOn::On(e) => {
                // Se resuelve sobre los dos lados juntos, para ver las ambigüedades, y
                // se pasa al contexto del derecho: el izquierdo es su entorno.
                let mut both = l.fields.clone();
                both.extend(r.fields.iter().cloned());
                let p = self.lower(e, &both, None)?;
                let p = rename(p, &|k, i| match k {
                    b'o' if i < nl => Some(col('e', i)),
                    b'o' => Some(col('o', i - nl)),
                    _ => None,
                });
                r = self.attach(r, p)?;
            }
            JoinOn::Using(cols) => {
                for c in cols {
                    let find = |fields: &[Field]| {
                        fields
                            .iter()
                            .position(|f| {
                                !f.hidden
                                    && f.name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(c))
                            })
                            .ok_or_else(|| {
                                fail(1054, format!("columna desconocida '{c}' en USING"))
                            })
                    };
                    let (li, ri) = (find(&l.fields)?, find(&r.fields)?);
                    let eq = PlainExpr::Binary(
                        BinOp::Eq,
                        Box::new(col('e', li)),
                        Box::new(col('o', ri)),
                    );
                    r = self.attach(
                        r,
                        Pending {
                            plain: eq,
                            subs: Vec::new(),
                        },
                    )?;
                    r.fields[ri].hidden = true;
                }
            }
        }
        Ok(r)
    }

    /// `FROM a, b, c`: joins internos. Si todo son tablas y `JOIN` internos, queda un
    /// grupo abierto, al que el `WHERE` añade sus condiciones antes de elegir el orden.
    fn plan_from(&mut self, from: &[TableRef]) -> Run<From> {
        let Some((first, rest)) = from.split_first() else {
            return Ok(From::Plan(Plan::new(Node::One, Vec::new())));
        };
        if from.iter().all(order::flat) {
            return Ok(From::Group(self.group_open(from)?));
        }
        let mut acc = self.plan_ref(first)?;
        for t in rest {
            self.frames.push(acc.fields.clone());
            let r = self.plan_ref(t);
            self.frames.pop();
            let r = r?;
            let mut fields = acc.fields.clone();
            fields.extend(r.fields.iter().cloned());
            acc = Plan::new(
                Node::Apply {
                    left: Box::new(acc),
                    right: Box::new(r),
                    outer: false,
                },
                fields,
            );
        }
        Ok(From::Plan(acc))
    }

    fn plan_select(
        &mut self,
        sel: &Select,
        order_by: &[OrderItem],
        lock: Option<Lock>,
    ) -> Run<(SelectPlan, Vec<ResultColumn>)> {
        let block = std::mem::replace(&mut self.block, self.frames.len());
        let windows = self.windows.take();
        let r = self.plan_select_in(sel, order_by, lock);
        *self.windows.borrow_mut() = windows;
        self.block = block;
        r
    }

    fn plan_select_in(
        &mut self,
        sel: &Select,
        order_by: &[OrderItem],
        lock: Option<Lock>,
    ) -> Run<(SelectPlan, Vec<ResultColumn>)> {
        let mut from = self.plan_from(&sel.from)?;
        // `WHERE`: cada condición baja a la tabla más a la derecha que usa, si puede.
        let mut residual = Vec::new();
        if let Some(w) = &sel.filter {
            let mut parts = Vec::new();
            conjuncts(w, &mut parts);
            for c in parts {
                let p = match &mut from {
                    From::Plan(plan) => {
                        let p = self.lower(c, &plan.fields, None)?;
                        push_where(plan, p)?
                    }
                    From::Group(g) => {
                        let p = self.lower(c, &g.fields, None)?;
                        g.take(p)
                    }
                };
                residual.extend(p);
            }
        }
        let mut from = match from {
            From::Plan(plan) => plan,
            From::Group(g) => self.group_close(g)?,
        };
        let own = from.fields.clone();
        let mut filters = Vec::with_capacity(residual.len());
        for p in residual {
            filters.push(self.finish(p, &own, 0)?);
        }

        // Lista de selección.
        enum Item<'e> {
            Expr(&'e Expr),
            Field(usize),
        }
        let mut items: Vec<(String, Option<&str>, Item<'_>)> = Vec::new();
        let star = |items: &mut Vec<(String, Option<&str>, Item<'_>)>,
                    only: Option<&crate::ast::ObjectName>|
         -> bool {
            let before = items.len();
            for (i, f) in own.iter().enumerate() {
                let same = |a: &Option<String>, b: &str| {
                    a.as_deref().is_some_and(|a| a.eq_ignore_ascii_case(b))
                };
                let wanted = match only {
                    None => !f.hidden,
                    Some(n) => {
                        same(&f.table, &n.name)
                            && n.schema.as_deref().is_none_or(|s| same(&f.schema, s))
                    }
                };
                if wanted && let Some(name) = &f.name {
                    items.push((name.clone(), None, Item::Field(i)));
                }
            }
            items.len() > before
        };
        for item in &sel.items {
            match item {
                SelectItem::Star => {
                    if sel.from.is_empty() {
                        return Err(fail(1096, "no hay tablas: * no nombra ninguna columna"));
                    }
                    star(&mut items, None);
                }
                SelectItem::TableStar(n) => {
                    if !star(&mut items, Some(n)) {
                        // `ER_BAD_TABLE_ERROR`.
                        return Err(fail(1051, format!("tabla desconocida '{}'", n.name)));
                    }
                }
                SelectItem::Expr { expr, alias } => {
                    let name = match (alias, expr) {
                        (Some(a), _) => a.clone(),
                        (None, Expr::Col(c)) => c.clone(),
                        (None, Expr::Ext(Ext::Column { column, .. })) => column.clone(),
                        (None, e) => e.to_string(),
                    };
                    items.push((name, alias.as_deref(), Item::Expr(expr)));
                }
            }
        }
        let aggs = RefCell::new(Vec::new());
        let item_expr = |q: &Self, src: &Item<'_>, aggs: Option<&RefCell<Vec<AggAst>>>| match src {
            Item::Expr(e) => q.lower(e, &own, aggs),
            Item::Field(i) => Ok(Pending {
                plain: col('o', *i),
                subs: Vec::new(),
            }),
        };
        let alias_of = |c: &str| {
            items
                .iter()
                .position(|(_, a, _)| a.is_some_and(|a| a.eq_ignore_ascii_case(c)))
        };
        let unknown = |q: &Self, c: &str| matches!(q.resolve(&own, None, None, c), Err(super::Failure::Error(e)) if e.code == 1054);
        self.check_windows(&sel.windows, &own)?;
        // Las funciones de ventana solo van en la lista de selección y en el ORDER BY.
        let scope = |list| window::Scope {
            named: sel.windows.clone(),
            list,
        };
        *self.windows.borrow_mut() = Some(scope(Vec::new()));
        let mut pend_items = Vec::with_capacity(items.len());
        for (_, _, src) in &items {
            pend_items.push(item_expr(self, src, Some(&aggs))?);
        }
        let wins = self.windows.take().map_or_else(Vec::new, |s| s.list);
        // Un elemento que es una columna de una tabla, tal cual, dice de cuál.
        let origins: Vec<Option<Origin>> = pend_items
            .iter()
            .map(|p| match &p.plain {
                PlainExpr::Col(n) if p.subs.is_empty() => match parse_syn(n) {
                    Some((b'o', i)) => own.get(i).and_then(|f| f.origin.as_deref().cloned()),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        // `HAVING` puede usar un alias de la lista de selección.
        let having = match &sel.having {
            None => None,
            Some(h) => {
                let h = h.clone().rewrite(&mut |n| match n {
                    Expr::Col(c) if unknown(self, c) => match alias_of(c).map(|i| &items[i].2) {
                        Some(Item::Expr(e)) => Some((*e).clone()),
                        _ => None,
                    },
                    _ => None,
                });
                Some(self.lower(&h, &own, Some(&aggs))?)
            }
        };
        // `ORDER BY`: una posición, un alias o una expresión.
        enum PKey {
            Out(usize),
            Expr(Pending),
        }
        *self.windows.borrow_mut() = Some(scope(wins));
        let mut pend_keys = Vec::with_capacity(order_by.len());
        for o in order_by {
            let k = match &o.expr {
                Expr::Lit(Lit::Int(n)) => match usize::try_from(*n) {
                    Ok(i) if (1..=items.len()).contains(&i) => PKey::Out(i - 1),
                    _ => {
                        return Err(fail(1054, format!("columna desconocida '{n}' en ORDER BY")));
                    }
                },
                // Un alias de la lista de selección gana a una columna de la tabla.
                Expr::Col(c) if alias_of(c).is_some() => PKey::Out(alias_of(c).expect("alias")),
                e => {
                    let p = self.lower(e, &own, Some(&aggs))?;
                    // La misma expresión que un elemento de la lista es esa columna.
                    let same = pend_items
                        .iter()
                        .position(|i| p.subs.is_empty() && i.subs.is_empty() && i.plain == p.plain);
                    match same {
                        Some(i) => PKey::Out(i),
                        None => PKey::Expr(p),
                    }
                }
            };
            pend_keys.push((k, o.desc));
        }
        let mut wins = self.windows.take().map_or_else(Vec::new, |s| s.list);
        let grouped = !sel.group_by.is_empty() || !aggs.borrow().is_empty();
        if sel.having.is_some() && !grouped {
            return Err(pending("HAVING sin GROUP BY ni agregados"));
        }

        // Claves de grupo y agregados.
        let mut agg = None;
        let mut post = own.clone();
        let mut ngroups = 0;
        let (pend_items, having, pend_keys) = if !grouped {
            (pend_items, having, pend_keys)
        } else {
            let mut groups = Vec::with_capacity(sel.group_by.len());
            for g in &sel.group_by {
                let by_item = |q: &Self, i: usize| item_expr(q, &items[i].2, None);
                let p = match g {
                    Expr::Lit(Lit::Int(n)) => match usize::try_from(*n) {
                        Ok(i) if (1..=items.len()).contains(&i) => by_item(self, i - 1)?,
                        _ => {
                            return Err(fail(
                                1054,
                                format!("columna desconocida '{n}' en GROUP BY"),
                            ));
                        }
                    },
                    // Una columna de la tabla gana a un alias.
                    Expr::Col(c) if unknown(self, c) && alias_of(c).is_some() => {
                        by_item(self, alias_of(c).expect("alias"))?
                    }
                    g => self.lower(g, &own, None)?,
                };
                if !p.subs.is_empty() {
                    return Err(pending("una subconsulta en GROUP BY"));
                }
                groups.push(p.plain);
            }
            ngroups = groups.len();
            let mut keys = Vec::with_capacity(ngroups);
            post = Vec::new();
            for g in &groups {
                let c = self.finish(
                    Pending {
                        plain: g.clone(),
                        subs: Vec::new(),
                    },
                    &own,
                    0,
                )?;
                // Una clave que es una columna conserva su nombre para las subconsultas.
                let named = match g {
                    PlainExpr::Col(n) => match parse_syn(n) {
                        Some((b'o', i)) => Some(&own[i]),
                        _ => None,
                    },
                    _ => None,
                };
                let id = self.id();
                post.push(Field {
                    id,
                    schema: named.and_then(|f| f.schema.clone()),
                    table: named.and_then(|f| f.table.clone()),
                    name: named.and_then(|f| f.name.clone()),
                    ty: column_type(c.typed.ty()),
                    hidden: false,
                    origin: None,
                });
                keys.push(c);
            }
            let mut specs = Vec::new();
            for a in aggs.borrow().iter() {
                let (spec, ty) = self.agg_spec(a, &own, 0)?;
                let id = self.id();
                post.push(Field {
                    id,
                    schema: None,
                    table: None,
                    name: None,
                    ty,
                    hidden: false,
                    origin: None,
                });
                specs.push(spec);
            }
            agg = Some((keys, specs));
            wins = wins
                .into_iter()
                .map(|w| w.into_post(&groups))
                .collect::<Run<Vec<_>>>()?;
            let items = pend_items
                .into_iter()
                .map(|p| to_post(p, &groups))
                .collect::<Run<Vec<_>>>()?;
            let having = having.map(|h| to_post(h, &groups)).transpose()?;
            let keys = pend_keys
                .into_iter()
                .map(|(k, d)| {
                    Ok((
                        match k {
                            PKey::Expr(p) => PKey::Expr(to_post(p, &groups)?),
                            k => k,
                        },
                        d,
                    ))
                })
                .collect::<Run<Vec<_>>>()?;
            (items, having, keys)
        };

        let having = match having {
            None => None,
            Some(h) => Some(self.finish(h, &post, ngroups)?),
        };
        // Cada función de ventana añade una columna a la fila, detrás de las demás.
        let mut windows = Vec::with_capacity(wins.len());
        let width = post.len();
        let mut wide = post.clone();
        for w in &wins {
            let (plan, ty) = self.window_plan(w, &post, ngroups)?;
            let id = self.id();
            wide.push(Field {
                id,
                schema: None,
                table: None,
                name: None,
                ty,
                hidden: false,
                origin: None,
            });
            windows.push(plan);
        }
        let post = wide;
        let widen = |p: Pending| rename(p, &|k, i| (k == b'w').then(|| col('o', width + i)));
        let mut out_items = Vec::with_capacity(pend_items.len());
        for p in pend_items {
            out_items.push(self.finish(widen(p), &post, ngroups)?);
        }
        let mut keys = Vec::with_capacity(pend_keys.len());
        for (k, desc) in pend_keys {
            let k = match k {
                PKey::Out(i) => Key::Out(i),
                PKey::Expr(_) if sel.distinct => {
                    // `ER_FIELD_IN_ORDER_NOT_SELECT`.
                    return Err(fail(
                        3065,
                        "con DISTINCT, el ORDER BY solo puede usar la lista de selección",
                    ));
                }
                PKey::Expr(p) => Key::Expr(self.finish(widen(p), &post, ngroups)?),
            };
            keys.push((k, desc));
        }
        if let Some(l) = lock {
            if l.wait != LockWait::Wait {
                return Err(pending("NOWAIT y SKIP LOCKED"));
            }
            // Lectura bloqueante: lo último confirmado de cada fila, que tiene que
            // seguir cumpliendo el `WHERE`. `FOR SHARE` bloquea igual que `FOR UPDATE`:
            // más fuerte, nunca menos.
            match &mut from.node {
                Node::Scan(s)
                    if !grouped
                        && !sel.distinct
                        && filters.is_empty()
                        && matches!(s.src, Src::Table { .. }) =>
                {
                    s.lock = true
                }
                _ => return Err(pending("FOR UPDATE en una consulta que no es de una tabla")),
            }
        }
        // Con todas las condiciones en su sitio, cada lectura elige su acceso.
        seal(&mut from, 1.0)?;
        let columns = items
            .iter()
            .zip(&out_items)
            .zip(origins)
            .map(|(((name, _, _), c), origin)| ResultColumn {
                name: name.clone(),
                ty: c.typed.ty(),
                origin,
            })
            .collect();
        Ok((
            SelectPlan {
                from,
                filters,
                agg,
                having,
                windows,
                items: out_items,
                distinct: sel.distinct,
                keys,
            },
            columns,
        ))
    }

    /// Agregado listo para ejecutar, con el tipo de su resultado. `SUM` de enteros o
    /// decimales es `DECIMAL`, y `AVG` añade cuatro decimales, como MySQL; con
    /// cualquier otro tipo son `DOUBLE`.
    fn agg_spec(
        &mut self,
        a: &AggAst,
        own: &[Field],
        ngroups: usize,
    ) -> Run<(AggSpec, ColumnType)> {
        let simple = |plain: PlainExpr| Pending {
            plain,
            subs: Vec::new(),
        };
        let Some(arg) = &a.arg else {
            let spec = AggSpec {
                out: AggOut::Count,
                distinct: false,
                arg: None,
            };
            return Ok((spec, ColumnType::BigInt { unsigned: false }));
        };
        let base = self.finish(simple(arg.clone()), own, ngroups)?;
        let ty = base.typed.ty();
        let decimal = |scale: u8| ColumnType::Decimal {
            precision: 65,
            scale,
        };
        let (out, arg, col_ty) = match a.func {
            AggFunc::Count => (AggOut::Count, base, ColumnType::BigInt { unsigned: false }),
            AggFunc::Min => (AggOut::Min, base, column_type(ty)),
            AggFunc::Max => (AggOut::Max, base, column_type(ty)),
            AggFunc::Sum | AggFunc::Avg => {
                let avg = a.func == AggFunc::Avg;
                let scale = match ty {
                    Ty::Int | Ty::UInt => Some(0),
                    Ty::Decimal(s) => Some(s),
                    _ => None,
                };
                match scale {
                    Some(s) => {
                        let cast = PlainExpr::Cast(Box::new(arg.clone()), CastType::Decimal(65, s));
                        let c = self.finish(simple(cast), own, ngroups)?;
                        if avg {
                            (AggOut::AvgDecimal, c, decimal((s + 4).min(30)))
                        } else {
                            (AggOut::SumDecimal, c, decimal(s))
                        }
                    }
                    None => {
                        let sum = PlainExpr::Binary(
                            BinOp::Add,
                            Box::new(arg.clone()),
                            Box::new(PlainExpr::Lit(Lit::Double(0.0))),
                        );
                        let c = self.finish(simple(sum), own, ngroups)?;
                        let out = if avg {
                            AggOut::AvgDouble
                        } else {
                            AggOut::SumDouble
                        };
                        (out, c, ColumnType::Double)
                    }
                }
            }
        };
        let spec = AggSpec {
            out,
            distinct: a.distinct,
            arg: Some(arg),
        };
        Ok((spec, col_ty))
    }

    fn plan_set(&mut self, body: &SetExpr) -> Run<QueryPlan> {
        match body {
            SetExpr::Select(sel) => {
                let (plan, columns) = self.plan_select(sel, &[], None)?;
                Ok(select_plan(plan, columns))
            }
            SetExpr::Query(q) => self.plan_query(q),
            SetExpr::Set {
                op,
                left,
                right,
                all,
            } => {
                let l = self.plan_set(left)?;
                let r = self.plan_set(right)?;
                if l.columns.len() != r.columns.len() {
                    // `ER_WRONG_NUMBER_OF_COLUMNS_IN_SELECT`.
                    return Err(fail(
                        1222,
                        format!(
                            "las consultas de un {} tienen distinto número de columnas",
                            op.name()
                        ),
                    ));
                }
                let mut unify = Vec::with_capacity(l.columns.len());
                let mut columns = Vec::with_capacity(l.columns.len());
                for (a, b) in l.columns.iter().zip(&r.columns) {
                    let both = PlainExpr::Func(Func::Coalesce, vec![col('o', 0), col('o', 1)]);
                    let t = kabi_expr::bind(
                        &both,
                        &Names {
                            own: &[column_type(a.ty), column_type(b.ty)],
                            ngroups: 0,
                            env: &[],
                            subs: &[],
                        },
                    )?;
                    columns.push(ResultColumn {
                        name: a.name.clone(),
                        ty: t.ty(),
                        origin: None,
                    });
                    unify.push(t);
                }
                let reach = l.reach.max(r.reach);
                let (l_est, r_est, l_cost, r_cost) = (l.est, r.est, l.cost, r.cost);
                // De una intersección o una diferencia no salen más filas que de su
                // lado izquierdo.
                let est = match op {
                    SetOp::Union => l_est + r_est,
                    SetOp::Intersect => l_est.min(r_est),
                    SetOp::Except => l_est,
                };
                Ok(QueryPlan {
                    body: Body::Set {
                        op: *op,
                        left: Box::new(l),
                        right: Box::new(r),
                        all: *all,
                        unify,
                    },
                    columns,
                    order: Vec::new(),
                    limit: None,
                    reach,
                    est,
                    cost: l_cost + r_cost + (l_est + r_est) * access::CPU,
                    stat: Cell::new((0, 0)),
                })
            }
        }
    }

    fn plan_query(&mut self, query: &Query) -> Run<QueryPlan> {
        match &query.with {
            Some(with) => self.plan_with(with, query),
            None => self.plan_body(query),
        }
    }

    /// La consulta sin su `WITH`.
    fn plan_body(&mut self, query: &Query) -> Run<QueryPlan> {
        let limit = query
            .limit
            .as_ref()
            .map(|l| (l.count.clone(), l.offset.clone()));
        if let SetExpr::Select(sel) = &query.body {
            let (plan, columns) = self.plan_select(sel, &query.order_by, query.lock)?;
            let mut p = select_plan(plan, columns);
            p.set_limit(limit);
            return Ok(p);
        }
        if query.lock.is_some() {
            return Err(pending("FOR UPDATE en una unión"));
        }
        let mut p = self.plan_set(&query.body)?;
        // Una consulta entre paréntesis con su propio orden o límite, y otro encima.
        if !p.order.is_empty() || p.limit.is_some() {
            return Err(pending(
                "ORDER BY o LIMIT sobre una consulta que ya los tiene",
            ));
        }
        for o in &query.order_by {
            let i = match &o.expr {
                Expr::Lit(Lit::Int(n)) => usize::try_from(*n)
                    .ok()
                    .filter(|i| (1..=p.columns.len()).contains(i))
                    .map(|i| i - 1),
                Expr::Col(c) => p
                    .columns
                    .iter()
                    .position(|x| x.name.eq_ignore_ascii_case(c)),
                _ => None,
            };
            let Some(i) = i else {
                return Err(fail(
                    1054,
                    "el ORDER BY de un UNION solo puede usar sus columnas",
                ));
            };
            p.order.push((i, o.desc));
        }
        p.set_limit(limit);
        Ok(p)
    }
}

fn select_plan(plan: SelectPlan, columns: Vec<ResultColumn>) -> QueryPlan {
    let mut reach = plan_reach(&plan.from);
    let mut see = |c: &Compiled| reach = reach.max(c.reach);
    plan.filters.iter().for_each(&mut see);
    if let Some((keys, aggs)) = &plan.agg {
        keys.iter().for_each(&mut see);
        aggs.iter()
            .filter_map(|a| a.arg.as_ref())
            .for_each(&mut see);
    }
    plan.having.iter().for_each(&mut see);
    plan.windows.iter().for_each(|w| w.each(&mut see));
    plan.items.iter().for_each(&mut see);
    for (k, _) in &plan.keys {
        if let Key::Expr(c) = k {
            see(c);
        }
    }
    // Filas que se esperan: cada filtro deja una parte, y agrupar, un grupo o la décima
    // parte de las filas.
    let mut est = plan.from.est * access::SEL_OTHER.powi(plan.filters.len() as i32);
    let cost = plan.from.cost + est * access::CPU;
    if let Some((keys, _)) = &plan.agg {
        est = if keys.is_empty() {
            1.0
        } else {
            (est / 10.0).max(1.0)
        };
    }
    if plan.having.is_some() {
        est *= access::SEL_OTHER;
    }
    QueryPlan {
        body: Body::Select(Box::new(plan)),
        columns,
        order: Vec::new(),
        limit: None,
        reach,
        est,
        cost,
        stat: Cell::new((0, 0)),
    }
}

impl QueryPlan {
    /// Pone el `LIMIT`; si es un literal, acota las filas que se esperan.
    fn set_limit(&mut self, limit: Option<(Expr, Option<Expr>)>) {
        if let Some((Expr::Lit(Lit::Int(n)), _)) = &limit {
            self.est = self.est.min(*n as f64);
        }
        self.limit = limit;
    }
}

/// Un `FROM` planificado, o un grupo de tablas que aún espera las condiciones del
/// `WHERE` para elegir su orden.
enum From {
    Plan(Plan),
    Group(order::Group),
}

/// `true` si la expresión usa columnas de la fila propia.
fn uses_own(e: &PlainExpr) -> bool {
    let mut own = false;
    e.walk(&mut |n| {
        if let PlainExpr::Col(c) = n
            && let Some((b'o', _)) = parse_syn(c)
        {
            own = true;
        }
    });
    own
}

/// Elige el acceso de cada lectura de `p`, que se va a ejecutar `loops` veces, y apunta
/// las filas y el coste que se esperan de cada operador.
fn seal(p: &mut Plan, loops: f64) -> Run<()> {
    let (est, cost) = match &mut p.node {
        Node::One => (1.0, 0.0),
        Node::Scan(s) => {
            s.seal(loops)?;
            let inner = match &s.src {
                Src::Derived(plan) => plan.cost,
                Src::Cte(c) => c.cost,
                Src::Table { .. } | Src::Catalog | Src::Work { .. } => 0.0,
            };
            (s.choice.out, inner + s.choice.total(loops))
        }
        Node::Apply { left, right, outer } => {
            seal(left, loops)?;
            seal(right, loops * left.est)?;
            let mut est = left.est * right.est;
            if *outer {
                est = est.max(left.est);
            }
            (est, left.cost + right.cost + loops * est * access::CPU)
        }
        Node::Filter { input, .. } => {
            seal(input, loops)?;
            (
                input.est * access::SEL_OTHER,
                input.cost + loops * input.est * access::CPU,
            )
        }
        Node::Project { input, .. } => {
            seal(input, loops)?;
            (input.est, input.cost)
        }
    };
    (p.est, p.cost) = (est, cost);
    Ok(())
}

impl Field {
    /// Nombre para `EXPLAIN`.
    fn display(&self) -> String {
        match (&self.table, &self.name) {
            (Some(t), Some(n)) => format!("{t}.{n}"),
            (None, Some(n)) => n.clone(),
            _ => "?".to_string(),
        }
    }
}

impl Scan {
    fn types(&self) -> Vec<ColumnType> {
        self.cols.iter().map(|(_, t)| *t).collect()
    }

    /// Añade una condición sobre sus filas.
    fn push(&mut self, cond: PlainExpr) -> Run<()> {
        self.reach = self.reach.max(reach_of(&cond));
        self.conds.push(cond);
        let own = self.types();
        let all = and(&self.conds).expect("al menos una");
        self.filter = Some(kabi_expr::bind(
            &all,
            &Names {
                own: &own,
                ngroups: 0,
                env: &self.env_types,
                subs: &[],
            },
        )?);
        Ok(())
    }

    /// Lo que el optimizador necesita saber de sus filas.
    fn source<'a>(&'a self, cols: &'a [ColumnType]) -> Source<'a> {
        match &self.src {
            Src::Table { d, stats } => Source {
                d: Some(d),
                stats: stats.as_ref(),
                rows: access::table_rows(stats.as_ref()),
                cols,
                cached: self.rows.borrow().is_some(),
            },
            Src::Derived(plan) => Source {
                d: None,
                stats: None,
                rows: plan.est.max(1.0),
                cols,
                cached: false,
            },
            Src::Catalog => Source {
                d: None,
                stats: None,
                rows: (self.rows.borrow().as_ref().map_or(0, |r| r.len()) as f64).max(1.0),
                cols,
                cached: true,
            },
            Src::Cte(c) => Source {
                d: None,
                stats: None,
                rows: c.est.max(1.0),
                cols,
                cached: false,
            },
            Src::Work { est, .. } => Source {
                d: None,
                stats: None,
                rows: est.max(1.0),
                cols,
                cached: false,
            },
        }
    }

    /// Elige su acceso para `loops` ejecuciones, con las condiciones que tiene.
    fn seal(&mut self, loops: f64) -> Run<()> {
        let cols = self.types();
        let env = &self.env_types;
        let col_of = |name: &str| match parse_syn(name)? {
            (b'o', i) => Some((i, *cols.get(i)?)),
            _ => None,
        };
        let names = Names {
            own: &cols,
            ngroups: 0,
            env,
            subs: &[],
        };
        let ty_of = |e: &PlainExpr| kabi_expr::bind(e, &names).ok().map(|t| t.ty());
        let mut parts = Vec::new();
        for c in &self.conds {
            access::conjuncts(c, &mut parts);
        }
        let mut sargs = Vec::new();
        let mut other = 1.0;
        for c in parts {
            let before = sargs.len();
            access::sargs(c, &col_of, &ty_of, &mut sargs);
            // La clave no puede depender de la fila que se busca.
            let mut i = before;
            while i < sargs.len() {
                if uses_own(&sargs[i].key) {
                    sargs.remove(i);
                } else {
                    i += 1;
                }
            }
            if sargs.len() == before {
                other *= access::default_sel(c);
            }
        }
        self.by_key = self.keyable || access::keyed(&self.source(&cols), &sargs);
        let choice = access::choose(&self.source(&cols), &sargs, other, loops);
        let key = |i: usize| -> Run<Seek> {
            let s = &sargs[i];
            let typed = match s.konst {
                Some(_) => None,
                // Se evalúa sobre el entorno solo.
                None => Some(kabi_expr::bind(
                    &s.key,
                    &Names {
                        own: &[],
                        ngroups: 0,
                        env,
                        subs: &[],
                    },
                )?),
            };
            Ok(Seek {
                col: s.col,
                op: s.op,
                konst: s.konst.clone(),
                typed,
                text: s.key.clone(),
            })
        };
        let keys = |list: &[usize]| list.iter().map(|i| key(*i)).collect::<Run<Vec<_>>>();
        self.exec = match &choice.path {
            Path::Full => Exec::Full,
            Path::Range {
                index, eq, lo, hi, ..
            } => Exec::Range {
                index: index.clone(),
                eq: keys(eq)?,
                lo: lo.map(key).transpose()?.map(Box::new),
                hi: hi.map(key).transpose()?.map(Box::new),
            },
            Path::Hash { eq } => Exec::Hash { keys: keys(eq)? },
        };
        self.choice = choice;
        Ok(())
    }

    /// Apunta una lectura del almacén.
    fn read<D: Disk>(&self, q: &Q<'_, '_, D>, rows: usize, range: bool) {
        q.cx.read(rows, range);
        self.reads.set(self.reads.get() + rows as u64);
    }

    /// Su tabla hash sobre las columnas de `keys`, construida la primera vez. `None` si
    /// algún valor no cabe en el tipo de su columna: entonces decide el filtro.
    fn table(&self, rows: &Rows, keys: &[Seek]) -> Option<Rc<HashTable>> {
        // La tabla de trabajo cambia en cada vuelta: su tabla hash no se guarda.
        let fixed = !matches!(self.src, Src::Work { .. });
        if fixed && let Some(t) = self.hash.borrow().as_ref() {
            return t.clone();
        }
        let build = || {
            let mut t = HashTable::new();
            'rows: for (i, (_, row)) in rows.iter().enumerate() {
                let mut k = Vec::new();
                for key in keys {
                    let ty = self.cols[key.col].1;
                    match ty.coerce(&row[key.col]) {
                        // Un `NULL` no es igual a nada.
                        Ok(Value::Null) => continue 'rows,
                        Ok(v) => key::encode(&mut k, ty, &v, false),
                        Err(_) => return None,
                    }
                }
                t.entry(k).or_default().push(i);
            }
            Some(Rc::new(t))
        };
        let t = build();
        if fixed {
            *self.hash.borrow_mut() = Some(t.clone());
        }
        t
    }
}

fn visit_scans(p: &mut Plan, f: &mut dyn FnMut(&mut Scan)) {
    match &mut p.node {
        Node::Scan(s) => f(s),
        Node::Apply { left, right, .. } => {
            visit_scans(left, f);
            visit_scans(right, f);
        }
        Node::Filter { input, .. } | Node::Project { input, .. } => visit_scans(input, f),
        Node::One => {}
    }
}

/// Baja una condición del `WHERE` a la lectura de la tabla más a la derecha de las que
/// usa: las demás están en su entorno, así que puede elegir un índice con sus valores.
/// Devuelve la condición si no se puede bajar: lleva subconsultas, no usa ninguna
/// tabla, o su tabla está en el lado que un `JOIN` externo rellena con `NULL`.
fn push_where(from: &mut Plan, p: Pending) -> Run<Option<Pending>> {
    if !p.subs.is_empty() {
        return Ok(Some(p));
    }
    let fields = from.fields.clone();
    let mut ids = Vec::new();
    p.plain.walk(&mut |n| {
        if let PlainExpr::Col(c) = n
            && let Some((b'o', i)) = parse_syn(c)
        {
            ids.push(fields[i].id);
        }
    });
    if ids.is_empty() {
        return Ok(Some(p));
    }
    let mut p = Some(p);
    let mut error = None;
    visit_scans(from, &mut |s| {
        let own = |id: &u32| s.own_ids.contains(id);
        if p.is_none()
            || !s.where_ok
            || !ids.iter().any(own)
            || !ids.iter().all(|id| own(id) || s.env_ids.contains(id))
        {
            return;
        }
        let local = s.env_ids.len();
        let cond = rename(p.take().expect("condición"), &|k, i| match k {
            b'o' => {
                let id = fields[i].id;
                Some(match s.own_ids.iter().position(|x| *x == id) {
                    Some(k) => col('o', k),
                    None => col(
                        'e',
                        s.env_ids
                            .iter()
                            .position(|x| *x == id)
                            .expect("en el entorno"),
                    ),
                })
            }
            // Lo de fuera de la consulta queda detrás de las tablas de su izquierda.
            b'e' => Some(col('e', local + i)),
            _ => None,
        });
        if let Err(e) = s.push(cond.plain) {
            error = Some(e);
        }
    });
    match error {
        Some(e) => Err(e),
        None => Ok(p),
    }
}

/// Filas de una lectura que cumplen sus condiciones, con `env` como entorno. El acceso
/// solo tiene que leer de más: el filtro decide.
fn scan_rows<D: Disk>(q: &mut Q<'_, '_, D>, s: &Scan, env: &[Value]) -> Run<Vec<Row>> {
    // Todas sus filas: se leen una vez y después se recorren en memoria.
    let all = |q: &mut Q<'_, '_, D>| -> Run<Rc<Rows>> {
        if let Src::Work { work, .. } = &s.src {
            return Ok(work.borrow().clone());
        }
        if let Some(rows) = s.rows.borrow().clone() {
            return Ok(rows);
        }
        if let Src::Cte(c) = &s.src {
            let rows = with::rows(q, c)?;
            *s.rows.borrow_mut() = Some(rows.clone());
            return Ok(rows);
        }
        let rows: Rows = match &s.src {
            Src::Table { d, .. } => {
                let rows = q.db.scan(q.txn, d, &[], &[], usize::MAX)?;
                s.read(q, rows.len(), false);
                rows
            }
            Src::Derived(plan) => run_query(q, plan, &[])?
                .into_iter()
                .map(|r| (Vec::new(), r))
                .collect(),
            Src::Catalog => unreachable!("sus filas se cargan al planificar"),
            Src::Cte(_) | Src::Work { .. } => unreachable!("se leen arriba"),
        };
        let rows = Rc::new(rows);
        *s.rows.borrow_mut() = Some(rows.clone());
        Ok(rows)
    };
    // Valores de las claves en esta ejecución. Se evalúan aparte y en modo estricto:
    // una que falle deja la decisión al filtro.
    let values = |keys: &mut dyn Iterator<Item = &Seek>| -> Probe {
        access::probe(keys.map(|k| {
            let v = match (&k.konst, &k.typed) {
                (Some(v), _) => Some(v.clone()),
                (None, Some(t)) => t.eval(env, &mut Ctx::new(true)).ok(),
                (None, None) => None,
            };
            (v, s.cols[k.col].1)
        }))
    };
    let (rows, pick): (Rc<Rows>, Option<Vec<usize>>) = match (&s.exec, &s.src) {
        (Exec::Range { index, eq, lo, hi }, Src::Table { d, .. }) => {
            match values(&mut eq.iter().chain(lo.as_deref()).chain(hi.as_deref())) {
                Probe::Empty => return Ok(Vec::new()),
                Probe::All => (all(q)?, None),
                Probe::Keys(mut vals) => {
                    let top = hi.as_ref().map(|_| vals.pop().expect("límite"));
                    let bottom = lo.as_ref().map(|_| vals.pop().expect("límite"));
                    let mut from = vals.clone();
                    from.extend(bottom);
                    let mut to = vals;
                    to.extend(top);
                    let r = match index {
                        None => q.db.scan(q.txn, d, &from, &to, usize::MAX),
                        Some(name) => q.db.scan_index(q.txn, d, name, &from, &to, usize::MAX),
                    };
                    match r {
                        // La instantánea es anterior al índice: se lee la tabla.
                        Err(DbError::TableDefChanged) => (all(q)?, None),
                        r => {
                            let rows = r?;
                            s.read(q, rows.len(), true);
                            (Rc::new(rows), None)
                        }
                    }
                }
            }
        }
        (Exec::Hash { keys }, _) => match values(&mut keys.iter()) {
            Probe::Empty => return Ok(Vec::new()),
            Probe::All => (all(q)?, None),
            Probe::Keys(vals) => {
                let rows = all(q)?;
                match s.table(&rows, keys) {
                    None => (rows, None),
                    Some(t) => {
                        let mut k = Vec::new();
                        for (v, key) in vals.iter().zip(keys) {
                            key::encode(&mut k, s.cols[key.col].1, v, false);
                        }
                        let pick = t.get(&k).cloned().unwrap_or_default();
                        (rows, Some(pick))
                    }
                }
            }
        },
        _ => (all(q)?, None),
    };
    let passes = |q: &mut Q<'_, '_, D>, row: &[Value]| -> Run<bool> {
        let Some(t) = &s.filter else { return Ok(true) };
        if s.reach == 0 {
            return Ok(t.truth(row, &mut q.ev)? == Some(true));
        }
        let mut full = row.to_vec();
        full.extend_from_slice(env);
        Ok(t.truth(&full, &mut q.ev)? == Some(true))
    };
    let mut out = Vec::new();
    let mut see = |q: &mut Q<'_, '_, D>, (pk, row): &(Vec<u8>, Row)| -> Run<()> {
        q.cx.tick(q.db, 1)?;
        if !passes(q, row)? {
            return Ok(());
        }
        let Src::Table { d, .. } = &s.src else {
            out.push(row.clone());
            return Ok(());
        };
        let mut row = if !s.lock {
            row.clone()
        } else if let Some(row) = q.db.get_for_update(q.txn, d, pk)?
            && passes(q, &row)?
        {
            row
        } else {
            return Ok(());
        };
        if s.keyed {
            row.push(Value::Bytes(pk.clone()));
        }
        out.push(row);
        Ok(())
    };
    match pick {
        None => {
            for r in rows.iter() {
                see(q, r)?;
            }
        }
        Some(pick) => {
            for i in pick {
                see(q, &rows[i])?;
            }
        }
    }
    Ok(out)
}

fn run_plan<D: Disk>(q: &mut Q<'_, '_, D>, p: &Plan, env: &[Value]) -> Run<Vec<Row>> {
    q.cx.tick(q.db, 1)?;
    let rows = run_node(q, p, env)?;
    let (loops, n) = p.stat.get();
    p.stat.set((loops + 1, n + rows.len() as u64));
    Ok(rows)
}

fn run_node<D: Disk>(q: &mut Q<'_, '_, D>, p: &Plan, env: &[Value]) -> Run<Vec<Row>> {
    match &p.node {
        Node::One => Ok(vec![Vec::new()]),
        Node::Scan(s) => scan_rows(q, s, env),
        Node::Apply { left, right, outer } => {
            let width = right.fields.len();
            // Un lado derecho que no depende del izquierdo se ejecuta una vez.
            let fixed = plan_reach(right) == 0;
            let mut once: Option<Vec<Row>> = None;
            let mut out = Vec::new();
            for l in run_plan(q, left, env)? {
                let mut inner = l.clone();
                inner.extend_from_slice(env);
                let rows = if fixed {
                    match &once {
                        Some(rows) => rows.clone(),
                        None => once.insert(run_plan(q, right, &inner)?).clone(),
                    }
                } else {
                    run_plan(q, right, &inner)?
                };
                if rows.is_empty() && *outer {
                    let mut row = l;
                    row.resize(row.len() + width, Value::Null);
                    out.push(row);
                    continue;
                }
                // Un producto en memoria también es trabajo.
                q.cx.tick(q.db, rows.len())?;
                for r in rows {
                    let mut row = l.clone();
                    row.extend(r);
                    out.push(row);
                }
            }
            Ok(out)
        }
        Node::Filter { input, cond } => {
            let mut out = Vec::new();
            for row in run_plan(q, input, env)? {
                q.cx.tick(q.db, 1)?;
                if cond.truth(q, &row, env)? {
                    out.push(row);
                }
            }
            Ok(out)
        }
        Node::Project { input, map } => Ok(run_plan(q, input, env)?
            .into_iter()
            .map(|row| map.iter().map(|i| row[*i].clone()).collect())
            .collect()),
    }
}

/// Valor de un agregado sobre las filas de un grupo.
fn aggregate<D: Disk>(
    q: &mut Q<'_, '_, D>,
    a: &AggSpec,
    rows: &[&Row],
    env: &[Value],
) -> Run<Value> {
    let Some(arg) = &a.arg else {
        return Ok(Value::Int(rows.len() as i64));
    };
    let ty = arg.typed.ty();
    let mut vals = Vec::with_capacity(rows.len());
    for row in rows {
        let v = arg.eval(q, row, env)?;
        if v != Value::Null {
            vals.push(v);
        }
    }
    if a.distinct {
        vals.sort_by(|x, y| kabi_expr::order(x, y, ty));
        vals.dedup_by(|x, y| kabi_expr::order(x, y, ty).is_eq());
    }
    let mut acc = Acc::new(a);
    for v in &vals {
        acc.add(v)?;
    }
    acc.value()
}

/// Acumulador de un agregado: recibe valores, de uno en uno, y da el resultado de los
/// que lleva. Los `NULL` no cuentan.
struct Acc<'a> {
    out: &'a AggOut,
    ty: Ty,
    /// Valores que no son `NULL`.
    n: usize,
    decimal: Option<Decimal>,
    double: Option<f64>,
    /// El menor o el mayor.
    best: Option<Value>,
}

impl<'a> Acc<'a> {
    fn new(a: &'a AggSpec) -> Acc<'a> {
        Acc {
            out: &a.out,
            ty: a.arg.as_ref().map_or(Ty::Int, |c| c.typed.ty()),
            n: 0,
            decimal: None,
            double: None,
            best: None,
        }
    }

    fn overflow() -> super::Failure {
        fail(1690, "el resultado de un agregado no cabe en DECIMAL")
    }

    fn add(&mut self, v: &Value) -> Run<()> {
        if *v == Value::Null {
            return Ok(());
        }
        self.n += 1;
        match (self.out, v) {
            (AggOut::SumDecimal | AggOut::AvgDecimal, Value::Decimal(d)) => {
                self.decimal = Some(match self.decimal.take() {
                    None => d.clone(),
                    Some(s) => s.add(d).ok_or_else(Self::overflow)?,
                });
            }
            (AggOut::SumDouble | AggOut::AvgDouble, Value::Double(x)) => {
                self.double = Some(self.double.map_or(*x, |s| s + x));
            }
            // A igualdad, el menor es el primero que llegó y el mayor, el último.
            (AggOut::Min, v) => {
                let less = |b: &Value| kabi_expr::order(v, b, self.ty).is_lt();
                if self.best.as_ref().is_none_or(less) {
                    self.best = Some(v.clone());
                }
            }
            (AggOut::Max, v) => {
                let more = |b: &Value| kabi_expr::order(v, b, self.ty).is_ge();
                if self.best.as_ref().is_none_or(more) {
                    self.best = Some(v.clone());
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn value(&self) -> Run<Value> {
        let n = self.n;
        Ok(match self.out {
            AggOut::Count => Value::Int(n as i64),
            AggOut::SumDecimal => self.decimal.clone().map_or(Value::Null, Value::Decimal),
            AggOut::AvgDecimal => match &self.decimal {
                None => Value::Null,
                Some(s) => Value::Decimal(
                    s.div(&Decimal::from_i128(n as i128), 4)
                        .ok_or_else(Self::overflow)?,
                ),
            },
            AggOut::SumDouble | AggOut::AvgDouble => match self.double {
                None => Value::Null,
                Some(s) => {
                    let x = if matches!(self.out, AggOut::AvgDouble) {
                        s / n as f64
                    } else {
                        s
                    };
                    if !x.is_finite() {
                        return Err(fail(1690, "el resultado de un agregado no cabe en DOUBLE"));
                    }
                    Value::Double(x)
                }
            },
            AggOut::Min | AggOut::Max => self.best.clone().unwrap_or(Value::Null),
        })
    }
}

fn run_select<D: Disk>(q: &mut Q<'_, '_, D>, p: &SelectPlan, env: &[Value]) -> Run<Vec<Row>> {
    let mut rows = run_plan(q, &p.from, env)?;
    for f in &p.filters {
        let mut kept = Vec::with_capacity(rows.len());
        for row in rows {
            q.cx.tick(q.db, 1)?;
            if f.truth(q, &row, env)? {
                kept.push(row);
            }
        }
        rows = kept;
    }
    if let Some((keys, aggs)) = &p.agg {
        let mut key_rows = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut k = Vec::with_capacity(keys.len());
            for c in keys {
                k.push(c.eval(q, row, env)?);
            }
            key_rows.push(k);
        }
        let tys: Vec<Ty> = keys.iter().map(|c| c.typed.ty()).collect();
        let (class, n) = classes(&key_rows, &tys);
        // Sin `GROUP BY` hay un solo grupo, aunque no haya filas.
        let n = if keys.is_empty() { 1 } else { n };
        let mut groups: Vec<Vec<&Row>> = vec![Vec::new(); n];
        let mut firsts: Vec<Option<usize>> = vec![None; n];
        for (i, c) in class.iter().enumerate() {
            groups[*c].push(&rows[i]);
            firsts[*c].get_or_insert(i);
        }
        let mut post = Vec::with_capacity(n);
        for (g, members) in groups.iter().enumerate() {
            // Agregar un grupo es recorrer sus filas.
            q.cx.tick(q.db, members.len())?;
            let mut row = match firsts[g] {
                Some(i) => key_rows[i].clone(),
                None => Vec::new(),
            };
            for a in aggs {
                row.push(aggregate(q, a, members, env)?);
            }
            post.push(row);
        }
        rows = post;
    }
    if let Some(h) = &p.having {
        let mut kept = Vec::with_capacity(rows.len());
        for row in rows {
            q.cx.tick(q.db, 1)?;
            if h.truth(q, &row, env)? {
                kept.push(row);
            }
        }
        rows = kept;
    }
    if !p.windows.is_empty() {
        window::apply(q, &p.windows, &mut rows, env)?;
    }
    // Lista de selección y claves de orden.
    let mut out: Vec<(Row, Row)> = Vec::with_capacity(rows.len());
    for row in &rows {
        q.cx.tick(q.db, 1)?;
        let mut vals = Vec::with_capacity(p.items.len());
        for c in &p.items {
            vals.push(c.eval(q, row, env)?);
        }
        let mut ks = Vec::with_capacity(p.keys.len());
        for (k, _) in &p.keys {
            ks.push(match k {
                Key::Out(i) => vals[*i].clone(),
                Key::Expr(c) => c.eval(q, row, env)?,
            });
        }
        out.push((ks, vals));
    }
    if p.distinct {
        let tys: Vec<Ty> = p.items.iter().map(|c| c.typed.ty()).collect();
        let vals: Vec<Row> = out.iter().map(|(_, v)| v.clone()).collect();
        let (class, _) = classes(&vals, &tys);
        let mut seen = std::collections::BTreeSet::new();
        let mut i = 0;
        out.retain(|_| {
            i += 1;
            seen.insert(class[i - 1])
        });
    }
    let key_tys: Vec<(Ty, bool)> = p
        .keys
        .iter()
        .map(|(k, desc)| match k {
            Key::Out(i) => (p.items[*i].typed.ty(), *desc),
            Key::Expr(c) => (c.typed.ty(), *desc),
        })
        .collect();
    out.sort_by(|a, b| {
        for (i, (ty, desc)) in key_tys.iter().enumerate() {
            let o = kabi_expr::order(&a.0[i], &b.0[i], *ty);
            if o.is_ne() {
                return if *desc { o.reverse() } else { o };
            }
        }
        Ordering::Equal
    });
    Ok(out.into_iter().map(|(_, v)| v).collect())
}

fn run_query<D: Disk>(q: &mut Q<'_, '_, D>, p: &QueryPlan, env: &[Value]) -> Run<Vec<Row>> {
    let mut rows = match &p.body {
        Body::Select(s) => run_select(q, s, env)?,
        Body::Set {
            op,
            left,
            right,
            all,
            unify,
        } => {
            let mut rows = Vec::new();
            let mut nleft = 0;
            for (side, plan) in [left, right].into_iter().enumerate() {
                for row in run_query(q, plan, env)? {
                    let mut out = Vec::with_capacity(row.len());
                    for (v, t) in row.into_iter().zip(unify) {
                        // `COALESCE(izquierda, derecha)` convierte al tipo común.
                        let pair = if side == 0 {
                            [v, Value::Null]
                        } else {
                            [Value::Null, v]
                        };
                        out.push(t.eval(&pair, &mut q.ev)?);
                    }
                    rows.push(out);
                }
                if side == 0 {
                    nleft = rows.len();
                }
            }
            // Comparar las filas de los dos lados también es trabajo.
            q.cx.tick(q.db, rows.len())?;
            let tys: Vec<Ty> = unify.iter().map(Typed::ty).collect();
            let (class, n) = classes(&rows, &tys);
            let keep = set_keep(*op, *all, &class, n, nleft);
            let mut i = 0;
            rows.retain(|_| {
                i += 1;
                keep[i - 1]
            });
            rows
        }
    };
    if !p.order.is_empty() {
        rows.sort_by(|a, b| {
            for (i, desc) in &p.order {
                let o = kabi_expr::order(&a[*i], &b[*i], p.columns[*i].ty);
                if o.is_ne() {
                    return if *desc { o.reverse() } else { o };
                }
            }
            Ordering::Equal
        });
    }
    if let Some((n, offset)) = &p.limit {
        let skip = match offset {
            None => 0,
            Some(o) => count(q.cx, o)?,
        };
        let take = count(q.cx, n)?;
        rows = rows.into_iter().skip(skip).take(take).collect();
    }
    let (loops, n) = p.stat.get();
    p.stat.set((loops + 1, n + rows.len() as u64));
    Ok(rows)
}

/// Ejecuta una consulta.
pub(crate) fn query<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    query: &Query,
) -> Run<Table> {
    let (out, ev) = {
        let mut q = Q::new(db, &*cx, txn, false);
        let plan = q.plan_query(query)?;
        let rows = run_query(&mut q, &plan, &[])?;
        ((plan.columns, rows), q.ev)
    };
    cx.absorb(&ev);
    Ok(out)
}
