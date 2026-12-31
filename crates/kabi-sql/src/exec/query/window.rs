//! Funciones de ventana. Ver "Diseño del hito 20".
//!
//! Se calculan después de agrupar y de `HAVING`, y antes de la lista de selección: cada
//! una añade una columna a la fila. Para cada ventana, las filas se ordenan por su
//! partición y su orden (a igualdad, como estaban), y cada partición se recorre una
//! vez. El orden en que salen las filas no cambia.
//!
//! **Marco.** Sin marco escrito, con `ORDER BY` va del principio de la partición a la
//! última fila igual a la actual (`RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW`),
//! y sin él es la partición entera: lo que dice el estándar y hace MySQL. `ROWS` cuenta
//! filas; `RANGE` con un número compara valores de la única clave de orden, y una fila
//! con la clave a `NULL` solo tiene en su marco a las que también la tienen.
//!
//! **Coste.** Un agregado cuyo marco empieza al principio de la partición se acumula
//! (lineal); con otro inicio se recalcula por fila, y ese trabajo se cuenta para que la
//! sentencia se pueda cortar.

use super::*;
use crate::ast::{Bound, Frame, NamedWindow, Over, WinFunc, WindowSpec};

/// Función de ventana vista al resolver una expresión, sobre las filas de antes de
/// agrupar. Dos iguales comparten columna.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct WinAst {
    func: WinFunc,
    args: Vec<PlainExpr>,
    partition: Vec<PlainExpr>,
    order: Vec<(PlainExpr, bool)>,
    frame: Option<Frame>,
}

/// Lo que hace falta para admitir funciones de ventana en una expresión: las ventanas
/// con nombre de su `SELECT` y las funciones vistas hasta ahora.
pub(super) struct Scope {
    pub named: Vec<NamedWindow>,
    pub list: Vec<WinAst>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Edge {
    UnboundedPreceding,
    Preceding(usize),
    Current,
    Following(usize),
    UnboundedFollowing,
}

#[derive(Debug)]
struct FramePlan {
    rows: bool,
    start: Edge,
    end: Edge,
    /// En un `RANGE` con número: si una fila está ya dentro del inicio, y si aún no ha
    /// pasado del fin. Se evalúan sobre la clave de la fila, la de la actual y el número.
    lo: Option<Typed>,
    hi: Option<Typed>,
}

#[derive(Debug)]
enum Kind {
    RowNumber,
    Rank,
    DenseRank,
    PercentRank,
    CumeDist,
    Ntile(usize),
    /// `LAG` (`back`) y `LEAD`: el valor de la fila que está `by` puestos más allá, o
    /// el valor por defecto. `unify` da el tipo común de los dos.
    Shift {
        back: bool,
        by: usize,
        value: Compiled,
        default: Option<Compiled>,
        unify: Typed,
    },
    First(Compiled),
    Last(Compiled),
    Nth(Compiled, usize),
    Agg(AggSpec),
}

/// Función de ventana lista para ejecutar.
#[derive(Debug)]
pub(super) struct WinPlan {
    kind: Kind,
    partition: Vec<Compiled>,
    order: Vec<(Compiled, bool)>,
    frame: FramePlan,
}

impl WinPlan {
    /// Sus expresiones, para saber hasta dónde del entorno llegan.
    pub(super) fn each(&self, f: &mut dyn FnMut(&Compiled)) {
        self.partition.iter().for_each(&mut *f);
        self.order.iter().for_each(|(c, _)| f(c));
        match &self.kind {
            Kind::Shift { value, default, .. } => {
                f(value);
                default.iter().for_each(&mut *f);
            }
            Kind::First(c) | Kind::Last(c) | Kind::Nth(c, _) => f(c),
            Kind::Agg(a) => a.arg.iter().for_each(&mut *f),
            _ => {}
        }
    }

    /// Nombre para `EXPLAIN`.
    pub(super) fn describe(&self) -> String {
        let name = match &self.kind {
            Kind::RowNumber => "ROW_NUMBER",
            Kind::Rank => "RANK",
            Kind::DenseRank => "DENSE_RANK",
            Kind::PercentRank => "PERCENT_RANK",
            Kind::CumeDist => "CUME_DIST",
            Kind::Ntile(_) => "NTILE",
            Kind::Shift { back: true, .. } => "LAG",
            Kind::Shift { back: false, .. } => "LEAD",
            Kind::First(_) => "FIRST_VALUE",
            Kind::Last(_) => "LAST_VALUE",
            Kind::Nth(..) => "NTH_VALUE",
            Kind::Agg(_) => "aggregate",
        };
        format!(
            "{name} ({} partition key(s), {} order key(s))",
            self.partition.len(),
            self.order.len()
        )
    }
}

/// `ER_WINDOW_INVALID_WINDOW_FUNC_USE`.
pub(super) fn misplaced(func: WinFunc) -> super::super::Failure {
    fail(
        3593,
        format!(
            "la función de ventana {} solo puede ir en la lista de selección o en el \
             ORDER BY, y no dentro de otra",
            func.name()
        ),
    )
}

fn named<'w>(all: &'w [NamedWindow], name: &str) -> Run<&'w NamedWindow> {
    all.iter()
        .find(|w| w.name.eq_ignore_ascii_case(name))
        // `ER_WINDOW_NO_SUCH_WINDOW`.
        .ok_or_else(|| {
            fail(
                3579,
                format!("no hay ninguna ventana con el nombre '{name}'"),
            )
        })
}

type Parts = (Vec<Expr>, Vec<OrderItem>, Option<Frame>);

/// Partición, orden y marco de una ventana, con lo que hereda de su base.
fn flatten(all: &[NamedWindow], s: &WindowSpec, depth: usize) -> Run<Parts> {
    let Some(base) = &s.base else {
        return Ok((s.partition_by.clone(), s.order_by.clone(), s.frame.clone()));
    };
    if depth > all.len() {
        // `ER_WINDOW_CIRCULARITY_IN_WINDOW_GRAPH`.
        return Err(fail(3580, "las ventanas con nombre se heredan en círculo"));
    }
    let (partition, order, frame) = flatten(all, &named(all, base)?.spec, depth + 1)?;
    if frame.is_some() {
        // `ER_WINDOW_NO_INHERIT_FRAME`.
        return Err(fail(
            3582,
            format!("la ventana '{base}' tiene un marco: no se puede heredar de ella"),
        ));
    }
    if !s.partition_by.is_empty() {
        // `ER_WINDOW_NO_CHILD_PARTITIONING`.
        return Err(fail(
            3581,
            format!("una ventana que hereda de '{base}' no puede tener su propio PARTITION BY"),
        ));
    }
    if !order.is_empty() && !s.order_by.is_empty() {
        // `ER_WINDOW_NO_REDEFINE_ORDER_BY`.
        return Err(fail(
            3583,
            format!(
                "la ventana '{base}' ya tiene ORDER BY: quien hereda de ella no puede poner otro"
            ),
        ));
    }
    let order = if order.is_empty() {
        s.order_by.clone()
    } else {
        order
    };
    Ok((partition, order, s.frame.clone()))
}

fn resolve(all: &[NamedWindow], over: &Over) -> Run<Parts> {
    match over {
        // Una ventana con nombre, tal cual: con su marco.
        Over::Named(n) => flatten(all, &named(all, n)?.spec, 1),
        Over::Spec(s) => flatten(all, s, 0),
    }
}

/// Entero sin signo escrito como literal o dado en un marcador.
fn whole(e: &PlainExpr) -> Option<usize> {
    match e {
        PlainExpr::Lit(Lit::Int(n)) => usize::try_from(*n).ok(),
        PlainExpr::Lit(Lit::UInt(n)) => usize::try_from(*n).ok(),
        _ => None,
    }
}

/// `ER_WRONG_ARGUMENTS`.
fn wrong(func: WinFunc) -> super::super::Failure {
    fail(
        1210,
        format!(
            "argumento incorrecto para {}: tiene que ser un entero escrito en la sentencia",
            func.name()
        ),
    )
}

fn simple(plain: &PlainExpr) -> Pending {
    Pending {
        plain: plain.clone(),
        subs: Vec::new(),
    }
}

impl WinAst {
    /// Pasa sus expresiones a las filas de después de agrupar.
    pub(super) fn into_post(self, groups: &[PlainExpr]) -> Run<WinAst> {
        let post = |e: PlainExpr| -> Run<PlainExpr> { Ok(to_post(simple(&e), groups)?.plain) };
        Ok(WinAst {
            func: self.func,
            args: self.args.into_iter().map(post).collect::<Run<_>>()?,
            partition: self.partition.into_iter().map(post).collect::<Run<_>>()?,
            order: self
                .order
                .into_iter()
                .map(|(e, desc)| Ok((post(e)?, desc)))
                .collect::<Run<_>>()?,
            frame: self.frame,
        })
    }
}

impl<D: Disk> Q<'_, '_, D> {
    /// Comprueba las ventanas con nombre de un `SELECT`, se usen o no.
    pub(super) fn check_windows(&self, all: &[NamedWindow], own: &[Field]) -> Run<()> {
        let scratch = RefCell::new(Vec::new());
        for w in all {
            let (partition, order, _) = flatten(all, &w.spec, 1)?;
            for e in partition.iter().chain(order.iter().map(|o| &o.expr)) {
                self.lower(e, own, Some(&scratch))?;
            }
        }
        Ok(())
    }

    /// Resuelve una función de ventana sobre la fila `own` y da su número: la columna
    /// `\0w` en la que quedará su valor.
    pub(super) fn lower_window(
        &self,
        scope: &mut Scope,
        func: WinFunc,
        args: &[Expr],
        over: &Over,
        own: &[Field],
        aggs: Option<&RefCell<Vec<AggAst>>>,
    ) -> Run<usize> {
        let (partition, order, frame) = resolve(&scope.named, over)?;
        let plain = |e: &Expr| -> Run<PlainExpr> {
            let p = self.lower(e, own, aggs)?;
            if !p.subs.is_empty() {
                return Err(pending("una subconsulta dentro de una función de ventana"));
            }
            Ok(p.plain)
        };
        let a = WinAst {
            func,
            args: args.iter().map(&plain).collect::<Run<_>>()?,
            partition: partition.iter().map(&plain).collect::<Run<_>>()?,
            order: order
                .iter()
                .map(|o| Ok((plain(&o.expr)?, o.desc)))
                .collect::<Run<_>>()?,
            frame,
        };
        Ok(match scope.list.iter().position(|o| *o == a) {
            Some(i) => i,
            None => {
                scope.list.push(a);
                scope.list.len() - 1
            }
        })
    }

    /// Función de ventana lista para ejecutar sobre las filas `post`, con el tipo de su
    /// resultado.
    pub(super) fn window_plan(
        &mut self,
        a: &WinAst,
        post: &[Field],
        ngroups: usize,
    ) -> Run<(WinPlan, ColumnType)> {
        let mut partition = Vec::with_capacity(a.partition.len());
        for e in &a.partition {
            partition.push(self.finish(simple(e), post, ngroups)?);
        }
        let mut order = Vec::with_capacity(a.order.len());
        for (e, desc) in &a.order {
            order.push((self.finish(simple(e), post, ngroups)?, *desc));
        }
        let frame = self.frame_plan(a, &order)?;
        let count = ColumnType::BigInt { unsigned: true };
        let (kind, ty) = match a.func {
            WinFunc::RowNumber => (Kind::RowNumber, count),
            WinFunc::Rank => (Kind::Rank, count),
            WinFunc::DenseRank => (Kind::DenseRank, count),
            WinFunc::PercentRank => (Kind::PercentRank, ColumnType::Double),
            WinFunc::CumeDist => (Kind::CumeDist, ColumnType::Double),
            WinFunc::Ntile => {
                let n = whole(&a.args[0])
                    .filter(|n| *n > 0)
                    .ok_or_else(|| wrong(a.func))?;
                (Kind::Ntile(n), count)
            }
            WinFunc::Lag | WinFunc::Lead => {
                let value = self.finish(simple(&a.args[0]), post, ngroups)?;
                let by = match a.args.get(1) {
                    None => 1,
                    Some(e) => whole(e).ok_or_else(|| wrong(a.func))?,
                };
                let default = match a.args.get(2) {
                    None => None,
                    Some(e) => Some(self.finish(simple(e), post, ngroups)?),
                };
                let vt = column_type(value.typed.ty());
                let dt = default.as_ref().map_or(vt, |d| column_type(d.typed.ty()));
                let unify = kabi_expr::bind(
                    &PlainExpr::Func(Func::Coalesce, vec![col('o', 0), col('o', 1)]),
                    &Names {
                        own: &[vt, dt],
                        ngroups: 0,
                        env: &[],
                        subs: &[],
                    },
                )?;
                let ty = column_type(unify.ty());
                let kind = Kind::Shift {
                    back: a.func == WinFunc::Lag,
                    by,
                    value,
                    default,
                    unify,
                };
                (kind, ty)
            }
            WinFunc::FirstValue | WinFunc::LastValue | WinFunc::NthValue => {
                let value = self.finish(simple(&a.args[0]), post, ngroups)?;
                let ty = column_type(value.typed.ty());
                let kind = match a.func {
                    WinFunc::FirstValue => Kind::First(value),
                    WinFunc::LastValue => Kind::Last(value),
                    _ => {
                        let n = whole(&a.args[1])
                            .filter(|n| *n > 0)
                            .ok_or_else(|| wrong(a.func))?;
                        Kind::Nth(value, n)
                    }
                };
                (kind, ty)
            }
            WinFunc::Agg(func) => {
                let agg = AggAst {
                    func,
                    distinct: false,
                    arg: a.args.first().cloned(),
                };
                let (spec, ty) = self.agg_spec(&agg, post, ngroups)?;
                (Kind::Agg(spec), ty)
            }
        };
        let plan = WinPlan {
            kind,
            partition,
            order,
            frame,
        };
        Ok((plan, ty))
    }

    fn frame_plan(&mut self, a: &WinAst, order: &[(Compiled, bool)]) -> Run<FramePlan> {
        let Some(f) = &a.frame else {
            return Ok(FramePlan {
                rows: order.is_empty(),
                start: Edge::UnboundedPreceding,
                end: if order.is_empty() {
                    Edge::UnboundedFollowing
                } else {
                    Edge::Current
                },
                lo: None,
                hi: None,
            });
        };
        let cx = self.cx;
        let edge = |b: &Bound, code: u16, which: &str| -> Run<Edge> {
            let n = |e: &Expr| {
                count(cx, e).map_err(|_| {
                    // `ER_WINDOW_FRAME_START_ILLEGAL` y `ER_WINDOW_FRAME_END_ILLEGAL`.
                    fail(
                        code,
                        format!("el {which} del marco tiene que ser un entero que no sea negativo"),
                    )
                })
            };
            Ok(match b {
                Bound::UnboundedPreceding => Edge::UnboundedPreceding,
                Bound::Preceding(e) => Edge::Preceding(n(e)?),
                Bound::CurrentRow => Edge::Current,
                Bound::Following(e) => Edge::Following(n(e)?),
                Bound::UnboundedFollowing => Edge::UnboundedFollowing,
            })
        };
        let (start, end) = (edge(&f.start, 3584, "inicio")?, edge(&f.end, 3585, "fin")?);
        if start == Edge::UnboundedFollowing {
            return Err(fail(
                3584,
                "un marco no puede empezar en UNBOUNDED FOLLOWING",
            ));
        }
        if end == Edge::UnboundedPreceding {
            return Err(fail(
                3585,
                "un marco no puede acabar en UNBOUNDED PRECEDING",
            ));
        }
        let rank = |e: Edge| match e {
            Edge::UnboundedPreceding => 0,
            Edge::Preceding(_) => 1,
            Edge::Current => 2,
            Edge::Following(_) => 3,
            Edge::UnboundedFollowing => 4,
        };
        if rank(start) > rank(end) {
            // `ER_WINDOW_FRAME_ILLEGAL`.
            return Err(fail(3586, "el marco acaba antes de empezar"));
        }
        let offset = |e: Edge| matches!(e, Edge::Preceding(_) | Edge::Following(_));
        if f.rows || !(offset(start) || offset(end)) {
            return Ok(FramePlan {
                rows: f.rows,
                start,
                end,
                lo: None,
                hi: None,
            });
        }
        // `RANGE` con un número: una sola clave de orden, y numérica.
        let [(key, desc)] = order else {
            // `ER_WINDOW_RANGE_FRAME_ORDER_TYPE`.
            return Err(fail(
                3587,
                "un marco RANGE con un número necesita un ORDER BY de una sola expresión",
            ));
        };
        let kt = match key.typed.ty() {
            Ty::Int | Ty::UInt | Ty::Decimal(_) | Ty::Double => column_type(key.typed.ty()),
            Ty::Date | Ty::DateTime(_) | Ty::Time(_) => {
                return Err(pending(
                    "un marco RANGE sobre fechas (necesita un intervalo)",
                ));
            }
            // `ER_WINDOW_RANGE_FRAME_NUMERIC_TYPE`.
            _ => {
                return Err(fail(
                    3589,
                    "un marco RANGE con un número necesita un ORDER BY numérico",
                ));
            }
        };
        let own = [
            kt,
            kt,
            ColumnType::Decimal {
                precision: 65,
                scale: 0,
            },
        ];
        let names = Names {
            own: &own,
            ngroups: 0,
            env: &[],
            subs: &[],
        };
        // La fila `j` frente a la actual `k` y el número `x`, solo con sumas: en orden
        // ascendente, `n PRECEDING` es `clave(k) - x`, y `clave(j) >= clave(k) - x` es
        // `clave(j) + x >= clave(k)`.
        let test = |e: Edge, start: bool| -> Run<Option<Typed>> {
            let preceding = match e {
                Edge::Preceding(_) => true,
                Edge::Following(_) => false,
                _ => return Ok(None),
            };
            let add = |a: usize, b: usize| {
                PlainExpr::Binary(BinOp::Add, Box::new(col('o', a)), Box::new(col('o', b)))
            };
            let (l, r) = if preceding != *desc {
                (add(0, 2), col('o', 1))
            } else {
                (col('o', 0), add(1, 2))
            };
            let op = if start != *desc { BinOp::Ge } else { BinOp::Le };
            let e = PlainExpr::Binary(op, Box::new(l), Box::new(r));
            Ok(Some(kabi_expr::bind(&e, &names)?))
        };
        Ok(FramePlan {
            rows: false,
            start,
            end,
            lo: test(start, true)?,
            hi: test(end, false)?,
        })
    }
}

/// Primera posición de `lo..hi` en la que `f` es cierta, o `hi`; `f` pasa de falsa a
/// cierta una sola vez.
fn first_true(mut lo: usize, mut hi: usize, f: &mut dyn FnMut(usize) -> Run<bool>) -> Run<usize> {
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if f(mid)? {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Ok(lo)
}

/// Lo que se sabe de una partición ya ordenada.
struct Part<'a> {
    /// Posición en el resultado de cada fila, en el orden de la ventana.
    at: &'a [usize],
    /// Para cada fila, dónde empiezan y dónde acaban las iguales a ella en el orden.
    peer_start: Vec<usize>,
    peer_end: Vec<usize>,
    /// Clave de orden de cada fila (solo en un `RANGE` con número) y el tramo de las
    /// que no la tienen a `NULL`.
    keys: Vec<Value>,
    solid: (usize, usize),
}

impl FramePlan {
    /// Marco de la fila `k` de la partición: de `lo` a `hi`, sin incluir `hi`.
    fn of(&self, p: &Part<'_>, k: usize, ev: &mut Ctx) -> Run<(usize, usize)> {
        let len = p.at.len();
        let x = |n: usize| Value::Decimal(Decimal::from_i128(n as i128));
        let (lo, hi) = if self.rows {
            let lo = match self.start {
                Edge::UnboundedPreceding => 0,
                Edge::Preceding(n) => k.saturating_sub(n),
                Edge::Current => k,
                Edge::Following(n) => k.saturating_add(n),
                Edge::UnboundedFollowing => len,
            };
            let hi = match self.end {
                Edge::UnboundedPreceding => 0,
                Edge::Preceding(n) => (k + 1).saturating_sub(n),
                Edge::Current => k + 1,
                Edge::Following(n) => k.saturating_add(n).saturating_add(1),
                Edge::UnboundedFollowing => len,
            };
            (lo, hi)
        } else {
            // Con la clave a `NULL`, las únicas filas a esa distancia son sus iguales.
            let null = self.lo.is_some() || self.hi.is_some();
            let null = null && p.keys[k] == Value::Null;
            let (a, b) = p.solid;
            let lo = match (self.start, &self.lo) {
                (Edge::UnboundedPreceding, _) => 0,
                (Edge::Preceding(n) | Edge::Following(n), Some(t)) if !null => {
                    first_true(a, b, &mut |j| {
                        let row = [p.keys[j].clone(), p.keys[k].clone(), x(n)];
                        Ok(t.truth(&row, ev)? == Some(true))
                    })?
                }
                _ => p.peer_start[k],
            };
            let hi = match (self.end, &self.hi) {
                (Edge::UnboundedFollowing, _) => len,
                (Edge::Preceding(n) | Edge::Following(n), Some(t)) if !null => {
                    first_true(a, b, &mut |j| {
                        let row = [p.keys[j].clone(), p.keys[k].clone(), x(n)];
                        Ok(t.truth(&row, ev)? != Some(true))
                    })?
                }
                _ => p.peer_end[k],
            };
            (lo, hi)
        };
        let hi = hi.min(len);
        Ok((lo.min(hi), hi))
    }
}

impl WinPlan {
    /// Valor de la función para cada fila, en el orden de `rows`.
    fn column<D: Disk>(
        &self,
        q: &mut Q<'_, '_, D>,
        rows: &[Row],
        env: &[Value],
    ) -> Run<Vec<Value>> {
        let n = rows.len();
        // Ordenar las filas también es trabajo.
        q.cx.tick(q.db, n)?;
        let mut pkeys = Vec::with_capacity(n);
        let mut okeys = Vec::with_capacity(n);
        for row in rows {
            let mut k = Vec::with_capacity(self.partition.len());
            for c in &self.partition {
                k.push(c.eval(q, row, env)?);
            }
            pkeys.push(k);
            let mut k = Vec::with_capacity(self.order.len());
            for (c, _) in &self.order {
                k.push(c.eval(q, row, env)?);
            }
            okeys.push(k);
        }
        let ptys: Vec<Ty> = self.partition.iter().map(|c| c.typed.ty()).collect();
        let by_order = |a: &Row, b: &Row| {
            for (i, (c, desc)) in self.order.iter().enumerate() {
                let o = kabi_expr::order(&a[i], &b[i], c.typed.ty());
                if o.is_ne() {
                    return if *desc { o.reverse() } else { o };
                }
            }
            Ordering::Equal
        };
        let mut idx: Vec<usize> = (0..n).collect();
        idx.sort_by(|a, b| {
            cmp_rows(&pkeys[*a], &pkeys[*b], &ptys)
                .then_with(|| by_order(&okeys[*a], &okeys[*b]))
                .then(a.cmp(b))
        });
        let mut out = vec![Value::Null; n];
        let mut start = 0;
        while start < n {
            let mut end = start + 1;
            while end < n && cmp_rows(&pkeys[idx[start]], &pkeys[idx[end]], &ptys).is_eq() {
                end += 1;
            }
            let at = &idx[start..end];
            let len = at.len();
            let mut p = Part {
                at,
                peer_start: vec![0; len],
                peer_end: vec![len; len],
                keys: Vec::new(),
                solid: (0, 0),
            };
            let mut first = 0;
            for k in 1..len {
                if by_order(&okeys[at[k - 1]], &okeys[at[k]]).is_ne() {
                    p.peer_end[first..k].fill(k);
                    first = k;
                }
                p.peer_start[k] = first;
            }
            if self.frame.lo.is_some() || self.frame.hi.is_some() {
                p.keys = at.iter().map(|i| okeys[*i][0].clone()).collect();
                let a = p.keys.iter().position(|v| *v != Value::Null).unwrap_or(len);
                let b = a + p.keys[a..].iter().filter(|v| **v != Value::Null).count();
                p.solid = (a, b);
            }
            self.partition(q, rows, env, &p, &mut out)?;
            start = end;
        }
        Ok(out)
    }

    /// Valores de la función en una partición.
    fn partition<D: Disk>(
        &self,
        q: &mut Q<'_, '_, D>,
        rows: &[Row],
        env: &[Value],
        p: &Part<'_>,
        out: &mut [Value],
    ) -> Run<()> {
        let len = p.at.len();
        let uint = |n: usize| Value::UInt(n as u64);
        // Valor de una expresión en cada fila de la partición.
        let values = |q: &mut Q<'_, '_, D>, c: &Compiled| -> Run<Vec<Value>> {
            p.at.iter().map(|i| c.eval(q, &rows[*i], env)).collect()
        };
        match &self.kind {
            Kind::RowNumber => (0..len).for_each(|k| out[p.at[k]] = uint(k + 1)),
            Kind::Rank => (0..len).for_each(|k| out[p.at[k]] = uint(p.peer_start[k] + 1)),
            Kind::DenseRank => {
                let mut dense = 0;
                for k in 0..len {
                    dense += usize::from(p.peer_start[k] == k);
                    out[p.at[k]] = uint(dense);
                }
            }
            Kind::PercentRank => {
                for k in 0..len {
                    let x = if len == 1 {
                        0.0
                    } else {
                        p.peer_start[k] as f64 / (len - 1) as f64
                    };
                    out[p.at[k]] = Value::Double(x);
                }
            }
            Kind::CumeDist => {
                for k in 0..len {
                    out[p.at[k]] = Value::Double(p.peer_end[k] as f64 / len as f64);
                }
            }
            Kind::Ntile(buckets) => {
                // Los primeros grupos se llevan una fila más si no salen iguales.
                let (size, extra) = (len / buckets, len % buckets);
                let big = extra * (size + 1);
                for k in 0..len {
                    let b = if k < big {
                        k / (size + 1)
                    } else {
                        extra + (k - big) / size
                    };
                    out[p.at[k]] = uint(b + 1);
                }
            }
            Kind::Shift {
                back,
                by,
                value,
                default,
                unify,
            } => {
                let vals = values(q, value)?;
                for k in 0..len {
                    let from = if *back {
                        k.checked_sub(*by)
                    } else {
                        k.checked_add(*by).filter(|t| *t < len)
                    };
                    let pair = match (from, default) {
                        (Some(t), _) => [vals[t].clone(), Value::Null],
                        (None, Some(d)) => [Value::Null, d.eval(q, &rows[p.at[k]], env)?],
                        (None, None) => [Value::Null, Value::Null],
                    };
                    out[p.at[k]] = unify.eval(&pair, &mut q.ev)?;
                }
            }
            Kind::First(c) | Kind::Last(c) | Kind::Nth(c, _) => {
                let vals = values(q, c)?;
                for k in 0..len {
                    let (lo, hi) = self.frame.of(p, k, &mut q.ev)?;
                    let from = match &self.kind {
                        Kind::First(_) => lo,
                        Kind::Last(_) => hi.wrapping_sub(1),
                        Kind::Nth(_, n) => lo.saturating_add(n - 1),
                        _ => unreachable!("solo las que miran una fila del marco"),
                    };
                    if lo < hi && from < hi {
                        out[p.at[k]] = vals[from].clone();
                    }
                }
            }
            Kind::Agg(spec) => {
                let vals = match &spec.arg {
                    Some(arg) => Some(values(q, arg)?),
                    None => None,
                };
                // Si el marco solo crece, se acumula; si no, se recalcula.
                let grows = self.frame.start == Edge::UnboundedPreceding;
                let mut acc = Acc::new(spec);
                let mut added = 0;
                for k in 0..len {
                    let (lo, hi) = self.frame.of(p, k, &mut q.ev)?;
                    let Some(vals) = &vals else {
                        out[p.at[k]] = Value::Int((hi - lo) as i64);
                        continue;
                    };
                    if !grows || hi < added {
                        q.cx.tick(q.db, hi - lo)?;
                        acc = Acc::new(spec);
                        added = lo;
                    }
                    for v in &vals[added..hi] {
                        acc.add(v)?;
                    }
                    added = hi;
                    out[p.at[k]] = acc.value()?;
                }
            }
        }
        Ok(())
    }
}

/// Añade a cada fila el valor de cada función de ventana.
pub(super) fn apply<D: Disk>(
    q: &mut Q<'_, '_, D>,
    wins: &[WinPlan],
    rows: &mut [Row],
    env: &[Value],
) -> Run<()> {
    let mut cols = Vec::with_capacity(wins.len());
    for w in wins {
        cols.push(w.column(q, rows, env)?);
    }
    for (i, row) in rows.iter_mut().enumerate() {
        for c in &mut cols {
            row.push(std::mem::replace(&mut c[i], Value::Null));
        }
    }
    Ok(())
}
