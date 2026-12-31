//! `WITH`: expresiones de tabla comunes, también las recursivas. Ver "Diseño del hito
//! 20".
//!
//! Una expresión se planifica una vez, donde se define, y todas sus referencias
//! comparten el plan y las filas: se calcula una vez por sentencia, como hace MySQL
//! cuando la materializa. No ve nada de la consulta de fuera (como una tabla derivada),
//! solo las expresiones definidas antes que ella.
//!
//! **Recursión.** La parte ancla (las consultas de la unión que no nombran a la
//! expresión) da las primeras filas. Después, cada vuelta ejecuta la parte recursiva
//! con las filas de la vuelta anterior como *tabla de trabajo*, hasta que una vuelta no
//! da ninguna. Con `UNION` (sin `ALL`) una fila que ya salió no vuelve a salir, y eso
//! es lo que para un recorrido por un grafo con ciclos. Los tipos de las columnas son
//! los de la parte ancla, como en MySQL: lo que da la parte recursiva se convierte.

use super::*;
use crate::ast::{Cte, With};
use kabi_expr::Typed;

/// Tabla de trabajo de una expresión recursiva: las filas de la última vuelta.
pub(super) type Work = Rc<RefCell<Rc<Rows>>>;

/// Expresión de tabla común ya planificada.
#[derive(Debug)]
pub(super) struct CtePlan {
    pub name: String,
    /// Nombre y tipo de cada columna.
    pub cols: Vec<(String, ColumnType)>,
    pub body: CteBody,
    /// Sus filas: se calculan una vez por sentencia.
    pub rows: RefCell<Option<Rc<Rows>>>,
    /// Filas y coste que se esperan.
    pub est: f64,
    pub cost: f64,
}

#[derive(Debug)]
pub(super) enum CteBody {
    Plain(QueryPlan),
    Recursive {
        anchor: QueryPlan,
        /// Cada consulta de la parte recursiva, con la conversión de cada columna al
        /// tipo de la parte ancla.
        steps: Vec<(QueryPlan, Vec<Typed>)>,
        /// `UNION` sin `ALL`: una fila que ya salió no vuelve a salir.
        distinct: bool,
        work: Work,
    },
}

/// Nombre a la vista de un `WITH`.
pub(super) enum CteDef {
    Done(Rc<CtePlan>),
    /// La expresión recursiva, mientras se planifica su parte recursiva: nombrarla es
    /// leer la tabla de trabajo.
    Itself {
        name: String,
        cols: Vec<(String, ColumnType)>,
        work: Work,
        est: f64,
        /// Nivel de anidamiento en el que se puede nombrar.
        nested: u32,
        /// Veces que la consulta que se planifica la ha nombrado.
        uses: u32,
    },
}

impl CteDef {
    pub(super) fn name(&self) -> &str {
        match self {
            CteDef::Done(p) => &p.name,
            CteDef::Itself { name, .. } => name,
        }
    }
}

/// `true` si la consulta nombra la tabla `name` sin esquema, en cualquier nivel.
fn refers_query(q: &Query, name: &str) -> bool {
    q.with
        .iter()
        .flat_map(|w| &w.ctes)
        .any(|c| refers_query(&c.query, name))
        || refers_set(&q.body, name)
        || q.order_by.iter().any(|o| refers_expr(&o.expr, name))
}

fn refers_set(e: &SetExpr, name: &str) -> bool {
    match e {
        SetExpr::Select(s) => {
            s.from.iter().any(|t| refers_ref(t, name))
                || s.items.iter().any(|i| match i {
                    SelectItem::Expr { expr, .. } => refers_expr(expr, name),
                    _ => false,
                })
                || s.filter.iter().any(|e| refers_expr(e, name))
                || s.group_by.iter().any(|e| refers_expr(e, name))
                || s.having.iter().any(|e| refers_expr(e, name))
        }
        SetExpr::Query(q) => refers_query(q, name),
        SetExpr::Set { left, right, .. } => refers_set(left, name) || refers_set(right, name),
    }
}

fn refers_ref(t: &TableRef, name: &str) -> bool {
    match t {
        TableRef::Table { name: n, .. } => n.schema.is_none() && n.name.eq_ignore_ascii_case(name),
        TableRef::Derived { query, .. } => refers_query(query, name),
        TableRef::Join {
            left, right, on, ..
        } => {
            refers_ref(left, name)
                || refers_ref(right, name)
                || matches!(on, JoinOn::On(e) if refers_expr(e, name))
        }
    }
}

fn refers_expr(e: &Expr, name: &str) -> bool {
    let mut hit = false;
    e.walk(&mut |n| {
        if let Expr::Ext(x) = n {
            hit |= match x {
                Ext::Subquery(q) | Ext::Exists(q) => refers_query(q, name),
                Ext::InSubquery { e, query, .. } => {
                    refers_expr(e, name) || refers_query(query, name)
                }
                Ext::Agg { arg: Some(a), .. } => refers_expr(a, name),
                Ext::Window { args, .. } => args.iter().any(|a| refers_expr(a, name)),
                _ => false,
            };
        }
    });
    hit
}

/// Las consultas de una unión, de izquierda a derecha, cada una con el `ALL` de la
/// unión que la junta con las anteriores.
fn arms<'q>(e: &'q SetExpr, out: &mut Vec<(&'q SetExpr, bool)>) -> Run<()> {
    match e {
        SetExpr::Set {
            op: SetOp::Union,
            left,
            right,
            all,
        } => {
            arms(left, out)?;
            out.push((right, *all));
            Ok(())
        }
        SetExpr::Set { .. } => Err(pending(
            "INTERSECT o EXCEPT en una expresión de tabla recursiva",
        )),
        e => {
            out.push((e, true));
            Ok(())
        }
    }
}

/// Nombres y tipos de las columnas de una expresión: los que da su lista, o los de su
/// consulta.
fn columns(c: &Cte, of: &[ResultColumn]) -> Run<Vec<(String, ColumnType)>> {
    if !c.columns.is_empty() && c.columns.len() != of.len() {
        // `ER_VIEW_WRONG_LIST`.
        return Err(fail(
            1353,
            format!(
                "la expresión '{}' nombra {} columnas y su consulta da {}",
                c.name,
                c.columns.len(),
                of.len()
            ),
        ));
    }
    let mut cols: Vec<(String, ColumnType)> = Vec::with_capacity(of.len());
    for (i, r) in of.iter().enumerate() {
        let name = c.columns.get(i).unwrap_or(&r.name);
        if cols.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
            // `ER_DUP_FIELDNAME`.
            return Err(fail(1060, format!("columna repetida '{name}'")));
        }
        cols.push((name.clone(), column_type(r.ty)));
    }
    Ok(cols)
}

/// Conversión de un valor de tipo `from` al tipo `to` de la parte ancla.
fn convert(to: Ty, from: Ty) -> Run<Typed> {
    let cast = match to {
        Ty::Null | Ty::Int => CastType::Signed,
        Ty::UInt => CastType::Unsigned,
        Ty::Decimal(scale) => CastType::Decimal(65, scale),
        Ty::Double => CastType::Double,
        Ty::Hex | Ty::Str(Collation::Binary, _) => CastType::Binary(None),
        Ty::Str(..) => CastType::Char(None),
        Ty::Date => CastType::Date,
        Ty::DateTime(fsp) => CastType::DateTime(fsp),
        Ty::Time(fsp) => CastType::Time(fsp),
    };
    let e = if to == from {
        col('o', 0)
    } else {
        PlainExpr::Cast(Box::new(col('o', 0)), cast)
    };
    Ok(kabi_expr::bind(
        &e,
        &Names {
            own: &[column_type(from)],
            ngroups: 0,
            env: &[],
            subs: &[],
        },
    )?)
}

impl<D: Disk> Q<'_, '_, D> {
    /// Consulta con `WITH`: sus expresiones están a la vista mientras se planifica.
    pub(super) fn plan_with(&mut self, with: &With, query: &Query) -> Run<QueryPlan> {
        let base = self.ctes.len();
        let r = self.plan_with_in(with, query);
        self.ctes.truncate(base);
        r
    }

    fn plan_with_in(&mut self, with: &With, query: &Query) -> Run<QueryPlan> {
        for c in &with.ctes {
            // No ve nada de la consulta de fuera, como una tabla derivada.
            let frames = std::mem::take(&mut self.frames);
            let (block, null_side) = (self.block, std::mem::take(&mut self.null_side));
            self.block = 0;
            self.nested += 1;
            let plan = if with.recursive && refers_query(&c.query, &c.name) {
                self.plan_recursive(c)
            } else {
                self.plan_plain(c)
            };
            self.nested -= 1;
            self.frames = frames;
            self.block = block;
            self.null_side = null_side;
            self.ctes.push(CteDef::Done(Rc::new(plan?)));
        }
        self.plan_body(query)
    }

    fn plan_plain(&mut self, c: &Cte) -> Run<CtePlan> {
        let plan = self.plan_query(&c.query)?;
        Ok(CtePlan {
            name: c.name.clone(),
            cols: columns(c, &plan.columns)?,
            est: plan.est,
            cost: plan.cost,
            body: CteBody::Plain(plan),
            rows: RefCell::new(None),
        })
    }

    fn plan_recursive(&mut self, c: &Cte) -> Run<CtePlan> {
        let name = &c.name;
        let q = &*c.query;
        if q.with.is_some() {
            return Err(pending(
                "un WITH dentro de una expresión de tabla recursiva",
            ));
        }
        if !q.order_by.is_empty() || q.limit.is_some() {
            return Err(pending(
                "ORDER BY o LIMIT sobre una expresión de tabla recursiva",
            ));
        }
        let mut all = Vec::new();
        arms(&q.body, &mut all)?;
        if all.len() == 1 {
            // `ER_CTE_RECURSIVE_REQUIRES_UNION`.
            return Err(fail(
                3573,
                format!(
                    "la expresión recursiva '{name}' tiene que ser una unión: primero una \
                     consulta que no la nombre y, tras UNION [ALL], la que la nombra"
                ),
            ));
        }
        let first = all
            .iter()
            .position(|(a, _)| refers_set(a, name))
            .expect("la nombra alguna");
        if first == 0 || all[first..].iter().any(|(a, _)| !refers_set(a, name)) {
            // `ER_CTE_RECURSIVE_REQUIRES_NONRECURSIVE_FIRST`.
            return Err(fail(
                3574,
                format!(
                    "en la expresión recursiva '{name}', las consultas que no la nombran \
                     van primero y las que la nombran, después"
                ),
            ));
        }
        let distinct = !all[first].1;
        if all[first..].iter().any(|(_, all)| *all == distinct) {
            return Err(pending(
                "mezclar UNION y UNION ALL en la parte recursiva de una expresión",
            ));
        }
        // La parte ancla: una unión de las consultas que no la nombran.
        let mut anchor = all[0].0.clone();
        for (arm, all) in &all[1..first] {
            anchor = SetExpr::Set {
                op: SetOp::Union,
                left: Box::new(anchor),
                right: Box::new((*arm).clone()),
                all: *all,
            };
        }
        let anchor = self.plan_set(&anchor)?;
        let cols = columns(c, &anchor.columns)?;
        let work: Work = Rc::new(RefCell::new(Rc::new(Vec::new())));
        let est = anchor.est.max(1.0);
        self.ctes.push(CteDef::Itself {
            name: name.clone(),
            cols: cols.clone(),
            work: work.clone(),
            est,
            nested: self.nested,
            uses: 0,
        });
        let mine = self.ctes.len() - 1;
        let mut steps = Vec::new();
        let mut cost = anchor.cost;
        let mut error = None;
        for (arm, _) in &all[first..] {
            match self.plan_step(arm, mine, name, &anchor) {
                Ok(step) => {
                    cost += step.0.cost;
                    steps.push(step);
                }
                Err(e) => {
                    error = Some(e);
                    break;
                }
            }
        }
        self.ctes.truncate(mine);
        if let Some(e) = error {
            return Err(e);
        }
        Ok(CtePlan {
            name: name.clone(),
            cols,
            // No se sabe cuántas vueltas dará: se suponen unas pocas.
            est: est * 10.0,
            cost: cost * 10.0,
            body: CteBody::Recursive {
                anchor,
                steps,
                distinct,
                work,
            },
            rows: RefCell::new(None),
        })
    }

    /// Una consulta de la parte recursiva: un `SELECT` que nombra a la expresión una
    /// vez, en su `FROM`.
    fn plan_step(
        &mut self,
        arm: &SetExpr,
        mine: usize,
        name: &str,
        anchor: &QueryPlan,
    ) -> Run<(QueryPlan, Vec<Typed>)> {
        let SetExpr::Select(sel) = arm else {
            return Err(pending(
                "una consulta entre paréntesis en la parte recursiva de una expresión",
            ));
        };
        if sel.distinct {
            return Err(pending("DISTINCT en la parte recursiva de una expresión"));
        }
        if let CteDef::Itself { uses, .. } = &mut self.ctes[mine] {
            *uses = 0;
        }
        let (plan, columns) = self.plan_select(sel, &[], None)?;
        if plan.agg.is_some() || !plan.windows.is_empty() {
            // `ER_CTE_RECURSIVE_FORBIDS_AGGREGATION`.
            return Err(fail(
                3575,
                format!(
                    "la parte recursiva de la expresión '{name}' no puede agrupar ni \
                     llevar agregados o funciones de ventana"
                ),
            ));
        }
        if !matches!(self.ctes[mine], CteDef::Itself { uses: 1, .. }) {
            return Err(once(name));
        }
        if columns.len() != anchor.columns.len() {
            return Err(fail(
                1222,
                format!(
                    "las consultas de la expresión recursiva '{name}' tienen distinto \
                     número de columnas"
                ),
            ));
        }
        let casts = anchor
            .columns
            .iter()
            .zip(&columns)
            .map(|(to, from)| convert(to.ty, from.ty))
            .collect::<Run<Vec<_>>>()?;
        Ok((select_plan(plan, columns), casts))
    }

    /// Lectura de la expresión `i` de las que están a la vista.
    pub(super) fn cte_ref(&mut self, i: usize, alias: &Option<String>) -> Run<Plan> {
        let (nested, null_side) = (self.nested, self.null_side);
        let (name, cols, src) = match &mut self.ctes[i] {
            CteDef::Done(p) => (p.name.clone(), p.cols.clone(), Src::Cte(p.clone())),
            CteDef::Itself {
                name,
                cols,
                work,
                est,
                nested: level,
                uses,
            } => {
                if *level != nested || *uses > 0 {
                    return Err(once(name));
                }
                if null_side > 0 {
                    // `ER_CTE_RECURSIVE_FORBIDDEN_JOIN_ORDER`.
                    return Err(fail(
                        3576,
                        format!(
                            "la expresión recursiva '{name}' no puede ir en el lado de un \
                             JOIN externo que se rellena con NULL"
                        ),
                    ));
                }
                *uses += 1;
                let src = Src::Work {
                    work: work.clone(),
                    est: *est,
                };
                (name.clone(), cols.clone(), src)
            }
        };
        let label = alias.clone().unwrap_or(name);
        let mut fields = Vec::with_capacity(cols.len());
        for (n, ty) in &cols {
            let id = self.id();
            fields.push(Field {
                id,
                schema: None,
                table: Some(label.clone()),
                name: Some(n.clone()),
                ty: *ty,
                hidden: false,
                origin: None,
            });
        }
        Ok(self.source(src, label, cols, fields))
    }
}

/// `ER_CTE_RECURSIVE_REQUIRES_SINGLE_REFERENCE`.
fn once(name: &str) -> super::super::Failure {
    fail(
        3577,
        format!(
            "en su parte recursiva, la expresión '{name}' se nombra una sola vez, en el \
             FROM, y no dentro de una subconsulta"
        ),
    )
}

/// Filas de una expresión: se calculan la primera vez que alguien las pide.
pub(super) fn rows<D: Disk>(q: &mut Q<'_, '_, D>, c: &CtePlan) -> Run<Rc<Rows>> {
    if let Some(rows) = c.rows.borrow().clone() {
        return Ok(rows);
    }
    let table = |rows: Vec<Row>| -> Rows { rows.into_iter().map(|r| (Vec::new(), r)).collect() };
    let out = match &c.body {
        CteBody::Plain(plan) => run_query(q, plan, &[])?,
        CteBody::Recursive {
            anchor,
            steps,
            distinct,
            work,
        } => {
            let max = match super::super::vars::get(q.cx.s, "cte_max_recursion_depth")? {
                Value::Int(n) => u64::try_from(n).unwrap_or(0),
                _ => 0,
            };
            let tys: Vec<Ty> = anchor.columns.iter().map(|c| c.ty).collect();
            // Las filas que ya salieron, ordenadas: con `UNION`, no vuelven a salir.
            let mut seen: Vec<Row> = Vec::new();
            let mut fresh = |row: &Row| match seen.binary_search_by(|x| cmp_rows(x, row, &tys)) {
                Ok(_) => false,
                Err(i) => {
                    seen.insert(i, row.clone());
                    true
                }
            };
            let mut all = run_query(q, anchor, &[])?;
            if *distinct {
                all.retain(|r| fresh(r));
            }
            let mut last = all.clone();
            let mut turns = 0u64;
            while !last.is_empty() {
                turns += 1;
                if turns > max {
                    // `ER_CTE_MAX_RECURSION_DEPTH`.
                    return Err(fail(
                        3636,
                        format!(
                            "la expresión recursiva '{}' no ha terminado en {max} vueltas: \
                             revisa su condición de parada o sube cte_max_recursion_depth",
                            c.name
                        ),
                    ));
                }
                *work.borrow_mut() = Rc::new(table(last));
                let mut next = Vec::new();
                for (plan, casts) in steps {
                    for row in run_query(q, plan, &[])? {
                        q.cx.tick(q.db, 1)?;
                        let mut out = Vec::with_capacity(row.len());
                        for (v, t) in row.into_iter().zip(casts) {
                            out.push(t.eval(&[v], &mut q.ev)?);
                        }
                        if !*distinct || fresh(&out) {
                            next.push(out);
                        }
                    }
                }
                all.extend(next.iter().cloned());
                last = next;
            }
            *work.borrow_mut() = Rc::new(Vec::new());
            all
        }
    };
    let rows = Rc::new(table(out));
    *c.rows.borrow_mut() = Some(rows.clone());
    Ok(rows)
}
