//! `EXPLAIN`: el plan de una sentencia como árbol de operadores, en texto o en JSON, con
//! las filas y el coste que se esperan de cada uno. `EXPLAIN ANALYZE` ejecuta la
//! consulta y añade las filas reales, las veces que se ejecutó cada operador y las
//! filas que leyó del almacén. Ver "Diseño del hito 6d".

use super::*;
use crate::ast::{ExplainFormat, InsertSource, Limit, ObjectName, Statement};
use kabi_expr::Coercibility;
use std::fmt::Write;

/// Operador del plan.
struct Line {
    text: String,
    est: f64,
    cost: f64,
    /// Filas que dio y veces que se ejecutó.
    actual: Option<(u64, u64)>,
    /// Filas que leyó del almacén.
    reads: Option<u64>,
    table: Option<String>,
    access: Option<&'static str>,
    index: Option<String>,
    kids: Vec<Line>,
}

fn line(text: impl Into<String>, est: f64, cost: f64, kids: Vec<Line>) -> Line {
    Line {
        text: text.into(),
        est,
        cost,
        actual: None,
        reads: None,
        table: None,
        access: None,
        index: None,
        kids,
    }
}

/// Filas y ejecuciones de un contador, si se ejecutó la consulta.
fn actual(stat: &Cell<(u64, u64)>, analyze: bool) -> Option<(u64, u64)> {
    let (loops, rows) = stat.get();
    analyze.then_some((rows, loops))
}

/// Texto de una expresión de la lectura `s`, con los nombres de sus columnas.
fn show(e: &PlainExpr, s: &Scan) -> String {
    e.clone()
        .rewrite(&mut |n| {
            let PlainExpr::Col(c) = n else { return None };
            let name = match parse_syn(c)? {
                (b'o', i) => s.cols.get(i)?.0.clone(),
                (b'e', i) => s.env_names.get(i)?.clone(),
                _ => return None,
            };
            Some(PlainExpr::Col(name))
        })
        .to_string()
}

/// Subconsultas de una expresión.
fn subs(c: &Compiled, analyze: bool, out: &mut Vec<Line>) {
    for s in &c.subs {
        let kind = match &s.kind {
            SubKind::Scalar => "scalar",
            SubKind::Exists => "EXISTS",
            SubKind::In { lhs, .. } => {
                subs(lhs, analyze, out);
                "IN"
            }
        };
        let how = if s.plan.reach == 0 {
            "run once"
        } else {
            "dependent"
        };
        let kid = of_query(&s.plan, analyze);
        out.push(line(
            format!("Subquery ({kind}; {how})"),
            kid.est,
            kid.cost,
            vec![kid],
        ));
    }
}

fn of_scan(s: &Scan, p: &Plan, analyze: bool) -> Line {
    let keys = |keys: &mut dyn Iterator<Item = &Seek>| -> String {
        let parts: Vec<String> = keys
            .map(|k| {
                let op = match k.op {
                    BinOp::Eq => "=",
                    BinOp::Lt => "<",
                    BinOp::Le => "<=",
                    BinOp::Gt => ">",
                    _ => ">=",
                };
                format!("`{}` {op} {}", s.cols[k.col].0, show(&k.text, s))
            })
            .collect();
        parts.join(", ")
    };
    let (text, access, index) = match &s.exec {
        Exec::Full => (format!("Table scan on {}", s.label), "table_scan", None),
        Exec::Range { index, eq, lo, hi } => {
            let name = index.clone().unwrap_or_else(|| "PRIMARY".to_string());
            let unique = matches!(s.choice.path, Path::Range { unique: true, .. });
            let (kind, access) = if unique {
                ("Single-row index lookup", "unique_lookup")
            } else if lo.is_none() && hi.is_none() {
                ("Index lookup", "index_lookup")
            } else {
                ("Index range scan", "index_range_scan")
            };
            let keys = keys(&mut eq.iter().chain(lo.as_deref()).chain(hi.as_deref()));
            (
                format!("{kind} on {} using {name} ({keys})", s.label),
                access,
                Some(name),
            )
        }
        Exec::Hash { keys: k } => (
            format!("Hash lookup on {} ({})", s.label, keys(&mut k.iter())),
            "hash_lookup",
            None,
        ),
    };
    let mut scan = line(text, s.choice.read, p.cost, Vec::new());
    scan.table = Some(s.label.clone());
    scan.access = Some(access);
    scan.index = index;
    scan.reads = analyze.then(|| s.reads.get());
    if let Src::Derived(plan) = &s.src {
        let kid = of_query(plan, analyze);
        scan.kids
            .push(line("Materialize", kid.est, kid.cost, vec![kid]));
    }
    if let Src::Cte(c) = &s.src {
        let (text, kids) = match &c.body {
            with::CteBody::Plain(plan) => ("Materialize CTE", vec![of_query(plan, analyze)]),
            with::CteBody::Recursive { anchor, steps, .. } => {
                let mut kids = vec![of_query(anchor, analyze)];
                for (step, _) in steps {
                    let kid = of_query(step, analyze);
                    kids.push(line(
                        "Repeat until convergence",
                        kid.est,
                        kid.cost,
                        vec![kid],
                    ));
                }
                ("Materialize recursive CTE", kids)
            }
        };
        scan.kids
            .push(line(format!("{text} {}", c.name), c.est, c.cost, kids));
    }
    if s.conds.is_empty() {
        scan.actual = actual(&p.stat, analyze);
        return scan;
    }
    let conds: Vec<String> = s.conds.iter().map(|c| show(c, s)).collect();
    let mut filter = line(
        format!("Filter: {}", conds.join(" AND ")),
        p.est,
        p.cost,
        vec![scan],
    );
    filter.actual = actual(&p.stat, analyze);
    filter
}

fn of_plan(p: &Plan, analyze: bool) -> Line {
    match &p.node {
        Node::One => line("No table: one row", 1.0, 0.0, Vec::new()),
        Node::Scan(s) => of_scan(s, p, analyze),
        Node::Apply { left, right, outer } => {
            let hash = matches!(&right.node, Node::Scan(s) if matches!(s.exec, Exec::Hash { .. }));
            let text = match (hash, outer) {
                (true, false) => "Inner hash join",
                (true, true) => "Left hash join",
                (false, false) => "Nested loop inner join",
                (false, true) => "Nested loop left join",
            };
            let kids = vec![of_plan(left, analyze), of_plan(right, analyze)];
            let mut l = line(text, p.est, p.cost, kids);
            l.actual = actual(&p.stat, analyze);
            l
        }
        Node::Filter { input, cond } => {
            let mut kids = vec![of_plan(input, analyze)];
            subs(cond, analyze, &mut kids);
            let mut l = line("Filter: a condition with a subquery", p.est, p.cost, kids);
            l.actual = actual(&p.stat, analyze);
            l
        }
        Node::Project { input, .. } => of_plan(input, analyze),
    }
}

fn of_select(s: &SelectPlan, q: &QueryPlan, analyze: bool) -> Line {
    let mut top = of_plan(&s.from, analyze);
    let mut wrap = |text: String| {
        let kid = std::mem::replace(&mut top, line(text, q.est, q.cost, Vec::new()));
        top.kids.push(kid);
    };
    if !s.filters.is_empty() {
        wrap(format!(
            "Filter: {} condition(s) after the joins",
            s.filters.len()
        ));
    }
    if let Some((keys, _)) = &s.agg {
        wrap(if keys.is_empty() {
            "Aggregate".to_string()
        } else {
            format!("Group aggregate ({} key(s))", keys.len())
        });
    }
    if s.having.is_some() {
        wrap("Filter: HAVING".to_string());
    }
    for w in &s.windows {
        wrap(format!("Window: {}", w.describe()));
    }
    if s.distinct {
        wrap("Distinct".to_string());
    }
    if !s.keys.is_empty() {
        wrap("Sort".to_string());
    }
    let mut kids = Vec::new();
    let mut see = |c: &Compiled| subs(c, analyze, &mut kids);
    s.filters.iter().for_each(&mut see);
    if let Some((keys, aggs)) = &s.agg {
        keys.iter().for_each(&mut see);
        aggs.iter()
            .filter_map(|a| a.arg.as_ref())
            .for_each(&mut see);
    }
    s.having.iter().for_each(&mut see);
    s.items.iter().for_each(&mut see);
    for (k, _) in &s.keys {
        if let Key::Expr(c) = k {
            see(c);
        }
    }
    top.kids.extend(kids);
    top
}

fn of_query(p: &QueryPlan, analyze: bool) -> Line {
    let mut top = match &p.body {
        Body::Select(s) => of_select(s, p, analyze),
        Body::Set {
            op,
            left,
            right,
            all,
            ..
        } => {
            let kids = vec![of_query(left, analyze), of_query(right, analyze)];
            let name = match op {
                SetOp::Union => "Union",
                SetOp::Intersect => "Intersect",
                SetOp::Except => "Except",
            };
            let text = format!("{name} {}", if *all { "all" } else { "distinct" });
            line(text, p.est, p.cost, kids)
        }
    };
    if !p.order.is_empty() {
        top = line("Sort", p.est, p.cost, vec![top]);
    }
    if p.limit.is_some() {
        top = line("Limit", p.est, p.cost, vec![top]);
    }
    if top.actual.is_none() {
        top.actual = actual(&p.stat, analyze);
    }
    top
}

/// Número de una estimación: sin decimales si es grande.
fn num(x: f64) -> String {
    if x >= 100.0 {
        return format!("{x:.0}");
    }
    let s = format!("{x:.2}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

fn tree(l: &Line, depth: usize, out: &mut String) {
    let _ = write!(
        out,
        "{}-> {}  (cost={} rows={})",
        "    ".repeat(depth),
        l.text,
        num(l.cost),
        num(l.est)
    );
    let mut real = Vec::new();
    if let Some((rows, loops)) = l.actual {
        real.push(format!("actual rows={rows} loops={loops}"));
    }
    if let Some(n) = l.reads {
        real.push(format!("rows read={n}"));
    }
    if !real.is_empty() {
        let _ = write!(out, " ({})", real.join(", "));
    }
    out.push('\n');
    for k in &l.kids {
        tree(k, depth + 1, out);
    }
}

fn json_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn json(l: &Line, out: &mut String) {
    out.push_str("{\"operation\":");
    json_str(&l.text, out);
    let text = |name: &str, v: Option<&str>, out: &mut String| {
        if let Some(v) = v {
            let _ = write!(out, ",\"{name}\":");
            json_str(v, out);
        }
    };
    text("table_name", l.table.as_deref(), out);
    text("access_type", l.access, out);
    text("index_name", l.index.as_deref(), out);
    let _ = write!(
        out,
        ",\"estimated_rows\":{},\"estimated_total_cost\":{}",
        num(l.est),
        num(l.cost)
    );
    if let Some((rows, loops)) = l.actual {
        let _ = write!(out, ",\"actual_rows\":{rows},\"actual_loops\":{loops}");
    }
    if let Some(n) = l.reads {
        let _ = write!(out, ",\"rows_read\":{n}");
    }
    if !l.kids.is_empty() {
        out.push_str(",\"inputs\":[");
        for (i, k) in l.kids.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            json(k, out);
        }
        out.push(']');
    }
    out.push('}');
}

/// Plan de un `UPDATE` o un `DELETE`: el de leer sus filas.
#[allow(clippy::too_many_arguments)]
fn dml<D: Disk>(
    q: &mut Q<'_, '_, D>,
    verb: &str,
    need: u16,
    table: &ObjectName,
    alias: &Option<String>,
    filter: &Option<Expr>,
    order_by: &[OrderItem],
    limit: &Option<Expr>,
) -> Run<Line> {
    let (_, d) = bind::table_of(q.db, q.cx, q.txn, table, need)?;
    let query = Query {
        with: None,
        body: SetExpr::Select(Box::new(Select {
            distinct: false,
            items: vec![SelectItem::Star],
            from: vec![TableRef::Table {
                name: table.clone(),
                alias: alias.clone(),
            }],
            filter: filter.clone(),
            group_by: Vec::new(),
            having: None,
            windows: Vec::new(),
        })),
        order_by: order_by.to_vec(),
        limit: limit.clone().map(|count| Limit {
            count,
            offset: None,
        }),
        lock: None,
    };
    let kid = of_query(&q.plan_query(&query)?, false);
    Ok(line(
        format!("{verb} {}", d.name),
        kid.est,
        kid.cost,
        vec![kid],
    ))
}

/// Plan de un `UPDATE` o un `DELETE` de varias tablas: el de la consulta que lee sus
/// filas.
fn joined<D: Disk>(
    q: &mut Q<'_, '_, D>,
    verb: &str,
    from: &[TableRef],
    filter: &Option<Expr>,
) -> Run<Line> {
    let query = Query {
        with: None,
        body: SetExpr::Select(Box::new(Select {
            distinct: false,
            items: vec![SelectItem::Expr {
                expr: Expr::Lit(Lit::Int(1)),
                alias: None,
            }],
            from: from.to_vec(),
            filter: filter.clone(),
            group_by: Vec::new(),
            having: None,
            windows: Vec::new(),
        })),
        order_by: Vec::new(),
        limit: None,
        lock: None,
    };
    let kid = of_query(&q.plan_query(&query)?, false);
    Ok(line(verb, kid.est, kid.cost, vec![kid]))
}

/// `EXPLAIN [ANALYZE] [FORMAT=...] sentencia`: una fila con el plan.
pub(crate) fn explain<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    statement: &Statement,
    analyze: bool,
    format: ExplainFormat,
) -> Run<Table> {
    let (top, ev) = {
        let mut q = Q::new(db, &*cx, txn, false);
        let top = match statement {
            Statement::Select(query) => {
                let plan = q.plan_query(query)?;
                if analyze {
                    run_query(&mut q, &plan, &[])?;
                }
                of_query(&plan, analyze)
            }
            // Ejecutarla escribiría.
            _ if analyze => return Err(pending("EXPLAIN ANALYZE de una sentencia que escribe")),
            Statement::Insert(i) => {
                let (_, d) = bind::table_of(q.db, q.cx, q.txn, &i.table, privs::INSERT)?;
                let kid = match &i.source {
                    InsertSource::Query(query) => of_query(&q.plan_query(query)?, false),
                    InsertSource::Values(rows) => {
                        line("Rows from VALUES", rows.len() as f64, 0.0, Vec::new())
                    }
                };
                let verb = if i.replace { "Replace" } else { "Insert" };
                line(
                    format!("{verb} into {}", d.name),
                    kid.est,
                    kid.cost,
                    vec![kid],
                )
            }
            Statement::Update(u) => dml(
                &mut q,
                "Update",
                privs::UPDATE,
                &u.table,
                &u.alias,
                &u.filter,
                &u.order_by,
                &u.limit,
            )?,
            Statement::Delete(d) => dml(
                &mut q,
                "Delete from",
                privs::DELETE,
                &d.table,
                &d.alias,
                &d.filter,
                &d.order_by,
                &d.limit,
            )?,
            Statement::UpdateJoin(u) => joined(&mut q, "Update", &u.from, &u.filter)?,
            Statement::DeleteJoin(d) => joined(&mut q, "Delete", &d.from, &d.filter)?,
            _ => return Err(pending("EXPLAIN de esta sentencia")),
        };
        (top, q.ev)
    };
    cx.absorb(&ev);
    let mut text = String::new();
    match format {
        ExplainFormat::Tree => {
            tree(&top, 0, &mut text);
            text.pop();
        }
        ExplainFormat::Json => json(&top, &mut text),
    }
    let column = ResultColumn {
        name: "EXPLAIN".to_string(),
        ty: Ty::Str(Collation::Utf8mb4AiCi, Coercibility::Coercible),
        origin: None,
    };
    Ok((vec![column], vec![vec![Value::Bytes(text.into_bytes())]]))
}
