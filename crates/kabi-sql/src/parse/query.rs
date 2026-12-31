//! Consultas: `SELECT`, `UNION`, `FROM` con sus `JOIN`, orden, límite y bloqueo.

use super::{
    MAX_NESTING, MAX_TABLES, MAX_UNION, P, Res, coded, eat_kws, expr, name, name_any, name_list,
    object_name, string, unsupported, word,
};
use crate::ast::{
    Bound, Cte, Expr, Ext, Frame, JoinKind, JoinOn, Limit, Lock, LockWait, NamedWindow, ObjectName,
    OrderItem, Over, Query, Select, SelectItem, SetExpr, SetOp, TableRef, WindowSpec, With,
};
use kabi_expr::{Lit, Tok};

/// `true` si, `from` piezas más allá del cursor y tras los paréntesis que haya,
/// empieza un `SELECT`.
pub(crate) fn starts_query(p: &P, from: usize) -> bool {
    let mut i = from;
    while matches!(p.peek_at(i), Tok::Op("(")) {
        i += 1;
        if i > from + MAX_NESTING as usize {
            return false;
        }
    }
    matches!(p.peek_at(i), Tok::Word(w) if w.eq_ignore_ascii_case("SELECT") || w.eq_ignore_ascii_case("WITH"))
}

fn nest(p: &mut P) -> Res<()> {
    if p.state.nesting >= MAX_NESTING {
        return Err(coded(
            p,
            1473,
            format!("más de {MAX_NESTING} consultas anidadas"),
        ));
    }
    p.state.nesting += 1;
    Ok(())
}

/// Subconsulta, con el cursor tras el paréntesis que abre; consume el que cierra.
pub(crate) fn subquery(p: &mut P) -> Res<Query> {
    nest(p)?;
    let q = query(p);
    p.state.nesting -= 1;
    let q = q?;
    p.expect_op(")")?;
    Ok(q)
}

/// Consulta completa.
pub(crate) fn query(p: &mut P) -> Res<Query> {
    let with = with(p)?;
    if with.is_some() && (p.is_kw("UPDATE") || p.is_kw("DELETE")) {
        return Err(unsupported(p, "WITH delante de UPDATE o DELETE"));
    }
    let body = set_expr(p)?;
    let order_by = order_by(p)?;
    let limit = limit(p)?;
    let lock = lock(p)?;
    if p.is_kw("INTO") {
        return Err(unsupported(p, "SELECT ... INTO"));
    }
    // Una consulta entre paréntesis sin nada delante ni detrás es ella misma.
    if with.is_none()
        && order_by.is_empty()
        && limit.is_none()
        && lock.is_none()
        && let SetExpr::Query(q) = body
    {
        return Ok(*q);
    }
    Ok(Query {
        with,
        body,
        order_by,
        limit,
        lock,
    })
}

/// `WITH [RECURSIVE] nombre [(columnas)] AS (consulta), ...`, si lo hay.
fn with(p: &mut P) -> Res<Option<With>> {
    if !p.eat_kw("WITH") {
        return Ok(None);
    }
    let recursive = p.eat_kw("RECURSIVE");
    let mut ctes: Vec<Cte> = Vec::new();
    loop {
        if ctes.len() == MAX_TABLES {
            return Err(coded(
                p,
                1116,
                format!("demasiadas expresiones: un WITH admite {MAX_TABLES}"),
            ));
        }
        let name = name(p)?;
        if ctes.iter().any(|c| c.name.eq_ignore_ascii_case(&name)) {
            // `ER_NONUNIQ_TABLE`.
            return Err(coded(
                p,
                1066,
                format!("el WITH tiene dos expresiones con el nombre '{name}'"),
            ));
        }
        let columns = if p.is_op("(") {
            name_list(p)?
        } else {
            Vec::new()
        };
        p.expect_kw("AS")?;
        p.expect_op("(")?;
        let query = Box::new(subquery(p)?);
        ctes.push(Cte {
            name,
            columns,
            query,
        });
        if !p.eat_op(",") {
            return Ok(Some(With { recursive, ctes }));
        }
    }
}

/// `ALL` o `DISTINCT` tras una operación entre consultas; cuenta un término más.
fn set_all(p: &mut P, terms: &mut usize) -> Res<bool> {
    *terms += 1;
    if *terms > MAX_UNION {
        return Err(coded(
            p,
            1235,
            format!("más de {MAX_UNION} consultas unidas"),
        ));
    }
    if p.eat_kw("ALL") {
        return Ok(true);
    }
    p.eat_kw("DISTINCT");
    Ok(false)
}

/// `UNION` y `EXCEPT`, de izquierda a derecha, entre términos de `INTERSECT`.
fn set_expr(p: &mut P) -> Res<SetExpr> {
    let mut terms = 1;
    let mut left = intersections(p, &mut terms)?;
    loop {
        let op = if p.eat_kw("UNION") {
            SetOp::Union
        } else if p.eat_kw("EXCEPT") {
            SetOp::Except
        } else {
            return Ok(left);
        };
        let all = set_all(p, &mut terms)?;
        let right = intersections(p, &mut terms)?;
        left = SetExpr::Set {
            op,
            left: Box::new(left),
            right: Box::new(right),
            all,
        };
    }
}

/// `INTERSECT` liga más fuerte que `UNION` y `EXCEPT`, como en el estándar y en MySQL.
fn intersections(p: &mut P, terms: &mut usize) -> Res<SetExpr> {
    let mut left = set_term(p)?;
    while p.eat_kw("INTERSECT") {
        let all = set_all(p, terms)?;
        let right = set_term(p)?;
        left = SetExpr::Set {
            op: SetOp::Intersect,
            left: Box::new(left),
            right: Box::new(right),
            all,
        };
    }
    Ok(left)
}

fn set_term(p: &mut P) -> Res<SetExpr> {
    if p.eat_op("(") {
        let q = subquery(p)?;
        return Ok(
            if q.with.is_none() && q.order_by.is_empty() && q.limit.is_none() && q.lock.is_none() {
                q.body
            } else {
                SetExpr::Query(Box::new(q))
            },
        );
    }
    if p.is_kw("WITH") {
        // Un `WITH` en medio de una unión solo vale entre paréntesis.
        return Err(p.syntax("un WITH va al principio de la consulta o entre paréntesis"));
    }
    if !p.is_kw("SELECT") {
        return Err(p.syntax("se esperaba SELECT"));
    }
    Ok(SetExpr::Select(Box::new(select(p)?)))
}

fn select(p: &mut P) -> Res<Select> {
    p.expect_kw("SELECT")?;
    let mut distinct = false;
    loop {
        match word(p).as_deref() {
            Some("DISTINCT" | "DISTINCTROW") => distinct = true,
            Some("ALL") => {}
            Some("SQL_NO_CACHE" | "SQL_SMALL_RESULT" | "SQL_BIG_RESULT" | "HIGH_PRIORITY") => {
                // No cambian el resultado.
            }
            Some(w @ ("SQL_CALC_FOUND_ROWS" | "SQL_BUFFER_RESULT" | "STRAIGHT_JOIN")) => {
                return Err(unsupported(p, w));
            }
            _ => break,
        }
        p.bump();
    }
    let mut items = Vec::new();
    loop {
        items.push(select_item(p)?);
        if !p.eat_op(",") {
            break;
        }
    }
    let from = if p.eat_kw("FROM") {
        if p.eat_kw("DUAL") {
            Vec::new()
        } else {
            table_refs(p)?
        }
    } else {
        Vec::new()
    };
    let filter = if p.eat_kw("WHERE") {
        Some(expr(p)?)
    } else {
        None
    };
    let mut group_by = Vec::new();
    if eat_kws(p, &["GROUP", "BY"]) {
        loop {
            group_by.push(expr(p)?);
            if p.is_kw("ASC") || p.is_kw("DESC") {
                return Err(p.syntax("GROUP BY no admite ASC ni DESC"));
            }
            if !p.eat_op(",") {
                break;
            }
        }
        if p.is_kw("WITH") {
            return Err(unsupported(p, "WITH ROLLUP"));
        }
    }
    let having = if p.eat_kw("HAVING") {
        Some(expr(p)?)
    } else {
        None
    };
    let mut windows: Vec<NamedWindow> = Vec::new();
    if p.eat_kw("WINDOW") {
        loop {
            if windows.len() == MAX_TABLES {
                return Err(coded(
                    p,
                    1235,
                    format!("más de {MAX_TABLES} ventanas con nombre"),
                ));
            }
            let name = name(p)?;
            if windows.iter().any(|w| w.name.eq_ignore_ascii_case(&name)) {
                // `ER_WINDOW_DUPLICATE_NAME`.
                return Err(coded(
                    p,
                    3591,
                    format!("hay dos ventanas con el nombre '{name}'"),
                ));
            }
            p.expect_kw("AS")?;
            p.expect_op("(")?;
            let (spec, _) = window_spec(p)?;
            windows.push(NamedWindow { name, spec });
            if !p.eat_op(",") {
                break;
            }
        }
    }
    Ok(Select {
        distinct,
        items,
        from,
        filter,
        group_by,
        having,
        windows,
    })
}

/// `OVER nombre` u `OVER (...)`, con el cursor en `OVER`. Da también la profundidad de
/// sus expresiones.
pub(crate) fn over(p: &mut P) -> Res<(Over, usize)> {
    p.expect_kw("OVER")?;
    if p.eat_op("(") {
        let (spec, depth) = window_spec(p)?;
        return Ok((Over::Spec(Box::new(spec)), depth));
    }
    Ok((Over::Named(name(p)?), 0))
}

/// `[base] [PARTITION BY ...] [ORDER BY ...] [marco])`, con el cursor tras el
/// paréntesis que abre; consume el que cierra.
fn window_spec(p: &mut P) -> Res<(WindowSpec, usize)> {
    let mut depth = 0;
    let base = match p.peek() {
        Tok::Quoted(_) => Some(name(p)?),
        Tok::Word(w)
            if !["PARTITION", "ORDER", "ROWS", "RANGE", "GROUPS"]
                .contains(&w.to_ascii_uppercase().as_str()) =>
        {
            Some(name(p)?)
        }
        _ => None,
    };
    let mut partition_by = Vec::new();
    if eat_kws(p, &["PARTITION", "BY"]) {
        loop {
            let (e, d) = p.expr()?;
            depth = depth.max(d);
            partition_by.push(e);
            if !p.eat_op(",") {
                break;
            }
        }
    }
    let mut order_by = Vec::new();
    if eat_kws(p, &["ORDER", "BY"]) {
        loop {
            let (expr, d) = p.expr()?;
            depth = depth.max(d);
            let desc = if p.eat_kw("DESC") {
                true
            } else {
                p.eat_kw("ASC");
                false
            };
            order_by.push(OrderItem { expr, desc });
            if !p.eat_op(",") {
                break;
            }
        }
    }
    if p.is_kw("GROUPS") {
        return Err(unsupported(p, "los marcos GROUPS"));
    }
    let frame = if p.is_kw("ROWS") || p.is_kw("RANGE") {
        let rows = p.eat_kw("ROWS");
        if !rows {
            p.bump();
        }
        let (start, end) = if p.eat_kw("BETWEEN") {
            let start = bound(p)?;
            p.expect_kw("AND")?;
            (start, bound(p)?)
        } else {
            (bound(p)?, Bound::CurrentRow)
        };
        if p.is_kw("EXCLUDE") {
            return Err(unsupported(p, "EXCLUDE en un marco"));
        }
        Some(Frame { rows, start, end })
    } else {
        None
    };
    p.expect_op(")")?;
    Ok((
        WindowSpec {
            base,
            partition_by,
            order_by,
            frame,
        },
        depth,
    ))
}

/// Límite de un marco.
fn bound(p: &mut P) -> Res<Bound> {
    if p.eat_kw("UNBOUNDED") {
        if p.eat_kw("PRECEDING") {
            return Ok(Bound::UnboundedPreceding);
        }
        p.expect_kw("FOLLOWING")?;
        return Ok(Bound::UnboundedFollowing);
    }
    if p.eat_kw("CURRENT") {
        p.expect_kw("ROW")?;
        return Ok(Bound::CurrentRow);
    }
    if p.is_kw("INTERVAL") {
        return Err(unsupported(p, "un intervalo en un marco"));
    }
    if matches!(p.peek(), Tok::Lit(Lit::Decimal(_) | Lit::Double(_))) {
        return Err(unsupported(p, "un límite de marco que no es un entero"));
    }
    let n = limit_value(p)?;
    if p.eat_kw("PRECEDING") {
        return Ok(Bound::Preceding(n));
    }
    p.expect_kw("FOLLOWING")?;
    Ok(Bound::Following(n))
}

fn select_item(p: &mut P) -> Res<SelectItem> {
    if p.eat_op("*") {
        return Ok(SelectItem::Star);
    }
    // `t.*` y `s.t.*`.
    if matches!(p.peek(), Tok::Word(_) | Tok::Quoted(_)) && matches!(p.peek2(), Tok::Op(".")) {
        if matches!(p.peek_at(2), Tok::Op("*")) {
            let name = name(p)?;
            p.bump();
            p.bump();
            return Ok(SelectItem::TableStar(ObjectName { schema: None, name }));
        }
        if matches!(p.peek_at(3), Tok::Op(".")) && matches!(p.peek_at(4), Tok::Op("*")) {
            let schema = name(p)?;
            p.bump();
            let name = name_any(p)?;
            p.bump();
            p.bump();
            return Ok(SelectItem::TableStar(ObjectName {
                schema: Some(schema),
                name,
            }));
        }
    }
    let expr = expr(p)?;
    let alias = alias(p, true)?;
    Ok(SelectItem::Expr { expr, alias })
}

/// `[AS] alias`. En la lista de selección el alias puede ser una cadena.
fn alias(p: &mut P, allow_string: bool) -> Res<Option<String>> {
    let explicit = p.eat_kw("AS");
    if allow_string && matches!(p.peek(), Tok::Lit(Lit::Str(_))) {
        let s = string(p)?;
        if !kabi_expr::valid_name(&s) {
            return Err(coded(p, 1166, "alias no válido"));
        }
        return Ok(Some(s));
    }
    if explicit {
        return Ok(Some(name(p)?));
    }
    match p.peek() {
        Tok::Quoted(_) => Ok(Some(name(p)?)),
        Tok::Word(w) => {
            let up = w.to_ascii_uppercase();
            if kabi_expr::is_reserved(&up) || <super::Sql as kabi_expr::Dialect>::reserved(&up) {
                Ok(None)
            } else {
                Ok(Some(name(p)?))
            }
        }
        _ => Ok(None),
    }
}

/// Tablas de un `FROM`, separadas por comas.
pub(crate) fn table_refs(p: &mut P) -> Res<Vec<TableRef>> {
    let mut out = Vec::new();
    let mut tables = 0;
    loop {
        out.push(table_ref(p, &mut tables)?);
        if !p.eat_op(",") {
            return Ok(out);
        }
    }
}

fn table_ref(p: &mut P, tables: &mut usize) -> Res<TableRef> {
    let mut left = table_factor(p, tables)?;
    loop {
        let kind = match word(p).as_deref() {
            Some("JOIN") => {
                p.bump();
                JoinKind::Inner
            }
            Some("INNER" | "CROSS") => {
                p.bump();
                p.expect_kw("JOIN")?;
                JoinKind::Inner
            }
            Some(w @ ("LEFT" | "RIGHT")) => {
                let kind = if w == "LEFT" {
                    JoinKind::Left
                } else {
                    JoinKind::Right
                };
                p.bump();
                p.eat_kw("OUTER");
                p.expect_kw("JOIN")?;
                kind
            }
            Some("NATURAL") => return Err(unsupported(p, "NATURAL JOIN")),
            Some("STRAIGHT_JOIN") => return Err(unsupported(p, "STRAIGHT_JOIN")),
            _ => return Ok(left),
        };
        let right = table_factor(p, tables)?;
        let on = if p.eat_kw("ON") {
            JoinOn::On(expr(p)?)
        } else if p.eat_kw("USING") {
            JoinOn::Using(name_list(p)?)
        } else if kind == JoinKind::Inner {
            JoinOn::None
        } else {
            return Err(p.syntax("se esperaba ON o USING"));
        };
        left = TableRef::Join {
            left: Box::new(left),
            right: Box::new(right),
            kind,
            on,
        };
    }
}

fn table_factor(p: &mut P, tables: &mut usize) -> Res<TableRef> {
    *tables += 1;
    if *tables > MAX_TABLES {
        return Err(coded(
            p,
            1116,
            format!("demasiadas tablas: un FROM admite {MAX_TABLES}"),
        ));
    }
    if p.is_op("(") {
        if starts_query(p, 1) {
            // `((SELECT 1) AS a JOIN b)` también empieza así.
            let (mark, params) = (p.mark(), p.state.params);
            p.bump();
            match derived(p) {
                Ok(t) => return Ok(t),
                Err(e) => {
                    p.rewind(mark);
                    if !matches!(p.peek2(), Tok::Op("(")) {
                        return Err(e);
                    }
                    p.state.params = params;
                }
            }
        }
        p.bump();
        *tables -= 1;
        p.enter()?;
        let inner = table_ref(p, tables);
        p.leave();
        let inner = inner?;
        p.expect_op(")")?;
        return Ok(inner);
    }
    let name = object_name(p)?;
    if p.is_kw("PARTITION") {
        return Err(unsupported(p, "PARTITION en un FROM"));
    }
    let alias = alias(p, false)?;
    if matches!(word(p).as_deref(), Some("USE" | "FORCE" | "IGNORE")) {
        return Err(unsupported(p, "las pistas de índices"));
    }
    Ok(TableRef::Table { name, alias })
}

/// Tabla derivada, con el cursor tras el paréntesis que abre.
fn derived(p: &mut P) -> Res<TableRef> {
    let query = Box::new(subquery(p)?);
    let Some(alias) = alias(p, false)? else {
        // `ER_DERIVED_MUST_HAVE_ALIAS`.
        return Err(coded(p, 1248, "toda tabla derivada necesita un alias"));
    };
    if p.is_op("(") {
        return Err(unsupported(
            p,
            "los nombres de columna de una tabla derivada",
        ));
    }
    Ok(TableRef::Derived { query, alias })
}

/// `ORDER BY`, si lo hay.
pub(crate) fn order_by(p: &mut P) -> Res<Vec<OrderItem>> {
    let mut out = Vec::new();
    if !eat_kws(p, &["ORDER", "BY"]) {
        return Ok(out);
    }
    loop {
        let expr = expr(p)?;
        let desc = if p.eat_kw("DESC") {
            true
        } else {
            p.eat_kw("ASC");
            false
        };
        out.push(OrderItem { expr, desc });
        if !p.eat_op(",") {
            return Ok(out);
        }
    }
}

/// Cuenta de un `LIMIT`: un entero o un marcador.
pub(crate) fn limit_value(p: &mut P) -> Res<Expr> {
    match p.peek() {
        Tok::Lit(Lit::Int(_) | Lit::UInt(_)) => match p.bump() {
            Tok::Lit(l) => Ok(Expr::Lit(l)),
            _ => unreachable!("comprobado arriba"),
        },
        Tok::Op("?") => {
            p.bump();
            let n = p.state.params;
            p.state.params += 1;
            Ok(Expr::Ext(Ext::Param(n)))
        }
        _ => Err(p.syntax("se esperaba un entero")),
    }
}

fn limit(p: &mut P) -> Res<Option<Limit>> {
    if !p.eat_kw("LIMIT") {
        return Ok(None);
    }
    let first = limit_value(p)?;
    if p.eat_op(",") {
        let count = limit_value(p)?;
        return Ok(Some(Limit {
            count,
            offset: Some(first),
        }));
    }
    let offset = if p.eat_kw("OFFSET") {
        Some(limit_value(p)?)
    } else {
        None
    };
    Ok(Some(Limit {
        count: first,
        offset,
    }))
}

fn lock(p: &mut P) -> Res<Option<Lock>> {
    if eat_kws(p, &["LOCK", "IN", "SHARE", "MODE"]) {
        return Ok(Some(Lock {
            exclusive: false,
            wait: LockWait::Wait,
        }));
    }
    if !p.eat_kw("FOR") {
        return Ok(None);
    }
    let exclusive = if p.eat_kw("UPDATE") {
        true
    } else if p.eat_kw("SHARE") {
        false
    } else {
        return Err(p.syntax("se esperaba UPDATE o SHARE"));
    };
    if p.is_kw("OF") {
        return Err(unsupported(p, "FOR ... OF tabla"));
    }
    let wait = if p.eat_kw("NOWAIT") {
        LockWait::NoWait
    } else if eat_kws(p, &["SKIP", "LOCKED"]) {
        LockWait::SkipLocked
    } else {
        LockWait::Wait
    };
    Ok(Some(Lock { exclusive, wait }))
}
