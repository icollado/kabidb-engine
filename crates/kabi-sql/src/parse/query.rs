//! Consultas: `SELECT`, `UNION`, `FROM` con sus `JOIN`, orden, límite y bloqueo.

use super::{
    MAX_NESTING, MAX_TABLES, MAX_UNION, P, Res, coded, eat_kws, expr, name, name_any, name_list,
    object_name, string, unsupported, word,
};
use crate::ast::{
    Expr, Ext, JoinKind, JoinOn, Limit, Lock, LockWait, ObjectName, OrderItem, Query, Select,
    SelectItem, SetExpr, TableRef,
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
    matches!(p.peek_at(i), Tok::Word(w) if w.eq_ignore_ascii_case("SELECT"))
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
    let body = set_expr(p)?;
    let order_by = order_by(p)?;
    let limit = limit(p)?;
    let lock = lock(p)?;
    if p.is_kw("INTO") {
        return Err(unsupported(p, "SELECT ... INTO"));
    }
    // Una consulta entre paréntesis sin nada detrás es ella misma.
    if order_by.is_empty()
        && limit.is_none()
        && lock.is_none()
        && let SetExpr::Query(q) = body
    {
        return Ok(*q);
    }
    Ok(Query {
        body,
        order_by,
        limit,
        lock,
    })
}

fn set_expr(p: &mut P) -> Res<SetExpr> {
    let mut left = set_term(p)?;
    let mut terms = 1;
    loop {
        if p.is_kw("INTERSECT") || p.is_kw("EXCEPT") {
            return Err(unsupported(p, "INTERSECT y EXCEPT"));
        }
        if !p.eat_kw("UNION") {
            return Ok(left);
        }
        terms += 1;
        if terms > MAX_UNION {
            return Err(coded(
                p,
                1235,
                format!("más de {MAX_UNION} consultas unidas"),
            ));
        }
        let all = if p.eat_kw("ALL") {
            true
        } else {
            p.eat_kw("DISTINCT");
            false
        };
        let right = set_term(p)?;
        left = SetExpr::Union {
            left: Box::new(left),
            right: Box::new(right),
            all,
        };
    }
}

fn set_term(p: &mut P) -> Res<SetExpr> {
    if p.eat_op("(") {
        let q = subquery(p)?;
        return Ok(
            if q.order_by.is_empty() && q.limit.is_none() && q.lock.is_none() {
                q.body
            } else {
                SetExpr::Query(Box::new(q))
            },
        );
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
    if p.is_kw("WINDOW") {
        return Err(unsupported(p, "WINDOW"));
    }
    Ok(Select {
        distinct,
        items,
        from,
        filter,
        group_by,
        having,
    })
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
