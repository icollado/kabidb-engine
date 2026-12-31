//! `INSERT`, `UPDATE`, `DELETE`, transacciones, `SET`, `SHOW` y `EXPLAIN`.

use super::ddl::{charset, collation};
use super::query::{limit_value, order_by, query, starts_query, table_refs};
use super::{
    P, Res, are_kws, coded, eat_any, eat_kws, expr, name, name_any, object_name, string, sys_var,
    unsupported, word,
};
use crate::ast::{
    Assigned, Assignment, Delete, DeleteJoin, ExplainFormat, Expr, Ext, Insert, InsertSource,
    Isolation, JoinSet, ObjectName, PrepareFrom, SetItem, Show, Statement, Update, UpdateJoin,
    VarScope,
};
use kabi_expr::{Lit, Tok};

fn assigned(p: &mut P) -> Res<Assigned> {
    if p.is_kw("DEFAULT") && !matches!(p.peek2(), Tok::Op("(")) {
        p.bump();
        return Ok(Assigned::Default);
    }
    Ok(Assigned::Expr(expr(p)?))
}

/// `columna = valor, ...`; la columna puede venir calificada con la tabla.
fn assignments(p: &mut P) -> Res<Vec<Assignment>> {
    let mut out = Vec::new();
    loop {
        let mut column = name(p)?;
        while p.eat_op(".") {
            column = name_any(p)?;
        }
        p.expect_op("=")?;
        out.push(Assignment {
            column,
            value: assigned(p)?,
        });
        if !p.eat_op(",") {
            return Ok(out);
        }
    }
}

pub(crate) fn insert(p: &mut P) -> Res<Statement> {
    let replace = p.is_kw("REPLACE");
    p.bump();
    eat_any(p, &["LOW_PRIORITY", "DELAYED", "HIGH_PRIORITY"]);
    let ignore = p.eat_kw("IGNORE");
    p.eat_kw("INTO");
    let table = object_name(p)?;
    if p.is_kw("PARTITION") {
        return Err(unsupported(p, "PARTITION en un INSERT"));
    }
    let mut columns = None;
    if p.is_op("(") && !starts_query(p, 1) {
        p.bump();
        let mut cols = Vec::new();
        if !p.eat_op(")") {
            loop {
                cols.push(name(p)?);
                if !p.eat_op(",") {
                    break;
                }
            }
            p.expect_op(")")?;
        }
        columns = Some(cols);
    }
    let source = if eat_any(p, &["VALUES", "VALUE"]) {
        let mut rows = Vec::new();
        loop {
            p.expect_op("(")?;
            let mut row = Vec::new();
            if !p.eat_op(")") {
                loop {
                    row.push(assigned(p)?);
                    if !p.eat_op(",") {
                        break;
                    }
                }
                p.expect_op(")")?;
            }
            rows.push(row);
            if !p.eat_op(",") {
                break;
            }
        }
        InsertSource::Values(rows)
    } else if p.eat_kw("SET") {
        if columns.is_some() {
            return Err(p.syntax("SET no admite una lista de columnas"));
        }
        let (cols, row) = assignments(p)?
            .into_iter()
            .map(|a| (a.column, a.value))
            .unzip();
        columns = Some(cols);
        InsertSource::Values(vec![row])
    } else if p.is_kw("SELECT") || p.is_kw("WITH") || p.is_op("(") {
        InsertSource::Query(Box::new(query(p)?))
    } else if p.is_kw("TABLE") {
        return Err(unsupported(p, "INSERT ... TABLE"));
    } else {
        return Err(p.syntax("se esperaba VALUES, SET o SELECT"));
    };
    if p.is_kw("AS") {
        return Err(unsupported(p, "el alias de la fila nueva (AS)"));
    }
    let on_duplicate = if eat_kws(p, &["ON", "DUPLICATE", "KEY", "UPDATE"]) {
        if replace {
            return Err(p.syntax("REPLACE no admite ON DUPLICATE KEY UPDATE"));
        }
        assignments(p)?
    } else {
        Vec::new()
    };
    Ok(Statement::Insert(Insert {
        replace,
        ignore,
        table,
        columns,
        source,
        on_duplicate,
    }))
}

fn table_alias(p: &mut P) -> Res<Option<String>> {
    if p.eat_kw("AS") {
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

fn filter(p: &mut P) -> Res<Option<Expr>> {
    Ok(if p.eat_kw("WHERE") {
        Some(expr(p)?)
    } else {
        None
    })
}

fn row_limit(p: &mut P) -> Res<Option<Expr>> {
    Ok(if p.eat_kw("LIMIT") {
        Some(limit_value(p)?)
    } else {
        None
    })
}

pub(crate) fn update(p: &mut P) -> Res<Statement> {
    p.bump();
    p.eat_kw("LOW_PRIORITY");
    if p.is_kw("IGNORE") {
        return Err(unsupported(p, "UPDATE IGNORE"));
    }
    // Con una coma, un `JOIN` o una tabla derivada es un `UPDATE` de varias tablas.
    let (mark, params) = (p.mark(), p.state.params);
    let several = p.is_op("(") || {
        object_name(p)?;
        table_alias(p)?;
        p.is_op(",")
            || matches!(
                word(p).as_deref(),
                Some("JOIN" | "INNER" | "LEFT" | "RIGHT" | "CROSS" | "NATURAL" | "STRAIGHT_JOIN")
            )
    };
    p.rewind(mark);
    p.state.params = params;
    if several {
        let from = table_refs(p)?;
        p.expect_kw("SET")?;
        let mut set = Vec::new();
        loop {
            let mut parts = vec![name(p)?];
            while p.eat_op(".") {
                parts.push(name_any(p)?);
            }
            if parts.len() > 3 {
                return Err(p.syntax("una columna se nombra como esquema.tabla.columna"));
            }
            p.expect_op("=")?;
            let column = parts.pop().expect("al menos una");
            let table = parts.pop();
            set.push(JoinSet {
                schema: parts.pop(),
                table,
                column,
                value: assigned(p)?,
            });
            if !p.eat_op(",") {
                break;
            }
        }
        let filter = filter(p)?;
        no_order(p, "UPDATE")?;
        return Ok(Statement::UpdateJoin(UpdateJoin { from, set, filter }));
    }
    let table = object_name(p)?;
    let alias = table_alias(p)?;
    p.expect_kw("SET")?;
    let set = assignments(p)?;
    Ok(Statement::Update(Update {
        table,
        alias,
        set,
        filter: filter(p)?,
        order_by: order_by(p)?,
        limit: row_limit(p)?,
    }))
}

pub(crate) fn delete(p: &mut P) -> Res<Statement> {
    p.bump();
    eat_any(p, &["LOW_PRIORITY"]);
    p.eat_kw("QUICK");
    if p.is_kw("IGNORE") {
        return Err(unsupported(p, "DELETE IGNORE"));
    }
    // `DELETE a, b FROM ...` y `DELETE FROM a, b USING ...` borran de varias tablas.
    if !p.eat_kw("FROM") {
        let targets = delete_targets(p)?;
        p.expect_kw("FROM")?;
        return delete_join(p, targets);
    }
    let (mark, params) = (p.mark(), p.state.params);
    if let Ok(targets) = delete_targets(p)
        && p.eat_kw("USING")
    {
        return delete_join(p, targets);
    }
    p.rewind(mark);
    p.state.params = params;
    let table = object_name(p)?;
    let alias = table_alias(p)?;
    Ok(Statement::Delete(Delete {
        table,
        alias,
        filter: filter(p)?,
        order_by: order_by(p)?,
        limit: row_limit(p)?,
    }))
}

/// Tablas de las que borra un `DELETE` de varias tablas: `a, b.*, s.c`.
fn delete_targets(p: &mut P) -> Res<Vec<ObjectName>> {
    let mut out = Vec::new();
    loop {
        let mut target = ObjectName {
            schema: None,
            name: name(p)?,
        };
        if p.eat_op(".") && !p.eat_op("*") {
            target = ObjectName {
                schema: Some(target.name),
                name: name_any(p)?,
            };
            if p.eat_op(".") {
                p.expect_op("*")?;
            }
        }
        out.push(target);
        if !p.eat_op(",") {
            return Ok(out);
        }
    }
}

fn delete_join(p: &mut P, targets: Vec<ObjectName>) -> Res<Statement> {
    let from = table_refs(p)?;
    let filter = filter(p)?;
    no_order(p, "DELETE")?;
    Ok(Statement::DeleteJoin(DeleteJoin {
        targets,
        from,
        filter,
    }))
}

/// Un `UPDATE` o un `DELETE` de varias tablas no admite orden ni límite
/// (`ER_WRONG_USAGE`, 1221): no habría un orden de las filas de cada tabla.
fn no_order(p: &mut P, verb: &str) -> Res<()> {
    if are_kws(p, &["ORDER", "BY"]) || p.is_kw("LIMIT") {
        return Err(coded(
            p,
            1221,
            format!("un {verb} de varias tablas no admite ORDER BY ni LIMIT"),
        ));
    }
    Ok(())
}

/// `START TRANSACTION [WITH CONSISTENT SNAPSHOT | READ ONLY | READ WRITE], ...`.
pub(crate) fn start(p: &mut P) -> Res<Statement> {
    p.bump();
    p.expect_kw("TRANSACTION")?;
    let mut read_only = false;
    loop {
        if eat_kws(p, &["WITH", "CONSISTENT", "SNAPSHOT"]) {
            // Toda transacción lee ya de una instantánea coherente.
        } else if eat_kws(p, &["READ", "ONLY"]) {
            read_only = true;
        } else if eat_kws(p, &["READ", "WRITE"]) {
            read_only = false;
        } else {
            break;
        }
        if !p.eat_op(",") {
            break;
        }
    }
    Ok(Statement::Begin { read_only })
}

/// `[AND [NO] CHAIN] [[NO] RELEASE]` tras `COMMIT` o `ROLLBACK`.
pub(crate) fn chain(p: &mut P) -> Res<()> {
    if p.eat_kw("AND") {
        if !p.eat_kw("NO") {
            return Err(unsupported(p, "AND CHAIN"));
        }
        p.expect_kw("CHAIN")?;
    }
    if p.eat_kw("NO") {
        p.expect_kw("RELEASE")?;
    } else if p.is_kw("RELEASE") {
        return Err(unsupported(p, "RELEASE"));
    }
    Ok(())
}

/// Valor de una variable de sistema: `DEFAULT`, una palabra suelta (`ON`, `ANSI`), que
/// vale como cadena, o una expresión.
fn var_value(p: &mut P) -> Res<Assigned> {
    if p.eat_kw("DEFAULT") {
        return Ok(Assigned::Default);
    }
    if let Tok::Word(w) = p.peek() {
        let up = w.to_ascii_uppercase();
        let alone = matches!(p.peek2(), Tok::Op("," | ";") | Tok::End);
        let literal =
            matches!(up.as_str(), "NULL" | "TRUE" | "FALSE") || up.starts_with("CURRENT_");
        if alone && !literal {
            let w = w.clone();
            p.bump();
            return Ok(Assigned::Expr(Expr::Lit(Lit::Str(w))));
        }
    }
    Ok(Assigned::Expr(expr(p)?))
}

fn assign_op(p: &mut P) -> Res<()> {
    if p.eat_op("=") || p.eat_op(":=") {
        Ok(())
    } else {
        Err(p.syntax("se esperaba '='"))
    }
}

fn transaction(p: &mut P, scope: VarScope) -> Res<SetItem> {
    let (mut isolation, mut read_only) = (None, None);
    loop {
        if eat_kws(p, &["ISOLATION", "LEVEL"]) {
            isolation = Some(if eat_kws(p, &["READ", "UNCOMMITTED"]) {
                Isolation::ReadUncommitted
            } else if eat_kws(p, &["READ", "COMMITTED"]) {
                Isolation::ReadCommitted
            } else if eat_kws(p, &["REPEATABLE", "READ"]) {
                Isolation::RepeatableRead
            } else if p.eat_kw("SERIALIZABLE") {
                Isolation::Serializable
            } else {
                return Err(p.syntax("se esperaba un nivel de aislamiento"));
            });
        } else if eat_kws(p, &["READ", "ONLY"]) {
            read_only = Some(true);
        } else if eat_kws(p, &["READ", "WRITE"]) {
            read_only = Some(false);
        } else {
            return Err(p.syntax("se esperaba ISOLATION LEVEL o READ"));
        }
        // Una coma seguida de otra característica; si no, es el siguiente elemento.
        if p.is_op(",") && (are_kws_at(p, 1, "ISOLATION") || are_kws_at(p, 1, "READ")) {
            p.bump();
        } else {
            break;
        }
    }
    Ok(SetItem::Transaction {
        scope,
        isolation,
        read_only,
    })
}

fn are_kws_at(p: &P, at: usize, kw: &str) -> bool {
    matches!(p.peek_at(at), Tok::Word(w) if w.eq_ignore_ascii_case(kw))
}

pub(crate) fn set(p: &mut P) -> Res<Statement> {
    p.bump();
    if p.is_kw("PASSWORD") {
        return super::acl::set_password(p);
    }
    if p.is_kw("ROLE") {
        return super::acl::set_role(p);
    }
    if p.is_kw("DEFAULT") && matches!(p.peek2(), Tok::Word(w) if w.eq_ignore_ascii_case("ROLE")) {
        return super::acl::set_default_role(p);
    }
    let mut items = Vec::new();
    loop {
        items.push(set_item(p)?);
        if !p.eat_op(",") {
            return Ok(Statement::Set(items));
        }
    }
}

fn set_item(p: &mut P) -> Res<SetItem> {
    if p.eat_op("@") {
        if p.eat_op("@") {
            let (scope, name) = sys_var(p)?;
            assign_op(p)?;
            let scope = if scope == VarScope::Global {
                scope
            } else {
                VarScope::Session
            };
            return Ok(SetItem::SysVar {
                scope,
                name,
                value: var_value(p)?,
            });
        }
        let name = match p.bump() {
            Tok::Word(w) | Tok::Quoted(w) => w,
            Tok::Lit(Lit::Str(s)) if kabi_expr::valid_name(&s) => s,
            _ => return Err(p.syntax("se esperaba el nombre de una variable")),
        };
        assign_op(p)?;
        return Ok(SetItem::UserVar {
            name,
            value: expr(p)?,
        });
    }
    let w = word(p).unwrap_or_default();
    let follows_name = !matches!(p.peek2(), Tok::Op("=" | ":="));
    match w.as_str() {
        "NAMES" if follows_name => {
            p.bump();
            if p.eat_kw("DEFAULT") {
                return Ok(SetItem::Names(kabi_expr::CONNECTION_COLLATION));
            }
            let mut c = charset(p)?;
            if p.eat_kw("COLLATE") {
                c = collation(p)?;
            }
            Ok(SetItem::Names(c))
        }
        "CHARSET" if follows_name => {
            p.bump();
            Ok(SetItem::Names(charset(p)?))
        }
        "CHARACTER" if follows_name => {
            p.bump();
            p.expect_kw("SET")?;
            Ok(SetItem::Names(charset(p)?))
        }
        "TRANSACTION" if follows_name => {
            p.bump();
            transaction(p, VarScope::Any)
        }
        "PASSWORD" if follows_name => Err(unsupported(p, "SET PASSWORD")),
        "GLOBAL" | "SESSION" | "LOCAL" | "PERSIST" | "PERSIST_ONLY" if follows_name => {
            if w.starts_with("PERSIST") {
                return Err(unsupported(p, "SET PERSIST"));
            }
            p.bump();
            let scope = if w == "GLOBAL" {
                VarScope::Global
            } else {
                VarScope::Session
            };
            if p.eat_kw("TRANSACTION") {
                return transaction(p, scope);
            }
            sys_item(p, scope)
        }
        _ => sys_item(p, VarScope::Session),
    }
}

fn sys_item(p: &mut P, scope: VarScope) -> Res<SetItem> {
    let Tok::Word(w) = p.bump() else {
        return Err(p.syntax("se esperaba el nombre de una variable"));
    };
    assign_op(p)?;
    Ok(SetItem::SysVar {
        scope,
        name: w.to_ascii_lowercase(),
        value: var_value(p)?,
    })
}

fn like(p: &mut P) -> Res<Option<String>> {
    if p.eat_kw("LIKE") {
        return Ok(Some(string(p)?));
    }
    if p.is_kw("WHERE") {
        return Err(unsupported(p, "SHOW ... WHERE"));
    }
    Ok(None)
}

/// `{FROM|IN} tabla [{FROM|IN} esquema]`.
fn show_table(p: &mut P) -> Res<ObjectName> {
    if !eat_any(p, &["FROM", "IN"]) {
        return Err(p.syntax("se esperaba FROM"));
    }
    let mut t = object_name(p)?;
    if eat_any(p, &["FROM", "IN"]) {
        t.schema = Some(name(p)?);
    }
    Ok(t)
}

pub(crate) fn show(p: &mut P) -> Res<Statement> {
    p.bump();
    let full = p.eat_kw("FULL");
    let mut scope = VarScope::Session;
    if p.eat_kw("GLOBAL") {
        scope = VarScope::Global;
        if !p.is_kw("VARIABLES") {
            return Err(unsupported(p, "SHOW GLOBAL de eso"));
        }
    } else if eat_any(p, &["SESSION", "LOCAL"]) && !p.is_kw("VARIABLES") {
        return Err(unsupported(p, "SHOW SESSION de eso"));
    }
    let w = word(p).unwrap_or_default();
    let show = match w.as_str() {
        "DATABASES" | "SCHEMAS" => {
            p.bump();
            Show::Databases { like: like(p)? }
        }
        "TABLES" => {
            p.bump();
            let schema = if eat_any(p, &["FROM", "IN"]) {
                Some(name(p)?)
            } else {
                None
            };
            Show::Tables {
                schema,
                like: like(p)?,
            }
        }
        "COLUMNS" | "FIELDS" => {
            p.bump();
            let t = show_table(p)?;
            if like(p)?.is_some() {
                return Err(unsupported(p, "SHOW COLUMNS ... LIKE"));
            }
            Show::Columns(t)
        }
        "INDEX" | "INDEXES" | "KEYS" => {
            p.bump();
            Show::Index(show_table(p)?)
        }
        "CREATE" => {
            p.bump();
            if !p.eat_kw("TABLE") {
                return Err(unsupported(p, "SHOW CREATE de eso"));
            }
            Show::CreateTable(object_name(p)?)
        }
        "VARIABLES" => {
            p.bump();
            Show::Variables {
                scope,
                like: like(p)?,
            }
        }
        "WARNINGS" => {
            p.bump();
            if p.is_kw("LIMIT") {
                return Err(unsupported(p, "SHOW WARNINGS LIMIT"));
            }
            Show::Warnings
        }
        "RECYCLEBIN" => {
            p.bump();
            Show::RecycleBin
        }
        "PROCESSLIST" => {
            p.bump();
            Show::Processlist { full }
        }
        "GRANTS" => {
            p.bump();
            Show::Grants(super::acl::show_grants(p)?)
        }
        "" => return Err(p.syntax("se esperaba qué mostrar")),
        _ => return Err(unsupported(p, &format!("SHOW {w}"))),
    };
    let _ = full;
    Ok(Statement::Show(show))
}

/// `EXPLAIN [ANALYZE] [FORMAT = ...] sentencia`, o `DESCRIBE tabla`.
pub(crate) fn explain(p: &mut P) -> Res<Statement> {
    p.bump();
    let dml = |p: &P| {
        p.is_op("(")
            || matches!(
                word(p).as_deref(),
                Some("SELECT" | "WITH" | "INSERT" | "REPLACE" | "UPDATE" | "DELETE")
            )
    };
    let analyze = p.is_kw("ANALYZE") && !matches!(p.peek2(), Tok::Op(";" | ".") | Tok::End);
    if analyze {
        p.bump();
    }
    let mut format = ExplainFormat::Tree;
    let has_format = p.is_kw("FORMAT") && matches!(p.peek2(), Tok::Op("="));
    if has_format {
        p.bump();
        p.bump();
        format = match word(p).as_deref() {
            Some("TREE") => ExplainFormat::Tree,
            Some("JSON") => ExplainFormat::Json,
            Some("TRADITIONAL") => {
                return Err(unsupported(p, "FORMAT=TRADITIONAL (use TREE o JSON)"));
            }
            _ => return Err(p.syntax("se esperaba TREE o JSON")),
        };
        p.bump();
    }
    if analyze || has_format || dml(p) {
        if !dml(p) {
            return Err(p.syntax("se esperaba SELECT, INSERT, REPLACE, UPDATE o DELETE"));
        }
        if analyze && format != ExplainFormat::Tree {
            return Err(coded(p, 1235, "EXPLAIN ANALYZE solo admite FORMAT=TREE"));
        }
        let statement = Box::new(super::statement(p)?);
        return Ok(Statement::Explain {
            analyze,
            format,
            statement,
        });
    }
    let table = object_name(p)?;
    if !matches!(p.peek(), Tok::Op(";") | Tok::End) {
        return Err(unsupported(p, "DESCRIBE de una columna"));
    }
    Ok(Statement::Show(Show::Columns(table)))
}

/// Nombre de una variable de usuario: `@nombre`.
fn user_var(p: &mut P) -> Res<String> {
    match super::variable(p)?.0 {
        Expr::Ext(Ext::UserVar(name)) => Ok(name),
        _ => Err(p.syntax("se esperaba una variable de usuario")),
    }
}

/// `PREPARE nombre FROM 'texto' | @variable`, `EXECUTE nombre [USING @a, ...]` y
/// `DEALLOCATE PREPARE nombre`.
pub(crate) fn prepared(p: &mut P) -> Res<Statement> {
    let Tok::Word(w) = p.bump() else {
        unreachable!("la palabra que eligió la sentencia")
    };
    match w.to_ascii_uppercase().as_str() {
        "PREPARE" => {
            let name = name(p)?;
            p.expect_kw("FROM")?;
            let from = if p.is_op("@") {
                PrepareFrom::Var(user_var(p)?)
            } else {
                PrepareFrom::Text(string(p)?)
            };
            Ok(Statement::Prepare { name, from })
        }
        "EXECUTE" => {
            let name = name(p)?;
            let mut using = Vec::new();
            if p.eat_kw("USING") {
                using.push(user_var(p)?);
                while p.eat_op(",") {
                    using.push(user_var(p)?);
                }
            }
            Ok(Statement::Execute { name, using })
        }
        _ => {
            p.expect_kw("PREPARE")?;
            Ok(Statement::Deallocate(name(p)?))
        }
    }
}

/// `ANALYZE [NO_WRITE_TO_BINLOG | LOCAL] TABLE t [, t] ...`.
pub(crate) fn analyze(p: &mut P) -> Res<Statement> {
    p.bump();
    eat_any(p, &["NO_WRITE_TO_BINLOG", "LOCAL"]);
    p.expect_kw("TABLE")?;
    let mut tables = vec![object_name(p)?];
    while p.eat_op(",") {
        tables.push(object_name(p)?);
    }
    // Los histogramas se calculan siempre, de todas las columnas.
    if p.is_kw("UPDATE") || p.is_kw("DROP") {
        return Err(unsupported(p, "ANALYZE TABLE ... HISTOGRAM"));
    }
    Ok(Statement::Analyze(tables))
}

/// `LOCK TABLES t [AS alias] {READ [LOCAL] | [LOW_PRIORITY] WRITE}, ...`.
pub(crate) fn lock_tables(p: &mut P) -> Res<Statement> {
    p.bump();
    if !eat_any(p, &["TABLES", "TABLE"]) {
        return Err(unsupported(p, "LOCK INSTANCE"));
    }
    let mut out = Vec::new();
    loop {
        let t = object_name(p)?;
        if p.eat_kw("AS") {
            name(p)?;
        }
        let write = if p.eat_kw("READ") {
            p.eat_kw("LOCAL");
            false
        } else {
            p.eat_kw("LOW_PRIORITY");
            p.expect_kw("WRITE")?;
            true
        };
        out.push((t, write));
        if !p.eat_op(",") {
            return Ok(Statement::LockTables(out));
        }
    }
}
