//! Texto normalizado de las sentencias: palabras clave en mayúsculas, nombres entre
//! comillas invertidas y cada operación entre paréntesis. Volver a analizarlo da el
//! mismo árbol. De él sale la huella ([`digest`]).

use crate::ast::*;
use crate::parse::{Sql, State};
use kabi_catalog::FkAction;
use kabi_expr::{Parser, Tok, ident, quote};
use kabi_types::{Collation, ColumnType};
use std::fmt::{self, Display, Formatter, Write};

/// Escribe los elementos separados por `sep`.
fn join<T>(
    f: &mut Formatter<'_>,
    items: &[T],
    sep: &str,
    mut each: impl FnMut(&mut Formatter<'_>, &T) -> fmt::Result,
) -> fmt::Result {
    for (i, x) in items.iter().enumerate() {
        if i > 0 {
            f.write_str(sep)?;
        }
        each(f, x)?;
    }
    Ok(())
}

fn names(f: &mut Formatter<'_>, items: &[String]) -> fmt::Result {
    f.write_char('(')?;
    join(f, items, ", ", |f, n| ident(f, n))?;
    f.write_char(')')
}

impl Display for ObjectName {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if let Some(s) = &self.schema {
            ident(f, s)?;
            f.write_char('.')?;
        }
        ident(f, &self.name)
    }
}

fn scope(s: VarScope) -> &'static str {
    match s {
        VarScope::Any => "@@",
        VarScope::Session => "@@session.",
        VarScope::Global => "@@global.",
    }
}

impl Display for Ext {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Ext::Column {
                schema,
                table,
                column,
            } => {
                if let Some(s) = schema {
                    ident(f, s)?;
                    f.write_char('.')?;
                }
                ident(f, table)?;
                f.write_char('.')?;
                ident(f, column)
            }
            Ext::Param(_) => f.write_char('?'),
            Ext::UserVar(n) => {
                f.write_char('@')?;
                ident(f, n)
            }
            Ext::SysVar { scope: s, name } => write!(f, "{}{name}", scope(*s)),
            Ext::Agg {
                func,
                distinct,
                arg,
            } => match arg {
                None => write!(f, "{}(*)", func.name()),
                Some(a) if *distinct => write!(f, "{}(DISTINCT {a})", func.name()),
                Some(a) => write!(f, "{}({a})", func.name()),
            },
            Ext::Window { func, args, over } => {
                write!(f, "{}(", func.name())?;
                if args.is_empty() && matches!(func, WinFunc::Agg(_)) {
                    f.write_char('*')?;
                }
                join(f, args, ", ", |f, a| write!(f, "{a}"))?;
                f.write_str(") OVER ")?;
                match &**over {
                    Over::Named(n) => ident(f, n),
                    Over::Spec(s) => write!(f, "{s}"),
                }
            }
            Ext::Subquery(q) => write!(f, "({q})"),
            Ext::Exists(q) => write!(f, "EXISTS ({q})"),
            Ext::InSubquery { e, query, negated } => {
                let not = if *negated { "NOT " } else { "" };
                write!(f, "({e} {not}IN ({query}))")
            }
        }
    }
}

fn order(f: &mut Formatter<'_>, items: &[OrderItem]) -> fmt::Result {
    if items.is_empty() {
        return Ok(());
    }
    f.write_str(" ORDER BY ")?;
    join(f, items, ", ", |f, o| {
        write!(f, "{}", o.expr)?;
        if o.desc {
            f.write_str(" DESC")?;
        }
        Ok(())
    })
}

impl Display for Bound {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Bound::UnboundedPreceding => f.write_str("UNBOUNDED PRECEDING"),
            Bound::Preceding(n) => write!(f, "{n} PRECEDING"),
            Bound::CurrentRow => f.write_str("CURRENT ROW"),
            Bound::Following(n) => write!(f, "{n} FOLLOWING"),
            Bound::UnboundedFollowing => f.write_str("UNBOUNDED FOLLOWING"),
        }
    }
}

impl Display for WindowSpec {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        // Cada parte, separada de la anterior por un espacio.
        let mut first = true;
        let mut gap = |f: &mut Formatter<'_>| {
            if std::mem::replace(&mut first, false) {
                Ok(())
            } else {
                f.write_char(' ')
            }
        };
        f.write_char('(')?;
        if let Some(b) = &self.base {
            gap(f)?;
            ident(f, b)?;
        }
        if !self.partition_by.is_empty() {
            gap(f)?;
            f.write_str("PARTITION BY ")?;
            join(f, &self.partition_by, ", ", |f, e| write!(f, "{e}"))?;
        }
        if !self.order_by.is_empty() {
            gap(f)?;
            f.write_str("ORDER BY ")?;
            join(f, &self.order_by, ", ", |f, o| {
                write!(f, "{}", o.expr)?;
                if o.desc {
                    f.write_str(" DESC")?;
                }
                Ok(())
            })?;
        }
        if let Some(fr) = &self.frame {
            gap(f)?;
            let unit = if fr.rows { "ROWS" } else { "RANGE" };
            write!(f, "{unit} BETWEEN {} AND {}", fr.start, fr.end)?;
        }
        f.write_char(')')
    }
}

impl Display for Query {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if let Some(w) = &self.with {
            f.write_str(if w.recursive {
                "WITH RECURSIVE "
            } else {
                "WITH "
            })?;
            join(f, &w.ctes, ", ", |f, c| {
                ident(f, &c.name)?;
                if !c.columns.is_empty() {
                    f.write_char(' ')?;
                    names(f, &c.columns)?;
                }
                write!(f, " AS ({})", c.query)
            })?;
            f.write_char(' ')?;
        }
        write!(f, "{}", self.body)?;
        order(f, &self.order_by)?;
        if let Some(l) = &self.limit {
            write!(f, " LIMIT {}", l.count)?;
            if let Some(o) = &l.offset {
                write!(f, " OFFSET {o}")?;
            }
        }
        if let Some(l) = &self.lock {
            f.write_str(if l.exclusive {
                " FOR UPDATE"
            } else {
                " FOR SHARE"
            })?;
            f.write_str(match l.wait {
                LockWait::Wait => "",
                LockWait::NoWait => " NOWAIT",
                LockWait::SkipLocked => " SKIP LOCKED",
            })?;
        }
        Ok(())
    }
}

impl Display for SetExpr {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            SetExpr::Select(s) => write!(f, "{s}"),
            SetExpr::Query(q) => write!(f, "({q})"),
            SetExpr::Set {
                op,
                left,
                right,
                all,
            } => {
                // `INTERSECT` liga más fuerte: una unión a su izquierda, entre paréntesis.
                match **left {
                    SetExpr::Set { op: inner, .. }
                        if *op == SetOp::Intersect && inner != SetOp::Intersect =>
                    {
                        write!(f, "({left})")?
                    }
                    _ => write!(f, "{left}")?,
                }
                write!(f, " {} ", op.name())?;
                if *all {
                    f.write_str("ALL ")?;
                }
                // Asocian por la izquierda: a la derecha, entre paréntesis.
                match **right {
                    SetExpr::Set { .. } => write!(f, "({right})"),
                    _ => write!(f, "{right}"),
                }
            }
        }
    }
}

impl Display for Select {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("SELECT ")?;
        if self.distinct {
            f.write_str("DISTINCT ")?;
        }
        join(f, &self.items, ", ", |f, i| match i {
            SelectItem::Star => f.write_char('*'),
            SelectItem::TableStar(t) => write!(f, "{t}.*"),
            SelectItem::Expr { expr, alias } => {
                write!(f, "{expr}")?;
                if let Some(a) = alias {
                    f.write_str(" AS ")?;
                    ident(f, a)?;
                }
                Ok(())
            }
        })?;
        if !self.from.is_empty() {
            f.write_str(" FROM ")?;
            join(f, &self.from, ", ", |f, t| write!(f, "{t}"))?;
        }
        if let Some(e) = &self.filter {
            write!(f, " WHERE {e}")?;
        }
        if !self.group_by.is_empty() {
            f.write_str(" GROUP BY ")?;
            join(f, &self.group_by, ", ", |f, e| write!(f, "{e}"))?;
        }
        if let Some(e) = &self.having {
            write!(f, " HAVING {e}")?;
        }
        if !self.windows.is_empty() {
            f.write_str(" WINDOW ")?;
            join(f, &self.windows, ", ", |f, w| {
                ident(f, &w.name)?;
                write!(f, " AS {}", w.spec)
            })?;
        }
        Ok(())
    }
}

fn alias(f: &mut Formatter<'_>, a: &Option<String>) -> fmt::Result {
    if let Some(a) = a {
        f.write_str(" AS ")?;
        ident(f, a)?;
    }
    Ok(())
}

impl Display for TableRef {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            TableRef::Table { name, alias: a } => {
                write!(f, "{name}")?;
                alias(f, a)
            }
            TableRef::Derived { query, alias: a } => {
                write!(f, "({query}) AS ")?;
                ident(f, a)
            }
            TableRef::Join {
                left,
                right,
                kind,
                on,
            } => {
                let kind = match kind {
                    JoinKind::Inner => "INNER",
                    JoinKind::Left => "LEFT",
                    JoinKind::Right => "RIGHT",
                };
                write!(f, "({left} {kind} JOIN {right}")?;
                match on {
                    JoinOn::None => {}
                    JoinOn::On(e) => write!(f, " ON {e}")?,
                    JoinOn::Using(cols) => {
                        f.write_str(" USING ")?;
                        names(f, cols)?;
                    }
                }
                f.write_char(')')
            }
        }
    }
}

/// Tipo de columna con su colación, si es propia.
fn data_type(f: &mut Formatter<'_>, t: &DataType) -> fmt::Result {
    let un = |u: bool| if u { " UNSIGNED" } else { "" };
    let fsp = |f: &mut Formatter<'_>, name: &str, n: u8| {
        if n == 0 {
            f.write_str(name)
        } else {
            write!(f, "{name}({n})")
        }
    };
    match t.ty {
        ColumnType::TinyInt { unsigned } => write!(f, "TINYINT{}", un(unsigned))?,
        ColumnType::SmallInt { unsigned } => write!(f, "SMALLINT{}", un(unsigned))?,
        ColumnType::MediumInt { unsigned } => write!(f, "MEDIUMINT{}", un(unsigned))?,
        ColumnType::Int { unsigned } => write!(f, "INT{}", un(unsigned))?,
        ColumnType::BigInt { unsigned } => write!(f, "BIGINT{}", un(unsigned))?,
        ColumnType::Float => f.write_str("FLOAT")?,
        ColumnType::Double => f.write_str("DOUBLE")?,
        ColumnType::Char { len, .. } => write!(f, "CHAR({len})")?,
        ColumnType::VarChar { len, .. } => write!(f, "VARCHAR({len})")?,
        ColumnType::Binary { len } => write!(f, "BINARY({len})")?,
        ColumnType::VarBinary { len } => write!(f, "VARBINARY({len})")?,
        ColumnType::Text { .. } => f.write_str("TEXT")?,
        ColumnType::Blob => f.write_str("BLOB")?,
        ColumnType::Decimal { precision, scale } => write!(f, "DECIMAL({precision},{scale})")?,
        ColumnType::Date => f.write_str("DATE")?,
        ColumnType::DateTime { fsp: n } => fsp(f, "DATETIME", n)?,
        ColumnType::Timestamp { fsp: n } => fsp(f, "TIMESTAMP", n)?,
        ColumnType::Time { fsp: n } => fsp(f, "TIME", n)?,
        ColumnType::Year => f.write_str("YEAR")?,
    }
    if let Some(c) = t.collation {
        write!(f, " COLLATE {}", c.name())?;
    }
    Ok(())
}

impl Display for ColumnDef {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        ident(f, &self.name)?;
        f.write_char(' ')?;
        data_type(f, &self.ty)?;
        match self.nullable {
            Some(true) => f.write_str(" NULL")?,
            Some(false) => f.write_str(" NOT NULL")?,
            None => {}
        }
        if let Some(d) = &self.default {
            // Entre paréntesis, un `COLLATE` del valor no se confunde con el de la
            // columna.
            write!(f, " DEFAULT ({d})")?;
        }
        if self.auto_increment {
            f.write_str(" AUTO_INCREMENT")?;
        }
        if let Some(c) = &self.comment {
            f.write_str(" COMMENT ")?;
            quote(f, c)?;
        }
        Ok(())
    }
}

fn key_parts(f: &mut Formatter<'_>, parts: &[KeyPart]) -> fmt::Result {
    f.write_char('(')?;
    join(f, parts, ", ", |f, k| {
        ident(f, &k.column)?;
        if k.desc {
            f.write_str(" DESC")?;
        }
        Ok(())
    })?;
    f.write_char(')')
}

fn action(a: FkAction) -> &'static str {
    match a {
        FkAction::Restrict => "RESTRICT",
        FkAction::NoAction => "NO ACTION",
        FkAction::Cascade => "CASCADE",
        FkAction::SetNull => "SET NULL",
        FkAction::SetDefault => "SET DEFAULT",
    }
}

fn constraint_name(f: &mut Formatter<'_>, name: &Option<String>) -> fmt::Result {
    if let Some(n) = name {
        f.write_str("CONSTRAINT ")?;
        ident(f, n)?;
        f.write_char(' ')?;
    }
    Ok(())
}

impl Display for TableConstraint {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            TableConstraint::PrimaryKey(parts) => {
                f.write_str("PRIMARY KEY ")?;
                key_parts(f, parts)
            }
            TableConstraint::Index {
                name,
                unique,
                columns,
            } => {
                f.write_str(if *unique { "UNIQUE KEY " } else { "KEY " })?;
                if let Some(n) = name {
                    ident(f, n)?;
                    f.write_char(' ')?;
                }
                key_parts(f, columns)
            }
            TableConstraint::Check {
                name,
                expr,
                enforced,
            } => {
                constraint_name(f, name)?;
                write!(f, "CHECK ({expr})")?;
                if !enforced {
                    f.write_str(" NOT ENFORCED")?;
                }
                Ok(())
            }
            TableConstraint::ForeignKey {
                name,
                columns,
                parent,
                parent_columns,
                on_delete,
                on_update,
                enforced,
            } => {
                constraint_name(f, name)?;
                f.write_str("FOREIGN KEY ")?;
                names(f, columns)?;
                write!(f, " REFERENCES {parent} ")?;
                names(f, parent_columns)?;
                write!(
                    f,
                    " ON DELETE {} ON UPDATE {}",
                    action(*on_delete),
                    action(*on_update)
                )?;
                if !enforced {
                    f.write_str(" NOT ENFORCED")?;
                }
                Ok(())
            }
        }
    }
}

/// Juego de caracteres y colación de una colación.
fn charset(c: Collation) -> String {
    match c {
        Collation::Binary => "binary".to_string(),
        c => format!("utf8mb4 COLLATE {}", c.name()),
    }
}

impl Display for TableOption {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            TableOption::Engine(e) => {
                f.write_str("ENGINE=")?;
                ident(f, e)
            }
            TableOption::Collation(c) => write!(f, "COLLATE={}", c.name()),
            TableOption::AutoIncrement(n) => write!(f, "AUTO_INCREMENT={n}"),
            TableOption::Comment(c) => {
                f.write_str("COMMENT=")?;
                quote(f, c)
            }
            TableOption::Ignored(name, value) => {
                write!(f, "{name}=")?;
                quote(f, value)
            }
        }
    }
}

impl Display for AlterAction {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let named = |f: &mut Formatter<'_>, what: &str, n: &str| {
            f.write_str(what)?;
            ident(f, n)
        };
        match self {
            AlterAction::AddColumn(c) => write!(f, "ADD COLUMN {c}"),
            AlterAction::DropColumn(n) => named(f, "DROP COLUMN ", n),
            AlterAction::Add {
                constraint,
                validate,
            } => {
                write!(f, "ADD {constraint}")?;
                if !validate {
                    f.write_str(" NOT VALID")?;
                }
                Ok(())
            }
            AlterAction::DropIndex(n) => named(f, "DROP INDEX ", n),
            AlterAction::DropPrimaryKey => f.write_str("DROP PRIMARY KEY"),
            AlterAction::DropForeignKey(n) => named(f, "DROP FOREIGN KEY ", n),
            AlterAction::DropCheck(n) => named(f, "DROP CHECK ", n),
            AlterAction::DropConstraint(n) => named(f, "DROP CONSTRAINT ", n),
            AlterAction::Enforce {
                name,
                check_only,
                enforced,
            } => {
                named(
                    f,
                    if *check_only {
                        "ALTER CHECK "
                    } else {
                        "ALTER CONSTRAINT "
                    },
                    name,
                )?;
                f.write_str(if *enforced {
                    " ENFORCED"
                } else {
                    " NOT ENFORCED"
                })
            }
            AlterAction::Validate(n) => named(f, "VALIDATE CONSTRAINT ", n),
            AlterAction::Rename(t) => write!(f, "RENAME TO {t}"),
            AlterAction::Keys(true) => f.write_str("ENABLE KEYS"),
            AlterAction::Keys(false) => f.write_str("DISABLE KEYS"),
        }
    }
}

impl Display for Assigned {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Assigned::Default => f.write_str("DEFAULT"),
            Assigned::Expr(e) => write!(f, "{e}"),
        }
    }
}

fn assignments(f: &mut Formatter<'_>, items: &[Assignment]) -> fmt::Result {
    join(f, items, ", ", |f, a| {
        ident(f, &a.column)?;
        write!(f, " = {}", a.value)
    })
}

fn tail(
    f: &mut Formatter<'_>,
    filter: &Option<Expr>,
    order_by: &[OrderItem],
    limit: &Option<Expr>,
) -> fmt::Result {
    if let Some(e) = filter {
        write!(f, " WHERE {e}")?;
    }
    order(f, order_by)?;
    if let Some(l) = limit {
        write!(f, " LIMIT {l}")?;
    }
    Ok(())
}

fn like(f: &mut Formatter<'_>, like: &Option<String>) -> fmt::Result {
    if let Some(l) = like {
        f.write_str(" LIKE ")?;
        quote(f, l)?;
    }
    Ok(())
}

impl Display for SetItem {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            SetItem::SysVar {
                scope: s,
                name,
                value,
            } => write!(f, "{}{name} = {value}", scope(*s)),
            SetItem::UserVar { name, value } => {
                f.write_char('@')?;
                ident(f, name)?;
                write!(f, " = {value}")
            }
            SetItem::Names(c) => write!(f, "NAMES {}", charset(*c)),
            SetItem::Transaction {
                scope: s,
                isolation,
                read_only,
            } => {
                f.write_str(match s {
                    VarScope::Any => "TRANSACTION",
                    VarScope::Session => "SESSION TRANSACTION",
                    VarScope::Global => "GLOBAL TRANSACTION",
                })?;
                if let Some(i) = isolation {
                    f.write_str(match i {
                        Isolation::ReadUncommitted => " ISOLATION LEVEL READ UNCOMMITTED",
                        Isolation::ReadCommitted => " ISOLATION LEVEL READ COMMITTED",
                        Isolation::RepeatableRead => " ISOLATION LEVEL REPEATABLE READ",
                        Isolation::Serializable => " ISOLATION LEVEL SERIALIZABLE",
                    })?;
                }
                match read_only {
                    Some(ro) => {
                        if isolation.is_some() {
                            f.write_char(',')?;
                        }
                        f.write_str(if *ro { " READ ONLY" } else { " READ WRITE" })
                    }
                    None => Ok(()),
                }
            }
        }
    }
}

impl Display for Show {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Show::Databases { like: l } => {
                f.write_str("SHOW DATABASES")?;
                like(f, l)
            }
            Show::Tables { schema, like: l } => {
                f.write_str("SHOW TABLES")?;
                if let Some(s) = schema {
                    f.write_str(" FROM ")?;
                    ident(f, s)?;
                }
                like(f, l)
            }
            Show::Columns(t) => write!(f, "SHOW COLUMNS FROM {t}"),
            Show::Index(t) => write!(f, "SHOW INDEX FROM {t}"),
            Show::CreateTable(t) => write!(f, "SHOW CREATE TABLE {t}"),
            Show::Variables { scope: s, like: l } => {
                f.write_str(if *s == VarScope::Global {
                    "SHOW GLOBAL VARIABLES"
                } else {
                    "SHOW SESSION VARIABLES"
                })?;
                like(f, l)
            }
            Show::Warnings => f.write_str("SHOW WARNINGS"),
            Show::RecycleBin => f.write_str("SHOW RECYCLEBIN"),
            Show::Processlist { full: true } => f.write_str("SHOW FULL PROCESSLIST"),
            Show::Processlist { full: false } => f.write_str("SHOW PROCESSLIST"),
            Show::Grants(None) => f.write_str("SHOW GRANTS"),
            Show::Grants(Some(a)) => write!(f, "SHOW GRANTS FOR {a}"),
        }
    }
}

impl Display for Statement {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let named = |f: &mut Formatter<'_>, what: &str, n: &str| {
            f.write_str(what)?;
            ident(f, n)
        };
        match self {
            Statement::CreateSchema {
                name,
                if_not_exists,
                collation,
            } => {
                f.write_str("CREATE DATABASE ")?;
                if *if_not_exists {
                    f.write_str("IF NOT EXISTS ")?;
                }
                ident(f, name)?;
                if let Some(c) = collation {
                    write!(f, " COLLATE {}", c.name())?;
                }
                Ok(())
            }
            Statement::DropSchema { name, if_exists } => {
                f.write_str("DROP DATABASE ")?;
                if *if_exists {
                    f.write_str("IF EXISTS ")?;
                }
                ident(f, name)
            }
            Statement::Use(n) => named(f, "USE ", n),
            Statement::CreateTable(t) => {
                f.write_str("CREATE TABLE ")?;
                if t.if_not_exists {
                    f.write_str("IF NOT EXISTS ")?;
                }
                write!(f, "{} (", t.name)?;
                join(f, &t.columns, ", ", |f, c| write!(f, "{c}"))?;
                for c in &t.constraints {
                    write!(f, ", {c}")?;
                }
                f.write_char(')')?;
                for o in &t.options {
                    write!(f, " {o}")?;
                }
                Ok(())
            }
            Statement::DropTable {
                tables,
                if_exists,
                purge,
            } => {
                f.write_str("DROP TABLE ")?;
                if *if_exists {
                    f.write_str("IF EXISTS ")?;
                }
                join(f, tables, ", ", |f, t| write!(f, "{t}"))?;
                if *purge {
                    f.write_str(" PURGE")?;
                }
                Ok(())
            }
            Statement::AlterTable { table, actions } => {
                write!(f, "ALTER TABLE {table} ")?;
                join(f, actions, ", ", |f, a| write!(f, "{a}"))
            }
            Statement::CreateIndex {
                name,
                unique,
                table,
                columns,
            } => {
                f.write_str(if *unique {
                    "CREATE UNIQUE INDEX "
                } else {
                    "CREATE INDEX "
                })?;
                ident(f, name)?;
                write!(f, " ON {table} ")?;
                key_parts(f, columns)
            }
            Statement::DropIndex { name, table } => {
                named(f, "DROP INDEX ", name)?;
                write!(f, " ON {table}")
            }
            Statement::Insert(i) => {
                f.write_str(if i.replace { "REPLACE " } else { "INSERT " })?;
                if i.ignore {
                    f.write_str("IGNORE ")?;
                }
                write!(f, "INTO {} ", i.table)?;
                if let Some(cols) = &i.columns {
                    names(f, cols)?;
                    f.write_char(' ')?;
                }
                match &i.source {
                    InsertSource::Values(rows) => {
                        f.write_str("VALUES ")?;
                        join(f, rows, ", ", |f, row| {
                            f.write_char('(')?;
                            join(f, row, ", ", |f, v| write!(f, "{v}"))?;
                            f.write_char(')')
                        })?;
                    }
                    InsertSource::Query(q) => write!(f, "{q}")?,
                }
                if !i.on_duplicate.is_empty() {
                    f.write_str(" ON DUPLICATE KEY UPDATE ")?;
                    assignments(f, &i.on_duplicate)?;
                }
                Ok(())
            }
            Statement::Update(u) => {
                write!(f, "UPDATE {}", u.table)?;
                alias(f, &u.alias)?;
                f.write_str(" SET ")?;
                assignments(f, &u.set)?;
                tail(f, &u.filter, &u.order_by, &u.limit)
            }
            Statement::Delete(d) => {
                write!(f, "DELETE FROM {}", d.table)?;
                alias(f, &d.alias)?;
                tail(f, &d.filter, &d.order_by, &d.limit)
            }
            Statement::UpdateJoin(u) => {
                f.write_str("UPDATE ")?;
                join(f, &u.from, ", ", |f, t| write!(f, "{t}"))?;
                f.write_str(" SET ")?;
                join(f, &u.set, ", ", |f, a| {
                    for part in [&a.schema, &a.table].into_iter().flatten() {
                        ident(f, part)?;
                        f.write_char('.')?;
                    }
                    ident(f, &a.column)?;
                    write!(f, " = {}", a.value)
                })?;
                tail(f, &u.filter, &[], &None)
            }
            Statement::DeleteJoin(d) => {
                f.write_str("DELETE ")?;
                join(f, &d.targets, ", ", |f, t| write!(f, "{t}"))?;
                f.write_str(" FROM ")?;
                join(f, &d.from, ", ", |f, t| write!(f, "{t}"))?;
                tail(f, &d.filter, &[], &None)
            }
            Statement::Select(q) => write!(f, "{q}"),
            Statement::Begin { read_only } => f.write_str(if *read_only {
                "START TRANSACTION READ ONLY"
            } else {
                "START TRANSACTION"
            }),
            Statement::Commit => f.write_str("COMMIT"),
            Statement::Rollback => f.write_str("ROLLBACK"),
            Statement::Savepoint(n) => named(f, "SAVEPOINT ", n),
            Statement::RollbackTo(n) => named(f, "ROLLBACK TO SAVEPOINT ", n),
            Statement::Release(n) => named(f, "RELEASE SAVEPOINT ", n),
            Statement::Set(items) => {
                f.write_str("SET ")?;
                join(f, items, ", ", |f, i| write!(f, "{i}"))
            }
            Statement::Show(s) => write!(f, "{s}"),
            Statement::Explain {
                analyze,
                format,
                statement,
            } => {
                f.write_str("EXPLAIN ")?;
                if *analyze {
                    f.write_str("ANALYZE ")?;
                }
                f.write_str(match format {
                    ExplainFormat::Tree => "FORMAT=TREE ",
                    ExplainFormat::Json => "FORMAT=JSON ",
                })?;
                write!(f, "{statement}")
            }
            Statement::Flashback { table, rename } => {
                write!(f, "FLASHBACK TABLE {table} TO BEFORE DROP")?;
                if let Some(n) = rename {
                    named(f, " RENAME TO ", n)?;
                }
                Ok(())
            }
            Statement::PurgeTable(t) => write!(f, "PURGE TABLE {t}"),
            Statement::PurgeRecycleBin => f.write_str("PURGE RECYCLEBIN"),
            Statement::Kill { query, id } => {
                let what = if *query { "QUERY" } else { "CONNECTION" };
                write!(f, "KILL {what} {id}")
            }
            Statement::Export(e) => {
                f.write_str("EXPORT SCHEMA ")?;
                join(f, &e.schemas, ", ", |f, s| ident(f, s))?;
                f.write_str(" TARGET ")?;
                quote(f, &e.target)?;
                if !e.options.is_empty() {
                    f.write_str(" OPTIONS (")?;
                    join(f, &e.options, ", ", |f, (n, v)| {
                        f.write_str(n)?;
                        if let Some(v) = v {
                            f.write_char(' ')?;
                            quote(f, v)?;
                        }
                        Ok(())
                    })?;
                    f.write_char(')')?;
                }
                if e.dry_run {
                    f.write_str(" DRY RUN")?;
                }
                if let Some(d) = &e.datasource {
                    named(f, " TO DATASOURCE ", d)?;
                }
                Ok(())
            }
            Statement::LockTables(tables) => {
                f.write_str("LOCK TABLES ")?;
                join(f, tables, ", ", |f, (t, write)| {
                    write!(f, "{t} {}", if *write { "WRITE" } else { "READ" })
                })
            }
            Statement::CreateUser {
                role,
                if_not_exists,
                users,
                options,
            } => {
                f.write_str(if *role {
                    "CREATE ROLE "
                } else {
                    "CREATE USER "
                })?;
                if *if_not_exists {
                    f.write_str("IF NOT EXISTS ")?;
                }
                join(f, users, ", ", |f, u| write!(f, "{u}"))?;
                write!(f, "{options}")
            }
            Statement::AlterUser {
                if_exists,
                users,
                options,
            } => {
                f.write_str("ALTER USER ")?;
                if *if_exists {
                    f.write_str("IF EXISTS ")?;
                }
                join(f, users, ", ", |f, u| write!(f, "{u}"))?;
                write!(f, "{options}")
            }
            Statement::DropUser {
                role,
                if_exists,
                users,
            } => {
                f.write_str(if *role { "DROP ROLE " } else { "DROP USER " })?;
                if *if_exists {
                    f.write_str("IF EXISTS ")?;
                }
                join(f, users, ", ", |f, u| write!(f, "{u}"))
            }
            Statement::SetPassword { user, .. } => {
                f.write_str("SET PASSWORD ")?;
                if let Some(u) = user {
                    write!(f, "FOR {u} ")?;
                }
                f.write_str("= '***'")
            }
            Statement::Grant { privs, level, to } => {
                f.write_str("GRANT ")?;
                join(f, privs, ", ", |f, x| write!(f, "{x}"))?;
                write!(f, " ON {level} TO ")?;
                join(f, to, ", ", |f, u| write!(f, "{u}"))
            }
            Statement::Revoke { privs, level, from } => {
                f.write_str("REVOKE ")?;
                join(f, privs, ", ", |f, x| write!(f, "{x}"))?;
                write!(f, " ON {level} FROM ")?;
                join(f, from, ", ", |f, u| write!(f, "{u}"))
            }
            Statement::GrantRole { roles, to } => {
                f.write_str("GRANT ")?;
                join(f, roles, ", ", |f, u| write!(f, "{u}"))?;
                f.write_str(" TO ")?;
                join(f, to, ", ", |f, u| write!(f, "{u}"))
            }
            Statement::RevokeRole { roles, from } => {
                f.write_str("REVOKE ")?;
                join(f, roles, ", ", |f, u| write!(f, "{u}"))?;
                f.write_str(" FROM ")?;
                join(f, from, ", ", |f, u| write!(f, "{u}"))
            }
            Statement::SetRole(roles) => write!(f, "SET ROLE {roles}"),
            Statement::SetDefaultRole { roles, to } => {
                write!(f, "SET DEFAULT ROLE {roles} TO ")?;
                join(f, to, ", ", |f, u| write!(f, "{u}"))
            }
            Statement::Prepare { name, from } => {
                named(f, "PREPARE ", name)?;
                f.write_str(" FROM ")?;
                match from {
                    PrepareFrom::Text(t) => quote(f, t),
                    PrepareFrom::Var(v) => named(f, "@", v),
                }
            }
            Statement::Execute { name, using } => {
                named(f, "EXECUTE ", name)?;
                if !using.is_empty() {
                    f.write_str(" USING ")?;
                    join(f, using, ", ", |f, v| named(f, "@", v))?;
                }
                Ok(())
            }
            Statement::Deallocate(name) => named(f, "DEALLOCATE PREPARE ", name),
            Statement::Analyze(tables) => {
                f.write_str("ANALYZE TABLE ")?;
                join(f, tables, ", ", |f, t| write!(f, "{t}"))
            }
            Statement::UnlockTables => f.write_str("UNLOCK TABLES"),
        }
    }
}

/// Texto de la huella: el normalizado con cada literal sustituido por `?`, las listas
/// de valores por `...` y las filas repetidas de un `INSERT` por una sola. Dos
/// sentencias que solo difieren en sus valores dan el mismo (el *digest* de MySQL).
pub fn digest_text(s: &Statement) -> String {
    let text = s.to_string();
    // El texto normalizado siempre se puede dividir en piezas.
    let Ok(mut p) = Parser::<Sql>::new(&text, State::default()) else {
        return text;
    };
    let mut toks: Vec<String> = Vec::new();
    loop {
        let t = match p.bump() {
            Tok::End => break,
            Tok::Lit(_) | Tok::Op("?") => "?".to_string(),
            // `NULL`, `TRUE` y `FALSE` son valores salvo tras `IS [NOT]`.
            Tok::Word(w) if matches!(w.as_str(), "NULL" | "TRUE" | "FALSE") => {
                let n = toks.len();
                let is = |i: usize| n > i && toks[n - 1 - i] == "IS";
                if is(0) || (is(1) && toks[n - 1] == "NOT") {
                    w
                } else {
                    "?".to_string()
                }
            }
            Tok::Word(w) => w,
            Tok::Quoted(q) => {
                let mut out = String::new();
                let _ = ident(&mut out, &q);
                out
            }
            Tok::Op(o) => o.to_string(),
        };
        // `?, ?, ?` es `...`.
        let n = toks.len();
        if t == "?" && n >= 2 && toks[n - 1] == "," && (toks[n - 2] == "?" || toks[n - 2] == "...")
        {
            toks.truncate(n - 2);
            toks.push("...".to_string());
            continue;
        }
        toks.push(t);
        // `(...), (...)` es una fila.
        let n = toks.len();
        let row = |i: usize| {
            toks[i] == "(" && (toks[i + 1] == "..." || toks[i + 1] == "?") && toks[i + 2] == ")"
        };
        if n >= 7 && row(n - 3) && toks[n - 4] == "," && row(n - 7) {
            toks.truncate(n - 4);
        }
    }
    toks.join(" ")
}

/// Huella de la sentencia: SHA-256 de [`digest_text`].
pub fn digest(s: &Statement) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, digest_text(s).as_bytes());
    d.as_ref().try_into().expect("SHA-256 da 32 bytes")
}

impl Display for AccountName {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        quote(f, &self.user)?;
        f.write_char('@')?;
        quote(f, &self.host)
    }
}

/// La contraseña nunca sale en el texto normalizado.
impl Display for UserSpec {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name)?;
        if self.password.is_some() {
            f.write_str(" IDENTIFIED BY '***'")?;
        }
        Ok(())
    }
}

impl Display for UserOptions {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self.lock {
            Some(true) => f.write_str(" ACCOUNT LOCK")?,
            Some(false) => f.write_str(" ACCOUNT UNLOCK")?,
            None => {}
        }
        if let Some(n) = self.max_failures {
            write!(f, " FAILED_LOGIN_ATTEMPTS {n}")?;
        }
        match self.lock_days {
            Some(Some(n)) => write!(f, " PASSWORD_LOCK_TIME {n}")?,
            Some(None) => f.write_str(" PASSWORD_LOCK_TIME UNBOUNDED")?,
            None => {}
        }
        if self.expire {
            f.write_str(" PASSWORD EXPIRE")?;
        }
        Ok(())
    }
}

impl Display for Privilege {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Privilege::All => "ALL",
            Privilege::Select => "SELECT",
            Privilege::Insert => "INSERT",
            Privilege::Update => "UPDATE",
            Privilege::Delete => "DELETE",
            Privilege::Create => "CREATE",
            Privilege::Drop => "DROP",
            Privilege::Alter => "ALTER",
            Privilege::Index => "INDEX",
            Privilege::References => "REFERENCES",
            Privilege::CreateUser => "CREATE USER",
            Privilege::GrantOption => "GRANT OPTION",
            Privilege::Usage => "USAGE",
        })
    }
}

impl Display for GrantLevel {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            GrantLevel::Global => f.write_str("*.*"),
            GrantLevel::CurrentSchema => f.write_str("*"),
            GrantLevel::Schema(s) => {
                ident(f, s)?;
                f.write_str(".*")
            }
            GrantLevel::Table(t) => write!(f, "{t}"),
        }
    }
}

impl Display for RoleSet {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            RoleSet::Default => f.write_str("DEFAULT"),
            RoleSet::None => f.write_str("NONE"),
            RoleSet::All => f.write_str("ALL"),
            RoleSet::Roles(roles) => join(f, roles, ", ", |f, u| write!(f, "{u}")),
        }
    }
}
