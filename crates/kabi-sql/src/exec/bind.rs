//! Resolución de nombres: convierte la expresión de una sentencia en una que
//! `kabi-expr` enlaza y evalúa. Las columnas calificadas pierden el calificador una vez
//! comprobado; los marcadores, las variables y las funciones que dependen de la sesión
//! o del reloj (`NOW()`, `DATABASE()`) se sustituyen por su valor, que es el mismo en
//! toda la sentencia.

use super::{Cx, Run, fail, pending};
use crate::ast::{Expr, Ext, ObjectName, PlainExpr, VarScope};
use kabi_catalog::{Database, DbError, TableDef};
use kabi_env::Disk;
use kabi_expr::{Func, Lit, Typed, literal};
use kabi_txn::TxnId;
use kabi_types::{ColumnType, Value};
use std::sync::Arc;

/// Tabla cuyas columnas ve una expresión.
#[derive(Debug)]
pub(crate) struct Scope {
    pub schema: String,
    pub table: String,
    pub alias: Option<String>,
    /// Columnas visibles, en el orden de las filas leídas.
    pub cols: Vec<(String, ColumnType)>,
}

impl Scope {
    pub fn new(schema: &str, d: &TableDef, alias: &Option<String>) -> Scope {
        Scope {
            schema: schema.to_string(),
            table: d.name.clone(),
            alias: alias.clone(),
            cols: d.visible().map(|(_, c)| (c.name.clone(), c.ty)).collect(),
        }
    }

    /// `true` si `[esquema.]tabla` nombra esta tabla. Con alias, solo vale el alias.
    pub fn matches(&self, schema: Option<&str>, table: &str) -> bool {
        match &self.alias {
            Some(a) => schema.is_none() && a.eq_ignore_ascii_case(table),
            None => {
                self.table.eq_ignore_ascii_case(table)
                    && schema.is_none_or(|s| s.eq_ignore_ascii_case(&self.schema))
            }
        }
    }

    /// Posición de una columna entre las visibles.
    pub fn position(&self, name: &str) -> Option<usize> {
        self.cols
            .iter()
            .position(|(n, _)| n.eq_ignore_ascii_case(name))
    }
}

fn lit(v: &Value) -> Run<PlainExpr> {
    literal(v).ok_or_else(|| fail(1292, "valor de fecha fuera de rango"))
}

/// Decimales de segundo de `NOW(n)`.
fn fsp(args: &[PlainExpr]) -> Run<u8> {
    match args.first() {
        None => Ok(0),
        Some(PlainExpr::Lit(Lit::Int(n))) if (0..=6).contains(n) => Ok(*n as u8),
        Some(_) => Err(fail(1426, "la precisión de segundos debe ser de 0 a 6")),
    }
}

fn truncate(micros: u64, fsp: u8) -> u64 {
    micros - micros % 10u64.pow(6 - u32::from(fsp))
}

fn sys_var(cx: &Cx<'_>, name: &str) -> Run<PlainExpr> {
    lit(&super::vars::get(cx.s, name)?)
}

/// Valor de un marcador o de una variable; `None` si `x` es otra cosa.
pub(crate) fn session_ext(cx: &Cx<'_>, x: &Ext) -> Option<Run<PlainExpr>> {
    Some(match x {
        Ext::Param(n) => lit(&cx.params[*n as usize]),
        Ext::UserVar(name) => lit(cx.s.vars.get(&name.to_lowercase()).unwrap_or(&Value::Null)),
        Ext::SysVar {
            scope: VarScope::Global,
            name,
        } => super::vars::find(name).and_then(|v| lit(&v.initial())),
        Ext::SysVar { name, .. } => sys_var(cx, name),
        _ => return None,
    })
}

/// Una llamada a función: las que dependen de la sesión o del reloj (`NOW()`,
/// `DATABASE()`) pasan a ser su valor, el mismo en toda la sentencia.
pub(crate) fn session_func(cx: &Cx<'_>, func: Func, args: Vec<PlainExpr>) -> Run<PlainExpr> {
    let now = cx.now;
    Ok(match func {
        Func::Now | Func::SysDate | Func::UtcTimestamp => {
            let n = fsp(&args)?;
            let mut dt = now;
            dt.micros = truncate(dt.micros, n);
            PlainExpr::Lit(Lit::DateTime(dt, n))
        }
        Func::CurDate => PlainExpr::Lit(Lit::Date(now.date)),
        Func::CurTime => {
            let n = fsp(&args)?;
            PlainExpr::Lit(Lit::Time(truncate(now.micros, n) as i64, n))
        }
        Func::UnixTimestamp if args.is_empty() => {
            PlainExpr::Lit(Lit::Int(now.epoch_micros() / 1_000_000))
        }
        Func::Database => match &cx.s.schema {
            Some(s) => PlainExpr::Lit(Lit::Str(s.clone())),
            None => PlainExpr::Lit(Lit::Null),
        },
        Func::User => PlainExpr::Lit(Lit::Str(cx.s.user.clone())),
        Func::CurrentUser => {
            let (user, host) = &cx.s.account;
            PlainExpr::Lit(Lit::Str(format!("{user}@{host}")))
        }
        Func::ConnectionId => lit(&Value::UInt(cx.s.id))?,
        Func::LastInsertId if args.is_empty() => lit(&Value::UInt(cx.s.last_insert_id))?,
        f if !f.is_deterministic() => return Err(pending(f.name())),
        f => PlainExpr::Func(f, args),
    })
}

/// Expresión sin nodos de sentencia, lista para enlazar con las columnas de `scope`. Es
/// la de las sentencias que escriben: no admite subconsultas ni agregados.
pub(crate) fn lower(cx: &Cx<'_>, e: &Expr, scope: Option<&Scope>) -> Run<PlainExpr> {
    e.clone().try_rewrite(
        &mut |x| {
            if let Some(r) = session_ext(cx, &x) {
                return r;
            }
            match x {
                Ext::Column {
                    schema,
                    table,
                    column,
                } => match scope {
                    Some(s) if s.matches(schema.as_deref(), &table) => Ok(PlainExpr::Col(column)),
                    _ => Err(fail(
                        1054,
                        format!("columna desconocida '{table}.{column}'"),
                    )),
                },
                Ext::Agg { .. } => Err(pending("los agregados aquí")),
                // `ER_WINDOW_INVALID_WINDOW_FUNC_USE`.
                Ext::Window { func, .. } => Err(fail(
                    3593,
                    format!("la función de ventana {} no puede ir aquí", func.name()),
                )),
                _ => Err(pending("las subconsultas aquí")),
            }
        },
        &mut |func, args| session_func(cx, func, args),
    )
}

/// Enlaza una expresión ya resuelta con las columnas de `scope`.
pub(crate) fn bind_plain(e: &PlainExpr, scope: Option<&Scope>) -> Run<Typed> {
    let none: [(String, ColumnType); 0] = [];
    let cols = scope.map_or(&none[..], |s| &s.cols[..]);
    Ok(kabi_expr::bind(e, cols)?)
}

/// Resuelve y enlaza una expresión.
pub(crate) fn typed(cx: &Cx<'_>, e: &Expr, scope: Option<&Scope>) -> Run<Typed> {
    bind_plain(&lower(cx, e, scope)?, scope)
}

/// Tabla con ese nombre y su esquema, si la sesión tiene los permisos `need` sobre
/// ella (cero: alguno). Es la única puerta a una tabla. Como MySQL: si falta el esquema, el error es el
/// del esquema (1049), no el de la tabla.
pub(crate) fn table_of<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    name: &ObjectName,
    need: u16,
) -> Run<(String, Arc<TableDef>)> {
    let schema = cx.schema_of(&name.schema)?;
    if schema.eq_ignore_ascii_case(super::show::INFO) {
        // `ER_DBACCESS_DENIED_ERROR`: solo se puede consultar.
        return Err(fail(1044, "information_schema es de solo lectura"));
    }
    // Antes de mirar si existe: sin permisos sobre ella, no se sabe.
    super::auth::need_table(db, cx, txn, &schema, &name.name, need)?;
    let d = match db.table(txn, &schema, &name.name) {
        Err(DbError::NoSuchTable)
            if !db
                .schemas(txn)?
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&schema)) =>
        {
            return Err(DbError::NoSuchSchema(schema).into());
        }
        r => r?,
    };
    Ok((schema, d))
}
