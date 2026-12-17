//! Resolución de nombres: convierte la expresión de una sentencia en una que
//! `kabi-expr` enlaza y evalúa. Las columnas calificadas pierden el calificador una vez
//! comprobado; los marcadores, las variables y las funciones que dependen de la sesión
//! o del reloj (`NOW()`, `DATABASE()`) se sustituyen por su valor, que es el mismo en
//! toda la sentencia.

use super::{Cx, Run, fail, pending};
use crate::ast::{Expr, Ext, PlainExpr, VarScope};
use kabi_catalog::TableDef;
use kabi_expr::{Func, Lit, Typed, literal};
use kabi_types::{ColumnType, Value};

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
    let s = |v: &str| Ok(PlainExpr::Lit(Lit::Str(v.to_string())));
    match name {
        "autocommit" => Ok(PlainExpr::Lit(Lit::Int(i64::from(cx.s.autocommit)))),
        "foreign_key_checks" | "unique_checks" => Ok(PlainExpr::Lit(Lit::Int(1))),
        "version" => s("8.4.0-kabidb"),
        "transaction_isolation" | "tx_isolation" => s("REPEATABLE-READ"),
        "sql_mode" => s(
            "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,\
             ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION",
        ),
        "character_set_client" | "character_set_connection" | "character_set_results" => {
            s("utf8mb4")
        }
        "collation_connection" => s("utf8mb4_0900_ai_ci"),
        "time_zone" => s("+00:00"),
        // `ER_UNKNOWN_SYSTEM_VARIABLE`.
        _ => Err(fail(
            1193,
            format!("variable de sistema desconocida: '{name}'"),
        )),
    }
}

/// Expresión sin nodos de sentencia, lista para enlazar con las columnas de `scope`.
pub(crate) fn lower(cx: &Cx<'_>, e: &Expr, scope: Option<&Scope>) -> Run<PlainExpr> {
    let now = cx.now;
    e.clone().try_rewrite(
        &mut |x| match x {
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
            Ext::Param(n) => lit(&cx.params[n as usize]),
            Ext::UserVar(name) => lit(cx.s.vars.get(&name.to_lowercase()).unwrap_or(&Value::Null)),
            Ext::SysVar {
                scope: VarScope::Global,
                name,
            } => Err(pending(&format!("@@global.{name}"))),
            Ext::SysVar { name, .. } => sys_var(cx, &name),
            Ext::Agg { .. } => Err(pending("los agregados")),
            Ext::Subquery(_) | Ext::Exists(_) | Ext::InSubquery { .. } => {
                Err(pending("las subconsultas"))
            }
        },
        &mut |func, args| {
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
                Func::User | Func::CurrentUser => PlainExpr::Lit(Lit::Str(cx.s.user.clone())),
                Func::ConnectionId => lit(&Value::UInt(cx.s.id))?,
                Func::LastInsertId if args.is_empty() => lit(&Value::UInt(cx.s.last_insert_id))?,
                f if !f.is_deterministic() => return Err(pending(f.name())),
                f => PlainExpr::Func(f, args),
            })
        },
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
