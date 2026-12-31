//! Variables de sistema de la sesión. Ver "Diseño del hito 6e".
//!
//! Hay una sola tabla, [`VARS`]. Una variable que el motor no implementa no está en
//! ella (error 1193), y un valor que cambiaría una semántica que el motor no tiene se
//! rechaza (1235): nunca se acepta algo para luego ignorarlo.

use super::{Run, Session, fail, pending};
use kabi_types::Value;

/// Modo SQL del motor: el estricto de MySQL 8.4.
pub(crate) const SQL_MODE: &str = "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,\
                                   NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION";

/// Qué admite una variable.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Kind {
    /// 0 o 1, y cambia el comportamiento de la sesión.
    Bool,
    /// Solo su valor, escrito de alguna de estas formas.
    Fixed(&'static [&'static str]),
    /// 0 o 1 que aún no cambia nada: se guarda y deja un aviso.
    Hint,
    /// Segundos (un entero positivo) que aún no cambian nada: igual.
    Seconds,
    /// Un entero que no es negativo y cambia el comportamiento de la sesión:
    /// milisegundos (0 es «sin límite») o una cuenta.
    Millis,
    /// No se puede cambiar.
    ReadOnly,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Def {
    Int(i64),
    Str(&'static str),
}

#[derive(Debug)]
pub(crate) struct Var {
    pub name: &'static str,
    pub kind: Kind,
    pub default: Def,
}

const fn var(name: &'static str, kind: Kind, default: Def) -> Var {
    Var {
        name,
        kind,
        default,
    }
}

const UTF8: Kind = Kind::Fixed(&["utf8mb4"]);
const AI_CI: Kind = Kind::Fixed(&["utf8mb4_0900_ai_ci"]);

/// Las variables, por orden alfabético (el de `SHOW VARIABLES`).
pub(crate) const VARS: &[Var] = &[
    var("auto_increment_increment", Kind::ReadOnly, Def::Int(1)),
    var("auto_increment_offset", Kind::ReadOnly, Def::Int(1)),
    var("autocommit", Kind::Bool, Def::Int(1)),
    var("character_set_client", UTF8, Def::Str("utf8mb4")),
    var("character_set_connection", UTF8, Def::Str("utf8mb4")),
    var("character_set_database", UTF8, Def::Str("utf8mb4")),
    var("character_set_results", UTF8, Def::Str("utf8mb4")),
    var("character_set_server", UTF8, Def::Str("utf8mb4")),
    var(
        "collation_connection",
        AI_CI,
        Def::Str("utf8mb4_0900_ai_ci"),
    ),
    var("collation_database", AI_CI, Def::Str("utf8mb4_0900_ai_ci")),
    var("collation_server", AI_CI, Def::Str("utf8mb4_0900_ai_ci")),
    var("cte_max_recursion_depth", Kind::Millis, Def::Int(1000)),
    var("default_storage_engine", Kind::ReadOnly, Def::Str("KabiDB")),
    var("explain_format", Kind::Fixed(&["TREE"]), Def::Str("TREE")),
    var("foreign_key_checks", Kind::Bool, Def::Int(1)),
    var("interactive_timeout", Kind::Seconds, Def::Int(28800)),
    var("license", Kind::ReadOnly, Def::Str("Apache-2.0")),
    var("lower_case_table_names", Kind::ReadOnly, Def::Int(0)),
    var("max_allowed_packet", Kind::ReadOnly, Def::Int(64 << 20)),
    var("max_execution_time", Kind::Millis, Def::Int(0)),
    var("net_read_timeout", Kind::Seconds, Def::Int(30)),
    var("net_write_timeout", Kind::Seconds, Def::Int(60)),
    var("sql_mode", Kind::Fixed(&[SQL_MODE]), Def::Str(SQL_MODE)),
    var("sql_notes", Kind::Hint, Def::Int(1)),
    var("sql_safe_updates", Kind::Bool, Def::Int(0)),
    var("system_time_zone", Kind::ReadOnly, Def::Str("UTC")),
    var(
        "time_zone",
        Kind::Fixed(&["+00:00", "UTC"]),
        Def::Str("+00:00"),
    ),
    var(
        "transaction_isolation",
        Kind::Fixed(&["REPEATABLE-READ"]),
        Def::Str("REPEATABLE-READ"),
    ),
    var(
        "transaction_read_only",
        Kind::Fixed(&["0", "OFF"]),
        Def::Int(0),
    ),
    var("unique_checks", Kind::Hint, Def::Int(1)),
    var("version", Kind::ReadOnly, Def::Str("8.4.0-kabidb")),
    var("version_comment", Kind::ReadOnly, Def::Str("KabiDB")),
    var("wait_timeout", Kind::Seconds, Def::Int(28800)),
];

impl Var {
    /// Valor de arranque.
    pub fn initial(&self) -> Value {
        match self.default {
            Def::Int(n) => Value::Int(n),
            Def::Str(s) => Value::Bytes(s.as_bytes().to_vec()),
        }
    }
}

/// La variable de ese nombre (`ER_UNKNOWN_SYSTEM_VARIABLE`, 1193, si no existe).
pub(crate) fn find(name: &str) -> Run<&'static Var> {
    VARS.iter()
        .find(|v| v.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| fail(1193, format!("variable de sistema desconocida: '{name}'")))
}

/// Valor de una variable en la sesión.
pub(crate) fn get(s: &Session, name: &str) -> Run<Value> {
    let v = find(name)?;
    if v.name == "autocommit" {
        return Ok(Value::Int(i64::from(s.autocommit)));
    }
    Ok(s.sys.get(v.name).cloned().unwrap_or_else(|| v.initial()))
}

/// `true` si la variable de 0 o 1 `name` está encendida en la sesión.
pub(crate) fn on(s: &Session, name: &str) -> bool {
    !matches!(get(s, name), Ok(Value::Int(0)))
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::Int(n) => Some(n.to_string()),
        Value::UInt(n) => Some(n.to_string()),
        Value::Bytes(b) => String::from_utf8(b.clone()).ok(),
        _ => None,
    }
}

fn flag(name: &str, v: &Value) -> Run<i64> {
    match v {
        Value::Int(0) => Ok(0),
        Value::Int(1) => Ok(1),
        Value::Bytes(b) if b.eq_ignore_ascii_case(b"on") => Ok(1),
        Value::Bytes(b) if b.eq_ignore_ascii_case(b"off") => Ok(0),
        // `ER_WRONG_VALUE_FOR_VAR`.
        _ => Err(fail(1231, format!("{name} solo admite 0 y 1"))),
    }
}

/// Partes de una lista separada por comas, en mayúsculas y ordenadas.
fn set_of(s: &str) -> Vec<String> {
    let mut parts: Vec<String> = s
        .split(',')
        .map(|p| p.trim().to_ascii_uppercase())
        .filter(|p| !p.is_empty())
        .collect();
    parts.sort();
    parts.dedup();
    parts
}

/// Valor que toma la variable `name` con `SET name = value` (`None` es `DEFAULT`), ya
/// comprobado. No lo guarda.
pub(crate) fn check(
    s: &mut Session,
    name: &str,
    value: Option<Value>,
) -> Run<(&'static str, Value)> {
    let v = find(name)?;
    let Some(value) = value else {
        if v.kind == Kind::ReadOnly {
            return Err(read_only(v.name));
        }
        return Ok((v.name, v.initial()));
    };
    let new = match v.kind {
        // `ER_INCORRECT_GLOBAL_LOCAL_VAR`.
        Kind::ReadOnly => return Err(read_only(v.name)),
        Kind::Bool => Value::Int(flag(v.name, &value)?),
        Kind::Hint => {
            let n = flag(v.name, &value)?;
            if Value::Int(n) != v.initial() {
                s.warn(1105, format!("{} = {n} aún no tiene efecto", v.name));
            }
            Value::Int(n)
        }
        Kind::Seconds => match value {
            Value::Int(n) if n >= 1 => {
                idle(s, v.name);
                Value::Int(n)
            }
            Value::UInt(n) if n >= 1 && i64::try_from(n).is_ok() => {
                idle(s, v.name);
                Value::Int(n as i64)
            }
            // `ER_WRONG_TYPE_FOR_VAR`.
            _ => {
                return Err(fail(
                    1232,
                    format!("{} necesita un entero positivo", v.name),
                ));
            }
        },
        Kind::Millis => match value {
            Value::Int(n) if n >= 0 => Value::Int(n),
            Value::UInt(n) if i64::try_from(n).is_ok() => Value::Int(n as i64),
            // `ER_WRONG_TYPE_FOR_VAR`.
            _ => {
                return Err(fail(
                    1232,
                    format!("{} necesita un entero que no sea negativo", v.name),
                ));
            }
        },
        Kind::Fixed(accepted) => {
            let given = text(&value);
            let same = given.as_deref().is_some_and(|g| {
                accepted.iter().any(|a| {
                    if v.name == "sql_mode" {
                        set_of(a) == set_of(g)
                    } else {
                        a.eq_ignore_ascii_case(g)
                    }
                })
            });
            if !same {
                return Err(pending(&format!(
                    "{} = '{}'",
                    v.name,
                    given.unwrap_or_default()
                )));
            }
            v.initial()
        }
    };
    Ok((v.name, new))
}

/// Avisa de que la variable aún no cambia nada. `wait_timeout` sí: el servidor cierra
/// la conexión que lleva ese tiempo sin enviar nada.
fn idle(s: &mut Session, name: &str) {
    if name != "wait_timeout" {
        s.warn(1105, format!("{name} aún no tiene efecto"));
    }
}

fn read_only(name: &str) -> super::Failure {
    fail(1238, format!("la variable '{name}' es de solo lectura"))
}
