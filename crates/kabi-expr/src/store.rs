//! Lo que la capa SQL necesita además de evaluar: guardar un valor en una columna,
//! ordenar valores y volver a escribir un valor como literal.

use super::convert::coerce;
use super::eval::{Ctx, EvalError, cmp_str};
use super::{Expr, Lit, Ty, UnOp};
use kabi_types::temporal::DAY_MICROS;
use kabi_types::{ColumnType, DateTime, Value};
use std::cmp::Ordering;

/// Convierte `v`, de tipo `from`, al tipo de una columna, con las reglas de asignación
/// de MySQL (`'12'` vale para un `INT`, `1.5` se redondea). Con `cx.strict`, lo que no
/// se convierte limpio es un error. El rango y la longitud los comprueba después el
/// catálogo ([`ColumnType::coerce`]), que también pasa una fecha y hora a `TIMESTAMP`.
pub fn assign(v: Value, from: Ty, column: ColumnType, cx: &mut Ctx) -> Result<Value, EvalError> {
    coerce(v, from, Ty::of_column(column), cx)
}

/// Orden de dos valores del mismo tipo `ty` para un `ORDER BY`: `NULL` va primero y las
/// cadenas se comparan con su colación.
pub fn order(a: &Value, b: &Value, ty: Ty) -> Ordering {
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        (Value::Int(x), Value::Int(y)) => x.cmp(y),
        (Value::UInt(x), Value::UInt(y)) => x.cmp(y),
        (Value::Int(x), Value::UInt(y)) => i128::from(*x).cmp(&i128::from(*y)),
        (Value::UInt(x), Value::Int(y)) => i128::from(*x).cmp(&i128::from(*y)),
        (Value::Double(x), Value::Double(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
        (Value::Decimal(x), Value::Decimal(y)) => x.cmp_value(y),
        (Value::Bytes(x), Value::Bytes(y)) => cmp_str(ty.collation().0, x, y),
        (Value::Date(x), Value::Date(y)) => x.days().cmp(&y.days()),
        (Value::DateTime(x), Value::DateTime(y)) => x.epoch_micros().cmp(&y.epoch_micros()),
        (Value::Time(x), Value::Time(y)) => x.cmp(y),
        (Value::Timestamp(x), Value::Timestamp(y)) => x.cmp(y),
        _ => Ordering::Equal,
    }
}

/// Decimales de segundo que hacen falta para escribir `micros`.
fn fsp_of(micros: u64) -> u8 {
    let mut fsp = 6;
    let mut m = micros % 1_000_000;
    while fsp > 0 && m.is_multiple_of(10) {
        m /= 10;
        fsp -= 1;
    }
    fsp
}

/// Expresión constante que vale `v`: un literal, con `-` delante si es negativo. Unos
/// bytes que no son UTF-8 salen como literal hexadecimal. `None` si el valor no se
/// puede escribir (un `TIMESTAMP` fuera de rango).
pub fn literal(v: &Value) -> Option<Expr> {
    let neg = |l: Lit| Expr::Unary(UnOp::Neg, Box::new(Expr::Lit(l)));
    Some(match v {
        Value::Null => Expr::Lit(Lit::Null),
        Value::Int(n) if *n >= 0 => Expr::Lit(Lit::Int(*n)),
        Value::Int(n) => match n.checked_neg() {
            Some(p) => neg(Lit::Int(p)),
            None => neg(Lit::UInt(n.unsigned_abs())),
        },
        Value::UInt(n) => Expr::Lit(match i64::try_from(*n) {
            Ok(i) => Lit::Int(i),
            Err(_) => Lit::UInt(*n),
        }),
        Value::Double(x) if x.is_sign_negative() => neg(Lit::Double(-*x)),
        Value::Double(x) => Expr::Lit(Lit::Double(*x)),
        Value::Decimal(d) if d.is_negative() => neg(Lit::Decimal(d.abs())),
        Value::Decimal(d) => Expr::Lit(Lit::Decimal(d.clone())),
        Value::Bytes(b) => Expr::Lit(match std::str::from_utf8(b) {
            Ok(s) => Lit::Str(s.to_string()),
            Err(_) => Lit::Hex(b.clone()),
        }),
        Value::Date(d) => Expr::Lit(Lit::Date(*d)),
        Value::DateTime(dt) => Expr::Lit(Lit::DateTime(*dt, fsp_of(dt.micros))),
        Value::Timestamp(n) => {
            let dt = DateTime::from_epoch_micros(*n)?;
            Expr::Lit(Lit::DateTime(dt, fsp_of(dt.micros)))
        }
        Value::Time(t) => Expr::Lit(Lit::Time(*t, fsp_of(t.unsigned_abs() % DAY_MICROS))),
    })
}
