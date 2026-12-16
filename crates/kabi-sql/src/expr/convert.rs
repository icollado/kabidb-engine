//! Conversiones entre tipos con las reglas de MySQL: una cadena se lee como número por
//! su prefijo numérico (con aviso si sobra texto), una fecha vale `AAAAMMDD` en
//! contexto numérico, y así.

use super::bind::Ty;
use super::eval::{Ctx, EvalError, Warning};
use kabi_types::temporal::{self, DAY_MICROS, Shown, ShownTime};
use kabi_types::{ColumnType, Date, DateTime, Decimal, Value};

type R<T> = Result<Option<T>, EvalError>;

/// Texto de un valor para un aviso (como mucho 64 caracteres).
pub(crate) fn shown(b: &[u8]) -> String {
    String::from_utf8_lossy(b).chars().take(64).collect()
}

/// Prefijo numérico de `b` (espacios iniciales, signo, dígitos, punto, exponente) y si
/// el resto son solo espacios.
fn num_prefix(b: &[u8], allow_frac: bool) -> (String, bool) {
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let digits_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let mut ndigits = i - digits_start;
    if allow_frac {
        if i < b.len() && b[i] == b'.' {
            let j = i + 1;
            let mut k = j;
            while k < b.len() && b[k].is_ascii_digit() {
                k += 1;
            }
            if ndigits > 0 || k > j {
                ndigits += k - j;
                i = k;
            }
        }
        if ndigits > 0 && i < b.len() && (b[i] == b'e' || b[i] == b'E') {
            let mut k = i + 1;
            if k < b.len() && (b[k] == b'+' || b[k] == b'-') {
                k += 1;
            }
            let ds = k;
            while k < b.len() && b[k].is_ascii_digit() {
                k += 1;
            }
            if k > ds {
                i = k;
            }
        }
    }
    let prefix = if ndigits == 0 {
        String::new()
    } else {
        String::from_utf8_lossy(&b[start..i]).into_owned()
    };
    let rest_blank = ndigits > 0 && b[i..].iter().all(u8::is_ascii_whitespace);
    (prefix, rest_blank)
}

fn truncated(cx: &mut Ctx, ty: &'static str, b: &[u8]) -> Result<(), EvalError> {
    cx.warn(Warning::Truncated {
        ty,
        value: shown(b),
    })
}

/// Entero sin signo de un literal hexadecimal (big-endian).
pub(crate) fn hex_u64(b: &[u8], cx: &mut Ctx) -> Result<u64, EvalError> {
    if b.len() > 8 {
        truncated(cx, "INTEGER", b)?;
        return Ok(u64::MAX);
    }
    Ok(b.iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x)))
}

/// Valor numérico exacto de una fecha u hora: `AAAAMMDD`, `AAAAMMDDhhmmss.ffffff` o
/// `hhmmss.ffffff`.
fn temporal_decimal(v: &Value, ty: Ty) -> Option<Decimal> {
    let fsp = match ty {
        Ty::DateTime(f) | Ty::Time(f) => f,
        _ => 0,
    };
    let frac = |micros: u64| -> String {
        if fsp == 0 {
            String::new()
        } else {
            format!(
                ".{}",
                &format!("{:06}", micros % 1_000_000)[..usize::from(fsp)]
            )
        }
    };
    let text = match v {
        Value::Date(d) => format!("{:04}{:02}{:02}", d.year, d.month, d.day),
        Value::DateTime(dt) => {
            let s = dt.micros / 1_000_000;
            format!(
                "{:04}{:02}{:02}{:02}{:02}{:02}{}",
                dt.date.year,
                dt.date.month,
                dt.date.day,
                s / 3600,
                s / 60 % 60,
                s % 60,
                frac(dt.micros)
            )
        }
        Value::Time(t) => {
            let m = t.unsigned_abs();
            let s = m / 1_000_000;
            format!(
                "{}{}{:02}{:02}{}",
                if *t < 0 { "-" } else { "" },
                s / 3600,
                s / 60 % 60,
                s % 60,
                frac(m)
            )
        }
        _ => return None,
    };
    Decimal::parse(&text)
}

/// Valor en coma flotante.
pub(crate) fn to_f64(v: &Value, ty: Ty, cx: &mut Ctx) -> R<f64> {
    Ok(Some(match v {
        Value::Null => return Ok(None),
        Value::Int(n) => *n as f64,
        Value::UInt(n) => *n as f64,
        Value::Double(x) => *x,
        Value::Decimal(d) => d.to_f64(),
        Value::Bytes(b) if ty == Ty::Hex => hex_u64(b, cx)? as f64,
        Value::Bytes(b) => {
            let (p, ok) = num_prefix(b, true);
            if !ok {
                truncated(cx, "DOUBLE", b)?;
            }
            let x: f64 = if p.is_empty() {
                0.0
            } else {
                p.parse().unwrap_or(0.0)
            };
            if x.is_finite() {
                x
            } else {
                truncated(cx, "DOUBLE", b)?;
                if x > 0.0 { f64::MAX } else { f64::MIN }
            }
        }
        Value::Timestamp(_) => return Ok(None),
        other => temporal_decimal(other, ty)
            .map(|d| d.to_f64())
            .unwrap_or(0.0),
    }))
}

/// Valor decimal exacto.
pub(crate) fn to_dec(v: &Value, ty: Ty, cx: &mut Ctx) -> R<Decimal> {
    Ok(Some(match v {
        Value::Null => return Ok(None),
        Value::Int(n) => Decimal::from_i128(i128::from(*n)),
        Value::UInt(n) => Decimal::from_i128(i128::from(*n)),
        Value::Double(x) => Decimal::from_f64(*x).unwrap_or_else(|| Decimal::zero(0)),
        Value::Decimal(d) => d.clone(),
        Value::Bytes(b) if ty == Ty::Hex => Decimal::from_i128(i128::from(hex_u64(b, cx)?)),
        Value::Bytes(b) => {
            let (p, ok) = num_prefix(b, true);
            if !ok {
                truncated(cx, "DECIMAL", b)?;
            }
            match Decimal::parse(&p) {
                Some(d) if d.int_digits() + usize::from(d.scale().min(30)) <= 65 => {
                    if d.scale() > 30 { d.truncate(30) } else { d }
                }
                Some(_) => {
                    truncated(cx, "DECIMAL", b)?;
                    Decimal::zero(0)
                }
                None => Decimal::zero(0),
            }
        }
        Value::Timestamp(_) => return Ok(None),
        other => temporal_decimal(other, ty).unwrap_or_else(|| Decimal::zero(0)),
    }))
}

/// Valor entero, redondeado (la mitad hacia fuera del cero para decimales, al par para
/// `DOUBLE`, como `rint`).
pub(crate) fn to_int(v: &Value, ty: Ty, cx: &mut Ctx) -> R<i128> {
    Ok(Some(match v {
        Value::Null => return Ok(None),
        Value::Int(n) => i128::from(*n),
        Value::UInt(n) => i128::from(*n),
        Value::Double(x) => {
            let r = x.round_ties_even();
            if r >= 1e38 {
                i128::MAX / 4
            } else if r <= -1e38 {
                i128::MIN / 4
            } else {
                r as i128
            }
        }
        Value::Decimal(d) => d.to_i128().unwrap_or(if d.is_negative() {
            i128::MIN / 4
        } else {
            i128::MAX / 4
        }),
        Value::Bytes(b) if ty == Ty::Hex => i128::from(hex_u64(b, cx)?),
        Value::Bytes(b) => {
            let (p, ok) = num_prefix(b, false);
            if !ok {
                truncated(cx, "INTEGER", b)?;
            }
            if p.is_empty() {
                0
            } else {
                match p.parse::<i128>() {
                    Ok(n) if n.unsigned_abs() < 1u128 << 100 => n,
                    _ => {
                        truncated(cx, "INTEGER", b)?;
                        if p.starts_with('-') {
                            i128::MIN / 4
                        } else {
                            i128::MAX / 4
                        }
                    }
                }
            }
        }
        Value::Timestamp(_) => return Ok(None),
        other => temporal_decimal(other, ty)
            .and_then(|d| d.to_i128())
            .unwrap_or(0),
    }))
}

/// Entero de 64 bits para los operadores de bits: los negativos en complemento a dos, y
/// lo que no cabe, saturado.
pub(crate) fn to_u64(v: &Value, ty: Ty, cx: &mut Ctx) -> R<u64> {
    if let Value::Int(n) = v {
        return Ok(Some(*n as u64));
    }
    let Some(n) = to_int(v, ty, cx)? else {
        return Ok(None);
    };
    Ok(Some(if n < 0 {
        if n >= i128::from(i64::MIN) {
            n as i64 as u64
        } else {
            cx.warn(Warning::OutOfRange)?;
            i64::MIN as u64
        }
    } else if n > i128::from(u64::MAX) {
        cx.warn(Warning::OutOfRange)?;
        u64::MAX
    } else {
        n as u64
    }))
}

/// Texto de un `DOUBLE` como lo escribe MySQL: posicional para exponentes de -5 a 14 y
/// científico fuera de ese rango, con la representación más corta que se relee igual.
pub(crate) fn double_text(x: f64) -> String {
    if x == 0.0 {
        return "0".into();
    }
    let sci = format!("{x:e}");
    let (m, e) = sci.split_once('e').expect("formato científico");
    let exp: i32 = e.parse().expect("exponente");
    if (-5..15).contains(&exp) {
        format!("{x}")
    } else {
        format!("{m}e{exp}")
    }
}

/// Bytes de un valor usado como cadena.
pub(crate) fn to_bytes(v: &Value, ty: Ty) -> Option<Vec<u8>> {
    let fsp = match ty {
        Ty::DateTime(f) | Ty::Time(f) => f,
        _ => 0,
    };
    Some(match v {
        Value::Null => return None,
        Value::Int(n) => n.to_string().into_bytes(),
        Value::UInt(n) => n.to_string().into_bytes(),
        Value::Double(x) => double_text(*x).into_bytes(),
        Value::Decimal(d) => d.to_string().into_bytes(),
        Value::Bytes(b) => b.clone(),
        Value::Date(d) => d.to_string().into_bytes(),
        Value::DateTime(dt) => Shown(*dt, fsp).to_string().into_bytes(),
        Value::Time(t) => ShownTime(*t, fsp).to_string().into_bytes(),
        Value::Timestamp(n) => DateTime::from_epoch_micros(*n)
            .map(|dt| Shown(dt, fsp).to_string().into_bytes())
            .unwrap_or_default(),
    })
}

/// Valor verdadero o falso (`None` si es `NULL`).
pub(crate) fn to_bool(v: &Value, ty: Ty, cx: &mut Ctx) -> R<bool> {
    Ok(Some(match v {
        Value::Null => return Ok(None),
        Value::Int(n) => *n != 0,
        Value::UInt(n) => *n != 0,
        Value::Double(x) => *x != 0.0,
        Value::Decimal(d) => !d.is_zero(),
        Value::Bytes(b) if ty == Ty::Hex => b.iter().any(|&x| x != 0),
        Value::Bytes(_) => to_f64(v, ty, cx)?.is_some_and(|x| x != 0.0),
        Value::Date(_) | Value::DateTime(_) | Value::Timestamp(_) => true,
        Value::Time(t) => *t != 0,
    }))
}

fn text(b: &[u8]) -> Option<&str> {
    std::str::from_utf8(b).ok()
}

/// Fecha y hora. Una cadena se lee como `DATETIME` o `DATE`; un número como
/// `AAAAMMDD[hhmmss]`. Si no es una fecha válida: aviso y `NULL`.
pub(crate) fn to_datetime(v: &Value, ty: Ty, cx: &mut Ctx) -> R<DateTime> {
    let parsed = match v {
        Value::Null => return Ok(None),
        Value::DateTime(dt) => Some(*dt),
        Value::Date(d) => Some(DateTime {
            date: *d,
            micros: 0,
        }),
        Value::Timestamp(n) => DateTime::from_epoch_micros(*n),
        Value::Bytes(b) if ty != Ty::Hex => text(b).and_then(|s| {
            temporal::parse_datetime(s, 6)
                .or_else(|| temporal::parse_date(s).map(|date| DateTime { date, micros: 0 }))
        }),
        Value::Time(_) => None,
        _ => {
            let n = to_int(v, ty, cx)?.unwrap_or(0);
            let n = i64::try_from(n).map(Value::Int).unwrap_or(Value::Null);
            match (ColumnType::DateTime { fsp: 6 }).coerce(&n) {
                Ok(Value::DateTime(dt)) => Some(dt),
                _ => None,
            }
        }
    };
    match parsed {
        Some(dt) if dt.date != Date::ZERO => Ok(Some(dt)),
        _ => {
            let b = to_bytes(v, ty).unwrap_or_default();
            truncated(cx, "DATETIME", &b)?;
            Ok(None)
        }
    }
}

/// `TIME` en microsegundos. Una cadena se lee como `TIME` o, si es una fecha y hora,
/// por su hora; un número como `hhmmss`.
pub(crate) fn to_time(v: &Value, ty: Ty, cx: &mut Ctx) -> R<i64> {
    let parsed = match v {
        Value::Null => return Ok(None),
        Value::Time(t) => Some(*t),
        Value::DateTime(dt) => Some(dt.micros as i64),
        Value::Date(_) => Some(0),
        Value::Timestamp(n) => Some(n.rem_euclid(DAY_MICROS as i64)),
        Value::Bytes(b) if ty != Ty::Hex => text(b).and_then(|s| {
            let s = s.trim();
            if s.contains('-') && s.len() >= 8 && !s.starts_with('-') {
                temporal::parse_datetime(s, 6).map(|dt| dt.micros as i64)
            } else {
                temporal::parse_time(s, 6)
            }
        }),
        _ => {
            let n = to_int(v, ty, cx)?.unwrap_or(0);
            let n = i64::try_from(n).map(Value::Int).unwrap_or(Value::Null);
            match (ColumnType::Time { fsp: 6 }).coerce(&n) {
                Ok(Value::Time(t)) => Some(t),
                _ => None,
            }
        }
    };
    match parsed {
        Some(t) if t.abs() <= temporal::TIME_MAX => Ok(Some(t)),
        _ => {
            let b = to_bytes(v, ty).unwrap_or_default();
            truncated(cx, "TIME", &b)?;
            Ok(None)
        }
    }
}

/// Convierte `v` (de tipo `from`) al tipo común `to` de un `CASE`, `COALESCE`...
pub(crate) fn coerce(v: Value, from: Ty, to: Ty, cx: &mut Ctx) -> Result<Value, EvalError> {
    if v == Value::Null || from == to {
        return Ok(v);
    }
    Ok(match to {
        Ty::Null => Value::Null,
        Ty::Int => match to_int(&v, from, cx)? {
            Some(n) => Value::Int(clamp_i64(n, cx)?),
            None => Value::Null,
        },
        Ty::UInt => match to_int(&v, from, cx)? {
            Some(n) => Value::UInt(clamp_u64(n, cx)?),
            None => Value::Null,
        },
        Ty::Decimal(s) => to_dec(&v, from, cx)?
            .map(|d| Value::Decimal(d.fit_scale(s)))
            .unwrap_or(Value::Null),
        Ty::Double => to_f64(&v, from, cx)?
            .map(Value::Double)
            .unwrap_or(Value::Null),
        Ty::Str(..) | Ty::Hex => match to_bytes(&v, from) {
            // Unos bytes binarios en un resultado utf8mb4 tienen que ser UTF-8 válido.
            Some(b) if !to.is_binary() && std::str::from_utf8(&b).is_err() => {
                cx.warn(Warning::InvalidString)?;
                Value::Null
            }
            Some(b) => Value::Bytes(b),
            None => Value::Null,
        },
        Ty::Date => to_datetime(&v, from, cx)?
            .map(|dt| Value::Date(dt.date))
            .unwrap_or(Value::Null),
        Ty::DateTime(_) => to_datetime(&v, from, cx)?
            .map(Value::DateTime)
            .unwrap_or(Value::Null),
        Ty::Time(_) => to_time(&v, from, cx)?
            .map(Value::Time)
            .unwrap_or(Value::Null),
    })
}

pub(crate) fn clamp_i64(n: i128, cx: &mut Ctx) -> Result<i64, EvalError> {
    match i64::try_from(n) {
        Ok(n) => Ok(n),
        Err(_) => {
            cx.warn(Warning::OutOfRange)?;
            Ok(if n < 0 { i64::MIN } else { i64::MAX })
        }
    }
}

pub(crate) fn clamp_u64(n: i128, cx: &mut Ctx) -> Result<u64, EvalError> {
    match u64::try_from(n) {
        Ok(n) => Ok(n),
        Err(_) => {
            cx.warn(Warning::OutOfRange)?;
            Ok(if n < 0 { 0 } else { u64::MAX })
        }
    }
}
