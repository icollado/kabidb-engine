//! Valores en las filas de un resultado y en los parámetros de una sentencia
//! preparada: en texto (`COM_QUERY`) o en binario (`COM_STMT_EXECUTE`).

use crate::codec::{Malformed, Reader, Res, put_lenenc_bytes, put_uint};
use crate::column::ty;
use kabi_types::temporal::{Shown, ShownTime, TIME_MAX};
use kabi_types::{Date, DateTime, Decimal, Value};

/// Texto de un valor que no es `NULL`. `decimals` son los de los segundos de una
/// fecha u hora.
fn text_of(v: &Value, decimals: u8) -> Vec<u8> {
    match v {
        Value::Null => Vec::new(),
        Value::Int(n) => n.to_string().into_bytes(),
        Value::UInt(n) => n.to_string().into_bytes(),
        Value::Double(x) => x.to_string().into_bytes(),
        Value::Decimal(d) => d.to_string().into_bytes(),
        Value::Bytes(b) => b.clone(),
        Value::Date(d) => d.to_string().into_bytes(),
        Value::DateTime(d) => Shown(*d, decimals).to_string().into_bytes(),
        Value::Time(t) => ShownTime(*t, decimals).to_string().into_bytes(),
        Value::Timestamp(t) => match DateTime::from_epoch_micros(*t) {
            Some(d) => Shown(d, decimals).to_string().into_bytes(),
            None => Vec::new(),
        },
    }
}

/// Fila de texto: cada valor como texto con su longitud delante, y `0xFB` por `NULL`.
pub fn text_row(values: &[Value], decimals: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (v, d) in values.iter().zip(decimals) {
        match v {
            Value::Null => out.push(0xFB),
            v => put_lenenc_bytes(&mut out, &text_of(v, *d)),
        }
    }
    out
}

/// Lee una fila de texto de `columns` columnas: `None` es `NULL`.
pub fn decode_text_row(payload: &[u8], columns: usize) -> Res<Vec<Option<Vec<u8>>>> {
    let mut r = Reader::new(payload);
    let mut out = Vec::new();
    for _ in 0..columns {
        if r.clone().u8()? == 0xFB {
            r.u8()?;
            out.push(None);
        } else {
            out.push(Some(r.lenenc_bytes()?.to_vec()));
        }
    }
    if !r.is_empty() {
        return Err(Malformed("sobran bytes en la fila"));
    }
    Ok(out)
}

/// Bytes de un entero de un tipo del protocolo.
fn int_width(t: u8) -> Option<usize> {
    match t {
        ty::TINY => Some(1),
        ty::SHORT | ty::YEAR => Some(2),
        ty::LONG | ty::INT24 => Some(4),
        ty::LONGLONG => Some(8),
        _ => None,
    }
}

const BAD: Malformed = Malformed("el valor no casa con el tipo de la columna");

fn put_date(out: &mut Vec<u8>, d: Date) {
    put_uint(out, u64::from(d.year), 2);
    out.push(d.month);
    out.push(d.day);
}

/// Escribe hora, minuto, segundo y, si los hay, microsegundos.
fn put_clock(out: &mut Vec<u8>, secs: u64, micros: u64) {
    out.push((secs / 3600) as u8);
    out.push((secs / 60 % 60) as u8);
    out.push((secs % 60) as u8);
    if micros != 0 {
        put_uint(out, micros, 4);
    }
}

/// Escribe un valor que no es `NULL` en binario, como una columna de tipo `t`.
pub fn put_binary(out: &mut Vec<u8>, v: &Value, t: u8) -> Res<()> {
    if let Some(n) = int_width(t) {
        let bits = match v {
            // Tiene que caber, con signo o sin él.
            Value::Int(x) if n == 8 || (-(1i64 << (8 * n - 1))..1 << (8 * n)).contains(x) => {
                *x as u64
            }
            Value::UInt(x) if n == 8 || *x < 1 << (8 * n) => *x,
            _ => return Err(BAD),
        };
        put_uint(out, bits, n);
        return Ok(());
    }
    match (t, v) {
        (ty::DOUBLE, Value::Double(x)) => out.extend_from_slice(&x.to_le_bytes()),
        (ty::FLOAT, Value::Double(x)) => out.extend_from_slice(&(*x as f32).to_le_bytes()),
        (ty::DATE | ty::DATETIME | ty::TIMESTAMP, Value::Date(d)) => {
            out.push(4);
            put_date(out, *d);
        }
        (ty::DATE | ty::DATETIME | ty::TIMESTAMP, Value::DateTime(_) | Value::Timestamp(_)) => {
            let d = match v {
                Value::DateTime(d) => *d,
                Value::Timestamp(t) => DateTime::from_epoch_micros(*t).ok_or(BAD)?,
                _ => unreachable!("comprobado arriba"),
            };
            let micros = d.micros % 1_000_000;
            out.push(if micros != 0 { 11 } else { 7 });
            put_date(out, d.date);
            put_clock(out, d.micros / 1_000_000, micros);
        }
        (ty::TIME, Value::Time(t)) => {
            let m = t.unsigned_abs();
            let (secs, micros) = (m / 1_000_000, m % 1_000_000);
            out.push(if micros != 0 { 12 } else { 8 });
            out.push(u8::from(*t < 0));
            put_uint(out, secs / 86_400, 4);
            put_clock(out, secs % 86_400, micros);
        }
        (ty::DOUBLE | ty::FLOAT | ty::DATE | ty::DATETIME | ty::TIMESTAMP | ty::TIME, _) => {
            return Err(BAD);
        }
        // Cadenas, decimales y lo demás: su texto.
        (_, v) => put_lenenc_bytes(out, &text_of(v, 6)),
    }
    Ok(())
}

/// Fila binaria: un cero, un mapa de bits de los `NULL` (desplazado dos bits) y los
/// valores que no lo son.
pub fn binary_row(values: &[Value], types: &[u8]) -> Res<Vec<u8>> {
    let mut out = vec![0u8];
    let at = out.len();
    out.resize(at + (values.len() + 9) / 8, 0);
    for (i, (v, t)) in values.iter().zip(types).enumerate() {
        if *v == Value::Null {
            out[at + (i + 2) / 8] |= 1 << ((i + 2) % 8);
        } else {
            put_binary(&mut out, v, *t)?;
        }
    }
    Ok(out)
}

fn get_clock(r: &mut Reader<'_>, with_micros: bool) -> Res<u64> {
    let (h, m, s) = (r.u8()?, r.u8()?, r.u8()?);
    let micros = if with_micros { r.u32()? } else { 0 };
    if h > 23 || m > 59 || s > 59 || micros > 999_999 {
        return Err(Malformed("hora fuera de rango"));
    }
    Ok((u64::from(h) * 3600 + u64::from(m) * 60 + u64::from(s)) * 1_000_000 + u64::from(micros))
}

/// Lee un valor binario de tipo `t`; `unsigned` es la marca de sin signo.
pub fn get_binary(r: &mut Reader<'_>, t: u8, unsigned: bool) -> Res<Value> {
    if let Some(n) = int_width(t) {
        let bits = r.uint(n)?;
        if unsigned {
            return Ok(Value::UInt(bits));
        }
        // Extiende el signo desde el ancho del tipo.
        let shift = 64 - 8 * n as u32;
        return Ok(Value::Int(((bits << shift) as i64) >> shift));
    }
    match t {
        ty::NULL => Ok(Value::Null),
        ty::DOUBLE => {
            let x = f64::from_le_bytes(r.take(8)?.try_into().expect("8 bytes"));
            finite(x)
        }
        ty::FLOAT => {
            let x = f32::from_le_bytes(r.take(4)?.try_into().expect("4 bytes"));
            finite(f64::from(x))
        }
        ty::DATE | ty::DATETIME | ty::TIMESTAMP => {
            let len = r.u8()?;
            if !matches!(len, 0 | 4 | 7 | 11) {
                return Err(Malformed("longitud de una fecha"));
            }
            let date = if len == 0 {
                Date::ZERO
            } else {
                let (y, m, d) = (r.u16()?, r.u8()?, r.u8()?);
                match (y, m, d) {
                    (0, 0, 0) => Date::ZERO,
                    _ => Date::new(y, m, d).ok_or(Malformed("fecha que no existe"))?,
                }
            };
            if len <= 4 && t == ty::DATE {
                return Ok(Value::Date(date));
            }
            let micros = if len >= 7 {
                get_clock(r, len == 11)?
            } else {
                0
            };
            Ok(Value::DateTime(DateTime { date, micros }))
        }
        ty::TIME => {
            let len = r.u8()?;
            if !matches!(len, 0 | 8 | 12) {
                return Err(Malformed("longitud de una hora"));
            }
            if len == 0 {
                return Ok(Value::Time(0));
            }
            let negative = r.u8()? != 0;
            let days = r.u32()?;
            let clock = get_clock(r, len == 12)?;
            // Los días llegan en 32 bits: se acotan antes de multiplicar.
            let micros = u64::from(days.min(35)) * 86_400_000_000 + clock;
            if micros > TIME_MAX as u64 {
                return Err(Malformed("hora fuera de rango"));
            }
            Ok(Value::Time(if negative {
                -(micros as i64)
            } else {
                micros as i64
            }))
        }
        ty::DECIMAL | ty::NEWDECIMAL => {
            let s = std::str::from_utf8(r.lenenc_bytes()?).map_err(|_| BAD)?;
            Decimal::parse(s).map(Value::Decimal).ok_or(BAD)
        }
        _ => Ok(Value::Bytes(r.lenenc_bytes()?.to_vec())),
    }
}

fn finite(x: f64) -> Res<Value> {
    if x.is_finite() {
        Ok(Value::Double(x))
    } else {
        Err(Malformed("número que no es finito"))
    }
}

/// Lee una fila binaria; de cada columna, su tipo y si es sin signo.
pub fn decode_binary_row(payload: &[u8], columns: &[(u8, bool)]) -> Res<Vec<Value>> {
    let mut r = Reader::new(payload);
    if r.u8()? != 0 {
        return Err(Malformed("no es una fila binaria"));
    }
    let nulls = r.take((columns.len() + 9) / 8)?;
    let mut out = Vec::with_capacity(columns.len());
    for (i, (t, unsigned)) in columns.iter().enumerate() {
        if nulls[(i + 2) / 8] & (1 << ((i + 2) % 8)) != 0 {
            out.push(Value::Null);
        } else {
            out.push(get_binary(&mut r, *t, *unsigned)?);
        }
    }
    if !r.is_empty() {
        return Err(Malformed("sobran bytes en la fila"));
    }
    Ok(out)
}

/// Tipo del protocolo con el que viaja un valor como parámetro, y si es sin signo.
pub fn param_type(v: &Value) -> (u8, bool) {
    match v {
        Value::Null => (ty::NULL, false),
        Value::Int(_) => (ty::LONGLONG, false),
        Value::UInt(_) => (ty::LONGLONG, true),
        Value::Double(_) => (ty::DOUBLE, false),
        Value::Bytes(_) => (ty::VAR_STRING, false),
        Value::Decimal(_) => (ty::NEWDECIMAL, false),
        Value::Date(_) => (ty::DATE, false),
        Value::DateTime(_) => (ty::DATETIME, false),
        Value::Time(_) => (ty::TIME, false),
        Value::Timestamp(_) => (ty::TIMESTAMP, false),
    }
}
