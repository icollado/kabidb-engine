//! Formato de fila FixedVar (SQL Server), con acceso directo a cada columna.
//!
//! ```text
//! ncols u16 | mapa de nulos (ncols bits) | columnas fijas | nvar u16 | fin de cada variable u32 × nvar | datos variables
//! ```
//!
//! Las columnas de longitud fija van en su sitio (la posición de cada una se deduce de
//! los tipos) y las variables tienen una tabla con el desplazamiento de su final, así
//! que leer una columna no obliga a recorrer las anteriores (InnoDB y Oracle sí lo
//! hacen). Un `NULL` fijo ocupa su hueco con ceros; uno variable, cero bytes.
//!
//! `ncols` es el número de columnas físicas que se escribieron. Si después se añade una
//! columna, las filas viejas tienen menos y la que falta toma el valor por defecto del
//! catálogo (el `ADD COLUMN` instantáneo de Oracle, SQL Server y MySQL 8). Todo en
//! little-endian.

use crate::{ColumnType, TypeError, Value};
use std::fmt;

/// Fila que no se puede decodificar con esos tipos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorruptRow;

impl fmt::Display for CorruptRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("fila corrupta")
    }
}

impl std::error::Error for CorruptRow {}

/// Codifica `vals` (ya normalizados, uno por columna física de `cols`).
pub fn encode(cols: &[ColumnType], vals: &[Value]) -> Result<Vec<u8>, TypeError> {
    assert_eq!(cols.len(), vals.len(), "una columna por valor");
    let n = cols.len();
    let ncols = u16::try_from(n).map_err(|_| TypeError::TooLong)?;
    let mut out = ncols.to_le_bytes().to_vec();
    let bitmap_at = out.len();
    out.resize(bitmap_at + n.div_ceil(8), 0);
    let mut var: Vec<&[u8]> = Vec::new();
    for (i, (&ty, v)) in cols.iter().zip(vals).enumerate() {
        if *v == Value::Null {
            out[bitmap_at + i / 8] |= 1 << (i % 8);
        }
        match ty.fixed_width() {
            Some(w) => put_fixed(&mut out, ty, w, v),
            None => var.push(match v {
                Value::Bytes(b) => b,
                Value::Null => &[],
                _ => panic!("valor no normalizado para {ty:?}: {v:?}"),
            }),
        }
    }
    out.extend_from_slice(&(var.len() as u16).to_le_bytes());
    let mut end = 0usize;
    for b in &var {
        end += b.len();
        let e = u32::try_from(end).map_err(|_| TypeError::TooLong)?;
        out.extend_from_slice(&e.to_le_bytes());
    }
    for b in var {
        out.extend_from_slice(b);
    }
    Ok(out)
}

fn put_fixed(out: &mut Vec<u8>, ty: ColumnType, w: usize, v: &Value) {
    let start = out.len();
    match v {
        Value::Null => out.resize(start + w, 0),
        Value::Int(0) if ty == ColumnType::Year => out.push(0),
        Value::Int(y) if ty == ColumnType::Year => out.push((y - 1900) as u8),
        // Fechas y decimales: la misma forma que en las claves, sin la marca de nulo.
        Value::Decimal(_) | Value::Date(_) | Value::DateTime(_) => {
            let mut k = Vec::new();
            crate::key::encode(&mut k, ty, v, false);
            out.extend_from_slice(&k[1..]);
        }
        Value::Time(n) | Value::Timestamp(n) => out.extend_from_slice(&n.to_le_bytes()),
        Value::Int(n) => out.extend_from_slice(&n.to_le_bytes()[..w]),
        Value::UInt(n) => out.extend_from_slice(&n.to_le_bytes()[..w]),
        Value::Double(x) if ty == ColumnType::Float => {
            out.extend_from_slice(&(*x as f32).to_le_bytes())
        }
        Value::Double(x) => out.extend_from_slice(&x.to_le_bytes()),
        Value::Bytes(b) => {
            assert_eq!(b.len(), w, "BINARY sin normalizar");
            out.extend_from_slice(b);
        }
    }
}

/// Decodifica las columnas que tiene la fila (pueden ser menos que `cols` si se
/// añadieron columnas después de escribirla; nunca más).
pub fn decode(cols: &[ColumnType], row: &[u8]) -> Result<Vec<Value>, CorruptRow> {
    let mut r = Reader { buf: row, at: 0 };
    let n = r.u16()? as usize;
    if n > cols.len() {
        return Err(CorruptRow);
    }
    let bitmap = r.take(n.div_ceil(8))?;
    let is_null = |i: usize| bitmap[i / 8] & (1 << (i % 8)) != 0;
    let mut out = vec![Value::Null; n];
    let mut var_cols = Vec::new();
    for (i, &ty) in cols[..n].iter().enumerate() {
        match ty.fixed_width() {
            Some(w) => {
                let b = r.take(w)?;
                if !is_null(i) {
                    out[i] = get_fixed(ty, b)?;
                }
            }
            None => var_cols.push(i),
        }
    }
    let nvar = r.u16()? as usize;
    if nvar != var_cols.len() {
        return Err(CorruptRow);
    }
    let mut ends = Vec::with_capacity(nvar);
    for _ in 0..nvar {
        ends.push(r.u32()? as usize);
    }
    let data = &row[r.at..];
    if ends.last().copied().unwrap_or(0) != data.len() {
        return Err(CorruptRow);
    }
    let mut start = 0;
    for (&i, &end) in var_cols.iter().zip(&ends) {
        if end < start {
            return Err(CorruptRow);
        }
        if !is_null(i) {
            out[i] = Value::Bytes(data[start..end].to_vec());
        } else if end != start {
            return Err(CorruptRow);
        }
        start = end;
    }
    Ok(out)
}

fn get_fixed(ty: ColumnType, b: &[u8]) -> Result<Value, CorruptRow> {
    use ColumnType::*;
    Ok(match ty {
        Decimal { precision, scale } => {
            Value::Decimal(crate::Decimal::decode_fixed(b, precision, scale).ok_or(CorruptRow)?)
        }
        Date => Value::Date(date_at(b)?),
        DateTime { .. } => {
            let mut m = [0u8; 8];
            m[3..].copy_from_slice(&b[4..9]);
            let micros = u64::from_be_bytes(m);
            if micros >= crate::temporal::DAY_MICROS {
                return Err(CorruptRow);
            }
            Value::DateTime(crate::DateTime {
                date: date_at(b)?,
                micros,
            })
        }
        Time { .. } => Value::Time(i64::from_le_bytes(b.try_into().expect("8"))),
        Timestamp { .. } => Value::Timestamp(i64::from_le_bytes(b.try_into().expect("8"))),
        Year => Value::Int(if b[0] == 0 { 0 } else { 1900 + i64::from(b[0]) }),
        Float => Value::Double(f32::from_le_bytes(b.try_into().expect("4")) as f64),
        Double => Value::Double(f64::from_le_bytes(b.try_into().expect("8"))),
        Binary { .. } => Value::Bytes(b.to_vec()),
        _ => {
            let mut raw = [0u8; 8];
            raw[..b.len()].copy_from_slice(b);
            let u = u64::from_le_bytes(raw);
            if ty.is_unsigned() {
                Value::UInt(u)
            } else {
                // Extensión de signo desde el ancho del tipo.
                let shift = 64 - 8 * b.len() as u32;
                Value::Int(((u << shift) as i64) >> shift)
            }
        }
    })
}

fn date_at(b: &[u8]) -> Result<crate::Date, CorruptRow> {
    let year = u16::from_be_bytes([b[0], b[1]]);
    let (month, day) = (b[2], b[3]);
    let d = crate::Date { year, month, day };
    if d == crate::Date::ZERO || crate::Date::new(year, month, day).is_some() {
        Ok(d)
    } else {
        Err(CorruptRow)
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CorruptRow> {
        let s = self.buf.get(self.at..self.at + n).ok_or(CorruptRow)?;
        self.at += n;
        Ok(s)
    }

    fn u16(&mut self) -> Result<u16, CorruptRow> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2")))
    }

    fn u32(&mut self) -> Result<u32, CorruptRow> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Collation;
    use ColumnType::*;

    fn all_types() -> Vec<ColumnType> {
        vec![
            TinyInt { unsigned: false },
            SmallInt { unsigned: true },
            MediumInt { unsigned: false },
            Int { unsigned: false },
            BigInt { unsigned: true },
            Float,
            Double,
            Char {
                len: 4,
                collation: Collation::Utf8mb4Bin,
            },
            VarChar {
                len: 10,
                collation: Collation::Utf8mb4Bin,
            },
            Binary { len: 3 },
            VarBinary { len: 5 },
            Text {
                collation: Collation::Utf8mb4Bin,
            },
            Blob,
        ]
    }

    #[test]
    fn roundtrip_with_nulls_and_extremes() {
        let cols = all_types();
        let raw = [
            Value::Int(-128),
            Value::UInt(65535),
            Value::Int(-8_388_608),
            Value::Null,
            Value::UInt(u64::MAX),
            Value::Double(1.5),
            Value::Double(-2.25e300),
            Value::Bytes("ñ ".into()),
            Value::Null,
            Value::Bytes(vec![0, 1]),
            Value::Bytes(vec![]),
            Value::Bytes("texto".into()),
            Value::Bytes(vec![0xFF; 100]),
        ];
        let vals: Vec<Value> = cols
            .iter()
            .zip(&raw)
            .map(|(t, v)| t.coerce(v).unwrap())
            .collect();
        let row = encode(&cols, &vals).unwrap();
        assert_eq!(decode(&cols, &row).unwrap(), vals);
    }

    #[test]
    fn old_rows_have_fewer_columns() {
        let cols = all_types();
        let vals = vec![Value::Int(7), Value::UInt(9)];
        let row = encode(&cols[..2], &vals).unwrap();
        assert_eq!(decode(&cols, &row).unwrap(), vals);
        assert_eq!(decode(&cols[..1], &row), Err(CorruptRow));
    }

    #[test]
    fn truncated_rows_are_rejected() {
        let cols = all_types();
        let vals: Vec<Value> = cols.iter().map(|t| t.implicit_default()).collect();
        let row = encode(&cols, &vals).unwrap();
        for cut in 0..row.len() {
            assert_eq!(
                decode(&cols, &row[..cut]),
                Err(CorruptRow),
                "corte en {cut}"
            );
        }
    }
}
