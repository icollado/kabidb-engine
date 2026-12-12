//! Tipos, collations UCA y sql_mode de MySQL 8.4.
//!
//! De momento, lo que necesita el almacenamiento de filas:
//!
//! - [`Value`] y [`ColumnType`]: valores y tipos de columna, con las comprobaciones del
//!   modo estricto de MySQL (rango de enteros, longitud de cadenas).
//! - [`key`]: codificación de claves en bytes que ordenan igual que SQL, para que el
//!   B+tree compare con `memcmp` (como MyRocks; la clave de orden de `NLSSORT` de Oracle).
//! - [`row`]: formato de fila FixedVar de SQL Server, con acceso directo a cada columna
//!   y el número de columnas en la fila para añadir columnas sin reescribir la tabla.
//!
//! - [`decimal`]: `DECIMAL(p, s)` exacto de hasta 65 dígitos.
//! - [`temporal`]: `DATE`, `DATETIME`, `TIMESTAMP`, `TIME` y `YEAR`.
//! - [`uca`]: la collation `utf8mb4_0900_ai_ci` (UCA 9.0.0, nivel primario).
//!
//! Ver las tablas "Catálogo y formato de filas" y "Purga, espacio y tipos" del documento
//! de diseño.

pub mod decimal;
pub mod key;
pub mod row;
pub mod temporal;
pub mod uca;

pub use decimal::Decimal;
pub use temporal::{Date, DateTime};

use std::fmt;

/// Collation de una columna de texto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collation {
    /// `binary`: bytes sin interpretar.
    Binary,
    /// `utf8mb4_0900_bin`: UTF-8 por punto de código, sin relleno (NO PAD).
    Utf8mb4Bin,
    /// `utf8mb4_0900_ai_ci`: UCA 9.0.0 sin distinguir acentos ni mayúsculas, sin relleno
    /// (NO PAD). La collation por defecto de MySQL 8.
    Utf8mb4AiCi,
}

impl Collation {
    /// Identificador de la collation en MySQL (`SHOW COLLATION`).
    pub fn id(self) -> u16 {
        match self {
            Collation::Binary => 63,
            Collation::Utf8mb4AiCi => 255,
            Collation::Utf8mb4Bin => 309,
        }
    }

    /// Collation con ese identificador de MySQL.
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            63 => Some(Collation::Binary),
            255 => Some(Collation::Utf8mb4AiCi),
            309 => Some(Collation::Utf8mb4Bin),
            _ => None,
        }
    }

    /// Nombre en MySQL.
    pub fn name(self) -> &'static str {
        match self {
            Collation::Binary => "binary",
            Collation::Utf8mb4AiCi => "utf8mb4_0900_ai_ci",
            Collation::Utf8mb4Bin => "utf8mb4_0900_bin",
        }
    }

    /// `true` si dos cadenas son iguales en esta collation.
    pub fn equal(self, a: &[u8], b: &[u8]) -> bool {
        match self {
            Collation::Utf8mb4AiCi => match (std::str::from_utf8(a), std::str::from_utf8(b)) {
                (Ok(a), Ok(b)) => uca::equal(a, b),
                _ => a == b,
            },
            _ => a == b,
        }
    }
}

/// Tipo de una columna.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    /// `TINYINT`, 1 byte.
    TinyInt { unsigned: bool },
    /// `SMALLINT`, 2 bytes.
    SmallInt { unsigned: bool },
    /// `MEDIUMINT`, 3 bytes.
    MediumInt { unsigned: bool },
    /// `INT`, 4 bytes.
    Int { unsigned: bool },
    /// `BIGINT`, 8 bytes.
    BigInt { unsigned: bool },
    /// `FLOAT`, precisión simple.
    Float,
    /// `DOUBLE`, precisión doble.
    Double,
    /// `CHAR(n)`: hasta `n` caracteres; los espacios finales no se guardan.
    Char { len: u16, collation: Collation },
    /// `VARCHAR(n)`: hasta `n` caracteres.
    VarChar { len: u16, collation: Collation },
    /// `BINARY(n)`: exactamente `n` bytes, rellenos con ceros.
    Binary { len: u16 },
    /// `VARBINARY(n)`: hasta `n` bytes.
    VarBinary { len: u16 },
    /// `TEXT`: hasta 65 535 bytes.
    Text { collation: Collation },
    /// `BLOB`: hasta 65 535 bytes.
    Blob,
    /// `DECIMAL(precision, scale)`: decimal exacto, `precision` ≤ 65, `scale` ≤ 30.
    Decimal { precision: u8, scale: u8 },
    /// `DATE`.
    Date,
    /// `DATETIME(fsp)`.
    DateTime { fsp: u8 },
    /// `TIMESTAMP(fsp)`: instante UTC entre 1970-01-01 00:00:01 y 2038-01-19 03:14:07.
    Timestamp { fsp: u8 },
    /// `TIME(fsp)`: intervalo de hasta ±838:59:59.
    Time { fsp: u8 },
    /// `YEAR`: 1901 a 2155, o 0.
    Year,
}

/// Valor de una columna.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `NULL`.
    Null,
    /// Entero con signo.
    Int(i64),
    /// Entero sin signo.
    UInt(u64),
    /// Número en coma flotante (nunca NaN ni infinito).
    Double(f64),
    /// Cadena o bytes.
    Bytes(Vec<u8>),
    /// Decimal exacto.
    Decimal(Decimal),
    /// Fecha.
    Date(Date),
    /// Fecha y hora.
    DateTime(DateTime),
    /// `TIME`, en microsegundos con signo.
    Time(i64),
    /// `TIMESTAMP`, en microsegundos UTC desde 1970.
    Timestamp(i64),
}

/// Valor rechazado por el tipo de la columna (errores del modo estricto de MySQL).
#[derive(Debug, Clone, PartialEq)]
pub enum TypeError {
    /// `ER_WARN_DATA_OUT_OF_RANGE` (1264).
    OutOfRange,
    /// `ER_DATA_TOO_LONG` (1406).
    TooLong,
    /// `ER_TRUNCATED_WRONG_VALUE_FOR_FIELD` (1366): tipo de valor incompatible.
    WrongValue,
    /// Cadena que no es UTF-8 válido en una columna de texto.
    InvalidUtf8,
}

impl fmt::Display for TypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TypeError::OutOfRange => "valor fuera de rango",
            TypeError::TooLong => "valor demasiado largo para la columna",
            TypeError::WrongValue => "valor incorrecto para la columna",
            TypeError::InvalidUtf8 => "cadena UTF-8 no válida",
        })
    }
}

impl std::error::Error for TypeError {}

impl ColumnType {
    /// Bytes que ocupa en la parte fija de la fila, o `None` si es de longitud variable.
    pub fn fixed_width(self) -> Option<usize> {
        use ColumnType::*;
        match self {
            TinyInt { .. } => Some(1),
            SmallInt { .. } => Some(2),
            MediumInt { .. } => Some(3),
            Int { .. } | Float => Some(4),
            BigInt { .. } | Double => Some(8),
            Binary { len } => Some(len as usize),
            Decimal { precision, .. } => Some(crate::Decimal::width(precision)),
            Date => Some(4),
            DateTime { .. } => Some(9),
            Timestamp { .. } | Time { .. } => Some(8),
            Year => Some(1),
            Char { .. } | VarChar { .. } | VarBinary { .. } | Text { .. } | Blob => None,
        }
    }

    /// Collation de un tipo de texto.
    pub fn collation(self) -> Option<Collation> {
        use ColumnType::*;
        match self {
            Char { collation, .. } | VarChar { collation, .. } | Text { collation } => {
                Some(collation)
            }
            _ => None,
        }
    }

    /// `true` si el tipo es válido (precisión, escala y fracciones de segundo).
    pub fn is_valid(self) -> bool {
        use ColumnType::*;
        match self {
            Decimal { precision, scale } => {
                (1..=decimal::MAX_PRECISION).contains(&precision)
                    && scale <= decimal::MAX_SCALE
                    && scale <= precision
            }
            DateTime { fsp } | Timestamp { fsp } | Time { fsp } => fsp <= 6,
            _ => true,
        }
    }

    /// Rango `(min, max)` de un tipo entero, con el signo según el tipo.
    fn int_range(self) -> Option<(i128, i128, bool)> {
        use ColumnType::*;
        let (bits, unsigned) = match self {
            TinyInt { unsigned } => (8, unsigned),
            SmallInt { unsigned } => (16, unsigned),
            MediumInt { unsigned } => (24, unsigned),
            Int { unsigned } => (32, unsigned),
            BigInt { unsigned } => (64, unsigned),
            _ => return None,
        };
        Some(if unsigned {
            (0, (1i128 << bits) - 1, true)
        } else {
            (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1, false)
        })
    }

    /// `true` si es un tipo entero sin signo.
    pub fn is_unsigned(self) -> bool {
        self.int_range().is_some_and(|(_, _, u)| u)
    }

    /// Valor por defecto implícito de MySQL para una columna `NOT NULL` sin `DEFAULT`.
    pub fn implicit_default(self) -> Value {
        use ColumnType::*;
        match self {
            Float | Double => Value::Double(0.0),
            Binary { len } => Value::Bytes(vec![0; len as usize]),
            Char { .. } | VarChar { .. } | VarBinary { .. } | Text { .. } | Blob => {
                Value::Bytes(Vec::new())
            }
            Decimal { scale, .. } => Value::Decimal(crate::Decimal::zero(scale)),
            Date => Value::Date(crate::Date::ZERO),
            DateTime { .. } => Value::DateTime(crate::DateTime {
                date: crate::Date::ZERO,
                micros: 0,
            }),
            Timestamp { .. } => Value::Timestamp(0),
            Time { .. } => Value::Time(0),
            Year => Value::Int(0),
            t if t.is_unsigned() => Value::UInt(0),
            _ => Value::Int(0),
        }
    }

    /// Comprueba `v` contra el tipo y lo normaliza a su forma guardada: enteros como
    /// `Int` o `UInt` según el signo del tipo, `FLOAT` redondeado a precisión simple,
    /// `CHAR` sin espacios finales y `BINARY` relleno con ceros.
    pub fn coerce(self, v: &Value) -> Result<Value, TypeError> {
        use ColumnType::*;
        if *v == Value::Null {
            return Ok(Value::Null);
        }
        if let Some((min, max, unsigned)) = self.int_range() {
            let n: i128 = match v {
                Value::Int(n) => *n as i128,
                Value::UInt(n) => *n as i128,
                _ => return Err(TypeError::WrongValue),
            };
            if n < min || n > max {
                return Err(TypeError::OutOfRange);
            }
            return Ok(if unsigned {
                Value::UInt(n as u64)
            } else {
                Value::Int(n as i64)
            });
        }
        match self {
            Decimal { precision, scale } => {
                let d = match v {
                    Value::Decimal(d) => d.clone(),
                    Value::Int(n) => crate::Decimal::from_i128(i128::from(*n)),
                    Value::UInt(n) => crate::Decimal::from_i128(i128::from(*n)),
                    Value::Double(x) => {
                        crate::Decimal::from_f64(*x).ok_or(TypeError::OutOfRange)?
                    }
                    Value::Bytes(b) => std::str::from_utf8(b)
                        .ok()
                        .and_then(crate::Decimal::parse)
                        .ok_or(TypeError::WrongValue)?,
                    _ => return Err(TypeError::WrongValue),
                };
                let d = d.rescale(scale);
                if d.int_digits() > usize::from(precision - scale) {
                    return Err(TypeError::OutOfRange);
                }
                Ok(Value::Decimal(d))
            }
            Date => {
                let d = match v {
                    Value::Date(d) if *d != crate::Date::ZERO => *d,
                    Value::DateTime(dt) if dt.date != crate::Date::ZERO => dt.date,
                    Value::Bytes(b) => {
                        let s = text(b)?;
                        temporal::parse_date(s)
                            .or_else(|| temporal::parse_datetime(s, 6).map(|dt| dt.date))
                            .ok_or(TypeError::WrongValue)?
                    }
                    Value::Int(_) | Value::UInt(_) => {
                        temporal::parse_date(&int_text(v)).ok_or(TypeError::WrongValue)?
                    }
                    _ => return Err(TypeError::WrongValue),
                };
                Ok(Value::Date(d))
            }
            DateTime { fsp } | Timestamp { fsp } => {
                let dt = match v {
                    Value::DateTime(dt) if dt.date != crate::Date::ZERO => {
                        let us = temporal::round_micros(dt.micros, fsp) as i64;
                        crate::DateTime::from_epoch_micros(
                            dt.date.days() * temporal::DAY_MICROS as i64 + us,
                        )
                        .ok_or(TypeError::OutOfRange)?
                    }
                    Value::Date(d) if *d != crate::Date::ZERO => crate::DateTime {
                        date: *d,
                        micros: 0,
                    },
                    Value::Timestamp(n) if matches!(self, Timestamp { .. }) => {
                        let n = round_signed(*n, fsp);
                        return if (temporal::TIMESTAMP_MIN..=temporal::TIMESTAMP_MAX).contains(&n) {
                            Ok(Value::Timestamp(n))
                        } else {
                            Err(TypeError::WrongValue)
                        };
                    }
                    Value::Bytes(b) => {
                        temporal::parse_datetime(text(b)?, fsp).ok_or(TypeError::WrongValue)?
                    }
                    Value::Int(_) | Value::UInt(_) => {
                        let s = int_text(v);
                        temporal::parse_datetime(&s, fsp).ok_or(TypeError::WrongValue)?
                    }
                    _ => return Err(TypeError::WrongValue),
                };
                if matches!(self, Timestamp { .. }) {
                    let n = dt.epoch_micros();
                    if !(temporal::TIMESTAMP_MIN..=temporal::TIMESTAMP_MAX).contains(&n) {
                        return Err(TypeError::WrongValue);
                    }
                    return Ok(Value::Timestamp(n));
                }
                Ok(Value::DateTime(dt))
            }
            Time { fsp } => {
                let n = match v {
                    Value::Time(n) => round_signed(*n, fsp),
                    Value::Bytes(b) => {
                        temporal::parse_time(text(b)?, fsp).ok_or(TypeError::WrongValue)?
                    }
                    Value::Int(_) | Value::UInt(_) => {
                        temporal::parse_time(&int_text(v), fsp).ok_or(TypeError::WrongValue)?
                    }
                    _ => return Err(TypeError::WrongValue),
                };
                if n.abs() > temporal::TIME_MAX {
                    return Err(TypeError::OutOfRange);
                }
                Ok(Value::Time(n))
            }
            Year => {
                let (n, ()) = match v {
                    Value::Int(n) => (i128::from(*n), ()),
                    Value::UInt(n) => (i128::from(*n), ()),
                    Value::Bytes(b) => {
                        let s = text(b)?.trim();
                        if s.is_empty() || s.len() > 4 || !s.bytes().all(|c| c.is_ascii_digit()) {
                            return Err(TypeError::WrongValue);
                        }
                        // '0' y '00' son 2000; '0000' es el año cero.
                        let n: i128 = s.parse().map_err(|_| TypeError::WrongValue)?;
                        (if n == 0 && s.len() < 4 { 2000 } else { n }, ())
                    }
                    _ => return Err(TypeError::WrongValue),
                };
                let y = match n {
                    0 => 0,
                    1..=69 => 2000 + n,
                    70..=99 => 1900 + n,
                    1901..=2155 => n,
                    _ => return Err(TypeError::OutOfRange),
                };
                Ok(Value::Int(y as i64))
            }
            Float | Double => {
                let x = match v {
                    Value::Double(x) => *x,
                    Value::Int(n) => *n as f64,
                    Value::UInt(n) => *n as f64,
                    Value::Decimal(d) => {
                        d.to_string().parse().map_err(|_| TypeError::WrongValue)?
                    }
                    _ => return Err(TypeError::WrongValue),
                };
                if !x.is_finite() {
                    return Err(TypeError::OutOfRange);
                }
                let x = if self == Float {
                    let f = x as f32;
                    if !f.is_finite() {
                        return Err(TypeError::OutOfRange);
                    }
                    f as f64
                } else {
                    x
                };
                // -0.0 y 0.0 son el mismo valor en SQL.
                Ok(Value::Double(if x == 0.0 { 0.0 } else { x }))
            }
            Char { len, .. } | VarChar { len, .. } => {
                let Value::Bytes(b) = v else {
                    return Err(TypeError::WrongValue);
                };
                let s = std::str::from_utf8(b).map_err(|_| TypeError::InvalidUtf8)?;
                let s = if matches!(self, Char { .. }) {
                    s.trim_end_matches(' ')
                } else {
                    s
                };
                if s.chars().count() > len as usize {
                    return Err(TypeError::TooLong);
                }
                Ok(Value::Bytes(s.as_bytes().to_vec()))
            }
            Text { .. } => {
                let Value::Bytes(b) = v else {
                    return Err(TypeError::WrongValue);
                };
                std::str::from_utf8(b).map_err(|_| TypeError::InvalidUtf8)?;
                if b.len() > u16::MAX as usize {
                    return Err(TypeError::TooLong);
                }
                Ok(v.clone())
            }
            Binary { len } => {
                let Value::Bytes(b) = v else {
                    return Err(TypeError::WrongValue);
                };
                if b.len() > len as usize {
                    return Err(TypeError::TooLong);
                }
                let mut b = b.clone();
                b.resize(len as usize, 0);
                Ok(Value::Bytes(b))
            }
            VarBinary { .. } | Blob => {
                let Value::Bytes(b) = v else {
                    return Err(TypeError::WrongValue);
                };
                let max = match self {
                    VarBinary { len } => len as usize,
                    _ => u16::MAX as usize,
                };
                if b.len() > max {
                    return Err(TypeError::TooLong);
                }
                Ok(v.clone())
            }
            _ => unreachable!("los enteros se tratan arriba"),
        }
    }
}

fn text(b: &[u8]) -> Result<&str, TypeError> {
    std::str::from_utf8(b).map_err(|_| TypeError::WrongValue)
}

/// Un entero como sus dígitos (para fechas escritas como `20240131`).
fn int_text(v: &Value) -> String {
    match v {
        Value::Int(n) => n.to_string(),
        Value::UInt(n) => n.to_string(),
        _ => String::new(),
    }
}

/// Redondea microsegundos con signo a `fsp` decimales (la magnitud, la mitad hacia
/// fuera del cero).
fn round_signed(n: i64, fsp: u8) -> i64 {
    let m = temporal::round_micros(n.unsigned_abs(), fsp) as i64;
    if n < 0 { -m } else { m }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ColumnType::*;

    #[test]
    fn strict_mode_checks() {
        let ti = TinyInt { unsigned: false };
        assert_eq!(ti.coerce(&Value::Int(-128)), Ok(Value::Int(-128)));
        assert_eq!(ti.coerce(&Value::Int(128)), Err(TypeError::OutOfRange));
        let tu = TinyInt { unsigned: true };
        assert_eq!(tu.coerce(&Value::Int(255)), Ok(Value::UInt(255)));
        assert_eq!(tu.coerce(&Value::Int(-1)), Err(TypeError::OutOfRange));
        let bu = BigInt { unsigned: true };
        assert_eq!(bu.coerce(&Value::UInt(u64::MAX)), Ok(Value::UInt(u64::MAX)));
        assert_eq!(
            BigInt { unsigned: false }.coerce(&Value::UInt(u64::MAX)),
            Err(TypeError::OutOfRange)
        );
        let c = Char {
            len: 3,
            collation: Collation::Utf8mb4Bin,
        };
        assert_eq!(
            c.coerce(&Value::Bytes("ñaz   ".into())),
            Ok(Value::Bytes("ñaz".into()))
        );
        assert_eq!(
            c.coerce(&Value::Bytes("abcd".into())),
            Err(TypeError::TooLong)
        );
        assert_eq!(
            c.coerce(&Value::Bytes(vec![0xff])),
            Err(TypeError::InvalidUtf8)
        );
        assert_eq!(
            Binary { len: 3 }.coerce(&Value::Bytes(b"a".to_vec())),
            Ok(Value::Bytes(b"a\0\0".to_vec()))
        );
        assert_eq!(Double.coerce(&Value::Double(-0.0)), Ok(Value::Double(0.0)));
        assert_eq!(
            Float.coerce(&Value::Double(1e300)),
            Err(TypeError::OutOfRange)
        );
        assert_eq!(
            Int { unsigned: false }.coerce(&Value::Null),
            Ok(Value::Null)
        );
    }

    #[test]
    fn decimal_and_temporal_checks() {
        let dec = ColumnType::Decimal {
            precision: 5,
            scale: 2,
        };
        let v = |s: &str| Value::Bytes(s.as_bytes().to_vec());
        let shown = |r: Result<Value, TypeError>| match r {
            Ok(Value::Decimal(d)) => d.to_string(),
            r => format!("{r:?}"),
        };
        assert_eq!(shown(dec.coerce(&v("123.456"))), "123.46");
        assert_eq!(shown(dec.coerce(&Value::Int(-999))), "-999.00");
        assert_eq!(dec.coerce(&v("1000")), Err(TypeError::OutOfRange));
        assert_eq!(dec.coerce(&v("999.995")), Err(TypeError::OutOfRange));
        assert_eq!(dec.coerce(&v("12a")), Err(TypeError::WrongValue));
        assert!(
            !ColumnType::Decimal {
                precision: 66,
                scale: 0
            }
            .is_valid()
        );
        assert!(
            !ColumnType::Decimal {
                precision: 5,
                scale: 6
            }
            .is_valid()
        );

        let date = ColumnType::Date;
        assert_eq!(
            date.coerce(&v("2024-02-29 10:00:00")),
            Ok(Value::Date(crate::Date::new(2024, 2, 29).unwrap()))
        );
        assert_eq!(date.coerce(&v("0000-00-00")), Err(TypeError::WrongValue));
        assert_eq!(
            date.coerce(&Value::Int(20240131)),
            date.coerce(&v("2024-01-31"))
        );
        let ts = Timestamp { fsp: 0 };
        assert_eq!(
            ts.coerce(&v("1970-01-01 00:00:01")),
            Ok(Value::Timestamp(1_000_000))
        );
        assert_eq!(
            ts.coerce(&v("1970-01-01 00:00:00")),
            Err(TypeError::WrongValue)
        );
        assert_eq!(
            ts.coerce(&v("2038-01-19 03:14:08")),
            Err(TypeError::WrongValue)
        );
        assert_eq!(
            Time { fsp: 0 }.coerce(&v("839:00:00")),
            Err(TypeError::OutOfRange)
        );
        assert_eq!(Year.coerce(&Value::Int(69)), Ok(Value::Int(2069)));
        assert_eq!(Year.coerce(&Value::Int(70)), Ok(Value::Int(1970)));
        assert_eq!(Year.coerce(&v("0")), Ok(Value::Int(2000)));
        assert_eq!(Year.coerce(&v("0000")), Ok(Value::Int(0)));
        assert_eq!(Year.coerce(&Value::Int(1900)), Err(TypeError::OutOfRange));
        assert!(Collation::Utf8mb4AiCi.equal("Árbol".as_bytes(), b"arbol"));
    }
}
