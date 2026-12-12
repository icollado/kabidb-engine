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
//! Ver la tabla "Catálogo y formato de filas: qué se toma de cada motor" del documento
//! de diseño. Pendiente: `DECIMAL`, tipos de fecha y hora, y collations no binarias.

pub mod key;
pub mod row;

use std::fmt;

/// Collation de una columna de texto. Solo las de orden binario por ahora: en ellas el
/// orden de los bytes UTF-8 es el orden de los puntos de código.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collation {
    /// `binary`: bytes sin interpretar.
    Binary,
    /// `utf8mb4_0900_bin`: UTF-8 por punto de código, sin relleno (NO PAD).
    Utf8mb4Bin,
}

impl Collation {
    /// Identificador de la collation en MySQL (`SHOW COLLATION`).
    pub fn id(self) -> u16 {
        match self {
            Collation::Binary => 63,
            Collation::Utf8mb4Bin => 309,
        }
    }

    /// Collation con ese identificador de MySQL.
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            63 => Some(Collation::Binary),
            309 => Some(Collation::Utf8mb4Bin),
            _ => None,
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
            Char { .. } | VarChar { .. } | VarBinary { .. } | Text { .. } | Blob => None,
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
            Float | Double => {
                let x = match v {
                    Value::Double(x) => *x,
                    Value::Int(n) => *n as f64,
                    Value::UInt(n) => *n as f64,
                    Value::Bytes(_) | Value::Null => return Err(TypeError::WrongValue),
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
}
