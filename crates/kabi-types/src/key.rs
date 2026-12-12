//! Claves en bytes con el mismo orden que SQL.
//!
//! El B+tree compara claves con `memcmp`, así que cada valor se codifica de forma que el
//! orden de los bytes sea el orden SQL (la idea de las claves *memcomparable* de MyRocks
//! y de la clave de orden de `NLSSORT` en Oracle). Cada componente es libre de prefijos
//! (longitud fija o terminado), así que una clave compuesta es la concatenación de sus
//! componentes y ordena como la tupla.
//!
//! - Marca: `0x00` para `NULL`, `0x01` para el resto: `NULL` es el menor valor, como en
//!   MySQL.
//! - Enteros con signo: 8 bytes big-endian con el bit de signo invertido. Sin signo:
//!   8 bytes big-endian.
//! - Coma flotante: los bits IEEE 754 con el signo invertido si es positivo, o todos
//!   invertidos si es negativo.
//! - Bytes: cada `0x00` se escribe `0x00 0xFF` y el final es `0x00 0x01`. Las collations
//!   binarias ordenan por bytes, así que basta.
//! - Orden descendente: el componente entero con los bits invertidos (los `NULL` quedan
//!   al final, como en un `ORDER BY ... DESC` de MySQL).

use crate::{ColumnType, Value};

const NULL: u8 = 0x00;
const NOT_NULL: u8 = 0x01;
const ESCAPE: u8 = 0x00;
const ESCAPED_ZERO: u8 = 0xFF;
const TERMINATOR: u8 = 0x01;

/// Añade a `out` la codificación de `v`, ya normalizado por [`ColumnType::coerce`].
pub fn encode(out: &mut Vec<u8>, ty: ColumnType, v: &Value, desc: bool) {
    let start = out.len();
    match v {
        Value::Null => out.push(NULL),
        Value::Int(n) => {
            out.push(NOT_NULL);
            out.extend_from_slice(&((*n as u64) ^ (1 << 63)).to_be_bytes());
        }
        Value::UInt(n) => {
            debug_assert!(ty.is_unsigned());
            out.push(NOT_NULL);
            out.extend_from_slice(&n.to_be_bytes());
        }
        Value::Double(x) => {
            out.push(NOT_NULL);
            let bits = x.to_bits();
            let bits = if bits >> 63 == 0 {
                bits ^ (1 << 63)
            } else {
                !bits
            };
            out.extend_from_slice(&bits.to_be_bytes());
        }
        Value::Bytes(b) => {
            out.push(NOT_NULL);
            for &byte in b {
                out.push(byte);
                if byte == ESCAPE {
                    out.push(ESCAPED_ZERO);
                }
            }
            out.push(ESCAPE);
            out.push(TERMINATOR);
        }
    }
    if desc {
        for b in &mut out[start..] {
            *b = !*b;
        }
    }
}

/// La menor clave mayor que todas las que empiezan por `prefix`, o `None` si no la hay
/// (el prefijo es todo `0xFF`). Sirve de límite superior exclusivo de un recorrido.
pub fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last != 0xFF {
            end.push(last + 1);
            return Some(end);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Collation;
    use std::cmp::Ordering;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// Orden SQL de dos valores ya normalizados del mismo tipo.
    fn sql_cmp(a: &Value, b: &Value) -> Ordering {
        match (a, b) {
            (Value::Null, Value::Null) => Ordering::Equal,
            (Value::Null, _) => Ordering::Less,
            (_, Value::Null) => Ordering::Greater,
            (Value::Int(x), Value::Int(y)) => x.cmp(y),
            (Value::UInt(x), Value::UInt(y)) => x.cmp(y),
            (Value::Double(x), Value::Double(y)) => x.partial_cmp(y).unwrap(),
            (Value::Bytes(x), Value::Bytes(y)) => x.cmp(y),
            _ => panic!("tipos distintos"),
        }
    }

    fn random_value(rng: &mut Rng, ty: ColumnType) -> Value {
        if rng.below(8) == 0 {
            return Value::Null;
        }
        let raw = match ty {
            ColumnType::BigInt { unsigned: true } => Value::UInt(match rng.below(3) {
                0 => rng.below(4),
                1 => u64::MAX - rng.below(4),
                _ => rng.next(),
            }),
            ColumnType::BigInt { unsigned: false } => Value::Int(match rng.below(3) {
                0 => rng.below(7) as i64 - 3,
                1 => i64::MIN + rng.below(3) as i64,
                _ => rng.next() as i64,
            }),
            ColumnType::Double => Value::Double(match rng.below(4) {
                0 => 0.0,
                1 => -0.0,
                2 => (rng.below(2001) as f64 - 1000.0) / 7.0,
                _ => f64::from_bits(rng.next() >> 2) * if rng.below(2) == 0 { 1.0 } else { -1.0 },
            }),
            _ => {
                let len = rng.below(6) as usize;
                // Muchos ceros y 0xFF para probar el escape.
                let alphabet = [0x00, 0x01, 0x02, 0xFE, 0xFF, b'a'];
                Value::Bytes(
                    (0..len)
                        .map(|_| alphabet[rng.below(alphabet.len() as u64) as usize])
                        .collect(),
                )
            }
        };
        ty.coerce(&raw).unwrap()
    }

    #[test]
    fn byte_order_matches_sql_order() {
        let types = [
            ColumnType::BigInt { unsigned: false },
            ColumnType::BigInt { unsigned: true },
            ColumnType::Double,
            ColumnType::VarBinary { len: 10 },
        ];
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for _ in 0..20_000 {
            // Clave compuesta de 1 a 3 componentes, cada uno ascendente o descendente.
            let n = 1 + rng.below(3) as usize;
            let cols: Vec<(ColumnType, bool)> = (0..n)
                .map(|_| (types[rng.below(4) as usize], rng.below(2) == 0))
                .collect();
            let a: Vec<Value> = cols
                .iter()
                .map(|&(t, _)| random_value(&mut rng, t))
                .collect();
            let b: Vec<Value> = cols
                .iter()
                .map(|&(t, _)| random_value(&mut rng, t))
                .collect();
            let expected = cols
                .iter()
                .zip(a.iter().zip(&b))
                .map(|(&(_, desc), (x, y))| {
                    let o = sql_cmp(x, y);
                    if desc { o.reverse() } else { o }
                })
                .find(|o| o.is_ne())
                .unwrap_or(Ordering::Equal);
            let enc = |vals: &[Value]| {
                let mut out = Vec::new();
                for (&(t, desc), v) in cols.iter().zip(vals) {
                    encode(&mut out, t, v, desc);
                }
                out
            };
            assert_eq!(enc(&a).cmp(&enc(&b)), expected, "{cols:?} {a:?} {b:?}");
        }
    }

    #[test]
    fn text_uses_byte_order() {
        let t = ColumnType::VarChar {
            len: 10,
            collation: Collation::Utf8mb4Bin,
        };
        let enc = |s: &str| {
            let mut out = Vec::new();
            encode(&mut out, t, &Value::Bytes(s.into()), false);
            out
        };
        assert!(enc("a") < enc("ab"));
        assert!(enc("ab") < enc("b"));
        assert!(enc("z") < enc("ñ"));
    }

    #[test]
    fn prefix_end_bounds_every_extension() {
        assert_eq!(prefix_end(&[1, 2]), Some(vec![1, 3]));
        assert_eq!(prefix_end(&[1, 0xFF]), Some(vec![2]));
        assert_eq!(prefix_end(&[0xFF, 0xFF]), None);
        let p = [5u8, 0xFF];
        let end = prefix_end(&p).unwrap();
        for ext in [vec![], vec![0], vec![0xFF, 0xFF, 0xFF]] {
            let mut k = p.to_vec();
            k.extend(ext);
            assert!(k.as_slice() >= &p[..] && k < end);
        }
    }
}
