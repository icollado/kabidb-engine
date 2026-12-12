//! `DECIMAL(p, s)`: números decimales exactos de hasta 65 dígitos y 30 decimales, como
//! en MySQL.
//!
//! Un valor guarda sus dígitos (el número sin coma) y cuántos de ellos son decimales.
//! Al guardarlo en una columna se redondea a su escala, con la mitad hacia fuera del
//! cero (como MySQL), y se comprueba que la parte entera cabe en `p - s` dígitos.
//!
//! En claves y filas ocupa un byte de signo y `p` dígitos en BCD de ancho fijo (los
//! negativos, con el complemento a nueve de cada dígito), así que los bytes ordenan
//! igual que los números y no hace falta otro formato para la fila.

use std::fmt;

/// Precisión máxima de `DECIMAL`.
pub const MAX_PRECISION: u8 = 65;
/// Escala máxima de `DECIMAL`.
pub const MAX_SCALE: u8 = 30;

const NEGATIVE: u8 = 0x01;
const POSITIVE: u8 = 0x02;

/// Número decimal exacto: `digits × 10^-scale`, con signo.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Decimal {
    negative: bool,
    /// Dígitos del número sin coma, el más significativo primero, sin ceros a la
    /// izquierda de la parte entera (pero con al menos `scale` dígitos).
    digits: Vec<u8>,
    scale: u8,
}

impl Decimal {
    /// Cero con `scale` decimales.
    pub fn zero(scale: u8) -> Self {
        Self::new(false, vec![0; usize::from(scale)], scale)
    }

    fn new(negative: bool, mut digits: Vec<u8>, scale: u8) -> Self {
        let keep = usize::from(scale);
        let lead = digits
            .iter()
            .take(digits.len().saturating_sub(keep))
            .take_while(|&&d| d == 0)
            .count();
        digits.drain(..lead);
        while digits.len() < keep {
            digits.insert(0, 0);
        }
        let zero = digits.iter().all(|&d| d == 0);
        Self {
            negative: negative && !zero,
            digits,
            scale,
        }
    }

    /// Entero exacto.
    pub fn from_i128(n: i128) -> Self {
        let digits = n
            .unsigned_abs()
            .to_string()
            .bytes()
            .map(|b| b - b'0')
            .collect();
        Self::new(n < 0, digits, 0)
    }

    /// Lee `[+-]dígitos[.dígitos][e[+-]exponente]`, con espacios alrededor.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (negative, rest) = match s.as_bytes().first()? {
            b'-' => (true, &s[1..]),
            b'+' => (false, &s[1..]),
            _ => (false, s),
        };
        let (mantissa, exp) = match rest.find(['e', 'E']) {
            Some(i) => (&rest[..i], rest[i + 1..].parse::<i32>().ok()?),
            None => (rest, 0),
        };
        let (int, frac) = match mantissa.split_once('.') {
            Some((i, f)) => (i, f),
            None => (mantissa, ""),
        };
        if int.is_empty() && frac.is_empty() {
            return None;
        }
        if !int.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut digits: Vec<u8> = int.bytes().chain(frac.bytes()).map(|b| b - b'0').collect();
        // Desplaza la coma según el exponente.
        let mut scale = frac.len() as i64 - i64::from(exp);
        if scale < 0 {
            if digits.len() as i64 - scale > 200 {
                return None;
            }
            digits.extend(std::iter::repeat_n(0, (-scale) as usize));
            scale = 0;
        }
        if scale > 200 || digits.len() > 400 {
            return None;
        }
        Some(Self::new(negative, digits, scale as u8).trim_scale())
    }

    /// Quita los decimales a cero sobrantes (para no desbordar la escala al leer).
    fn trim_scale(self) -> Self {
        let mut d = self;
        while d.scale > MAX_SCALE && d.digits.last() == Some(&0) {
            d.digits.pop();
            d.scale -= 1;
        }
        d
    }

    /// Valor de un `DOUBLE`, por su representación decimal más corta.
    pub fn from_f64(x: f64) -> Option<Self> {
        if !x.is_finite() {
            return None;
        }
        Self::parse(&format!("{x}"))
    }

    /// `true` si es negativo (el cero nunca lo es).
    pub fn is_negative(&self) -> bool {
        self.negative
    }

    /// Número de decimales.
    pub fn scale(&self) -> u8 {
        self.scale
    }

    /// Dígitos de la parte entera (0 para valores menores que 1).
    pub fn int_digits(&self) -> usize {
        let n = self.digits.len() - usize::from(self.scale);
        if n == 1 && self.digits[0] == 0 { 0 } else { n }
    }

    /// El mismo valor con `scale` decimales, redondeando la mitad hacia fuera del cero.
    pub fn rescale(&self, scale: u8) -> Self {
        let mut digits = self.digits.clone();
        if scale >= self.scale {
            digits.extend(std::iter::repeat_n(0, usize::from(scale - self.scale)));
            return Self::new(self.negative, digits, scale);
        }
        let drop = usize::from(self.scale - scale);
        let keep = digits.len() - drop;
        let round_up = digits[keep] >= 5;
        digits.truncate(keep);
        if round_up {
            let mut i = digits.len();
            loop {
                if i == 0 {
                    digits.insert(0, 1);
                    break;
                }
                i -= 1;
                if digits[i] == 9 {
                    digits[i] = 0;
                } else {
                    digits[i] += 1;
                    break;
                }
            }
        }
        Self::new(self.negative, digits, scale)
    }

    /// Bytes que ocupa con precisión `p`.
    pub fn width(p: u8) -> usize {
        1 + usize::from(p).div_ceil(2)
    }

    /// Añade la forma de ancho fijo con precisión `p` (escala y parte entera ya
    /// comprobadas).
    pub fn encode_fixed(&self, p: u8, out: &mut Vec<u8>) {
        let p = usize::from(p);
        let total = p + p % 2;
        assert!(self.digits.len() <= p, "decimal sin normalizar");
        let mut d = vec![0u8; total - self.digits.len()];
        d.extend_from_slice(&self.digits);
        out.push(if self.negative { NEGATIVE } else { POSITIVE });
        for pair in d.chunks(2) {
            let (a, b) = if self.negative {
                (9 - pair[0], 9 - pair[1])
            } else {
                (pair[0], pair[1])
            };
            out.push(a << 4 | b);
        }
    }

    /// Lee la forma de ancho fijo con precisión `p` y escala `s`.
    pub fn decode_fixed(b: &[u8], p: u8, s: u8) -> Option<Self> {
        if b.len() != Self::width(p) {
            return None;
        }
        let negative = match b[0] {
            NEGATIVE => true,
            POSITIVE => false,
            _ => return None,
        };
        let mut digits = Vec::with_capacity(b.len() * 2);
        for &byte in &b[1..] {
            for nibble in [byte >> 4, byte & 0x0F] {
                let d = if negative {
                    9u8.checked_sub(nibble)?
                } else {
                    nibble
                };
                if d > 9 {
                    return None;
                }
                digits.push(d);
            }
        }
        Some(Self::new(negative, digits, s))
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negative {
            f.write_str("-")?;
        }
        let split = self.digits.len() - usize::from(self.scale);
        let int = &self.digits[..split];
        if int.is_empty() {
            f.write_str("0")?;
        }
        for d in int {
            write!(f, "{d}")?;
        }
        if self.scale > 0 {
            f.write_str(".")?;
            for d in &self.digits[split..] {
                write!(f, "{d}")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Decimal {
        Decimal::parse(s).unwrap()
    }

    #[test]
    fn parse_round_and_print() {
        assert_eq!(d("12.345").rescale(2).to_string(), "12.35");
        assert_eq!(d("-12.345").rescale(2).to_string(), "-12.35");
        assert_eq!(d("0.5").rescale(0).to_string(), "1");
        assert_eq!(d("9.995").rescale(2).to_string(), "10.00");
        assert_eq!(d("-0.001").rescale(2).to_string(), "0.00");
        assert_eq!(d("1.5e3").to_string(), "1500");
        assert_eq!(d("  .25 ").rescale(3).to_string(), "0.250");
        assert_eq!(d("007").int_digits(), 1);
        assert_eq!(d("0.07").int_digits(), 0);
        assert!(Decimal::parse("1.2.3").is_none());
        assert!(Decimal::parse("abc").is_none());
        assert!(Decimal::parse("-").is_none());
        assert_eq!(Decimal::from_i128(-42).to_string(), "-42");
        assert_eq!(Decimal::from_f64(0.1).unwrap().to_string(), "0.1");
    }

    #[test]
    fn fixed_form_orders_like_numbers() {
        let values = [
            "-999.99", "-10.5", "-10.49", "-1", "-0.01", "0", "0.01", "1", "10.49", "10.5",
            "999.99",
        ];
        let mut prev: Option<Vec<u8>> = None;
        for v in values {
            let x = d(v).rescale(2);
            let mut b = Vec::new();
            x.encode_fixed(5, &mut b);
            assert_eq!(b.len(), Decimal::width(5));
            assert_eq!(Decimal::decode_fixed(&b, 5, 2), Some(x));
            if let Some(p) = &prev {
                assert!(p < &b, "{v}");
            }
            prev = Some(b);
        }
    }
}
