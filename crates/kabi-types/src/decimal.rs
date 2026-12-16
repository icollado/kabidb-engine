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

/// Decimales que `/` añade a los del dividendo (`div_precision_increment` de MySQL).
pub const DIV_PRECISION_INCREMENT: u8 = 4;

/// Compara dos magnitudes sin ceros a la izquierda.
fn cmp_mag(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let a = strip(a);
    let b = strip(b);
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn strip(a: &[u8]) -> &[u8] {
    let lead = a.iter().take_while(|&&d| d == 0).count();
    &a[lead..]
}

/// `a + b` sobre magnitudes del mismo número de decimales.
fn add_mag(a: &[u8], b: &[u8]) -> Vec<u8> {
    let n = a.len().max(b.len()) + 1;
    let mut out = vec![0u8; n];
    let mut carry = 0;
    for i in 0..n {
        let x = if i < a.len() { a[a.len() - 1 - i] } else { 0 };
        let y = if i < b.len() { b[b.len() - 1 - i] } else { 0 };
        let s = x + y + carry;
        out[n - 1 - i] = s % 10;
        carry = s / 10;
    }
    out
}

/// `a - b` sobre magnitudes del mismo número de decimales, con `a >= b`.
fn sub_mag(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = a.to_vec();
    let mut borrow = 0i8;
    for i in 0..out.len() {
        let x = out[out.len() - 1 - i] as i8;
        let y = if i < b.len() {
            b[b.len() - 1 - i] as i8
        } else {
            0
        };
        let mut d = x - y - borrow;
        borrow = if d < 0 {
            d += 10;
            1
        } else {
            0
        };
        let at = out.len() - 1 - i;
        out[at] = d as u8;
    }
    debug_assert_eq!(borrow, 0, "resta con el minuendo menor");
    out
}

fn mul_mag(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut acc = vec![0u32; a.len() + b.len()];
    for (i, &x) in a.iter().enumerate().rev() {
        for (j, &y) in b.iter().enumerate().rev() {
            acc[i + j + 1] += u32::from(x) * u32::from(y);
        }
    }
    for k in (1..acc.len()).rev() {
        let c = acc[k] / 10;
        acc[k] %= 10;
        acc[k - 1] += c;
    }
    acc.into_iter().map(|d| d as u8).collect()
}

impl Decimal {
    /// `true` si es cero.
    pub fn is_zero(&self) -> bool {
        self.digits.iter().all(|&d| d == 0)
    }

    /// Opuesto.
    pub fn neg(&self) -> Self {
        Self::new(!self.negative, self.digits.clone(), self.scale)
    }

    /// Valor absoluto.
    pub fn abs(&self) -> Self {
        Self::new(false, self.digits.clone(), self.scale)
    }

    /// Dígitos con `scale` decimales (`scale` no menor que el propio).
    fn widened(&self, scale: u8) -> Vec<u8> {
        let mut d = self.digits.clone();
        d.extend(std::iter::repeat_n(0, usize::from(scale - self.scale)));
        d
    }

    /// Compara los valores (`1.0` y `1.00` son iguales).
    pub fn cmp_value(&self, o: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (self.negative, o.negative) {
            (false, true) => return Ordering::Greater,
            (true, false) => return Ordering::Less,
            _ => {}
        }
        let s = self.scale.max(o.scale);
        let m = cmp_mag(&self.widened(s), &o.widened(s));
        if self.negative { m.reverse() } else { m }
    }

    /// Lo ajusta a un `DECIMAL` de MySQL: como mucho 65 dígitos, de ellos 30 decimales.
    /// Si sobran dígitos se truncan decimales, como `decimal_add` y `decimal_mul` de
    /// MySQL; solo es `None` si no cabe la parte entera.
    fn checked(self) -> Option<Self> {
        let ints = self.int_digits();
        let max = usize::from(MAX_PRECISION);
        if ints > max {
            return None;
        }
        let scale = self.scale.min(MAX_SCALE).min((max - ints) as u8);
        Some(if scale < self.scale {
            self.truncate(scale)
        } else {
            self
        })
    }

    /// El mismo valor con `scale` decimales si caben en 65 dígitos; si no, con los que
    /// quepan (truncando).
    pub fn fit_scale(&self, scale: u8) -> Self {
        let room = usize::from(MAX_PRECISION).saturating_sub(self.int_digits());
        let s = scale.min(room.min(usize::from(MAX_SCALE)) as u8);
        if s >= self.scale || s == scale {
            // Redondea como un `rescale` normal si la escala pedida cabe.
            self.rescale(s)
        } else {
            self.truncate(s)
        }
    }

    /// `self + o`, o `None` si el resultado no cabe en 65 dígitos.
    pub fn add(&self, o: &Self) -> Option<Self> {
        let s = self.scale.max(o.scale);
        let (a, b) = (self.widened(s), o.widened(s));
        let r = if self.negative == o.negative {
            Self::new(self.negative, add_mag(&a, &b), s)
        } else if cmp_mag(&a, &b) == std::cmp::Ordering::Less {
            Self::new(o.negative, sub_mag(&b, &a), s)
        } else {
            Self::new(self.negative, sub_mag(&a, &b), s)
        };
        r.checked()
    }

    /// `self - o`.
    pub fn sub(&self, o: &Self) -> Option<Self> {
        self.add(&o.neg())
    }

    /// `self × o`, con la suma de las escalas (como mucho 30, truncando).
    pub fn mul(&self, o: &Self) -> Option<Self> {
        let scale = self.scale + o.scale;
        let r = Self::new(
            self.negative != o.negative,
            mul_mag(&self.digits, &o.digits),
            scale,
        );
        r.checked()
    }

    /// `self / o` con `self.scale + extra` decimales (como mucho 30), redondeando la mitad
    /// hacia fuera del cero, como MySQL. `None` si `o` es cero o el resultado no cabe.
    pub fn div(&self, o: &Self, extra: u8) -> Option<Self> {
        if o.is_zero() {
            return None;
        }
        let scale = (self.scale + extra).min(MAX_SCALE);
        // Cociente entero de (|a| × 10^(scale + 1 + o.scale - self.scale)) / |b|, con un
        // dígito de más para redondear.
        let shift = usize::from(scale) + 1 + usize::from(o.scale);
        let mut num = self.digits.clone();
        let have = usize::from(self.scale);
        if shift >= have {
            num.extend(std::iter::repeat_n(0, shift - have));
        } else {
            num.truncate(num.len() - (have - shift));
        }
        let den = strip(&o.digits).to_vec();
        let mut q = Vec::with_capacity(num.len());
        let mut rem: Vec<u8> = Vec::new();
        for d in num {
            rem.push(d);
            let r = strip(&rem).to_vec();
            rem = r;
            let mut digit = 0;
            while cmp_mag(&rem, &den) != std::cmp::Ordering::Less {
                rem = strip(&sub_mag(&rem, &den)).to_vec();
                digit += 1;
            }
            q.push(digit);
        }
        let r = Self::new(self.negative != o.negative, q, scale + 1);
        r.rescale(scale).checked()
    }

    /// El mismo valor con `scale` decimales, truncando (hacia el cero).
    pub fn truncate(&self, scale: u8) -> Self {
        if scale >= self.scale {
            return self.rescale(scale);
        }
        let mut digits = self.digits.clone();
        digits.truncate(digits.len() - usize::from(self.scale - scale));
        Self::new(self.negative, digits, scale)
    }

    /// Entero más cercano por debajo.
    pub fn floor(&self) -> Self {
        let t = self.truncate(0);
        if self.negative && t.cmp_value(self) != std::cmp::Ordering::Equal {
            t.sub(&Self::from_i128(1)).expect("cabe")
        } else {
            t
        }
    }

    /// Entero más cercano por encima.
    pub fn ceil(&self) -> Self {
        let t = self.truncate(0);
        if !self.negative && t.cmp_value(self) != std::cmp::Ordering::Equal {
            t.add(&Self::from_i128(1)).expect("cabe")
        } else {
            t
        }
    }

    /// Valor entero si cabe en `i128` (tras redondear a 0 decimales).
    pub fn to_i128(&self) -> Option<i128> {
        let r = self.rescale(0);
        if r.digits.len() > 38 {
            return None;
        }
        let mut n: i128 = 0;
        for &d in &r.digits {
            n = n * 10 + i128::from(d);
        }
        Some(if r.negative { -n } else { n })
    }

    /// Aproximación en coma flotante.
    pub fn to_f64(&self) -> f64 {
        self.to_string().parse().unwrap_or(0.0)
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
    use std::cmp::Ordering;

    fn d(s: &str) -> Decimal {
        Decimal::parse(s).unwrap()
    }

    #[test]
    fn arithmetic_matches_scaled_integers() {
        // Referencia exacta: enteros escalados de 128 bits.
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..20_000 {
            let (sa, sb) = ((next() % 6) as u32, (next() % 6) as u32);
            let a = (next() % 2_000_000) as i128 - 1_000_000;
            let b = (next() % 2_000_000) as i128 - 1_000_000;
            let da = d(&format!("{}e-{sa}", a));
            let db = d(&format!("{}e-{sb}", b));
            let s = sa.max(sb);
            let (aa, bb) = (a * 10i128.pow(s - sa), b * 10i128.pow(s - sb));
            let want = |n: i128, scale: u32| d(&format!("{n}e-{scale}"));
            assert_eq!(
                da.add(&db).unwrap().cmp_value(&want(aa + bb, s)),
                Ordering::Equal
            );
            assert_eq!(
                da.sub(&db).unwrap().cmp_value(&want(aa - bb, s)),
                Ordering::Equal
            );
            assert_eq!(
                da.mul(&db).unwrap().cmp_value(&want(a * b, sa + sb)),
                Ordering::Equal
            );
            assert_eq!(da.cmp_value(&db), aa.cmp(&bb));
            if b != 0 {
                // a / b con sa + 4 decimales, la mitad hacia fuera del cero.
                let scale = sa + 4;
                let num = a * 10i128.pow(scale + sb) * 10;
                let den = b * 10i128.pow(sa);
                let q = num / den;
                let r = if q.abs() % 10 >= 5 {
                    q / 10 + q.signum()
                } else {
                    q / 10
                };
                let got = da.div(&db, 4).unwrap();
                assert_eq!(got.scale(), scale as u8);
                assert_eq!(
                    got.cmp_value(&want(r, scale)),
                    Ordering::Equal,
                    "{da} / {db}"
                );
            }
        }
    }

    #[test]
    fn mysql_limits_and_rounding() {
        assert_eq!(d("1").div(&d("3"), 4).unwrap().to_string(), "0.3333");
        assert_eq!(d("2").div(&d("3"), 4).unwrap().to_string(), "0.6667");
        assert_eq!(d("-2").div(&d("3"), 4).unwrap().to_string(), "-0.6667");
        assert_eq!(d("1.00").div(&d("8"), 4).unwrap().to_string(), "0.125000");
        assert!(d("1").div(&d("0"), 4).is_none());
        let big = d(&"9".repeat(65));
        assert!(big.add(&d("1")).is_none(), "66 dígitos no caben");
        assert!(big.mul(&d("10")).is_none());
        // Si solo sobran decimales, se truncan.
        let wide = d(&format!("{}.{}", "1".repeat(36), "5".repeat(2)));
        let frac = d(&format!("1.{}", "1".repeat(30)));
        let sum = wide.add(&frac).unwrap();
        assert_eq!((sum.int_digits(), sum.scale()), (36, 29));
        assert_eq!(sum.fit_scale(30).scale(), 29);
        assert_eq!(d("1.25").fit_scale(1).to_string(), "1.3");
        assert_eq!(d("0.1").mul(&d("0.2")).unwrap().to_string(), "0.02");
        assert_eq!(d("-1.5").floor().to_string(), "-2");
        assert_eq!(d("-1.5").ceil().to_string(), "-1");
        assert_eq!(d("1.5").floor().to_string(), "1");
        assert_eq!(d("1.2").ceil().to_string(), "2");
        assert_eq!(d("-2.5").to_i128(), Some(-3));
        assert_eq!(d("1.0").cmp_value(&d("1.000")), Ordering::Equal);
        assert_eq!(d("-0.5").cmp_value(&d("0.1")), Ordering::Less);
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
