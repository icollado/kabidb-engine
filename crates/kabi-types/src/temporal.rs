//! Fechas y horas de MySQL: `DATE`, `DATETIME(fsp)`, `TIMESTAMP(fsp)`, `TIME(fsp)` y
//! `YEAR`.
//!
//! - `DATE` y `DATETIME` guardan la fecha civil tal cual (sin zona horaria).
//! - `TIMESTAMP` guarda microsegundos UTC desde 1970; la conversión desde y hacia la
//!   zona horaria de la sesión es de la capa SQL.
//! - `TIME` es un intervalo con signo de hasta ±838:59:59.
//! - Las fracciones de segundo se redondean a `fsp` dígitos (0 a 6), como MySQL.
//! - Con el modo estricto por defecto de MySQL 8.4 (`NO_ZERO_DATE`, `NO_ZERO_IN_DATE`)
//!   las fechas cero no se admiten como dato; solo existen como valor por defecto
//!   implícito.

use std::fmt;

/// Microsegundos en un día.
pub const DAY_MICROS: u64 = 86_400_000_000;
/// Mayor `TIME`: 838:59:59 en microsegundos.
pub const TIME_MAX: i64 = (838 * 3600 + 59 * 60 + 59) * 1_000_000;
/// Menor `TIMESTAMP` válido: 1970-01-01 00:00:01 UTC.
pub const TIMESTAMP_MIN: i64 = 1_000_000;
/// Mayor `TIMESTAMP`: 2038-01-19 03:14:07.999999 UTC.
pub const TIMESTAMP_MAX: i64 = 2_147_483_647_999_999;

/// Fecha civil (calendario gregoriano proléptico). Todo a cero es la fecha cero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    /// Año, 1 a 9999 (0 en la fecha cero).
    pub year: u16,
    /// Mes, 1 a 12.
    pub month: u8,
    /// Día, 1 al último del mes.
    pub day: u8,
}

/// Fecha y hora civiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DateTime {
    /// Fecha.
    pub date: Date,
    /// Microsegundos desde la medianoche.
    pub micros: u64,
}

impl Date {
    /// La fecha cero, `0000-00-00`.
    pub const ZERO: Date = Date {
        year: 0,
        month: 0,
        day: 0,
    };

    /// Fecha válida, o `None`.
    pub fn new(year: u16, month: u8, day: u8) -> Option<Self> {
        ((1..=9999).contains(&year)
            && (1..=12).contains(&month)
            && day >= 1
            && day <= days_in_month(year, month))
        .then_some(Self { year, month, day })
    }

    /// Días desde 1970-01-01.
    pub fn days(self) -> i64 {
        days_from_civil(i64::from(self.year), self.month.into(), self.day.into())
    }

    /// Fecha a `days` días de 1970-01-01, si cae entre los años 1 y 9999.
    pub fn from_days(days: i64) -> Option<Self> {
        let (y, m, d) = civil_from_days(days);
        Self::new(u16::try_from(y).ok()?, m as u8, d as u8)
    }
}

impl DateTime {
    /// Microsegundos desde 1970-01-01 00:00:00 (tomando la fecha como UTC).
    pub fn epoch_micros(self) -> i64 {
        self.date.days() * DAY_MICROS as i64 + self.micros as i64
    }

    /// Fecha y hora a `micros` de 1970-01-01 00:00:00 UTC.
    pub fn from_epoch_micros(micros: i64) -> Option<Self> {
        let days = micros.div_euclid(DAY_MICROS as i64);
        let rest = micros.rem_euclid(DAY_MICROS as i64) as u64;
        Some(Self {
            date: Date::from_days(days)?,
            micros: rest,
        })
    }
}

fn is_leap(y: u16) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

fn days_in_month(y: u16, m: u8) -> u8 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(y) => 29,
        _ => 28,
    }
}

/// Algoritmo de Howard Hinnant: días desde 1970-01-01.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Redondea `micros` (sin signo) a `fsp` decimales, la mitad hacia arriba.
pub fn round_micros(micros: u64, fsp: u8) -> u64 {
    let unit = 10u64.pow(6 - u32::from(fsp.min(6)));
    (micros + unit / 2) / unit * unit
}

/// Fracción de segundo leída: microsegundos y si el séptimo dígito redondea hacia
/// arriba.
fn parse_fraction(s: &str) -> Option<(u64, bool)> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut micros = 0u64;
    for (i, b) in s.bytes().take(6).enumerate() {
        micros += u64::from(b - b'0') * 10u64.pow(5 - i as u32);
    }
    let up = s.as_bytes().get(6).is_some_and(|&b| b >= b'5');
    Some((micros, up))
}

fn num<T: std::str::FromStr>(s: &str, len: std::ops::RangeInclusive<usize>) -> Option<T> {
    (len.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

/// Lee una fecha `AAAA-MM-DD` o `AAAAMMDD`.
pub fn parse_date(s: &str) -> Option<Date> {
    let s = s.trim();
    if s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()) {
        return Date::new(
            num(&s[..4], 4..=4)?,
            num(&s[4..6], 2..=2)?,
            num(&s[6..], 2..=2)?,
        );
    }
    let mut parts = s.split('-');
    let y = num(parts.next()?, 4..=4)?;
    let m = num(parts.next()?, 1..=2)?;
    let d = num(parts.next()?, 1..=2)?;
    if parts.next().is_some() {
        return None;
    }
    Date::new(y, m, d)
}

/// Lee una hora del día `HH:MM:SS[.f]` (sin redondear): microsegundos y redondeo.
fn parse_clock(s: &str) -> Option<(u64, bool)> {
    let (hms, frac) = match s.split_once('.') {
        Some((a, f)) => (a, Some(f)),
        None => (s, None),
    };
    let mut parts = hms.split(':');
    let h: u64 = num(parts.next()?, 1..=2)?;
    let m: u64 = num(parts.next()?, 1..=2)?;
    let sec: u64 = num(parts.next()?, 1..=2)?;
    if parts.next().is_some() || h > 23 || m > 59 || sec > 59 {
        return None;
    }
    let (f, up) = match frac {
        Some(f) => parse_fraction(f)?,
        None => (0, false),
    };
    Some(((h * 3600 + m * 60 + sec) * 1_000_000 + f, up))
}

/// Lee `AAAA-MM-DD[( |T)HH:MM:SS[.f]]` o `AAAAMMDDHHMMSS[.f]` y redondea a `fsp`. El
/// redondeo puede pasar al día siguiente.
pub fn parse_datetime(s: &str, fsp: u8) -> Option<DateTime> {
    let s = s.trim();
    let digits_end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (date, micros, up) = if digits_end == 14 {
        let date = parse_date(&s[..8])?;
        let clock = format!("{}:{}:{}{}", &s[8..10], &s[10..12], &s[12..14], &s[14..]);
        let (m, up) = parse_clock(&clock)?;
        (date, m, up)
    } else {
        match s.split_once([' ', 'T']) {
            Some((d, t)) => {
                let (m, up) = parse_clock(t.trim())?;
                (parse_date(d)?, m, up)
            }
            None => (parse_date(s)?, 0, false),
        }
    };
    let micros = micros + u64::from(up);
    DateTime::from_epoch_micros(
        DateTime { date, micros: 0 }.epoch_micros() + round_micros(micros, fsp) as i64,
    )
}

/// Lee un `TIME` `[-][D ]H+:MM:SS[.f]`, `[-]H+:MM` o `[-]HHMMSS[.f]` y redondea a
/// `fsp`. Devuelve microsegundos con signo, sin comprobar el rango.
pub fn parse_time(s: &str, fsp: u8) -> Option<i64> {
    let s = s.trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let (days, s) = match s.split_once(' ') {
        Some((d, r)) => (num::<u64>(d, 1..=2)?, r),
        None => (0, s),
    };
    let (hms, frac) = match s.split_once('.') {
        Some((a, f)) => (a, Some(f)),
        None => (s, None),
    };
    let (h, m, sec): (u64, u64, u64) = if hms.contains(':') {
        let parts: Vec<&str> = hms.split(':').collect();
        match parts.as_slice() {
            [h, m] => (num(h, 1..=4)?, num(m, 1..=2)?, 0),
            [h, m, s] => (num(h, 1..=4)?, num(m, 1..=2)?, num(s, 1..=2)?),
            _ => return None,
        }
    } else {
        let n: u64 = num(hms, 1..=7)?;
        (n / 10_000, n / 100 % 100, n % 100)
    };
    if m > 59 || sec > 59 {
        return None;
    }
    let (f, up) = match frac {
        Some(f) => parse_fraction(f)?,
        None => (0, false),
    };
    let micros = ((days * 24 + h) * 3600 + m * 60 + sec) * 1_000_000 + f + u64::from(up);
    let micros = i64::try_from(round_micros(micros, fsp)).ok()?;
    Some(if neg { -micros } else { micros })
}

fn write_clock(f: &mut fmt::Formatter<'_>, micros: u64, fsp: u8) -> fmt::Result {
    let secs = micros / 1_000_000;
    write!(
        f,
        "{:02}:{:02}:{:02}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )?;
    write_fraction(f, micros % 1_000_000, fsp)
}

fn write_fraction(f: &mut fmt::Formatter<'_>, frac: u64, fsp: u8) -> fmt::Result {
    if fsp > 0 {
        let s = format!("{frac:06}");
        write!(f, ".{}", &s[..usize::from(fsp.min(6))])?;
    }
    Ok(())
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// Forma de texto de MySQL con `fsp` decimales.
#[derive(Debug)]
pub struct Shown<T>(pub T, pub u8);

impl fmt::Display for Shown<DateTime> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ", self.0.date)?;
        write_clock(f, self.0.micros, self.1)
    }
}

/// Un `TIME` en microsegundos con signo.
#[derive(Debug)]
pub struct ShownTime(pub i64, pub u8);

impl fmt::Display for ShownTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 < 0 {
            f.write_str("-")?;
        }
        let m = self.0.unsigned_abs();
        let secs = m / 1_000_000;
        write!(
            f,
            "{:02}:{:02}:{:02}",
            secs / 3600,
            secs / 60 % 60,
            secs % 60
        )?;
        write_fraction(f, m % 1_000_000, self.1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar() {
        for days in [-719_162, -1, 0, 1, 11_016, 2_932_896] {
            let d = Date::from_days(days).unwrap();
            assert_eq!(d.days(), days);
        }
        assert_eq!(Date::from_days(0).unwrap().to_string(), "1970-01-01");
        assert!(Date::new(2023, 2, 29).is_none());
        assert!(Date::new(2024, 2, 29).is_some());
        assert!(Date::new(1900, 2, 29).is_none());
        assert!(Date::new(2000, 2, 29).is_some());
    }

    #[test]
    fn parsing_and_rounding() {
        assert_eq!(parse_date("2024-2-9"), Date::new(2024, 2, 9));
        assert_eq!(parse_date("20240209"), Date::new(2024, 2, 9));
        assert_eq!(parse_date("2024-02-30"), None);
        let dt = parse_datetime("2024-12-31 23:59:59.9999995", 6).unwrap();
        assert_eq!(Shown(dt, 6).to_string(), "2025-01-01 00:00:00.000000");
        let dt = parse_datetime("2024-12-31T23:59:59.5", 0).unwrap();
        assert_eq!(Shown(dt, 0).to_string(), "2025-01-01 00:00:00");
        let dt = parse_datetime("20240102030405.25", 1).unwrap();
        assert_eq!(Shown(dt, 1).to_string(), "2024-01-02 03:04:05.3");
        assert_eq!(parse_time("-838:59:59", 0), Some(-TIME_MAX));
        assert_eq!(parse_time("1 02:00", 0), Some(26 * 3600 * 1_000_000));
        assert_eq!(
            parse_time("123456.5", 0),
            Some((12 * 3600 + 34 * 60 + 57) * 1_000_000)
        );
        assert_eq!(
            ShownTime(parse_time("-1:02:03.04", 2).unwrap(), 2).to_string(),
            "-01:02:03.04"
        );
        assert_eq!(parse_time("10:60:00", 0), None);
    }
}
