//! Forma serializada de una expresión: un byte de versión y el árbol en preorden.
//!
//! Se guarda en el catálogo junto al texto normalizado. Al leerla se valida entera
//! (etiquetas, longitudes, UTF-8, fechas, número de argumentos, profundidad) y nunca se
//! reserva memoria por una longitud que no quepa en lo que queda: unos bytes
//! manipulados dan un error, nunca un pánico ni un árbol imposible.

use super::lex::valid_name;
use super::{BinOp, CastType, Expr, Func, IsWhat, Lit, MAX_DEPTH, TrimSide, UnOp};
use kabi_types::temporal::{DAY_MICROS, TIME_MAX};
use kabi_types::{Collation, Date, DateTime, Decimal};
use std::fmt;

/// Versión del formato.
pub const FORMAT_VERSION: u8 = 1;

/// Forma serializada no válida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecError(pub &'static str);

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "expresión serializada no válida: {}", self.0)
    }
}

impl std::error::Error for CodecError {}

const UNOPS: [UnOp; 3] = [UnOp::Neg, UnOp::Not, UnOp::BitNot];
const BINOPS: [BinOp; 21] = [
    BinOp::Add,
    BinOp::Sub,
    BinOp::Mul,
    BinOp::Div,
    BinOp::IntDiv,
    BinOp::Mod,
    BinOp::Eq,
    BinOp::NullSafeEq,
    BinOp::Ne,
    BinOp::Lt,
    BinOp::Le,
    BinOp::Gt,
    BinOp::Ge,
    BinOp::And,
    BinOp::Or,
    BinOp::Xor,
    BinOp::BitAnd,
    BinOp::BitOr,
    BinOp::BitXor,
    BinOp::Shl,
    BinOp::Shr,
];
const ISWHATS: [IsWhat; 4] = [IsWhat::Null, IsWhat::True, IsWhat::False, IsWhat::Unknown];

/// Todas las funciones, en el orden de su código. Solo se añaden al final.
pub(crate) const FUNCS: [Func; 50] = {
    use Func::*;
    [
        Abs,
        Ceil,
        Floor,
        Round,
        Truncate,
        Sign,
        Greatest,
        Least,
        Coalesce,
        IfNull,
        NullIf,
        If,
        Concat,
        ConcatWs,
        Length,
        CharLength,
        Lower,
        Upper,
        Substring,
        Left,
        Right,
        Trim(TrimSide::Both),
        Trim(TrimSide::Leading),
        Trim(TrimSide::Trailing),
        LTrim,
        RTrim,
        Replace,
        Year,
        Month,
        Day,
        Hour,
        Minute,
        Second,
        DateOf,
        Now,
        SysDate,
        CurDate,
        CurTime,
        UtcTimestamp,
        UnixTimestamp,
        Rand,
        Uuid,
        UuidShort,
        User,
        CurrentUser,
        ConnectionId,
        Database,
        LastInsertId,
        FoundRows,
        RowCount,
    ]
};

fn code<T: PartialEq>(table: &[T], x: &T) -> u8 {
    table.iter().position(|y| y == x).expect("en la tabla") as u8
}

/// Serializa una expresión.
pub fn encode(e: &Expr) -> Vec<u8> {
    let mut out = vec![FORMAT_VERSION];
    put(e, &mut out);
    out
}

fn put_len(n: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&(n as u32).to_le_bytes());
}

fn put_bytes(b: &[u8], out: &mut Vec<u8>) {
    put_len(b.len(), out);
    out.extend_from_slice(b);
}

fn put_lit(l: &Lit, out: &mut Vec<u8>) {
    match l {
        Lit::Null => out.push(0),
        Lit::Bool(false) => out.push(1),
        Lit::Bool(true) => out.push(2),
        Lit::Int(n) => {
            out.push(3);
            out.extend_from_slice(&n.to_le_bytes());
        }
        Lit::UInt(n) => {
            out.push(4);
            out.extend_from_slice(&n.to_le_bytes());
        }
        Lit::Decimal(d) => {
            out.push(5);
            put_bytes(d.to_string().as_bytes(), out);
        }
        Lit::Double(x) => {
            out.push(6);
            out.extend_from_slice(&x.to_bits().to_le_bytes());
        }
        Lit::Str(s) => {
            out.push(7);
            put_bytes(s.as_bytes(), out);
        }
        Lit::Hex(b) => {
            out.push(8);
            put_bytes(b, out);
        }
        Lit::Date(d) => {
            out.push(9);
            put_date(*d, out);
        }
        Lit::DateTime(dt, fsp) => {
            out.push(10);
            put_date(dt.date, out);
            out.extend_from_slice(&dt.micros.to_le_bytes());
            out.push(*fsp);
        }
        Lit::Time(t, fsp) => {
            out.push(11);
            out.extend_from_slice(&t.to_le_bytes());
            out.push(*fsp);
        }
    }
}

fn put_date(d: Date, out: &mut Vec<u8>) {
    out.extend_from_slice(&d.year.to_le_bytes());
    out.push(d.month);
    out.push(d.day);
}

fn put_cast(t: &CastType, out: &mut Vec<u8>) {
    match t {
        CastType::Signed => out.push(0),
        CastType::Unsigned => out.push(1),
        CastType::Decimal(p, s) => out.extend_from_slice(&[2, *p, *s]),
        CastType::Double => out.push(3),
        CastType::Char(n) | CastType::Binary(n) => {
            out.push(if matches!(t, CastType::Char(_)) { 4 } else { 5 });
            match n {
                None => out.push(0),
                Some(n) => {
                    out.push(1);
                    out.extend_from_slice(&n.to_le_bytes());
                }
            }
        }
        CastType::Date => out.push(6),
        CastType::DateTime(p) => out.extend_from_slice(&[7, *p]),
        CastType::Time(p) => out.extend_from_slice(&[8, *p]),
    }
}

fn put(e: &Expr, out: &mut Vec<u8>) {
    match e {
        Expr::Ext(x) => match *x {},
        Expr::Lit(l) => {
            out.push(0);
            put_lit(l, out);
        }
        Expr::Col(c) => {
            out.push(1);
            put_bytes(c.as_bytes(), out);
        }
        Expr::Unary(op, a) => {
            out.extend_from_slice(&[2, code(&UNOPS, op)]);
            put(a, out);
        }
        Expr::Binary(op, a, b) => {
            out.extend_from_slice(&[3, code(&BINOPS, op)]);
            put(a, out);
            put(b, out);
        }
        Expr::Is(a, w, neg) => {
            out.extend_from_slice(&[4, code(&ISWHATS, w), u8::from(*neg)]);
            put(a, out);
        }
        Expr::Between { e, lo, hi, negated } => {
            out.extend_from_slice(&[5, u8::from(*negated)]);
            put(e, out);
            put(lo, out);
            put(hi, out);
        }
        Expr::In { e, list, negated } => {
            out.extend_from_slice(&[6, u8::from(*negated)]);
            put_len(list.len(), out);
            put(e, out);
            for x in list {
                put(x, out);
            }
        }
        Expr::Like {
            e,
            pat,
            escape,
            negated,
        } => {
            out.extend_from_slice(&[7, u8::from(*negated) | (u8::from(escape.is_some()) << 1)]);
            put(e, out);
            put(pat, out);
            if let Some(x) = escape {
                put(x, out);
            }
        }
        Expr::Case {
            operand,
            whens,
            otherwise,
        } => {
            out.extend_from_slice(&[
                8,
                u8::from(operand.is_some()) | (u8::from(otherwise.is_some()) << 1),
            ]);
            put_len(whens.len(), out);
            if let Some(x) = operand {
                put(x, out);
            }
            for (w, t) in whens {
                put(w, out);
                put(t, out);
            }
            if let Some(x) = otherwise {
                put(x, out);
            }
        }
        Expr::Func(f, args) => {
            out.extend_from_slice(&[9, code(&FUNCS, f)]);
            put_len(args.len(), out);
            for a in args {
                put(a, out);
            }
        }
        Expr::Cast(a, t) => {
            out.push(10);
            put_cast(t, out);
            put(a, out);
        }
        Expr::Collate(a, c) => {
            out.push(11);
            out.extend_from_slice(&c.id().to_le_bytes());
            put(a, out);
        }
    }
}

/// Lee una expresión serializada, validándola entera.
pub fn decode(b: &[u8]) -> Result<Expr, CodecError> {
    let mut r = Reader { b, i: 0 };
    if r.u8()? != FORMAT_VERSION {
        return Err(CodecError("versión desconocida"));
    }
    let e = r.expr(1)?;
    if r.i != b.len() {
        return Err(CodecError("bytes sobrantes"));
    }
    Ok(e)
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], CodecError> {
        let end = self.i.checked_add(n).ok_or(CodecError("longitud"))?;
        let s = self.b.get(self.i..end).ok_or(CodecError("truncada"))?;
        self.i = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    fn flag(&mut self) -> Result<bool, CodecError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CodecError("booleano")),
        }
    }

    fn arr<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    /// Longitud de una lista o de unos bytes; nunca mayor que lo que queda (cada
    /// elemento ocupa al menos un byte).
    fn len(&mut self) -> Result<usize, CodecError> {
        let n = u32::from_le_bytes(self.arr()?) as usize;
        if n > self.b.len() - self.i {
            return Err(CodecError("longitud mayor que los datos"));
        }
        Ok(n)
    }

    fn bytes(&mut self) -> Result<Vec<u8>, CodecError> {
        let n = self.len()?;
        Ok(self.take(n)?.to_vec())
    }

    fn string(&mut self) -> Result<String, CodecError> {
        String::from_utf8(self.bytes()?).map_err(|_| CodecError("UTF-8"))
    }

    fn pick<T: Copy>(&mut self, table: &[T]) -> Result<T, CodecError> {
        let c = self.u8()?;
        table
            .get(usize::from(c))
            .copied()
            .ok_or(CodecError("código"))
    }

    fn date(&mut self) -> Result<Date, CodecError> {
        let y = u16::from_le_bytes(self.arr()?);
        let m = self.u8()?;
        let d = self.u8()?;
        Date::new(y, m, d).ok_or(CodecError("fecha"))
    }

    fn fsp(&mut self) -> Result<u8, CodecError> {
        let p = self.u8()?;
        if p > 6 {
            return Err(CodecError("precisión de segundos"));
        }
        Ok(p)
    }

    fn lit(&mut self) -> Result<Lit, CodecError> {
        Ok(match self.u8()? {
            0 => Lit::Null,
            1 => Lit::Bool(false),
            2 => Lit::Bool(true),
            3 => Lit::Int(i64::from_le_bytes(self.arr()?)),
            4 => Lit::UInt(u64::from_le_bytes(self.arr()?)),
            5 => {
                let s = self.string()?;
                let d = Decimal::parse(&s).ok_or(CodecError("decimal"))?;
                // Una sola forma por valor, y que quepa en un DECIMAL de MySQL.
                if d.to_string() != s
                    || d.scale() > kabi_types::decimal::MAX_SCALE
                    || d.int_digits() + usize::from(d.scale())
                        > usize::from(kabi_types::decimal::MAX_PRECISION)
                {
                    return Err(CodecError("decimal"));
                }
                Lit::Decimal(d)
            }
            6 => {
                let x = f64::from_bits(u64::from_le_bytes(self.arr()?));
                if !x.is_finite() {
                    return Err(CodecError("double"));
                }
                Lit::Double(x)
            }
            7 => Lit::Str(self.string()?),
            8 => Lit::Hex(self.bytes()?),
            9 => Lit::Date(self.date()?),
            10 => {
                let date = self.date()?;
                let micros = u64::from_le_bytes(self.arr()?);
                let fsp = self.fsp()?;
                if micros >= DAY_MICROS || micros % 10u64.pow(6 - u32::from(fsp)) != 0 {
                    return Err(CodecError("hora"));
                }
                Lit::DateTime(DateTime { date, micros }, fsp)
            }
            11 => {
                let t = i64::from_le_bytes(self.arr()?);
                let fsp = self.fsp()?;
                if t.abs() > TIME_MAX || t.unsigned_abs() % 10u64.pow(6 - u32::from(fsp)) != 0 {
                    return Err(CodecError("time"));
                }
                Lit::Time(t, fsp)
            }
            _ => return Err(CodecError("literal")),
        })
    }

    fn cast(&mut self) -> Result<CastType, CodecError> {
        Ok(match self.u8()? {
            0 => CastType::Signed,
            1 => CastType::Unsigned,
            2 => {
                let p = self.u8()?;
                let s = self.u8()?;
                if !(1..=65).contains(&p) || s > 30 || s > p {
                    return Err(CodecError("DECIMAL"));
                }
                CastType::Decimal(p, s)
            }
            3 => CastType::Double,
            t @ (4 | 5) => {
                let n = if self.flag()? {
                    Some(u32::from_le_bytes(self.arr()?))
                } else {
                    None
                };
                if t == 4 {
                    CastType::Char(n)
                } else {
                    CastType::Binary(n)
                }
            }
            6 => CastType::Date,
            7 => CastType::DateTime(self.fsp()?),
            8 => CastType::Time(self.fsp()?),
            _ => return Err(CodecError("tipo")),
        })
    }

    fn sub(&mut self, depth: usize) -> Result<Box<Expr>, CodecError> {
        Ok(Box::new(self.expr(depth + 1)?))
    }

    fn expr(&mut self, depth: usize) -> Result<Expr, CodecError> {
        if depth > MAX_DEPTH {
            return Err(CodecError("demasiado anidada"));
        }
        Ok(match self.u8()? {
            0 => Expr::Lit(self.lit()?),
            1 => {
                let c = self.string()?;
                if !valid_name(&c) {
                    return Err(CodecError("nombre de columna"));
                }
                Expr::Col(c)
            }
            2 => {
                let op = self.pick(&UNOPS)?;
                Expr::Unary(op, self.sub(depth)?)
            }
            3 => {
                let op = self.pick(&BINOPS)?;
                let a = self.sub(depth)?;
                Expr::Binary(op, a, self.sub(depth)?)
            }
            4 => {
                let w = self.pick(&ISWHATS)?;
                let neg = self.flag()?;
                Expr::Is(self.sub(depth)?, w, neg)
            }
            5 => {
                let negated = self.flag()?;
                Expr::Between {
                    e: self.sub(depth)?,
                    lo: self.sub(depth)?,
                    hi: self.sub(depth)?,
                    negated,
                }
            }
            6 => {
                let negated = self.flag()?;
                let n = self.len()?;
                if n == 0 {
                    return Err(CodecError("IN vacío"));
                }
                let e = self.sub(depth)?;
                let mut list = Vec::with_capacity(n);
                for _ in 0..n {
                    list.push(self.expr(depth + 1)?);
                }
                Expr::In { e, list, negated }
            }
            7 => {
                let flags = self.u8()?;
                if flags > 3 {
                    return Err(CodecError("LIKE"));
                }
                let e = self.sub(depth)?;
                let pat = self.sub(depth)?;
                let escape = if flags & 2 != 0 {
                    Some(self.sub(depth)?)
                } else {
                    None
                };
                Expr::Like {
                    e,
                    pat,
                    escape,
                    negated: flags & 1 != 0,
                }
            }
            8 => {
                let flags = self.u8()?;
                if flags > 3 {
                    return Err(CodecError("CASE"));
                }
                let n = self.len()?;
                if n == 0 {
                    return Err(CodecError("CASE sin WHEN"));
                }
                let operand = if flags & 1 != 0 {
                    Some(self.sub(depth)?)
                } else {
                    None
                };
                let mut whens = Vec::with_capacity(n);
                for _ in 0..n {
                    let w = self.expr(depth + 1)?;
                    whens.push((w, self.expr(depth + 1)?));
                }
                let otherwise = if flags & 2 != 0 {
                    Some(self.sub(depth)?)
                } else {
                    None
                };
                Expr::Case {
                    operand,
                    whens,
                    otherwise,
                }
            }
            9 => {
                let f = self.pick(&FUNCS)?;
                let n = self.len()?;
                let (min, max) = f.arity();
                if n < min || max.is_some_and(|m| n > m) {
                    return Err(CodecError("número de argumentos"));
                }
                let mut args = Vec::with_capacity(n);
                for _ in 0..n {
                    args.push(self.expr(depth + 1)?);
                }
                Expr::Func(f, args)
            }
            10 => {
                let t = self.cast()?;
                Expr::Cast(self.sub(depth)?, t)
            }
            11 => {
                let c = Collation::from_id(u16::from_le_bytes(self.arr()?))
                    .ok_or(CodecError("colación"))?;
                Expr::Collate(self.sub(depth)?, c)
            }
            _ => return Err(CodecError("nodo")),
        })
    }
}
