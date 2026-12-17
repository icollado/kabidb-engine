//! Enlace: resuelve las columnas y calcula el tipo y la colación de cada nodo, como el
//! `fix_fields` de MySQL. Los errores de colación y de columnas se detectan aquí, antes
//! de evaluar nada.

use super::{BinOp, CONNECTION_COLLATION, CastType, Expr, Func, Lit, UnOp};
use kabi_types::{Collation, ColumnType, Decimal, Value};
use std::fmt;

/// Coercibilidad de una cadena: cuanto menor, más manda su colación al combinarla con
/// otra (`COERCIBILITY()` de MySQL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Coercibility {
    /// `COLLATE` explícito.
    Explicit = 0,
    /// Mezcla de colaciones sin ganadora.
    None = 1,
    /// Columna.
    Implicit = 2,
    /// Constante del sistema (`USER()`).
    SysConst = 3,
    /// Literal de cadena.
    Coercible = 4,
    /// Número convertido en cadena.
    Numeric = 5,
    /// `NULL`.
    Ignorable = 6,
}

/// Tipo del resultado de un nodo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    /// Siempre `NULL`.
    Null,
    /// `BIGINT`.
    Int,
    /// `BIGINT UNSIGNED`.
    UInt,
    /// `DECIMAL` con esa escala.
    Decimal(u8),
    /// `DOUBLE`.
    Double,
    /// Cadena con su colación y coercibilidad (`binary`: bytes).
    Str(Collation, Coercibility),
    /// Literal hexadecimal: cadena binaria que en contexto numérico es un entero.
    Hex,
    /// `DATE`.
    Date,
    /// `DATETIME` con esos decimales de segundo.
    DateTime(u8),
    /// `TIME` con esos decimales de segundo.
    Time(u8),
}

impl Ty {
    /// Tipo de una columna. `TIMESTAMP` se ve como `DATETIME` en UTC.
    pub fn of_column(t: ColumnType) -> Ty {
        use ColumnType::*;
        match t {
            TinyInt { unsigned }
            | SmallInt { unsigned }
            | MediumInt { unsigned }
            | Int { unsigned }
            | BigInt { unsigned } => {
                if unsigned {
                    Ty::UInt
                } else {
                    Ty::Int
                }
            }
            Year => Ty::Int,
            Float | Double => Ty::Double,
            Char { collation, .. } | VarChar { collation, .. } | Text { collation } => {
                Ty::Str(collation, Coercibility::Implicit)
            }
            Binary { .. } | VarBinary { .. } | Blob => {
                Ty::Str(Collation::Binary, Coercibility::Implicit)
            }
            Decimal { scale, .. } => Ty::Decimal(scale),
            Date => Ty::Date,
            DateTime { fsp } | Timestamp { fsp } => Ty::DateTime(fsp),
            Time { fsp } => Ty::Time(fsp),
        }
    }

    /// `true` para las cadenas, incluidos los literales hexadecimales.
    pub fn is_str(self) -> bool {
        matches!(self, Ty::Str(..) | Ty::Hex)
    }

    /// `true` para fechas y horas.
    pub fn is_temporal(self) -> bool {
        matches!(self, Ty::Date | Ty::DateTime(_) | Ty::Time(_))
    }

    /// Colación y coercibilidad si el valor se usa como cadena.
    pub fn collation(self) -> (Collation, Coercibility) {
        match self {
            Ty::Str(c, k) => (c, k),
            Ty::Hex => (Collation::Binary, Coercibility::Coercible),
            Ty::Null => (CONNECTION_COLLATION, Coercibility::Ignorable),
            _ => (CONNECTION_COLLATION, Coercibility::Numeric),
        }
    }

    /// `true` si un valor de este tipo es binario cuando se usa como cadena.
    pub fn is_binary(self) -> bool {
        self.collation().0 == Collation::Binary
    }

    /// `true` si `v` es un valor posible de este tipo.
    pub fn admits(self, v: &Value) -> bool {
        match (self, v) {
            (_, Value::Null) => true,
            (Ty::Int, Value::Int(_))
            | (Ty::UInt, Value::UInt(_))
            | (Ty::Double, Value::Double(_)) => true,
            // Con 65 dígitos se truncan decimales: la escala puede quedar por debajo.
            (Ty::Decimal(s), Value::Decimal(d)) => {
                d.scale() == s || (d.scale() < s && d.int_digits() + usize::from(d.scale()) == 65)
            }
            (Ty::Str(..) | Ty::Hex, Value::Bytes(b)) => {
                b.len() <= super::MAX_STRING && (self.is_binary() || std::str::from_utf8(b).is_ok())
            }
            (Ty::Date, Value::Date(_))
            | (Ty::DateTime(_), Value::DateTime(_))
            | (Ty::Time(_), Value::Time(_)) => true,
            _ => false,
        }
    }
}

/// Clase numérica de un tipo en una operación aritmética.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Num {
    /// Entero, con o sin signo.
    Int(bool),
    /// Decimal exacto con esa escala.
    Dec(u8),
    /// Coma flotante.
    Dbl,
}

pub(crate) fn num_class(t: Ty) -> Num {
    match t {
        Ty::Null | Ty::Int | Ty::Date | Ty::DateTime(0) | Ty::Time(0) => Num::Int(false),
        Ty::UInt | Ty::Hex => Num::Int(true),
        Ty::Decimal(s) | Ty::DateTime(s) | Ty::Time(s) => Num::Dec(s),
        Ty::Double | Ty::Str(..) => Num::Dbl,
    }
}

/// Cómo se comparan dos valores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cmp {
    /// Enteros (con o sin signo).
    Int,
    /// Decimales exactos.
    Decimal,
    /// Coma flotante.
    Double,
    /// Cadenas con esa colación.
    Str(Collation),
    /// Instantes (`DATE` y `DATETIME`; una cadena se lee como fecha y hora).
    DateTime,
    /// `TIME`.
    Time,
}

/// Error de enlace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindError {
    /// Columna desconocida (`ER_BAD_FIELD_ERROR`, 1054).
    UnknownColumn(String),
    /// Mezcla de colaciones sin ganadora (`ER_CANT_AGGREGATE_2COLLATIONS`, 1267).
    CollationMix(Collation, Collation),
    /// `COLLATE` de otro juego de caracteres (`ER_COLLATION_CHARSET_MISMATCH`, 1253).
    CollationCharset(Collation),
    /// `ESCAPE` que no es una cadena constante de un carácter (`ER_WRONG_ARGUMENTS`,
    /// 1210).
    Escape,
    /// Precisión de segundos que no es un entero de 0 a 6 (`ER_TOO_BIG_PRECISION`, 1426).
    Precision,
}

impl BindError {
    /// Código de error de MySQL.
    pub fn code(&self) -> u16 {
        match self {
            BindError::UnknownColumn(_) => 1054,
            BindError::CollationMix(..) => 1267,
            BindError::CollationCharset(_) => 1253,
            BindError::Escape => 1210,
            BindError::Precision => 1426,
        }
    }
}

impl fmt::Display for BindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BindError::UnknownColumn(c) => write!(f, "columna desconocida '{c}'"),
            BindError::CollationMix(a, b) => write!(
                f,
                "mezcla ilegal de colaciones ({}) y ({})",
                a.name(),
                b.name()
            ),
            BindError::CollationCharset(c) => {
                write!(
                    f,
                    "la colación '{}' no vale para este juego de caracteres",
                    c.name()
                )
            }
            BindError::Escape => f.write_str("ESCAPE debe ser una cadena constante de un carácter"),
            BindError::Precision => f.write_str("la precisión de segundos debe ser de 0 a 6"),
        }
    }
}

impl std::error::Error for BindError {}

/// Columnas visibles para una expresión.
pub trait Schema {
    /// Posición en la fila y tipo de la columna con ese nombre (sin distinguir
    /// mayúsculas, como MySQL).
    fn column(&self, name: &str) -> Option<(usize, ColumnType)>;
}

impl<S: AsRef<str>> Schema for [(S, ColumnType)] {
    fn column(&self, name: &str) -> Option<(usize, ColumnType)> {
        self.iter()
            .position(|(n, _)| n.as_ref().eq_ignore_ascii_case(name))
            .map(|i| (i, self[i].1))
    }
}

/// Expresión enlazada: cada nodo con su tipo.
#[derive(Debug, Clone, PartialEq)]
pub struct Typed {
    pub(crate) ty: Ty,
    pub(crate) node: Node,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Node {
    Const(Value),
    Col(usize),
    Neg(Box<Typed>),
    Not(Box<Typed>),
    /// `~x`; el `bool` indica bytes (cadena binaria) en vez de entero.
    BitNot(Box<Typed>, bool),
    Arith(BinOp, Box<Typed>, Box<Typed>),
    Cmp(BinOp, Cmp, Box<Typed>, Box<Typed>),
    Logic(BinOp, Box<Typed>, Box<Typed>),
    /// `& | ^ << >>`; el `bool` indica bytes en vez de enteros.
    Bit(BinOp, Box<Typed>, Box<Typed>, bool),
    Is(Box<Typed>, super::IsWhat, bool),
    Between {
        e: Box<Typed>,
        lo: Box<Typed>,
        hi: Box<Typed>,
        cmp: (Cmp, Cmp),
        negated: bool,
    },
    In {
        e: Box<Typed>,
        list: Vec<(Cmp, Typed)>,
        negated: bool,
    },
    Like {
        e: Box<Typed>,
        pat: Box<Typed>,
        escape: Option<char>,
        coll: Collation,
        negated: bool,
    },
    Case {
        operand: Option<Box<Typed>>,
        whens: Vec<(Option<Cmp>, Typed, Typed)>,
        otherwise: Option<Box<Typed>>,
    },
    /// Función; `Cmp` para las que comparan sus argumentos (`NULLIF`).
    Func(Func, Vec<Typed>, Option<Cmp>),
    Cast(Box<Typed>, CastType),
    /// `COLLATE`: el valor como cadena, con la colación del tipo del nodo.
    Collate(Box<Typed>),
}

impl Typed {
    /// Tipo del resultado.
    pub fn ty(&self) -> Ty {
        self.ty
    }
}

/// Combina dos colaciones con las reglas de MySQL (`DTCollation::aggregate`).
pub(crate) fn aggregate(
    a: (Collation, Coercibility),
    b: (Collation, Coercibility),
) -> Result<(Collation, Coercibility), BindError> {
    if a.1 < b.1 {
        return Ok(a);
    }
    if b.1 < a.1 {
        return Ok(b);
    }
    if a.0 == b.0 {
        return Ok(a);
    }
    if a.1 == Coercibility::Explicit {
        return Err(BindError::CollationMix(a.0, b.0));
    }
    // Con la misma coercibilidad gana `binary` y, dentro de utf8mb4, la colación _bin.
    for winner in [Collation::Binary, Collation::Utf8mb4Bin] {
        if a.0 == winner || b.0 == winner {
            return Ok((winner, a.1));
        }
    }
    Err(BindError::CollationMix(a.0, b.0))
}

fn aggregate_all(
    tys: impl IntoIterator<Item = Ty>,
) -> Result<(Collation, Coercibility), BindError> {
    let mut acc = (CONNECTION_COLLATION, Coercibility::Ignorable);
    for t in tys {
        acc = aggregate(acc, t.collation())?;
    }
    Ok(acc)
}

/// Modo de comparación de dos tipos.
pub(crate) fn cmp_mode(a: Ty, b: Ty) -> Result<Cmp, BindError> {
    if a == Ty::Null || b == Ty::Null {
        return Ok(Cmp::Double);
    }
    if a.is_str() && b.is_str() {
        return Ok(Cmp::Str(aggregate(a.collation(), b.collation())?.0));
    }
    let time = |t: Ty| matches!(t, Ty::Time(_));
    if a.is_temporal() || b.is_temporal() {
        let other_is_str = a.is_str() || b.is_str();
        if a.is_temporal() && b.is_temporal() {
            return Ok(match (time(a), time(b)) {
                (true, true) => Cmp::Time,
                (false, false) => Cmp::DateTime,
                _ => Cmp::Double,
            });
        }
        if other_is_str {
            return Ok(if time(a) || time(b) {
                Cmp::Time
            } else {
                Cmp::DateTime
            });
        }
        return Ok(Cmp::Double);
    }
    if matches!(a, Ty::Str(..)) || matches!(b, Ty::Str(..)) {
        return Ok(Cmp::Double);
    }
    Ok(match (num_class(a), num_class(b)) {
        (Num::Int(_), Num::Int(_)) => Cmp::Int,
        (Num::Dbl, _) | (_, Num::Dbl) => Cmp::Double,
        _ => Cmp::Decimal,
    })
}

/// Tipo común de los resultados posibles (`COALESCE`, `IF`, `CASE`, `GREATEST`).
pub(crate) fn common(tys: &[Ty]) -> Result<Ty, BindError> {
    let tys: Vec<Ty> = tys.iter().copied().filter(|t| *t != Ty::Null).collect();
    if tys.is_empty() {
        return Ok(Ty::Null);
    }
    let as_str = |tys: &[Ty]| -> Result<Ty, BindError> {
        let (c, k) = aggregate_all(tys.iter().copied())?;
        Ok(Ty::Str(c, k))
    };
    if tys.iter().any(|t| t.is_str()) {
        return as_str(&tys);
    }
    if tys.iter().all(|t| t.is_temporal()) {
        if tys.iter().all(|t| *t == Ty::Date) {
            return Ok(Ty::Date);
        }
        let fsp = tys
            .iter()
            .map(|t| match t {
                Ty::DateTime(f) | Ty::Time(f) => *f,
                _ => 0,
            })
            .max()
            .unwrap_or(0);
        if tys.iter().all(|t| matches!(t, Ty::Time(_))) {
            return Ok(Ty::Time(fsp));
        }
        if !tys.iter().any(|t| matches!(t, Ty::Time(_))) {
            return Ok(Ty::DateTime(fsp));
        }
        return as_str(&tys);
    }
    if tys.iter().any(|t| t.is_temporal()) {
        return as_str(&tys);
    }
    let classes: Vec<Num> = tys.iter().map(|t| num_class(*t)).collect();
    if classes.contains(&Num::Dbl) {
        return Ok(Ty::Double);
    }
    let scale = classes
        .iter()
        .map(|c| if let Num::Dec(s) = c { *s } else { 0 })
        .max()
        .unwrap_or(0);
    let all_unsigned = classes.iter().all(|c| *c == Num::Int(true));
    let all_signed = classes.iter().all(|c| *c == Num::Int(false));
    Ok(if all_unsigned {
        Ty::UInt
    } else if all_signed {
        Ty::Int
    } else {
        Ty::Decimal(scale)
    })
}

/// Enlaza una expresión con las columnas de `schema`.
pub fn bind(e: &Expr, schema: &(impl Schema + ?Sized)) -> Result<Typed, BindError> {
    B { schema }.bind(e)
}

struct B<'a, S: ?Sized> {
    schema: &'a S,
}

fn t(ty: Ty, node: Node) -> Typed {
    Typed { ty, node }
}

fn bx(x: Typed) -> Box<Typed> {
    Box::new(x)
}

fn lit_value(l: &Lit) -> (Ty, Value) {
    match l {
        Lit::Null => (Ty::Null, Value::Null),
        Lit::Bool(b) => (Ty::Int, Value::Int(i64::from(*b))),
        Lit::Int(n) => (Ty::Int, Value::Int(*n)),
        Lit::UInt(n) => (Ty::UInt, Value::UInt(*n)),
        Lit::Decimal(d) => (Ty::Decimal(d.scale()), Value::Decimal(d.clone())),
        Lit::Double(x) => (Ty::Double, Value::Double(*x)),
        Lit::Str(s) => (
            Ty::Str(CONNECTION_COLLATION, Coercibility::Coercible),
            Value::Bytes(s.as_bytes().to_vec()),
        ),
        Lit::Hex(b) => (Ty::Hex, Value::Bytes(b.clone())),
        Lit::Date(d) => (Ty::Date, Value::Date(*d)),
        Lit::DateTime(dt, fsp) => (Ty::DateTime(*fsp), Value::DateTime(*dt)),
        Lit::Time(v, fsp) => (Ty::Time(*fsp), Value::Time(*v)),
    }
}

/// Entero literal (con su signo), si lo es.
fn const_int(e: &Expr) -> Option<i128> {
    match e {
        Expr::Lit(Lit::Int(n)) => Some(i128::from(*n)),
        Expr::Lit(Lit::UInt(n)) => Some(i128::from(*n)),
        Expr::Unary(UnOp::Neg, a) => const_int(a).map(|n| -n),
        _ => None,
    }
}

impl<S: Schema + ?Sized> B<'_, S> {
    fn bind(&self, e: &Expr) -> Result<Typed, BindError> {
        Ok(match e {
            Expr::Ext(x) => match *x {},
            Expr::Lit(l) => {
                let (ty, v) = lit_value(l);
                t(ty, Node::Const(v))
            }
            Expr::Col(name) => {
                let (i, ct) = self
                    .schema
                    .column(name)
                    .ok_or_else(|| BindError::UnknownColumn(name.clone()))?;
                t(Ty::of_column(ct), Node::Col(i))
            }
            Expr::Unary(..) => self.b_unary(e)?,
            Expr::Binary(op, a, b) => self.binary(*op, a, b)?,
            Expr::Is(..) => self.b_is(e)?,
            Expr::Between { .. } => self.b_between(e)?,
            Expr::In { .. } => self.b_in(e)?,
            Expr::Like { .. } => self.b_like(e)?,
            Expr::Case { .. } => self.b_case(e)?,
            Expr::Func(f, args) => self.func(*f, args)?,
            Expr::Cast(..) => self.b_cast(e)?,
            Expr::Collate(a, c) => {
                let a = self.bind(a)?;
                let arg_binary = a.ty != Ty::Null && a.ty.is_binary();
                if arg_binary != (*c == Collation::Binary) && a.ty != Ty::Null {
                    return Err(BindError::CollationCharset(*c));
                }
                t(Ty::Str(*c, Coercibility::Explicit), Node::Collate(bx(a)))
            }
        })
    }

    #[inline(never)]
    fn b_unary(&self, e: &Expr) -> Result<Typed, BindError> {
        let Expr::Unary(op, a) = e else {
            unreachable!("nodo Unary")
        };
        Ok({
            // `-18446744073709551615` es un DECIMAL, como en MySQL, y no un
            // desbordamiento de BIGINT.
            if let (UnOp::Neg, Expr::Lit(Lit::UInt(u))) = (op, &**a)
                && *u > 1 << 63
            {
                let d = Decimal::from_i128(-i128::from(*u));
                return Ok(t(Ty::Decimal(0), Node::Const(Value::Decimal(d))));
            }
            let a = self.bind(a)?;
            match op {
                UnOp::Neg => {
                    let ty = match num_class(a.ty) {
                        Num::Int(_) => Ty::Int,
                        Num::Dec(s) => Ty::Decimal(s),
                        Num::Dbl => Ty::Double,
                    };
                    t(ty, Node::Neg(bx(a)))
                }
                UnOp::Not => t(Ty::Int, Node::Not(bx(a))),
                UnOp::BitNot => {
                    if a.ty.is_str() && a.ty.is_binary() {
                        let k = a.ty.collation().1;
                        t(Ty::Str(Collation::Binary, k), Node::BitNot(bx(a), true))
                    } else {
                        t(Ty::UInt, Node::BitNot(bx(a), false))
                    }
                }
            }
        })
    }

    #[inline(never)]
    fn b_is(&self, e: &Expr) -> Result<Typed, BindError> {
        let Expr::Is(a, w, neg) = e else {
            unreachable!("nodo Is")
        };
        Ok(t(Ty::Int, Node::Is(bx(self.bind(a)?), *w, *neg)))
    }

    #[inline(never)]
    fn b_between(&self, e: &Expr) -> Result<Typed, BindError> {
        let Expr::Between { e, lo, hi, negated } = e else {
            unreachable!("nodo Between")
        };
        Ok({
            let (e, lo, hi) = (self.bind(e)?, self.bind(lo)?, self.bind(hi)?);
            let cmp = (cmp_mode(e.ty, lo.ty)?, cmp_mode(e.ty, hi.ty)?);
            t(
                Ty::Int,
                Node::Between {
                    e: bx(e),
                    lo: bx(lo),
                    hi: bx(hi),
                    cmp,
                    negated: *negated,
                },
            )
        })
    }

    #[inline(never)]
    fn b_in(&self, e: &Expr) -> Result<Typed, BindError> {
        let Expr::In { e, list, negated } = e else {
            unreachable!("nodo In")
        };
        Ok({
            let e = self.bind(e)?;
            let mut items = Vec::with_capacity(list.len());
            for x in list {
                let x = self.bind(x)?;
                items.push((cmp_mode(e.ty, x.ty)?, x));
            }
            t(
                Ty::Int,
                Node::In {
                    e: bx(e),
                    list: items,
                    negated: *negated,
                },
            )
        })
    }

    #[inline(never)]
    fn b_like(&self, e: &Expr) -> Result<Typed, BindError> {
        let Expr::Like {
            e,
            pat,
            escape,
            negated,
        } = e
        else {
            unreachable!("nodo Like")
        };
        Ok({
            let (e, pat) = (self.bind(e)?, self.bind(pat)?);
            let coll = aggregate(e.ty.collation(), pat.ty.collation())?.0;
            let escape = match escape.as_deref() {
                None => Some('\\'),
                Some(Expr::Lit(Lit::Str(s))) => {
                    let mut cs = s.chars();
                    match (cs.next(), cs.next()) {
                        (None, _) => None,
                        (Some(c), None) => Some(c),
                        _ => return Err(BindError::Escape),
                    }
                }
                Some(_) => return Err(BindError::Escape),
            };
            t(
                Ty::Int,
                Node::Like {
                    e: bx(e),
                    pat: bx(pat),
                    escape,
                    coll,
                    negated: *negated,
                },
            )
        })
    }

    #[inline(never)]
    fn b_case(&self, e: &Expr) -> Result<Typed, BindError> {
        let Expr::Case {
            operand,
            whens,
            otherwise,
        } = e
        else {
            unreachable!("nodo Case")
        };
        Ok({
            let operand = operand.as_deref().map(|x| self.bind(x)).transpose()?;
            let mut out = Vec::with_capacity(whens.len());
            let mut tys = Vec::new();
            for (w, th) in whens {
                let w = self.bind(w)?;
                let th = self.bind(th)?;
                let cmp = match &operand {
                    Some(o) => Some(cmp_mode(o.ty, w.ty)?),
                    None => None,
                };
                tys.push(th.ty);
                out.push((cmp, w, th));
            }
            let otherwise = otherwise.as_deref().map(|x| self.bind(x)).transpose()?;
            if let Some(o) = &otherwise {
                tys.push(o.ty);
            }
            t(
                common(&tys)?,
                Node::Case {
                    operand: operand.map(bx),
                    whens: out,
                    otherwise: otherwise.map(bx),
                },
            )
        })
    }

    #[inline(never)]
    fn b_cast(&self, e: &Expr) -> Result<Typed, BindError> {
        let Expr::Cast(a, ct) = e else {
            unreachable!("nodo Cast")
        };
        Ok({
            let a = self.bind(a)?;
            let ty = match ct {
                CastType::Signed => Ty::Int,
                CastType::Unsigned => Ty::UInt,
                CastType::Decimal(_, s) => Ty::Decimal(*s),
                CastType::Double => Ty::Double,
                CastType::Char(_) => Ty::Str(CONNECTION_COLLATION, Coercibility::Implicit),
                CastType::Binary(_) => Ty::Str(Collation::Binary, Coercibility::Implicit),
                CastType::Date => Ty::Date,
                CastType::DateTime(f) => Ty::DateTime(*f),
                CastType::Time(f) => Ty::Time(*f),
            };
            t(ty, Node::Cast(bx(a), *ct))
        })
    }

    fn binary(&self, op: BinOp, a: &Expr, b: &Expr) -> Result<Typed, BindError> {
        let (a, b) = (self.bind(a)?, self.bind(b)?);
        if op.is_comparison() {
            let cmp = cmp_mode(a.ty, b.ty)?;
            return Ok(t(Ty::Int, Node::Cmp(op, cmp, bx(a), bx(b))));
        }
        match op {
            BinOp::And | BinOp::Or | BinOp::Xor => Ok(t(Ty::Int, Node::Logic(op, bx(a), bx(b)))),
            BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor => {
                let binary = a.ty.is_str() && a.ty.is_binary() && b.ty.is_str() && b.ty.is_binary();
                let ty = if binary {
                    Ty::Str(
                        Collation::Binary,
                        a.ty.collation().1.min(b.ty.collation().1),
                    )
                } else {
                    Ty::UInt
                };
                Ok(t(ty, Node::Bit(op, bx(a), bx(b), binary)))
            }
            BinOp::Shl | BinOp::Shr => {
                let binary = a.ty.is_str() && a.ty.is_binary();
                let ty = if binary {
                    Ty::Str(Collation::Binary, a.ty.collation().1)
                } else {
                    Ty::UInt
                };
                Ok(t(ty, Node::Bit(op, bx(a), bx(b), binary)))
            }
            _ => {
                let (x, y) = (num_class(a.ty), num_class(b.ty));
                let scale = |c: Num| if let Num::Dec(s) = c { s } else { 0 };
                let ty = match op {
                    BinOp::Add | BinOp::Sub | BinOp::Mul => match (x, y) {
                        (Num::Dbl, _) | (_, Num::Dbl) => Ty::Double,
                        (Num::Int(u), Num::Int(v)) => {
                            if u || v {
                                Ty::UInt
                            } else {
                                Ty::Int
                            }
                        }
                        _ if op == BinOp::Mul => Ty::Decimal((scale(x) + scale(y)).min(30)),
                        _ => Ty::Decimal(scale(x).max(scale(y))),
                    },
                    BinOp::Div => match (x, y) {
                        (Num::Dbl, _) | (_, Num::Dbl) => Ty::Double,
                        _ => Ty::Decimal(
                            (scale(x) + kabi_types::decimal::DIV_PRECISION_INCREMENT).min(30),
                        ),
                    },
                    BinOp::IntDiv => match (x, y) {
                        (Num::Int(true), _) | (_, Num::Int(true)) => Ty::UInt,
                        _ => Ty::Int,
                    },
                    BinOp::Mod => match (x, y) {
                        (Num::Dbl, _) | (_, Num::Dbl) => Ty::Double,
                        (Num::Int(u), Num::Int(_)) => {
                            if u {
                                Ty::UInt
                            } else {
                                Ty::Int
                            }
                        }
                        _ => Ty::Decimal(scale(x).max(scale(y))),
                    },
                    _ => unreachable!("operadores tratados arriba"),
                };
                Ok(t(ty, Node::Arith(op, bx(a), bx(b))))
            }
        }
    }

    fn func(&self, f: Func, args: &[Expr]) -> Result<Typed, BindError> {
        use Func::*;
        // Precisión de segundos de NOW(fsp) y parecidas: entero literal de 0 a 6.
        if matches!(f, Now | SysDate | CurTime | UtcTimestamp)
            && let Some(a) = args.first()
            && !matches!(const_int(a), Some(0..=6))
        {
            return Err(BindError::Precision);
        }
        let bound: Vec<Typed> = args
            .iter()
            .map(|a| self.bind(a))
            .collect::<Result<_, _>>()?;
        func_type(f, args, bound)
    }
}

/// Tipo de una función con sus argumentos ya enlazados.
#[inline(never)]
fn func_type(f: Func, args: &[Expr], bound: Vec<Typed>) -> Result<Typed, BindError> {
    use Func::*;
    {
        let fsp = args.first().and_then(const_int).unwrap_or(0) as u8;
        let round_digits = args.get(1).and_then(const_int);
        let tys: Vec<Ty> = bound.iter().map(|a| a.ty).collect();
        let str_of = |tys: &[Ty]| -> Result<Ty, BindError> {
            let (c, k) = aggregate_all(tys.iter().copied())?;
            Ok(Ty::Str(c, k))
        };
        let numeric = |t: Ty| match num_class(t) {
            Num::Int(false) => Ty::Int,
            Num::Int(true) => Ty::UInt,
            Num::Dec(s) => Ty::Decimal(s),
            Num::Dbl => Ty::Double,
        };
        let mut cmp = None;
        let ty = match f {
            Abs => numeric(tys[0]),
            Ceil | Floor => match numeric(tys[0]) {
                Ty::Decimal(_) => Ty::Decimal(0),
                other => other,
            },
            Round | Truncate => match numeric(tys[0]) {
                Ty::Decimal(s) => Ty::Decimal(match (args.len(), round_digits) {
                    (1, _) => 0,
                    (_, Some(d)) => d.clamp(0, i128::from(s)) as u8,
                    (_, None) => s,
                }),
                other => other,
            },
            Sign | Length | CharLength | Year | Month | Day | Hour | Minute | Second => Ty::Int,
            Greatest | Least | Coalesce | IfNull => common(&tys)?,
            If => common(&tys[1..])?,
            NullIf => {
                cmp = Some(cmp_mode(tys[0], tys[1])?);
                tys[0]
            }
            Concat | ConcatWs => str_of(&tys)?,
            Lower | Upper | LTrim | RTrim | Left | Right | Substring => str_of(&tys[..1])?,
            Trim(_) | Replace => str_of(&tys)?,
            DateOf => Ty::Date,
            Now | SysDate | UtcTimestamp => Ty::DateTime(fsp),
            CurDate => Ty::Date,
            CurTime => Ty::Time(fsp),
            UnixTimestamp | FoundRows | RowCount => Ty::Int,
            Rand => Ty::Double,
            Uuid => Ty::Str(CONNECTION_COLLATION, Coercibility::Coercible),
            User | CurrentUser | Database => Ty::Str(CONNECTION_COLLATION, Coercibility::SysConst),
            UuidShort | ConnectionId | LastInsertId => Ty::UInt,
        };
        Ok(t(ty, Node::Func(f, bound, cmp)))
    }
}
