//! Evaluación con la semántica de MySQL 8.4: lógica de tres valores, aritmética que
//! detecta los desbordamientos (1690), división por cero que da `NULL` con aviso, y
//! modo estricto, en el que los avisos son errores (para las escrituras).

use super::bind::{Cmp, Node, Ty, Typed};
use super::convert::{
    clamp_i64, coerce, shown, to_bool, to_bytes, to_datetime, to_dec, to_f64, to_int, to_time,
    to_u64,
};
use super::{BinOp, CastType, Func, IsWhat, MAX_STRING, TrimSide};
use kabi_types::decimal::DIV_PRECISION_INCREMENT;
use kabi_types::{Collation, ColumnType, DateTime, Decimal, Value, uca};
use std::cmp::Ordering;
use std::fmt;

/// Avisos que se guardan como mucho (el `max_error_count` de MySQL).
pub const MAX_WARNINGS: usize = 1024;

/// Aviso de la evaluación.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// División por cero (`ER_DIVISION_BY_ZERO`, 1365).
    DivisionByZero,
    /// Valor que no se pudo convertir entero (`ER_TRUNCATED_WRONG_VALUE`, 1292).
    Truncated {
        /// Tipo al que se convertía.
        ty: &'static str,
        /// El valor, recortado.
        value: String,
    },
    /// Valor fuera del rango del tipo, saturado (`ER_WARN_DATA_OUT_OF_RANGE`, 1264).
    OutOfRange,
    /// Bytes que no son utf8mb4 válido (`ER_INVALID_CHARACTER_STRING`, 1300).
    InvalidString,
    /// Resultado de texto mayor que [`MAX_STRING`] (`ER_WARN_ALLOWED_PACKET_OVERFLOWED`,
    /// 1301).
    TooLong,
}

impl Warning {
    /// Código de MySQL.
    pub fn code(&self) -> u16 {
        match self {
            Warning::DivisionByZero => 1365,
            Warning::Truncated { .. } => 1292,
            Warning::OutOfRange => 1264,
            Warning::InvalidString => 1300,
            Warning::TooLong => 1301,
        }
    }
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Warning::DivisionByZero => f.write_str("división por cero"),
            Warning::Truncated { ty, value } => write!(f, "valor {ty} incorrecto: '{value}'"),
            Warning::OutOfRange => f.write_str("valor fuera de rango"),
            Warning::InvalidString => f.write_str("cadena utf8mb4 no válida"),
            Warning::TooLong => write!(f, "el resultado supera {MAX_STRING} bytes"),
        }
    }
}

/// Error de evaluación.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalError {
    /// Desbordamiento (`ER_DATA_OUT_OF_RANGE`, 1690): `BIGINT`, `BIGINT UNSIGNED`,
    /// `DECIMAL` o `DOUBLE`.
    Overflow(&'static str),
    /// Aviso convertido en error por el modo estricto.
    Strict(Warning),
    /// Función que depende de la sesión, del reloj o del azar: la evalúa la capa SQL.
    Nondeterministic(Func),
    /// Operandos binarios de distinta longitud (`ER_INVALID_BITWISE_OPERANDS_SIZE`, 3513).
    BitwiseSize,
}

impl EvalError {
    /// Código de MySQL.
    pub fn code(&self) -> u16 {
        match self {
            EvalError::Overflow(_) => 1690,
            EvalError::Strict(w) => w.code(),
            EvalError::Nondeterministic(_) => 3814,
            EvalError::BitwiseSize => 3513,
        }
    }
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvalError::Overflow(t) => write!(f, "valor {t} fuera de rango"),
            EvalError::Strict(w) => write!(f, "{w}"),
            EvalError::Nondeterministic(func) => {
                write!(f, "{} no se puede evaluar aquí", func.name())
            }
            EvalError::BitwiseSize => {
                f.write_str("los operandos binarios de un operador de bits deben medir lo mismo")
            }
        }
    }
}

impl std::error::Error for EvalError {}

/// Contexto de una evaluación: modo estricto y avisos.
#[derive(Debug, Clone, Default)]
pub struct Ctx {
    /// Modo estricto: los avisos son errores (para `INSERT`, `UPDATE` y `CHECK`).
    pub strict: bool,
    warnings: Vec<Warning>,
    total: usize,
}

impl Ctx {
    /// Contexto nuevo.
    pub fn new(strict: bool) -> Self {
        Self {
            strict,
            ..Self::default()
        }
    }

    /// Avisos guardados (como mucho [`MAX_WARNINGS`]).
    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }

    /// Avisos emitidos, guardados o no.
    pub fn warning_count(&self) -> usize {
        self.total
    }

    /// Emite un aviso, o lo devuelve como error en modo estricto.
    pub fn warn(&mut self, w: Warning) -> Result<(), EvalError> {
        if self.strict {
            return Err(EvalError::Strict(w));
        }
        self.total += 1;
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(w);
        }
        Ok(())
    }
}

type R = Result<Value, EvalError>;

fn int(b: bool) -> Value {
    Value::Int(i64::from(b))
}

fn tri(b: Option<bool>) -> Value {
    b.map(int).unwrap_or(Value::Null)
}

/// Comparación de dos cadenas en una colación.
pub(crate) fn cmp_str(coll: Collation, a: &[u8], b: &[u8]) -> Ordering {
    if coll == Collation::Utf8mb4AiCi
        && let (Ok(x), Ok(y)) = (std::str::from_utf8(a), std::str::from_utf8(b))
    {
        let (mut ka, mut kb) = (Vec::new(), Vec::new());
        uca::sort_key(x, &mut ka);
        uca::sort_key(y, &mut kb);
        return ka.cmp(&kb);
    }
    a.cmp(b)
}

/// Compara dos valores según `cmp`; `None` si alguno es `NULL` o no se puede convertir.
pub(crate) fn compare(
    cmp: Cmp,
    (x, tx): (&Value, Ty),
    (y, ty): (&Value, Ty),
    cx: &mut Ctx,
) -> Result<Option<Ordering>, EvalError> {
    if *x == Value::Null || *y == Value::Null {
        return Ok(None);
    }
    Ok(match cmp {
        Cmp::Int => match (to_int(x, tx, cx)?, to_int(y, ty, cx)?) {
            (Some(a), Some(b)) => Some(a.cmp(&b)),
            _ => None,
        },
        Cmp::Decimal => match (to_dec(x, tx, cx)?, to_dec(y, ty, cx)?) {
            (Some(a), Some(b)) => Some(a.cmp_value(&b)),
            _ => None,
        },
        Cmp::Double => match (to_f64(x, tx, cx)?, to_f64(y, ty, cx)?) {
            (Some(a), Some(b)) => a.partial_cmp(&b),
            _ => None,
        },
        Cmp::Str(coll) => match (to_bytes(x, tx), to_bytes(y, ty)) {
            (Some(a), Some(b)) => Some(cmp_str(coll, &a, &b)),
            _ => None,
        },
        Cmp::DateTime => match (to_datetime(x, tx, cx)?, to_datetime(y, ty, cx)?) {
            (Some(a), Some(b)) => Some(a.epoch_micros().cmp(&b.epoch_micros())),
            _ => None,
        },
        Cmp::Time => match (to_time(x, tx, cx)?, to_time(y, ty, cx)?) {
            (Some(a), Some(b)) => Some(a.cmp(&b)),
            _ => None,
        },
    })
}

fn holds(op: BinOp, o: Ordering) -> bool {
    match op {
        BinOp::Eq | BinOp::NullSafeEq => o == Ordering::Equal,
        BinOp::Ne => o != Ordering::Equal,
        BinOp::Lt => o == Ordering::Less,
        BinOp::Le => o != Ordering::Greater,
        BinOp::Gt => o == Ordering::Greater,
        BinOp::Ge => o != Ordering::Less,
        _ => unreachable!("no es una comparación"),
    }
}

fn int_result(n: i128, ty: Ty) -> R {
    match ty {
        Ty::UInt => u64::try_from(n)
            .map(Value::UInt)
            .map_err(|_| EvalError::Overflow("BIGINT UNSIGNED")),
        _ => i64::try_from(n)
            .map(Value::Int)
            .map_err(|_| EvalError::Overflow("BIGINT")),
    }
}

fn double_result(x: f64) -> R {
    if x.is_finite() {
        Ok(Value::Double(if x == 0.0 { 0.0 } else { x }))
    } else {
        Err(EvalError::Overflow("DOUBLE"))
    }
}

fn dec_result(d: Option<Decimal>, scale: u8) -> R {
    d.map(|d| Value::Decimal(d.fit_scale(scale)))
        .ok_or(EvalError::Overflow("DECIMAL"))
}

/// Resultado de texto: comprueba el límite de longitud y, si no es binario, que sea
/// utf8mb4 válido.
fn str_result(b: Vec<u8>, ty: Ty, cx: &mut Ctx) -> R {
    if b.len() > MAX_STRING {
        cx.warn(Warning::TooLong)?;
        return Ok(Value::Null);
    }
    if !ty.is_binary() && std::str::from_utf8(&b).is_err() {
        cx.warn(Warning::InvalidString)?;
        return Ok(Value::Null);
    }
    Ok(Value::Bytes(b))
}

/// Unidades de una cadena: bytes si es binaria, caracteres si no.
enum Units {
    Bytes(Vec<u8>),
    Chars(Vec<char>),
}

impl Units {
    fn new(b: Vec<u8>, binary: bool) -> Option<Units> {
        if binary {
            return Some(Units::Bytes(b));
        }
        String::from_utf8(b)
            .ok()
            .map(|s| Units::Chars(s.chars().collect()))
    }

    fn len(&self) -> usize {
        match self {
            Units::Bytes(b) => b.len(),
            Units::Chars(c) => c.len(),
        }
    }

    fn slice(&self, from: usize, to: usize) -> Vec<u8> {
        match self {
            Units::Bytes(b) => b[from..to].to_vec(),
            Units::Chars(c) => c[from..to].iter().collect::<String>().into_bytes(),
        }
    }
}

/// `LIKE` con `%`, `_` y carácter de escape, comparando carácter a carácter con la
/// colación (byte a byte si es binaria). Sin retroceso exponencial: O(n·m).
pub(crate) fn like(s: &[u8], p: &[u8], escape: Option<char>, coll: Collation) -> bool {
    #[derive(Clone, PartialEq)]
    enum T {
        Any,
        One,
        Lit(u32),
    }
    let units = |b: &[u8]| -> Vec<u32> {
        match (coll, std::str::from_utf8(b)) {
            (Collation::Binary, _) | (_, Err(_)) => b.iter().map(|&x| u32::from(x)).collect(),
            (_, Ok(s)) => s.chars().map(u32::from).collect(),
        }
    };
    let binary_units = coll == Collation::Binary
        || std::str::from_utf8(s).is_err()
        || std::str::from_utf8(p).is_err();
    let su = if binary_units {
        s.iter().map(|&x| u32::from(x)).collect()
    } else {
        units(s)
    };
    let pu = if binary_units {
        p.iter().map(|&x| u32::from(x)).collect()
    } else {
        units(p)
    };
    let esc = escape.map(u32::from);
    let mut pat = Vec::with_capacity(pu.len());
    let mut i = 0;
    while i < pu.len() {
        let c = pu[i];
        if Some(c) == esc && i + 1 < pu.len() {
            pat.push(T::Lit(pu[i + 1]));
            i += 2;
            continue;
        }
        match c {
            0x25 => {
                if pat.last() != Some(&T::Any) {
                    pat.push(T::Any);
                }
            }
            0x5F => pat.push(T::One),
            _ => pat.push(T::Lit(c)),
        }
        i += 1;
    }
    let ai = coll == Collation::Utf8mb4AiCi && !binary_units;
    let key = |c: u32| -> Vec<u8> {
        let mut k = Vec::new();
        if let Some(ch) = char::from_u32(c) {
            uca::sort_key(ch.encode_utf8(&mut [0; 4]), &mut k);
        }
        k
    };
    let skeys: Vec<Vec<u8>> = if ai {
        su.iter().map(|&c| key(c)).collect()
    } else {
        Vec::new()
    };
    let pkeys: Vec<Vec<u8>> = if ai {
        pat.iter()
            .map(|t| {
                if let T::Lit(c) = t {
                    key(*c)
                } else {
                    Vec::new()
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let eq = |pi: usize, si: usize| -> bool {
        match &pat[pi] {
            T::Lit(c) => {
                if ai {
                    pkeys[pi] == skeys[si]
                } else {
                    *c == su[si]
                }
            }
            T::One => true,
            T::Any => false,
        }
    };
    let (mut si, mut pi) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while si < su.len() {
        if pi < pat.len() && pat[pi] != T::Any && eq(pi, si) {
            si += 1;
            pi += 1;
        } else if pi < pat.len() && pat[pi] == T::Any {
            star = Some((pi + 1, si));
            pi += 1;
        } else if let Some((sp, ss)) = star {
            pi = sp;
            si = ss + 1;
            star = Some((sp, ss + 1));
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == T::Any {
        pi += 1;
    }
    pi == pat.len()
}

fn pow10(k: u32) -> Decimal {
    Decimal::parse(&format!("1{}", "0".repeat(k as usize))).expect("potencia de diez")
}

impl Typed {
    /// Evalúa la expresión para una fila (los valores en el orden del esquema).
    pub fn eval(&self, row: &[Value], cx: &mut Ctx) -> R {
        let v = self.eval_inner(row, cx)?;
        debug_assert!(self.ty.admits(&v), "{:?} no admite {v:?}", self.ty);
        Ok(v)
    }

    /// Valor de verdad para una fila: `None` si es desconocido (`NULL`). Es lo que
    /// comprueba un `CHECK` o un `WHERE`.
    pub fn truth(&self, row: &[Value], cx: &mut Ctx) -> Result<Option<bool>, EvalError> {
        let v = self.eval(row, cx)?;
        crate::convert::to_bool(&v, self.ty, cx)
    }

    fn eval_inner(&self, row: &[Value], cx: &mut Ctx) -> R {
        match &self.node {
            Node::Const(v) => Ok(v.clone()),
            Node::Col(i) => Ok(match row.get(*i) {
                None => Value::Null,
                Some(Value::Timestamp(n)) => DateTime::from_epoch_micros(*n)
                    .map(Value::DateTime)
                    .unwrap_or(Value::Null),
                Some(v) => v.clone(),
            }),
            Node::Neg(..) => self.ev_neg(row, cx),
            Node::Not(..) => self.ev_not(row, cx),
            Node::BitNot(..) => self.ev_bit_not(row, cx),
            Node::Arith(op, a, b) => self.arith(*op, a, b, row, cx),
            Node::Cmp(..) => self.ev_cmp(row, cx),
            Node::Logic(..) => self.ev_logic(row, cx),
            Node::Bit(..) => self.ev_bit(row, cx),
            Node::Is(..) => self.ev_is(row, cx),
            Node::Between { .. } => self.ev_between(row, cx),
            Node::In { .. } => self.ev_in(row, cx),
            Node::Like { .. } => self.ev_like(row, cx),
            Node::Case { .. } => self.ev_case(row, cx),
            Node::Func(f, args, cmp) => self.func(*f, args, *cmp, row, cx),
            Node::Cast(..) => self.ev_cast(row, cx),
            Node::Collate(a) => {
                let x = a.eval(row, cx)?;
                match to_bytes(&x, a.ty) {
                    None => Ok(Value::Null),
                    Some(b) => str_result(b, self.ty, cx),
                }
            }
        }
    }

    #[inline(never)]
    fn ev_neg(&self, row: &[Value], cx: &mut Ctx) -> R {
        let Node::Neg(a) = &self.node else {
            unreachable!("nodo Neg")
        };
        let x = a.eval(row, cx)?;
        if x == Value::Null {
            return Ok(Value::Null);
        }
        match self.ty {
            Ty::Int => int_result(-to_int(&x, a.ty, cx)?.unwrap_or(0), Ty::Int),
            Ty::Decimal(s) => dec_result(to_dec(&x, a.ty, cx)?.map(|d| d.neg()), s),
            _ => double_result(-to_f64(&x, a.ty, cx)?.unwrap_or(0.0)),
        }
    }

    #[inline(never)]
    fn ev_not(&self, row: &[Value], cx: &mut Ctx) -> R {
        let Node::Not(a) = &self.node else {
            unreachable!("nodo Not")
        };
        let x = a.eval(row, cx)?;
        Ok(tri(to_bool(&x, a.ty, cx)?.map(|b| !b)))
    }

    #[inline(never)]
    fn ev_bit_not(&self, row: &[Value], cx: &mut Ctx) -> R {
        let Node::BitNot(a, binary) = &self.node else {
            unreachable!("nodo BitNot")
        };
        let x = a.eval(row, cx)?;
        if x == Value::Null {
            return Ok(Value::Null);
        }
        if *binary {
            let b = to_bytes(&x, a.ty).unwrap_or_default();
            return Ok(Value::Bytes(b.iter().map(|x| !x).collect()));
        }
        Ok(to_u64(&x, a.ty, cx)?
            .map(|n| Value::UInt(!n))
            .unwrap_or(Value::Null))
    }

    #[inline(never)]
    fn ev_cmp(&self, row: &[Value], cx: &mut Ctx) -> R {
        let Node::Cmp(op, cmp, a, b) = &self.node else {
            unreachable!("nodo Cmp")
        };
        let x = a.eval(row, cx)?;
        let y = b.eval(row, cx)?;
        if *op == BinOp::NullSafeEq {
            return Ok(match (x == Value::Null, y == Value::Null) {
                (true, true) => int(true),
                (true, false) | (false, true) => int(false),
                _ => int(compare(*cmp, (&x, a.ty), (&y, b.ty), cx)? == Some(Ordering::Equal)),
            });
        }
        Ok(tri(
            compare(*cmp, (&x, a.ty), (&y, b.ty), cx)?.map(|o| holds(*op, o))
        ))
    }

    #[inline(never)]
    fn ev_logic(&self, row: &[Value], cx: &mut Ctx) -> R {
        let Node::Logic(op, a, b) = &self.node else {
            unreachable!("nodo Logic")
        };
        let x = a.eval(row, cx)?;
        let p = to_bool(&x, a.ty, cx)?;
        match (op, p) {
            (BinOp::And, Some(false)) => return Ok(int(false)),
            (BinOp::Or, Some(true)) => return Ok(int(true)),
            _ => {}
        }
        let y = b.eval(row, cx)?;
        let q = to_bool(&y, b.ty, cx)?;
        Ok(match op {
            BinOp::And => match (p, q) {
                (_, Some(false)) => int(false),
                (Some(true), Some(true)) => int(true),
                _ => Value::Null,
            },
            BinOp::Or => match (p, q) {
                (_, Some(true)) => int(true),
                (Some(false), Some(false)) => int(false),
                _ => Value::Null,
            },
            _ => match (p, q) {
                (Some(p), Some(q)) => int(p != q),
                _ => Value::Null,
            },
        })
    }

    #[inline(never)]
    fn ev_bit(&self, row: &[Value], cx: &mut Ctx) -> R {
        let Node::Bit(op, a, b, binary) = &self.node else {
            unreachable!("nodo Bit")
        };
        let x = a.eval(row, cx)?;
        let y = b.eval(row, cx)?;
        if x == Value::Null || y == Value::Null {
            return Ok(Value::Null);
        }
        if *binary {
            return self.bit_bytes(*op, (&x, a.ty), (&y, b.ty), cx);
        }
        let (Some(p), Some(q)) = (to_u64(&x, a.ty, cx)?, to_u64(&y, b.ty, cx)?) else {
            return Ok(Value::Null);
        };
        Ok(Value::UInt(match op {
            BinOp::BitAnd => p & q,
            BinOp::BitOr => p | q,
            BinOp::BitXor => p ^ q,
            BinOp::Shl => p.checked_shl(q.min(64) as u32).unwrap_or(0),
            _ => p.checked_shr(q.min(64) as u32).unwrap_or(0),
        }))
    }

    #[inline(never)]
    fn ev_is(&self, row: &[Value], cx: &mut Ctx) -> R {
        let Node::Is(a, what, negated) = &self.node else {
            unreachable!("nodo Is")
        };
        let x = a.eval(row, cx)?;
        let r = match what {
            IsWhat::Null => x == Value::Null,
            IsWhat::Unknown => to_bool(&x, a.ty, cx)?.is_none(),
            IsWhat::True => to_bool(&x, a.ty, cx)? == Some(true),
            IsWhat::False => to_bool(&x, a.ty, cx)? == Some(false),
        };
        Ok(int(r != *negated))
    }

    #[inline(never)]
    fn ev_between(&self, row: &[Value], cx: &mut Ctx) -> R {
        let Node::Between {
            e,
            lo,
            hi,
            cmp,
            negated,
        } = &self.node
        else {
            unreachable!("nodo Between")
        };
        let x = e.eval(row, cx)?;
        let l = lo.eval(row, cx)?;
        let h = hi.eval(row, cx)?;
        let ge = compare(cmp.0, (&x, e.ty), (&l, lo.ty), cx)?.map(|o| o != Ordering::Less);
        let le = compare(cmp.1, (&x, e.ty), (&h, hi.ty), cx)?.map(|o| o != Ordering::Greater);
        let r = match (ge, le) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        };
        Ok(tri(if *negated { r.map(|b| !b) } else { r }))
    }

    #[inline(never)]
    fn ev_in(&self, row: &[Value], cx: &mut Ctx) -> R {
        let Node::In { e, list, negated } = &self.node else {
            unreachable!("nodo In")
        };
        let x = e.eval(row, cx)?;
        let mut unknown = false;
        let mut found = false;
        for (cmp, item) in list {
            let y = item.eval(row, cx)?;
            match compare(*cmp, (&x, e.ty), (&y, item.ty), cx)? {
                Some(Ordering::Equal) => {
                    found = true;
                    break;
                }
                Some(_) => {}
                None => unknown = true,
            }
        }
        let r = if found {
            Some(true)
        } else if unknown {
            None
        } else {
            Some(false)
        };
        Ok(tri(if *negated { r.map(|b| !b) } else { r }))
    }

    #[inline(never)]
    fn ev_like(&self, row: &[Value], cx: &mut Ctx) -> R {
        let Node::Like {
            e,
            pat,
            escape,
            coll,
            negated,
        } = &self.node
        else {
            unreachable!("nodo Like")
        };
        let x = e.eval(row, cx)?;
        let p = pat.eval(row, cx)?;
        let (Some(s), Some(p)) = (to_bytes(&x, e.ty), to_bytes(&p, pat.ty)) else {
            return Ok(Value::Null);
        };
        Ok(int(like(&s, &p, *escape, *coll) != *negated))
    }

    #[inline(never)]
    fn ev_case(&self, row: &[Value], cx: &mut Ctx) -> R {
        let Node::Case {
            operand,
            whens,
            otherwise,
        } = &self.node
        else {
            unreachable!("nodo Case")
        };
        let op = match operand {
            Some(o) => Some((o.eval(row, cx)?, o.ty)),
            None => None,
        };
        for (cmp, w, then) in whens {
            let wv = w.eval(row, cx)?;
            let hit = match (&op, cmp) {
                (Some((ov, oty)), Some(cmp)) => {
                    compare(*cmp, (ov, *oty), (&wv, w.ty), cx)? == Some(Ordering::Equal)
                }
                _ => to_bool(&wv, w.ty, cx)? == Some(true),
            };
            if hit {
                let v = then.eval(row, cx)?;
                return coerce(v, then.ty, self.ty, cx);
            }
        }
        match otherwise {
            Some(o) => {
                let v = o.eval(row, cx)?;
                coerce(v, o.ty, self.ty, cx)
            }
            None => Ok(Value::Null),
        }
    }

    #[inline(never)]
    fn ev_cast(&self, row: &[Value], cx: &mut Ctx) -> R {
        let Node::Cast(a, ct) = &self.node else {
            unreachable!("nodo Cast")
        };
        let x = a.eval(row, cx)?;
        self.cast(x, a.ty, *ct, cx)
    }

    fn arith(&self, op: BinOp, a: &Typed, b: &Typed, row: &[Value], cx: &mut Ctx) -> R {
        let x = a.eval(row, cx)?;
        if x == Value::Null {
            // MySQL evalúa los dos operandos; el segundo puede emitir avisos o errores.
            b.eval(row, cx)?;
            return Ok(Value::Null);
        }
        let y = b.eval(row, cx)?;
        if y == Value::Null {
            return Ok(Value::Null);
        }
        self.arith_apply(op, (&x, a.ty), (&y, b.ty), cx)
    }

    #[inline(never)]
    fn arith_apply(
        &self,
        op: BinOp,
        (x, xt): (&Value, Ty),
        (y, yt): (&Value, Ty),
        cx: &mut Ctx,
    ) -> R {
        let (x, y) = (x.clone(), y.clone());
        match (op, self.ty) {
            (BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Mod, Ty::Int | Ty::UInt)
            | (BinOp::IntDiv, _)
                if matches!(
                    (super::bind::num_class(xt), super::bind::num_class(yt)),
                    (super::bind::Num::Int(_), super::bind::Num::Int(_))
                ) =>
            {
                let p = to_int(&x, xt, cx)?.unwrap_or(0);
                let q = to_int(&y, yt, cx)?.unwrap_or(0);
                let n = match op {
                    BinOp::Add => p + q,
                    BinOp::Sub => p - q,
                    BinOp::Mul => p.checked_mul(q).ok_or(EvalError::Overflow("BIGINT"))?,
                    _ if q == 0 => {
                        cx.warn(Warning::DivisionByZero)?;
                        return Ok(Value::Null);
                    }
                    BinOp::IntDiv => p / q,
                    _ => p % q,
                };
                int_result(n, self.ty)
            }
            (BinOp::IntDiv, _) => {
                let (Some(p), Some(q)) = (to_dec(&x, xt, cx)?, to_dec(&y, yt, cx)?) else {
                    return Ok(Value::Null);
                };
                if q.is_zero() {
                    cx.warn(Warning::DivisionByZero)?;
                    return Ok(Value::Null);
                }
                let quot = p
                    .div(&q, 30)
                    .ok_or(EvalError::Overflow("DECIMAL"))?
                    .truncate(0);
                let n = quot.to_i128().ok_or(EvalError::Overflow("BIGINT"))?;
                int_result(n, self.ty)
            }
            (_, Ty::Double) => {
                let p = to_f64(&x, xt, cx)?.unwrap_or(0.0);
                let q = to_f64(&y, yt, cx)?.unwrap_or(0.0);
                if matches!(op, BinOp::Div | BinOp::Mod) && q == 0.0 {
                    cx.warn(Warning::DivisionByZero)?;
                    return Ok(Value::Null);
                }
                double_result(match op {
                    BinOp::Add => p + q,
                    BinOp::Sub => p - q,
                    BinOp::Mul => p * q,
                    BinOp::Div => p / q,
                    _ => p % q,
                })
            }
            (_, Ty::Decimal(s)) => {
                let (Some(p), Some(q)) = (to_dec(&x, xt, cx)?, to_dec(&y, yt, cx)?) else {
                    return Ok(Value::Null);
                };
                if matches!(op, BinOp::Div | BinOp::Mod) && q.is_zero() {
                    cx.warn(Warning::DivisionByZero)?;
                    return Ok(Value::Null);
                }
                let r = match op {
                    BinOp::Add => p.add(&q),
                    BinOp::Sub => p.sub(&q),
                    BinOp::Mul => p.mul(&q),
                    BinOp::Div => p.div(&q, DIV_PRECISION_INCREMENT),
                    _ => {
                        // p - q × trunc(p / q): el signo es el del dividendo.
                        let t = p.div(&q, 30).map(|t| t.truncate(0));
                        t.and_then(|t| t.mul(&q)).and_then(|m| p.sub(&m))
                    }
                };
                dec_result(r, s)
            }
            _ => unreachable!("tipo aritmético {:?}", self.ty),
        }
    }

    fn bit_bytes(&self, op: BinOp, x: (&Value, Ty), y: (&Value, Ty), cx: &mut Ctx) -> R {
        let p = to_bytes(x.0, x.1).unwrap_or_default();
        if matches!(op, BinOp::Shl | BinOp::Shr) {
            let n = to_u64(y.0, y.1, cx)?.unwrap_or(0);
            let bits = p.len() as u64 * 8;
            let mut out = vec![0u8; p.len()];
            if n < bits {
                for i in 0..bits {
                    // Bit i contando desde el más significativo.
                    let src = if op == BinOp::Shl {
                        i + n
                    } else {
                        i.wrapping_sub(n)
                    };
                    if src < bits {
                        let (sb, so) = ((src / 8) as usize, 7 - (src % 8));
                        if p[sb] >> so & 1 == 1 {
                            out[(i / 8) as usize] |= 1 << (7 - (i % 8));
                        }
                    }
                }
            }
            return Ok(Value::Bytes(out));
        }
        let q = to_bytes(y.0, y.1).unwrap_or_default();
        if p.len() != q.len() {
            return Err(EvalError::BitwiseSize);
        }
        Ok(Value::Bytes(
            p.iter()
                .zip(&q)
                .map(|(a, b)| match op {
                    BinOp::BitAnd => a & b,
                    BinOp::BitOr => a | b,
                    _ => a ^ b,
                })
                .collect(),
        ))
    }

    fn cast(&self, x: Value, from: Ty, ct: CastType, cx: &mut Ctx) -> R {
        if x == Value::Null {
            return Ok(Value::Null);
        }
        let int_source = matches!(from, Ty::Int | Ty::UInt);
        match ct {
            CastType::Signed => match (&x, int_source) {
                // Entre enteros, CAST reinterpreta los 64 bits, como MySQL.
                (Value::UInt(n), true) => Ok(Value::Int(*n as i64)),
                (Value::Int(n), true) => Ok(Value::Int(*n)),
                _ => {
                    let n = to_int(&x, from, cx)?.unwrap_or(0);
                    Ok(Value::Int(clamp_i64(n, cx)?))
                }
            },
            CastType::Unsigned => match (&x, int_source) {
                (Value::Int(n), true) => Ok(Value::UInt(*n as u64)),
                (Value::UInt(n), true) => Ok(Value::UInt(*n)),
                _ => {
                    let n = to_int(&x, from, cx)?.unwrap_or(0);
                    if n < 0 && n >= i128::from(i64::MIN) {
                        // Como MySQL: el negativo se reinterpreta en complemento a dos.
                        return Ok(Value::UInt(n as i64 as u64));
                    }
                    Ok(Value::UInt(super::convert::clamp_u64(n, cx)?))
                }
            },
            CastType::Decimal(p, s) => {
                let Some(d) = to_dec(&x, from, cx)? else {
                    return Ok(Value::Null);
                };
                let d = d.rescale(s);
                if d.int_digits() > usize::from(p - s) {
                    cx.warn(Warning::OutOfRange)?;
                    let int = if p == s {
                        "0".to_string()
                    } else {
                        "9".repeat(usize::from(p - s))
                    };
                    let max = format!(
                        "{}{int}.{}",
                        if d.is_negative() { "-" } else { "" },
                        "9".repeat(usize::from(s))
                    );
                    return Ok(Value::Decimal(
                        Decimal::parse(&max).expect("máximo válido").rescale(s),
                    ));
                }
                Ok(Value::Decimal(d))
            }
            CastType::Double => Ok(to_f64(&x, from, cx)?
                .map(Value::Double)
                .unwrap_or(Value::Null)),
            CastType::Char(n) | CastType::Binary(n) => {
                let b = to_bytes(&x, from).unwrap_or_default();
                let binary = matches!(ct, CastType::Binary(_));
                if binary {
                    let mut b = b;
                    if let Some(n) = n {
                        let n = n as usize;
                        if b.len() > n {
                            cx.warn(Warning::Truncated {
                                ty: "BINARY",
                                value: shown(&b),
                            })?;
                            b.truncate(n);
                        } else if n <= MAX_STRING {
                            b.resize(n, 0);
                        }
                    }
                    return str_result(b, self.ty, cx);
                }
                let Ok(s) = String::from_utf8(b) else {
                    cx.warn(Warning::InvalidString)?;
                    return Ok(Value::Null);
                };
                let s = match n {
                    Some(n) if s.chars().count() > n as usize => {
                        cx.warn(Warning::Truncated {
                            ty: "CHAR",
                            value: s.chars().take(64).collect(),
                        })?;
                        s.chars().take(n as usize).collect()
                    }
                    _ => s,
                };
                str_result(s.into_bytes(), self.ty, cx)
            }
            CastType::Date => Ok(to_datetime(&x, from, cx)?
                .map(|dt| Value::Date(dt.date))
                .unwrap_or(Value::Null)),
            CastType::DateTime(fsp) => {
                let Some(dt) = to_datetime(&x, from, cx)? else {
                    return Ok(Value::Null);
                };
                match (ColumnType::DateTime { fsp }).coerce(&Value::DateTime(dt)) {
                    Ok(v) => Ok(v),
                    Err(_) => {
                        cx.warn(Warning::OutOfRange)?;
                        Ok(Value::Null)
                    }
                }
            }
            CastType::Time(fsp) => {
                let Some(t) = to_time(&x, from, cx)? else {
                    return Ok(Value::Null);
                };
                match (ColumnType::Time { fsp }).coerce(&Value::Time(t)) {
                    Ok(v) => Ok(v),
                    Err(_) => {
                        cx.warn(Warning::OutOfRange)?;
                        Ok(Value::Null)
                    }
                }
            }
        }
    }

    fn func(&self, f: Func, args: &[Typed], cmp: Option<Cmp>, row: &[Value], cx: &mut Ctx) -> R {
        use Func::*;
        if !f.is_deterministic() {
            return Err(EvalError::Nondeterministic(f));
        }
        // Funciones perezosas: solo evalúan lo que necesitan.
        match f {
            Coalesce | IfNull => {
                for a in args {
                    let v = a.eval(row, cx)?;
                    if v != Value::Null {
                        return coerce(v, a.ty, self.ty, cx);
                    }
                }
                return Ok(Value::Null);
            }
            If => {
                let c = args[0].eval(row, cx)?;
                let pick = if to_bool(&c, args[0].ty, cx)? == Some(true) {
                    &args[1]
                } else {
                    &args[2]
                };
                let v = pick.eval(row, cx)?;
                return coerce(v, pick.ty, self.ty, cx);
            }
            _ => {}
        }
        let vals: Vec<Value> = args
            .iter()
            .map(|a| a.eval(row, cx))
            .collect::<Result<_, _>>()?;
        self.apply(f, args, cmp, &vals, cx)
    }

    /// Calcula una función con sus argumentos ya evaluados.
    #[inline(never)]
    fn apply(&self, f: Func, args: &[Typed], cmp: Option<Cmp>, vals: &[Value], cx: &mut Ctx) -> R {
        use Func::*;
        let ty0 = args[0].ty;
        let v0 = &vals[0];
        match f {
            NullIf => {
                let eq = compare(
                    cmp.expect("NULLIF compara"),
                    (v0, ty0),
                    (&vals[1], args[1].ty),
                    cx,
                )?;
                Ok(if eq == Some(Ordering::Equal) {
                    Value::Null
                } else {
                    v0.clone()
                })
            }
            ConcatWs => {
                let Some(sep) = to_bytes(v0, ty0) else {
                    return Ok(Value::Null);
                };
                let parts: Vec<Vec<u8>> = vals[1..]
                    .iter()
                    .zip(&args[1..])
                    .filter_map(|(v, a)| to_bytes(v, a.ty))
                    .collect();
                let total: usize = parts.iter().map(Vec::len).sum::<usize>()
                    + sep.len() * parts.len().saturating_sub(1);
                if total > MAX_STRING {
                    cx.warn(Warning::TooLong)?;
                    return Ok(Value::Null);
                }
                str_result(parts.join(&sep[..]), self.ty, cx)
            }
            _ if vals.contains(&Value::Null) => Ok(Value::Null),
            Abs | Ceil | Floor | Sign => self.unary_num(f, v0, ty0, cx),
            Round | Truncate => {
                let d = match vals.get(1) {
                    Some(v) => to_int(v, args[1].ty, cx)?.unwrap_or(0).clamp(-100, 100) as i32,
                    None => 0,
                };
                self.round(f == Round, v0, ty0, d, cx)
            }
            Greatest | Least => {
                let mut best: Option<Value> = None;
                for (v, a) in vals.iter().zip(args) {
                    let v = coerce(v.clone(), a.ty, self.ty, cx)?;
                    if v == Value::Null {
                        return Ok(Value::Null);
                    }
                    best = Some(match best {
                        None => v,
                        Some(b) => {
                            let o = compare(self.cmp_of_ty(), (&v, self.ty), (&b, self.ty), cx)?;
                            let better = matches!(
                                (f, o),
                                (Greatest, Some(Ordering::Greater)) | (Least, Some(Ordering::Less))
                            );
                            if better { v } else { b }
                        }
                    });
                }
                Ok(best.unwrap_or(Value::Null))
            }
            Concat => {
                let parts: Vec<Vec<u8>> = vals
                    .iter()
                    .zip(args)
                    .map(|(v, a)| to_bytes(v, a.ty).unwrap_or_default())
                    .collect();
                if parts.iter().map(Vec::len).sum::<usize>() > MAX_STRING {
                    cx.warn(Warning::TooLong)?;
                    return Ok(Value::Null);
                }
                str_result(parts.concat(), self.ty, cx)
            }
            Length => Ok(Value::Int(
                to_bytes(v0, ty0).unwrap_or_default().len() as i64
            )),
            CharLength => {
                let b = to_bytes(v0, ty0).unwrap_or_default();
                let n = if ty0.is_binary() {
                    b.len()
                } else {
                    std::str::from_utf8(&b)
                        .map(|s| s.chars().count())
                        .unwrap_or(b.len())
                };
                Ok(Value::Int(n as i64))
            }
            Lower | Upper => {
                let b = to_bytes(v0, ty0).unwrap_or_default();
                if self.ty.is_binary() {
                    return Ok(Value::Bytes(b));
                }
                let Ok(s) = String::from_utf8(b) else {
                    cx.warn(Warning::InvalidString)?;
                    return Ok(Value::Null);
                };
                // Correspondencia simple, carácter a carácter (como las tablas de MySQL).
                let out: String = s
                    .chars()
                    .map(|c| {
                        let mut m: Vec<char> = if f == Lower {
                            c.to_lowercase().collect()
                        } else {
                            c.to_uppercase().collect()
                        };
                        if m.len() == 1 {
                            m.pop().expect("uno")
                        } else {
                            c
                        }
                    })
                    .collect();
                str_result(out.into_bytes(), self.ty, cx)
            }
            Substring | Left | Right => {
                let b = to_bytes(v0, ty0).unwrap_or_default();
                let Some(u) = Units::new(b, self.ty.is_binary()) else {
                    cx.warn(Warning::InvalidString)?;
                    return Ok(Value::Null);
                };
                let n = u.len() as i128;
                let arg = |i: usize, cx: &mut Ctx| -> Result<i128, EvalError> {
                    Ok(to_int(&vals[i], args[i].ty, cx)?.unwrap_or(0))
                };
                let (from, to) = match f {
                    Left => (0, arg(1, cx)?.clamp(0, n)),
                    Right => (n - arg(1, cx)?.clamp(0, n), n),
                    _ => {
                        let pos = arg(1, cx)?;
                        let start = match pos {
                            0 => n,
                            p if p > 0 => (p - 1).min(n),
                            p if -p > n => n,
                            p => n + p,
                        };
                        let len = if vals.len() == 3 { arg(2, cx)? } else { n };
                        (start, (start + len.max(0)).min(n))
                    }
                };
                str_result(u.slice(from as usize, to.max(from) as usize), self.ty, cx)
            }
            Trim(_) | LTrim | RTrim => {
                let s = to_bytes(v0, ty0).unwrap_or_default();
                let (side, r) = match f {
                    LTrim => (TrimSide::Leading, b" ".to_vec()),
                    RTrim => (TrimSide::Trailing, b" ".to_vec()),
                    Trim(side) => (
                        side,
                        match vals.get(1) {
                            Some(v) => to_bytes(v, args[1].ty).unwrap_or_default(),
                            None => b" ".to_vec(),
                        },
                    ),
                    _ => unreachable!("trim"),
                };
                let mut sl = &s[..];
                if !r.is_empty() {
                    if side != TrimSide::Trailing {
                        while sl.starts_with(&r) {
                            sl = &sl[r.len()..];
                        }
                    }
                    if side != TrimSide::Leading {
                        while sl.ends_with(&r) {
                            sl = &sl[..sl.len() - r.len()];
                        }
                    }
                }
                str_result(sl.to_vec(), self.ty, cx)
            }
            Replace => {
                let s = to_bytes(v0, ty0).unwrap_or_default();
                let from = to_bytes(&vals[1], args[1].ty).unwrap_or_default();
                let to = to_bytes(&vals[2], args[2].ty).unwrap_or_default();
                if from.is_empty() {
                    return str_result(s, self.ty, cx);
                }
                let mut hits = Vec::new();
                let mut i = 0;
                while i + from.len() <= s.len() {
                    if s[i..].starts_with(&from) {
                        hits.push(i);
                        i += from.len();
                    } else {
                        i += 1;
                    }
                }
                let len = s.len() - hits.len() * from.len() + hits.len() * to.len();
                if len > MAX_STRING {
                    cx.warn(Warning::TooLong)?;
                    return Ok(Value::Null);
                }
                let mut out = Vec::with_capacity(len);
                let mut last = 0;
                for h in hits {
                    out.extend_from_slice(&s[last..h]);
                    out.extend_from_slice(&to);
                    last = h + from.len();
                }
                out.extend_from_slice(&s[last..]);
                str_result(out, self.ty, cx)
            }
            Year | Month | Day | DateOf => {
                let Some(dt) = to_datetime(v0, ty0, cx)? else {
                    return Ok(Value::Null);
                };
                Ok(match f {
                    Year => Value::Int(i64::from(dt.date.year)),
                    Month => Value::Int(i64::from(dt.date.month)),
                    Day => Value::Int(i64::from(dt.date.day)),
                    _ => Value::Date(dt.date),
                })
            }
            Hour | Minute | Second => {
                let t = match ty0 {
                    Ty::Date | Ty::DateTime(_) => {
                        to_datetime(v0, ty0, cx)?.map(|dt| dt.micros as i64)
                    }
                    _ => to_time(v0, ty0, cx)?,
                };
                let Some(t) = t else {
                    return Ok(Value::Null);
                };
                let s = t.unsigned_abs() / 1_000_000;
                Ok(Value::Int(match f {
                    Hour => (s / 3600) as i64,
                    Minute => (s / 60 % 60) as i64,
                    _ => (s % 60) as i64,
                }))
            }
            _ => unreachable!("función {f:?} tratada arriba"),
        }
    }

    /// Modo de comparación de dos valores del tipo de este nodo.
    fn cmp_of_ty(&self) -> Cmp {
        match self.ty {
            Ty::Int | Ty::UInt | Ty::Null => Cmp::Int,
            Ty::Decimal(_) => Cmp::Decimal,
            Ty::Double => Cmp::Double,
            Ty::Str(c, _) => Cmp::Str(c),
            Ty::Hex => Cmp::Str(Collation::Binary),
            Ty::Date | Ty::DateTime(_) => Cmp::DateTime,
            Ty::Time(_) => Cmp::Time,
        }
    }

    fn unary_num(&self, f: Func, v: &Value, ty: Ty, cx: &mut Ctx) -> R {
        match self.ty {
            Ty::Int | Ty::UInt if f != Func::Sign => {
                let n = to_int(v, ty, cx)?.unwrap_or(0);
                int_result(if f == Func::Abs { n.abs() } else { n }, self.ty)
            }
            Ty::Decimal(s) => {
                let d = to_dec(v, ty, cx)?.unwrap_or_else(|| Decimal::zero(0));
                let r = match f {
                    Func::Abs => d.abs(),
                    Func::Ceil => d.ceil(),
                    _ => d.floor(),
                };
                dec_result(Some(r), s)
            }
            Ty::Double => {
                let x = to_f64(v, ty, cx)?.unwrap_or(0.0);
                double_result(match f {
                    Func::Abs => x.abs(),
                    Func::Ceil => x.ceil(),
                    _ => x.floor(),
                })
            }
            _ => {
                // SIGN.
                let o = match super::bind::num_class(ty) {
                    super::bind::Num::Int(_) => to_int(v, ty, cx)?.unwrap_or(0).cmp(&0),
                    super::bind::Num::Dec(_) => to_dec(v, ty, cx)?
                        .unwrap_or_else(|| Decimal::zero(0))
                        .cmp_value(&Decimal::zero(0)),
                    super::bind::Num::Dbl => to_f64(v, ty, cx)?
                        .unwrap_or(0.0)
                        .partial_cmp(&0.0)
                        .unwrap_or(Ordering::Equal),
                };
                Ok(Value::Int(o as i64))
            }
        }
    }

    fn round(&self, round: bool, v: &Value, ty: Ty, d: i32, cx: &mut Ctx) -> R {
        match self.ty {
            Ty::Int | Ty::UInt => {
                let n = to_int(v, ty, cx)?.unwrap_or(0);
                if d >= 0 {
                    return int_result(n, self.ty);
                }
                let k = d.unsigned_abs();
                if k > 30 {
                    return int_result(0, self.ty);
                }
                let m = 10i128.pow(k);
                let q = if round {
                    (n.abs() + m / 2) / m * m * n.signum()
                } else {
                    n / m * m
                };
                int_result(q, self.ty)
            }
            Ty::Decimal(s) => {
                let x = to_dec(v, ty, cx)?.unwrap_or_else(|| Decimal::zero(0));
                let r = if d >= 0 {
                    let k = d.min(30) as u8;
                    Some(if round {
                        x.rescale(k.min(x.scale()))
                    } else {
                        x.truncate(k.min(x.scale()))
                    })
                } else {
                    let k = d.unsigned_abs();
                    if k as usize > x.int_digits() {
                        Some(Decimal::zero(0))
                    } else {
                        let m = pow10(k);
                        x.div(&m, 30)
                            .map(|q| if round { q.rescale(0) } else { q.truncate(0) })
                            .and_then(|q| q.mul(&m))
                    }
                };
                dec_result(r, s)
            }
            _ => {
                let x = to_f64(v, ty, cx)?.unwrap_or(0.0);
                let m = 10f64.powi(d.abs());
                let f = |y: f64| {
                    if round {
                        y.round_ties_even()
                    } else {
                        y.trunc()
                    }
                };
                let r = if d >= 0 {
                    let scaled = x * m;
                    if scaled.is_finite() { f(scaled) / m } else { x }
                } else {
                    f(x / m) * m
                };
                double_result(if r.is_finite() { r } else { x })
            }
        }
    }
}
