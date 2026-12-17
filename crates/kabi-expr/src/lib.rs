//! Expresiones de MySQL 8.4 (reexportadas como `kabi_sql::expr`).
//!
//! Ver "Diseño del hito 5b" en el documento de diseño. El recorrido es:
//!
//! 1. [`parse`]: texto → [`Expr`], con la precedencia de operadores de MySQL.
//! 2. [`bind`]: [`Expr`] → [`Typed`], resolviendo columnas y calculando el tipo y la
//!    colación de cada nodo (el `fix_fields` de MySQL). Los choques de colaciones y las
//!    columnas que no existen se detectan aquí, no al evaluar.
//! 3. [`Typed::eval`]: valor de la expresión para una fila, con lógica de tres valores.
//!
//! [`Expr`] se guarda como texto normalizado (su `Display`) y como árbol serializado
//! ([`encode`] / [`decode`]), con número de versión.
//!
//! Una expresión viene del usuario y puede ser hostil: hay límites de tamaño
//! ([`MAX_TEXT`]), de anidamiento ([`MAX_DEPTH`]) y de longitud de los resultados de
//! texto ([`MAX_STRING`]), y ninguna entrada puede provocar un pánico.

mod bind;
mod codec;
mod convert;
mod eval;
mod lex;
mod parse;
mod print;
mod store;

pub use bind::{BindError, Coercibility, Schema, Ty, Typed, bind};
pub use codec::{CodecError, FORMAT_VERSION, decode, encode};
pub use eval::{Ctx, EvalError, Warning};
pub use lex::{Tok, VERSION, valid_name};
pub use parse::{
    Args, Deep, Dialect, LEVEL_UNARY, ParseError, ParseErrorKind, Parsed, Parser, Plain,
    is_reserved, node, parse,
};
pub use print::{ident, quote};
pub use store::{assign, literal, order};

use kabi_types::{Collation, Date, DateTime, Decimal};

/// Longitud máxima del texto de una expresión, en bytes.
pub const MAX_TEXT: usize = 64 * 1024;
/// Anidamiento máximo de una expresión.
pub const MAX_DEPTH: usize = 256;
/// Pila que necesita un hilo que analice, enlace o evalúe expresiones, con margen. En
/// el peor caso (514 paréntesis anidados, el máximo que admite el parser) se mide
/// 1 MiB en release y 4 MiB en debug: el motor crea con este tamaño los hilos que
/// trabajan con expresiones.
pub const STACK_SIZE: usize = 8 * 1024 * 1024;
/// Longitud máxima de un resultado de texto (el `max_allowed_packet` por defecto de
/// MySQL 8.4): por encima, el resultado es `NULL` con un aviso.
pub const MAX_STRING: usize = 64 * 1024 * 1024;

/// Literal.
#[derive(Debug, Clone, PartialEq)]
pub enum Lit {
    /// `NULL`.
    Null,
    /// `TRUE` o `FALSE` (valen 1 y 0).
    Bool(bool),
    /// Entero que cabe en `BIGINT`.
    Int(i64),
    /// Entero mayor que `BIGINT` que cabe en `BIGINT UNSIGNED`.
    UInt(u64),
    /// Número con punto, o entero que no cabe en `BIGINT UNSIGNED`.
    Decimal(Decimal),
    /// Número con exponente (`1e3`).
    Double(f64),
    /// Cadena en `utf8mb4` con la colación de la conexión.
    Str(String),
    /// `X'..'` o `0x..`: cadena binaria que en contexto numérico es un entero.
    Hex(Vec<u8>),
    /// `DATE '...'`.
    Date(Date),
    /// `TIMESTAMP '...'`, con sus decimales de segundo.
    DateTime(DateTime, u8),
    /// `TIME '...'`, en microsegundos, con sus decimales de segundo.
    Time(i64, u8),
}

impl Lit {
    /// `true` si es la forma que el parser da a su propio texto: los números nunca son
    /// negativos (el signo es un `-` unario), un entero que cabe en `BIGINT` es `Int` y
    /// las fechas son válidas. Solo los literales canónicos sobreviven a imprimir y
    /// volver a analizar.
    pub fn is_canonical(&self) -> bool {
        use kabi_types::temporal::{DAY_MICROS, TIME_MAX};
        let frac_ok =
            |micros: u64, fsp: u8| fsp <= 6 && micros.is_multiple_of(10u64.pow(6 - u32::from(fsp)));
        match self {
            Lit::Int(n) => *n >= 0,
            Lit::UInt(u) => *u > i64::MAX as u64,
            Lit::Decimal(d) => {
                !d.is_negative()
                    && d.scale() <= kabi_types::decimal::MAX_SCALE
                    && d.int_digits() + usize::from(d.scale())
                        <= usize::from(kabi_types::decimal::MAX_PRECISION)
            }
            Lit::Double(x) => x.is_finite() && x.is_sign_positive(),
            Lit::Date(d) => Date::new(d.year, d.month, d.day).is_some(),
            Lit::DateTime(dt, fsp) => {
                Date::new(dt.date.year, dt.date.month, dt.date.day).is_some()
                    && dt.micros < DAY_MICROS
                    && frac_ok(dt.micros, *fsp)
            }
            Lit::Time(t, fsp) => t.abs() <= TIME_MAX && frac_ok(t.unsigned_abs(), *fsp),
            Lit::Null | Lit::Bool(_) | Lit::Str(_) | Lit::Hex(_) => true,
        }
    }
}

/// Operador unario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnOp {
    /// `-x`.
    Neg,
    /// `NOT x` (y `!x`).
    Not,
    /// `~x`.
    BitNot,
}

/// Operador binario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    /// `+`.
    Add,
    /// `-`.
    Sub,
    /// `*`.
    Mul,
    /// `/`.
    Div,
    /// `DIV`.
    IntDiv,
    /// `%` y `MOD`.
    Mod,
    /// `=`.
    Eq,
    /// `<=>`.
    NullSafeEq,
    /// `<>` y `!=`.
    Ne,
    /// `<`.
    Lt,
    /// `<=`.
    Le,
    /// `>`.
    Gt,
    /// `>=`.
    Ge,
    /// `AND` y `&&`.
    And,
    /// `OR` y `||`.
    Or,
    /// `XOR`.
    Xor,
    /// `&`.
    BitAnd,
    /// `|`.
    BitOr,
    /// `^`.
    BitXor,
    /// `<<`.
    Shl,
    /// `>>`.
    Shr,
}

impl BinOp {
    /// `true` para las comparaciones.
    pub fn is_comparison(self) -> bool {
        matches!(
            self,
            BinOp::Eq
                | BinOp::NullSafeEq
                | BinOp::Ne
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
        )
    }
}

/// Lo que comprueba `IS [NOT] ...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsWhat {
    /// `IS NULL`.
    Null,
    /// `IS TRUE`.
    True,
    /// `IS FALSE`.
    False,
    /// `IS UNKNOWN`.
    Unknown,
}

/// Qué extremos quita `TRIM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrimSide {
    /// `BOTH` (por defecto).
    Both,
    /// `LEADING`.
    Leading,
    /// `TRAILING`.
    Trailing,
}

/// Tipo destino de `CAST(x AS ...)` y `CONVERT(x, ...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CastType {
    /// `SIGNED`.
    Signed,
    /// `UNSIGNED`.
    Unsigned,
    /// `DECIMAL(p, s)`.
    Decimal(u8, u8),
    /// `DOUBLE`.
    Double,
    /// `CHAR` o `CHAR(n)`: texto en `utf8mb4`, truncado a `n` caracteres.
    Char(Option<u32>),
    /// `BINARY` o `BINARY(n)`: bytes, rellenos con ceros hasta `n`.
    Binary(Option<u32>),
    /// `DATE`.
    Date,
    /// `DATETIME(fsp)`.
    DateTime(u8),
    /// `TIME(fsp)`.
    Time(u8),
}

/// Función con nombre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Func {
    // Numéricas.
    /// `ABS(x)`.
    Abs,
    /// `CEIL(x)` y `CEILING(x)`.
    Ceil,
    /// `FLOOR(x)`.
    Floor,
    /// `ROUND(x[, d])`.
    Round,
    /// `TRUNCATE(x, d)`.
    Truncate,
    /// `SIGN(x)`.
    Sign,
    /// `GREATEST(x, y, ...)`.
    Greatest,
    /// `LEAST(x, y, ...)`.
    Least,
    // Control de flujo.
    /// `COALESCE(x, ...)`.
    Coalesce,
    /// `IFNULL(x, y)`.
    IfNull,
    /// `NULLIF(x, y)`.
    NullIf,
    /// `IF(c, x, y)`.
    If,
    // Texto.
    /// `CONCAT(x, ...)`.
    Concat,
    /// `CONCAT_WS(sep, x, ...)`.
    ConcatWs,
    /// `LENGTH(s)`: bytes.
    Length,
    /// `CHAR_LENGTH(s)` y `CHARACTER_LENGTH(s)`: caracteres.
    CharLength,
    /// `LOWER(s)` y `LCASE(s)`.
    Lower,
    /// `UPPER(s)` y `UCASE(s)`.
    Upper,
    /// `SUBSTRING(s, pos[, len])`, `SUBSTR` y `MID`.
    Substring,
    /// `LEFT(s, n)`.
    Left,
    /// `RIGHT(s, n)`.
    Right,
    /// `TRIM([BOTH|LEADING|TRAILING] [r] FROM s)`: argumentos `[s]` o `[s, r]`.
    Trim(TrimSide),
    /// `LTRIM(s)`.
    LTrim,
    /// `RTRIM(s)`.
    RTrim,
    /// `REPLACE(s, from, to)`.
    Replace,
    // Fechas y horas.
    /// `YEAR(d)`.
    Year,
    /// `MONTH(d)`.
    Month,
    /// `DAY(d)` y `DAYOFMONTH(d)`.
    Day,
    /// `HOUR(t)`.
    Hour,
    /// `MINUTE(t)`.
    Minute,
    /// `SECOND(t)`.
    Second,
    /// `DATE(x)`.
    DateOf,
    // No deterministas: dependen de la sesión, del reloj o del azar.
    /// `NOW()`, `CURRENT_TIMESTAMP`, `LOCALTIME`, `LOCALTIMESTAMP`.
    Now,
    /// `SYSDATE()`.
    SysDate,
    /// `CURDATE()` y `CURRENT_DATE`.
    CurDate,
    /// `CURTIME()` y `CURRENT_TIME`.
    CurTime,
    /// `UTC_TIMESTAMP()`.
    UtcTimestamp,
    /// `UNIX_TIMESTAMP()`.
    UnixTimestamp,
    /// `RAND([seed])`.
    Rand,
    /// `UUID()`.
    Uuid,
    /// `UUID_SHORT()`.
    UuidShort,
    /// `USER()` y `SESSION_USER()`, `SYSTEM_USER()`.
    User,
    /// `CURRENT_USER()` y `CURRENT_USER`.
    CurrentUser,
    /// `CONNECTION_ID()`.
    ConnectionId,
    /// `DATABASE()` y `SCHEMA()`.
    Database,
    /// `LAST_INSERT_ID()`.
    LastInsertId,
    /// `FOUND_ROWS()`.
    FoundRows,
    /// `ROW_COUNT()`.
    RowCount,
}

impl Func {
    /// `true` si su resultado depende solo de sus argumentos.
    pub fn is_deterministic(self) -> bool {
        self < Func::Now
    }

    /// Nombre canónico.
    pub fn name(self) -> &'static str {
        use Func::*;
        match self {
            Abs => "ABS",
            Ceil => "CEILING",
            Floor => "FLOOR",
            Round => "ROUND",
            Truncate => "TRUNCATE",
            Sign => "SIGN",
            Greatest => "GREATEST",
            Least => "LEAST",
            Coalesce => "COALESCE",
            IfNull => "IFNULL",
            NullIf => "NULLIF",
            If => "IF",
            Concat => "CONCAT",
            ConcatWs => "CONCAT_WS",
            Length => "LENGTH",
            CharLength => "CHAR_LENGTH",
            Lower => "LOWER",
            Upper => "UPPER",
            Substring => "SUBSTRING",
            Left => "LEFT",
            Right => "RIGHT",
            Trim(_) => "TRIM",
            LTrim => "LTRIM",
            RTrim => "RTRIM",
            Replace => "REPLACE",
            Year => "YEAR",
            Month => "MONTH",
            Day => "DAYOFMONTH",
            Hour => "HOUR",
            Minute => "MINUTE",
            Second => "SECOND",
            DateOf => "DATE",
            Now => "NOW",
            SysDate => "SYSDATE",
            CurDate => "CURDATE",
            CurTime => "CURTIME",
            UtcTimestamp => "UTC_TIMESTAMP",
            UnixTimestamp => "UNIX_TIMESTAMP",
            Rand => "RAND",
            Uuid => "UUID",
            UuidShort => "UUID_SHORT",
            User => "USER",
            CurrentUser => "CURRENT_USER",
            ConnectionId => "CONNECTION_ID",
            Database => "DATABASE",
            LastInsertId => "LAST_INSERT_ID",
            FoundRows => "FOUND_ROWS",
            RowCount => "ROW_COUNT",
        }
    }

    /// Número de argumentos admitido: mínimo y máximo (`None`: sin máximo).
    pub fn arity(self) -> (usize, Option<usize>) {
        use Func::*;
        match self {
            Abs | Ceil | Floor | Sign | Length | CharLength | Lower | Upper | LTrim | RTrim
            | Year | Month | Day | Hour | Minute | Second | DateOf => (1, Some(1)),
            Round => (1, Some(2)),
            Truncate | IfNull | NullIf | Left | Right => (2, Some(2)),
            Greatest | Least => (2, None),
            Coalesce | Concat => (1, None),
            ConcatWs => (2, None),
            If | Replace => (3, Some(3)),
            Substring => (2, Some(3)),
            Trim(_) => (1, Some(2)),
            Now | SysDate | CurTime | UtcTimestamp => (0, Some(1)),
            Rand | UnixTimestamp | LastInsertId => (0, Some(1)),
            CurDate | Uuid | UuidShort | User | CurrentUser | ConnectionId | Database
            | FoundRows | RowCount => (0, Some(0)),
        }
    }

    /// Función con ese nombre (sin distinguir mayúsculas), con sus sinónimos.
    pub fn by_name(name: &str) -> Option<Func> {
        use Func::*;
        Some(match name.to_ascii_uppercase().as_str() {
            "ABS" => Abs,
            "CEIL" | "CEILING" => Ceil,
            "FLOOR" => Floor,
            "ROUND" => Round,
            "TRUNCATE" => Truncate,
            "SIGN" => Sign,
            "GREATEST" => Greatest,
            "LEAST" => Least,
            "COALESCE" => Coalesce,
            "IFNULL" => IfNull,
            "NULLIF" => NullIf,
            "IF" => If,
            "CONCAT" => Concat,
            "CONCAT_WS" => ConcatWs,
            "LENGTH" | "OCTET_LENGTH" => Length,
            "CHAR_LENGTH" | "CHARACTER_LENGTH" => CharLength,
            "LOWER" | "LCASE" => Lower,
            "UPPER" | "UCASE" => Upper,
            "SUBSTRING" | "SUBSTR" | "MID" => Substring,
            "LEFT" => Left,
            "RIGHT" => Right,
            "TRIM" => Trim(TrimSide::Both),
            "LTRIM" => LTrim,
            "RTRIM" => RTrim,
            "REPLACE" => Replace,
            "YEAR" => Year,
            "MONTH" => Month,
            "DAY" | "DAYOFMONTH" => Day,
            "HOUR" => Hour,
            "MINUTE" => Minute,
            "SECOND" => Second,
            "DATE" => DateOf,
            "NOW" | "CURRENT_TIMESTAMP" | "LOCALTIME" | "LOCALTIMESTAMP" => Now,
            "SYSDATE" => SysDate,
            "CURDATE" | "CURRENT_DATE" => CurDate,
            "CURTIME" | "CURRENT_TIME" => CurTime,
            "UTC_TIMESTAMP" => UtcTimestamp,
            "UNIX_TIMESTAMP" => UnixTimestamp,
            "RAND" => Rand,
            "UUID" => Uuid,
            "UUID_SHORT" => UuidShort,
            "USER" | "SESSION_USER" | "SYSTEM_USER" => User,
            "CURRENT_USER" => CurrentUser,
            "CONNECTION_ID" => ConnectionId,
            "DATABASE" | "SCHEMA" => Database,
            "LAST_INSERT_ID" => LastInsertId,
            "FOUND_ROWS" => FoundRows,
            "ROW_COUNT" => RowCount,
            _ => return None,
        })
    }
}

/// Extensión de las expresiones sin dialecto: no existe ningún valor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Never {}

impl std::fmt::Display for Never {
    fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {}
    }
}

/// Expresión sin enlazar: los nombres de columna aún son texto.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr<X = Never> {
    /// Literal.
    Lit(Lit),
    /// Columna por su nombre.
    Col(String),
    /// Operador unario.
    Unary(UnOp, Box<Expr<X>>),
    /// Operador binario.
    Binary(BinOp, Box<Expr<X>>, Box<Expr<X>>),
    /// `x IS [NOT] ...`; el `bool` es `NOT`.
    Is(Box<Expr<X>>, IsWhat, bool),
    /// `x [NOT] BETWEEN lo AND hi`.
    Between {
        /// Valor.
        e: Box<Expr<X>>,
        /// Extremo inferior.
        lo: Box<Expr<X>>,
        /// Extremo superior.
        hi: Box<Expr<X>>,
        /// `NOT BETWEEN`.
        negated: bool,
    },
    /// `x [NOT] IN (a, b, ...)`.
    In {
        /// Valor.
        e: Box<Expr<X>>,
        /// Lista (no vacía).
        list: Vec<Expr<X>>,
        /// `NOT IN`.
        negated: bool,
    },
    /// `x [NOT] LIKE p [ESCAPE c]`.
    Like {
        /// Valor.
        e: Box<Expr<X>>,
        /// Patrón.
        pat: Box<Expr<X>>,
        /// Carácter de escape (por defecto `\`).
        escape: Option<Box<Expr<X>>>,
        /// `NOT LIKE`.
        negated: bool,
    },
    /// `CASE [x] WHEN a THEN b ... [ELSE c] END`.
    Case {
        /// Valor que se compara con cada `WHEN` (`CASE` simple), o `None`.
        operand: Option<Box<Expr<X>>>,
        /// Pares `WHEN ... THEN ...` (al menos uno).
        whens: Vec<(Expr<X>, Expr<X>)>,
        /// `ELSE`.
        otherwise: Option<Box<Expr<X>>>,
    },
    /// Función.
    Func(Func, Vec<Expr<X>>),
    /// `CAST(x AS tipo)`.
    Cast(Box<Expr<X>>, CastType),
    /// `x COLLATE colación`.
    Collate(Box<Expr<X>>, Collation),
    /// Nodo propio de un dialecto (ver [`Dialect`]); el catálogo no guarda ninguno.
    Ext(X),
}

impl<X> Expr<X> {
    /// Funciones no deterministas que usa (para rechazarla en un `CHECK`).
    pub fn nondeterministic(&self) -> Vec<Func> {
        let mut out = Vec::new();
        self.walk(&mut |e| {
            if let Expr::Func(f, _) = e
                && !f.is_deterministic()
            {
                out.push(*f);
            }
        });
        out
    }

    /// `true` si es una expresión booleana, la única que admite un `CHECK` (el
    /// `is_bool_func` de MySQL; si no, `ER_NON_BOOLEAN_EXPR_FOR_CHECK_CONSTRAINT`, 3812):
    /// una comparación, `AND`, `OR`, `XOR`, `NOT`, `IS`, `IN`, `BETWEEN`, `LIKE`, `TRUE` o
    /// `FALSE`.
    pub fn is_boolean(&self) -> bool {
        match self {
            Expr::Lit(Lit::Bool(_)) => true,
            Expr::Unary(UnOp::Not, _) => true,
            Expr::Binary(op, _, _) => {
                op.is_comparison() || matches!(op, BinOp::And | BinOp::Or | BinOp::Xor)
            }
            Expr::Is(..) | Expr::Between { .. } | Expr::In { .. } | Expr::Like { .. } => true,
            _ => false,
        }
    }

    /// Columnas que usa, en orden de aparición y sin repetir (sin distinguir
    /// mayúsculas, como MySQL).
    pub fn columns(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        self.walk(&mut |e| {
            if let Expr::Col(c) = e
                && !out.iter().any(|o| o.eq_ignore_ascii_case(c))
            {
                out.push(c.clone());
            }
        });
        out
    }

    /// Cambia de dialecto: `f` convierte cada nodo [`Expr::Ext`] en una expresión del
    /// otro; el resto del árbol se copia igual.
    pub fn try_map_ext<Y, E>(
        self,
        f: &mut impl FnMut(X) -> Result<Expr<Y>, E>,
    ) -> Result<Expr<Y>, E> {
        self.try_rewrite(f, &mut |func, args| Ok(Expr::Func(func, args)))
    }

    /// Como [`Expr::try_map_ext`], y además `g` decide en qué se convierte cada llamada
    /// a función, con sus argumentos ya convertidos (la capa SQL sustituye así `NOW()`
    /// por su valor en la sentencia).
    pub fn try_rewrite<Y, E>(
        self,
        f: &mut impl FnMut(X) -> Result<Expr<Y>, E>,
        g: &mut impl FnMut(Func, Vec<Expr<Y>>) -> Result<Expr<Y>, E>,
    ) -> Result<Expr<Y>, E> {
        fn boxed<X, Y, E>(
            e: Expr<X>,
            f: &mut impl FnMut(X) -> Result<Expr<Y>, E>,
            g: &mut impl FnMut(Func, Vec<Expr<Y>>) -> Result<Expr<Y>, E>,
        ) -> Result<Box<Expr<Y>>, E> {
            Ok(Box::new(e.try_rewrite(f, g)?))
        }
        Ok(match self {
            Expr::Lit(l) => Expr::Lit(l),
            Expr::Col(c) => Expr::Col(c),
            Expr::Ext(x) => f(x)?,
            Expr::Unary(op, a) => Expr::Unary(op, boxed(*a, f, g)?),
            Expr::Binary(op, x, y) => Expr::Binary(op, boxed(*x, f, g)?, boxed(*y, f, g)?),
            Expr::Is(a, w, n) => Expr::Is(boxed(*a, f, g)?, w, n),
            Expr::Between { e, lo, hi, negated } => Expr::Between {
                e: boxed(*e, f, g)?,
                lo: boxed(*lo, f, g)?,
                hi: boxed(*hi, f, g)?,
                negated,
            },
            Expr::In { e, list, negated } => Expr::In {
                e: boxed(*e, f, g)?,
                list: list
                    .into_iter()
                    .map(|x| x.try_rewrite(f, g))
                    .collect::<Result<_, E>>()?,
                negated,
            },
            Expr::Like {
                e,
                pat,
                escape,
                negated,
            } => Expr::Like {
                e: boxed(*e, f, g)?,
                pat: boxed(*pat, f, g)?,
                escape: match escape {
                    Some(x) => Some(boxed(*x, f, g)?),
                    None => None,
                },
                negated,
            },
            Expr::Case {
                operand,
                whens,
                otherwise,
            } => Expr::Case {
                operand: match operand {
                    Some(x) => Some(boxed(*x, f, g)?),
                    None => None,
                },
                whens: whens
                    .into_iter()
                    .map(|(w, t)| Ok((w.try_rewrite(f, g)?, t.try_rewrite(f, g)?)))
                    .collect::<Result<_, E>>()?,
                otherwise: match otherwise {
                    Some(x) => Some(boxed(*x, f, g)?),
                    None => None,
                },
            },
            Expr::Func(func, args) => {
                let args = args
                    .into_iter()
                    .map(|x| x.try_rewrite(f, g))
                    .collect::<Result<_, E>>()?;
                g(func, args)?
            }
            Expr::Cast(a, t) => Expr::Cast(boxed(*a, f, g)?, t),
            Expr::Collate(a, c) => Expr::Collate(boxed(*a, f, g)?, c),
        })
    }

    /// Reescribe de arriba abajo: donde `f` da una expresión, sustituye el nodo entero
    /// sin entrar en él; donde no, sigue por sus hijos. No entra en los nodos
    /// [`Expr::Ext`].
    pub fn rewrite(self, f: &mut impl FnMut(&Expr<X>) -> Option<Expr<X>>) -> Expr<X> {
        if let Some(r) = f(&self) {
            return r;
        }
        let b = |e: Box<Expr<X>>, f: &mut _| Box::new((*e).rewrite(f));
        match self {
            e @ (Expr::Lit(_) | Expr::Col(_) | Expr::Ext(_)) => e,
            Expr::Unary(op, a) => Expr::Unary(op, b(a, f)),
            Expr::Binary(op, x, y) => {
                let x = b(x, f);
                Expr::Binary(op, x, b(y, f))
            }
            Expr::Is(a, w, n) => Expr::Is(b(a, f), w, n),
            Expr::Between { e, lo, hi, negated } => {
                let e = b(e, f);
                let lo = b(lo, f);
                Expr::Between {
                    e,
                    lo,
                    hi: b(hi, f),
                    negated,
                }
            }
            Expr::In { e, list, negated } => Expr::In {
                e: b(e, f),
                list: list.into_iter().map(|x| x.rewrite(f)).collect(),
                negated,
            },
            Expr::Like {
                e,
                pat,
                escape,
                negated,
            } => {
                let e = b(e, f);
                let pat = b(pat, f);
                Expr::Like {
                    e,
                    pat,
                    escape: escape.map(|x| b(x, f)),
                    negated,
                }
            }
            Expr::Case {
                operand,
                whens,
                otherwise,
            } => {
                let operand = operand.map(|x| b(x, f));
                let whens = whens
                    .into_iter()
                    .map(|(w, t)| {
                        let w = w.rewrite(f);
                        (w, t.rewrite(f))
                    })
                    .collect();
                Expr::Case {
                    operand,
                    whens,
                    otherwise: otherwise.map(|x| b(x, f)),
                }
            }
            Expr::Func(func, args) => {
                Expr::Func(func, args.into_iter().map(|x| x.rewrite(f)).collect())
            }
            Expr::Cast(a, t) => Expr::Cast(b(a, f), t),
            Expr::Collate(a, c) => Expr::Collate(b(a, f), c),
        }
    }

    /// Recorre la expresión en preorden.
    pub fn walk(&self, f: &mut impl FnMut(&Expr<X>)) {
        f(self);
        match self {
            Expr::Lit(_) | Expr::Col(_) | Expr::Ext(_) => {}
            Expr::Unary(_, a) | Expr::Is(a, _, _) | Expr::Cast(a, _) | Expr::Collate(a, _) => {
                a.walk(f)
            }
            Expr::Binary(_, a, b) => {
                a.walk(f);
                b.walk(f);
            }
            Expr::Between { e, lo, hi, .. } => {
                e.walk(f);
                lo.walk(f);
                hi.walk(f);
            }
            Expr::In { e, list, .. } => {
                e.walk(f);
                for x in list {
                    x.walk(f);
                }
            }
            Expr::Like { e, pat, escape, .. } => {
                e.walk(f);
                pat.walk(f);
                if let Some(x) = escape {
                    x.walk(f);
                }
            }
            Expr::Case {
                operand,
                whens,
                otherwise,
            } => {
                if let Some(x) = operand {
                    x.walk(f);
                }
                for (w, t) in whens {
                    w.walk(f);
                    t.walk(f);
                }
                if let Some(x) = otherwise {
                    x.walk(f);
                }
            }
            Expr::Func(_, args) => {
                for a in args {
                    a.walk(f);
                }
            }
        }
    }

    /// Profundidad del árbol (un literal tiene 1).
    pub fn depth(&self) -> usize {
        let mut max = 0;
        let mut children = Vec::new();
        self.children(&mut children);
        for c in children {
            max = max.max(c.depth());
        }
        max + 1
    }

    fn children<'a>(&'a self, out: &mut Vec<&'a Expr<X>>) {
        match self {
            Expr::Lit(_) | Expr::Col(_) | Expr::Ext(_) => {}
            Expr::Unary(_, a) | Expr::Is(a, _, _) | Expr::Cast(a, _) | Expr::Collate(a, _) => {
                out.push(a)
            }
            Expr::Binary(_, a, b) => out.extend([&**a, &**b]),
            Expr::Between { e, lo, hi, .. } => out.extend([&**e, &**lo, &**hi]),
            Expr::In { e, list, .. } => {
                out.push(e);
                out.extend(list.iter());
            }
            Expr::Like { e, pat, escape, .. } => {
                out.extend([&**e, &**pat]);
                out.extend(escape.as_deref());
            }
            Expr::Case {
                operand,
                whens,
                otherwise,
            } => {
                out.extend(operand.as_deref());
                for (w, t) in whens {
                    out.extend([w, t]);
                }
                out.extend(otherwise.as_deref());
            }
            Expr::Func(_, args) => out.extend(args.iter()),
        }
    }
}

/// Colación con ese nombre de MySQL (sin distinguir mayúsculas).
pub fn collation_by_name(name: &str) -> Option<Collation> {
    match name.to_ascii_lowercase().as_str() {
        "binary" => Some(Collation::Binary),
        "utf8mb4_bin" | "utf8mb4_0900_bin" => Some(Collation::Utf8mb4Bin),
        "utf8mb4_0900_ai_ci" => Some(Collation::Utf8mb4AiCi),
        _ => None,
    }
}

/// Colación de la conexión: la de las cadenas literales y los números convertidos en
/// texto (`collation_connection` por defecto de MySQL 8.4).
pub const CONNECTION_COLLATION: Collation = Collation::Utf8mb4AiCi;
