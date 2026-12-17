//! Texto normalizado de una expresión: palabras clave en mayúsculas, nombres entre
//! comillas invertidas y cada operación entre paréntesis, como el `CHECK_CLAUSE` de
//! MySQL. Volver a analizarlo da el mismo árbol.

use super::{BinOp, CastType, Expr, Func, IsWhat, Lit, TrimSide, UnOp};
use kabi_types::temporal::{Shown, ShownTime};
use std::fmt::{self, Write};

impl BinOp {
    /// Operador en el texto normalizado.
    pub fn symbol(self) -> &'static str {
        match self {
            BinOp::Add => "+",
            BinOp::Sub => "-",
            BinOp::Mul => "*",
            BinOp::Div => "/",
            BinOp::IntDiv => "DIV",
            BinOp::Mod => "%",
            BinOp::Eq => "=",
            BinOp::NullSafeEq => "<=>",
            BinOp::Ne => "<>",
            BinOp::Lt => "<",
            BinOp::Le => "<=",
            BinOp::Gt => ">",
            BinOp::Ge => ">=",
            BinOp::And => "AND",
            BinOp::Or => "OR",
            BinOp::Xor => "XOR",
            BinOp::BitAnd => "&",
            BinOp::BitOr => "|",
            BinOp::BitXor => "^",
            BinOp::Shl => "<<",
            BinOp::Shr => ">>",
        }
    }
}

/// Escribe `s` como literal de cadena.
pub fn quote(f: &mut impl Write, s: &str) -> fmt::Result {
    f.write_char('\'')?;
    for c in s.chars() {
        match c {
            '\'' => f.write_str("''")?,
            '\\' => f.write_str("\\\\")?,
            '\0' => f.write_str("\\0")?,
            c => f.write_char(c)?,
        }
    }
    f.write_char('\'')
}

impl fmt::Display for Lit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Lit::Null => f.write_str("NULL"),
            Lit::Bool(true) => f.write_str("TRUE"),
            Lit::Bool(false) => f.write_str("FALSE"),
            Lit::Int(n) => write!(f, "{n}"),
            Lit::UInt(n) => write!(f, "{n}"),
            Lit::Decimal(d) => {
                write!(f, "{d}")?;
                // Sin el punto, un decimal sin decimales que cabe en `BIGINT UNSIGNED`
                // se leería como entero.
                if d.scale() == 0
                    && d.int_digits() <= 20
                    && d.to_i128()
                        .is_some_and(|n| n.unsigned_abs() <= u128::from(u64::MAX))
                {
                    f.write_str(".")?;
                }
                Ok(())
            }
            Lit::Double(x) => write!(f, "{x:e}"),
            Lit::Str(s) => quote(f, s),
            Lit::Hex(b) => {
                f.write_str("X'")?;
                for byte in b {
                    write!(f, "{byte:02X}")?;
                }
                f.write_str("'")
            }
            Lit::Date(d) => write!(f, "DATE '{d}'"),
            Lit::DateTime(dt, fsp) => write!(f, "TIMESTAMP '{}'", Shown(*dt, *fsp)),
            Lit::Time(t, fsp) => write!(f, "TIME '{}'", ShownTime(*t, *fsp)),
        }
    }
}

impl fmt::Display for CastType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CastType::Signed => f.write_str("SIGNED"),
            CastType::Unsigned => f.write_str("UNSIGNED"),
            CastType::Decimal(p, s) => write!(f, "DECIMAL({p},{s})"),
            CastType::Double => f.write_str("DOUBLE"),
            CastType::Char(None) => f.write_str("CHAR"),
            CastType::Char(Some(n)) => write!(f, "CHAR({n})"),
            CastType::Binary(None) => f.write_str("BINARY"),
            CastType::Binary(Some(n)) => write!(f, "BINARY({n})"),
            CastType::Date => f.write_str("DATE"),
            CastType::DateTime(0) => f.write_str("DATETIME"),
            CastType::DateTime(p) => write!(f, "DATETIME({p})"),
            CastType::Time(0) => f.write_str("TIME"),
            CastType::Time(p) => write!(f, "TIME({p})"),
        }
    }
}

/// Escribe un nombre entre comillas invertidas.
pub fn ident(f: &mut impl Write, name: &str) -> fmt::Result {
    f.write_char('`')?;
    for c in name.chars() {
        if c == '`' {
            f.write_char('`')?;
        }
        f.write_char(c)?;
    }
    f.write_char('`')
}

fn list<X: fmt::Display>(f: &mut fmt::Formatter<'_>, items: &[Expr<X>]) -> fmt::Result {
    for (i, x) in items.iter().enumerate() {
        if i > 0 {
            f.write_str(", ")?;
        }
        write!(f, "{x}")?;
    }
    Ok(())
}

fn not(negated: bool) -> &'static str {
    if negated { "NOT " } else { "" }
}

impl<X: fmt::Display> fmt::Display for Expr<X> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Expr::Lit(l) => write!(f, "{l}"),
            Expr::Col(c) => ident(f, c),
            Expr::Unary(op, a) => match op {
                UnOp::Neg => write!(f, "(-{a})"),
                UnOp::Not => write!(f, "(NOT {a})"),
                UnOp::BitNot => write!(f, "(~{a})"),
            },
            Expr::Binary(op, a, b) => write!(f, "({a} {} {b})", op.symbol()),
            Expr::Is(a, what, negated) => {
                let w = match what {
                    IsWhat::Null => "NULL",
                    IsWhat::True => "TRUE",
                    IsWhat::False => "FALSE",
                    IsWhat::Unknown => "UNKNOWN",
                };
                write!(f, "({a} IS {}{w})", not(*negated))
            }
            Expr::Between { e, lo, hi, negated } => {
                write!(f, "({e} {}BETWEEN {lo} AND {hi})", not(*negated))
            }
            Expr::In {
                e,
                list: l,
                negated,
            } => {
                write!(f, "({e} {}IN (", not(*negated))?;
                list(f, l)?;
                f.write_str("))")
            }
            Expr::Like {
                e,
                pat,
                escape,
                negated,
            } => {
                write!(f, "({e} {}LIKE {pat}", not(*negated))?;
                if let Some(x) = escape {
                    write!(f, " ESCAPE {x}")?;
                }
                f.write_str(")")
            }
            Expr::Case {
                operand,
                whens,
                otherwise,
            } => {
                f.write_str("(CASE")?;
                if let Some(x) = operand {
                    write!(f, " {x}")?;
                }
                for (w, t) in whens {
                    write!(f, " WHEN {w} THEN {t}")?;
                }
                if let Some(x) = otherwise {
                    write!(f, " ELSE {x}")?;
                }
                f.write_str(" END)")
            }
            Expr::Func(Func::Trim(side), args) => {
                let side = match side {
                    TrimSide::Both => "BOTH",
                    TrimSide::Leading => "LEADING",
                    TrimSide::Trailing => "TRAILING",
                };
                match args.as_slice() {
                    [s] if side == "BOTH" => write!(f, "TRIM({s})"),
                    [s] => write!(f, "TRIM({side} FROM {s})"),
                    [s, r] => write!(f, "TRIM({side} {r} FROM {s})"),
                    _ => {
                        f.write_str("TRIM(")?;
                        list(f, args)?;
                        f.write_str(")")
                    }
                }
            }
            Expr::Func(func, args) => {
                write!(f, "{}(", func.name())?;
                list(f, args)?;
                f.write_str(")")
            }
            Expr::Cast(a, t) => write!(f, "CAST({a} AS {t})"),
            Expr::Collate(a, c) => write!(f, "({a} COLLATE {})", c.name()),
            Expr::Ext(x) => write!(f, "{x}"),
        }
    }
}
