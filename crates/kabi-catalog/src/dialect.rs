//! Expresiones de `CHECK` en el dialecto de cada destino de la exportación.
//!
//! Se imprime el árbol, no el texto, para que la semántica de MySQL se conserve:
//!
//! - Fuera de MySQL una comparación no es un número: se distingue entre condición
//!   ([`Printer::cond`]) y valor ([`Printer::value`]), y se convierte de una a otra
//!   con `CASE` (una condición como valor) o con `<> 0` (un número como condición).
//! - Los `NULL` se propagan como en MySQL: `CONCAT`, `GREATEST` y `LEAST` dan `NULL` si
//!   algún argumento lo es; `<=>` compara `NULL` con `NULL`; `XOR` da `NULL` si un lado
//!   lo es.
//! - `LIKE` lleva `ESCAPE '\'` explícito, que en MySQL es el escape por defecto.
//!
//! Lo que no tiene una traducción exacta (operadores de bits fuera de MySQL, `CAST` a
//! tipos con semántica distinta, `SUBSTRING` con posiciones no literales...) no se
//! adivina: [`check_sql`] devuelve el motivo y la exportación deja fuera ese `CHECK`
//! con un aviso.

use crate::export::{Engine, Target};
use kabi_expr::{BinOp, CastType, Expr, Func, IsWhat, Lit, TrimSide, UnOp};

/// Texto del `CHECK` en el dialecto de `t`, o el motivo por el que no se traduce.
/// `warnings` recibe las diferencias que no impiden traducirlo.
pub(crate) fn check_sql(
    e: &Expr,
    t: &Target,
    warnings: &mut Vec<String>,
) -> Result<String, String> {
    if matches!(t.engine, Engine::MySql | Engine::MariaDb) {
        // El texto normalizado de KabiDB es MySQL.
        return Ok(e.to_string());
    }
    let mut p = Printer { t, warnings };
    p.cond(e)
}

/// SQL de un `DEFAULT (expr)` en el destino, ya con sus paréntesis si los pide.
pub(crate) fn default_sql(
    e: &Expr,
    t: &Target,
    warnings: &mut Vec<String>,
) -> Result<String, String> {
    // `NOW()` es `CURRENT_TIMESTAMP` en los seis motores.
    if let Expr::Func(Func::Now | Func::SysDate, args) = e {
        let fsp = match args.first() {
            None => 0,
            Some(Expr::Lit(Lit::Int(n))) if (0..=6).contains(n) => *n,
            Some(_) => return Err("precisión de segundos no constante".to_string()),
        };
        if fsp == 0 {
            return Ok("CURRENT_TIMESTAMP".to_string());
        }
        if t.engine == Engine::SqlServer {
            warnings.push(format!(
                "SQL Server no admite CURRENT_TIMESTAMP({fsp}): queda con su precisión"
            ));
            return Ok("CURRENT_TIMESTAMP".to_string());
        }
        return Ok(format!("CURRENT_TIMESTAMP({fsp})"));
    }
    match t.engine {
        // El texto normalizado de KabiDB es MySQL.
        Engine::MySql | Engine::MariaDb => Ok(format!("({e})")),
        Engine::Db2 => Err("Db2 solo admite constantes y registros especiales".to_string()),
        Engine::SqlServer => {
            let mut p = Printer { t, warnings };
            Ok(format!("({})", p.value(e)?))
        }
        Engine::Oracle | Engine::PostgreSql => {
            let mut p = Printer { t, warnings };
            p.value(e)
        }
    }
}

struct Printer<'a> {
    t: &'a Target,
    warnings: &'a mut Vec<String>,
}

type R = Result<String, String>;

impl Printer<'_> {
    fn warn(&mut self, w: String) {
        if !self.warnings.contains(&w) {
            self.warnings.push(w);
        }
    }

    fn engine(&self) -> Engine {
        self.t.engine
    }

    /// `true` si el destino tiene un tipo booleano en SQL.
    fn has_bool(&self) -> bool {
        self.engine() == Engine::PostgreSql
    }

    /// La expresión como condición.
    fn cond(&mut self, e: &Expr) -> R {
        if !e.is_boolean() {
            // Verdad de MySQL: un número distinto de cero.
            let v = self.value(e)?;
            if matches!(e, Expr::Lit(Lit::Str(_))) || is_text_func(e) {
                return Err("usa un texto como condición".into());
            }
            return Ok(format!("({v} <> 0)"));
        }
        Ok(match e {
            Expr::Lit(Lit::Bool(b)) => {
                if self.has_bool() {
                    (if *b { "TRUE" } else { "FALSE" }).into()
                } else {
                    (if *b { "(1 = 1)" } else { "(1 = 0)" }).into()
                }
            }
            Expr::Unary(UnOp::Not, x) => format!("(NOT {})", self.cond(x)?),
            Expr::Binary(op, a, b) => match op {
                BinOp::And | BinOp::Or => {
                    let w = if *op == BinOp::And { "AND" } else { "OR" };
                    format!("({} {w} {})", self.cond(a)?, self.cond(b)?)
                }
                BinOp::Xor => {
                    // Con lógica de tres valores da NULL si un lado lo es, como MySQL.
                    let (x, y) = (self.cond(a)?, self.cond(b)?);
                    format!("(({x} AND (NOT {y})) OR ((NOT {x}) AND {y}))")
                }
                BinOp::NullSafeEq => self.null_safe_eq(a, b)?,
                op => {
                    let sym = match op {
                        BinOp::Eq => "=",
                        BinOp::Ne => "<>",
                        BinOp::Lt => "<",
                        BinOp::Le => "<=",
                        BinOp::Gt => ">",
                        BinOp::Ge => ">=",
                        _ => unreachable!("comparación"),
                    };
                    format!("({} {sym} {})", self.value(a)?, self.value(b)?)
                }
            },
            Expr::Is(x, what, negated) => {
                let not = if *negated { "NOT " } else { "" };
                match what {
                    IsWhat::Null => format!("({} IS {not}NULL)", self.value(x)?),
                    w if self.has_bool() => {
                        let w = match w {
                            IsWhat::True => "TRUE",
                            IsWhat::False => "FALSE",
                            _ => "UNKNOWN",
                        };
                        format!("({} IS {not}{w})", self.cond(x)?)
                    }
                    w => {
                        // Sin booleanos: un CASE que da 1 si se cumple.
                        let c = self.cond(x)?;
                        let (t, f, u) = match w {
                            IsWhat::True => (1, 0, 0),
                            IsWhat::False => (0, 1, 0),
                            _ => (0, 0, 1),
                        };
                        let want = if *negated { 0 } else { 1 };
                        format!(
                            "(CASE WHEN {c} THEN {t} WHEN NOT {c} THEN {f} ELSE {u} END = {want})"
                        )
                    }
                }
            }
            Expr::Between { e, lo, hi, negated } => {
                let not = if *negated { "NOT " } else { "" };
                format!(
                    "({} {not}BETWEEN {} AND {})",
                    self.value(e)?,
                    self.value(lo)?,
                    self.value(hi)?
                )
            }
            Expr::In { e, list, negated } => {
                let not = if *negated { "NOT " } else { "" };
                let items = list
                    .iter()
                    .map(|x| self.value(x))
                    .collect::<Result<Vec<_>, _>>()?;
                format!("({} {not}IN ({}))", self.value(e)?, items.join(", "))
            }
            Expr::Like {
                e,
                pat,
                escape,
                negated,
            } => self.like(e, pat, escape.as_deref(), *negated)?,
            _ => unreachable!("is_boolean"),
        })
    }

    fn null_safe_eq(&mut self, a: &Expr, b: &Expr) -> R {
        let (x, y) = (self.value(a)?, self.value(b)?);
        let t = self.t;
        Ok(match t.engine {
            Engine::PostgreSql | Engine::Db2 => format!("({x} IS NOT DISTINCT FROM {y})"),
            Engine::SqlServer if t.version >= (2022, 0) => {
                format!("({x} IS NOT DISTINCT FROM {y})")
            }
            // DECODE iguala dos NULL.
            Engine::Oracle => format!("(DECODE({x}, {y}, 1, 0) = 1)"),
            _ => format!(
                "(CASE WHEN {x} = {y} OR ({x} IS NULL AND {y} IS NULL) THEN 1 ELSE 0 END = 1)"
            ),
        })
    }

    fn like(&mut self, e: &Expr, pat: &Expr, escape: Option<&Expr>, negated: bool) -> R {
        let not = if negated { "NOT " } else { "" };
        let esc = match escape {
            None => "\\".to_string(),
            Some(Expr::Lit(Lit::Str(s))) if s.chars().count() == 1 => s.clone(),
            Some(_) => return Err("LIKE con un ESCAPE que no es un carácter literal".into()),
        };
        let pattern = match pat {
            Expr::Lit(Lit::Str(p)) if self.engine() == Engine::SqlServer => {
                // SQL Server da significado a los corchetes en el patrón: se escapan.
                if esc == "[" || esc == "]" {
                    return Err("LIKE con corchete como escape en SQL Server".into());
                }
                self.string(&p.replace('[', &format!("{esc}[")))
            }
            Expr::Lit(Lit::Str(_)) => self.value(pat)?,
            _ if self.engine() == Engine::SqlServer => {
                return Err("LIKE con un patrón que no es literal en SQL Server".into());
            }
            _ => self.value(pat)?,
        };
        Ok(format!(
            "({} {not}LIKE {pattern} ESCAPE {})",
            self.value(e)?,
            self.string(&esc)
        ))
    }

    fn string(&mut self, s: &str) -> String {
        if s.is_empty() && self.engine() == Engine::Oracle {
            self.warn("Oracle trata el texto vacío '' como NULL".into());
        }
        let prefix = if self.engine() == Engine::SqlServer && self.t.version < (2019, 0) {
            "N"
        } else {
            ""
        };
        format!("{prefix}'{}'", s.replace('\'', "''"))
    }

    /// La expresión como valor.
    fn value(&mut self, e: &Expr) -> R {
        if e.is_boolean() {
            let c = self.cond(e)?;
            return Ok(format!("(CASE WHEN {c} THEN 1 WHEN NOT {c} THEN 0 END)"));
        }
        Ok(match e {
            Expr::Lit(l) => self.literal(l)?,
            Expr::Col(c) => self.t.quote(c),
            Expr::Unary(UnOp::Neg, x) => format!("(-{})", self.value(x)?),
            Expr::Unary(UnOp::BitNot, _) => return Err("operador de bits ~".into()),
            Expr::Unary(UnOp::Not, _) => unreachable!("is_boolean"),
            Expr::Binary(op, a, b) => self.arith(*op, a, b)?,
            Expr::Case {
                operand,
                whens,
                otherwise,
            } => {
                let mut s = "(CASE".to_string();
                if let Some(o) = operand {
                    s.push(' ');
                    s.push_str(&self.value(o)?);
                }
                for (w, then) in whens {
                    let w = if operand.is_some() {
                        self.value(w)?
                    } else {
                        self.cond(w)?
                    };
                    s.push_str(&format!(" WHEN {w} THEN {}", self.value(then)?));
                }
                if let Some(x) = otherwise {
                    s.push_str(&format!(" ELSE {}", self.value(x)?));
                }
                s.push_str(" END)");
                s
            }
            Expr::Func(f, args) => self.func(*f, args)?,
            Expr::Cast(x, ty) => self.cast(x, *ty)?,
            Expr::Collate(..) => return Err("COLLATE: las colaciones no se corresponden".into()),
            _ => unreachable!("is_boolean"),
        })
    }

    fn literal(&mut self, l: &Lit) -> R {
        let e = self.engine();
        Ok(match l {
            Lit::Null => "NULL".into(),
            Lit::Bool(b) => (if *b { "1" } else { "0" }).into(),
            Lit::Int(n) => n.to_string(),
            Lit::UInt(n) => n.to_string(),
            Lit::Decimal(d) => d.to_string(),
            Lit::Double(x) => format!("{x:e}"),
            Lit::Str(s) => self.string(s),
            Lit::Hex(_) => return Err("literal hexadecimal (número o binario según el uso)".into()),
            Lit::Date(d) => match e {
                Engine::SqlServer => format!("CAST('{d}' AS DATE)"),
                _ => format!("DATE '{d}'"),
            },
            Lit::DateTime(dt, fsp) => {
                let s = kabi_types::temporal::Shown(*dt, *fsp).to_string();
                match e {
                    Engine::SqlServer => format!("CAST('{s}' AS DATETIME2({fsp}))"),
                    _ => format!("TIMESTAMP '{s}'"),
                }
            }
            Lit::Time(..) => {
                return Err("literal TIME (en MySQL pasa de 24 horas y puede ser negativo)".into());
            }
        })
    }

    fn arith(&mut self, op: BinOp, a: &Expr, b: &Expr) -> R {
        let e = self.engine();
        let (x, y) = (self.value(a)?, self.value(b)?);
        Ok(match op {
            BinOp::Add => format!("({x} + {y})"),
            BinOp::Sub => format!("({x} - {y})"),
            BinOp::Mul => format!("({x} * {y})"),
            BinOp::Div => {
                // `/` de MySQL es siempre exacta; en SQL Server, PostgreSQL y Db2 dos
                // enteros dan una división entera.
                self.warn("la escala de los resultados de / puede diferir de la de MySQL".into());
                match e {
                    Engine::Oracle => format!("({x} / {y})"),
                    Engine::PostgreSql => format!("(CAST({x} AS numeric) / {y})"),
                    Engine::SqlServer => format!("(CAST({x} AS DECIMAL(38, 10)) / {y})"),
                    _ => format!("(CAST({x} AS DECIMAL(31, 10)) / {y})"),
                }
            }
            BinOp::IntDiv => match e {
                Engine::Oracle => format!("TRUNC({x} / {y})"),
                Engine::PostgreSql => format!("trunc(CAST({x} AS numeric) / {y})"),
                Engine::SqlServer => format!("ROUND(CAST({x} AS DECIMAL(38, 10)) / {y}, 0, 1)"),
                _ => format!("TRUNCATE(CAST({x} AS DECIMAL(31, 10)) / {y}, 0)"),
            },
            // Todos dan al resto el signo del dividendo, como MySQL.
            BinOp::Mod => match e {
                Engine::SqlServer => format!("({x} % {y})"),
                _ => format!("MOD({x}, {y})"),
            },
            BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor | BinOp::Shl | BinOp::Shr => {
                return Err("operadores de bits".into());
            }
            _ => unreachable!("aritmética"),
        })
    }

    /// Un entero literal no negativo (posiciones y longitudes de texto).
    fn count(&mut self, e: &Expr, what: &str) -> Result<i64, String> {
        match e {
            Expr::Lit(Lit::Int(n)) => Ok(*n),
            _ => Err(format!("{what} que no es un entero literal")),
        }
    }

    fn func(&mut self, f: Func, args: &[Expr]) -> R {
        use Func::*;
        let e = self.engine();
        let mut v = Vec::with_capacity(args.len());
        for a in args {
            v.push(self.value(a)?);
        }
        let call = |name: &str, v: &[String]| format!("{name}({})", v.join(", "));
        Ok(match f {
            Abs | Floor | Sign | Lower | Upper | Coalesce | NullIf | Replace => call(f.name(), &v),
            Ceil => call(
                if e == Engine::Oracle {
                    "CEIL"
                } else {
                    "CEILING"
                },
                &v,
            ),
            Round => {
                if v.len() == 1 && e == Engine::SqlServer {
                    v.push("0".into());
                }
                call("ROUND", &v)
            }
            Truncate => match e {
                Engine::Oracle => call("TRUNC", &v),
                Engine::PostgreSql => call("trunc", &v),
                Engine::SqlServer => format!("ROUND({}, {}, 1)", v[0], v[1]),
                _ => call("TRUNCATE", &v),
            },
            Greatest | Least => {
                // NULL si algún argumento lo es, como MySQL (PostgreSQL y SQL Server los
                // ignoran).
                if matches!(e, Engine::Oracle | Engine::Db2) {
                    call(f.name(), &v)
                } else {
                    let any_null = v
                        .iter()
                        .map(|x| format!("{x} IS NULL"))
                        .collect::<Vec<_>>()
                        .join(" OR ");
                    let cmp = if f == Greatest { ">=" } else { "<=" };
                    let mut acc = v[0].clone();
                    for x in &v[1..] {
                        acc = format!("CASE WHEN {acc} {cmp} {x} THEN {acc} ELSE {x} END");
                    }
                    format!("(CASE WHEN {any_null} THEN NULL ELSE {acc} END)")
                }
            }
            IfNull => call("COALESCE", &v),
            If => {
                let c = self.cond(&args[0])?;
                format!("(CASE WHEN {c} THEN {} ELSE {} END)", v[1], v[2])
            }
            Concat => {
                self.warn(
                    "CONCAT de números los convierte a texto con el formato del destino".into(),
                );
                let any_null = v
                    .iter()
                    .map(|x| format!("{x} IS NULL"))
                    .collect::<Vec<_>>()
                    .join(" OR ");
                let joined = match e {
                    Engine::SqlServer => v
                        .iter()
                        .map(|x| format!("CAST({x} AS NVARCHAR(MAX))"))
                        .collect::<Vec<_>>()
                        .join(" + "),
                    Engine::PostgreSql => v
                        .iter()
                        .map(|x| format!("CAST({x} AS text)"))
                        .collect::<Vec<_>>()
                        .join(" || "),
                    _ => v.join(" || "),
                };
                // Oracle trata NULL como texto vacío al concatenar.
                if e == Engine::Oracle || e == Engine::SqlServer {
                    format!("(CASE WHEN {any_null} THEN NULL ELSE {joined} END)")
                } else {
                    format!("({joined})")
                }
            }
            ConcatWs => match e {
                Engine::PostgreSql => call("concat_ws", &v),
                Engine::SqlServer if self.t.version >= (2017, 0) => {
                    // SQL Server da '' con el separador NULL; MySQL, NULL.
                    format!(
                        "(CASE WHEN {} IS NULL THEN NULL ELSE {} END)",
                        v[0],
                        call("CONCAT_WS", &v)
                    )
                }
                _ => return Err("CONCAT_WS".into()),
            },
            Length => match e {
                Engine::Oracle => call("LENGTHB", &v),
                Engine::SqlServer if self.t.version >= (2019, 0) => call("DATALENGTH", &v),
                Engine::SqlServer => {
                    return Err("LENGTH en bytes (SQL Server anterior a 2019 usa UTF-16)".into());
                }
                Engine::PostgreSql => call("octet_length", &v),
                _ => call("OCTET_LENGTH", &v),
            },
            CharLength => match e {
                Engine::Oracle => call("LENGTH", &v),
                // LEN no cuenta los espacios finales.
                Engine::SqlServer => format!("(LEN({} + N'x') - 1)", v[0]),
                Engine::PostgreSql => call("char_length", &v),
                _ => format!("CHARACTER_LENGTH({} USING CODEUNITS32)", v[0]),
            },
            Substring => {
                let pos = self.count(&args[1], "SUBSTRING con una posición")?;
                if pos < 1 {
                    return Err("SUBSTRING con una posición menor que 1".into());
                }
                let len = match args.get(2) {
                    Some(l) => Some(self.count(l, "SUBSTRING con una longitud")?),
                    None => None,
                };
                if len.is_some_and(|l| l < 0) {
                    return Err("SUBSTRING con una longitud negativa".into());
                }
                let s = &v[0];
                match (e, len) {
                    (Engine::Oracle, Some(l)) => format!("SUBSTR({s}, {pos}, {l})"),
                    (Engine::Oracle, None) => format!("SUBSTR({s}, {pos})"),
                    (Engine::SqlServer, l) => {
                        format!("SUBSTRING({s}, {pos}, {})", l.unwrap_or(i32::MAX as i64))
                    }
                    (Engine::PostgreSql, Some(l)) => format!("substr({s}, {pos}, {l})"),
                    (Engine::PostgreSql, None) => format!("substr({s}, {pos})"),
                    (_, Some(l)) => format!("SUBSTRING({s}, {pos}, {l} USING CODEUNITS32)"),
                    (_, None) => format!("SUBSTRING({s}, {pos} USING CODEUNITS32)"),
                }
            }
            Left | Right => {
                let n = self.count(&args[1], "LEFT o RIGHT con una longitud")?;
                if n < 0 {
                    return Err("LEFT o RIGHT con una longitud negativa".into());
                }
                let s = &v[0];
                match e {
                    Engine::Oracle if n == 0 => "NULL".into(),
                    Engine::Oracle if f == Left => format!("SUBSTR({s}, 1, {n})"),
                    Engine::Oracle => format!("SUBSTR({s}, -{n})"),
                    _ => call(f.name(), &[s.clone(), n.to_string()]),
                }
            }
            Trim(side) => {
                let what = match args.get(1) {
                    None => None,
                    Some(Expr::Lit(Lit::Str(c))) if c.chars().count() == 1 => Some(v[1].clone()),
                    Some(_) => {
                        // MySQL quita la subcadena entera; los demás, cada carácter.
                        return Err("TRIM de algo que no es un carácter literal".into());
                    }
                };
                let side = match side {
                    TrimSide::Both => "BOTH",
                    TrimSide::Leading => "LEADING",
                    TrimSide::Trailing => "TRAILING",
                };
                match (e, what) {
                    (Engine::SqlServer, _) if self.t.version < (2022, 0) => {
                        return Err("TRIM con lado (SQL Server anterior a 2022)".into());
                    }
                    (_, Some(w)) => format!("TRIM({side} {w} FROM {})", v[0]),
                    (_, None) => format!("TRIM({side} FROM {})", v[0]),
                }
            }
            LTrim | RTrim => call(f.name(), &v),
            Year | Month | Day | Hour | Minute | Second => {
                let part = match f {
                    Year => "YEAR",
                    Month => "MONTH",
                    Day => "DAY",
                    Hour => "HOUR",
                    Minute => "MINUTE",
                    _ => "SECOND",
                };
                match e {
                    Engine::SqlServer => format!("DATEPART({part}, {})", v[0]),
                    Engine::Db2 => format!("{part}({})", v[0]),
                    Engine::PostgreSql => format!("floor(EXTRACT({part} FROM {}))", v[0]),
                    // Oracle no extrae la hora de un DATE: se pasa a TIMESTAMP.
                    _ => format!("FLOOR(EXTRACT({part} FROM CAST({} AS TIMESTAMP)))", v[0]),
                }
            }
            DateOf => match e {
                Engine::Oracle => call("TRUNC", &v),
                Engine::Db2 => call("DATE", &v),
                _ => format!("CAST({} AS DATE)", v[0]),
            },
            // `CHECK` las rechaza al crearlo; no llegan aquí.
            Now | SysDate | CurDate | CurTime | UtcTimestamp | UnixTimestamp | Rand | Uuid
            | UuidShort | User | CurrentUser | ConnectionId | Database | LastInsertId
            | FoundRows | RowCount => return Err(format!("{} no es determinista", f.name())),
        })
    }

    fn cast(&mut self, x: &Expr, ty: CastType) -> R {
        let v = self.value(x)?;
        Ok(match ty {
            CastType::Decimal(p, s) => {
                let max: u8 = match self.engine() {
                    Engine::Oracle | Engine::SqlServer => 38,
                    Engine::Db2 => 31,
                    // PostgreSQL llega a 1000; MySQL a 65, que es el máximo de origen.
                    _ => u8::MAX,
                };
                if p > max {
                    return Err(format!("CAST AS DECIMAL({p}, {s}): pasa de {max} dígitos"));
                }
                format!("CAST({v} AS DECIMAL({p}, {s}))")
            }
            CastType::Date => match self.engine() {
                Engine::Oracle => format!("TRUNC({v})"),
                _ => format!("CAST({v} AS DATE)"),
            },
            other => {
                return Err(format!(
                    "CAST AS {other}: la conversión difiere de la de MySQL"
                ));
            }
        })
    }
}

/// Funciones de texto: no valen como condición fuera de MySQL.
fn is_text_func(e: &Expr) -> bool {
    use Func::*;
    matches!(
        e,
        Expr::Func(
            Concat
                | ConcatWs
                | Lower
                | Upper
                | Substring
                | Left
                | Right
                | Trim(_)
                | LTrim
                | RTrim
                | Replace,
            _
        )
    )
}
