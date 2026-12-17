//! Simulación de las expresiones (hito 5b).
//!
//! Cada semilla crea un esquema y unas filas al azar y genera cientos de expresiones
//! con todos los nodos, funciones, literales y colaciones. De cada una comprueba:
//!
//! - **Formatos.** El texto normalizado se vuelve a analizar al mismo árbol y al mismo
//!   texto; la forma serializada vuelve al mismo árbol, y una forma manipulada da un
//!   error o un árbol cuya serialización son esos mismos bytes (una sola forma por
//!   árbol). Un texto manipulado da un error o una expresión estable, nunca un pánico.
//! - **Evaluación.** Ninguna fila provoca un pánico; el valor es del tipo calculado al
//!   enlazar; evaluar dos veces da lo mismo; en modo estricto el primer aviso es el
//!   error, y sin avisos el resultado no cambia.
//! - **Leyes.** Doble negación, De Morgan, `IN` como cadena de `OR`, `BETWEEN` como dos
//!   comparaciones, `NOT IN` como `NOT (IN)`, simetría de las comparaciones,
//!   conmutatividad de `+` y `*`, `x = x` nunca falso, `IS NULL` como `<=> NULL`.
//! - **Referencias.** Aritmética entera y decimal contra i128 (desbordamientos
//!   incluidos), orden de cadenas contra la clave de la colación, `LIKE` de una cadena
//!   consigo misma escapada, `CONCAT(LEFT(s, n), SUBSTRING(s, n + 1)) = s`.
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una.

use kabi_expr::{
    BinOp, CastType, Ctx, EvalError, Expr, Func, IsWhat, Lit, STACK_SIZE, TrimSide, UnOp, bind,
    decode, encode, parse,
};
use kabi_sim::Rng;
use kabi_types::{Collation, ColumnType, Date, DateTime, Decimal, Value, uca};

const STRINGS: [&str; 26] = [
    "",
    "a",
    "A",
    "á",
    "abc",
    "ABC",
    "10",
    " 12 ",
    "1e3",
    "-7.5",
    "2024-01-02",
    "2024-01-02 10:20:30",
    "10:20:30",
    "ß",
    "ss",
    "%",
    "_",
    "\\",
    "'",
    "x%y",
    "ñ",
    "Ñandú",
    "😀",
    "a b",
    "0x1F",
    "abc%",
];

const COLLATIONS: [Collation; 3] = [
    Collation::Binary,
    Collation::Utf8mb4Bin,
    Collation::Utf8mb4AiCi,
];

#[derive(Debug, Default, Clone)]
struct Totals {
    exprs: u64,
    bound: u64,
    bind_errors: u64,
    evals: u64,
    eval_errors: u64,
    overflows: u64,
    warnings: u64,
    strict_errors: u64,
    nondeterministic: u64,
    text_mutations: u64,
    text_mutations_parsed: u64,
    byte_mutations: u64,
    byte_mutations_decoded: u64,
    laws: u64,
    arith_refs: u64,
    arith_overflows: u64,
    string_orders: u64,
    likes: u64,
    deep: u64,
}

impl Totals {
    fn add(&mut self, o: &Totals) {
        self.exprs += o.exprs;
        self.bound += o.bound;
        self.bind_errors += o.bind_errors;
        self.evals += o.evals;
        self.eval_errors += o.eval_errors;
        self.overflows += o.overflows;
        self.warnings += o.warnings;
        self.strict_errors += o.strict_errors;
        self.nondeterministic += o.nondeterministic;
        self.text_mutations += o.text_mutations;
        self.text_mutations_parsed += o.text_mutations_parsed;
        self.byte_mutations += o.byte_mutations;
        self.byte_mutations_decoded += o.byte_mutations_decoded;
        self.laws += o.laws;
        self.arith_refs += o.arith_refs;
        self.arith_overflows += o.arith_overflows;
        self.string_orders += o.string_orders;
        self.likes += o.likes;
        self.deep += o.deep;
    }
}

struct Sim {
    rng: Rng,
    schema: Vec<(String, ColumnType)>,
    rows: Vec<Vec<Value>>,
    t: Totals,
}

fn b(e: Expr) -> Box<Expr> {
    Box::new(e)
}

fn lit(l: Lit) -> Expr {
    Expr::Lit(l)
}

fn bin(op: BinOp, a: Expr, c: Expr) -> Expr {
    Expr::Binary(op, b(a), b(c))
}

fn not(a: Expr) -> Expr {
    Expr::Unary(UnOp::Not, b(a))
}

/// Entero literal con signo: un `-` unario delante si es negativo (la forma del parser).
fn int_expr(n: i128) -> Expr {
    let mag = n.unsigned_abs();
    let l = if mag <= i64::MAX as u128 {
        Lit::Int(mag as i64)
    } else if mag <= u64::MAX as u128 {
        Lit::UInt(mag as u64)
    } else {
        Lit::Decimal(Decimal::from_i128(mag as i128))
    };
    if n < 0 {
        Expr::Unary(UnOp::Neg, b(lit(l)))
    } else {
        lit(l)
    }
}

impl Sim {
    fn new(seed: u64) -> Self {
        let mut rng = Rng::new(seed);
        let all = [
            ColumnType::Int { unsigned: false },
            ColumnType::BigInt { unsigned: true },
            ColumnType::TinyInt { unsigned: false },
            ColumnType::Decimal {
                precision: 10,
                scale: 2,
            },
            ColumnType::Decimal {
                precision: 40,
                scale: 0,
            },
            ColumnType::Double,
            ColumnType::VarChar {
                len: 20,
                collation: Collation::Utf8mb4AiCi,
            },
            ColumnType::VarChar {
                len: 20,
                collation: Collation::Utf8mb4Bin,
            },
            ColumnType::Char {
                len: 10,
                collation: Collation::Utf8mb4AiCi,
            },
            ColumnType::VarBinary { len: 20 },
            ColumnType::Date,
            ColumnType::DateTime { fsp: 3 },
            ColumnType::Timestamp { fsp: 0 },
            ColumnType::Time { fsp: 0 },
            ColumnType::Year,
        ];
        let ncols = 1 + rng.below(6) as usize;
        let schema: Vec<(String, ColumnType)> = (0..ncols)
            .map(|i| (format!("c{i}"), all[rng.below(all.len() as u64) as usize]))
            .collect();
        let mut sim = Sim {
            rng,
            schema,
            rows: Vec::new(),
            t: Totals::default(),
        };
        for _ in 0..4 {
            let row = sim
                .schema
                .clone()
                .iter()
                .map(|(_, ct)| sim.value(*ct))
                .collect();
            sim.rows.push(row);
        }
        sim
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.rng.below(items.len() as u64) as usize]
    }

    fn chance(&mut self, p: f64) -> bool {
        self.rng.chance(p)
    }

    fn random_int(&mut self) -> i128 {
        match self.rng.below(6) {
            0 => self.pick(&[0, 1, -1, 2, 10, 100]),
            1 => self.pick(&[
                i64::MIN as i128,
                i64::MAX as i128,
                u64::MAX as i128,
                i32::MAX as i128,
            ]),
            2 => self.rng.below(1000) as i128 - 500,
            3 => self.rng.next_u64() as i64 as i128,
            4 => (self.rng.next_u64() >> self.rng.below(64)) as i128,
            _ => self.rng.below(20) as i128,
        }
    }

    fn random_decimal(&mut self) -> Decimal {
        let span = if self.chance(0.1) { 60 } else { 12 };
        let digits = 1 + self.rng.below(span) as usize;
        let scale = self.rng.below(digits.min(30) as u64 + 1) as usize;
        let mut s: String = (0..digits)
            .map(|_| char::from(b'0' + self.rng.below(10) as u8))
            .collect();
        if scale > 0 {
            s.insert(digits - scale, '.');
        }
        Decimal::parse(&s).expect("decimal válido")
    }

    fn random_double(&mut self) -> f64 {
        match self.rng.below(5) {
            0 => self.pick(&[0.0, 0.5, 1.0, 2.5, 3.0, 1e15, 1e-7, 0.1]),
            1 => self.pick(&[1e300, 1.7976931348623157e308, 5e-324]),
            2 => self.rng.below(1000) as f64 / 8.0,
            _ => f64::from_bits(self.rng.next_u64() >> 2).abs().min(1e300),
        }
    }

    fn random_string(&mut self) -> String {
        if self.chance(0.2) {
            let n = self.rng.below(4) as usize;
            (0..n)
                .map(|_| self.pick(&STRINGS))
                .collect::<Vec<_>>()
                .concat()
        } else {
            self.pick(&STRINGS).to_string()
        }
    }

    fn random_date(&mut self) -> Date {
        loop {
            let y = self.pick(&[1, 1970, 1999, 2000, 2024, 2038, 9999]) as u16;
            if let Some(d) = Date::new(
                y,
                1 + self.rng.below(12) as u8,
                1 + self.rng.below(31) as u8,
            ) {
                return d;
            }
        }
    }

    fn random_fsp_micros(&mut self, fsp: u8) -> u64 {
        let unit = 10u64.pow(6 - u32::from(fsp));
        self.rng.below(1_000_000 / unit) * unit
    }

    fn random_lit(&mut self) -> Lit {
        match self.rng.below(12) {
            0 => Lit::Null,
            1 => Lit::Bool(self.chance(0.5)),
            2 | 3 => {
                let n = self.random_int().unsigned_abs();
                if n <= i64::MAX as u128 {
                    Lit::Int(n as i64)
                } else {
                    Lit::UInt(n as u64)
                }
            }
            4 => Lit::Decimal(self.random_decimal()),
            5 => Lit::Double(self.random_double()),
            6 | 7 => Lit::Str(self.random_string()),
            8 => {
                let n = self.rng.below(10) as usize;
                Lit::Hex((0..n).map(|_| self.rng.below(256) as u8).collect())
            }
            9 => Lit::Date(self.random_date()),
            10 => {
                let fsp = self.rng.below(7) as u8;
                let micros = self.rng.below(86_400) * 1_000_000 + self.random_fsp_micros(fsp);
                Lit::DateTime(
                    DateTime {
                        date: self.random_date(),
                        micros,
                    },
                    fsp,
                )
            }
            _ => {
                let fsp = self.rng.below(7) as u8;
                let secs = self.rng.below(838 * 3600 + 59 * 60 + 60) as i64;
                let t = secs * 1_000_000 + self.random_fsp_micros(fsp) as i64;
                let t = t.min(kabi_types::temporal::TIME_MAX);
                let t = t - t % 10i64.pow(6 - u32::from(fsp));
                Lit::Time(if self.chance(0.3) { -t } else { t }, fsp)
            }
        }
    }

    fn value(&mut self, ct: ColumnType) -> Value {
        if self.chance(0.15) {
            return Value::Null;
        }
        let raw = match ct {
            ColumnType::Double => {
                Value::Double(self.random_double() * if self.chance(0.3) { -1.0 } else { 1.0 })
            }
            ColumnType::Decimal { .. } => Value::Decimal(self.random_decimal()),
            ColumnType::VarChar { .. } | ColumnType::Char { .. } => {
                Value::Bytes(self.random_string().into_bytes())
            }
            ColumnType::VarBinary { .. } => {
                let n = self.rng.below(5) as usize;
                Value::Bytes((0..n).map(|_| self.rng.below(256) as u8).collect())
            }
            ColumnType::Date => Value::Date(self.random_date()),
            ColumnType::DateTime { .. } | ColumnType::Timestamp { .. } => {
                Value::DateTime(DateTime {
                    date: self.random_date(),
                    micros: self.rng.below(86_400) * 1_000_000 + self.random_fsp_micros(3),
                })
            }
            ColumnType::Time { .. } => Value::Time(self.rng.below(838 * 3600) as i64 * 1_000_000),
            ColumnType::Year => Value::Int(self.pick(&[0, 1901, 2024, 2155])),
            _ => {
                let n = self.random_int();
                if n < 0 {
                    Value::Int(n.max(i64::MIN as i128) as i64)
                } else {
                    Value::UInt(n.min(u64::MAX as i128) as u64)
                }
            }
        };
        ct.coerce(&raw).unwrap_or(Value::Null)
    }

    fn column(&mut self) -> Expr {
        let i = self.rng.below(self.schema.len() as u64) as usize;
        let name = self.schema[i].0.clone();
        Expr::Col(if self.chance(0.2) {
            name.to_uppercase()
        } else {
            name
        })
    }

    fn leaf(&mut self) -> Expr {
        if self.chance(0.5) {
            self.column()
        } else {
            let l = self.random_lit();
            lit(l)
        }
    }

    fn expr(&mut self, depth: usize) -> Expr {
        if depth == 0 || self.chance(0.25) {
            return self.leaf();
        }
        let d = depth - 1;
        match self.rng.below(12) {
            0 => {
                let op = self.pick(&[UnOp::Neg, UnOp::Not, UnOp::BitNot]);
                Expr::Unary(op, b(self.expr(d)))
            }
            1..=3 => {
                let op = self.pick(&BINOPS);
                bin(op, self.expr(d), self.expr(d))
            }
            4 => {
                let w = self.pick(&[IsWhat::Null, IsWhat::True, IsWhat::False, IsWhat::Unknown]);
                Expr::Is(b(self.expr(d)), w, self.chance(0.5))
            }
            5 => Expr::Between {
                e: b(self.expr(d)),
                lo: b(self.expr(d)),
                hi: b(self.expr(d)),
                negated: self.chance(0.3),
            },
            6 => {
                let n = 1 + self.rng.below(4) as usize;
                Expr::In {
                    e: b(self.expr(d)),
                    list: (0..n).map(|_| self.expr(d)).collect(),
                    negated: self.chance(0.3),
                }
            }
            7 => {
                let pat = if self.chance(0.7) {
                    lit(Lit::Str(self.random_string()))
                } else {
                    self.expr(d)
                };
                let escape = match self.rng.below(4) {
                    0 => Some(b(lit(Lit::Str(
                        self.pick(&["|", "!", "", "%"]).to_string(),
                    )))),
                    1 => Some(b(self.expr(d))),
                    _ => None,
                };
                Expr::Like {
                    e: b(self.expr(d)),
                    pat: b(pat),
                    escape,
                    negated: self.chance(0.3),
                }
            }
            8 => {
                let n = 1 + self.rng.below(3) as usize;
                Expr::Case {
                    operand: if self.chance(0.5) {
                        Some(b(self.expr(d)))
                    } else {
                        None
                    },
                    whens: (0..n).map(|_| (self.expr(d), self.expr(d))).collect(),
                    otherwise: if self.chance(0.6) {
                        Some(b(self.expr(d)))
                    } else {
                        None
                    },
                }
            }
            9 | 10 => {
                let f = self.pick(&FUNCS);
                let (min, max) = f.arity();
                let max = max.unwrap_or(min + 3);
                let n = min + self.rng.below((max - min + 1) as u64) as usize;
                let args = if matches!(
                    f,
                    Func::Now | Func::SysDate | Func::CurTime | Func::UtcTimestamp
                ) {
                    (0..n)
                        .map(|_| lit(Lit::Int(self.rng.below(8) as i64)))
                        .collect()
                } else {
                    (0..n).map(|_| self.expr(d)).collect()
                };
                Expr::Func(f, args)
            }
            _ if self.chance(0.6) => {
                let t = match self.rng.below(9) {
                    0 => CastType::Signed,
                    1 => CastType::Unsigned,
                    2 => {
                        let p = 1 + self.rng.below(65) as u8;
                        CastType::Decimal(p, self.rng.below(u64::from(p.min(30)) + 1) as u8)
                    }
                    3 => CastType::Double,
                    4 => CastType::Char(if self.chance(0.5) {
                        Some(self.rng.below(6) as u32)
                    } else {
                        None
                    }),
                    5 => CastType::Binary(if self.chance(0.5) {
                        Some(self.rng.below(6) as u32)
                    } else {
                        None
                    }),
                    6 => CastType::Date,
                    7 => CastType::DateTime(self.rng.below(7) as u8),
                    _ => CastType::Time(self.rng.below(7) as u8),
                };
                Expr::Cast(b(self.expr(d)), t)
            }
            _ => {
                let c = self.pick(&COLLATIONS);
                Expr::Collate(b(self.expr(d)), c)
            }
        }
    }

    fn eval(
        &self,
        e: &Expr,
        row: &[Value],
        strict: bool,
    ) -> Option<(Result<Value, EvalError>, usize)> {
        let typed = bind(e, &self.schema[..]).ok()?;
        let mut cx = Ctx::new(strict);
        let r = typed.eval(row, &mut cx);
        Some((r, cx.warning_count()))
    }

    /// Valor sin errores en modo no estricto, o `None`.
    fn value_of(&self, e: &Expr, row: &[Value]) -> Option<Value> {
        match self.eval(e, row, false)? {
            (Ok(v), _) => Some(v),
            _ => None,
        }
    }

    fn law(&mut self, a: &Expr, c: &Expr, what: &str) {
        for row in self.rows.clone() {
            if let (Some(x), Some(y)) = (self.value_of(a, &row), self.value_of(c, &row)) {
                assert_eq!(x, y, "ley {what}: {a} frente a {c} en {row:?}");
                self.t.laws += 1;
            }
        }
    }

    fn check_formats(&mut self, e: &Expr) {
        let text = e.to_string();
        let again = parse(&text).unwrap_or_else(|err| panic!("{text}: {err}"));
        assert_eq!(&again, e, "el texto {text} no vuelve al árbol");
        assert_eq!(again.to_string(), text);
        let bytes = encode(e);
        assert_eq!(
            decode(&bytes).as_ref(),
            Ok(e),
            "la forma serializada no vuelve"
        );
        // Bytes manipulados.
        for _ in 0..2 {
            let mut m = bytes.clone();
            match self.rng.below(3) {
                0 => {
                    let i = self.rng.below(m.len() as u64) as usize;
                    m[i] ^= 1 + self.rng.below(255) as u8;
                }
                1 => m.truncate(self.rng.below(m.len() as u64) as usize),
                _ => {
                    let i = self.rng.below(m.len() as u64 + 1) as usize;
                    m.insert(i, self.rng.below(256) as u8);
                }
            }
            self.t.byte_mutations += 1;
            if let Ok(x) = decode(&m) {
                self.t.byte_mutations_decoded += 1;
                assert_eq!(encode(&x), m, "dos formas serializadas para un árbol");
            }
        }
        // Texto manipulado.
        const TOKENS: [&str; 16] = [
            "(", ")", "'", "`", " NOT ", "-", "1e", "/*", "-- ", "X'", "\\", ",", " CASE ",
            " END ", "é", " AND ",
        ];
        let chars: Vec<char> = text.chars().collect();
        let mut m = chars.clone();
        for _ in 0..1 + self.rng.below(3) {
            let i = self.rng.below(m.len() as u64 + 1) as usize;
            match self.rng.below(3) {
                0 if i < m.len() => {
                    let n = 1 + self.rng.below(4) as usize;
                    m.drain(i..(i + n).min(m.len()));
                }
                1 => {
                    let t = self.pick(&TOKENS);
                    for (k, c) in t.chars().enumerate() {
                        m.insert(i + k, c);
                    }
                }
                _ => {
                    let j = self.rng.below(m.len() as u64 + 1) as usize;
                    let (lo, hi) = (i.min(j), i.max(j));
                    let seg: Vec<char> = m[lo..hi.min(lo + 8)].to_vec();
                    for (k, c) in seg.into_iter().enumerate() {
                        m.insert(hi.min(m.len()) + k, c);
                    }
                }
            }
        }
        let mt: String = m.into_iter().collect();
        self.t.text_mutations += 1;
        if let Ok(x) = parse(&mt) {
            self.t.text_mutations_parsed += 1;
            let tx = x.to_string();
            assert_eq!(parse(&tx).as_ref(), Ok(&x), "{mt} → {tx} no es estable");
        }
    }

    fn check_eval(&mut self, e: &Expr) {
        let typed = match bind(e, &self.schema[..]) {
            Ok(t) => t,
            Err(_) => {
                self.t.bind_errors += 1;
                return;
            }
        };
        self.t.bound += 1;
        for row in self.rows.clone() {
            let mut cx = Ctx::new(false);
            let r = typed.eval(&row, &mut cx);
            self.t.evals += 1;
            let mut cx2 = Ctx::new(false);
            assert_eq!(
                typed.eval(&row, &mut cx2),
                r,
                "{e}: dos evaluaciones distintas"
            );
            let mut strict = Ctx::new(true);
            let rs = typed.eval(&row, &mut strict);
            match &r {
                Ok(v) => {
                    assert!(typed.ty().admits(v), "{e}: {v:?} no es {:?}", typed.ty());
                    if cx.warnings().is_empty() {
                        assert_eq!(rs.as_ref(), Ok(v), "{e}: el modo estricto cambió el valor");
                    } else {
                        self.t.warnings += cx.warning_count() as u64;
                        assert_eq!(
                            rs,
                            Err(EvalError::Strict(cx.warnings()[0].clone())),
                            "{e}: el modo estricto no paró en el primer aviso"
                        );
                        self.t.strict_errors += 1;
                    }
                }
                Err(err) => {
                    self.t.eval_errors += 1;
                    match err {
                        EvalError::Overflow(_) => self.t.overflows += 1,
                        EvalError::Nondeterministic(_) => self.t.nondeterministic += 1,
                        EvalError::BitwiseSize => {}
                        EvalError::Strict(_) => panic!("{e}: error estricto sin modo estricto"),
                    }
                    assert!(rs.is_err(), "{e}: el modo estricto evitó un error");
                }
            }
        }
    }

    fn check_laws(&mut self, x: &Expr, y: &Expr, z: &Expr) {
        // Doble negación: NOT NOT x es la verdad de x.
        let truth = Expr::Case {
            operand: None,
            whens: vec![
                (Expr::Is(b(x.clone()), IsWhat::Null, false), lit(Lit::Null)),
                (x.clone(), lit(Lit::Int(1))),
            ],
            otherwise: Some(b(lit(Lit::Int(0)))),
        };
        self.law(&not(not(x.clone())), &truth, "doble negación");
        // De Morgan.
        self.law(
            &not(bin(BinOp::And, x.clone(), y.clone())),
            &bin(BinOp::Or, not(x.clone()), not(y.clone())),
            "De Morgan (AND)",
        );
        self.law(
            &not(bin(BinOp::Or, x.clone(), y.clone())),
            &bin(BinOp::And, not(x.clone()), not(y.clone())),
            "De Morgan (OR)",
        );
        // IN como cadena de OR, NOT IN como NOT (IN).
        let list = vec![y.clone(), z.clone(), x.clone()];
        let inx = Expr::In {
            e: b(x.clone()),
            list: list.clone(),
            negated: false,
        };
        let chain = list
            .iter()
            .map(|i| bin(BinOp::Eq, x.clone(), i.clone()))
            .reduce(|acc, c| bin(BinOp::Or, acc, c))
            .expect("no vacía");
        self.law(&inx, &chain, "IN como OR");
        self.law(
            &Expr::In {
                e: b(x.clone()),
                list,
                negated: true,
            },
            &not(inx),
            "NOT IN",
        );
        // BETWEEN como dos comparaciones.
        self.law(
            &Expr::Between {
                e: b(x.clone()),
                lo: b(y.clone()),
                hi: b(z.clone()),
                negated: false,
            },
            &bin(
                BinOp::And,
                bin(BinOp::Ge, x.clone(), y.clone()),
                bin(BinOp::Le, x.clone(), z.clone()),
            ),
            "BETWEEN",
        );
        // Simetría de las comparaciones y conmutatividad.
        for (op, flip) in [
            (BinOp::Lt, BinOp::Gt),
            (BinOp::Le, BinOp::Ge),
            (BinOp::Eq, BinOp::Eq),
            (BinOp::Ne, BinOp::Ne),
            (BinOp::NullSafeEq, BinOp::NullSafeEq),
            (BinOp::Add, BinOp::Add),
            (BinOp::Mul, BinOp::Mul),
        ] {
            self.law(
                &bin(op, x.clone(), y.clone()),
                &bin(flip, y.clone(), x.clone()),
                "simetría",
            );
        }
        // IS NULL como <=> NULL.
        self.law(
            &Expr::Is(b(x.clone()), IsWhat::Null, false),
            &bin(BinOp::NullSafeEq, x.clone(), lit(Lit::Null)),
            "IS NULL",
        );
        // x = x nunca es falso.
        for row in self.rows.clone() {
            if let Some(v) = self.value_of(&bin(BinOp::Eq, x.clone(), x.clone()), &row) {
                assert!(
                    v == Value::Null || v == Value::Int(1),
                    "{x} = {x} dio {v:?}"
                );
                self.t.laws += 1;
            }
        }
    }

    fn check_arithmetic(&mut self) {
        // Enteros contra i128.
        let (p, q) = (self.random_int(), self.random_int());
        let op = self.pick(&[
            BinOp::Add,
            BinOp::Sub,
            BinOp::Mul,
            BinOp::IntDiv,
            BinOp::Mod,
        ]);
        let unsigned = |n: i128| n > i64::MAX as i128;
        let e = bin(op, int_expr(p), int_expr(q));
        // Un literal negativo es -(literal): su tipo es BIGINT; un literal mayor que
        // BIGINT es BIGINT UNSIGNED, y entonces el resultado es sin signo.
        let result_unsigned = match op {
            BinOp::Mod => unsigned(p),
            _ => unsigned(p) || unsigned(q),
        };
        let reference = match op {
            BinOp::Add => Some(p + q),
            BinOp::Sub => Some(p - q),
            // Si no cabe ni en 128 bits, tampoco cabe en el resultado.
            BinOp::Mul => Some(p.checked_mul(q).unwrap_or(i128::MAX)),
            _ if q == 0 => None,
            BinOp::IntDiv => Some(p / q),
            _ => Some(p % q),
        };
        let operand_fits = |n: i128| n >= i64::MIN as i128 && n <= u64::MAX as i128;
        if !operand_fits(p) || !operand_fits(q) {
            return;
        }
        // -(9223372036854775808) es BIGINT; -(mayor) es DECIMAL: lo dejamos fuera.
        if (p < 0 && p.unsigned_abs() > 1u128 << 63) || (q < 0 && q.unsigned_abs() > 1u128 << 63) {
            return;
        }
        let got = self.eval(&e, &[], false).expect("enlaza").0;
        self.t.arith_refs += 1;
        match reference {
            None => assert_eq!(got, Ok(Value::Null), "{e}"),
            Some(n) => {
                let fits = if result_unsigned {
                    (0..=u64::MAX as i128).contains(&n)
                } else {
                    (i64::MIN as i128..=i64::MAX as i128).contains(&n)
                };
                if fits {
                    let v = if result_unsigned {
                        Value::UInt(n as u64)
                    } else {
                        Value::Int(n as i64)
                    };
                    assert_eq!(got, Ok(v), "{e}");
                } else {
                    assert!(matches!(got, Err(EvalError::Overflow(_))), "{e}: {got:?}");
                    self.t.arith_overflows += 1;
                }
            }
        }
        // Decimales contra enteros escalados.
        let (a, c) = (self.random_decimal(), self.random_decimal());
        let op = self.pick(&[BinOp::Add, BinOp::Sub, BinOp::Mul]);
        let e = bin(
            op,
            lit(Lit::Decimal(a.clone())),
            Expr::Unary(UnOp::Neg, b(lit(Lit::Decimal(c.clone())))),
        );
        let got = self.eval(&e, &[], false).expect("enlaza").0;
        let scaled = |d: &Decimal| -> Option<i128> { d.to_string().replace('.', "").parse().ok() };
        if let (Some(x), Some(y)) = (scaled(&a), scaled(&c)) {
            let y = -y;
            let (sa, sc) = (u32::from(a.scale()), u32::from(c.scale()));
            let (n, scale) = match op {
                BinOp::Mul => (x.checked_mul(y), sa + sc),
                _ => {
                    let s = sa.max(sc);
                    let xa = x.checked_mul(10i128.pow(s - sa));
                    let yc = y.checked_mul(10i128.pow(s - sc));
                    let r = match (xa, yc) {
                        (Some(xa), Some(yc)) if op == BinOp::Add => xa.checked_add(yc),
                        (Some(xa), Some(yc)) => xa.checked_sub(yc),
                        _ => None,
                    };
                    (r, s)
                }
            };
            if let (Some(n), true) = (n, scale <= 30) {
                self.t.arith_refs += 1;
                let mut s = n.unsigned_abs().to_string();
                while s.len() <= scale as usize {
                    s.insert(0, '0');
                }
                if scale > 0 {
                    s.insert(s.len() - scale as usize, '.');
                }
                if n < 0 {
                    s.insert(0, '-');
                }
                let want = Decimal::parse(&s).expect("referencia");
                // Con más de 65 dígitos, MySQL trunca decimales; sin sitio para la
                // parte entera, desborda.
                if want.int_digits() > 65 {
                    assert!(matches!(got, Err(EvalError::Overflow(_))), "{e}: {got:?}");
                } else {
                    let room = (65 - want.int_digits()).min(30) as u8;
                    let want = if want.scale() > room {
                        want.truncate(room)
                    } else {
                        want
                    };
                    match got {
                        Ok(Value::Decimal(d)) => {
                            assert_eq!(
                                d.cmp_value(&want),
                                std::cmp::Ordering::Equal,
                                "{e}: {d} ≠ {want}"
                            )
                        }
                        other => panic!("{e}: {other:?}"),
                    }
                }
            }
        }
    }

    fn check_strings(&mut self) {
        let (s1, s2) = (self.random_string(), self.random_string());
        let (l1, l2) = (lit(Lit::Str(s1.clone())), lit(Lit::Str(s2.clone())));
        let key = |s: &str| {
            let mut k = Vec::new();
            uca::sort_key(s, &mut k);
            k
        };
        let lt = |v: Option<Value>| v == Some(Value::Int(1));
        let ai = lt(self.value_of(&bin(BinOp::Lt, l1.clone(), l2.clone()), &[]));
        assert_eq!(ai, key(&s1) < key(&s2), "'{s1}' < '{s2}' en ai_ci");
        let bin_lt = lt(self.value_of(
            &bin(
                BinOp::Lt,
                Expr::Collate(b(l1.clone()), Collation::Utf8mb4Bin),
                l2.clone(),
            ),
            &[],
        ));
        assert_eq!(
            bin_lt,
            s1.as_bytes() < s2.as_bytes(),
            "'{s1}' < '{s2}' en _bin"
        );
        self.t.string_orders += 2;
        // Una cadena escapada se parece a sí misma, en las tres colaciones.
        let escape = |s: &str| -> String {
            s.chars()
                .flat_map(|c| {
                    if matches!(c, '%' | '_' | '\\') {
                        vec!['\\', c]
                    } else {
                        vec![c]
                    }
                })
                .collect()
        };
        let escaped = escape(&s1);
        let half: String = s1.chars().take(s1.chars().count() / 2).collect();
        let prefix = escape(&half);
        for coll in [Collation::Utf8mb4Bin, Collation::Utf8mb4AiCi] {
            let e = Expr::Like {
                e: b(Expr::Collate(b(l1.clone()), coll)),
                pat: b(lit(Lit::Str(escaped.clone()))),
                escape: None,
                negated: false,
            };
            assert_eq!(self.value_of(&e, &[]), Some(Value::Int(1)), "{e}");
            let e = Expr::Like {
                e: b(l1.clone()),
                pat: b(lit(Lit::Str(format!("{prefix}%")))),
                escape: None,
                negated: false,
            };
            assert_eq!(self.value_of(&e, &[]), Some(Value::Int(1)), "{e}");
            self.t.likes += 2;
        }
        // CONCAT(LEFT(s, n), SUBSTRING(s, n + 1)) = s, byte a byte.
        let n = self.rng.below(6) as i64;
        let e = Expr::Func(
            Func::Concat,
            vec![
                Expr::Func(Func::Left, vec![l1.clone(), lit(Lit::Int(n))]),
                Expr::Func(Func::Substring, vec![l1.clone(), lit(Lit::Int(n + 1))]),
            ],
        );
        assert_eq!(
            self.value_of(&e, &[]),
            Some(Value::Bytes(s1.clone().into_bytes())),
            "{e}"
        );
        let e = Expr::Func(Func::Length, vec![Expr::Func(Func::Concat, vec![l1, l2])]);
        assert_eq!(
            self.value_of(&e, &[]),
            Some(Value::Int((s1.len() + s2.len()) as i64)),
            "{e}"
        );
        self.t.laws += 2;
    }

    fn deep(&mut self) {
        // Una cadena muy anidada cerca del límite: todo cabe en la pila.
        let n = 200 + self.rng.below(56) as usize;
        let mut e = self.leaf();
        for _ in 1..n {
            e = match self.rng.below(4) {
                0 => Expr::Unary(self.pick(&[UnOp::Neg, UnOp::Not, UnOp::BitNot]), b(e)),
                1 => bin(self.pick(&BINOPS), e, self.leaf()),
                2 => Expr::Func(Func::Abs, vec![e]),
                _ => Expr::Func(Func::Coalesce, vec![e, self.leaf()]),
            };
        }
        assert!(e.depth() <= kabi_expr::MAX_DEPTH);
        self.check_formats(&e);
        self.check_eval(&e);
        self.t.deep += 1;
    }

    fn run(mut self) -> Totals {
        for _ in 0..60 {
            let depth = 1 + self.rng.below(5) as usize;
            let e = self.expr(depth);
            self.t.exprs += 1;
            self.check_formats(&e);
            self.check_eval(&e);
        }
        for _ in 0..8 {
            let (x, y, z) = (self.expr(2), self.expr(2), self.expr(2));
            self.check_laws(&x, &y, &z);
        }
        for _ in 0..10 {
            self.check_arithmetic();
            self.check_strings();
        }
        if self.chance(0.05) {
            self.deep();
        }
        self.t
    }
}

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

const FUNCS: [Func; 40] = {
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
        CurDate,
        Rand,
        Uuid,
        User,
        CurTime,
    ]
};

fn run_seed(seed: u64) -> Totals {
    std::thread::Builder::new()
        .stack_size(STACK_SIZE)
        .spawn(move || Sim::new(seed).run())
        .expect("hilo")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e))
}

#[test]
fn same_seed_same_execution() {
    for seed in [1, 2] {
        let a = run_seed(seed);
        let b = run_seed(seed);
        assert_eq!((a.evals, a.warnings, a.laws), (b.evals, b.warnings, b.laws));
    }
}

#[test]
fn expressions_follow_mysql_and_their_laws() {
    let seeds: Vec<u64> = match std::env::var("KABI_SIM_SEED") {
        Ok(s) => vec![s.parse().expect("KABI_SIM_SEED numérico")],
        Err(_) => {
            let n = std::env::var("KABI_SIM_SEEDS")
                .map_or(64, |s| s.parse().expect("KABI_SIM_SEEDS numérico"));
            (0..n).collect()
        }
    };
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let previous_hook = std::panic::take_hook();
    if seeds.len() > 1 {
        std::panic::set_hook(Box::new(|_| {}));
    }
    let results: Vec<(Totals, Vec<(u64, String)>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let chunk: Vec<u64> = seeds.iter().copied().skip(t).step_by(threads).collect();
                std::thread::Builder::new()
                    .stack_size(STACK_SIZE)
                    .spawn_scoped(scope, move || {
                        let mut total = Totals::default();
                        let mut failures = Vec::new();
                        for seed in chunk {
                            match std::panic::catch_unwind(|| Sim::new(seed).run()) {
                                Ok(t) => total.add(&t),
                                Err(e) => {
                                    let msg = e
                                        .downcast_ref::<String>()
                                        .cloned()
                                        .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                                        .unwrap_or_default();
                                    failures.push((seed, msg));
                                }
                            }
                        }
                        (total, failures)
                    })
                    .expect("hilo")
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("hilo"))
            .collect()
    });
    std::panic::set_hook(previous_hook);
    let mut total = Totals::default();
    let mut failures = Vec::new();
    for (t, f) in results {
        total.add(&t);
        failures.extend(f);
    }
    failures.sort();
    eprintln!("semillas: {}, {total:?}", seeds.len());
    if let Some((seed, msg)) = failures.first() {
        panic!(
            "{} de {} semillas fallan; primera: {seed}: {msg}\nrepetir con KABI_SIM_SEED={seed}",
            failures.len(),
            seeds.len()
        );
    }
    if seeds.len() >= 32 {
        assert!(total.bound > 0 && total.bind_errors > 0 && total.evals > 0);
        assert!(total.overflows > 0 && total.warnings > 0 && total.strict_errors > 0);
        assert!(total.nondeterministic > 0 && total.laws > 0);
        assert!(total.text_mutations_parsed > 0 && total.byte_mutations_decoded > 0);
        assert!(total.arith_refs > 0 && total.arith_overflows > 0);
        assert!(total.string_orders > 0 && total.likes > 0 && total.deep > 0);
    }
}
