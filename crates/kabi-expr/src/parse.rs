//! Parser de descenso recursivo con la precedencia de operadores de MySQL 8.4, de
//! menor a mayor:
//!
//! `OR ||` · `XOR` · `AND &&` · `NOT` · comparaciones, `IS` · `BETWEEN`, `IN`, `LIKE` ·
//! `|` · `&` · `<< >>` · `+ -` · `* / DIV % MOD` · `^` · unarios `- ~ !` · `COLLATE`.

use super::lex::{Tok, lex};
use super::{BinOp, CastType, Expr, Func, IsWhat, Lit, MAX_DEPTH, MAX_TEXT, TrimSide, UnOp};
use std::fmt;

/// Error de análisis, con la posición en bytes donde se detectó.
#[derive(Debug, Clone, PartialEq)]
pub struct ParseError {
    /// Posición en el texto, en bytes.
    pub pos: usize,
    /// Qué falló.
    pub kind: ParseErrorKind,
}

/// Qué falló al analizar.
#[derive(Debug, Clone, PartialEq)]
pub enum ParseErrorKind {
    /// El texto supera [`MAX_TEXT`].
    TooLong,
    /// La expresión supera [`MAX_DEPTH`] niveles.
    TooDeep,
    /// Error de sintaxis (`ER_PARSE_ERROR`, 1064).
    Syntax(String),
    /// Literal no válido: fecha imposible, número que no cabe en `DOUBLE`...
    BadLiteral(String),
    /// Nombre de columna no válido (`ER_WRONG_COLUMN_NAME`, 1166).
    BadIdentifier(String),
    /// Función desconocida (`ER_SP_DOES_NOT_EXIST`, 1305).
    UnknownFunction(String),
    /// Número de argumentos incorrecto (`ER_WRONG_PARAMCOUNT_TO_NATIVE_FCT`, 1582).
    WrongArgCount(&'static str),
    /// Precisión o escala no válidas en un tipo (`ER_TOO_BIG_PRECISION`, 1426).
    BadType(String),
    /// Error de un dialecto, con su código de MySQL.
    Coded(u16, String),
}

impl ParseError {
    /// Código de error de MySQL.
    pub fn code(&self) -> u16 {
        match self.kind {
            ParseErrorKind::TooLong | ParseErrorKind::Syntax(_) => 1064,
            ParseErrorKind::TooDeep => 1473,
            ParseErrorKind::BadLiteral(_) => 1525,
            ParseErrorKind::BadIdentifier(_) => 1166,
            ParseErrorKind::UnknownFunction(_) => 1305,
            ParseErrorKind::WrongArgCount(_) => 1582,
            ParseErrorKind::BadType(_) => 1426,
            ParseErrorKind::Coded(code, _) => code,
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ParseErrorKind::TooLong => write!(f, "la expresión supera {MAX_TEXT} bytes"),
            ParseErrorKind::TooDeep => write!(f, "la expresión supera {MAX_DEPTH} niveles"),
            ParseErrorKind::Syntax(s) => {
                write!(f, "error de sintaxis en el byte {}: {s}", self.pos)
            }
            ParseErrorKind::BadLiteral(s) => write!(f, "literal no válido: {s}"),
            ParseErrorKind::BadIdentifier(s) => write!(f, "nombre de columna no válido: '{s}'"),
            ParseErrorKind::UnknownFunction(s) => write!(f, "la función {s} no existe"),
            ParseErrorKind::WrongArgCount(s) => {
                write!(f, "número de argumentos incorrecto para {s}")
            }
            ParseErrorKind::BadType(s) => write!(f, "tipo no válido: {s}"),
            ParseErrorKind::Coded(_, s) => f.write_str(s),
        }
    }
}

impl std::error::Error for ParseError {}

/// Analiza una expresión.
pub fn parse(text: &str) -> Result<Expr, ParseError> {
    if text.len() > MAX_TEXT {
        return Err(ParseError {
            pos: MAX_TEXT,
            kind: ParseErrorKind::TooLong,
        });
    }
    let mut p = Parser::<Plain>::new(text, ())?;
    let (e, _) = p.expr()?;
    if p.peek() != &Tok::End {
        return Err(p.syntax("texto sobrante"));
    }
    Ok(e)
}

/// Expresión con su profundidad.
pub type Deep<X> = (Expr<X>, usize);
/// Resultado de analizar una expresión, con su profundidad.
pub type Parsed<X> = Result<Deep<X>, ParseError>;
/// Lista de expresiones con su profundidad máxima.
pub type Args<X> = (Vec<Expr<X>>, usize);
type D<X> = Deep<X>;
type R<X> = Parsed<X>;

/// Dialecto: qué admite el analizador además de las expresiones que el catálogo puede
/// guardar. `kabi-sql` lo usa para las sentencias (subconsultas, agregados, nombres
/// calificados, marcadores); [`Plain`] no añade nada.
pub trait Dialect: Sized {
    /// Nodos propios del dialecto ([`Expr::Ext`]).
    type Ext: Clone + fmt::Debug + PartialEq;
    /// Estado que el dialecto guarda en el analizador.
    type State;
    /// `true` si el léxico es el de las sentencias: `.`, `;`, `?`, `@`, `:=` y los
    /// comentarios con versión (`/*!80000 ... */`), que se ejecutan como en MySQL.
    const STATEMENTS: bool;

    /// Palabra reservada además de las de las expresiones (en mayúsculas).
    fn reserved(_up: &str) -> bool {
        false
    }

    /// Expresión primaria propia, con el cursor al principio de ella. `None` deja que
    /// siga el analizador normal, sin haber consumido nada.
    fn primary(_p: &mut Parser<Self>) -> Option<Parsed<Self::Ext>> {
        None
    }

    /// `true` si tras `IN (` empieza una subconsulta.
    fn starts_subquery(_p: &Parser<Self>) -> bool {
        false
    }

    /// `e [NOT] IN (subconsulta)`, con el cursor tras el paréntesis que abre; consume
    /// el que cierra.
    fn in_subquery(p: &mut Parser<Self>, _e: Deep<Self::Ext>, _negated: bool) -> Parsed<Self::Ext> {
        Err(p.syntax("subconsulta"))
    }
}

/// Dialecto de las expresiones que guarda el catálogo: sin extensiones.
#[derive(Debug, Clone, Copy)]
pub struct Plain;

impl Dialect for Plain {
    type Ext = super::Never;
    type State = ();
    const STATEMENTS: bool = false;
}

/// Llamadas recursivas anidadas como mucho: el texto normalizado de un árbol de
/// profundidad `MAX_DEPTH` pone un paréntesis por nivel, y cada nivel cuesta como mucho
/// dos llamadas.
const MAX_CALLS: usize = 2 * MAX_DEPTH + 2;

/// Niveles de precedencia (los demás, en `infix`).
const LEVEL_NOT: u8 = 4;
const LEVEL_CMP: u8 = 5;
const LEVEL_PREDICATE: u8 = 6;
/// Nivel de precedencia de los operadores unarios: [`Parser::climb`] con él analiza un
/// literal con signo, una llamada o una expresión entre paréntesis.
pub const LEVEL_UNARY: u8 = 13;

/// Palabras reservadas que no pueden ser nombres de columna sin comillas.
const RESERVED: [&str; 26] = [
    "AND",
    "OR",
    "XOR",
    "NOT",
    "IS",
    "NULL",
    "TRUE",
    "FALSE",
    "BETWEEN",
    "IN",
    "LIKE",
    "CASE",
    "WHEN",
    "THEN",
    "ELSE",
    "DIV",
    "MOD",
    "COLLATE",
    "CAST",
    "CONVERT",
    "INTERVAL",
    "BINARY",
    "CURRENT_DATE",
    "CURRENT_TIME",
    "CURRENT_TIMESTAMP",
    "CURRENT_USER",
];

/// `true` si `up` (en mayúsculas) es una palabra reservada de las expresiones.
pub fn is_reserved(up: &str) -> bool {
    RESERVED.contains(&up)
}

/// Funciones que se escriben sin paréntesis.
const NILADIC: [&str; 6] = [
    "CURRENT_DATE",
    "CURRENT_TIME",
    "CURRENT_TIMESTAMP",
    "LOCALTIME",
    "LOCALTIMESTAMP",
    "CURRENT_USER",
];

/// Cursor sobre las piezas de un texto, con el analizador de expresiones. Las
/// sentencias de `kabi-sql` se analizan con sus métodos.
#[derive(Debug)]
pub struct Parser<L: Dialect> {
    toks: Vec<(Tok, usize)>,
    i: usize,
    /// Llamadas anidadas a `expr`, para no agotar la pila con paréntesis anidados.
    calls: usize,
    /// Comentarios `/*+ ... */` que se ignoraron.
    pub hints: usize,
    /// Estado del dialecto.
    pub state: L::State,
}

/// Comprueba la profundidad de un nodo nuevo.
pub fn node<X>(e: Expr<X>, depth: usize, pos: usize) -> R<X> {
    if depth > MAX_DEPTH {
        return Err(ParseError {
            pos,
            kind: ParseErrorKind::TooDeep,
        });
    }
    Ok((e, depth))
}

impl<L: Dialect> Parser<L> {
    /// Divide `text` en piezas. No comprueba su longitud: es cosa de quien llama.
    pub fn new(text: &str, state: L::State) -> Result<Self, ParseError> {
        let (toks, hints) = lex(text, L::STATEMENTS)?;
        Ok(Parser {
            toks,
            i: 0,
            calls: 0,
            hints,
            state,
        })
    }

    /// Posición del cursor, en piezas (para volver atrás con [`Parser::rewind`]).
    pub fn mark(&self) -> usize {
        self.i
    }

    /// Vuelve a una posición que dio [`Parser::mark`].
    pub fn rewind(&mut self, mark: usize) {
        self.i = mark.min(self.toks.len() - 1);
    }

    /// Pieza `n` posiciones más allá del cursor.
    pub fn peek_at(&self, n: usize) -> &Tok {
        &self.toks[(self.i + n).min(self.toks.len() - 1)].0
    }

    /// Sale de un nivel de [`Parser::enter`].
    pub fn leave(&mut self) {
        self.calls -= 1;
    }

    /// Pieza bajo el cursor.
    pub fn peek(&self) -> &Tok {
        &self.toks[self.i].0
    }

    /// Pieza siguiente a la del cursor.
    pub fn peek2(&self) -> &Tok {
        &self.toks[(self.i + 1).min(self.toks.len() - 1)].0
    }

    /// Posición en el texto, en bytes, de la pieza bajo el cursor.
    pub fn pos(&self) -> usize {
        self.toks[self.i].1
    }

    /// Consume una pieza (la última, `End`, no se pasa).
    pub fn bump(&mut self) -> Tok {
        let t = self.toks[self.i].0.clone();
        if self.i + 1 < self.toks.len() {
            self.i += 1;
        }
        t
    }

    /// Error de sintaxis en el cursor.
    pub fn syntax(&self, what: &str) -> ParseError {
        let near = match self.peek() {
            Tok::End => "el final".to_string(),
            Tok::Word(w) | Tok::Quoted(w) => {
                format!("'{}'", w.chars().take(40).collect::<String>())
            }
            Tok::Op(o) => format!("'{o}'"),
            Tok::Lit(_) => "un literal".to_string(),
        };
        ParseError {
            pos: self.pos(),
            kind: ParseErrorKind::Syntax(format!("{what}, cerca de {near}")),
        }
    }

    /// `true` si el cursor está en esa palabra (sin distinguir mayúsculas).
    pub fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Tok::Word(w) if w.eq_ignore_ascii_case(kw))
    }

    /// Consume esa palabra si está en el cursor.
    pub fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.bump();
            true
        } else {
            false
        }
    }

    /// Consume esa palabra o da un error de sintaxis.
    pub fn expect_kw(&mut self, kw: &str) -> Result<(), ParseError> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            Err(self.syntax(&format!("se esperaba {kw}")))
        }
    }

    /// `true` si el cursor está en ese operador o signo.
    pub fn is_op(&self, op: &str) -> bool {
        matches!(self.peek(), Tok::Op(o) if *o == op)
    }

    /// Consume ese operador o signo si está en el cursor.
    pub fn eat_op(&mut self, op: &str) -> bool {
        if self.is_op(op) {
            self.bump();
            true
        } else {
            false
        }
    }

    /// Consume ese operador o signo, o da un error de sintaxis.
    pub fn expect_op(&mut self, op: &str) -> Result<(), ParseError> {
        if self.eat_op(op) {
            Ok(())
        } else {
            Err(self.syntax(&format!("se esperaba '{op}'")))
        }
    }

    fn binary(&self, op: BinOp, a: D<L::Ext>, b: D<L::Ext>, pos: usize) -> R<L::Ext> {
        let d = a.1.max(b.1) + 1;
        node(Expr::Binary(op, Box::new(a.0), Box::new(b.0)), d, pos)
    }

    /// Entra en un nivel de recursión; falla si hay demasiados. Se sale con [`Parser::leave`].
    pub fn enter(&mut self) -> Result<(), ParseError> {
        self.calls += 1;
        if self.calls > MAX_CALLS {
            return Err(ParseError {
                pos: self.pos(),
                kind: ParseErrorKind::TooDeep,
            });
        }
        Ok(())
    }

    /// Analiza una expresión.
    pub fn expr(&mut self) -> R<L::Ext> {
        self.climb(0)
    }

    /// Operador binario a la derecha del cursor y su nivel de precedencia.
    fn infix(&self) -> Option<(BinOp, u8)> {
        let op = match self.peek() {
            Tok::Op("||") => BinOp::Or,
            Tok::Op("&&") => BinOp::And,
            Tok::Op("=") => BinOp::Eq,
            Tok::Op("<=>") => BinOp::NullSafeEq,
            Tok::Op("<>") | Tok::Op("!=") => BinOp::Ne,
            Tok::Op("<") => BinOp::Lt,
            Tok::Op("<=") => BinOp::Le,
            Tok::Op(">") => BinOp::Gt,
            Tok::Op(">=") => BinOp::Ge,
            Tok::Op("|") => BinOp::BitOr,
            Tok::Op("&") => BinOp::BitAnd,
            Tok::Op("<<") => BinOp::Shl,
            Tok::Op(">>") => BinOp::Shr,
            Tok::Op("+") => BinOp::Add,
            Tok::Op("-") => BinOp::Sub,
            Tok::Op("*") => BinOp::Mul,
            Tok::Op("/") => BinOp::Div,
            Tok::Op("%") => BinOp::Mod,
            Tok::Op("^") => BinOp::BitXor,
            Tok::Word(w) => match w.to_ascii_uppercase().as_str() {
                "OR" => BinOp::Or,
                "XOR" => BinOp::Xor,
                "AND" => BinOp::And,
                "DIV" => BinOp::IntDiv,
                "MOD" => BinOp::Mod,
                _ => return None,
            },
            _ => return None,
        };
        let level = match op {
            BinOp::Or => 1,
            BinOp::Xor => 2,
            BinOp::And => 3,
            _ if op.is_comparison() => LEVEL_CMP,
            BinOp::BitOr => 7,
            BinOp::BitAnd => 8,
            BinOp::Shl | BinOp::Shr => 9,
            BinOp::Add | BinOp::Sub => 10,
            BinOp::Mul | BinOp::Div | BinOp::IntDiv | BinOp::Mod => 11,
            _ => 12,
        };
        Some((op, level))
    }

    /// Analiza una expresión cuyos operadores tienen nivel de precedencia `min` o mayor.
    pub fn climb(&mut self, min: u8) -> R<L::Ext> {
        self.enter()?;
        let r = self.climb_inner(min);
        self.calls -= 1;
        r
    }

    fn climb_inner(&mut self, min: u8) -> R<L::Ext> {
        let pos = self.pos();
        let mut a = self.prefix(min, pos)?;
        loop {
            let pos = self.pos();
            if let Some((op, level)) = self.infix() {
                if level < min {
                    return Ok(a);
                }
                self.bump();
                let b = self.climb(level + 1)?;
                a = self.binary(op, a, b, pos)?;
                continue;
            }
            if self.is_kw("IS") && LEVEL_CMP >= min {
                a = self.is_suffix(a, pos)?;
                continue;
            }
            let predicate = |w: &str| {
                ["IN", "BETWEEN", "LIKE"]
                    .iter()
                    .any(|k| w.eq_ignore_ascii_case(k))
            };
            let negated = match (self.peek(), self.peek2()) {
                (Tok::Word(n), Tok::Word(w)) if n.eq_ignore_ascii_case("NOT") && predicate(w) => {
                    true
                }
                (Tok::Word(w), _) if predicate(w) => false,
                _ => return Ok(a),
            };
            if LEVEL_PREDICATE < min {
                return Ok(a);
            }
            if negated {
                self.bump();
            }
            a = self.predicate(a, negated, pos)?;
        }
    }

    /// Operador prefijo (`NOT`, `-`, `~`, `!`, `+`) o expresión primaria.
    #[inline(never)]
    fn prefix(&mut self, min: u8, pos: usize) -> R<L::Ext> {
        if self.is_kw("NOT") {
            if min > LEVEL_NOT {
                return Err(self.syntax("NOT no puede ir aquí"));
            }
            self.bump();
            let x = self.climb(LEVEL_NOT)?;
            node(Expr::Unary(UnOp::Not, Box::new(x.0)), x.1 + 1, pos)
        } else if self.is_op("-") || self.is_op("~") || self.is_op("!") || self.is_op("+") {
            let op = match self.bump() {
                Tok::Op("-") => Some(UnOp::Neg),
                Tok::Op("~") => Some(UnOp::BitNot),
                Tok::Op("!") => Some(UnOp::Not),
                // El más unario no hace nada.
                _ => None,
            };
            let x = self.climb(LEVEL_UNARY)?;
            match op {
                Some(op) => node(Expr::Unary(op, Box::new(x.0)), x.1 + 1, pos),
                None => Ok(x),
            }
        } else {
            self.collate()
        }
    }

    /// `IS [NOT] NULL|TRUE|FALSE|UNKNOWN` aplicado a `a`.
    #[inline(never)]
    fn is_suffix(&mut self, a: D<L::Ext>, pos: usize) -> R<L::Ext> {
        self.bump();
        let negated = self.eat_kw("NOT");
        let what = if self.eat_kw("NULL") {
            IsWhat::Null
        } else if self.eat_kw("TRUE") {
            IsWhat::True
        } else if self.eat_kw("FALSE") {
            IsWhat::False
        } else if self.eat_kw("UNKNOWN") {
            IsWhat::Unknown
        } else {
            return Err(self.syntax("se esperaba NULL, TRUE, FALSE o UNKNOWN"));
        };
        node(Expr::Is(Box::new(a.0), what, negated), a.1 + 1, pos)
    }

    /// `[NOT] IN (...)`, `[NOT] BETWEEN ... AND ...` o `[NOT] LIKE ... [ESCAPE ...]`
    /// aplicado a `e`.
    fn predicate(&mut self, e: D<L::Ext>, negated: bool, pos: usize) -> R<L::Ext> {
        if self.eat_kw("IN") {
            self.expect_op("(")?;
            if L::starts_subquery(self) {
                return L::in_subquery(self, e, negated);
            }
            let mut list = Vec::new();
            let mut d = e.1;
            loop {
                let x = self.expr()?;
                d = d.max(x.1);
                list.push(x.0);
                if !self.eat_op(",") {
                    break;
                }
            }
            self.expect_op(")")?;
            return node(
                Expr::In {
                    e: Box::new(e.0),
                    list,
                    negated,
                },
                d + 1,
                pos,
            );
        }
        if self.eat_kw("BETWEEN") {
            let lo = self.climb(LEVEL_PREDICATE + 1)?;
            self.expect_kw("AND")?;
            let hi = self.climb(LEVEL_PREDICATE)?;
            let d = e.1.max(lo.1).max(hi.1) + 1;
            return node(
                Expr::Between {
                    e: Box::new(e.0),
                    lo: Box::new(lo.0),
                    hi: Box::new(hi.0),
                    negated,
                },
                d,
                pos,
            );
        }
        self.expect_kw("LIKE")?;
        let pat = self.climb(LEVEL_PREDICATE + 1)?;
        let mut d = e.1.max(pat.1);
        let escape = if self.eat_kw("ESCAPE") {
            let x = self.climb(LEVEL_PREDICATE + 1)?;
            d = d.max(x.1);
            Some(Box::new(x.0))
        } else {
            None
        };
        node(
            Expr::Like {
                e: Box::new(e.0),
                pat: Box::new(pat.0),
                escape,
                negated,
            },
            d + 1,
            pos,
        )
    }

    fn collate(&mut self) -> R<L::Ext> {
        let mut a = self.primary()?;
        loop {
            let pos = self.pos();
            if !self.eat_kw("COLLATE") {
                return Ok(a);
            }
            let name = match self.bump() {
                Tok::Word(w) | Tok::Quoted(w) => w,
                Tok::Lit(Lit::Str(s)) => s,
                _ => return Err(self.syntax("se esperaba el nombre de una colación")),
            };
            let Some(c) = super::collation_by_name(&name) else {
                return Err(ParseError {
                    pos,
                    kind: ParseErrorKind::Syntax(format!("colación desconocida '{name}'")),
                });
            };
            let d = a.1 + 1;
            a = node(Expr::Collate(Box::new(a.0), c), d, pos)?;
        }
    }

    /// Argumentos de una llamada, con el cursor tras el paréntesis que abre: la lista y
    /// su profundidad máxima.
    pub fn args(&mut self) -> Result<Args<L::Ext>, ParseError> {
        let mut out = Vec::new();
        let mut d = 0;
        if self.eat_op(")") {
            return Ok((out, d));
        }
        loop {
            let x = self.expr()?;
            d = d.max(x.1);
            out.push(x.0);
            if self.eat_op(")") {
                return Ok((out, d));
            }
            self.expect_op(",")?;
        }
    }

    fn func(&self, f: Func, args: Vec<Expr<L::Ext>>, d: usize, pos: usize) -> R<L::Ext> {
        let (min, max) = f.arity();
        if args.len() < min || max.is_some_and(|m| args.len() > m) {
            return Err(ParseError {
                pos,
                kind: ParseErrorKind::WrongArgCount(f.name()),
            });
        }
        node(Expr::Func(f, args), d + 1, pos)
    }

    /// Literal, paréntesis, columna o función. Las formas especiales van en funciones
    /// aparte para que el camino recursivo use marcos de pila pequeños.
    fn primary(&mut self) -> R<L::Ext> {
        if let Some(r) = L::primary(self) {
            return r;
        }
        let pos = self.pos();
        let w = match self.bump() {
            Tok::Lit(l) => return Ok((Expr::Lit(l), 1)),
            Tok::Op("(") => return self.paren(),
            Tok::Quoted(name) => return Ok((Expr::Col(name), 1)),
            Tok::Word(w) => w,
            Tok::Op(o) => return Err(self.expected(pos, o)),
            Tok::End => return Err(self.expected(pos, "el final")),
        };
        let up = w.to_ascii_uppercase();
        let call = self.is_op("(");
        match up.as_str() {
            "CASE" => return self.case(pos),
            "CAST" => return self.cast_expr(true, pos),
            "CONVERT" => return self.cast_expr(false, pos),
            "MOD" if call => return self.call_mod(pos),
            "TRIM" if call => return self.call_trim(pos),
            "SUBSTRING" | "SUBSTR" if call => return self.call_substring(pos),
            "NULL" | "TRUE" | "FALSE" | "DATE" | "TIME" | "TIMESTAMP" => {
                if let Some(r) = self.special(&up, pos) {
                    return r;
                }
            }
            _ => {}
        }
        if self.eat_op("(") {
            let Some(f) = Func::by_name(&up) else {
                return Err(self.unknown_function(&up, pos));
            };
            let (args, d) = self.args()?;
            return self.func(f, args, d, pos);
        }
        self.bare_word(w, &up, pos)
    }

    #[inline(never)]
    fn expected(&self, pos: usize, near: &str) -> ParseError {
        let near = if near == "el final" {
            near.to_string()
        } else {
            format!("'{near}'")
        };
        ParseError {
            pos,
            kind: ParseErrorKind::Syntax(format!("se esperaba una expresión, cerca de {near}")),
        }
    }

    #[inline(never)]
    fn unknown_function(&self, up: &str, pos: usize) -> ParseError {
        ParseError {
            pos,
            kind: ParseErrorKind::UnknownFunction(up.chars().take(64).collect()),
        }
    }

    #[inline(never)]
    fn paren(&mut self) -> R<L::Ext> {
        let e = self.expr()?;
        if self.is_op(",") {
            return Err(self.syntax("las filas (a, b) no se admiten aquí"));
        }
        self.expect_op(")")?;
        Ok(e)
    }

    /// Palabras con sintaxis propia: `NULL`, `CASE`, `CAST`, `DATE '...'`, `TRIM(...)`...
    #[inline(never)]
    fn special(&mut self, up: &str, pos: usize) -> Option<R<L::Ext>> {
        Some(match up {
            "NULL" => Ok((Expr::Lit(Lit::Null), 1)),
            "TRUE" => Ok((Expr::Lit(Lit::Bool(true)), 1)),
            "FALSE" => Ok((Expr::Lit(Lit::Bool(false)), 1)),
            "DATE" | "TIME" | "TIMESTAMP" if matches!(self.peek(), Tok::Lit(Lit::Str(_))) => {
                let Tok::Lit(Lit::Str(s)) = self.bump() else {
                    unreachable!("comprobado arriba")
                };
                temporal_literal(up, &s, pos).map(|l| (Expr::Lit(l), 1))
            }
            _ => return None,
        })
    }

    #[inline(never)]
    fn bare_word(&mut self, w: String, up: &str, pos: usize) -> R<L::Ext> {
        if NILADIC.contains(&up) {
            let f = Func::by_name(up).expect("niládica conocida");
            return Ok((Expr::Func(f, Vec::new()), 1));
        }
        if RESERVED.contains(&up) || L::reserved(up) {
            return Err(ParseError {
                pos,
                kind: ParseErrorKind::Syntax(format!("palabra reservada {up}")),
            });
        }
        Ok((Expr::Col(w), 1))
    }

    #[inline(never)]
    fn cast_expr(&mut self, cast: bool, pos: usize) -> R<L::Ext> {
        self.expect_op("(")?;
        let e = self.expr()?;
        if cast {
            self.expect_kw("AS")?;
        } else {
            self.expect_op(",")?;
        }
        let t = self.cast_type()?;
        self.expect_op(")")?;
        node(Expr::Cast(Box::new(e.0), t), e.1 + 1, pos)
    }

    #[inline(never)]
    fn call_mod(&mut self, pos: usize) -> R<L::Ext> {
        self.expect_op("(")?;
        let (mut args, d) = self.args()?;
        if args.len() != 2 {
            return Err(ParseError {
                pos,
                kind: ParseErrorKind::WrongArgCount("MOD"),
            });
        }
        let b = args.pop().expect("2");
        let a = args.pop().expect("2");
        node(
            Expr::Binary(BinOp::Mod, Box::new(a), Box::new(b)),
            d + 1,
            pos,
        )
    }

    #[inline(never)]
    fn call_trim(&mut self, pos: usize) -> R<L::Ext> {
        self.expect_op("(")?;
        let side = if self.eat_kw("BOTH") {
            Some(TrimSide::Both)
        } else if self.eat_kw("LEADING") {
            Some(TrimSide::Leading)
        } else if self.eat_kw("TRAILING") {
            Some(TrimSide::Trailing)
        } else {
            None
        };
        if let Some(side) = side
            && self.eat_kw("FROM")
        {
            let s = self.expr()?;
            self.expect_op(")")?;
            return self.func(Func::Trim(side), vec![s.0], s.1, pos);
        }
        let first = self.expr()?;
        if self.eat_kw("FROM") {
            let s = self.expr()?;
            self.expect_op(")")?;
            let d = first.1.max(s.1);
            return self.func(
                Func::Trim(side.unwrap_or(TrimSide::Both)),
                vec![s.0, first.0],
                d,
                pos,
            );
        }
        if side.is_some() {
            return Err(self.syntax("se esperaba FROM"));
        }
        self.expect_op(")")?;
        self.func(Func::Trim(TrimSide::Both), vec![first.0], first.1, pos)
    }

    #[inline(never)]
    fn call_substring(&mut self, pos: usize) -> R<L::Ext> {
        self.expect_op("(")?;
        let s = self.expr()?;
        if self.eat_kw("FROM") {
            let from = self.expr()?;
            let mut d = s.1.max(from.1);
            let mut args = vec![s.0, from.0];
            if self.eat_kw("FOR") {
                let n = self.expr()?;
                d = d.max(n.1);
                args.push(n.0);
            }
            self.expect_op(")")?;
            return self.func(Func::Substring, args, d, pos);
        }
        let (rest, d) = if self.eat_op(",") {
            self.args()?
        } else {
            self.expect_op(")")?;
            (Vec::new(), 0)
        };
        let mut args = vec![s.0];
        args.extend(rest);
        self.func(Func::Substring, args, d.max(s.1), pos)
    }

    fn case(&mut self, pos: usize) -> R<L::Ext> {
        let mut d = 0;
        let operand = if self.is_kw("WHEN") {
            None
        } else {
            let x = self.expr()?;
            d = x.1;
            Some(Box::new(x.0))
        };
        let mut whens = Vec::new();
        while self.eat_kw("WHEN") {
            let w = self.expr()?;
            self.expect_kw("THEN")?;
            let t = self.expr()?;
            d = d.max(w.1).max(t.1);
            whens.push((w.0, t.0));
        }
        if whens.is_empty() {
            return Err(self.syntax("se esperaba WHEN"));
        }
        let otherwise = if self.eat_kw("ELSE") {
            let x = self.expr()?;
            d = d.max(x.1);
            Some(Box::new(x.0))
        } else {
            None
        };
        self.expect_kw("END")?;
        node(
            Expr::Case {
                operand,
                whens,
                otherwise,
            },
            d + 1,
            pos,
        )
    }

    /// Entero sin signo entre paréntesis, como en `CHAR(10)`, si lo hay.
    pub fn paren_int(&mut self) -> Result<Option<u64>, ParseError> {
        if !self.eat_op("(") {
            return Ok(None);
        }
        let n = self.uint()?;
        self.expect_op(")")?;
        Ok(Some(n))
    }

    /// Consume un entero sin signo.
    pub fn uint(&mut self) -> Result<u64, ParseError> {
        match self.bump() {
            Tok::Lit(Lit::Int(n)) => Ok(n as u64),
            Tok::Lit(Lit::UInt(n)) => Ok(n),
            _ => Err(self.syntax("se esperaba un entero")),
        }
    }

    fn bad_type(&self, what: String) -> ParseError {
        ParseError {
            pos: self.pos(),
            kind: ParseErrorKind::BadType(what),
        }
    }

    fn fsp(&mut self) -> Result<u8, ParseError> {
        match self.paren_int()? {
            None => Ok(0),
            Some(n) if n <= 6 => Ok(n as u8),
            Some(n) => Err(self.bad_type(format!("precisión de segundos {n}"))),
        }
    }

    /// Tipo destino de un `CAST`.
    pub fn cast_type(&mut self) -> Result<CastType, ParseError> {
        let Tok::Word(w) = self.bump() else {
            return Err(self.syntax("se esperaba un tipo"));
        };
        Ok(match w.to_ascii_uppercase().as_str() {
            "SIGNED" => {
                let _ = self.eat_kw("INTEGER") || self.eat_kw("INT");
                CastType::Signed
            }
            "UNSIGNED" => {
                let _ = self.eat_kw("INTEGER") || self.eat_kw("INT");
                CastType::Unsigned
            }
            "DECIMAL" => {
                let (p, s) = if self.eat_op("(") {
                    let p = self.uint()?;
                    let s = if self.eat_op(",") { self.uint()? } else { 0 };
                    self.expect_op(")")?;
                    (p, s)
                } else {
                    (10, 0)
                };
                if !(1..=65).contains(&p) || s > 30 || s > p {
                    return Err(self.bad_type(format!("DECIMAL({p},{s})")));
                }
                CastType::Decimal(p as u8, s as u8)
            }
            "DOUBLE" => CastType::Double,
            "CHAR" => CastType::Char(self.len_arg()?),
            "BINARY" => CastType::Binary(self.len_arg()?),
            "DATE" => CastType::Date,
            "DATETIME" => CastType::DateTime(self.fsp()?),
            "TIME" => CastType::Time(self.fsp()?),
            other => return Err(self.bad_type(other.chars().take(40).collect())),
        })
    }

    fn len_arg(&mut self) -> Result<Option<u32>, ParseError> {
        match self.paren_int()? {
            None => Ok(None),
            Some(n) => u32::try_from(n)
                .map(Some)
                .map_err(|_| self.bad_type(format!("longitud {n}"))),
        }
    }
}

/// `DATE '...'`, `TIME '...'` o `TIMESTAMP '...'`, con la precisión de segundos que
/// tenga el texto.
fn temporal_literal(kind: &str, s: &str, pos: usize) -> Result<Lit, ParseError> {
    let bad = || ParseError {
        pos,
        kind: ParseErrorKind::BadLiteral(format!(
            "{kind} '{}'",
            s.chars().take(40).collect::<String>()
        )),
    };
    let fsp = s
        .rsplit_once('.')
        .map(|(_, f)| f.trim_end().len())
        .unwrap_or(0);
    if fsp > 6 {
        return Err(bad());
    }
    let fsp = fsp as u8;
    use kabi_types::temporal;
    match kind {
        "DATE" => temporal::parse_date(s).map(Lit::Date).ok_or_else(bad),
        "TIME" => {
            let t = temporal::parse_time(s, fsp).ok_or_else(bad)?;
            if t.abs() > temporal::TIME_MAX {
                return Err(bad());
            }
            Ok(Lit::Time(t, fsp))
        }
        _ => temporal::parse_datetime(s, fsp)
            .map(|dt| Lit::DateTime(dt, fsp))
            .ok_or_else(bad),
    }
}
