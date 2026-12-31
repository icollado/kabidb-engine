//! Analizador de sentencias de MySQL 8.4: descenso recursivo sobre el cursor de
//! `kabi-expr`, que pone las expresiones. Ver "Diseño del hito 6a".
//!
//! El texto viene del usuario y puede ser hostil: hay límites de tamaño
//! ([`MAX_STATEMENT`]), de subconsultas anidadas ([`MAX_NESTING`]), de `UNION`
//! ([`MAX_UNION`]) y de tablas por `FROM` ([`MAX_TABLES`]), y ninguna entrada puede
//! provocar un pánico. Lo que MySQL admite y aquí aún no existe da 1235
//! (`ER_NOT_SUPPORTED_YET`); nada se acepta para ignorarlo en silencio.

mod acl;
mod ddl;
mod dml;
mod query;

use crate::ast::{AggFunc, Expr, Ext, ObjectName, PlainExpr, Statement, VarScope, WinFunc};
use kabi_expr::{Deep, Dialect, Lit, ParseError, ParseErrorKind, Parsed, Parser, Tok};
use std::fmt;

/// Tamaño máximo del texto de una sentencia, en bytes (el `max_allowed_packet` por
/// defecto de MySQL 8.4).
pub const MAX_STATEMENT: usize = 64 * 1024 * 1024;
/// Subconsultas y paréntesis de consulta anidados como mucho (MySQL admite 63).
pub const MAX_NESTING: u32 = 63;
/// Consultas unidas por `UNION` como mucho en un nivel.
pub const MAX_UNION: usize = 256;
/// Tablas de un `FROM` como mucho (las de MySQL, `ER_TOO_MANY_TABLES`).
pub const MAX_TABLES: usize = 61;

/// Error de una sentencia, con el código de MySQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlError {
    /// Código de error de MySQL.
    pub code: u16,
    /// Posición en el texto, en bytes.
    pub pos: usize,
    /// Línea, desde 1.
    pub line: usize,
    /// Mensaje.
    pub message: String,
}

impl fmt::Display for SqlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ERROR {}: {}", self.code, self.message)
    }
}

impl std::error::Error for SqlError {}

impl SqlError {
    fn new(text: &str, e: ParseError) -> SqlError {
        let pos = e.pos.min(text.len());
        let line = 1 + text.as_bytes()[..pos]
            .iter()
            .filter(|b| **b == b'\n')
            .count();
        let message = match &e.kind {
            // Como MySQL: el texto que sigue al fallo y la línea.
            ParseErrorKind::Syntax(what) => {
                let mut start = pos;
                while !text.is_char_boundary(start) {
                    start -= 1;
                }
                let near: String = text[start..].chars().take(80).collect();
                format!("error de sintaxis ({what}) cerca de '{near}' en la línea {line}")
            }
            _ => e.to_string(),
        };
        SqlError {
            code: e.code(),
            pos,
            line,
            message,
        }
    }
}

/// Estado del analizador de sentencias.
#[derive(Debug, Default)]
pub struct State {
    /// Marcadores `?` vistos.
    pub params: u32,
    /// Consultas anidadas abiertas.
    pub(crate) nesting: u32,
    /// Avisos: lo que se aceptó sin efecto o con un cambio.
    pub warnings: Vec<String>,
}

/// Dialecto de las sentencias.
#[derive(Debug, Clone, Copy)]
pub struct Sql;

pub(crate) type P = Parser<Sql>;
pub(crate) type Res<T> = Result<T, ParseError>;

/// Palabras reservadas de MySQL 8.4 que el analizador usa como sintaxis: no pueden ser
/// nombres ni alias sin comillas.
const RESERVED: [&str; 96] = [
    "ADD",
    "ALL",
    "ALTER",
    "ANALYZE",
    "AS",
    "ASC",
    "BOTH",
    "BY",
    "CHANGE",
    "CHECK",
    "COLUMN",
    "CONSTRAINT",
    "CREATE",
    "CROSS",
    "DATABASE",
    "DATABASES",
    "DEFAULT",
    "DELAYED",
    "DELETE",
    "DESC",
    "DESCRIBE",
    "DISTINCT",
    "DISTINCTROW",
    "DROP",
    "END",
    "EXCEPT",
    "EXISTS",
    "EXPLAIN",
    "FOR",
    "FORCE",
    "FOREIGN",
    "FROM",
    "FULLTEXT",
    "GENERATED",
    "GRANT",
    "GROUP",
    "HAVING",
    "HIGH_PRIORITY",
    "IF",
    "IGNORE",
    "INDEX",
    "INNER",
    "INSERT",
    "INTERSECT",
    "INTO",
    "JOIN",
    "KEY",
    "KEYS",
    "LEADING",
    "LEFT",
    "LIMIT",
    "LOCK",
    "LOW_PRIORITY",
    "MATCH",
    "NATURAL",
    "ON",
    "OPTIMIZE",
    "OPTION",
    "ORDER",
    "OUTER",
    "OVER",
    "PARTITION",
    "PRIMARY",
    "PURGE",
    "REFERENCES",
    "RENAME",
    "REPLACE",
    "REVOKE",
    "RIGHT",
    "ROW",
    "ROWS",
    "SCHEMA",
    "SCHEMAS",
    "SELECT",
    "SET",
    "SHOW",
    "SPATIAL",
    "STRAIGHT_JOIN",
    "TABLE",
    "THEN",
    "TO",
    "TRAILING",
    "UNION",
    "UNIQUE",
    "UNLOCK",
    "UNSIGNED",
    "UPDATE",
    "USE",
    "USING",
    "VALUES",
    "WHEN",
    "WHERE",
    "WINDOW",
    "WITH",
    "WRITE",
    "ZEROFILL",
];

/// Agregados de MySQL que aún no existen aquí.
const AGG_PENDING: [&str; 13] = [
    "BIT_AND",
    "BIT_OR",
    "BIT_XOR",
    "GROUP_CONCAT",
    "JSON_ARRAYAGG",
    "JSON_OBJECTAGG",
    "STD",
    "STDDEV",
    "STDDEV_POP",
    "STDDEV_SAMP",
    "VAR_POP",
    "VAR_SAMP",
    "VARIANCE",
];

impl Dialect for Sql {
    type Ext = Ext;
    type State = State;
    const STATEMENTS: bool = true;

    fn reserved(up: &str) -> bool {
        RESERVED.binary_search(&up).is_ok()
    }

    fn primary(p: &mut P) -> Option<Parsed<Ext>> {
        match p.peek() {
            Tok::Op("?") => {
                p.bump();
                let n = p.state.params;
                p.state.params += 1;
                Some(Ok((Expr::Ext(Ext::Param(n)), 1)))
            }
            Tok::Op("@") => Some(variable(p)),
            Tok::Op("(") if query::starts_query(p, 1) => {
                // `((SELECT 1) + 2)` también empieza así: si no es una subconsulta, se
                // vuelve atrás y sigue como una expresión entre paréntesis. Un
                // `(SELECT` directo solo puede ser una subconsulta.
                let direct = !matches!(p.peek2(), Tok::Op("("));
                let (mark, params) = (p.mark(), p.state.params);
                p.bump();
                match query::subquery(p) {
                    Ok(q) => Some(Ok((Expr::Ext(Ext::Subquery(Box::new(q))), 1))),
                    Err(e) if direct => Some(Err(e)),
                    Err(_) => {
                        p.rewind(mark);
                        p.state.params = params;
                        None
                    }
                }
            }
            Tok::Word(w) if matches!(p.peek2(), Tok::Op("(")) => {
                let up = w.to_ascii_uppercase();
                if up == "EXISTS" {
                    p.bump();
                    p.bump();
                    return Some(
                        query::subquery(p).map(|q| (Expr::Ext(Ext::Exists(Box::new(q))), 1)),
                    );
                }
                if let Some(func) = AggFunc::by_name(&up) {
                    return Some(aggregate(p, func));
                }
                if let Some(func) = WinFunc::by_name(&up) {
                    return Some(window_call(p, func));
                }
                if AGG_PENDING.binary_search(&up.as_str()).is_ok() {
                    return Some(Err(unsupported(p, &up)));
                }
                if up == "VALUES" {
                    return Some(Err(unsupported(p, "VALUES(columna)")));
                }
                None
            }
            Tok::Word(_) | Tok::Quoted(_)
                if matches!(p.peek2(), Tok::Op("."))
                    && matches!(p.peek_at(2), Tok::Word(_) | Tok::Quoted(_)) =>
            {
                Some(qualified(p))
            }
            _ => None,
        }
    }

    fn starts_subquery(p: &P) -> bool {
        query::starts_query(p, 0)
    }

    fn in_subquery(p: &mut P, e: Deep<Ext>, negated: bool) -> Parsed<Ext> {
        let pos = p.pos();
        // `IN ((SELECT 1), 2)` es una lista que empieza como una subconsulta entre
        // paréntesis: si no lo es, se vuelve atrás.
        let direct = p.is_kw("SELECT") || p.is_kw("WITH");
        let (mark, params) = (p.mark(), p.state.params);
        match query::subquery(p) {
            Ok(q) => kabi_expr::node(
                Expr::Ext(Ext::InSubquery {
                    e: Box::new(e.0),
                    query: Box::new(q),
                    negated,
                }),
                e.1 + 1,
                pos,
            ),
            Err(err) if direct => Err(err),
            Err(_) => {
                p.rewind(mark);
                p.state.params = params;
                // Empieza por `(`: la lista no puede estar vacía.
                let (list, d) = p.args()?;
                kabi_expr::node(
                    Expr::In {
                        e: Box::new(e.0),
                        list,
                        negated,
                    },
                    e.1.max(d) + 1,
                    pos,
                )
            }
        }
    }
}

/// `t.c` o `s.t.c`.
fn qualified(p: &mut P) -> Parsed<Ext> {
    let a = name_any(p)?;
    p.expect_op(".")?;
    let b = name_any(p)?;
    let (schema, table, column) =
        if p.is_op(".") && matches!(p.peek2(), Tok::Word(_) | Tok::Quoted(_)) {
            p.bump();
            (Some(a), b, name_any(p)?)
        } else {
            (None, a, b)
        };
    Ok((
        Expr::Ext(Ext::Column {
            schema,
            table,
            column,
        }),
        1,
    ))
}

/// `@x`, `@@x`, `@@session.x` o `@@global.x`.
fn variable(p: &mut P) -> Parsed<Ext> {
    p.expect_op("@")?;
    if !p.eat_op("@") {
        let name = match p.bump() {
            Tok::Word(w) | Tok::Quoted(w) => w,
            Tok::Lit(Lit::Str(s)) if kabi_expr::valid_name(&s) => s,
            _ => return Err(p.syntax("se esperaba el nombre de una variable")),
        };
        return Ok((Expr::Ext(Ext::UserVar(name)), 1));
    }
    let (scope, name) = sys_var(p)?;
    Ok((Expr::Ext(Ext::SysVar { scope, name }), 1))
}

/// Nombre de una variable de sistema tras `@@`, con su ámbito.
pub(crate) fn sys_var(p: &mut P) -> Res<(VarScope, String)> {
    let Tok::Word(w) = p.bump() else {
        return Err(p.syntax("se esperaba el nombre de una variable"));
    };
    let scope = match w.to_ascii_uppercase().as_str() {
        "GLOBAL" if p.is_op(".") => VarScope::Global,
        "SESSION" | "LOCAL" if p.is_op(".") => VarScope::Session,
        _ => return Ok((VarScope::Any, w.to_ascii_lowercase())),
    };
    p.bump();
    let Tok::Word(w) = p.bump() else {
        return Err(p.syntax("se esperaba el nombre de una variable"));
    };
    Ok((scope, w.to_ascii_lowercase()))
}

/// `COUNT(*)`, `COUNT([DISTINCT] x)`, `SUM([DISTINCT] x)`...
fn aggregate(p: &mut P, func: AggFunc) -> Parsed<Ext> {
    let pos = p.pos();
    p.bump();
    p.expect_op("(")?;
    let (distinct, arg, depth) = if func == AggFunc::Count && p.eat_op("*") {
        (false, None, 0)
    } else {
        let distinct = p.eat_kw("DISTINCT");
        if !distinct {
            p.eat_kw("ALL");
        }
        let (e, d) = p.expr()?;
        if p.is_op(",") {
            return Err(unsupported(p, "un agregado de varias expresiones"));
        }
        (distinct, Some(Box::new(e)), d)
    };
    p.expect_op(")")?;
    if p.is_kw("OVER") {
        if distinct {
            return Err(unsupported(p, "DISTINCT en una función de ventana"));
        }
        let (over, d) = query::over(p)?;
        return kabi_expr::node(
            Expr::Ext(Ext::Window {
                func: WinFunc::Agg(func),
                args: arg.into_iter().map(|a| *a).collect(),
                over: Box::new(over),
            }),
            depth.max(d) + 1,
            pos,
        );
    }
    kabi_expr::node(
        Expr::Ext(Ext::Agg {
            func,
            distinct,
            arg,
        }),
        depth + 1,
        pos,
    )
}

/// `ROW_NUMBER() OVER (...)`, `LAG(x, 1) OVER w`...: las funciones que solo existen
/// con una ventana.
fn window_call(p: &mut P, func: WinFunc) -> Parsed<Ext> {
    let pos = p.pos();
    p.bump();
    p.expect_op("(")?;
    let (args, mut depth) = p.args()?;
    let (min, max) = func.arity();
    if args.len() < min || args.len() > max {
        // `ER_WRONG_PARAMCOUNT_TO_NATIVE_FCT`.
        return Err(coded(
            p,
            1582,
            format!("número de argumentos incorrecto para {}", func.name()),
        ));
    }
    if func == WinFunc::NthValue && p.eat_kw("FROM") && !p.eat_kw("FIRST") {
        return Err(unsupported(p, "NTH_VALUE ... FROM LAST"));
    }
    if eat_kws(p, &["RESPECT", "NULLS"]) {
        // Es lo que se hace siempre.
    } else if are_kws(p, &["IGNORE", "NULLS"]) {
        return Err(unsupported(p, "IGNORE NULLS"));
    }
    if !p.is_kw("OVER") {
        return Err(p.syntax(&format!(
            "{} necesita una ventana: se esperaba OVER",
            func.name()
        )));
    }
    let (over, d) = query::over(p)?;
    depth = depth.max(d);
    kabi_expr::node(
        Expr::Ext(Ext::Window {
            func,
            args,
            over: Box::new(over),
        }),
        depth + 1,
        pos,
    )
}

/// Error con código de MySQL en el cursor.
pub(crate) fn coded(p: &P, code: u16, message: impl Into<String>) -> ParseError {
    ParseError {
        pos: p.pos(),
        kind: ParseErrorKind::Coded(code, message.into()),
    }
}

/// `ER_NOT_SUPPORTED_YET` (1235).
pub(crate) fn unsupported(p: &P, what: &str) -> ParseError {
    coded(p, 1235, format!("{what} aún no se admite"))
}

/// Palabra bajo el cursor, en mayúsculas.
pub(crate) fn word(p: &P) -> Option<String> {
    match p.peek() {
        Tok::Word(w) => Some(w.to_ascii_uppercase()),
        _ => None,
    }
}

/// `true` si las piezas desde el cursor son esas palabras.
pub(crate) fn are_kws(p: &P, kws: &[&str]) -> bool {
    kws.iter()
        .enumerate()
        .all(|(i, k)| matches!(p.peek_at(i), Tok::Word(w) if w.eq_ignore_ascii_case(k)))
}

/// Consume esas palabras seguidas si están todas.
pub(crate) fn eat_kws(p: &mut P, kws: &[&str]) -> bool {
    if !are_kws(p, kws) {
        return false;
    }
    for _ in kws {
        p.bump();
    }
    true
}

/// Consume la primera de esas palabras que esté en el cursor.
pub(crate) fn eat_any(p: &mut P, kws: &[&str]) -> bool {
    kws.iter().any(|k| p.eat_kw(k))
}

/// Nombre: entre comillas invertidas, o una palabra no reservada.
pub(crate) fn name(p: &mut P) -> Res<String> {
    match p.peek() {
        Tok::Quoted(_) => {}
        Tok::Word(w) => {
            let up = w.to_ascii_uppercase();
            if kabi_expr::is_reserved(&up) || Sql::reserved(&up) {
                return Err(p.syntax("se esperaba un nombre"));
            }
        }
        _ => return Err(p.syntax("se esperaba un nombre")),
    }
    name_any(p)
}

/// Nombre tras un punto: vale cualquier palabra.
pub(crate) fn name_any(p: &mut P) -> Res<String> {
    match p.peek() {
        Tok::Word(_) | Tok::Quoted(_) => match p.bump() {
            Tok::Word(w) | Tok::Quoted(w) => Ok(w),
            _ => unreachable!("comprobado arriba"),
        },
        _ => Err(p.syntax("se esperaba un nombre")),
    }
}

/// `nombre` o `esquema.nombre`.
pub(crate) fn object_name(p: &mut P) -> Res<ObjectName> {
    let a = name(p)?;
    if p.eat_op(".") {
        return Ok(ObjectName {
            schema: Some(a),
            name: name_any(p)?,
        });
    }
    Ok(ObjectName {
        schema: None,
        name: a,
    })
}

/// Literal de cadena.
pub(crate) fn string(p: &mut P) -> Res<String> {
    match p.peek() {
        Tok::Lit(Lit::Str(_)) => match p.bump() {
            Tok::Lit(Lit::Str(s)) => Ok(s),
            _ => unreachable!("comprobado arriba"),
        },
        _ => Err(p.syntax("se esperaba una cadena")),
    }
}

/// Expresión.
pub(crate) fn expr(p: &mut P) -> Res<Expr> {
    Ok(p.expr()?.0)
}

/// Lista de nombres entre paréntesis.
pub(crate) fn name_list(p: &mut P) -> Res<Vec<String>> {
    p.expect_op("(")?;
    let mut out = Vec::new();
    loop {
        out.push(name(p)?);
        if !p.eat_op(",") {
            break;
        }
    }
    p.expect_op(")")?;
    Ok(out)
}

/// Dónde está la expresión que el catálogo va a guardar: decide el error si usa algo
/// que solo vale en una sentencia.
pub(crate) enum Stored<'a> {
    /// `CHECK` de esa tabla.
    Check(&'a ObjectName),
    /// `DEFAULT` de esa columna.
    Default(&'a str),
}

/// Convierte la expresión de una sentencia en una que el catálogo puede guardar.
pub(crate) fn plain(p: &P, pos: usize, e: Expr, at: Stored<'_>) -> Res<PlainExpr> {
    let fail = |code: u16, what: &str| ParseError {
        pos,
        kind: ParseErrorKind::Coded(code, what.to_string()),
    };
    let _ = p;
    e.try_map_ext(&mut |x| match (&at, x) {
        (Stored::Default(col), _) => Err(fail(
            1067,
            &format!("valor por defecto no válido para '{col}'"),
        )),
        (
            Stored::Check(t),
            Ext::Column {
                schema,
                table,
                column,
            },
        ) => {
            let same = table.eq_ignore_ascii_case(&t.name)
                && match (&schema, &t.schema) {
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    (Some(_), None) => false,
                    (None, _) => true,
                };
            if same {
                Ok(PlainExpr::Col(column))
            } else {
                Err(fail(
                    3820,
                    &format!("el CHECK usa la columna '{table}.{column}', de otra tabla"),
                ))
            }
        }
        (Stored::Check(_), Ext::Param(_) | Ext::UserVar(_) | Ext::SysVar { .. }) => {
            Err(fail(3816, "un CHECK no puede usar variables ni marcadores"))
        }
        (Stored::Check(_), _) => Err(fail(
            3815,
            "un CHECK no puede usar subconsultas ni agregados",
        )),
    })
}

/// Resultado de analizar una sentencia.
#[derive(Debug, Clone, PartialEq)]
pub struct Parsed1 {
    /// Sentencia.
    pub statement: Statement,
    /// Número de marcadores `?`.
    pub params: u32,
    /// Avisos: lo que se aceptó sin efecto o con un cambio.
    pub warnings: Vec<String>,
}

fn run(text: &str, many: bool) -> Result<Vec<Parsed1>, SqlError> {
    if text.len() > MAX_STATEMENT {
        return Err(SqlError {
            code: 1153,
            pos: MAX_STATEMENT,
            line: 1,
            message: format!("la sentencia supera {MAX_STATEMENT} bytes"),
        });
    }
    let fail = |e| SqlError::new(text, e);
    let mut p = P::new(text, State::default()).map_err(fail)?;
    if p.hints > 0 {
        p.state
            .warnings
            .push("las pistas del optimizador (/*+ ... */) se ignoran".to_string());
    }
    let mut out = Vec::new();
    loop {
        while p.eat_op(";") {}
        if matches!(p.peek(), Tok::End) {
            break;
        }
        if !many && !out.is_empty() {
            return Err(fail(p.syntax("solo se admite una sentencia")));
        }
        let statement = statement(&mut p).map_err(fail)?;
        if !p.is_op(";") && !matches!(p.peek(), Tok::End) {
            return Err(fail(p.syntax("texto sobrante")));
        }
        out.push(Parsed1 {
            statement,
            params: std::mem::take(&mut p.state.params),
            warnings: std::mem::take(&mut p.state.warnings),
        });
    }
    if out.is_empty() {
        // `ER_EMPTY_QUERY`.
        return Err(SqlError {
            code: 1065,
            pos: 0,
            line: 1,
            message: "la sentencia está vacía".to_string(),
        });
    }
    Ok(out)
}

/// Analiza una sentencia. Un `;` final se admite; una segunda sentencia, no: quien
/// quiera varias en un texto lo pide con [`parse_all`], igual que un cliente de MySQL
/// con `CLIENT_MULTI_STATEMENTS`. Así una inyección no puede añadir una sentencia.
pub fn parse(text: &str) -> Result<Parsed1, SqlError> {
    Ok(run(text, false)?.pop().expect("una sentencia"))
}

/// Analiza las sentencias de un texto, separadas por `;`.
pub fn parse_all(text: &str) -> Result<Vec<Parsed1>, SqlError> {
    run(text, true)
}

fn statement(p: &mut P) -> Res<Statement> {
    let Some(w) = word(p) else {
        if p.is_op("(") {
            return Ok(Statement::Select(query::query(p)?));
        }
        return Err(p.syntax("se esperaba una sentencia"));
    };
    match w.as_str() {
        "SELECT" | "WITH" => Ok(Statement::Select(query::query(p)?)),
        "INSERT" | "REPLACE" => dml::insert(p),
        "UPDATE" => dml::update(p),
        "DELETE" => dml::delete(p),
        "CREATE" => ddl::create(p),
        "DROP" => ddl::drop(p),
        "ALTER" => ddl::alter(p),
        "USE" => {
            p.bump();
            Ok(Statement::Use(name(p)?))
        }
        "BEGIN" => {
            p.bump();
            p.eat_kw("WORK");
            Ok(Statement::Begin { read_only: false })
        }
        "START" => dml::start(p),
        "COMMIT" => {
            p.bump();
            p.eat_kw("WORK");
            dml::chain(p)?;
            Ok(Statement::Commit)
        }
        "ROLLBACK" => {
            p.bump();
            p.eat_kw("WORK");
            if p.eat_kw("TO") {
                p.eat_kw("SAVEPOINT");
                return Ok(Statement::RollbackTo(name(p)?));
            }
            dml::chain(p)?;
            Ok(Statement::Rollback)
        }
        "SAVEPOINT" => {
            p.bump();
            Ok(Statement::Savepoint(name(p)?))
        }
        "RELEASE" => {
            p.bump();
            p.expect_kw("SAVEPOINT")?;
            Ok(Statement::Release(name(p)?))
        }
        "SET" => dml::set(p),
        "SHOW" => dml::show(p),
        "EXPLAIN" | "DESCRIBE" | "DESC" => dml::explain(p),
        "FLASHBACK" | "UNDROP" | "PURGE" | "EXPORT" => ddl::own(p),
        "LOCK" => dml::lock_tables(p),
        "ANALYZE" => dml::analyze(p),
        "GRANT" => acl::grant(p, false),
        "REVOKE" => acl::grant(p, true),
        "PREPARE" | "EXECUTE" | "DEALLOCATE" => dml::prepared(p),
        "UNLOCK" => {
            p.bump();
            if !eat_any(p, &["TABLES", "TABLE"]) {
                return Err(p.syntax("se esperaba TABLES"));
            }
            Ok(Statement::UnlockTables)
        }
        "KILL" => {
            p.bump();
            let query = p.eat_kw("QUERY");
            if !query {
                p.eat_kw("CONNECTION");
            }
            // MySQL admite una expresión; aquí, el número.
            match p.peek() {
                Tok::Lit(Lit::Int(n)) if *n >= 0 => {
                    let id = *n as u64;
                    p.bump();
                    Ok(Statement::Kill { query, id })
                }
                Tok::End | Tok::Op(";") => Err(p.syntax("se esperaba el número de una conexión")),
                _ => Err(unsupported(p, "KILL con una expresión")),
            }
        }
        "CALL" | "TRUNCATE" | "RENAME" | "OPTIMIZE" | "LOAD" | "HANDLER" | "DO" | "TABLE"
        | "VALUES" | "FLUSH" | "RESET" | "CHECK" | "REPAIR" | "XA" | "INSTALL" | "UNINSTALL" => {
            Err(unsupported(p, &format!("la sentencia {w}")))
        }
        _ => Err(p.syntax("se esperaba una sentencia")),
    }
}
