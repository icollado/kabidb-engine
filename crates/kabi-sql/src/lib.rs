//! Parser de MySQL 8.4, binder, optimizador por costes y ejecución vectorizada distribuida.
//!
//! Por ahora tiene el analizador de sentencias ([`parse`], [`ast`]) y reexporta las
//! expresiones ([`expr`], el crate `kabi-expr`): árbol, parser, texto normalizado, forma
//! serializada, enlace con tipos y evaluador con la semántica de MySQL. Las expresiones
//! viven en su propio crate porque el catálogo las necesita para imponer los `CHECK`, y
//! `kabi-sql` depende del catálogo.

pub mod ast;
mod exec;
mod parse;
mod print;

pub use exec::{
    DEFAULT_LOCK_MINUTES, DEFAULT_MAX_FAILURES, Door, Engine, ExecError, ExecStats, Failure,
    INFO_SHOWN, INTERRUPTED, KDF_ITERATIONS, MAX_PREPARED, MIN_PASSWORD, Notice, Origin, Outcome,
    Process, QUANTUM, ResultColumn, Session, TIMED_OUT, Unwatched, Watch, discreet,
};
pub use kabi_expr as expr;
pub use parse::{
    MAX_NESTING, MAX_STATEMENT, MAX_TABLES, MAX_UNION, Parsed1 as Parsed, SqlError, parse,
    parse_all,
};
pub use print::{digest, digest_text};
