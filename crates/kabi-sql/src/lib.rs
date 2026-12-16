//! Parser de MySQL 8.4, binder, optimizador por costes y ejecución vectorizada distribuida.
//!
//! Por ahora reexporta las expresiones ([`expr`], el crate `kabi-expr`): árbol, parser,
//! texto normalizado, forma serializada, enlace con tipos y evaluador con la semántica de
//! MySQL. Viven en su propio crate porque el catálogo las necesita para imponer los
//! `CHECK`, y `kabi-sql` depende del catálogo.

pub use kabi_expr as expr;
