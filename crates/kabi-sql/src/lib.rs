//! Parser de MySQL 8.4, binder, optimizador por costes y ejecución vectorizada distribuida.
//!
//! Por ahora, las expresiones ([`expr`]): árbol, parser, texto normalizado, forma
//! serializada, enlace con tipos y evaluador con la semántica de MySQL. Son la base de
//! `CHECK`, de las columnas generadas y, después, de todo el lenguaje.

pub mod expr;
