//! Elección del acceso por coste: de los predicados *sargables* sale leer por un rango
//! de la clave primaria o de un índice, por una tabla hash o recorriendo la tabla. Ver
//! "Diseño del hito 6d".
//!
//! El acceso solo tiene que contener todas las filas que cumplen las condiciones: el
//! filtro entero se vuelve a evaluar sobre cada fila leída. Por eso un predicado solo
//! se usa cuando comparar la columna con el valor equivale a comparar sus claves de
//! índice: enteros con enteros, texto con un literal o con otra columna de la misma
//! colación, decimales con un número exacto. Cualquier otro (una cadena contra un
//! número, una fecha) se deja para el filtro.
//!
//! **Coste.** La unidad es una fila leída del almacén; una fila tocada en memoria
//! cuesta [`CPU`]. Sin estadísticas se suponen [`DEFAULT_ROWS`] filas y las
//! selectividades por defecto de MySQL.

use super::bind::bind_plain;
use crate::ast::PlainExpr;
use kabi_catalog::{Index, TableDef, TableStats, stats_key};
use kabi_expr::{BinOp, Coercibility, Ctx, Ty};
use kabi_types::{Collation, ColumnType, Value};

/// Coste de tocar una fila en memoria.
pub(crate) const CPU: f64 = 0.05;
/// Filas de una tabla sin analizar.
pub(crate) const DEFAULT_ROWS: f64 = 1000.0;
/// Parte de las filas que deja una igualdad cuando no se sabe más.
const SEL_EQ: f64 = 0.1;
/// Parte que deja un límite de un rango.
const SEL_RANGE: f64 = 1.0 / 3.0;
/// Parte que deja una condición que no es sargable.
pub(crate) const SEL_OTHER: f64 = 1.0 / 3.0;

/// Predicado sargable: `columna op clave`.
#[derive(Debug, Clone)]
pub(crate) struct Sarg {
    /// Columna, como la numera quien extrae los predicados.
    pub col: usize,
    /// `=`, `<`, `<=`, `>` o `>=`, con la columna a la izquierda.
    pub op: BinOp,
    /// Expresión de la clave: no usa columnas de la tabla.
    pub key: PlainExpr,
    /// Valor de la clave, ya con el tipo de la columna, si es una constante.
    pub konst: Option<Value>,
}

/// `true` si comparar una columna de tipo `column` con un valor de tipo `key` equivale
/// a comparar claves de índice.
fn fits(column: ColumnType, key: Ty) -> bool {
    use ColumnType::*;
    match column {
        TinyInt { .. } | SmallInt { .. } | MediumInt { .. } | Int { .. } | BigInt { .. } => {
            matches!(key, Ty::Int | Ty::UInt)
        }
        // La colación de la columna gana a la de un literal; con otra columna tiene que
        // ser la misma.
        Char { collation, .. } | VarChar { collation, .. } => match key {
            Ty::Str(_, Coercibility::Coercible) => true,
            Ty::Str(c, Coercibility::Implicit) => c == collation,
            _ => false,
        },
        Binary { .. } | VarBinary { .. } => matches!(
            key,
            Ty::Str(_, Coercibility::Coercible)
                | Ty::Str(Collation::Binary, Coercibility::Implicit)
                | Ty::Hex
        ),
        Decimal { .. } => matches!(key, Ty::Int | Ty::UInt | Ty::Decimal(_)),
        _ => false,
    }
}

fn flip(op: BinOp) -> BinOp {
    match op {
        BinOp::Lt => BinOp::Gt,
        BinOp::Le => BinOp::Ge,
        BinOp::Gt => BinOp::Lt,
        BinOp::Ge => BinOp::Le,
        op => op,
    }
}

pub(crate) fn conjuncts<'a>(e: &'a PlainExpr, out: &mut Vec<&'a PlainExpr>) {
    match e {
        PlainExpr::Binary(BinOp::And, a, b) => {
            conjuncts(a, out);
            conjuncts(b, out);
        }
        e => out.push(e),
    }
}

/// Predicados sargables de la condición `cond`. `col_of` da el número y el tipo de una
/// columna de las tablas que se leen, y `ty_of`, el tipo de una expresión con columnas.
pub(crate) fn sargs(
    cond: &PlainExpr,
    col_of: &dyn Fn(&str) -> Option<(usize, ColumnType)>,
    ty_of: &dyn Fn(&PlainExpr) -> Option<Ty>,
    out: &mut Vec<Sarg>,
) {
    let mut note = |c: &PlainExpr, op: BinOp, key: &PlainExpr| {
        let PlainExpr::Col(name) = c else { return };
        let Some((col, column)) = col_of(name) else {
            return;
        };
        let konst = if key.columns().is_empty() {
            let Ok(t) = bind_plain(key, None) else { return };
            let Ok(v) = t.eval(&[], &mut Ctx::new(true)) else {
                return;
            };
            // Un decimal se redondea a la escala de la columna. El redondeo conserva el
            // orden, así que el rango sigue conteniendo todas las filas que cumplen.
            match column.coerce(&v) {
                Ok(v) if v != Value::Null && fits(column, t.ty()) => Some(v),
                _ => return,
            }
        } else {
            if !ty_of(key).is_some_and(|ty| fits(column, ty)) {
                return;
            }
            None
        };
        out.push(Sarg {
            col,
            op,
            key: key.clone(),
            konst,
        });
    };
    match cond {
        PlainExpr::Binary(
            op @ (BinOp::Eq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge),
            a,
            b,
        ) => {
            note(a, *op, b);
            note(b, flip(*op), a);
        }
        PlainExpr::Between {
            e,
            lo,
            hi,
            negated: false,
        } => {
            note(e, BinOp::Ge, lo);
            note(e, BinOp::Le, hi);
        }
        _ => {}
    }
}

/// Lo que se lee.
pub(crate) struct Source<'a> {
    /// Tabla; `None` si son filas en memoria (una tabla derivada), que no tienen
    /// índices.
    pub d: Option<&'a TableDef>,
    pub stats: Option<&'a TableStats>,
    /// Filas que se le suponen.
    pub rows: f64,
    /// Tipo de cada columna visible.
    pub cols: &'a [ColumnType],
    /// Sus filas ya están en memoria: recorrerlas no cuesta lecturas.
    pub cached: bool,
}

/// Filas que se suponen a una tabla.
pub(crate) fn table_rows(stats: Option<&TableStats>) -> f64 {
    stats.map_or(DEFAULT_ROWS, |s| (s.rows as f64).max(1.0))
}

/// Por dónde se leen las filas. Los números son posiciones en la lista de predicados.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Path {
    /// La tabla entera, una sola vez: después se recorre en memoria.
    Full,
    /// Un rango de la clave primaria (`index: None`) o de un índice: igualdades sobre
    /// sus primeras columnas y, tras ellas, límites sobre la siguiente.
    Range {
        index: Option<String>,
        eq: Vec<usize>,
        lo: Option<usize>,
        hi: Option<usize>,
        /// Las igualdades cubren una clave única: como mucho una fila.
        unique: bool,
    },
    /// Tabla hash sobre las columnas de estas igualdades, construida una vez.
    Hash { eq: Vec<usize> },
}

/// Acceso elegido, con lo que se espera de él.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Choice {
    pub path: Path,
    /// Filas que se miran en cada ejecución.
    pub read: f64,
    /// Filas que cumplen todas las condiciones en cada ejecución.
    pub out: f64,
    /// Coste que se paga una vez.
    pub once: f64,
    /// Coste de cada ejecución.
    pub per: f64,
}

impl Choice {
    /// Coste de `n` ejecuciones.
    pub fn total(&self, n: f64) -> f64 {
        self.once + n * self.per
    }
}

/// Lo que los predicados dicen de una columna.
#[derive(Default, Clone)]
struct Bounds {
    eq: Option<usize>,
    lo: Option<usize>,
    hi: Option<usize>,
}

/// `true` si alguno de los predicados `sargs` sirve para buscar por la clave primaria o
/// por un índice de `src`: una igualdad o un límite sobre su primera columna. Es lo que
/// pide `sql_safe_updates`, y no depende del acceso que se elija: en una tabla de dos
/// filas recorrerla entera es más barato, y la sentencia sigue buscando por su clave.
pub(crate) fn keyed(src: &Source<'_>, sargs: &[Sarg]) -> bool {
    let Some(d) = src.d else { return false };
    let first = |idx: &Index| {
        let (p, desc) = idx.columns.first()?;
        let col = d.visible().position(|(i, _)| i == usize::from(*p))?;
        Some((col, *desc))
    };
    std::iter::once(&d.primary)
        .chain(&d.secondary)
        .filter_map(first)
        .any(|(col, desc)| {
            sargs
                .iter()
                .any(|s| s.col == col && (s.op == BinOp::Eq || !desc))
        })
}

/// Elige el acceso a `src` para `n` ejecuciones con los predicados `sargs` (su `col` es
/// la posición visible de la columna). `other` es la parte de las filas que dejan las
/// demás condiciones.
pub(crate) fn choose(src: &Source<'_>, sargs: &[Sarg], other: f64, n: f64) -> Choice {
    let mut bounds: Vec<Bounds> = vec![Bounds::default(); src.cols.len()];
    for (i, s) in sargs.iter().enumerate() {
        let b = &mut bounds[s.col];
        match s.op {
            BinOp::Eq => b.eq = b.eq.or(Some(i)),
            // Los límites son inclusivos: `<` lee también el igual y el filtro lo quita.
            BinOp::Lt | BinOp::Le => b.hi = b.hi.or(Some(i)),
            _ => b.lo = b.lo.or(Some(i)),
        }
    }
    // Posición física de cada columna visible, para las estadísticas.
    let phys: Vec<usize> = match src.d {
        Some(d) => d.visible().map(|(i, _)| i).collect(),
        None => Vec::new(),
    };
    let col_stats = |col: usize| {
        let p = u16::try_from(*phys.get(col)?).ok()?;
        src.stats?.column(p)
    };
    let key = |col: usize, i: Option<usize>| -> Option<Vec<u8>> {
        Some(stats_key(src.cols[col], sargs[i?].konst.as_ref()?))
    };
    let rows = src.rows;
    // Parte de las filas con la columna igual a su clave.
    let sel_eq = |col: usize| -> f64 {
        let i = bounds[col].eq;
        match col_stats(col) {
            Some(cs) => (cs.equal(key(col, i).as_deref()) / rows).min(1.0),
            None => SEL_EQ,
        }
    };
    // Parte de las filas dentro de los límites de la columna.
    let sel_range = |col: usize| -> f64 {
        let b = &bounds[col];
        let known = |i: Option<usize>| i.is_none_or(|i| sargs[i].konst.is_some());
        match col_stats(col) {
            Some(cs) if known(b.lo) && known(b.hi) => {
                let (lo, hi) = (key(col, b.lo), key(col, b.hi));
                (cs.between(lo.as_deref(), hi.as_deref()) / rows).min(1.0)
            }
            _ => {
                let sides = u8::from(b.lo.is_some()) + u8::from(b.hi.is_some());
                SEL_RANGE.powi(i32::from(sides))
            }
        }
    };
    let mut sel = other;
    for (col, b) in bounds.iter().enumerate() {
        if b.eq.is_some() {
            sel *= sel_eq(col);
        } else if b.lo.is_some() || b.hi.is_some() {
            sel *= sel_range(col);
        }
    }
    let mut out = rows * sel;

    // Recorrer la tabla: se lee una vez y cada ejecución la filtra en memoria.
    let load = if src.cached { 0.0 } else { rows };
    let mut best = Choice {
        path: Path::Full,
        read: rows,
        out,
        once: load,
        per: rows * CPU,
    };
    let consider = |best: &mut Choice, c: Choice| {
        if c.total(n) < best.total(n) * (1.0 - 1e-9) {
            *best = c;
        }
    };
    if let Some(d) = src.d {
        let visible = |p: u16| phys.iter().position(|x| *x == usize::from(p));
        let mut index = |best: &mut Choice, idx: &Index, primary: bool| {
            let mut eq = Vec::new();
            let (mut lo, mut hi) = (None, None);
            let mut read = rows;
            for (p, desc) in &idx.columns {
                let Some(col) = visible(*p) else { break };
                let b = &bounds[col];
                if let Some(i) = b.eq {
                    eq.push(i);
                    read *= sel_eq(col);
                    continue;
                }
                if !desc && (b.lo.is_some() || b.hi.is_some()) {
                    (lo, hi) = (b.lo, b.hi);
                    read *= sel_range(col);
                }
                break;
            }
            if eq.is_empty() && lo.is_none() && hi.is_none() {
                return;
            }
            let unique = eq.len() == idx.columns.len() && (primary || idx.unique);
            if unique {
                read = read.min(1.0);
                out = out.min(1.0);
            }
            // Un descenso por el árbol, y por un índice secundario hay que ir después a
            // por cada fila.
            let fetch = if primary { 1.0 } else { 2.0 };
            let c = Choice {
                path: Path::Range {
                    index: (!primary).then(|| idx.name.clone()),
                    eq,
                    lo,
                    hi,
                    unique,
                },
                read,
                out: 0.0,
                once: 0.0,
                per: 1.0 + read * (fetch + CPU),
            };
            consider(best, c);
        };
        // Una clave primaria oculta no tiene columnas: nunca sirve.
        index(&mut best, &d.primary, true);
        for idx in &d.secondary {
            index(&mut best, idx, false);
        }
    }
    // Tabla hash sobre las columnas con igualdad.
    let eq: Vec<usize> = bounds.iter().filter_map(|b| b.eq).collect();
    if !eq.is_empty() {
        let mut matched = rows;
        for (col, b) in bounds.iter().enumerate() {
            if b.eq.is_some() {
                matched *= sel_eq(col);
            }
        }
        let c = Choice {
            path: Path::Hash { eq },
            read: matched,
            out: 0.0,
            once: load + rows * CPU,
            per: CPU * (1.0 + matched),
        };
        consider(&mut best, c);
    }
    best.out = out.min(best.read);
    best
}

/// Valores de las claves de un acceso en una ejecución.
pub(crate) enum Probe {
    /// Ninguna fila puede cumplir: una clave es `NULL`.
    Empty,
    /// Una clave no cabe en el tipo de su columna: se lee todo y decide el filtro.
    All,
    /// Un valor por predicado, ya con el tipo de su columna.
    Keys(Vec<Value>),
}

/// Convierte los valores de las claves al tipo de sus columnas.
pub(crate) fn probe(keys: impl Iterator<Item = (Option<Value>, ColumnType)>) -> Probe {
    let mut out = Vec::new();
    for (v, ty) in keys {
        match v {
            // No se pudo evaluar.
            None => return Probe::All,
            Some(Value::Null) => return Probe::Empty,
            Some(v) => match ty.coerce(&v) {
                Ok(v) => out.push(v),
                Err(_) => return Probe::All,
            },
        }
    }
    Probe::Keys(out)
}

impl Default for Choice {
    fn default() -> Self {
        Choice {
            path: Path::Full,
            read: 0.0,
            out: 0.0,
            once: 0.0,
            per: 0.0,
        }
    }
}

/// Parte de las filas que deja una condición de la que no sale ningún predicado.
pub(crate) fn default_sel(cond: &PlainExpr) -> f64 {
    match cond {
        PlainExpr::Binary(BinOp::Eq, ..) => SEL_EQ,
        _ => SEL_OTHER,
    }
}
