//! Elección del acceso por reglas: de los predicados *sargables* del `WHERE` sale un
//! rango de la clave primaria o de un índice secundario.
//!
//! El rango solo tiene que contener todas las filas que cumplen el `WHERE`: el
//! `WHERE` entero se vuelve a evaluar sobre cada fila leída. Por eso un predicado solo
//! se usa cuando comparar la columna con la constante equivale a comparar sus claves
//! de índice: enteros con enteros, texto con un literal de texto, decimales con un
//! número exacto. Cualquier otro (una cadena contra un número, una fecha) se deja para
//! el filtro.

use super::bind::{Scope, bind_plain};
use crate::ast::PlainExpr;
use kabi_catalog::{Index, TableDef};
use kabi_expr::{BinOp, Coercibility, Ctx, Ty};
use kabi_types::{ColumnType, Value};

/// Por dónde se leen las filas.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Access {
    /// Índice secundario; `None` es la clave primaria.
    pub index: Option<String>,
    /// Prefijo inferior, inclusivo (vacío: desde el principio).
    pub lo: Vec<Value>,
    /// Prefijo superior, inclusivo (vacío: hasta el final).
    pub hi: Vec<Value>,
}

impl Access {
    /// Recorrido completo.
    pub fn full() -> Access {
        Access {
            index: None,
            lo: Vec::new(),
            hi: Vec::new(),
        }
    }
}

/// Lo que el `WHERE` dice de una columna.
#[derive(Debug, Default, Clone)]
struct Bounds {
    eq: Option<Value>,
    lo: Option<Value>,
    hi: Option<Value>,
}

fn conjuncts<'a>(e: &'a PlainExpr, out: &mut Vec<&'a PlainExpr>) {
    match e {
        PlainExpr::Binary(BinOp::And, a, b) => {
            conjuncts(a, out);
            conjuncts(b, out);
        }
        e => out.push(e),
    }
}

/// Valor de la constante `k` como clave de una columna de tipo `ty`, si comparar con
/// ella equivale a comparar claves.
fn key_value(k: &PlainExpr, ty: ColumnType) -> Option<Value> {
    if !k.columns().is_empty() {
        return None;
    }
    let t = bind_plain(k, None).ok()?;
    let v = t.eval(&[], &mut Ctx::new(true)).ok()?;
    if v == Value::Null {
        return None;
    }
    use ColumnType::*;
    let ok = match ty {
        TinyInt { .. } | SmallInt { .. } | MediumInt { .. } | Int { .. } | BigInt { .. } => {
            matches!(t.ty(), Ty::Int | Ty::UInt)
        }
        // La colación de la columna gana a la de un literal.
        Char { .. } | VarChar { .. } => {
            matches!(t.ty(), Ty::Str(_, Coercibility::Coercible))
        }
        Binary { .. } | VarBinary { .. } => {
            matches!(t.ty(), Ty::Str(_, Coercibility::Coercible) | Ty::Hex)
        }
        Decimal { .. } => matches!(t.ty(), Ty::Int | Ty::UInt | Ty::Decimal(_)),
        _ => false,
    };
    if !ok {
        return None;
    }
    // Un decimal se redondea a la escala de la columna. El redondeo conserva el orden,
    // así que el rango sigue conteniendo todas las filas que cumplen la comparación.
    let stored = ty.coerce(&v).ok()?;
    Some(stored)
}

fn note(b: &mut Bounds, op: BinOp, v: Value) {
    match op {
        BinOp::Eq => b.eq = Some(v),
        // Los límites son inclusivos: `<` lee también el igual y el filtro lo quita.
        BinOp::Lt | BinOp::Le => b.hi = Some(v),
        BinOp::Gt | BinOp::Ge => b.lo = Some(v),
        _ => {}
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

/// Elige el acceso para `filter` sobre la tabla `d`.
pub(crate) fn choose(d: &TableDef, scope: &Scope, filter: Option<&PlainExpr>) -> Access {
    let Some(filter) = filter else {
        return Access::full();
    };
    let mut bounds: Vec<Bounds> = vec![Bounds::default(); scope.cols.len()];
    let mut parts = Vec::new();
    conjuncts(filter, &mut parts);
    for p in parts {
        match p {
            PlainExpr::Binary(op, a, b) if op.is_comparison() => {
                let (col, k, op) = match (&**a, &**b) {
                    (PlainExpr::Col(c), k) => (c, k, *op),
                    (k, PlainExpr::Col(c)) => (c, k, flip(*op)),
                    _ => continue,
                };
                if let Some(i) = scope.position(col)
                    && let Some(v) = key_value(k, scope.cols[i].1)
                {
                    note(&mut bounds[i], op, v);
                }
            }
            PlainExpr::Between {
                e,
                lo,
                hi,
                negated: false,
            } => {
                if let PlainExpr::Col(c) = &**e
                    && let Some(i) = scope.position(c)
                {
                    let ty = scope.cols[i].1;
                    if let Some(v) = key_value(lo, ty) {
                        note(&mut bounds[i], BinOp::Ge, v);
                    }
                    if let Some(v) = key_value(hi, ty) {
                        note(&mut bounds[i], BinOp::Le, v);
                    }
                }
            }
            _ => {}
        }
    }
    // Posición visible de cada columna física.
    let visible: Vec<usize> = d.visible().map(|(i, _)| i).collect();
    let of = |phys: u16| visible.iter().position(|p| *p == usize::from(phys));
    // Columnas iniciales con igualdad y, tras ellas, un rango sobre una ascendente.
    let plan = |idx: &Index| -> (usize, bool, Vec<Value>, Vec<Value>) {
        let (mut lo, mut hi) = (Vec::new(), Vec::new());
        let mut eqs = 0;
        let mut range = false;
        for (phys, desc) in &idx.columns {
            let Some(b) = of(*phys).map(|i| &bounds[i]) else {
                break;
            };
            if let Some(v) = &b.eq {
                lo.push(v.clone());
                hi.push(v.clone());
                eqs += 1;
                continue;
            }
            if !desc && (b.lo.is_some() || b.hi.is_some()) {
                range = true;
                lo.extend(b.lo.clone());
                hi.extend(b.hi.clone());
            }
            break;
        }
        (eqs, range, lo, hi)
    };
    let mut best: Option<(u32, Access)> = None;
    let mut consider = |idx: &Index, name: Option<String>, primary: bool| {
        let (eqs, range, lo, hi) = plan(idx);
        if eqs == 0 && !range {
            return;
        }
        // Más igualdades es mejor; después, un rango; a igualdad, la clave primaria
        // (no hay que volver a por la fila) y los índices únicos.
        let full = eqs == idx.columns.len() && (primary || idx.unique);
        let score =
            (eqs as u32) * 8 + u32::from(full) * 4 + u32::from(range) * 2 + u32::from(primary);
        if best.as_ref().is_none_or(|(s, _)| score > *s) {
            best = Some((
                score,
                Access {
                    index: name,
                    lo,
                    hi,
                },
            ));
        }
    };
    if !d.hidden_key() {
        consider(&d.primary, None, true);
    }
    for idx in &d.secondary {
        consider(idx, Some(idx.name.clone()), false);
    }
    best.map_or_else(Access::full, |(_, a)| a)
}
