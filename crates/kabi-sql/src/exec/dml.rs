//! `SELECT`, `INSERT`, `UPDATE` y `DELETE` de una tabla.

use super::access::{self, Path, Source};
use super::bind::{Scope, bind_plain, lower, typed};
use super::query::{Change, Read, count, query, write};
use super::{Cx, Outcome, Run, fail};
use crate::ast::{
    Assigned, Assignment, Delete, DeleteJoin, Expr, Ext, Insert, InsertSource, JoinSet, ObjectName,
    OrderItem, PlainExpr, TableRef, Update, UpdateJoin,
};
use kabi_catalog::{Column, Database, DbError, Index, Rows, TableDef, privs};
use kabi_env::Disk;
use kabi_expr::{Ctx, Ty, Typed};
use kabi_txn::TxnId;
use kabi_types::Value;
use std::sync::Arc;

/// Tabla de una sentencia.
struct Target {
    d: Arc<TableDef>,
    scope: Scope,
}

fn target<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    name: &ObjectName,
    alias: &Option<String>,
    need: u16,
) -> Run<Target> {
    let (schema, d) = super::bind::table_of(db, cx, txn, name, need)?;
    let scope = Scope::new(&schema, &d, alias);
    Ok(Target { d, scope })
}

/// `WHERE` resuelto y enlazado.
struct Filter {
    plain: PlainExpr,
    typed: Typed,
}

fn filter(cx: &Cx<'_>, e: &Option<Expr>, scope: Option<&Scope>) -> Run<Option<Filter>> {
    let Some(e) = e else { return Ok(None) };
    let plain = lower(cx, e, scope)?;
    let typed = bind_plain(&plain, scope)?;
    Ok(Some(Filter { plain, typed }))
}

fn passes(f: &Option<Filter>, row: &[Value], ev: &mut Ctx) -> Run<bool> {
    match f {
        None => Ok(true),
        Some(f) => Ok(f.typed.truth(row, ev)? == Some(true)),
    }
}

/// Filas de la tabla que cumplen el `WHERE`, por el acceso de menor coste.
fn read<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    t: &Target,
    f: &Option<Filter>,
    limited: bool,
    ev: &mut Ctx,
) -> Run<Rows> {
    let cols: Vec<kabi_types::ColumnType> = t.scope.cols.iter().map(|(_, ty)| *ty).collect();
    let mut sargs = Vec::new();
    let mut other = 1.0;
    if let Some(f) = f {
        let mut parts = Vec::new();
        access::conjuncts(&f.plain, &mut parts);
        let col_of = |name: &str| t.scope.position(name).map(|i| (i, cols[i]));
        for c in parts {
            let before = sargs.len();
            // Solo sirven las claves constantes: no hay otras tablas.
            access::sargs(c, &col_of, &|_| None, &mut sargs);
            if sargs.len() == before {
                other *= access::default_sel(c);
            }
        }
    }
    let stats = db.table_stats(txn, &t.d)?;
    let src = Source {
        d: Some(&t.d),
        stats: stats.as_ref(),
        rows: access::table_rows(stats.as_ref()),
        cols: &cols,
        cached: false,
    };
    let choice = access::choose(&src, &sargs, other, 1.0);
    // `sql_safe_updates`: sin una condición sobre una clave ni `LIMIT` se cambiaría la
    // tabla entera por un descuido. `ER_UPDATE_WITHOUT_KEY_IN_SAFE_MODE`.
    if !limited && !access::keyed(&src, &sargs) && super::vars::on(cx.s, "sql_safe_updates") {
        return Err(fail(
            1175,
            "sql_safe_updates: un UPDATE o DELETE necesita un WHERE que use una clave, o un LIMIT",
        ));
    }
    let konst = |i: usize| sargs[i].konst.clone().expect("clave constante");
    let full = |db: &mut Database<D>| -> Run<Rows> {
        let rows = db.scan(txn, &t.d, &[], &[], usize::MAX)?;
        cx.read(rows.len(), false);
        Ok(rows)
    };
    let rows = match &choice.path {
        Path::Range {
            index, eq, lo, hi, ..
        } => {
            let mut from: Vec<Value> = eq.iter().map(|i| konst(*i)).collect();
            let mut to = from.clone();
            from.extend(lo.map(konst));
            to.extend(hi.map(konst));
            let r = match index {
                None => db.scan(txn, &t.d, &from, &to, usize::MAX),
                Some(name) => db.scan_index(txn, &t.d, name, &from, &to, usize::MAX),
            };
            match r {
                // La instantánea es anterior al índice: se lee la tabla.
                Err(DbError::TableDefChanged) => full(db)?,
                r => {
                    let rows = r?;
                    cx.read(rows.len(), true);
                    rows
                }
            }
        }
        _ => full(db)?,
    };
    let mut out = Vec::with_capacity(rows.len());
    for (pk, row) in rows {
        cx.tick(db, 1)?;
        if passes(f, &row, ev)? {
            out.push((pk, row));
        }
    }
    Ok(out)
}

/// Ordena `rows` por sus claves, ya evaluadas.
fn sort<T>(rows: &mut [(Vec<Value>, T)], keys: &[(Ty, bool)]) {
    rows.sort_by(|a, b| {
        for (i, (ty, desc)) in keys.iter().enumerate() {
            let o = kabi_expr::order(&a.0[i], &b.0[i], *ty);
            if o.is_ne() {
                return if *desc { o.reverse() } else { o };
            }
        }
        std::cmp::Ordering::Equal
    });
}

/// Convierte `v` al tipo de la columna `c` para guardarlo. Un texto que no es un
/// número, en una columna numérica, es 1366 (`ER_TRUNCATED_WRONG_VALUE_FOR_FIELD`), como
/// en MySQL; en una expresión sería 1292.
pub(super) fn store(v: Value, from: Ty, c: &Column, ev: &mut Ctx) -> Run<Value> {
    use kabi_types::ColumnType::*;
    kabi_expr::assign(v, from, c.ty, ev).map_err(|e| {
        let numeric = matches!(
            c.ty,
            TinyInt { .. }
                | SmallInt { .. }
                | MediumInt { .. }
                | Int { .. }
                | BigInt { .. }
                | Float
                | Double
                | Decimal { .. }
                | Year
        );
        if numeric && e.code() == 1292 {
            fail(1366, format!("columna '{}': {e}", c.name))
        } else {
            e.into()
        }
    })
}

/// Valor por defecto de una columna (`ER_NO_DEFAULT_FOR_FIELD`, 1364, si no tiene y
/// no admite `NULL`).
pub(super) fn default_of(cx: &Cx<'_>, c: &Column, ev: &mut Ctx) -> Run<Value> {
    if let Some(e) = &c.default_expr {
        // `DEFAULT (expr)`: se evalúa en la sentencia (`NOW()` es su reloj).
        let wide: Expr = match e.clone().try_map_ext(&mut |x| match x {}) {
            Ok(e) => e,
            Err::<_, std::convert::Infallible>(never) => match never {},
        };
        let t = typed(cx, &wide, None)?;
        let v = t.eval(&[], ev)?;
        return store(v, t.ty(), c, ev);
    }
    match &c.default {
        Some(v) => Ok(v.clone()),
        // `NULL` en una columna `AUTO_INCREMENT` pide el siguiente valor.
        None if c.auto_increment => Ok(Value::Null),
        None if c.nullable => Ok(Value::Null),
        None => Err(fail(
            1364,
            format!("la columna '{}' no tiene valor por defecto", c.name),
        )),
    }
}

/// Posición entre las visibles de la columna `name` (1054 si no existe).
fn position(scope: &Scope, name: &str) -> Run<usize> {
    scope
        .position(name)
        .ok_or_else(|| fail(1054, format!("columna desconocida '{name}'")))
}

/// Asignaciones enlazadas: posición visible y expresión (`None` es `DEFAULT`).
type Sets = Vec<(usize, Option<Typed>)>;

fn bind_sets(cx: &Cx<'_>, scope: &Scope, set: &[Assignment]) -> Run<Sets> {
    set.iter()
        .map(|a| {
            let i = position(scope, &a.column)?;
            let e = match &a.value {
                Assigned::Default => None,
                Assigned::Expr(e) => Some(typed(cx, e, Some(scope))?),
            };
            Ok((i, e))
        })
        .collect()
}

/// Valor por defecto de cada columna visible en esta sentencia, o por qué no lo tiene.
fn defaults(cx: &Cx<'_>, d: &TableDef, ev: &mut Ctx) -> Vec<Run<Value>> {
    d.visible().map(|(_, c)| default_of(cx, c, ev)).collect()
}

/// Aplica las asignaciones a `row`, de izquierda a derecha: cada una ve las anteriores,
/// como en MySQL.
fn apply(
    d: &TableDef,
    sets: &Sets,
    defaults: &[Run<Value>],
    row: &mut [Value],
    ev: &mut Ctx,
) -> Run<()> {
    let cols: Vec<&Column> = d.visible().map(|(_, c)| c).collect();
    for (i, e) in sets {
        row[*i] = match e {
            None => defaults[*i].clone()?,
            Some(t) => {
                let v = t.eval(row, ev)?;
                store(v, t.ty(), cols[*i], ev)?
            }
        };
    }
    Ok(())
}

/// Clave primaria de la fila que choca con `row` en el índice `index`, si esta
/// transacción la ve.
fn conflict<D: Disk>(
    db: &mut Database<D>,
    txn: TxnId,
    d: &TableDef,
    index: &str,
    row: &[Value],
) -> Run<Option<Vec<u8>>> {
    let visible: Vec<usize> = d.visible().map(|(i, _)| i).collect();
    let vals = |idx: &Index| -> Vec<Value> {
        idx.columns
            .iter()
            .filter_map(|(p, _)| visible.iter().position(|v| *v == usize::from(*p)))
            .map(|i| row[i].clone())
            .collect()
    };
    if index.eq_ignore_ascii_case(&d.primary.name) {
        return Ok(Some(db.primary_key(d, &vals(&d.primary))?));
    }
    let Some(idx) = d.index(index) else {
        return Ok(None);
    };
    let v = vals(idx);
    let rows = db.scan_index(txn, d, &idx.name, &v, &v, 1)?;
    Ok(rows.into_iter().next().map(|(pk, _)| pk))
}

pub(crate) fn insert<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    i: &Insert,
) -> Run<Outcome> {
    // `REPLACE` borra y `ON DUPLICATE KEY UPDATE` cambia.
    let mut need = privs::INSERT;
    if i.replace {
        need |= privs::DELETE;
    }
    if !i.on_duplicate.is_empty() {
        need |= privs::UPDATE;
    }
    let t = target(db, cx, txn, &i.table, &None, need)?;
    let d = &t.d;
    let cols: Vec<&Column> = d.visible().map(|(_, c)| c).collect();
    // Posición visible de cada columna de la lista.
    let listed: Vec<usize> = match &i.columns {
        None => (0..cols.len()).collect(),
        Some(names) => {
            let mut out = Vec::with_capacity(names.len());
            for n in names {
                let p = position(&t.scope, n)?;
                if out.contains(&p) {
                    // `ER_FIELD_SPECIFIED_TWICE`.
                    return Err(fail(1110, format!("la columna '{n}' está dos veces")));
                }
                out.push(p);
            }
            out
        }
    };
    let mut ev = cx.eval(true);
    let defaults = defaults(cx, d, &mut ev);
    let wrong_count = |row: usize| {
        // `ER_WRONG_VALUE_COUNT_ON_ROW`.
        fail(
            1136,
            format!("el número de valores no coincide con el de columnas en la fila {row}"),
        )
    };
    // Filas completas, con los valores por defecto de las columnas que faltan.
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let blank = |listed: &[usize]| -> Run<Vec<Value>> {
        let mut row = vec![Value::Null; cols.len()];
        for (p, slot) in row.iter_mut().enumerate() {
            if !listed.contains(&p) {
                *slot = defaults[p].clone()?;
            }
        }
        Ok(row)
    };
    match &i.source {
        InsertSource::Values(given) => {
            for (n, vals) in given.iter().enumerate() {
                if vals.len() != listed.len() {
                    return Err(wrong_count(n + 1));
                }
                let mut row = blank(&listed)?;
                for (p, a) in listed.iter().zip(vals) {
                    row[*p] = match a {
                        Assigned::Default => defaults[*p].clone()?,
                        Assigned::Expr(e) => {
                            let ty = typed(cx, e, None)?;
                            let v = ty.eval(&[], &mut ev)?;
                            store(v, ty.ty(), cols[*p], &mut ev)?
                        }
                    };
                }
                rows.push(row);
            }
        }
        InsertSource::Query(q) => {
            let (columns, result) = query(db, cx, txn, q)?;
            if columns.len() != listed.len() {
                return Err(wrong_count(1));
            }
            for vals in result {
                let mut row = blank(&listed)?;
                for ((p, v), c) in listed.iter().zip(vals).zip(&columns) {
                    row[*p] = store(v, c.ty, cols[*p], &mut ev)?;
                }
                rows.push(row);
            }
        }
    }
    // `AUTO_INCREMENT`: sin valor, con `NULL` o con 0 toma el siguiente del contador; un
    // valor escrito a mano lo adelanta.
    let visible: Vec<usize> = d.visible().map(|(p, _)| p).collect();
    if let Some(p) = d
        .auto_column()
        .and_then(|a| visible.iter().position(|v| *v == a))
    {
        let mut first = None;
        for row in &mut rows {
            match row[p] {
                Value::Null | Value::Int(0) | Value::UInt(0) => {
                    let n = db.auto_next(d)?;
                    row[p] = cols[p]
                        .ty
                        .coerce(&Value::UInt(n))
                        .map_err(|_| DbError::AutoExhausted(cols[p].name.clone()))?;
                    first.get_or_insert(n);
                }
                Value::Int(n) if n > 0 => db.auto_observe(d, n as u64)?,
                Value::UInt(n) => db.auto_observe(d, n)?,
                _ => {}
            }
        }
        if let Some(n) = first {
            cx.s.last_insert_id = n;
        }
    }
    let on_dup = bind_sets(cx, &t.scope, &i.on_duplicate)?;
    let mut affected = 0u64;
    for row in rows {
        cx.tick(db, 1)?;
        // Un `REPLACE` puede chocar con una fila por cada índice único.
        let mut tries = d.secondary.len() + 2;
        loop {
            let index = match db.insert(txn, d, &row) {
                Ok(_) => {
                    affected += 1;
                    break;
                }
                Err(DbError::DuplicateKey(index)) => index,
                Err(e) => return Err(e.into()),
            };
            let dup = || DbError::DuplicateKey(index.clone());
            if i.ignore {
                cx.s.warn(1062, dup().to_string());
                break;
            }
            if !i.replace && on_dup.is_empty() {
                return Err(dup().into());
            }
            tries -= 1;
            let Some(pk) = conflict(db, txn, d, &index, &row)? else {
                return Err(dup().into());
            };
            if i.replace {
                if tries == 0 {
                    return Err(dup().into());
                }
                if db.delete(txn, d, &pk)? {
                    affected += 1;
                }
                continue;
            }
            let Some(old) = db.get_for_update(txn, d, &pk)? else {
                return Err(dup().into());
            };
            let mut new = old.clone();
            apply(d, &on_dup, &defaults, &mut new, &mut ev)?;
            if new != old {
                db.update(txn, d, &pk, &new)?;
                // Como MySQL: una fila cambiada por `ON DUPLICATE KEY UPDATE` cuenta 2.
                affected += 2;
            }
            break;
        }
    }
    cx.absorb(&ev);
    Ok(Outcome::Done { affected })
}

/// Filas que un `UPDATE` o un `DELETE` van a tocar, ya ordenadas y limitadas: su clave
/// primaria. Se leen todas antes de escribir ninguna.
fn victims<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    t: &Target,
    f: &Option<Filter>,
    (order_by, limit): (&[OrderItem], &Option<Expr>),
    ev: &mut Ctx,
) -> Run<Vec<Vec<u8>>> {
    let rows = read(db, cx, txn, t, f, limit.is_some(), ev)?;
    let keys: Vec<(Typed, bool)> = order_by
        .iter()
        .map(|o| Ok((typed(cx, &o.expr, Some(&t.scope))?, o.desc)))
        .collect::<Run<_>>()?;
    let mut keyed = Vec::with_capacity(rows.len());
    for (pk, row) in rows {
        let mut ks = Vec::with_capacity(keys.len());
        for (k, _) in &keys {
            ks.push(k.eval(&row, ev)?);
        }
        keyed.push((ks, pk));
    }
    let types: Vec<(Ty, bool)> = keys.iter().map(|(k, d)| (k.ty(), *d)).collect();
    sort(&mut keyed, &types);
    let take = match limit {
        None => usize::MAX,
        Some(l) => count(cx, l)?,
    };
    Ok(keyed.into_iter().take(take).map(|(_, pk)| pk).collect())
}

/// `true` si la expresión lleva alguna subconsulta.
fn has_subquery(e: &Expr) -> bool {
    let mut hit = false;
    e.walk(&mut |n| {
        hit |= matches!(
            n,
            Expr::Ext(Ext::Subquery(_) | Ext::Exists(_) | Ext::InSubquery { .. })
        );
    });
    hit
}

/// `true` si el `WHERE` o el orden de una sentencia de una tabla llevan subconsultas:
/// entonces no va por el camino corto, sino por el planificador de consultas.
fn planned(filter: &Option<Expr>, order_by: &[OrderItem]) -> bool {
    filter.iter().any(has_subquery) || order_by.iter().any(|o| has_subquery(&o.expr))
}

/// Las tablas que un `FROM` nombra, sin las de dentro de sus tablas derivadas.
pub(crate) fn tables_of(from: &[TableRef]) -> Vec<&ObjectName> {
    fn see<'a>(t: &'a TableRef, out: &mut Vec<&'a ObjectName>) {
        match t {
            TableRef::Table { name, .. } => out.push(name),
            TableRef::Derived { .. } => {}
            TableRef::Join { left, right, .. } => {
                see(left, out);
                see(right, out);
            }
        }
    }
    let mut out = Vec::new();
    from.iter().for_each(|t| see(t, &mut out));
    out
}

/// `UPDATE` de varias tablas.
pub(crate) fn update_join<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    u: &UpdateJoin,
) -> Run<Outcome> {
    let read = Read {
        from: &u.from,
        filter: &u.filter,
        order_by: &[],
        limit: &None,
    };
    let affected = write(db, cx, txn, &read, &Change::Update(&u.set))?;
    Ok(Outcome::Done { affected })
}

/// `DELETE` de varias tablas.
pub(crate) fn delete_join<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    d: &DeleteJoin,
) -> Run<Outcome> {
    let read = Read {
        from: &d.from,
        filter: &d.filter,
        order_by: &[],
        limit: &None,
    };
    let affected = write(db, cx, txn, &read, &Change::Delete(Some(&d.targets)))?;
    Ok(Outcome::Done { affected })
}

pub(crate) fn update<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    u: &Update,
) -> Run<Outcome> {
    let in_set = u.set.iter().any(|a| match &a.value {
        Assigned::Default => false,
        Assigned::Expr(e) => has_subquery(e),
    });
    if in_set || planned(&u.filter, &u.order_by) {
        let from = [TableRef::Table {
            name: u.table.clone(),
            alias: u.alias.clone(),
        }];
        let set: Vec<JoinSet> = u
            .set
            .iter()
            .map(|a| JoinSet {
                schema: None,
                table: None,
                column: a.column.clone(),
                value: a.value.clone(),
            })
            .collect();
        let read = Read {
            from: &from,
            filter: &u.filter,
            order_by: &u.order_by,
            limit: &u.limit,
        };
        let affected = write(db, cx, txn, &read, &Change::Update(&set))?;
        return Ok(Outcome::Done { affected });
    }
    // Leer columnas (en el `WHERE`, el orden o los valores) pide además `SELECT`.
    let reads = u.filter.is_some()
        || !u.order_by.is_empty()
        || u.set.iter().any(|a| match &a.value {
            Assigned::Default => false,
            Assigned::Expr(e) => !matches!(e, Expr::Lit(_) | Expr::Ext(Ext::Param(_))),
        });
    let need = privs::UPDATE | if reads { privs::SELECT } else { 0 };
    let t = target(db, cx, txn, &u.table, &u.alias, need)?;
    let f = filter(cx, &u.filter, Some(&t.scope))?;
    let sets = bind_sets(cx, &t.scope, &u.set)?;
    let mut ev = cx.eval(true);
    let defaults = defaults(cx, &t.d, &mut ev);
    let pks = victims(db, cx, txn, &t, &f, (&u.order_by, &u.limit), &mut ev)?;
    // Posición visible de la columna `AUTO_INCREMENT`: un valor mayor adelanta el
    // contador, para que un `INSERT` posterior no choque con él.
    let auto =
        t.d.auto_column()
            .and_then(|a| t.d.visible().position(|(p, _)| p == a));
    let mut affected = 0;
    for pk in pks {
        cx.tick(db, 1)?;
        // Con la fila bloqueada se mira su última versión: si ya no cumple el `WHERE`,
        // no se toca.
        let Some(old) = db.get_for_update(txn, &t.d, &pk)? else {
            continue;
        };
        if !passes(&f, &old, &mut ev)? {
            continue;
        }
        let mut new = old.clone();
        apply(&t.d, &sets, &defaults, &mut new, &mut ev)?;
        if new != old {
            if let Some(p) = auto {
                match new[p] {
                    Value::Int(n) if n > 0 => db.auto_observe(&t.d, n as u64)?,
                    Value::UInt(n) => db.auto_observe(&t.d, n)?,
                    _ => {}
                }
            }
            db.update(txn, &t.d, &pk, &new)?;
            affected += 1;
        }
    }
    cx.absorb(&ev);
    Ok(Outcome::Done { affected })
}

pub(crate) fn delete<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    del: &Delete,
) -> Run<Outcome> {
    if planned(&del.filter, &del.order_by) {
        let from = [TableRef::Table {
            name: del.table.clone(),
            alias: del.alias.clone(),
        }];
        let read = Read {
            from: &from,
            filter: &del.filter,
            order_by: &del.order_by,
            limit: &del.limit,
        };
        let affected = write(db, cx, txn, &read, &Change::Delete(None))?;
        return Ok(Outcome::Done { affected });
    }
    let reads = del.filter.is_some() || !del.order_by.is_empty();
    let need = privs::DELETE | if reads { privs::SELECT } else { 0 };
    let t = target(db, cx, txn, &del.table, &del.alias, need)?;
    let f = filter(cx, &del.filter, Some(&t.scope))?;
    let mut ev = cx.eval(true);
    let pks = victims(db, cx, txn, &t, &f, (&del.order_by, &del.limit), &mut ev)?;
    let mut affected = 0;
    for pk in pks {
        cx.tick(db, 1)?;
        let Some(old) = db.get_for_update(txn, &t.d, &pk)? else {
            continue;
        };
        if passes(&f, &old, &mut ev)? && db.delete(txn, &t.d, &pk)? {
            affected += 1;
        }
    }
    cx.absorb(&ev);
    Ok(Outcome::Done { affected })
}
