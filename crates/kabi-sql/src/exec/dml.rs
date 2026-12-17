//! `SELECT`, `INSERT`, `UPDATE` y `DELETE` de una tabla.

use super::access::{self, Access};
use super::bind::{Scope, bind_plain, lower, typed};
use super::{Cx, Outcome, ResultColumn, Run, fail, pending};
use crate::ast::{
    Assigned, Assignment, Delete, Expr, Ext, Insert, InsertSource, LockWait, ObjectName, OrderItem,
    PlainExpr, Query, Select, SelectItem, SetExpr, TableRef, Update,
};
use kabi_catalog::{Column, Database, DbError, Index, Rows, TableDef};
use kabi_env::Disk;
use kabi_expr::{Ctx, Lit, Ty, Typed};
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
) -> Run<Target> {
    let schema = cx.schema_of(&name.schema)?;
    let d = match db.table(txn, &schema, &name.name) {
        // Como MySQL: si falta el esquema, el error es el del esquema.
        Err(DbError::NoSuchTable)
            if !db
                .schemas(txn)?
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&schema)) =>
        {
            return Err(DbError::NoSuchSchema(schema).into());
        }
        r => r?,
    };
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

/// Filas de la tabla que cumplen el `WHERE`, por el acceso que elijan las reglas.
fn read<D: Disk>(
    db: &mut Database<D>,
    txn: TxnId,
    t: &Target,
    f: &Option<Filter>,
    ev: &mut Ctx,
) -> Run<Rows> {
    let Access { index, lo, hi } = access::choose(&t.d, &t.scope, f.as_ref().map(|f| &f.plain));
    let rows = match &index {
        None => db.scan(txn, &t.d, &lo, &hi, usize::MAX)?,
        Some(name) => match db.scan_index(txn, &t.d, name, &lo, &hi, usize::MAX) {
            // La instantánea es anterior al índice: se lee por la clave primaria.
            Err(DbError::TableDefChanged) => db.scan(txn, &t.d, &[], &[], usize::MAX)?,
            r => r?,
        },
    };
    let mut out = Vec::with_capacity(rows.len());
    for (pk, row) in rows {
        if passes(f, &row, ev)? {
            out.push((pk, row));
        }
    }
    Ok(out)
}

/// Cuenta de un `LIMIT`: un entero no negativo.
fn count(cx: &Cx<'_>, e: &Expr) -> Run<usize> {
    let v = match e {
        Expr::Lit(Lit::Int(n)) => Value::Int(*n),
        Expr::Lit(Lit::UInt(n)) => Value::UInt(*n),
        Expr::Ext(Ext::Param(n)) => cx.params[*n as usize].clone(),
        _ => Value::Null,
    };
    match v {
        Value::Int(n) if n >= 0 => Ok(usize::try_from(n).unwrap_or(usize::MAX)),
        Value::UInt(n) => Ok(usize::try_from(n).unwrap_or(usize::MAX)),
        _ => Err(fail(1210, "LIMIT necesita un entero no negativo")),
    }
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

/// Clave de un `ORDER BY`.
enum Key {
    /// Columna del resultado (por posición o por alias).
    Out(usize),
    /// Expresión sobre la fila de la tabla.
    Expr(Typed),
}

/// Resultado de una consulta: columnas y filas.
pub(crate) type Table = (Vec<ResultColumn>, Vec<Vec<Value>>);

pub(crate) fn query<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    q: &Query,
) -> Run<Table> {
    let SetExpr::Select(sel) = &q.body else {
        return Err(pending("UNION"));
    };
    let Select {
        distinct,
        items,
        from,
        filter: wh,
        group_by,
        having,
    } = &**sel;
    if *distinct {
        return Err(pending("DISTINCT"));
    }
    if !group_by.is_empty() || having.is_some() {
        return Err(pending("GROUP BY"));
    }
    let t = match from.as_slice() {
        [] => None,
        [TableRef::Table { name, alias }] => Some(target(db, cx, txn, name, alias)?),
        [TableRef::Derived { .. }] => return Err(pending("las tablas derivadas")),
        _ => return Err(pending("JOIN")),
    };
    let scope = t.as_ref().map(|t| &t.scope);
    let f = filter(cx, wh, scope)?;
    let mut ev = cx.eval(false);

    // Lista de selección.
    let mut out: Vec<(String, Typed)> = Vec::new();
    let all = |out: &mut Vec<(String, Typed)>, s: &Scope| -> Run<()> {
        for (name, _) in &s.cols {
            let e = PlainExpr::Col(name.clone());
            out.push((name.clone(), bind_plain(&e, Some(s))?));
        }
        Ok(())
    };
    let mut aliases: Vec<Option<&str>> = Vec::new();
    for item in items {
        match item {
            SelectItem::Star => {
                let Some(s) = scope else {
                    return Err(fail(1096, "no hay tablas: * no nombra ninguna columna"));
                };
                all(&mut out, s)?;
            }
            SelectItem::TableStar(n) => match scope {
                Some(s) if s.matches(n.schema.as_deref(), &n.name) => all(&mut out, s)?,
                // `ER_BAD_TABLE_ERROR`.
                _ => return Err(fail(1051, format!("tabla desconocida '{}'", n.name))),
            },
            SelectItem::Expr { expr, alias } => {
                let name = match (alias, expr) {
                    (Some(a), _) => a.clone(),
                    (None, Expr::Col(c)) => c.clone(),
                    (None, Expr::Ext(Ext::Column { column, .. })) => column.clone(),
                    (None, e) => e.to_string(),
                };
                out.push((name, typed(cx, expr, scope)?));
                aliases.resize(out.len() - 1, None);
                aliases.push(alias.as_deref());
            }
        }
    }
    aliases.resize(out.len(), None);

    // Claves de orden.
    let mut keys = Vec::new();
    for OrderItem { expr, desc } in &q.order_by {
        let key = match expr {
            Expr::Lit(Lit::Int(n)) => match usize::try_from(*n) {
                Ok(i) if (1..=out.len()).contains(&i) => Key::Out(i - 1),
                _ => {
                    return Err(fail(1054, format!("columna desconocida '{n}' en ORDER BY")));
                }
            },
            // Un alias de la lista de selección gana a una columna de la tabla.
            Expr::Col(c) => match aliases
                .iter()
                .position(|a| a.is_some_and(|a| a.eq_ignore_ascii_case(c)))
            {
                Some(i) => Key::Out(i),
                None => Key::Expr(typed(cx, expr, scope)?),
            },
            e => Key::Expr(typed(cx, e, scope)?),
        };
        keys.push((key, *desc));
    }
    let key_types: Vec<(Ty, bool)> = keys
        .iter()
        .map(|(k, desc)| match k {
            Key::Out(i) => (out[*i].1.ty(), *desc),
            Key::Expr(t) => (t.ty(), *desc),
        })
        .collect();

    // Filas de origen.
    let mut source: Vec<Vec<Value>> = match &t {
        None => {
            if passes(&f, &[], &mut ev)? {
                vec![Vec::new()]
            } else {
                Vec::new()
            }
        }
        Some(t) => {
            let rows = read(db, txn, t, &f, &mut ev)?;
            match q.lock {
                None => rows.into_iter().map(|(_, r)| r).collect(),
                Some(l) => {
                    if l.wait != LockWait::Wait {
                        return Err(pending("NOWAIT y SKIP LOCKED"));
                    }
                    // Lectura bloqueante: lo último confirmado de cada fila, que tiene
                    // que seguir cumpliendo el `WHERE`. `FOR SHARE` bloquea igual que
                    // `FOR UPDATE`: más fuerte, nunca menos.
                    let mut locked = Vec::new();
                    for (pk, _) in rows {
                        if let Some(row) = db.get_for_update(txn, &t.d, &pk)?
                            && passes(&f, &row, &mut ev)?
                        {
                            locked.push(row);
                        }
                    }
                    locked
                }
            }
        }
    };

    let mut rows: Vec<(Vec<Value>, Vec<Value>)> = Vec::with_capacity(source.len());
    for row in source.drain(..) {
        let mut vals = Vec::with_capacity(out.len());
        for (_, t) in &out {
            vals.push(t.eval(&row, &mut ev)?);
        }
        let mut ks = Vec::with_capacity(keys.len());
        for (k, _) in &keys {
            ks.push(match k {
                Key::Out(i) => vals[*i].clone(),
                Key::Expr(t) => t.eval(&row, &mut ev)?,
            });
        }
        rows.push((ks, vals));
    }
    sort(&mut rows, &key_types);
    let (skip, take) = match &q.limit {
        None => (0, usize::MAX),
        Some(l) => (
            l.offset.as_ref().map_or(Ok(0), |o| count(cx, o))?,
            count(cx, &l.count)?,
        ),
    };
    cx.absorb(&ev);
    let columns = out
        .into_iter()
        .map(|(name, t)| ResultColumn { name, ty: t.ty() })
        .collect();
    let rows = rows
        .into_iter()
        .skip(skip)
        .take(take)
        .map(|(_, v)| v)
        .collect();
    Ok((columns, rows))
}

pub(crate) fn select<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    q: &Query,
) -> Run<Outcome> {
    let (columns, rows) = query(db, cx, txn, q)?;
    Ok(Outcome::Rows { columns, rows })
}

/// Convierte `v` al tipo de la columna `c` para guardarlo. Un texto que no es un
/// número, en una columna numérica, es 1366 (`ER_TRUNCATED_WRONG_VALUE_FOR_FIELD`), como
/// en MySQL; en una expresión sería 1292.
fn store(v: Value, from: Ty, c: &Column, ev: &mut Ctx) -> Run<Value> {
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
fn default_of(cx: &Cx<'_>, c: &Column, ev: &mut Ctx) -> Run<Value> {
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
    let t = target(db, cx, txn, &i.table, &None)?;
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
    let rows = read(db, txn, t, f, ev)?;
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

pub(crate) fn update<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    u: &Update,
) -> Run<Outcome> {
    let t = target(db, cx, txn, &u.table, &u.alias)?;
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
    let t = target(db, cx, txn, &del.table, &del.alias)?;
    let f = filter(cx, &del.filter, Some(&t.scope))?;
    let mut ev = cx.eval(true);
    let pks = victims(db, cx, txn, &t, &f, (&del.order_by, &del.limit), &mut ev)?;
    let mut affected = 0;
    for pk in pks {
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
