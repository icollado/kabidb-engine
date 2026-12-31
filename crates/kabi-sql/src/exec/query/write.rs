//! `UPDATE` y `DELETE` por el planificador de consultas: los de varias tablas, y los de
//! una tabla que llevan subconsultas. Ver "Diseño del hito 20".
//!
//! La sentencia se planifica como la consulta de su `FROM` con su `WHERE`. Cada lectura
//! de una tabla de verdad da además la clave primaria de su fila, y las de las tablas
//! que se escriben leen como un `SELECT ... FOR UPDATE`: bloquean cada fila y entregan
//! su última versión, sobre la que se vuelven a evaluar sus condiciones. Así el
//! `WHERE` y el `SET` se calculan sobre lo que de verdad se va a cambiar.
//!
//! **Primero se lee todo y después se escribe.** Con todas las filas y todos los
//! valores nuevos ya calculados, se escribe cada fila una vez, aunque el `JOIN` la
//! haya dado varias (vale la primera). Por eso una subconsulta puede leer la tabla que
//! se escribe: ve lo de antes de la sentencia.

use super::super::dml::{default_of, store};
use super::*;
use crate::ast::{Assigned, JoinSet, ObjectName};
use std::collections::BTreeSet;

/// Lectura de una tabla de verdad en el `FROM` de la sentencia: de ella se puede
/// escribir.
pub(super) struct Writable {
    pub d: Arc<TableDef>,
    pub schema: String,
    /// Tabla o alias.
    pub label: String,
    /// Identidad de cada columna visible.
    pub ids: Vec<u32>,
    /// Identidad de la columna que lleva la clave primaria de la fila.
    pub pk: u32,
}

/// Valores nuevos de una fila: columna visible y valor.
type Sets = Vec<(usize, Value)>;

/// Lo que la sentencia lee.
pub(crate) struct Read<'a> {
    pub from: &'a [TableRef],
    pub filter: &'a Option<Expr>,
    /// Orden y límite: solo con una tabla.
    pub order_by: &'a [OrderItem],
    pub limit: &'a Option<Expr>,
}

/// Lo que hace con ello.
pub(crate) enum Change<'a> {
    Update(&'a [JoinSet]),
    /// Tablas de las que borra; `None`, la única del `FROM`.
    Delete(Option<&'a [ObjectName]>),
}

/// `ER_NON_UPDATABLE_TABLE`.
fn fixed(what: &str) -> super::super::Failure {
    fail(
        1288,
        format!(
            "{what} no es una tabla: no se puede escribir en una tabla derivada, en una expresión de un WITH ni en information_schema"
        ),
    )
}

impl<D: Disk> Q<'_, '_, D> {
    fn write(&mut self, r: &Read<'_>, change: &Change<'_>) -> Run<u64> {
        let sel = Select {
            distinct: false,
            items: vec![SelectItem::Expr {
                expr: Expr::Lit(Lit::Int(1)),
                alias: None,
            }],
            from: r.from.to_vec(),
            filter: r.filter.clone(),
            group_by: Vec::new(),
            having: None,
            windows: Vec::new(),
        };
        self.writable = Some(Vec::new());
        let planned = self.plan_select(&sel, r.order_by, None);
        let tables = self.writable.take().unwrap_or_default();
        let (mut plan, _) = planned?;
        if plan.agg.is_some() || !plan.windows.is_empty() {
            return Err(fail(1111, "un agregado no puede ir aquí"));
        }
        let own = plan.from.fields.clone();
        let at = |id: u32| {
            own.iter()
                .position(|f| f.id == id)
                .expect("toda lectura está en el FROM")
        };
        // Columna de la fila que lleva la clave primaria de cada tabla.
        let pk_at: Vec<usize> = tables.iter().map(|t| at(t.pk)).collect();

        // Qué se escribe.
        struct Assign {
            /// Tabla, columna visible y posición en la fila.
            table: usize,
            column: usize,
            at: usize,
            /// `None` es `DEFAULT`.
            value: Option<Compiled>,
        }
        let mut assigns: Vec<Assign> = Vec::new();
        let mut targets: Vec<usize> = Vec::new();
        let need = match change {
            Change::Update(sets) => {
                for s in *sets {
                    let name =
                        self.resolve(&own, s.schema.as_deref(), s.table.as_deref(), &s.column)?;
                    let Some((b'o', i)) = parse_syn(&name) else {
                        unreachable!("no hay consulta de fuera")
                    };
                    let id = own[i].id;
                    let found = tables
                        .iter()
                        .enumerate()
                        .find_map(|(t, w)| w.ids.iter().position(|x| *x == id).map(|c| (t, c)));
                    let Some((table, column)) = found else {
                        return Err(fixed(&format!("la tabla de '{}'", s.column)));
                    };
                    let value = match &s.value {
                        Assigned::Default => None,
                        Assigned::Expr(e) => {
                            let p = self.lower(e, &own, None)?;
                            Some(self.finish(p, &own, 0)?)
                        }
                    };
                    if !targets.contains(&table) {
                        targets.push(table);
                    }
                    assigns.push(Assign {
                        table,
                        column,
                        at: i,
                        value,
                    });
                }
                privs::UPDATE
            }
            Change::Delete(None) => {
                let [_] = tables.as_slice() else {
                    return Err(fixed("lo que se borra"));
                };
                targets.push(0);
                privs::DELETE
            }
            Change::Delete(Some(names)) => {
                for n in *names {
                    let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
                    let hit = tables.iter().position(|w| {
                        same(&w.label, &n.name)
                            && n.schema.as_deref().is_none_or(|s| same(&w.schema, s))
                    });
                    let Some(t) = hit else {
                        // Está en el FROM, pero no es una tabla.
                        let other = own
                            .iter()
                            .any(|f| f.table.as_deref().is_some_and(|l| same(l, &n.name)));
                        if other && n.schema.is_none() {
                            return Err(fixed(&format!("'{}'", n.name)));
                        }
                        // `ER_UNKNOWN_TABLE`.
                        return Err(fail(
                            1109,
                            format!(
                                "'{}' no está en el FROM del DELETE: se nombra por su alias, si lo tiene",
                                n.name
                            ),
                        ));
                    };
                    if targets.contains(&t) {
                        // `ER_NONUNIQ_TABLE`.
                        return Err(fail(1066, format!("la tabla '{}' está dos veces", n.name)));
                    }
                    targets.push(t);
                }
                privs::DELETE
            }
        };
        for t in &targets {
            let w = &tables[*t];
            super::super::auth::need_table(self.db, self.cx, self.txn, &w.schema, &w.d.name, need)?;
        }
        // Las tablas que se escriben se leen bloqueando. `sql_safe_updates`: cada una
        // por una clave, o con `LIMIT`.
        let locked: Vec<u32> = targets.iter().map(|t| tables[*t].pk).collect();
        let safe = r.limit.is_none() && super::super::vars::on(self.cx.s, "sql_safe_updates");
        let mut whole = false;
        visit_scans(&mut plan.from, &mut |s| {
            if s.own_ids.iter().any(|id| locked.contains(id)) {
                s.lock = true;
                whole |= !s.by_key;
            }
        });
        if safe && whole {
            // `ER_UPDATE_WITHOUT_KEY_IN_SAFE_MODE`.
            return Err(fail(
                1175,
                "sql_safe_updates: un UPDATE o DELETE necesita una condición sobre una clave de cada tabla que escribe, o un LIMIT",
            ));
        }
        // La fila entera, no la lista de selección.
        plan.items = (0..own.len())
            .map(|i| {
                let p = Pending {
                    plain: col('o', i),
                    subs: Vec::new(),
                };
                self.finish(p, &own, 0)
            })
            .collect::<Run<_>>()?;
        let mut rows = run_select(self, &plan, &[])?;
        if let Some(l) = r.limit {
            rows.truncate(count(self.cx, l)?);
        }

        // Lo que hay que escribir en cada fila, ya calculado: nada se ha escrito aún.
        let defaults: Vec<Option<Run<Value>>> = assigns
            .iter()
            .map(|a| match a.value {
                Some(_) => None,
                None => {
                    let c = tables[a.table]
                        .d
                        .visible()
                        .nth(a.column)
                        .expect("columna")
                        .1;
                    Some(default_of(self.cx, c, &mut self.ev))
                }
            })
            .collect();
        let mut seen: BTreeSet<(usize, Vec<u8>)> = BTreeSet::new();
        let mut todo: Vec<(usize, Vec<u8>, Sets)> = Vec::new();
        for row in &rows {
            self.cx.tick(self.db, 1)?;
            // Clave de la fila de cada tabla; sin ella, es el lado que un JOIN externo
            // rellenó con NULL: no hay fila que escribir.
            let key = |t: usize| match &row[pk_at[t]] {
                Value::Bytes(pk) => Some(pk.clone()),
                _ => None,
            };
            // Cada asignación ve las anteriores, como en un UPDATE de una tabla.
            let mut now = row.clone();
            let mut sets: Vec<Sets> = vec![Vec::new(); tables.len()];
            for (a, default) in assigns.iter().zip(&defaults) {
                let Some(pk) = key(a.table) else { continue };
                if seen.contains(&(a.table, pk)) {
                    continue;
                }
                let v = match (&a.value, default) {
                    (Some(c), _) => {
                        let v = c.eval(self, &now, &[])?;
                        let column = tables[a.table]
                            .d
                            .visible()
                            .nth(a.column)
                            .expect("columna")
                            .1;
                        store(v, c.typed.ty(), column, &mut self.ev)?
                    }
                    (None, Some(d)) => d.clone()?,
                    (None, None) => unreachable!("un DEFAULT tiene su valor calculado"),
                };
                now[a.at] = v.clone();
                sets[a.table].push((a.column, v));
            }
            for t in &targets {
                if let Some(pk) = key(*t)
                    && seen.insert((*t, pk.clone()))
                {
                    todo.push((*t, pk, std::mem::take(&mut sets[*t])));
                }
            }
        }

        let mut affected = 0;
        for (t, pk, sets) in todo {
            self.cx.tick(self.db, 1)?;
            let d = &tables[t].d;
            // La fila ya está bloqueada; otra tabla de la sentencia (la misma, con otro
            // alias) o una cascada pueden haberla cambiado o borrado.
            let Some(old) = self.db.get_for_update(self.txn, d, &pk)? else {
                continue;
            };
            if matches!(change, Change::Delete(_)) {
                if self.db.delete(self.txn, d, &pk)? {
                    affected += 1;
                }
                continue;
            }
            let mut new = old.clone();
            for (c, v) in sets {
                new[c] = v;
            }
            if new == old {
                continue;
            }
            // Un valor mayor en la columna AUTO_INCREMENT adelanta el contador.
            let auto = d
                .auto_column()
                .and_then(|a| d.visible().position(|(p, _)| p == a));
            if let Some(p) = auto {
                match new[p] {
                    Value::Int(n) if n > 0 => self.db.auto_observe(d, n as u64)?,
                    Value::UInt(n) => self.db.auto_observe(d, n)?,
                    _ => {}
                }
            }
            self.db.update(self.txn, d, &pk, &new)?;
            affected += 1;
        }
        Ok(affected)
    }
}

/// Ejecuta un `UPDATE` o un `DELETE` por el planificador y da las filas que cambió.
pub(crate) fn write<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    read: &Read<'_>,
    change: &Change<'_>,
) -> Run<u64> {
    let (affected, ev) = {
        let mut q = Q::new(db, &*cx, txn, true);
        (q.write(read, change)?, q.ev)
    };
    cx.absorb(&ev);
    Ok(affected)
}
