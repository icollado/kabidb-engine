//! Orden de los joins. Un grupo de tablas unidas por comas o por `JOIN` interno se
//! puede unir en cualquier orden: aquí se elige el más barato y se construye el plan.
//! Ver "Diseño del hito 6d".
//!
//! Las condiciones `ON` de un join interno y las del `WHERE` son equivalentes, así que
//! entran todas en el grupo y cada una se evalúa al leer la última tabla que usa: las
//! demás ya están en su entorno, y sus valores sirven de clave de un índice o de una
//! tabla hash.

use super::*;

/// Tablas con las que se prueban todos los órdenes; con más, se elige paso a paso.
const DP_MAX: usize = 8;

/// Filas que se leen de una tabla sin estadísticas para saber si es pequeña.
const SAMPLE: usize = 64;

/// `true` si `t` es una tabla o solo tiene `JOIN` internos.
pub(super) fn flat(t: &TableRef) -> bool {
    match t {
        TableRef::Table { .. } | TableRef::Derived { .. } => true,
        TableRef::Join {
            left, right, kind, ..
        } => *kind == JoinKind::Inner && flat(left) && flat(right),
    }
}

/// Grupo de tablas, aún sin ordenar.
pub(super) struct Group {
    /// Cada tabla, como una lectura sin condiciones.
    units: Vec<Plan>,
    /// Primera columna de cada tabla en `fields`.
    starts: Vec<usize>,
    /// Columnas del grupo, en el orden escrito.
    pub fields: Vec<Field>,
    /// Condiciones, sobre `fields` y el entorno del grupo.
    conds: Vec<PlainExpr>,
    /// Condiciones con subconsultas: filtran el resultado del grupo.
    late: Vec<Pending>,
}

/// Orden parcial: su coste, las filas que da y las tablas que lleva.
#[derive(Clone)]
struct Best {
    cost: f64,
    rows: f64,
    order: Vec<usize>,
}

impl Group {
    /// Se queda una condición del `WHERE` si puede bajar a una tabla; si no, la devuelve.
    pub fn take(&mut self, p: Pending) -> Option<Pending> {
        if !p.subs.is_empty() || !uses_own(&p.plain) {
            return Some(p);
        }
        self.conds.push(p.plain);
        None
    }

    /// Tabla de la columna `pos` del grupo.
    fn unit_of(&self, pos: usize) -> usize {
        self.starts.partition_point(|s| *s <= pos) - 1
    }

    /// Tablas del grupo que usa una expresión, un bit por tabla.
    fn units_of(&self, e: &PlainExpr) -> u64 {
        let mut used = 0;
        e.walk(&mut |n| {
            if let PlainExpr::Col(c) = n
                && let Some((b'o', i)) = parse_syn(c)
            {
                used |= 1 << self.unit_of(i);
            }
        });
        used
    }

    /// Condiciones del grupo, una por conjunción, con las tablas que usa cada una.
    fn parts(&self) -> Vec<(&PlainExpr, u64)> {
        let mut parts = Vec::new();
        for c in &self.conds {
            access::conjuncts(c, &mut parts);
        }
        parts.into_iter().map(|c| (c, self.units_of(c))).collect()
    }
}

impl<D: Disk> Q<'_, '_, D> {
    pub(super) fn group_open(&mut self, refs: &[TableRef]) -> Run<Group> {
        let mut g = Group {
            units: Vec::new(),
            starts: Vec::new(),
            fields: Vec::new(),
            conds: Vec::new(),
            late: Vec::new(),
        };
        for t in refs {
            self.group_add(&mut g, t)?;
        }
        Ok(g)
    }

    fn group_add(&mut self, g: &mut Group, t: &TableRef) -> Run<()> {
        let TableRef::Join {
            left, right, on, ..
        } = t
        else {
            let p = self.plan_ref(t)?;
            g.starts.push(g.fields.len());
            g.fields.extend(p.fields.iter().cloned());
            g.units.push(p);
            return Ok(());
        };
        let start = g.fields.len();
        self.group_add(g, left)?;
        let mid = g.fields.len();
        self.group_add(g, right)?;
        match on {
            JoinOn::None => {}
            JoinOn::On(e) => {
                // Se resuelve sobre los dos lados, para ver las ambigüedades.
                let mut parts = Vec::new();
                conjuncts(e, &mut parts);
                for c in parts {
                    let p = self.lower(c, &g.fields[start..], None)?;
                    let p = rename(p, &|k, i| match k {
                        b'o' => Some(col('o', start + i)),
                        _ => None,
                    });
                    if p.subs.is_empty() {
                        g.conds.push(p.plain);
                    } else {
                        g.late.push(p);
                    }
                }
            }
            JoinOn::Using(cols) => {
                for c in cols {
                    let find = |fields: &[Field]| {
                        fields
                            .iter()
                            .position(|f| {
                                !f.hidden
                                    && f.name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(c))
                            })
                            .ok_or_else(|| {
                                fail(1054, format!("columna desconocida '{c}' en USING"))
                            })
                    };
                    let li = start + find(&g.fields[start..mid])?;
                    let ri = mid + find(&g.fields[mid..])?;
                    g.conds.push(PlainExpr::Binary(
                        BinOp::Eq,
                        Box::new(col('o', li)),
                        Box::new(col('o', ri)),
                    ));
                    g.fields[ri].hidden = true;
                }
            }
        }
        Ok(())
    }

    /// Muestreo dinámico (el de Oracle): de una tabla sin estadísticas que entra en un
    /// join se leen las primeras filas. Si están todas, la tabla es pequeña: se conocen
    /// sus estadísticas exactas y ya no hay que volver a leerla.
    fn sample(&mut self, p: &mut Plan) -> Run<()> {
        let Node::Scan(s) = &mut p.node else {
            return Ok(());
        };
        let Src::Table { d, stats } = &mut s.src else {
            return Ok(());
        };
        if stats.is_some() {
            return Ok(());
        }
        let rows = self.db.scan(self.txn, d, &[], &[], SAMPLE + 1)?;
        let whole = rows.len() <= SAMPLE;
        self.cx.read(rows.len(), !whole);
        s.reads.set(s.reads.get() + rows.len() as u64);
        if whole {
            *stats = Some(TableStats::compute(d, &rows)?);
            *s.rows.borrow_mut() = Some(Rc::new(rows));
        }
        Ok(())
    }

    /// Orden en que unir las tablas del grupo: el de menor coste estimado. A igual
    /// coste, el escrito. Dice también, de cada tabla, si alguna condición del grupo
    /// sirve para buscarla por una clave: no depende del orden que se elija.
    fn join_order(&self, g: &Group) -> (Vec<usize>, Vec<bool>) {
        let n = g.units.len();
        let types: Vec<ColumnType> = g.fields.iter().map(|f| f.ty).collect();
        let env = self.env_types();
        let names = Names {
            own: &types,
            ngroups: 0,
            env: &env,
            subs: &[],
        };
        let col_of = |name: &str| match parse_syn(name)? {
            (b'o', i) => Some((i, *types.get(i)?)),
            _ => None,
        };
        let ty_of = |e: &PlainExpr| kabi_expr::bind(e, &names).ok().map(|t| t.ty());
        // De cada condición: las tablas que usa, sus predicados (con la tabla de su
        // columna) y la parte de las filas que deja si no da ninguno.
        struct Cond {
            units: u64,
            sargs: Vec<(access::Sarg, usize)>,
            sel: f64,
        }
        let mut conds = Vec::new();
        for (c, units) in g.parts() {
            let mut sargs = Vec::new();
            access::sargs(c, &col_of, &ty_of, &mut sargs);
            let sargs = sargs
                .into_iter()
                .filter_map(|s| {
                    let u = g.unit_of(s.col);
                    // La clave no puede depender de la tabla que se busca.
                    (g.units_of(&s.key) & (1 << u) == 0).then_some((s, u))
                })
                .collect();
            conds.push(Cond {
                units,
                sargs,
                sel: access::default_sel(c),
            });
        }
        let cols: Vec<Vec<ColumnType>> = g.units.iter().map(|p| scan_of(p).types()).collect();
        let keyable: Vec<bool> = (0..n)
            .map(|u| {
                let mut sargs = Vec::new();
                for (s, su) in conds.iter().flat_map(|c: &Cond| &c.sargs) {
                    if *su == u {
                        let mut s = s.clone();
                        s.col -= g.starts[u];
                        sargs.push(s);
                    }
                }
                access::keyed(&scan_of(&g.units[u]).source(&cols[u]), &sargs)
            })
            .collect();
        // Acceso a la tabla `u` con las de `placed` ya en su entorno.
        let step = |u: usize, placed: u64, loops: f64| -> Choice {
            let bit = 1u64 << u;
            let mut sargs = Vec::new();
            let mut other = 1.0;
            for c in &conds {
                // Se evalúa al leer `u`: la usa, y las demás que usa ya están.
                if c.units & bit == 0 || c.units & !(placed | bit) != 0 {
                    continue;
                }
                let before = sargs.len();
                for (s, su) in &c.sargs {
                    if *su == u {
                        let mut s = s.clone();
                        s.col -= g.starts[u];
                        sargs.push(s);
                    }
                }
                if sargs.len() == before {
                    other *= c.sel;
                }
            }
            access::choose(&scan_of(&g.units[u]).source(&cols[u]), &sargs, other, loops)
        };
        let extend = |b: &Best, u: usize, placed: u64| -> Best {
            let c = step(u, placed, b.rows);
            let rows = b.rows * c.out;
            let mut order = b.order.clone();
            order.push(u);
            Best {
                cost: b.cost + c.total(b.rows) + rows * access::CPU,
                rows,
                order,
            }
        };
        let better =
            |a: &Best, b: &Option<Best>| b.as_ref().is_none_or(|b| a.cost < b.cost * (1.0 - 1e-9));
        let start = Best {
            cost: 0.0,
            rows: 1.0,
            order: Vec::new(),
        };
        if n <= DP_MAX {
            // El mejor orden de cada subconjunto sale de los de sus subconjuntos.
            let mut best: Vec<Option<Best>> = vec![None; 1 << n];
            best[0] = Some(start);
            for mask in 1..(1u64 << n) {
                // De la última a la primera: a igual coste queda el orden escrito.
                for u in (0..n).rev() {
                    let bit = 1u64 << u;
                    if mask & bit == 0 {
                        continue;
                    }
                    let prev = best[(mask ^ bit) as usize].as_ref().expect("subconjunto");
                    let cand = extend(prev, u, mask ^ bit);
                    if better(&cand, &best[mask as usize]) {
                        best[mask as usize] = Some(cand);
                    }
                }
            }
            return (best.pop().flatten().expect("orden").order, keyable);
        }
        // Demasiadas tablas: en cada paso, la que menos cuesta añadir.
        let mut cur = start;
        let mut placed = 0u64;
        while cur.order.len() < n {
            let mut pick = None;
            for u in 0..n {
                if placed & (1 << u) == 0 {
                    let cand = extend(&cur, u, placed);
                    if better(&cand, &pick) {
                        pick = Some(cand);
                    }
                }
            }
            cur = pick.expect("queda alguna");
            placed |= 1 << cur.order[cur.order.len() - 1];
        }
        (cur.order, keyable)
    }

    /// Elige el orden del grupo y construye su plan. Sus columnas quedan en el orden
    /// escrito.
    pub(super) fn group_close(&mut self, mut g: Group) -> Run<Plan> {
        if g.units.len() > 1 {
            for p in &mut g.units {
                self.sample(p)?;
            }
        }
        let (order, keyable) = self.join_order(&g);
        let mut units: Vec<Option<Plan>> =
            std::mem::take(&mut g.units).into_iter().map(Some).collect();
        let mut conds: Vec<Option<(PlainExpr, u64)>> = g
            .parts()
            .into_iter()
            .map(|(c, used)| Some((c.clone(), used)))
            .collect();
        let mut placed = 0u64;
        let mut acc: Option<Plan> = None;
        for u in order {
            let mut p = units[u].take().expect("cada tabla, una vez");
            let bit = 1u64 << u;
            let left: Vec<Field> = acc.as_ref().map_or_else(Vec::new, |a| a.fields.clone());
            let Node::Scan(s) = &mut p.node else {
                unreachable!("las tablas de un grupo son lecturas")
            };
            s.keyable = keyable[u];
            // Su entorno: las tablas ya puestas y, detrás, el del grupo.
            s.env_ids.splice(0..0, left.iter().map(|f| f.id));
            s.env_types.splice(0..0, left.iter().map(|f| f.ty));
            s.env_names.splice(0..0, left.iter().map(Field::display));
            for slot in &mut conds {
                if slot
                    .as_ref()
                    .is_none_or(|(_, used)| used & !(placed | bit) != 0)
                {
                    continue;
                }
                let (c, _) = slot.take().expect("condición");
                let c = c.rewrite(&mut |n| {
                    let PlainExpr::Col(name) = n else {
                        return None;
                    };
                    match parse_syn(name)? {
                        (b'o', i) if g.unit_of(i) == u => Some(col('o', i - g.starts[u])),
                        (b'o', i) => {
                            let id = g.fields[i].id;
                            let at = left.iter().position(|f| f.id == id);
                            Some(col('e', at.expect("su tabla ya está puesta")))
                        }
                        (b'e', i) => Some(col('e', left.len() + i)),
                        _ => None,
                    }
                });
                s.push(c)?;
            }
            placed |= bit;
            acc = Some(match acc {
                None => p,
                Some(a) => {
                    let mut fields = a.fields.clone();
                    fields.extend(p.fields.iter().cloned());
                    Plan::new(
                        Node::Apply {
                            left: Box::new(a),
                            right: Box::new(p),
                            outer: false,
                        },
                        fields,
                    )
                }
            });
        }
        let acc = acc.expect("un grupo tiene alguna tabla");
        let map: Vec<usize> = g
            .fields
            .iter()
            .map(|f| {
                let at = acc.fields.iter().position(|x| x.id == f.id);
                at.expect("columna del grupo")
            })
            .collect();
        let mut plan = if map.iter().enumerate().all(|(i, m)| i == *m) {
            let mut acc = acc;
            acc.fields.clone_from(&g.fields);
            acc
        } else {
            Plan::new(
                Node::Project {
                    input: Box::new(acc),
                    map,
                },
                g.fields.clone(),
            )
        };
        for p in g.late {
            let cond = self.finish(p, &g.fields, 0)?;
            plan = Plan::new(
                Node::Filter {
                    input: Box::new(plan),
                    cond,
                },
                g.fields.clone(),
            );
        }
        Ok(plan)
    }
}

fn scan_of(p: &Plan) -> &Scan {
    match &p.node {
        Node::Scan(s) => s,
        _ => unreachable!("las tablas de un grupo son lecturas"),
    }
}
