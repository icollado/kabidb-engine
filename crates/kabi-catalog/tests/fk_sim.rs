//! Simulación determinista de las claves foráneas con sesiones concurrentes y caídas.
//!
//! Un esquema fijo y pequeño, para que las filas choquen a menudo:
//!
//! - `p (id, code UNIQUE, v)`, la madre;
//! - `c (id, pid, pcode, w)`, hija de `p` por su clave primaria (`c_ibfk_1`) y por su
//!   índice único (`c_ibfk_2`);
//! - `g (id, cid)`, hija de `c` (`g_ibfk_1`), para las cascadas de varios niveles;
//! - `e (id, boss)`, que se apunta a sí misma (`e_ibfk_1`), con ciclos.
//!
//! Cada semilla elige las acciones `ON DELETE` y `ON UPDATE` de cada clave y los
//! `DEFAULT` de las columnas. Varias sesiones intercalan inserciones, cambios (de la
//! clave o no) y borrados, dejan de imponer y vuelven a imponer las claves (validando o
//! no), y las validan en línea. Una operación que debe esperar se repite más tarde o la
//! sesión se rinde; un interbloqueo aborta la sesión. Hay checkpoints, `fsync` fallidos
//! y caídas. Se comprueba que:
//!
//! - cada sentencia da el resultado o el error que predice un modelo con la misma
//!   semántica sobre lo último confirmado más lo propio (lo que ve un motor con
//!   bloqueos cuando no espera), y un error deshace la sentencia entera, cascadas
//!   incluidas;
//! - la validación en línea usa la instantánea, o lo último confirmado si la clave la
//!   impuso la misma transacción, y da `TableDefChanged` si la instantánea no ve quién la
//!   impuso;
//! - [`Database::verify`] no encuentra ninguna fila hija sin madre bajo una clave fiable,
//!   y cuenta las fiables y las no fiables que predice el modelo;
//! - tras una caída, las filas y el estado de las claves son los confirmados.
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una sola.

use kabi_catalog::{
    ColumnSpec, Database, DbError, FkAction, ForeignKeySpec, IndexSpec, TableSpec, Validate,
};
use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BufferConfig, Store};
use kabi_txn::{TxnError, TxnId};
use kabi_types::{ColumnType, Value};
use std::collections::BTreeMap;

const STEPS: usize = 1500;
const SECTOR: usize = 64;
const SCHEMA: &str = "s";
const NAMES: [&str; 4] = ["p", "c", "g", "e"];
const WIDTH: [usize; 4] = [3, 4, 2, 2];
const INT: ColumnType = ColumnType::Int { unsigned: false };
const MAX_DEPTH: usize = kabi_catalog::MAX_FK_DEPTH;

/// Una clave foránea del esquema fijo.
struct FkDef {
    child: usize,
    col: usize,
    parent: usize,
    pcol: usize,
    name: &'static str,
}

/// En el orden de los registros inversos del motor: por tabla hija (en orden de
/// creación) y nombre.
const FKS: [FkDef; 4] = [
    FkDef {
        child: 1,
        col: 1,
        parent: 0,
        pcol: 0,
        name: "c_ibfk_1",
    },
    FkDef {
        child: 1,
        col: 2,
        parent: 0,
        pcol: 1,
        name: "c_ibfk_2",
    },
    FkDef {
        child: 2,
        col: 1,
        parent: 1,
        pcol: 0,
        name: "g_ibfk_1",
    },
    FkDef {
        child: 3,
        col: 1,
        parent: 3,
        pcol: 0,
        name: "e_ibfk_1",
    },
];

type Row = Vec<Option<i64>>;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Created {
    /// Impuesta por una transacción confirmada, con su número de commit.
    Committed(u64),
    /// Impuesta por la transacción de la sesión, aún sin confirmar.
    Own,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Fk {
    enforced: bool,
    trusted: bool,
    created: Created,
}

#[derive(Clone, Debug, PartialEq)]
struct State {
    rows: [BTreeMap<i64, Row>; 4],
    fks: [Fk; 4],
}

impl Default for State {
    fn default() -> Self {
        let fk = Fk {
            enforced: true,
            trusted: true,
            created: Created::Committed(0),
        };
        Self {
            rows: Default::default(),
            fks: [fk; 4],
        }
    }
}

type Summary = (Vec<Vec<Row>>, Vec<(bool, bool)>);

impl State {
    fn summary(&self) -> Summary {
        (
            self.rows
                .iter()
                .map(|t| t.values().cloned().collect())
                .collect(),
            self.fks.iter().map(|f| (f.enforced, f.trusted)).collect(),
        )
    }
}

/// Configuración de la semilla: acciones y `DEFAULT`.
#[derive(Clone)]
struct Config {
    actions: [(FkAction, FkAction); 4],
    defaults: [Row; 4],
}

/// Contadores del modelo durante una sentencia.
#[derive(Default)]
struct Effects {
    cascade_deletes: u64,
    cascade_updates: u64,
    set_nulls: u64,
    set_defaults: u64,
}

/// Semántica de referencia de las claves foráneas sobre mapas, en el mismo orden que
/// el motor (lo que fija qué error sale cuando hay varios).
struct Model<'a> {
    st: &'a mut State,
    cfg: &'a Config,
    fx: Effects,
}

impl Model<'_> {
    fn exists(&self, t: usize, col: usize, v: i64) -> bool {
        self.st.rows[t].values().any(|r| r[col] == Some(v))
    }

    fn check_parents(&self, t: usize, new: &Row, old: Option<&Row>) -> Result<(), String> {
        for (f, fd) in FKS.iter().enumerate() {
            if fd.child != t || !self.st.fks[f].enforced {
                continue;
            }
            let Some(v) = new[fd.col] else {
                continue;
            };
            if old.is_some_and(|o| o[fd.col] == Some(v)) {
                continue;
            }
            // Una fila que se apunta a sí misma es su propia madre.
            if fd.parent == t && new[fd.pcol] == Some(v) {
                continue;
            }
            if !self.exists(fd.parent, fd.pcol, v) {
                return Err(format!("NoRef({})", fd.name));
            }
        }
        Ok(())
    }

    fn insert(&mut self, t: usize, row: Row) -> Result<(), String> {
        let id = row[0].expect("id");
        if self.st.rows[t].contains_key(&id) {
            return Err("Dup(PRIMARY)".into());
        }
        if t == 0 && row[1].is_some() && self.exists(0, 1, row[1].expect("code")) {
            return Err("Dup(u_code)".into());
        }
        self.check_parents(t, &row, None)?;
        self.st.rows[t].insert(id, row);
        Ok(())
    }

    fn update(&mut self, t: usize, id: i64, new: Row, depth: usize) -> Result<bool, String> {
        if depth > MAX_DEPTH {
            return Err("FkDepth".into());
        }
        let Some(old) = self.st.rows[t].get(&id).cloned() else {
            return Ok(false);
        };
        let new_id = new[0].expect("id");
        if new_id != id && self.st.rows[t].contains_key(&new_id) {
            return Err("Dup(PRIMARY)".into());
        }
        if t == 0
            && new[1].is_some()
            && self.st.rows[0]
                .iter()
                .any(|(k, r)| *k != id && *k != new_id && r[1] == new[1])
        {
            return Err("Dup(u_code)".into());
        }
        self.check_parents(t, &new, Some(&old))?;
        self.st.rows[t].remove(&id);
        self.st.rows[t].insert(new_id, new.clone());
        self.act(t, &old, Some(&new), depth)?;
        Ok(true)
    }

    fn delete(&mut self, t: usize, id: i64, depth: usize) -> Result<bool, String> {
        if depth > MAX_DEPTH {
            return Err("FkDepth".into());
        }
        let Some(old) = self.st.rows[t].remove(&id) else {
            return Ok(false);
        };
        self.act(t, &old, None, depth)?;
        Ok(true)
    }

    fn act(&mut self, t: usize, old: &Row, new: Option<&Row>, depth: usize) -> Result<(), String> {
        for (f, fd) in FKS.iter().enumerate() {
            if fd.parent != t || !self.st.fks[f].enforced {
                continue;
            }
            let Some(ov) = old[fd.pcol] else {
                continue;
            };
            let nv = new.map(|n| n[fd.pcol]);
            if nv == Some(Some(ov)) {
                continue;
            }
            let (on_delete, on_update) = self.cfg.actions[f];
            let action = if new.is_some() { on_update } else { on_delete };
            let pks: Vec<i64> = self.st.rows[fd.child]
                .iter()
                .filter(|(_, r)| r[fd.col] == Some(ov))
                .map(|(k, _)| *k)
                .collect();
            for pk in pks {
                let Some(row) = self.st.rows[fd.child].get(&pk).cloned() else {
                    continue;
                };
                if row[fd.col] != Some(ov) {
                    continue;
                }
                match action {
                    FkAction::Restrict | FkAction::NoAction => {
                        return Err(format!("IsRef({})", fd.name));
                    }
                    FkAction::Cascade if new.is_none() => {
                        self.fx.cascade_deletes += 1;
                        self.delete(fd.child, pk, depth + 1)?;
                    }
                    _ => {
                        let mut r = row.clone();
                        r[fd.col] = match action {
                            FkAction::Cascade => {
                                self.fx.cascade_updates += 1;
                                nv.expect("nueva")
                            }
                            FkAction::SetNull => {
                                self.fx.set_nulls += 1;
                                None
                            }
                            _ => {
                                self.fx.set_defaults += 1;
                                self.cfg.defaults[fd.child][fd.col]
                            }
                        };
                        if r[fd.col] == Some(ov) {
                            return Err(format!("NoRef({})", fd.name));
                        }
                        self.update(fd.child, pk, r, depth + 1)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Filas de la hija de `f` sin madre.
    fn orphans(&self, f: usize) -> bool {
        let fd = &FKS[f];
        self.st.rows[fd.child]
            .values()
            .filter_map(|r| r[fd.col])
            .any(|v| !self.exists(fd.parent, fd.pcol, v))
    }
}

#[derive(Clone, Debug)]
enum Op {
    Insert(usize, Row),
    Update(usize, i64, Row),
    Delete(usize, i64),
    /// Clave, impuesta, validar ya.
    Alter(usize, bool, bool),
    Validate(usize),
}

#[derive(Debug, PartialEq)]
enum Done {
    Inserted,
    Updated(bool),
    Deleted(bool),
    Ddl,
}

#[derive(Default)]
struct Session {
    txn: Option<TxnId>,
    /// Número de commits confirmados al empezar (lo que ve su instantánea).
    start: u64,
    /// Lo confirmado al empezar.
    base: State,
    /// Lo propio: imagen final de cada fila escrita y estado de cada clave cambiada.
    rows: BTreeMap<(usize, i64), Option<Row>>,
    fks: BTreeMap<usize, Fk>,
    pending: Option<Op>,
}

impl Session {
    fn overlay(&self, base: &State) -> State {
        let mut s = base.clone();
        for (&(t, id), r) in &self.rows {
            match r {
                Some(r) => s.rows[t].insert(id, r.clone()),
                None => s.rows[t].remove(&id),
            };
        }
        for (&f, fk) in &self.fks {
            s.fks[f] = *fk;
        }
        s
    }

    fn record(&mut self, before: &State, after: &State) {
        for t in 0..4 {
            let ids: std::collections::BTreeSet<i64> = before.rows[t]
                .keys()
                .chain(after.rows[t].keys())
                .copied()
                .collect();
            for id in ids {
                let (a, b) = (before.rows[t].get(&id), after.rows[t].get(&id));
                if a != b {
                    self.rows.insert((t, id), b.cloned());
                }
            }
        }
        for f in 0..4 {
            if before.fks[f] != after.fks[f] {
                self.fks.insert(f, after.fks[f]);
            }
        }
    }

    fn wrote(&self) -> bool {
        !self.rows.is_empty() || !self.fks.is_empty()
    }
}

#[derive(Debug, Default)]
struct Totals {
    dml: u64,
    rejected: u64,
    no_ref: u64,
    is_ref: u64,
    duplicates: u64,
    cascade_deletes: u64,
    cascade_updates: u64,
    set_nulls: u64,
    set_defaults: u64,
    waits: u64,
    deadlocks: u64,
    give_ups: u64,
    commits: u64,
    crashes: u64,
    io_failures: u64,
    ambiguous_kept: u64,
    ambiguous_lost: u64,
    alters: u64,
    validated: u64,
    validations_failed: u64,
    def_changed: u64,
    verified: u64,
    trusted_checked: u64,
}

impl Totals {
    fn add(&mut self, o: &Totals) {
        macro_rules! sum {
            ($($f:ident),*) => { $(self.$f += o.$f;)* };
        }
        sum!(
            dml,
            rejected,
            no_ref,
            is_ref,
            duplicates,
            cascade_deletes,
            cascade_updates,
            set_nulls,
            set_defaults,
            waits,
            deadlocks,
            give_ups,
            commits,
            crashes,
            io_failures,
            ambiguous_kept,
            ambiguous_lost,
            alters,
            validated,
            validations_failed,
            def_changed,
            verified,
            trusted_checked
        );
    }
}

fn kind(e: &DbError) -> String {
    match e {
        DbError::NoReferencedRow(n) => format!("NoRef({n})"),
        DbError::RowIsReferenced(n) => format!("IsRef({n})"),
        DbError::DuplicateKey(i) => format!("Dup({i})"),
        DbError::FkDepth => "FkDepth".into(),
        DbError::FkNotEnforced(n) => format!("NotEnforced({n})"),
        DbError::TableDefChanged => "TableDefChanged".into(),
        other => panic!("error inesperado: {other}"),
    }
}

fn unwrap_txn(e: DbError) -> TxnError {
    match e {
        DbError::Txn(e) => e,
        e => panic!("error inesperado: {e}"),
    }
}

fn values(row: &Row) -> Vec<Value> {
    row.iter()
        .map(|v| v.map_or(Value::Null, Value::Int))
        .collect()
}

fn from_values(v: &[Value]) -> Row {
    v.iter()
        .map(|x| match x {
            Value::Null => None,
            Value::Int(n) => Some(*n),
            o => panic!("{o:?}"),
        })
        .collect()
}

struct Sim {
    rng: Rng,
    cfg: BufferConfig,
    master: std::sync::Arc<kabi_storage::LocalMasterKey>,
    db: Option<Database<SimDisk>>,
    sessions: Vec<Session>,
    latest: State,
    /// Commits confirmados que escribieron.
    seq: u64,
    /// Estado si quedó la transacción cuyo commit falló, y cuál era.
    ambiguous: Option<(State, TxnId)>,
    model: Config,
    t: Totals,
}

impl Sim {
    fn new(seed: u64) -> Self {
        let mut rng = Rng::new(seed);
        let base = 1024 << rng.below(2);
        let cfg = BufferConfig {
            base_page_size: base,
            classes: 1,
            memory_budget: base * rng.range(32, 96) as usize,
            cooling_percent: rng.range(5, 40) as u8,
        };
        let mut k = [0u8; 32];
        for c in k.chunks_mut(8) {
            c.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        let master = std::sync::Arc::new(kabi_storage::LocalMasterKey::new("sim", k));
        const ACTIONS: [FkAction; 5] = [
            FkAction::Restrict,
            FkAction::NoAction,
            FkAction::Cascade,
            FkAction::SetNull,
            FkAction::SetDefault,
        ];
        let pick = |rng: &mut Rng| ACTIONS[rng.below(5) as usize];
        let actions = std::array::from_fn(|_| (pick(&mut rng), pick(&mut rng)));
        let def = |rng: &mut Rng| rng.chance(0.6).then(|| rng.below(3) as i64);
        let defaults = [
            vec![None, None, None],
            vec![None, def(&mut rng), def(&mut rng), None],
            vec![None, def(&mut rng)],
            vec![None, def(&mut rng)],
        ];
        let model = Config { actions, defaults };
        let d = SimDisk::new;
        let enc = kabi_storage::Encryption::On {
            master: master.clone(),
            entropy: kabi_storage::Entropy::seeded(rng.fork()),
        };
        let store =
            Store::open(cfg.clone(), vec![d()], d(), d(), d(), rng.fork(), enc).expect("abrir");
        let mut db = Database::create(store).expect("crear");
        let txn = db.begin().expect("begin");
        db.create_schema(txn, SCHEMA).expect("esquema");
        let col = |name: &str, default: Option<i64>, nullable: bool| ColumnSpec {
            name: name.into(),
            ty: INT,
            nullable,
            default: default.map(Value::Int),
            auto_increment: false,
            default_expr: None,
        };
        let cols = [
            vec!["id", "code", "v"],
            vec!["id", "pid", "pcode", "w"],
            vec!["id", "cid"],
            vec!["id", "boss"],
        ];
        for t in 0..4 {
            let foreign_keys = FKS
                .iter()
                .enumerate()
                .filter(|(_, f)| f.child == t)
                .map(|(i, f)| ForeignKeySpec {
                    name: None,
                    columns: vec![cols[t][f.col].into()],
                    parent_schema: SCHEMA.into(),
                    parent_table: NAMES[f.parent].into(),
                    parent_columns: vec![cols[f.parent][f.pcol].into()],
                    on_delete: model.actions[i].0,
                    on_update: model.actions[i].1,
                    enforced: true,
                })
                .collect();
            let spec = TableSpec {
                columns: cols[t]
                    .iter()
                    .enumerate()
                    .map(|(c, n)| col(n, model.defaults[t][c], c != 0))
                    .collect(),
                primary_key: vec![("id".into(), false)],
                indexes: if t == 0 {
                    vec![IndexSpec {
                        name: "u_code".into(),
                        unique: true,
                        columns: vec![("code".into(), false)],
                    }]
                } else {
                    vec![]
                },
                checks: vec![],
                foreign_keys,
            };
            db.create_table(txn, SCHEMA, NAMES[t], &spec)
                .expect("tabla");
        }
        db.commit(txn).expect("commit");
        let sessions = (0..rng.range(2, 5)).map(|_| Session::default()).collect();
        Self {
            rng,
            cfg,
            master,
            db: Some(db),
            sessions,
            latest: State::default(),
            seq: 0,
            ambiguous: None,
            model,
            t: Totals::default(),
        }
    }

    fn db(&mut self) -> &mut Database<SimDisk> {
        self.db.as_mut().expect("abierta")
    }

    fn val(&mut self, domain: u64) -> Option<i64> {
        self.rng.chance(0.75).then(|| self.rng.below(domain) as i64)
    }

    fn row(&mut self, t: usize, id: i64) -> Row {
        let mut r = vec![Some(id)];
        for _ in 1..WIDTH[t] {
            let v = self.val(6);
            r.push(v);
        }
        r
    }

    fn gen_op(&mut self, i: usize) -> Op {
        let view = self.sessions[i].overlay(&self.latest);
        let t = self.rng.below(4) as usize;
        let existing: Vec<i64> = view.rows[t].keys().copied().collect();
        let pick_id = |rng: &mut Rng| {
            if !existing.is_empty() && rng.chance(0.8) {
                existing[rng.below(existing.len() as u64) as usize]
            } else {
                rng.below(6) as i64
            }
        };
        match self.rng.below(100) {
            0..40 => {
                let id = self.rng.below(6) as i64;
                Op::Insert(t, self.row(t, id))
            }
            40..72 => {
                let id = pick_id(&mut self.rng);
                let new_id = if self.rng.chance(0.6) {
                    id
                } else {
                    self.rng.below(6) as i64
                };
                let mut r = view.rows[t]
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| self.row(t, id));
                r[0] = Some(new_id);
                // Cambia una columna al azar (o ninguna más que la clave).
                let c = self.rng.below(WIDTH[t] as u64) as usize;
                if c > 0 {
                    r[c] = self.val(6);
                }
                Op::Update(t, id, r)
            }
            72..90 => Op::Delete(t, pick_id(&mut self.rng)),
            90..95 => {
                let f = self.rng.below(4) as usize;
                Op::Alter(f, self.rng.chance(0.6), self.rng.chance(0.5))
            }
            _ => Op::Validate(self.rng.below(4) as usize),
        }
    }

    fn run_op(db: &mut Database<SimDisk>, txn: TxnId, op: &Op) -> Result<Done, DbError> {
        db.statement(txn, |db| match op {
            Op::Insert(t, row) => {
                let d = db.table(txn, SCHEMA, NAMES[*t])?;
                db.insert(txn, &d, &values(row)).map(|_| Done::Inserted)
            }
            Op::Update(t, id, row) => {
                let d = db.table(txn, SCHEMA, NAMES[*t])?;
                let pk = db.primary_key(&d, &[Value::Int(*id)])?;
                db.update(txn, &d, &pk, &values(row))
                    .map(|r| Done::Updated(r.is_some()))
            }
            Op::Delete(t, id) => {
                let d = db.table(txn, SCHEMA, NAMES[*t])?;
                let pk = db.primary_key(&d, &[Value::Int(*id)])?;
                db.delete(txn, &d, &pk).map(Done::Deleted)
            }
            Op::Alter(f, enforced, now) => {
                let v = if *now { Validate::Now } else { Validate::Later };
                db.alter_foreign_key(
                    txn,
                    SCHEMA,
                    NAMES[FKS[*f].child],
                    FKS[*f].name,
                    *enforced,
                    v,
                )
                .map(|_| Done::Ddl)
            }
            Op::Validate(f) => db
                .validate_foreign_key(txn, SCHEMA, NAMES[FKS[*f].child], FKS[*f].name)
                .map(|_| Done::Ddl),
        })
    }

    /// Lo que predice el modelo, y el estado propio que deja.
    fn predict(&mut self, i: usize, op: &Op) -> (Result<Done, String>, State) {
        let s = &self.sessions[i];
        let before = s.overlay(&self.latest);
        let mut st = before.clone();
        let mut m = Model {
            st: &mut st,
            cfg: &self.model,
            fx: Effects::default(),
        };
        let r = match op {
            Op::Insert(t, row) => m.insert(*t, row.clone()).map(|_| Done::Inserted),
            Op::Update(t, id, row) => m.update(*t, *id, row.clone(), 0).map(Done::Updated),
            Op::Delete(t, id) => m.delete(*t, *id, 0).map(Done::Deleted),
            Op::Alter(f, enforced, now) => {
                let cur = m.st.fks[*f];
                if cur.enforced == *enforced {
                    Ok(Done::Ddl)
                } else if *enforced {
                    if *now && m.orphans(*f) {
                        Err(format!("NoRef({})", FKS[*f].name))
                    } else {
                        m.st.fks[*f] = Fk {
                            enforced: true,
                            trusted: *now,
                            created: Created::Own,
                        };
                        Ok(Done::Ddl)
                    }
                } else {
                    m.st.fks[*f].enforced = false;
                    m.st.fks[*f].trusted = false;
                    Ok(Done::Ddl)
                }
            }
            Op::Validate(f) => {
                let cur = m.st.fks[*f];
                if !cur.enforced {
                    Err(format!("NotEnforced({})", FKS[*f].name))
                } else if cur.trusted {
                    Ok(Done::Ddl)
                } else {
                    let own = cur.created == Created::Own;
                    let sees = matches!(cur.created, Created::Committed(n) if n <= s.start);
                    if !own && !sees {
                        Err("TableDefChanged".into())
                    } else {
                        // La propia: lo último confirmado; si no, la instantánea.
                        let mut view = if own {
                            before.clone()
                        } else {
                            s.overlay(&s.base)
                        };
                        let orphans = Model {
                            st: &mut view,
                            cfg: &self.model,
                            fx: Effects::default(),
                        }
                        .orphans(*f);
                        if orphans {
                            Err(format!("NoRef({})", FKS[*f].name))
                        } else {
                            m.st.fks[*f].trusted = true;
                            Ok(Done::Ddl)
                        }
                    }
                }
            }
        };
        let fx = m.fx;
        if r.is_ok() {
            self.t.cascade_deletes += fx.cascade_deletes;
            self.t.cascade_updates += fx.cascade_updates;
            self.t.set_nulls += fx.set_nulls;
            self.t.set_defaults += fx.set_defaults;
        }
        (r, st)
    }

    fn do_op(&mut self, i: usize, op: Op) -> Result<(), TxnError> {
        let txn = self.sessions[i].txn.expect("transacción");
        let r = Self::run_op(self.db(), txn, &op);
        if std::env::var_os("KABI_SIM_TRACE").is_some() {
            eprintln!("s{i} txn{txn} {op:?} -> {r:?}");
        }
        let got = match r {
            Err(DbError::Txn(TxnError::Wait(_))) => {
                self.t.waits += 1;
                self.sessions[i].pending = Some(op);
                return Ok(());
            }
            Err(DbError::Txn(TxnError::Deadlock)) => {
                self.t.deadlocks += 1;
                self.sessions[i] = Session::default();
                return Ok(());
            }
            Err(DbError::Txn(e)) => return Err(e),
            Err(e) => Err(kind(&e)),
            Ok(d) => Ok(d),
        };
        let before = self.sessions[i].overlay(&self.latest);
        let (want, after) = self.predict(i, &op);
        assert_eq!(got, want, "s{i} {op:?}");
        match &got {
            Ok(_) => {
                if matches!(op, Op::Alter(..)) {
                    self.t.alters += 1;
                } else if matches!(op, Op::Validate(_)) {
                    self.t.validated += 1;
                } else {
                    self.t.dml += 1;
                }
                self.sessions[i].record(&before, &after);
                // Cambiar una fila por los mismos valores también la escribe: la
                // instantánea de la sesión la ve como suya aunque nadie la confirmara antes.
                if let (Op::Update(t, _, row), Ok(Done::Updated(true))) = (&op, &got) {
                    let id = row[0].expect("clave primaria");
                    let r = after.rows[*t].get(&id).cloned();
                    self.sessions[i].rows.insert((*t, id), r);
                }
            }
            Err(e) => {
                self.t.rejected += 1;
                if matches!(op, Op::Validate(_)) && e.starts_with("NoRef") {
                    self.t.validations_failed += 1;
                } else if e.starts_with("NoRef") {
                    self.t.no_ref += 1;
                }
                if e.starts_with("IsRef") {
                    self.t.is_ref += 1;
                }
                if e.starts_with("Dup") {
                    self.t.duplicates += 1;
                }
                if e == "TableDefChanged" {
                    self.t.def_changed += 1;
                }
            }
        }
        Ok(())
    }

    fn commit(&mut self, i: usize) -> Result<(), TxnError> {
        let txn = self.sessions[i].txn.expect("transacción");
        let r = self.db().commit(txn);
        let applied = {
            let mut st = self.sessions[i].overlay(&self.latest);
            for f in &mut st.fks {
                if f.created == Created::Own {
                    f.created = Created::Committed(self.seq + 1);
                }
            }
            st
        };
        let wrote = self.sessions[i].wrote();
        self.sessions[i] = Session::default();
        match r {
            Ok(_) => {
                self.t.commits += 1;
                if wrote {
                    self.seq += 1;
                    self.latest = applied;
                }
                Ok(())
            }
            Err(e) => {
                if wrote {
                    self.ambiguous = Some((applied, txn));
                }
                Err(unwrap_txn(e))
            }
        }
    }

    fn step_session(&mut self, i: usize) -> Result<(), TxnError> {
        let Some(txn) = self.sessions[i].txn else {
            let txn = self.db().begin().map_err(unwrap_txn)?;
            self.sessions[i] = Session {
                txn: Some(txn),
                start: self.seq,
                base: self.latest.clone(),
                ..Session::default()
            };
            return Ok(());
        };
        if let Some(op) = self.sessions[i].pending.take() {
            if self.rng.chance(0.1) {
                self.t.give_ups += 1;
                self.db().rollback(txn).map_err(unwrap_txn)?;
                self.sessions[i] = Session::default();
                return Ok(());
            }
            return self.do_op(i, op);
        }
        match self.rng.below(100) {
            0..88 => {
                let op = self.gen_op(i);
                self.do_op(i, op)
            }
            88..97 => self.commit(i),
            _ => {
                self.db().rollback(txn).map_err(unwrap_txn)?;
                self.sessions[i] = Session::default();
                Ok(())
            }
        }
    }

    fn engine_summary(db: &mut Database<SimDisk>) -> Result<Summary, DbError> {
        let txn = db.begin()?;
        let mut rows = Vec::new();
        let mut fks = vec![(false, false); 4];
        for (t, name) in NAMES.iter().enumerate() {
            let d = match db.table(txn, SCHEMA, name) {
                Ok(d) => d,
                Err(e) => {
                    db.rollback(txn)?;
                    return Err(e);
                }
            };
            let r = db.scan(txn, &d, &[], &[], usize::MAX)?;
            rows.push(r.into_iter().map(|(_, v)| from_values(&v)).collect());
            for (f, fd) in FKS.iter().enumerate() {
                if fd.child == t {
                    let k = d.foreign_key(fd.name).expect("clave");
                    fks[f] = (k.enforced, k.trusted);
                }
            }
        }
        db.rollback(txn)?;
        Ok((rows, fks))
    }

    fn verify(&mut self) -> Result<(), TxnError> {
        let db = self.db();
        let txn = db.begin().map_err(unwrap_txn)?;
        let report = match db.verify(txn) {
            Ok(r) => r,
            Err(DbError::Txn(e)) => return Err(e),
            Err(e) => panic!("verificación: {e}"),
        };
        db.rollback(txn).map_err(unwrap_txn)?;
        self.t.verified += 1;
        self.t.trusted_checked += report.foreign_keys as u64;
        let trusted = self.latest.fks.iter().filter(|f| f.trusted).count();
        assert_eq!(
            (report.foreign_keys, report.untrusted_foreign_keys),
            (trusted, 4 - trusted),
            "claves fiables y no fiables"
        );
        // Lo confirmado coincide con el modelo (salvo que un DDL en curso lo bloquee).
        match Self::engine_summary(self.db()) {
            Ok(got) => assert_eq!(got, self.latest.summary(), "lo confirmado"),
            Err(DbError::Txn(TxnError::Wait(_))) => {}
            Err(DbError::Txn(e)) => return Err(e),
            Err(e) => panic!("{e}"),
        }
        Ok(())
    }

    fn crash(&mut self) {
        self.t.crashes += 1;
        let db = self.db.take().expect("abierta");
        let (mut data, mut dw, mut wal, mut control) = db.into_store().into_disks();
        for disk in data.iter_mut().chain([&mut dw, &mut wal, &mut control]) {
            if self.rng.chance(0.5) {
                disk.crash_reordered(&mut self.rng, SECTOR);
            } else {
                disk.crash(&mut self.rng);
            }
        }
        let enc = kabi_storage::Encryption::On {
            master: self.master.clone(),
            entropy: kabi_storage::Entropy::seeded(self.rng.fork()),
        };
        let store = Store::open(
            self.cfg.clone(),
            data,
            dw,
            wal,
            control,
            self.rng.fork(),
            enc,
        )
        .unwrap_or_else(|e| panic!("la recuperación falla: {e}"));
        let mut db = Database::open(store).unwrap_or_else(|e| panic!("abrir tras caída: {e}"));
        let got = Self::engine_summary(&mut db).expect("estado tras la caída");
        if let Some((a, txn)) = self.ambiguous.take() {
            if db.txn_manager().commit_ts(txn).expect("estado").is_some() {
                self.t.ambiguous_kept += 1;
                self.seq += 1;
                self.latest = a;
            } else {
                self.t.ambiguous_lost += 1;
            }
        }
        assert_eq!(got, self.latest.summary(), "tras la caída");
        self.db = Some(db);
        for s in &mut self.sessions {
            *s = Session::default();
        }
        if self.verify().is_err() {
            self.t.io_failures += 1;
            self.crash();
        }
    }

    fn step(&mut self) -> Result<(), TxnError> {
        match self.rng.below(1000) {
            0..15 => {
                self.db().txn_manager().store_mut().checkpoint()?;
            }
            15..22 => {
                let which = self.rng.below(4);
                let store = self.db().txn_manager().store_mut();
                let disk = match which {
                    0 => store.data_disk_mut(0),
                    1 => store.doublewrite_disk_mut(),
                    2 => store.wal_disk_mut(),
                    _ => store.control_disk_mut(),
                };
                disk.fail_next_sync();
            }
            22..28 => self.crash(),
            28..45 => self.verify()?,
            _ => {
                let i = self.rng.below(self.sessions.len() as u64) as usize;
                self.step_session(i)?;
            }
        }
        Ok(())
    }

    fn run(mut self) -> Totals {
        for _ in 0..STEPS {
            if let Err(e) = self.step() {
                match e {
                    TxnError::Storage(_) => {
                        self.t.io_failures += 1;
                        self.crash();
                    }
                    e => panic!("error inesperado: {e}"),
                }
            }
        }
        self.crash();
        self.t
    }
}

fn seeds() -> Vec<u64> {
    if let Ok(s) = std::env::var("KABI_SIM_SEED") {
        return vec![s.parse().expect("KABI_SIM_SEED")];
    }
    let n: u64 = std::env::var("KABI_SIM_SEEDS")
        .map(|s| s.parse().expect("KABI_SIM_SEEDS"))
        .unwrap_or(64);
    (0..n).collect()
}

#[test]
fn same_seed_same_execution() {
    let a = Sim::new(7).run();
    let b = Sim::new(7).run();
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}

#[test]
fn foreign_keys_hold_under_concurrency_and_crashes() {
    let mut total = Totals::default();
    for seed in seeds() {
        let t = std::panic::catch_unwind(|| Sim::new(seed).run())
            .unwrap_or_else(|_| panic!("falla la semilla {seed} (KABI_SIM_SEED={seed})"));
        total.add(&t);
    }
    println!("{total:#?}");
    assert!(total.dml > 0 && total.commits > 0 && total.verified > 0);
    if seeds().len() >= 64 {
        assert!(total.no_ref > 0 && total.is_ref > 0 && total.duplicates > 0);
        assert!(total.cascade_deletes > 0 && total.cascade_updates > 0);
        assert!(total.set_nulls > 0 && total.set_defaults > 0);
        assert!(total.waits > 0 && total.crashes > 0);
        assert!(total.alters > 0 && total.validated > 0 && total.validations_failed > 0);
        assert!(total.trusted_checked > 0);
        assert!(total.deadlocks > 0 && total.ambiguous_lost > 0);
    }
    // Es raro (unas 5 de cada 100 semillas): con pocas puede no salir.
    if seeds().len() >= 512 {
        assert!(total.def_changed > 0);
    }
}
