//! Simulación determinista del catálogo, el DDL y el DML con caídas.
//!
//! Varias sesiones intercalan transacciones que crean y borran tablas, añaden y quitan
//! columnas, crean y borran índices, e insertan, actualizan, borran y leen filas (por
//! clave primaria, recorriendo la tabla o por un índice). Los valores salen de dominios
//! pequeños para forzar claves duplicadas, y a veces son incorrectos (fuera de rango,
//! demasiado largos, `NULL` en `NOT NULL`). Una operación que debe esperar un bloqueo,
//! de fila o de metadatos, se repite más tarde o la sesión se rinde. Además hay
//! checkpoints, `fsync` fallidos y caídas.
//!
//! El modelo guarda cada fila con sus valores físicos (una posición por columna que
//! existía al escribirla) y la presenta con la definición actual, como el motor. Se
//! comprueba que:
//!
//! - cada sentencia da el resultado o el error que predice el modelo, y un error no
//!   deja nada a medias;
//! - las lecturas de la instantánea, también por índice, ven el estado confirmado en su
//!   timestamp más lo propio, presentado con la definición actual;
//! - leer por un índice creado después de la instantánea da `TableDefChanged`;
//! - [`Database::verify`] encuentra cada índice idéntico a sus filas;
//! - tras una caída, el catálogo y las filas son los confirmados (más, si un `fsync` de
//!   commit falló, quizá esa transacción entera).
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una sola.

use kabi_catalog::{ColumnSpec, Database, DbError, IndexSpec, TableDef, TableSpec};
use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BufferConfig, Store};
use kabi_txn::{Ts, TxnError, TxnId};
use kabi_types::{Collation, ColumnType, Value};
use std::cmp::Reverse;
use std::collections::BTreeMap;

const STEPS: usize = 1500;
const SECTOR: usize = 64;
const SCHEMA: &str = "s";
const TABLES: [&str; 3] = ["t0", "t1", "t2"];

// ---- Modelo ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Kv {
    Null,
    Int(i64),
    UInt(u64),
    Bytes(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum K {
    Asc(Kv),
    Desc(Reverse<Kv>),
}

/// Identidad de una fila: los valores de su clave primaria en el orden del índice, o
/// la clave oculta que dio el motor.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum RowId {
    Pk(Vec<K>),
    Hidden(Vec<u8>),
}

fn kv(v: &Value) -> Kv {
    match v {
        Value::Null => Kv::Null,
        Value::Int(n) => Kv::Int(*n),
        Value::UInt(n) => Kv::UInt(*n),
        Value::Bytes(b) => Kv::Bytes(b.clone()),
        Value::Double(_) => panic!("sin coma flotante en claves"),
    }
}

fn k_value(k: &K) -> Value {
    let v = match k {
        K::Asc(v) | K::Desc(Reverse(v)) => v,
    };
    match v {
        Kv::Null => Value::Null,
        Kv::Int(n) => Value::Int(*n),
        Kv::UInt(n) => Value::UInt(*n),
        Kv::Bytes(b) => Value::Bytes(b.clone()),
    }
}

fn tuple(cols: &[(usize, bool)], phys: &[Value]) -> Vec<K> {
    cols.iter()
        .map(|&(p, desc)| {
            let v = kv(&phys[p]);
            if desc { K::Desc(Reverse(v)) } else { K::Asc(v) }
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq)]
struct MCol {
    name: String,
    ty: ColumnType,
    nullable: bool,
    missing: Value,
    dropped: bool,
}

#[derive(Debug, Clone, PartialEq)]
struct MIndex {
    name: String,
    unique: bool,
    cols: Vec<(usize, bool)>,
    /// Timestamp del commit que lo creó; `None` mientras es propio.
    created: Option<Ts>,
}

#[derive(Debug, Clone, PartialEq)]
struct MSchema {
    id: u64,
    cols: Vec<MCol>,
    pk: Vec<(usize, bool)>,
    indexes: Vec<MIndex>,
}

impl MSchema {
    fn visible(&self) -> impl Iterator<Item = (usize, &MCol)> {
        self.cols.iter().enumerate().filter(|(_, c)| !c.dropped)
    }

    fn column(&self, name: &str) -> Option<usize> {
        self.visible().find(|(_, c)| c.name == name).map(|(i, _)| i)
    }

    fn render(&self, phys: &[Value]) -> Vec<Value> {
        self.visible()
            .map(|(i, c)| phys.get(i).cloned().unwrap_or_else(|| c.missing.clone()))
            .collect()
    }

    /// Valores físicos de una fila visible, con los errores del motor.
    fn physical(&self, row: &[Value]) -> Result<Vec<Value>, String> {
        let width = self.visible().count();
        if row.len() != width {
            return Err("ColumnCount".into());
        }
        let mut vals = row.iter();
        let mut out = Vec::new();
        for c in &self.cols {
            if c.dropped {
                out.push(Value::Null);
                continue;
            }
            let v =
                c.ty.coerce(vals.next().expect("contadas"))
                    .map_err(|_| format!("Type({})", c.name))?;
            if v == Value::Null && !c.nullable {
                return Err(format!("NotNull({})", c.name));
            }
            out.push(v);
        }
        Ok(out)
    }

    fn row_id(&self, phys: &[Value]) -> Option<RowId> {
        (!self.pk.is_empty()).then(|| RowId::Pk(tuple(&self.pk, phys)))
    }
}

type Rows = BTreeMap<RowId, Vec<Value>>;

#[derive(Debug, Clone, Default)]
struct State {
    schemas: BTreeMap<String, MSchema>,
    rows: BTreeMap<u64, Rows>,
}

/// Lo que se compara tras una caída: por tabla, su id, columnas visibles, índices y
/// filas presentadas.
type Summary = BTreeMap<String, (u64, Vec<String>, Vec<String>, Vec<Vec<Value>>)>;

impl State {
    fn summary(&self) -> Summary {
        self.schemas
            .iter()
            .map(|(n, s)| {
                let rows = self.rows.get(&s.id).cloned().unwrap_or_default();
                (
                    n.clone(),
                    (
                        s.id,
                        s.visible().map(|(_, c)| c.name.clone()).collect(),
                        s.indexes.iter().map(|i| i.name.clone()).collect(),
                        rows.values().map(|r| s.render(r)).collect(),
                    ),
                )
            })
            .collect()
    }
}

#[derive(Debug, Clone)]
enum Op {
    Scan(String),
    ScanIndex(String, String),
    Get(String, Vec<Value>),
    Insert(String, Vec<Value>),
    Update(String, RowId, Vec<Value>),
    Delete(String, RowId),
    Create(String, TableSpec),
    Drop(String),
    AddCol(String, ColumnSpec),
    DropCol(String, String),
    CreateIndex(String, IndexSpec),
    DropIndex(String, String),
}

#[derive(Debug, Default)]
struct Session {
    txn: Option<TxnId>,
    read_ts: Ts,
    own_schema: BTreeMap<String, Option<MSchema>>,
    own_rows: BTreeMap<(u64, RowId), Option<Vec<Value>>>,
    wrote: bool,
    pending: Option<Op>,
}

impl Session {
    fn clear(&mut self) {
        *self = Session::default();
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Totals {
    commits: u64,
    rollbacks: u64,
    waits: u64,
    deadlocks: u64,
    give_ups: u64,
    crashes: u64,
    io_failures: u64,
    ddl: u64,
    dml: u64,
    reads: u64,
    rejected: u64,
    duplicates: u64,
    def_changed: u64,
    verified_entries: u64,
    ambiguous_kept: u64,
    ambiguous_lost: u64,
}

impl Totals {
    fn add(&mut self, o: &Totals) {
        self.commits += o.commits;
        self.rollbacks += o.rollbacks;
        self.waits += o.waits;
        self.deadlocks += o.deadlocks;
        self.give_ups += o.give_ups;
        self.crashes += o.crashes;
        self.io_failures += o.io_failures;
        self.ddl += o.ddl;
        self.dml += o.dml;
        self.reads += o.reads;
        self.rejected += o.rejected;
        self.duplicates += o.duplicates;
        self.def_changed += o.def_changed;
        self.verified_entries += o.verified_entries;
        self.ambiguous_kept += o.ambiguous_kept;
        self.ambiguous_lost += o.ambiguous_lost;
    }

    fn absorb(&mut self, s: &kabi_txn::TxnStats) {
        self.commits += s.commits;
        self.rollbacks += s.rollbacks;
        self.waits += s.waits;
        self.deadlocks += s.deadlocks;
    }
}

/// Nombre del error, para compararlo con el que predice el modelo.
fn kind(e: &DbError) -> String {
    match e {
        DbError::Type { column, .. } => format!("Type({column})"),
        DbError::NotNull(c) => format!("NotNull({c})"),
        DbError::ColumnCount { .. } => "ColumnCount".into(),
        DbError::DuplicateKey(i) => format!("Dup({i})"),
        DbError::NoSuchTable => "NoSuchTable".into(),
        DbError::TableExists => "TableExists".into(),
        DbError::NoSuchColumn(c) => format!("NoSuchColumn({c})"),
        DbError::DuplicateColumn(c) => format!("DuplicateColumn({c})"),
        DbError::NoSuchIndex(i) => format!("NoSuchIndex({i})"),
        DbError::DuplicateIndex(i) => format!("DuplicateIndex({i})"),
        DbError::ColumnInIndex(c) => format!("ColumnInIndex({c})"),
        DbError::LastColumn => "LastColumn".into(),
        DbError::HiddenKey => "HiddenKey".into(),
        DbError::TableDefChanged => "TableDefChanged".into(),
        other => panic!("error inesperado: {other}"),
    }
}

const TYPES: [ColumnType; 8] = [
    ColumnType::Int { unsigned: false },
    ColumnType::BigInt { unsigned: true },
    ColumnType::TinyInt { unsigned: false },
    ColumnType::VarChar {
        len: 4,
        collation: Collation::Utf8mb4Bin,
    },
    ColumnType::Char {
        len: 3,
        collation: Collation::Utf8mb4Bin,
    },
    ColumnType::Binary { len: 2 },
    ColumnType::VarBinary { len: 3 },
    ColumnType::Double,
];

fn keyable(ty: ColumnType) -> bool {
    !matches!(ty, ColumnType::Double | ColumnType::Float)
}

// ---- Simulador ------------------------------------------------------------------------

struct Sim {
    rng: Rng,
    cfg: BufferConfig,
    db: Option<Database<SimDisk>>,
    sessions: Vec<Session>,
    history: Vec<(Ts, State)>,
    ambiguous: Option<State>,
    next_col: u64,
    t: Totals,
}

/// Resultado de una operación que salió bien, para compararlo con el modelo.
enum Done {
    Rows(Vec<(Vec<u8>, Vec<Value>)>),
    Row(Option<Vec<Value>>),
    Key(Vec<u8>),
    Updated(Option<Vec<u8>>),
    Deleted(bool),
    Created(u64),
    Ddl,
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
        let d = SimDisk::new;
        let store = Store::open(cfg.clone(), vec![d()], d(), d(), d(), rng.fork()).expect("abrir");
        let db = Database::create(store).expect("crear");
        let sessions = (0..rng.range(2, 5)).map(|_| Session::default()).collect();
        Self {
            rng,
            cfg,
            db: Some(db),
            sessions,
            history: vec![(0, State::default())],
            ambiguous: None,
            next_col: 0,
            t: Totals::default(),
        }
    }

    fn db(&mut self) -> &mut Database<SimDisk> {
        self.db.as_mut().expect("abierta")
    }

    fn latest(&self) -> &State {
        &self.history.last().expect("historia").1
    }

    fn snapshot(&self, ts: Ts) -> &State {
        &self
            .history
            .iter()
            .rev()
            .find(|(t, _)| *t <= ts)
            .expect("instantánea")
            .1
    }

    /// Definición que ve la sesión (la propia si hizo DDL, si no la última confirmada).
    fn schema(&self, i: usize, name: &str) -> Option<MSchema> {
        match self.sessions[i].own_schema.get(name) {
            Some(s) => s.clone(),
            None => self.latest().schemas.get(name).cloned(),
        }
    }

    fn overlay(&self, i: usize, id: u64, base: &State) -> Rows {
        let mut rows = base.rows.get(&id).cloned().unwrap_or_default();
        for ((t, rid), v) in &self.sessions[i].own_rows {
            if *t == id {
                match v {
                    Some(v) => {
                        rows.insert(rid.clone(), v.clone());
                    }
                    None => {
                        rows.remove(rid);
                    }
                }
            }
        }
        rows
    }

    fn latest_rows(&self, i: usize, id: u64) -> Rows {
        self.overlay(i, id, self.latest())
    }

    fn snapshot_rows(&self, i: usize, id: u64) -> Rows {
        self.overlay(i, id, self.snapshot(self.sessions[i].read_ts))
    }

    // ---- Generación -------------------------------------------------------------------

    fn table_name(&mut self) -> String {
        TABLES[self.rng.below(TABLES.len() as u64) as usize].to_string()
    }

    fn value(&mut self, ty: ColumnType, nullable: bool) -> Value {
        let r = self.rng.below(100);
        if r < 3 {
            // Incorrecto para el tipo.
            return match ty {
                ColumnType::Int { .. } => Value::Int(1 << 40),
                ColumnType::TinyInt { .. } => Value::Int(300),
                ColumnType::BigInt { .. } => Value::Int(-1),
                ColumnType::Double => Value::Bytes(b"x".to_vec()),
                _ => Value::Bytes(b"abcdefgh".to_vec()),
            };
        }
        if r < if nullable { 15 } else { 5 } {
            return Value::Null;
        }
        let n = self.rng.below(4);
        match ty {
            ColumnType::BigInt { unsigned: true } => Value::UInt(n),
            ColumnType::Double => Value::Double([0.0, -0.0, 1.5, -2.0][n as usize]),
            ColumnType::VarChar { .. } | ColumnType::Char { .. } => {
                Value::Bytes(["", "a", "a ", "ñb"][n as usize].into())
            }
            ColumnType::Binary { .. } | ColumnType::VarBinary { .. } => {
                Value::Bytes([&[][..], &[0], &[0, 1], &[1]][n as usize].to_vec())
            }
            _ => Value::Int(n as i64 - 1),
        }
    }

    fn row(&mut self, s: &MSchema) -> Vec<Value> {
        let cols: Vec<(ColumnType, bool)> = s.visible().map(|(_, c)| (c.ty, c.nullable)).collect();
        cols.into_iter().map(|(t, n)| self.value(t, n)).collect()
    }

    fn col_name(&mut self) -> String {
        self.next_col += 1;
        format!("c{}", self.next_col)
    }

    fn pick_cols(&mut self, names: &[(String, ColumnType)], max: u64) -> Vec<(String, bool)> {
        let keyable: Vec<&String> = names
            .iter()
            .filter(|(_, t)| keyable(*t))
            .map(|(n, _)| n)
            .collect();
        if keyable.is_empty() {
            return Vec::new();
        }
        let n = self.rng.range(1, max + 1).min(keyable.len() as u64);
        let mut picked: Vec<(String, bool)> = Vec::new();
        while (picked.len() as u64) < n {
            let c = keyable[self.rng.below(keyable.len() as u64) as usize].clone();
            if !picked.iter().any(|(p, _)| *p == c) {
                picked.push((c, self.rng.chance(0.3)));
            }
        }
        picked
    }

    fn column_spec(&mut self) -> ColumnSpec {
        let ty = TYPES[self.rng.below(TYPES.len() as u64) as usize];
        let nullable = self.rng.chance(0.5);
        let default = if self.rng.chance(0.4) {
            let v = self.value(ty, nullable);
            ty.coerce(&v).ok().filter(|v| nullable || *v != Value::Null)
        } else {
            None
        };
        ColumnSpec {
            name: self.col_name(),
            ty,
            nullable,
            default,
        }
    }

    fn table_spec(&mut self) -> TableSpec {
        let columns: Vec<ColumnSpec> = (0..self.rng.range(1, 5))
            .map(|_| self.column_spec())
            .collect();
        let names: Vec<(String, ColumnType)> =
            columns.iter().map(|c| (c.name.clone(), c.ty)).collect();
        let primary_key = if self.rng.chance(0.25) {
            Vec::new()
        } else {
            self.pick_cols(&names, 2)
        };
        // Las columnas de la clave primaria son NOT NULL: sin DEFAULT NULL.
        let mut columns = columns;
        for c in &mut columns {
            if primary_key.iter().any(|(n, _)| *n == c.name) && c.default == Some(Value::Null) {
                c.default = None;
            }
        }
        let indexes = (0..self.rng.below(3))
            .filter_map(|n| {
                let cols = self.pick_cols(&names, 2);
                (!cols.is_empty()).then(|| IndexSpec {
                    name: format!("i{n}"),
                    unique: self.rng.chance(0.4),
                    columns: cols,
                })
            })
            .collect();
        TableSpec {
            columns,
            primary_key,
            indexes,
        }
    }

    fn some_row(&mut self, i: usize, s: &MSchema) -> RowId {
        let rows = self.latest_rows(i, s.id);
        if !rows.is_empty() && self.rng.chance(0.8) {
            let n = self.rng.below(rows.len() as u64) as usize;
            return rows.keys().nth(n).expect("fila").clone();
        }
        if s.pk.is_empty() {
            RowId::Hidden(self.rng.below(1 << 20).to_be_bytes().to_vec())
        } else {
            let mut phys = vec![Value::Null; s.cols.len()];
            for &(p, _) in &s.pk {
                let ty = s.cols[p].ty;
                phys[p] = loop {
                    let v = self.value(ty, false);
                    if let Ok(v) = ty.coerce(&v)
                        && v != Value::Null
                    {
                        break v;
                    }
                };
            }
            RowId::Pk(tuple(&s.pk, &phys))
        }
    }

    fn gen_op(&mut self, i: usize) -> Op {
        let name = self.table_name();
        let schema = self.schema(i, &name);
        let r = self.rng.below(100);
        let Some(s) = schema else {
            return if r < 60 {
                Op::Create(name, self.table_spec())
            } else {
                Op::Insert(name, vec![Value::Int(1)])
            };
        };
        let visible: Vec<(String, ColumnType)> =
            s.visible().map(|(_, c)| (c.name.clone(), c.ty)).collect();
        match r {
            0..12 => Op::Scan(name),
            12..18 => {
                let idx = match s.indexes.len() {
                    0 => "i9".to_string(),
                    n => s.indexes[self.rng.below(n as u64) as usize].name.clone(),
                };
                Op::ScanIndex(name, idx)
            }
            18..25 => {
                let pk = match self.some_row(i, &s) {
                    RowId::Pk(k) => k.iter().map(k_value).collect(),
                    RowId::Hidden(_) => Vec::new(),
                };
                Op::Get(name, pk)
            }
            25..50 => Op::Insert(name, self.row(&s)),
            50..62 => {
                let rid = self.some_row(i, &s);
                let mut vals = self.row(&s);
                // A menudo se conserva la clave primaria.
                if let (RowId::Pk(k), true) = (&rid, self.rng.chance(0.7)) {
                    for (&(p, _), kv) in s.pk.iter().zip(k) {
                        let pos = s.visible().position(|(q, _)| q == p).expect("visible");
                        vals[pos] = k_value(kv);
                    }
                }
                Op::Update(name, rid, vals)
            }
            62..70 => Op::Delete(name, self.some_row(i, &s)),
            70..72 => Op::Create(name, self.table_spec()),
            72..74 => Op::Drop(name),
            74..77 => {
                let mut spec = self.column_spec();
                if self.rng.chance(0.1) {
                    spec.name = visible[0].0.clone();
                }
                Op::AddCol(name, spec)
            }
            77..80 => {
                let c = if self.rng.chance(0.1) {
                    "nope".to_string()
                } else {
                    visible[self.rng.below(visible.len() as u64) as usize]
                        .0
                        .clone()
                };
                Op::DropCol(name, c)
            }
            80..83 => {
                let cols = self.pick_cols(&visible, 2);
                if cols.is_empty() {
                    return Op::Scan(name);
                }
                Op::CreateIndex(
                    name,
                    IndexSpec {
                        name: format!("i{}", self.rng.below(4)),
                        unique: self.rng.chance(0.5),
                        columns: cols,
                    },
                )
            }
            _ => Op::DropIndex(name, format!("i{}", self.rng.below(4))),
        }
    }

    // ---- Ejecución --------------------------------------------------------------------

    fn key_of(&mut self, d: &TableDef, rid: &RowId) -> Result<Vec<u8>, DbError> {
        match rid {
            RowId::Hidden(k) => Ok(k.clone()),
            RowId::Pk(k) => {
                let vals: Vec<Value> = k.iter().map(k_value).collect();
                self.db().primary_key(d, &vals)
            }
        }
    }

    fn run_op(&mut self, txn: TxnId, op: &Op) -> Result<Done, DbError> {
        if let Op::Create(name, spec) = op {
            return self
                .db()
                .create_table(txn, SCHEMA, name, spec)
                .map(Done::Created);
        }
        let ddl = match op {
            Op::Drop(n) => Some(self.db().drop_table(txn, SCHEMA, n)),
            Op::AddCol(n, c) => Some(self.db().add_column(txn, SCHEMA, n, c)),
            Op::DropCol(n, c) => Some(self.db().drop_column(txn, SCHEMA, n, c)),
            Op::CreateIndex(n, s) => Some(self.db().create_index(txn, SCHEMA, n, s)),
            Op::DropIndex(n, x) => Some(self.db().drop_index(txn, SCHEMA, n, x)),
            _ => None,
        };
        if let Some(r) = ddl {
            return r.map(|()| Done::Ddl);
        }
        let name = match op {
            Op::Scan(n)
            | Op::ScanIndex(n, _)
            | Op::Get(n, _)
            | Op::Insert(n, _)
            | Op::Update(n, _, _)
            | Op::Delete(n, _) => n,
            _ => unreachable!(),
        };
        let d = self.db().table(txn, SCHEMA, name)?;
        match op {
            Op::Scan(_) => self
                .db()
                .scan(txn, &d, &[], &[], usize::MAX)
                .map(Done::Rows),
            Op::ScanIndex(_, x) => self
                .db()
                .scan_index(txn, &d, x, &[], &[], usize::MAX)
                .map(Done::Rows),
            Op::Get(_, pk) => self.db().get(txn, &d, pk).map(Done::Row),
            Op::Insert(_, vals) => self.db().insert(txn, &d, vals).map(Done::Key),
            Op::Update(_, rid, vals) => {
                let k = self.key_of(&d, rid)?;
                self.db().update(txn, &d, &k, vals).map(Done::Updated)
            }
            Op::Delete(_, rid) => {
                let k = self.key_of(&d, rid)?;
                self.db().delete(txn, &d, &k).map(Done::Deleted)
            }
            _ => unreachable!(),
        }
    }

    fn do_op(&mut self, i: usize, op: Op) -> Result<(), TxnError> {
        let txn = self.sessions[i].txn.expect("transacción");
        let r = self.run_op(txn, &op);
        if std::env::var_os("KABI_SIM_TRACE").is_some() {
            let shown = match &r {
                Ok(Done::Key(k)) => format!("ok key {k:?}"),
                Ok(Done::Updated(k)) => format!("ok updated {k:?}"),
                Ok(Done::Deleted(b)) => format!("ok deleted {b}"),
                Ok(Done::Created(id)) => format!("ok created {id}"),
                Ok(_) => "ok".to_string(),
                Err(e) => format!("err {e}"),
            };
            eprintln!("s{i} txn{txn} {op:?} -> {shown}");
        }
        let r = match r {
            Err(DbError::Txn(TxnError::Wait(_))) => {
                self.sessions[i].pending = Some(op);
                return Ok(());
            }
            Err(DbError::Txn(TxnError::Deadlock)) => {
                self.sessions[i].clear();
                return Ok(());
            }
            Err(DbError::Txn(e)) => return Err(e),
            Err(e) => Err(kind(&e)),
            Ok(d) => Ok(d),
        };
        if r.is_err() {
            self.t.rejected += 1;
            if r.as_ref().err().is_some_and(|e| e.starts_with("Dup(")) {
                self.t.duplicates += 1;
            }
            if r.as_ref().err().is_some_and(|e| e == "TableDefChanged") {
                self.t.def_changed += 1;
            }
        }
        self.check(i, op, r);
        Ok(())
    }

    /// Compara el resultado con el modelo y, si salió bien, lo aplica a la sesión.
    fn check(&mut self, i: usize, op: Op, got: Result<Done, String>) {
        let name = match &op {
            Op::Scan(n)
            | Op::ScanIndex(n, _)
            | Op::Get(n, _)
            | Op::Insert(n, _)
            | Op::Update(n, _, _)
            | Op::Delete(n, _)
            | Op::Create(n, _)
            | Op::Drop(n)
            | Op::AddCol(n, _)
            | Op::DropCol(n, _)
            | Op::CreateIndex(n, _)
            | Op::DropIndex(n, _) => n.clone(),
        };
        let schema = self.schema(i, &name);
        let read_ts = self.sessions[i].read_ts;
        if let Op::Create(_, spec) = &op {
            match (schema, got) {
                (Some(_), Err(e)) => assert_eq!(e, "TableExists"),
                (None, Ok(Done::Created(id))) => {
                    let mut cols: Vec<MCol> = spec
                        .columns
                        .iter()
                        .map(|c| MCol {
                            name: c.name.clone(),
                            ty: c.ty,
                            nullable: c.nullable,
                            missing: Value::Null,
                            dropped: false,
                        })
                        .collect();
                    let pos = |n: &str| cols.iter().position(|c| c.name == n).expect("columna");
                    let pk: Vec<(usize, bool)> =
                        spec.primary_key.iter().map(|(n, d)| (pos(n), *d)).collect();
                    let indexes = spec
                        .indexes
                        .iter()
                        .map(|x| MIndex {
                            name: x.name.clone(),
                            unique: x.unique,
                            cols: x.columns.iter().map(|(n, d)| (pos(n), *d)).collect(),
                            created: None,
                        })
                        .collect();
                    for &(p, _) in &pk {
                        cols[p].nullable = false;
                    }
                    let s = &mut self.sessions[i];
                    s.own_schema.insert(
                        name,
                        Some(MSchema {
                            id,
                            cols,
                            pk,
                            indexes,
                        }),
                    );
                    s.wrote = true;
                    self.t.ddl += 1;
                }
                (s, Ok(_)) => panic!("CREATE TABLE {name}: el modelo esperaba {s:?}"),
                (None, Err(e)) => panic!("CREATE TABLE {name} falla: {e}"),
            }
            return;
        }
        let Some(mut s) = schema else {
            match got {
                Err(e) => assert_eq!(e, "NoSuchTable", "{op:?}"),
                Ok(_) => panic!("{op:?} sobre una tabla que no existe"),
            }
            return;
        };
        let expected: Result<(), String> = match &op {
            Op::Scan(_) => {
                let want: Vec<Vec<Value>> = self
                    .snapshot_rows(i, s.id)
                    .values()
                    .map(|r| s.render(r))
                    .collect();
                let Ok(Done::Rows(rows)) = got else {
                    panic!("recorrido de {name}: {:?}", got.err())
                };
                let vals: Vec<Vec<Value>> = rows.into_iter().map(|(_, v)| v).collect();
                assert_eq!(vals, want, "recorrido de {name}");
                self.t.reads += 1;
                return;
            }
            Op::ScanIndex(_, x) => {
                let Some(idx) = s.indexes.iter().find(|ix| ix.name == *x) else {
                    assert_eq!(got.err(), Some(format!("NoSuchIndex({x})")));
                    return;
                };
                if idx.created.is_some_and(|ts| ts > read_ts) {
                    assert_eq!(got.err().as_deref(), Some("TableDefChanged"), "{op:?}");
                    return;
                }
                let mut want: Vec<(Vec<K>, RowId, Vec<Value>)> = self
                    .snapshot_rows(i, s.id)
                    .into_iter()
                    .map(|(rid, r)| (tuple(&idx.cols, &s.render_phys(&r)), rid, s.render(&r)))
                    .collect();
                want.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
                let Ok(Done::Rows(rows)) = got else {
                    panic!("recorrido de {name}.{x}: {:?}", got.err())
                };
                let vals: Vec<Vec<Value>> = rows.into_iter().map(|(_, v)| v).collect();
                let want: Vec<Vec<Value>> = want.into_iter().map(|w| w.2).collect();
                assert_eq!(vals, want, "recorrido de {name} por {x}");
                self.t.reads += 1;
                return;
            }
            Op::Get(_, pk) => {
                if let Some(e) = key_error(&s, pk) {
                    assert_eq!(got.err(), Some(e), "{op:?}");
                    return;
                }
                let mut phys = vec![Value::Null; s.cols.len()];
                for (&(p, _), v) in s.pk.iter().zip(pk) {
                    phys[p] = s.cols[p].ty.coerce(v).expect("clave válida");
                }
                let rid = RowId::Pk(tuple(&s.pk, &phys));
                let want = self.snapshot_rows(i, s.id).get(&rid).map(|r| s.render(r));
                let Ok(Done::Row(row)) = got else {
                    panic!("lectura de {name}: {:?}", got.err())
                };
                assert_eq!(row, want, "lectura de {name} {pk:?}");
                self.t.reads += 1;
                return;
            }
            Op::Insert(_, vals) => {
                let rows = self.latest_rows(i, s.id);
                let r = s.physical(vals).and_then(|phys| {
                    let rid = s.row_id(&phys);
                    if rid.as_ref().is_some_and(|r| rows.contains_key(r)) {
                        return Err("Dup(PRIMARY)".into());
                    }
                    for idx in &s.indexes {
                        if let Some(clash) = unique_clash(&s, idx, &rows, &phys, None) {
                            return Err(clash);
                        }
                    }
                    Ok((rid, phys))
                });
                match (r, got) {
                    (Ok((rid, phys)), Ok(Done::Key(k))) => {
                        let rid = rid.unwrap_or(RowId::Hidden(k));
                        let sess = &mut self.sessions[i];
                        sess.own_rows.insert((s.id, rid), Some(phys));
                        sess.wrote = true;
                        self.t.dml += 1;
                        return;
                    }
                    (Ok(_), got) => panic!("INSERT en {name}: {:?}", got.err()),
                    (Err(e), got) => {
                        assert_eq!(got.err(), Some(e), "INSERT en {name} {vals:?}");
                        return;
                    }
                }
            }
            Op::Update(_, rid, vals) => {
                if let Some(e) = rid_error(&s, rid) {
                    assert_eq!(got.err(), Some(e), "{op:?}");
                    return;
                }
                let rid = &canon(&s, rid);
                let rows = self.latest_rows(i, s.id);
                let r = s.physical(vals).and_then(|phys| {
                    let Some(old) = rows.get(rid) else {
                        return Ok(None);
                    };
                    let new_rid = s.row_id(&phys).unwrap_or_else(|| rid.clone());
                    if new_rid != *rid && rows.contains_key(&new_rid) {
                        return Err("Dup(PRIMARY)".into());
                    }
                    let old_phys = s.render_phys(old);
                    for idx in &s.indexes {
                        if let Some(clash) =
                            unique_clash(&s, idx, &rows, &phys, Some((rid, &old_phys)))
                        {
                            return Err(clash);
                        }
                    }
                    Ok(Some((new_rid, phys)))
                });
                match (r, got) {
                    (Ok(None), Ok(Done::Updated(None))) => {}
                    (Ok(Some((new_rid, phys))), Ok(Done::Updated(Some(_)))) => {
                        let sess = &mut self.sessions[i];
                        sess.own_rows.insert((s.id, rid.clone()), None);
                        sess.own_rows.insert((s.id, new_rid), Some(phys));
                        sess.wrote = true;
                        self.t.dml += 1;
                    }
                    (Err(e), got) => assert_eq!(got.err(), Some(e), "UPDATE en {name}"),
                    (want, got) => panic!(
                        "UPDATE en {name}: modelo {:?}, motor {:?}",
                        want.map(|w| w.is_some()),
                        got.map(|g| matches!(g, Done::Updated(Some(_))))
                    ),
                }
                return;
            }
            Op::Delete(_, rid) => {
                if let Some(e) = rid_error(&s, rid) {
                    assert_eq!(got.err(), Some(e), "{op:?}");
                    return;
                }
                let rid = &canon(&s, rid);
                let existed = self.latest_rows(i, s.id).contains_key(rid);
                let Ok(Done::Deleted(b)) = got else {
                    panic!("DELETE en {name}: {:?}", got.err())
                };
                assert_eq!(b, existed, "DELETE en {name} {rid:?}");
                if existed {
                    let sess = &mut self.sessions[i];
                    sess.own_rows.insert((s.id, rid.clone()), None);
                    sess.wrote = true;
                    self.t.dml += 1;
                }
                return;
            }
            Op::Drop(_) => {
                assert!(got.is_ok(), "DROP TABLE {name}: {:?}", got.err());
                self.sessions[i].own_schema.insert(name.clone(), None);
                Ok(())
            }
            Op::AddCol(_, c) => {
                if s.column(&c.name).is_some() {
                    Err(format!("DuplicateColumn({})", c.name))
                } else {
                    let missing = match (&c.default, c.nullable) {
                        (Some(v), _) => v.clone(),
                        (None, true) => Value::Null,
                        (None, false) => c.ty.implicit_default(),
                    };
                    s.cols.push(MCol {
                        name: c.name.clone(),
                        ty: c.ty,
                        nullable: c.nullable,
                        missing,
                        dropped: false,
                    });
                    Ok(())
                }
            }
            Op::DropCol(_, c) => match s.column(c) {
                None => Err(format!("NoSuchColumn({c})")),
                Some(_) if s.visible().count() == 1 => Err("LastColumn".into()),
                Some(p)
                    if s.pk
                        .iter()
                        .chain(s.indexes.iter().flat_map(|x| &x.cols))
                        .any(|&(q, _)| q == p) =>
                {
                    Err(format!("ColumnInIndex({c})"))
                }
                Some(p) => {
                    s.cols[p].dropped = true;
                    Ok(())
                }
            },
            Op::CreateIndex(_, spec) => {
                let missing = spec.columns.iter().find(|(n, _)| s.column(n).is_none());
                if s.indexes.iter().any(|x| x.name == spec.name) {
                    Err(format!("DuplicateIndex({})", spec.name))
                } else if let Some((n, _)) = missing {
                    Err(format!("NoSuchColumn({n})"))
                } else if self.snapshot_rows(i, s.id) != self.latest_rows(i, s.id) {
                    Err("TableDefChanged".into())
                } else {
                    let cols: Vec<(usize, bool)> = spec
                        .columns
                        .iter()
                        .map(|(n, d)| (s.column(n).expect("visible"), *d))
                        .collect();
                    let idx = MIndex {
                        name: spec.name.clone(),
                        unique: spec.unique,
                        cols,
                        created: None,
                    };
                    let rows = self.latest_rows(i, s.id);
                    let mut seen = BTreeMap::new();
                    let mut dup = false;
                    for (rid, r) in &rows {
                        let phys = s.render_phys(r);
                        let t = tuple(&idx.cols, &phys);
                        let has_null = idx.cols.iter().any(|&(p, _)| phys[p] == Value::Null);
                        let key = if idx.unique && !has_null {
                            (t, None)
                        } else {
                            (t, Some(rid.clone()))
                        };
                        dup |= seen.insert(key, ()).is_some();
                    }
                    if dup {
                        Err(format!("Dup({})", spec.name))
                    } else {
                        s.indexes.push(idx);
                        Ok(())
                    }
                }
            }
            Op::DropIndex(_, x) => match s.indexes.iter().position(|ix| ix.name == *x) {
                None => Err(format!("NoSuchIndex({x})")),
                Some(p) => {
                    s.indexes.remove(p);
                    Ok(())
                }
            },
            Op::Create(..) => unreachable!(),
        };
        // DDL sobre una tabla existente.
        match (expected, got) {
            (Ok(()), Ok(_)) => {
                if !matches!(op, Op::Drop(_)) {
                    self.sessions[i].own_schema.insert(name, Some(s));
                }
                self.sessions[i].wrote = true;
                self.t.ddl += 1;
            }
            (Err(e), got) => assert_eq!(got.err(), Some(e), "{op:?}"),
            (Ok(()), Err(e)) => panic!("{op:?} falla: {e}"),
        }
    }

    fn step_session(&mut self, i: usize) -> Result<(), TxnError> {
        let Some(txn) = self.sessions[i].txn else {
            let txn = self.db().begin().map_err(unwrap_txn)?;
            let read_ts = self.db().txn_manager().read_ts(txn).expect("activa");
            self.sessions[i] = Session {
                txn: Some(txn),
                read_ts,
                ..Session::default()
            };
            return Ok(());
        };
        if let Some(op) = self.sessions[i].pending.take() {
            if self.rng.chance(0.1) {
                self.t.give_ups += 1;
                self.db().rollback(txn).map_err(unwrap_txn)?;
                self.sessions[i].clear();
                return Ok(());
            }
            return self.do_op(i, op);
        }
        match self.rng.below(100) {
            0..86 => {
                let op = self.gen_op(i);
                self.do_op(i, op)
            }
            86..96 => self.commit(i),
            _ => {
                self.db().rollback(txn).map_err(unwrap_txn)?;
                self.sessions[i].clear();
                Ok(())
            }
        }
    }

    fn apply(&self, i: usize, ts: Ts) -> State {
        let mut next = self.latest().clone();
        let s = &self.sessions[i];
        for (name, sch) in &s.own_schema {
            match sch {
                Some(sch) => {
                    let mut sch = sch.clone();
                    for x in &mut sch.indexes {
                        x.created.get_or_insert(ts);
                    }
                    next.schemas.insert(name.clone(), sch);
                }
                None => {
                    next.schemas.remove(name);
                }
            }
        }
        for ((id, rid), v) in &s.own_rows {
            let rows = next.rows.entry(*id).or_default();
            match v {
                Some(v) => {
                    rows.insert(rid.clone(), v.clone());
                }
                None => {
                    rows.remove(rid);
                }
            }
        }
        next
    }

    fn commit(&mut self, i: usize) -> Result<(), TxnError> {
        let txn = self.sessions[i].txn.expect("transacción");
        match self.db().commit(txn) {
            Ok(ts) => {
                if self.sessions[i].wrote {
                    assert!(ts > self.history.last().expect("historia").0);
                    let next = self.apply(i, ts);
                    self.history.push((ts, next));
                }
                self.sessions[i].clear();
                Ok(())
            }
            Err(e) => {
                if self.sessions[i].wrote {
                    self.ambiguous = Some(self.apply(i, 0));
                }
                Err(unwrap_txn(e))
            }
        }
    }

    fn verify(&mut self) -> Result<(), TxnError> {
        let db = self.db();
        let txn = db.begin().map_err(unwrap_txn)?;
        let report = match db.verify(txn) {
            Ok(r) => r,
            // Un fallo de E/S (un fsync al desalojar páginas) no es una incoherencia.
            Err(DbError::Txn(e)) => return Err(e),
            Err(e) => panic!("verificación: {e}"),
        };
        db.rollback(txn).map_err(unwrap_txn)?;
        self.t.verified_entries += report.entries as u64;
        Ok(())
    }

    /// Estado del motor en el mismo formato que [`State::summary`].
    fn engine_summary(db: &mut Database<SimDisk>) -> Summary {
        let txn = db.begin().expect("begin");
        let mut out = Summary::new();
        for (schema, name) in db.tables(txn).expect("tablas") {
            assert_eq!(schema, SCHEMA);
            let d = db.table(txn, SCHEMA, &name).expect("tabla");
            let rows = db.scan(txn, &d, &[], &[], usize::MAX).expect("scan");
            out.insert(
                name,
                (
                    d.id,
                    d.visible().map(|(_, c)| c.name.clone()).collect(),
                    d.secondary.iter().map(|x| x.name.clone()).collect(),
                    rows.into_iter().map(|(_, v)| v).collect(),
                ),
            );
        }
        db.rollback(txn).expect("rollback");
        out
    }

    fn crash(&mut self) {
        self.t.crashes += 1;
        let db = self.db.take().expect("abierta");
        self.t.absorb(db.stats());
        let (mut data, mut dw, mut wal, mut control) = db.into_store().into_disks();
        for disk in data.iter_mut().chain([&mut dw, &mut wal, &mut control]) {
            if self.rng.chance(0.5) {
                disk.crash_reordered(&mut self.rng, SECTOR);
            } else {
                disk.crash(&mut self.rng);
            }
        }
        let store = Store::open(self.cfg.clone(), data, dw, wal, control, self.rng.fork())
            .unwrap_or_else(|e| panic!("la recuperación falla: {e}"));
        let mut db = Database::open(store).unwrap_or_else(|e| panic!("abrir tras caída: {e}"));
        db.txn_manager().check().expect("estructura tras recuperar");
        let got = Self::engine_summary(&mut db);
        let latest = self.latest().clone();
        let state = if got == latest.summary() {
            if self.ambiguous.take().is_some() {
                self.t.ambiguous_lost += 1;
            }
            latest
        } else {
            match self.ambiguous.take() {
                Some(a) if a.summary() == got => {
                    self.t.ambiguous_kept += 1;
                    a
                }
                _ => panic!(
                    "tras la caída el estado no es el confirmado:\nmodelo {:?}\nmotor  {:?}",
                    latest.summary(),
                    got
                ),
            }
        };
        self.db = Some(db);
        self.history = vec![(0, state)];
        for s in &mut self.sessions {
            s.clear();
        }
        if self.verify().is_err() {
            // Fallo de E/S inyectado antes de la caída y aún pendiente: otra caída.
            self.t.io_failures += 1;
            self.crash();
        }
    }

    fn step(&mut self) -> Result<(), TxnError> {
        match self.rng.below(1000) {
            0..20 => {
                self.db().txn_manager().store_mut().checkpoint()?;
            }
            20..30 => {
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
            30..38 => self.crash(),
            38..48 => self.verify()?,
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
        for i in 0..self.sessions.len() {
            if let Some(txn) = self.sessions[i].txn
                && self.db().rollback(txn).is_err()
            {
                break;
            }
        }
        self.crash();
        let db = self.db.take().expect("abierta");
        self.t.absorb(db.stats());
        self.t
    }
}

impl MSchema {
    /// Valores físicos completos (con `missing` en las columnas añadidas después).
    fn render_phys(&self, phys: &[Value]) -> Vec<Value> {
        self.cols
            .iter()
            .enumerate()
            .map(|(i, c)| phys.get(i).cloned().unwrap_or_else(|| c.missing.clone()))
            .collect()
    }
}

/// Error de clave única que daría el motor al escribir `phys` (sustituyendo a la fila
/// `old`, si es un `UPDATE`).
fn unique_clash(
    s: &MSchema,
    idx: &MIndex,
    rows: &Rows,
    phys: &[Value],
    old: Option<(&RowId, &Vec<Value>)>,
) -> Option<String> {
    if !idx.unique || idx.cols.iter().any(|&(p, _)| phys[p] == Value::Null) {
        return None;
    }
    let t = tuple(&idx.cols, phys);
    if let Some((_, old_phys)) = old {
        let old_null = idx.cols.iter().any(|&(p, _)| old_phys[p] == Value::Null);
        if !old_null && tuple(&idx.cols, old_phys) == t {
            return None;
        }
    }
    let clash = rows.iter().any(|(rid, r)| {
        old.is_none_or(|(o, _)| o != rid) && tuple(&idx.cols, &s.render_phys(r)) == t
    });
    clash.then(|| format!("Dup({})", idx.name))
}

/// Error que da el motor al codificar una clave primaria con esos valores (generados,
/// quizá, para otra tabla con el mismo nombre).
fn key_error(s: &MSchema, pk: &[Value]) -> Option<String> {
    if s.pk.is_empty() {
        return Some("HiddenKey".into());
    }
    if pk.len() != s.pk.len() {
        return Some("ColumnCount".into());
    }
    s.pk.iter().zip(pk).find_map(|(&(p, _), v)| {
        let c = &s.cols[p];
        c.ty.coerce(v).is_err().then(|| format!("Type({})", c.name))
    })
}

fn rid_error(s: &MSchema, rid: &RowId) -> Option<String> {
    match rid {
        RowId::Hidden(_) => None,
        RowId::Pk(k) => key_error(s, &k.iter().map(k_value).collect::<Vec<_>>()),
    }
}

/// La identidad de la fila con los valores normalizados por el esquema actual (la
/// operación pudo generarse para otra tabla con el mismo nombre).
fn canon(s: &MSchema, rid: &RowId) -> RowId {
    match rid {
        RowId::Hidden(_) => rid.clone(),
        RowId::Pk(k) => {
            let mut phys = vec![Value::Null; s.cols.len()];
            for (&(p, _), kv) in s.pk.iter().zip(k) {
                phys[p] = s.cols[p].ty.coerce(&k_value(kv)).expect("validada");
            }
            RowId::Pk(tuple(&s.pk, &phys))
        }
    }
}

fn unwrap_txn(e: DbError) -> TxnError {
    match e {
        DbError::Txn(e) => e,
        e => panic!("error inesperado: {e}"),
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
fn catalog_and_rows_are_consistent_and_durable() {
    let mut total = Totals::default();
    for seed in seeds() {
        let t = std::panic::catch_unwind(|| Sim::new(seed).run())
            .unwrap_or_else(|_| panic!("falla la semilla {seed} (KABI_SIM_SEED={seed})"));
        total.add(&t);
    }
    println!("{total:#?}");
    assert!(total.ddl > 0 && total.dml > 0 && total.reads > 0);
}
