//! Simulación determinista del catálogo, el DDL y el DML con caídas.
//!
//! Varias sesiones intercalan transacciones que crean y borran tablas, añaden y quitan
//! columnas, crean y borran índices, e insertan, actualizan, borran y leen filas (por
//! clave primaria, recorriendo la tabla o por un índice). Hay tipos exactos y de fecha
//! (`DECIMAL`, `DATE`, `DATETIME`, `TIMESTAMP`, `TIME`, `YEAR`) y texto con
//! `utf8mb4_0900_ai_ci` (donde `a` = `Á` y `ss` = `ß` chocan en una clave única). Los
//! valores salen de dominios pequeños para forzar claves duplicadas, y a veces son
//! incorrectos (fuera de rango, demasiado largos, `NULL` en `NOT NULL`). Las tablas
//! borradas van a la papelera, de donde `UNDROP` las saca (a veces con otro nombre), y
//! el esquema se puede borrar (todas sus tablas a la papelera) y volver a crear. La
//! purga, por timestamp o por retención en milisegundos, vacía la papelera hasta el
//! horizonte. Una operación que debe esperar un bloqueo,
//! de fila o de metadatos, se repite más tarde o la sesión se rinde. Además hay
//! checkpoints, `fsync` fallidos y caídas.
//!
//! El modelo guarda cada fila con sus valores físicos (una posición por columna que
//! existía al escribirla) y la presenta con la definición actual, como el motor. Se
//! comprueba que:
//!
//! - los `CHECK` (rangos, `<>`, `IS NOT NULL` y comparaciones entre columnas) se
//!   imponen, se añaden validando o sin validar, se quitan, se dejan de imponer y se
//!   validan en línea como predice un modelo con su propia semántica, también tras una
//!   caída; y cada `CHECK` fiable se cumple en todas las filas (lo comprueba
//!   [`Database::verify`]);
//! - cada sentencia da el resultado o el error que predice el modelo, y un error no
//!   deja nada a medias;
//! - las lecturas de la instantánea, también por índice, ven el estado confirmado en su
//!   timestamp más lo propio, presentado con la definición actual;
//! - leer por un índice creado después de la instantánea da `TableDefChanged`;
//! - [`Database::verify`] encuentra cada índice idéntico a sus filas;
//! - la papelera tiene las tablas que predice el modelo, en su orden, y la purga elimina
//!   justo las borradas hasta el horizonte (salvo las bloqueadas por un `UNDROP` en
//!   curso);
//! - a veces, y al final, se abortan las sesiones y se purga todo: no queda ninguna
//!   versión, y cada página está en un árbol vivo o en la lista libre;
//! - tras una caída, el catálogo y las filas son los confirmados (más, si un `fsync` de
//!   commit falló, quizá esa transacción entera);
//! - tras purgarlo todo, el directorio de claves tiene exactamente las de los árboles
//!   vivos y la del esquema si existe, ninguna retirada, y la vista del estado de los
//!   borrados no tiene nada esperando a la purga; tras un checkpoint, todo borrado está
//!   completo (o es de un almacén sin cifrar).
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una sola.

use kabi_catalog::{
    CATALOG_ROOT, CheckSpec, ColumnSpec, Database, DbError, IndexSpec, PurgeState, TableDef,
    TableSpec, Validate,
};
use kabi_expr::{BinOp, Expr, IsWhat, Lit, UnOp};
use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BTree, BufferConfig, PageId, Store};
use kabi_txn::local::{STATUS_ROOT, VERSIONS_ROOT};
use kabi_txn::{Ts, TxnError, TxnId};
use kabi_types::{Collation, ColumnType, Value};
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};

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
    Enc(Enc),
}

/// Valor que se compara por su codificación de clave (decimales, fechas y texto con
/// `utf8mb4_0900_ai_ci`, donde valores distintos pueden ser iguales); guarda el valor
/// original para poder volver a escribirlo.
#[derive(Debug, Clone)]
struct Enc(Vec<u8>, Value);

impl PartialEq for Enc {
    fn eq(&self, o: &Self) -> bool {
        self.0 == o.0
    }
}

impl Eq for Enc {}

impl PartialOrd for Enc {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl Ord for Enc {
    fn cmp(&self, o: &Self) -> Ordering {
        self.0.cmp(&o.0)
    }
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

fn kv(ty: ColumnType, v: &Value) -> Kv {
    let ai_ci = ty.collation() == Some(Collation::Utf8mb4AiCi);
    match v {
        Value::Null => Kv::Null,
        Value::Int(n) => Kv::Int(*n),
        Value::UInt(n) => Kv::UInt(*n),
        Value::Bytes(b) if !ai_ci => Kv::Bytes(b.clone()),
        Value::Double(_) => panic!("sin coma flotante en claves"),
        // La intercalación se modela con los pesos de la UCA, no con la clave del motor.
        Value::Bytes(b) => {
            let mut out = Vec::new();
            kabi_types::uca::sort_key(std::str::from_utf8(b).expect("utf-8"), &mut out);
            Kv::Enc(Enc(out, v.clone()))
        }
        v => {
            let mut out = Vec::new();
            kabi_types::key::encode(&mut out, ty, v, false);
            Kv::Enc(Enc(out, v.clone()))
        }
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
        Kv::Enc(e) => e.1.clone(),
    }
}

fn tuple(s: &MSchema, cols: &[(usize, bool)], phys: &[Value]) -> Vec<K> {
    cols.iter()
        .map(|&(p, desc)| {
            let v = kv(s.cols[p].ty, &phys[p]);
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

/// Forma de un `CHECK` del modelo, con su propia semántica (no la del evaluador).
#[derive(Debug, Clone, PartialEq)]
enum Form {
    /// `c BETWEEN lo AND hi`.
    Range(String, i64, i64),
    /// `c <> k`.
    Ne(String, i64),
    /// `c IS NOT NULL`.
    NotNull(String),
    /// `a <> b`.
    Ne2(String, String),
}

impl Form {
    fn text(&self) -> String {
        match self {
            Form::Range(c, lo, hi) => format!("`{c}` BETWEEN {lo} AND {hi}"),
            Form::Ne(c, k) => format!("`{c}` <> {k}"),
            Form::NotNull(c) => format!("`{c}` IS NOT NULL"),
            Form::Ne2(a, b) => format!("`{a}` <> `{b}`"),
        }
    }

    /// La forma de una expresión generada por [`Form::text`].
    fn of(e: &Expr) -> Form {
        fn int(e: &Expr) -> i64 {
            match e {
                Expr::Lit(Lit::Int(n)) => *n,
                Expr::Unary(UnOp::Neg, x) => -int(x),
                e => panic!("literal {e:?}"),
            }
        }
        fn col(e: &Expr) -> String {
            match e {
                Expr::Col(c) => c.clone(),
                e => panic!("columna {e:?}"),
            }
        }
        match e {
            Expr::Between {
                e,
                lo,
                hi,
                negated: false,
            } => Form::Range(col(e), int(lo), int(hi)),
            Expr::Binary(BinOp::Ne, a, b) => match &**b {
                Expr::Col(_) => Form::Ne2(col(a), col(b)),
                _ => Form::Ne(col(a), int(b)),
            },
            Expr::Is(c, IsWhat::Null, true) => Form::NotNull(col(c)),
            e => panic!("forma {e:?}"),
        }
    }

    fn cols(&self) -> Vec<&str> {
        match self {
            Form::Range(c, ..) | Form::Ne(c, _) | Form::NotNull(c) => vec![c],
            Form::Ne2(a, b) => vec![a, b],
        }
    }

    /// `false` si la fila (valores físicos completos) no la cumple: el resultado es
    /// falso, no desconocido.
    fn holds(&self, s: &MSchema, phys: &[Value]) -> bool {
        let v = |c: &str| &phys[s.column(c).expect("columna del CHECK")];
        let int = |v: &Value| match v {
            Value::Null => None,
            Value::Int(n) => Some(i128::from(*n)),
            Value::UInt(n) => Some(i128::from(*n)),
            v => panic!("valor entero {v:?}"),
        };
        match self {
            Form::NotNull(c) => *v(c) != Value::Null,
            Form::Range(c, lo, hi) => {
                int(v(c)).is_none_or(|x| i128::from(*lo) <= x && x <= i128::from(*hi))
            }
            Form::Ne(c, k) => int(v(c)).is_none_or(|x| x != i128::from(*k)),
            Form::Ne2(a, b) => match (int(v(a)), int(v(b))) {
                (Some(x), Some(y)) => x != y,
                _ => true,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct MCheck {
    name: String,
    form: Form,
    enforced: bool,
    trusted: bool,
    /// Timestamp del commit que la impuso por última vez; `None` mientras es propio.
    created: Option<Ts>,
}

#[derive(Debug, Clone, PartialEq)]
struct MSchema {
    id: u64,
    cols: Vec<MCol>,
    pk: Vec<(usize, bool)>,
    indexes: Vec<MIndex>,
    checks: Vec<MCheck>,
}

/// Tipos enteros sobre los que se generan `CHECK` con valores.
fn int_like(ty: ColumnType) -> bool {
    matches!(
        ty,
        ColumnType::Int { .. }
            | ColumnType::BigInt { .. }
            | ColumnType::TinyInt { .. }
            | ColumnType::Year
    )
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
        (!self.pk.is_empty()).then(|| RowId::Pk(tuple(self, &self.pk, phys)))
    }

    /// Primer `CHECK` impuesto que la fila no cumple, con el error del motor.
    fn check_error(&self, phys: &[Value]) -> Option<String> {
        self.checks
            .iter()
            .find(|c| c.enforced && !c.form.holds(self, phys))
            .map(|c| format!("Check({})", c.name))
    }

    fn check_pos(&self, name: &str) -> Option<usize> {
        self.checks
            .iter()
            .position(|c| kabi_types::uca::equal(&c.name, name))
    }
}

type Rows = BTreeMap<RowId, Vec<Value>>;

/// Tabla en la papelera.
#[derive(Debug, Clone)]
struct MBin {
    name: String,
    def: MSchema,
    /// Timestamp del commit del borrado (0 mientras es propio).
    dropped: Ts,
}

#[derive(Debug, Clone)]
struct State {
    schemas: BTreeMap<String, MSchema>,
    rows: BTreeMap<u64, Rows>,
    /// La papelera, de la tabla borrada antes a la más reciente.
    bin: Vec<MBin>,
    /// Si existe el esquema [`SCHEMA`].
    db_exists: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            schemas: BTreeMap::new(),
            rows: BTreeMap::new(),
            bin: Vec::new(),
            db_exists: true,
        }
    }
}

/// `CHECK` de una tabla: nombre, impuesto y fiable.
type Checks = Vec<(String, bool, bool)>;

/// Por tabla, su id, columnas visibles, índices, `CHECK` y filas presentadas.
type Tables = BTreeMap<String, (u64, Vec<String>, Vec<String>, Checks, Vec<Vec<Value>>)>;

/// Lo que se compara tras una caída: las tablas, la papelera (nombre e id, la más vieja
/// primero) y si existe el esquema.
type Summary = (Tables, Vec<(String, u64)>, bool);

impl State {
    fn summary(&self) -> Summary {
        let tables = self
            .schemas
            .iter()
            .map(|(n, s)| {
                let rows = self.rows.get(&s.id).cloned().unwrap_or_default();
                (
                    n.clone(),
                    (
                        s.id,
                        s.visible().map(|(_, c)| c.name.clone()).collect(),
                        s.indexes.iter().map(|i| i.name.clone()).collect(),
                        s.checks
                            .iter()
                            .map(|c| (c.name.clone(), c.enforced, c.trusted))
                            .collect(),
                        rows.values().map(|r| s.render(r)).collect(),
                    ),
                )
            })
            .collect();
        let bin = self
            .bin
            .iter()
            .map(|b| (b.name.clone(), b.def.id))
            .collect();
        (tables, bin, self.db_exists)
    }
}

#[derive(Debug, Clone)]
enum Op {
    Scan(String),
    ScanIndex(String, String),
    Get(String, Vec<Value>),
    Insert(String, Vec<Value>),
    /// Varias filas en una sola sentencia atómica: todas o ninguna.
    InsertMany(String, Vec<Vec<Value>>),
    Update(String, RowId, Vec<Value>),
    Delete(String, RowId),
    Create(String, TableSpec),
    /// `DROP TABLE`, con `PURGE` si el segundo campo es cierto.
    Drop(String, bool),
    /// `UNDROP TABLE`, quizá con otro nombre.
    Undrop(String, Option<String>),
    CreateSchema,
    DropSchema,
    AddCol(String, ColumnSpec),
    DropCol(String, String),
    CreateIndex(String, IndexSpec),
    DropIndex(String, String),
    AddCheck(String, CheckSpec, Validate),
    DropCheck(String, String),
    /// `ALTER CHECK nombre [NOT] ENFORCED`.
    AlterCheck(String, String, bool, Validate),
    ValidateCheck(String, String),
}

#[derive(Debug, Default)]
struct Session {
    txn: Option<TxnId>,
    read_ts: Ts,
    own_schema: BTreeMap<String, Option<MSchema>>,
    own_rows: BTreeMap<(u64, RowId), Option<Vec<Value>>>,
    /// Si creó o borró el esquema.
    own_db: Option<bool>,
    /// Tablas que mandó a la papelera.
    bin_added: Vec<MBin>,
    /// Tablas confirmadas en la papelera que sacó.
    bin_removed: BTreeSet<u64>,
    /// Tablas de la papelera cuyo bloqueo exclusivo de metadatos tiene (la purga las
    /// salta).
    bin_locked: BTreeSet<u64>,
    /// Tablas de la papelera que eligió un `UNDROP` al quedarse esperando: quizá ya
    /// tenga su bloqueo (si esperaba una fila) o quizá no (si esperaba ese bloqueo).
    bin_maybe_locked: BTreeSet<u64>,
    /// `CHECK` que validó (tabla y nombre): se aplican sobre la definición confirmada
    /// al confirmar, porque dos validaciones de la misma tabla no se excluyen.
    trusted: BTreeSet<(u64, String)>,
    wrote: bool,
    pending: Option<Op>,
    /// Puntos de guardado con nombre, del más viejo al más nuevo, con lo propio en ese
    /// punto. Los bloqueos no vuelven atrás.
    savepoints: Vec<(String, Own)>,
}

/// Lo que una transacción ha hecho, tal como lo restaura volver a un punto de guardado.
#[derive(Debug, Clone, Default)]
struct Own {
    schema: BTreeMap<String, Option<MSchema>>,
    rows: BTreeMap<(u64, RowId), Option<Vec<Value>>>,
    db: Option<bool>,
    bin_added: Vec<MBin>,
    bin_removed: BTreeSet<u64>,
    trusted: BTreeSet<(u64, String)>,
}

impl Session {
    fn own(&self) -> Own {
        Own {
            schema: self.own_schema.clone(),
            rows: self.own_rows.clone(),
            db: self.own_db,
            bin_added: self.bin_added.clone(),
            bin_removed: self.bin_removed.clone(),
            trusted: self.trusted.clone(),
        }
    }

    fn restore(&mut self, o: Own) {
        self.own_schema = o.schema;
        self.own_rows = o.rows;
        self.own_db = o.db;
        self.bin_added = o.bin_added;
        self.bin_removed = o.bin_removed;
        self.trusted = o.trusted;
    }
}

/// Marca fiables los `CHECK` validados de `s`.
fn patch_trust(s: &mut MSchema, trusted: &BTreeSet<(u64, String)>) {
    for c in &mut s.checks {
        if c.enforced && trusted.contains(&(s.id, c.name.clone())) {
            c.trusted = true;
        }
    }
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
    undrops: u64,
    renamed_undrops: u64,
    schema_drops: u64,
    purges: u64,
    purged_tables: u64,
    full_checks: u64,
    ai_ci_duplicates: u64,
    shredded_purges: u64,
    multi_inserts: u64,
    statements_undone: u64,
    savepoints: u64,
    savepoint_rollbacks: u64,
    savepoint_releases: u64,
    missing_savepoints: u64,
    checks_created: u64,
    checks_deferred: u64,
    check_violations: u64,
    checks_validated: u64,
    validations_failed: u64,
    checks_altered: u64,
    checks_verified: u64,
    rows_rejected_by_check: u64,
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
        self.undrops += o.undrops;
        self.renamed_undrops += o.renamed_undrops;
        self.schema_drops += o.schema_drops;
        self.purges += o.purges;
        self.purged_tables += o.purged_tables;
        self.full_checks += o.full_checks;
        self.ai_ci_duplicates += o.ai_ci_duplicates;
        self.shredded_purges += o.shredded_purges;
        self.multi_inserts += o.multi_inserts;
        self.statements_undone += o.statements_undone;
        self.savepoints += o.savepoints;
        self.savepoint_rollbacks += o.savepoint_rollbacks;
        self.savepoint_releases += o.savepoint_releases;
        self.missing_savepoints += o.missing_savepoints;
        self.checks_created += o.checks_created;
        self.checks_deferred += o.checks_deferred;
        self.check_violations += o.check_violations;
        self.checks_validated += o.checks_validated;
        self.validations_failed += o.validations_failed;
        self.checks_altered += o.checks_altered;
        self.checks_verified += o.checks_verified;
        self.rows_rejected_by_check += o.rows_rejected_by_check;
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
        DbError::NoSuchSchema(_) => "NoSuchSchema".into(),
        DbError::SchemaExists(_) => "SchemaExists".into(),
        DbError::NoSuchSavepoint(n) => format!("NoSuchSavepoint({n})"),
        DbError::CheckViolated(n) => format!("Check({n})"),
        DbError::DuplicateCheck(n) => format!("DupCheck({n})"),
        DbError::NoSuchCheck(n) => format!("NoSuchCheck({n})"),
        DbError::CheckNotEnforced(n) => format!("NotEnforced({n})"),
        DbError::CheckUnknownColumn { column, .. } => format!("UnknownCol({column})"),
        DbError::ColumnInCheck { check, .. } => format!("ColumnInCheck({check})"),
        other => panic!("error inesperado: {other}"),
    }
}

const AI_CI: ColumnType = ColumnType::VarChar {
    len: 4,
    collation: Collation::Utf8mb4AiCi,
};

const TYPES: [ColumnType; 15] = [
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
    ColumnType::Decimal {
        precision: 5,
        scale: 2,
    },
    ColumnType::Date,
    ColumnType::DateTime { fsp: 2 },
    ColumnType::Timestamp { fsp: 0 },
    ColumnType::Time { fsp: 1 },
    ColumnType::Year,
    AI_CI,
];

fn keyable(ty: ColumnType) -> bool {
    !matches!(ty, ColumnType::Double | ColumnType::Float)
}

// ---- Simulador ------------------------------------------------------------------------

/// Clave maestra de la simulación (ninguna: almacén sin cifrar) y registro de todos
/// los nonces emitidos, que no se pueden repetir en toda la simulación.
#[derive(Debug)]
struct Keys {
    master: Option<std::sync::Arc<kabi_storage::LocalMasterKey>>,
    audit: kabi_storage::crypt::NonceAudit,
}

impl Keys {
    fn new(rng: &mut Rng) -> Self {
        let master = rng.chance(0.8).then(|| {
            let mut k = [0u8; 32];
            for c in k.chunks_mut(8) {
                c.copy_from_slice(&rng.next_u64().to_le_bytes());
            }
            std::sync::Arc::new(kabi_storage::LocalMasterKey::new("sim", k))
        });
        Self {
            master,
            audit: Default::default(),
        }
    }

    fn enc(&self, rng: &mut Rng) -> kabi_storage::Encryption {
        match &self.master {
            None => kabi_storage::Encryption::Off,
            Some(m) => kabi_storage::Encryption::On {
                master: m.clone(),
                entropy: kabi_storage::Entropy::audited(rng.fork(), self.audit.clone()),
            },
        }
    }
}

struct Sim {
    rng: Rng,
    cfg: BufferConfig,
    crypt_keys: Keys,
    db: Option<Database<SimDisk>>,
    sessions: Vec<Session>,
    history: Vec<(Ts, State)>,
    /// Estado si quedó la transacción cuyo commit falló, y cuál era.
    ambiguous: Option<(State, Option<TxnId>)>,
    next_col: u64,
    /// Reloj simulado, en milisegundos.
    now: u64,
    t: Totals,
    /// Nombres de `CHECK` que el modelo predijo para el `CREATE TABLE` en curso.
    pending_check_names: Vec<String>,
}

/// Resultado de una operación que salió bien, para compararlo con el modelo.
enum Done {
    Rows(Vec<(Vec<u8>, Vec<Value>)>),
    Row(Option<Vec<Value>>),
    Key(Vec<u8>),
    Keys(Vec<Vec<u8>>),
    Updated(Option<Vec<u8>>),
    Deleted(bool),
    Created(u64),
    Count(usize),
    Named(String),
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
        let sim_keys = Keys::new(&mut rng);
        let store = Store::open(
            cfg.clone(),
            vec![d()],
            d(),
            d(),
            d(),
            rng.fork(),
            sim_keys.enc(&mut rng),
        )
        .expect("abrir");
        let mut db = Database::create(store).expect("crear");
        let txn = db.begin().expect("begin");
        db.create_schema(txn, SCHEMA).expect("esquema");
        db.commit(txn).expect("commit");
        let sessions = (0..rng.range(2, 5)).map(|_| Session::default()).collect();
        Self {
            rng,
            cfg,
            crypt_keys: sim_keys,
            db: Some(db),
            sessions,
            history: vec![(0, State::default())],
            ambiguous: None,
            next_col: 0,
            now: 0,
            t: Totals::default(),
            pending_check_names: Vec::new(),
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
        let mut s = match self.sessions[i].own_schema.get(name) {
            Some(s) => s.clone(),
            None => self.latest().schemas.get(name).cloned(),
        }?;
        patch_trust(&mut s, &self.sessions[i].trusted);
        Some(s)
    }

    /// Nombres de `CHECK` que usa el esquema para la sesión (los de la papelera no).
    fn check_names_taken(&self, i: usize) -> Vec<String> {
        self.visible_tables(i)
            .into_iter()
            .flat_map(|(_, s)| s.checks.into_iter().map(|c| c.name))
            .collect()
    }

    /// Nombres que el motor da a los `CHECK` nuevos de `table` (ver `check_names`), o el
    /// error que da.
    fn model_check_names(
        &self,
        i: usize,
        table: &str,
        existing: &[MCheck],
        specs: &[CheckSpec],
    ) -> Result<Vec<String>, String> {
        let ordinal = |n: &str| -> Option<u64> {
            let rest = n.strip_prefix(table)?.strip_prefix("_chk_")?;
            if rest.is_empty() || rest.starts_with('0') {
                return None;
            }
            rest.parse().ok()
        };
        let mut next = existing
            .iter()
            .filter_map(|c| ordinal(&c.name))
            .chain(
                specs
                    .iter()
                    .filter_map(|s| s.name.as_deref().and_then(ordinal)),
            )
            .max()
            .unwrap_or(0);
        let taken = self.check_names_taken(i);
        let eq = kabi_types::uca::equal;
        let mut out: Vec<String> = Vec::new();
        for s in specs {
            let n = match &s.name {
                Some(n) => n.clone(),
                None => loop {
                    next += 1;
                    let n = format!("{table}_chk_{next}");
                    if !out.iter().chain(&taken).any(|o| eq(o, &n)) {
                        break n;
                    }
                },
            };
            if out.iter().any(|o| eq(o, &n)) || existing.iter().any(|c| eq(&c.name, &n)) {
                return Err(format!("DupCheck({n})"));
            }
            out.push(n);
        }
        Ok(out)
    }

    fn db_exists(&self, i: usize) -> bool {
        self.sessions[i].own_db.unwrap_or(self.latest().db_exists)
    }

    /// Papelera que ve la sesión: la confirmada sin lo que sacó, más lo que mandó.
    fn bin_view(&self, i: usize) -> Vec<MBin> {
        let s = &self.sessions[i];
        self.latest()
            .bin
            .iter()
            .filter(|b| !s.bin_removed.contains(&b.def.id))
            .chain(&s.bin_added)
            .cloned()
            .collect()
    }

    /// Tablas que ve la sesión, por nombre.
    fn visible_tables(&self, i: usize) -> Vec<(String, MSchema)> {
        let names: BTreeSet<&String> = self
            .latest()
            .schemas
            .keys()
            .chain(self.sessions[i].own_schema.keys())
            .collect();
        names
            .into_iter()
            .filter_map(|n| self.schema(i, n).map(|s| (n.clone(), s)))
            .collect()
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
        let n = self.rng.below(4) as usize;
        let text = |t: [&str; 4]| Value::Bytes(t[n].into());
        match ty {
            AI_CI => text(["a", "Á", "ss", "ß"]),
            ColumnType::Decimal { .. } => text(["0", "-1.5", "1.505", "-0.004"]),
            ColumnType::Date => text(["2024-02-29", "1000-01-01", "9999-12-31", "2023-02-29"]),
            ColumnType::DateTime { .. } | ColumnType::Timestamp { .. } => text([
                "2024-02-29 23:59:59.995",
                "1970-01-01 00:00:01",
                "2038-01-19 03:14:07",
                "2024-02-29",
            ]),
            ColumnType::Time { .. } => text(["-838:59:59", "00:00:00.05", "12:34:56", "-00:00:01"]),
            ColumnType::Year => Value::Int([0, 1901, 2155, 70][n]),
            ColumnType::BigInt { unsigned: true } => Value::UInt(n as u64),
            ColumnType::Double => Value::Double([0.0, -0.0, 1.5, -2.0][n]),
            ColumnType::VarChar { .. } | ColumnType::Char { .. } => text(["", "a", "a ", "ñb"]),
            ColumnType::Binary { .. } | ColumnType::VarBinary { .. } => {
                Value::Bytes([&[][..], &[0], &[0, 1], &[1]][n].to_vec())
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
            auto_increment: false,
            default_expr: None,
        }
    }

    /// Un `CHECK` sobre las columnas dadas (nombre y tipo), o `None` si no hay ninguna.
    fn form(&mut self, cols: &[(String, ColumnType)]) -> Option<Form> {
        let ints: Vec<&String> = cols
            .iter()
            .filter(|(_, t)| int_like(*t))
            .map(|(n, _)| n)
            .collect();
        let pick = |rng: &mut Rng, v: &[&String]| v[rng.below(v.len() as u64) as usize].clone();
        if ints.is_empty() || self.rng.chance(0.15) {
            let c = cols.get(self.rng.below(cols.len().max(1) as u64) as usize)?;
            return Some(Form::NotNull(c.0.clone()));
        }
        Some(match self.rng.below(3) {
            0 => {
                let lo = self.rng.range(0, 3) as i64 - 1;
                Form::Range(
                    pick(&mut self.rng, &ints),
                    lo,
                    lo + self.rng.range(0, 3) as i64,
                )
            }
            1 if ints.len() > 1 => {
                let a = pick(&mut self.rng, &ints);
                let b = loop {
                    let b = pick(&mut self.rng, &ints);
                    if b != a {
                        break b;
                    }
                };
                Form::Ne2(a, b)
            }
            _ => Form::Ne(pick(&mut self.rng, &ints), self.rng.range(0, 4) as i64 - 1),
        })
    }

    fn check_spec(&mut self, cols: &[(String, ColumnType)]) -> Option<CheckSpec> {
        let form = self.form(cols)?;
        Some(CheckSpec {
            name: self
                .rng
                .chance(0.5)
                .then(|| format!("k{}", self.rng.below(4))),
            expr: kabi_expr::parse(&form.text()).expect("CHECK"),
            enforced: self.rng.chance(0.85),
        })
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
        let checks = (0..self.rng.below(3))
            .filter_map(|_| self.check_spec(&names))
            .collect();
        TableSpec {
            columns,
            primary_key,
            indexes,
            checks,
            foreign_keys: vec![],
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
            RowId::Pk(tuple(s, &s.pk, &phys))
        }
    }

    fn gen_op(&mut self, i: usize) -> Op {
        if !self.db_exists(i) && self.rng.chance(0.3) {
            return Op::CreateSchema;
        }
        match self.rng.below(1000) {
            0..3 => return Op::DropSchema,
            3..5 => return Op::CreateSchema,
            _ => {}
        }
        let name = self.table_name();
        let schema = self.schema(i, &name);
        let r = self.rng.below(100);
        let Some(s) = schema else {
            return match r {
                0..55 => Op::Create(name, self.table_spec()),
                55..80 => {
                    let rename = self.rng.chance(0.3).then(|| self.table_name());
                    Op::Undrop(name, rename)
                }
                _ => Op::Insert(name, vec![Value::Int(1)]),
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
            25..44 => Op::Insert(name, self.row(&s)),
            44..48 => {
                let n = self.rng.range(2, 5) as usize;
                let mut rows: Vec<Vec<Value>> = (0..n).map(|_| self.row(&s)).collect();
                // A veces dos filas iguales: la segunda choca con la primera.
                if self.rng.chance(0.3) {
                    rows[n - 1] = rows[0].clone();
                }
                Op::InsertMany(name, rows)
            }
            48..50 => {
                let rename = self.rng.chance(0.7).then(|| self.table_name());
                Op::Undrop(self.table_name(), rename)
            }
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
            72..74 => Op::Drop(name, self.rng.chance(0.2)),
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
            83..88 => Op::DropIndex(name, format!("i{}", self.rng.below(4))),
            88..93 => match self.check_spec(&visible) {
                Some(c) => {
                    let v = if self.rng.chance(0.6) {
                        Validate::Now
                    } else {
                        Validate::Later
                    };
                    Op::AddCheck(name, c, v)
                }
                None => Op::Scan(name),
            },
            r => {
                let check = match s.checks.len() {
                    0 => "k9".to_string(),
                    n if self.rng.chance(0.9) => {
                        let c = s.checks[self.rng.below(n as u64) as usize].name.clone();
                        // Sin distinguir mayúsculas.
                        if self.rng.chance(0.2) {
                            c.to_uppercase()
                        } else {
                            c
                        }
                    }
                    _ => "k9".to_string(),
                };
                match r {
                    93..95 => Op::DropCheck(name, check),
                    95..97 => {
                        let v = if self.rng.chance(0.6) {
                            Validate::Now
                        } else {
                            Validate::Later
                        };
                        Op::AlterCheck(name, check, self.rng.chance(0.6), v)
                    }
                    _ => Op::ValidateCheck(name, check),
                }
            }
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
        if let Op::DropSchema = op {
            return self.db().drop_schema(txn, SCHEMA).map(Done::Count);
        }
        let ddl = match op {
            Op::Drop(n, purge) => Some(self.db().drop_table(txn, SCHEMA, n, *purge)),
            Op::Undrop(n, r) => Some(self.db().undrop_table(txn, SCHEMA, n, r.as_deref())),
            Op::CreateSchema => Some(self.db().create_schema(txn, SCHEMA)),
            Op::AddCol(n, c) => Some(self.db().add_column(txn, SCHEMA, n, c)),
            Op::DropCol(n, c) => Some(self.db().drop_column(txn, SCHEMA, n, c)),
            Op::CreateIndex(n, s) => Some(self.db().create_index(txn, SCHEMA, n, s)),
            Op::DropIndex(n, x) => Some(self.db().drop_index(txn, SCHEMA, n, x)),
            Op::DropCheck(n, c) => Some(self.db().drop_check(txn, SCHEMA, n, c)),
            Op::AlterCheck(n, c, e, v) => Some(self.db().alter_check(txn, SCHEMA, n, c, *e, *v)),
            Op::ValidateCheck(n, c) => Some(self.db().validate_check(txn, SCHEMA, n, c)),
            Op::AddCheck(n, c, v) => {
                return self.db().add_check(txn, SCHEMA, n, c, *v).map(Done::Named);
            }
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
            | Op::InsertMany(n, _)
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
            Op::InsertMany(_, rows) => self
                .db()
                .statement(txn, |db| {
                    rows.iter()
                        .map(|vals| db.insert(txn, &d, vals))
                        .collect::<Result<Vec<_>, _>>()
                })
                .map(Done::Keys),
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
                // Un `UNDROP` que espera eligió la tabla más reciente con ese nombre ahora y
                // quizá ya tenga su bloqueo; al reintentar puede elegir otra, y esta seguiría
                // bloqueada hasta el final de la transacción.
                if let Op::Undrop(name, _) = &op
                    && let Some(e) = self.bin_view(i).into_iter().rev().find(|b| b.name == *name)
                {
                    self.sessions[i].bin_maybe_locked.insert(e.def.id);
                }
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
                if self.ai_ci_clash(i, &op) {
                    self.t.ai_ci_duplicates += 1;
                }
            }
            if r.as_ref().err().is_some_and(|e| e == "TableDefChanged") {
                self.t.def_changed += 1;
            }
            if matches!(op, Op::Insert(..) | Op::InsertMany(..) | Op::Update(..))
                && r.as_ref().err().is_some_and(|e| e.starts_with("Check("))
            {
                self.t.rows_rejected_by_check += 1;
            }
        }
        self.check(i, op, r);
        Ok(())
    }

    /// Compara el resultado con el modelo y, si salió bien, lo aplica a la sesión.
    fn check(&mut self, i: usize, op: Op, got: Result<Done, String>) {
        match &op {
            Op::CreateSchema => {
                if self.db_exists(i) {
                    assert_eq!(got.err().as_deref(), Some("SchemaExists"));
                } else {
                    assert!(got.is_ok(), "CREATE DATABASE: {:?}", got.err());
                    let sess = &mut self.sessions[i];
                    sess.own_db = Some(true);
                    sess.wrote = true;
                    self.t.ddl += 1;
                }
                return;
            }
            Op::DropSchema => {
                if !self.db_exists(i) {
                    assert_eq!(got.err().as_deref(), Some("NoSuchSchema"));
                    return;
                }
                let tables = self.visible_tables(i);
                match got {
                    Ok(Done::Count(n)) => assert_eq!(n, tables.len(), "DROP DATABASE"),
                    other => panic!("DROP DATABASE: {:?}", other.err()),
                }
                let sess = &mut self.sessions[i];
                for (name, def) in tables {
                    sess.bin_added.push(MBin {
                        name: name.clone(),
                        def,
                        dropped: 0,
                    });
                    sess.own_schema.insert(name, None);
                }
                sess.own_db = Some(false);
                sess.wrote = true;
                self.t.ddl += 1;
                self.t.schema_drops += 1;
                return;
            }
            Op::Undrop(name, rename) => {
                let Some(e) = self.bin_view(i).into_iter().rev().find(|b| b.name == *name) else {
                    assert_eq!(got.err().as_deref(), Some("NoSuchTable"), "{op:?}");
                    return;
                };
                if !self.db_exists(i) {
                    assert_eq!(got.err().as_deref(), Some("NoSuchSchema"), "{op:?}");
                    return;
                }
                let id = e.def.id;
                self.sessions[i].bin_locked.insert(id);
                let target = rename.clone().unwrap_or_else(|| name.clone());
                if self.schema(i, &target).is_some() {
                    assert_eq!(got.err().as_deref(), Some("TableExists"), "{op:?}");
                    return;
                }
                // Sus `CHECK` recuperan el nombre si nadie lo ha tomado.
                let taken = self.check_names_taken(i);
                if let Some(c) = e
                    .def
                    .checks
                    .iter()
                    .find(|c| taken.iter().any(|t| kabi_types::uca::equal(t, &c.name)))
                {
                    assert_eq!(got.err(), Some(format!("DupCheck({})", c.name)), "{op:?}");
                    return;
                }
                assert!(got.is_ok(), "{op:?}: {:?}", got.err());
                let sess = &mut self.sessions[i];
                match sess.bin_added.iter().position(|b| b.def.id == id) {
                    Some(p) => {
                        sess.bin_added.remove(p);
                    }
                    None => {
                        sess.bin_removed.insert(id);
                    }
                }
                if target != *name {
                    self.t.renamed_undrops += 1;
                }
                sess.own_schema.insert(target, Some(e.def));
                sess.wrote = true;
                self.t.ddl += 1;
                self.t.undrops += 1;
                return;
            }
            _ => {}
        }
        let name = match &op {
            Op::Scan(n)
            | Op::ScanIndex(n, _)
            | Op::Get(n, _)
            | Op::Insert(n, _)
            | Op::InsertMany(n, _)
            | Op::Update(n, _, _)
            | Op::Delete(n, _)
            | Op::Create(n, _)
            | Op::Drop(n, _)
            | Op::AddCol(n, _)
            | Op::DropCol(n, _)
            | Op::CreateIndex(n, _)
            | Op::DropIndex(n, _)
            | Op::AddCheck(n, ..)
            | Op::DropCheck(n, _)
            | Op::AlterCheck(n, ..)
            | Op::ValidateCheck(n, _) => n.clone(),
            Op::Undrop(..) | Op::CreateSchema | Op::DropSchema => unreachable!(),
        };
        let schema = self.schema(i, &name);
        let read_ts = self.sessions[i].read_ts;
        if let Op::Create(_, spec) = &op {
            if !self.db_exists(i) {
                assert_eq!(got.err().as_deref(), Some("NoSuchSchema"), "{op:?}");
                return;
            }
            if schema.is_none() {
                let names = self.model_check_names(i, &name, &[], &spec.checks);
                let taken = self.check_names_taken(i);
                let clash = names.and_then(|names| {
                    match names
                        .iter()
                        .find(|n| taken.iter().any(|t| kabi_types::uca::equal(t, n)))
                    {
                        Some(n) => Err(format!("DupCheck({n})")),
                        None => Ok(names),
                    }
                });
                match clash {
                    Err(e) => {
                        assert_eq!(got.err(), Some(e), "{op:?}");
                        return;
                    }
                    Ok(names) => {
                        if let Ok(Done::Created(_)) = &got {
                            self.pending_check_names = names;
                        }
                    }
                }
            }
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
                    let checks: Vec<MCheck> = std::mem::take(&mut self.pending_check_names)
                        .into_iter()
                        .zip(&spec.checks)
                        .map(|(n, c)| MCheck {
                            name: n,
                            form: Form::of(&c.expr),
                            enforced: c.enforced,
                            // Sin filas, uno impuesto ya es fiable.
                            trusted: c.enforced,
                            created: None,
                        })
                        .collect();
                    self.t.checks_created += checks.len() as u64;
                    let s = &mut self.sessions[i];
                    s.own_schema.insert(
                        name,
                        Some(MSchema {
                            id,
                            cols,
                            pk,
                            indexes,
                            checks,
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
                    .map(|(rid, r)| (tuple(&s, &idx.cols, &s.render_phys(&r)), rid, s.render(&r)))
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
                let rid = RowId::Pk(tuple(&s, &s.pk, &phys));
                let want = self.snapshot_rows(i, s.id).get(&rid).map(|r| s.render(r));
                let Ok(Done::Row(row)) = got else {
                    panic!("lectura de {name}: {:?}", got.err())
                };
                assert_eq!(row, want, "lectura de {name} {pk:?}");
                self.t.reads += 1;
                return;
            }
            Op::InsertMany(_, many) => {
                // Fila a fila sobre lo que va dejando la sentencia; el primer error la
                // deshace entera.
                let mut rows = self.latest_rows(i, s.id);
                let mut added = Vec::new();
                let mut failed = None;
                for (n, vals) in many.iter().enumerate() {
                    match model_insert(&s, &rows, vals) {
                        Ok((rid, phys)) => {
                            let rid = match (rid, &got) {
                                (Some(r), _) => r,
                                (None, Ok(Done::Keys(k))) => RowId::Hidden(k[n].clone()),
                                // Sin clave del motor no hay choque posible: oculta.
                                (None, _) => RowId::Hidden(vec![0xFF; 9 + n]),
                            };
                            rows.insert(rid.clone(), phys.clone());
                            added.push((rid, phys));
                        }
                        Err(e) => {
                            failed = Some(e);
                            break;
                        }
                    }
                }
                match (failed, got) {
                    (None, Ok(Done::Keys(_))) => {
                        let sess = &mut self.sessions[i];
                        for (rid, phys) in added {
                            sess.own_rows.insert((s.id, rid), Some(phys));
                        }
                        sess.wrote = true;
                        self.t.dml += 1;
                        self.t.multi_inserts += 1;
                    }
                    (None, got) => panic!("INSERT de varias filas en {name}: {:?}", got.err()),
                    (Some(e), got) => {
                        assert_eq!(got.err(), Some(e), "INSERT de varias filas en {name}");
                        if !added.is_empty() {
                            self.t.statements_undone += 1;
                        }
                    }
                }
                return;
            }
            Op::Insert(_, vals) => {
                let rows = self.latest_rows(i, s.id);
                let r = model_insert(&s, &rows, vals);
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
                    if let Some(e) = s.check_error(&phys) {
                        return Err(e);
                    }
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
            Op::Drop(_, purge) => {
                assert!(got.is_ok(), "DROP TABLE {name}: {:?}", got.err());
                let sess = &mut self.sessions[i];
                if !purge {
                    sess.bin_added.push(MBin {
                        name: name.clone(),
                        def: s.clone(),
                        dropped: 0,
                    });
                }
                sess.own_schema.insert(name.clone(), None);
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
                Some(_) if s.checks.iter().any(|k| k.form.cols().contains(&c.as_str())) => {
                    let k = s
                        .checks
                        .iter()
                        .find(|k| k.form.cols().contains(&c.as_str()))
                        .expect("CHECK");
                    Err(format!("ColumnInCheck({})", k.name))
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
                        let t = tuple(&s, &idx.cols, &phys);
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
            Op::AddCheck(_, spec, v) => {
                let form = Form::of(&spec.expr);
                let taken = self.check_names_taken(i);
                let rows = self.latest_rows(i, s.id);
                let r = self
                    .model_check_names(i, &name, &s.checks, std::slice::from_ref(spec))
                    .map(|mut n| n.pop().expect("nombre"))
                    .and_then(|n| {
                        if let Some(c) = form.cols().into_iter().find(|c| s.column(c).is_none()) {
                            return Err(format!("UnknownCol({c})"));
                        }
                        let now = spec.enforced && *v == Validate::Now;
                        if now && rows.values().any(|r| !form.holds(&s, &s.render_phys(r))) {
                            return Err(format!("Check({n})"));
                        }
                        if taken.iter().any(|t| kabi_types::uca::equal(t, &n)) {
                            return Err(format!("DupCheck({n})"));
                        }
                        Ok((n, now))
                    });
                match (r, got) {
                    (Ok((n, now)), Ok(Done::Named(g))) => {
                        assert_eq!(g, n, "nombre del CHECK");
                        let sess = &mut self.sessions[i];
                        sess.trusted.remove(&(s.id, n.clone()));
                        s.checks.push(MCheck {
                            name: n,
                            form,
                            enforced: spec.enforced,
                            trusted: now,
                            created: None,
                        });
                        sess.own_schema.insert(name, Some(s));
                        sess.wrote = true;
                        self.t.ddl += 1;
                        self.t.checks_created += 1;
                        if spec.enforced && !now {
                            self.t.checks_deferred += 1;
                        }
                    }
                    (Err(e), got) => {
                        if e.starts_with("Check(") {
                            self.t.check_violations += 1;
                        }
                        assert_eq!(got.err(), Some(e), "{op:?}");
                    }
                    (Ok(_), got) => panic!("{op:?} falla: {:?}", got.err()),
                }
                return;
            }
            Op::DropCheck(_, c) => match s.check_pos(c) {
                None => Err(format!("NoSuchCheck({c})")),
                Some(p) => {
                    let gone = s.checks.remove(p);
                    self.sessions[i].trusted.remove(&(s.id, gone.name));
                    Ok(())
                }
            },
            Op::AlterCheck(_, c, enforced, v) => match s.check_pos(c) {
                None => Err(format!("NoSuchCheck({c})")),
                Some(p) if s.checks[p].enforced == *enforced => {
                    // Ya está así: no escribe nada.
                    assert!(got.is_ok(), "{op:?}: {:?}", got.err());
                    return;
                }
                Some(p) => {
                    let k = s.checks[p].clone();
                    let rows = self.latest_rows(i, s.id);
                    let now = *v == Validate::Now;
                    if *enforced
                        && now
                        && rows.values().any(|r| !k.form.holds(&s, &s.render_phys(r)))
                    {
                        self.t.check_violations += 1;
                        Err(format!("Check({})", k.name))
                    } else {
                        self.sessions[i].trusted.remove(&(s.id, k.name.clone()));
                        let k = &mut s.checks[p];
                        k.enforced = *enforced;
                        k.trusted = *enforced && now;
                        if *enforced {
                            k.created = None;
                        }
                        self.t.checks_altered += 1;
                        Ok(())
                    }
                }
            },
            Op::ValidateCheck(_, c) => {
                let read_ts = self.sessions[i].read_ts;
                let r = match s.check_pos(c) {
                    None => Err(format!("NoSuchCheck({c})")),
                    Some(p) => {
                        let k = &s.checks[p];
                        if !k.enforced {
                            Err(format!("NotEnforced({})", k.name))
                        } else if k.trusted {
                            Ok(None)
                        } else if k.created.is_some_and(|ts| ts > read_ts) {
                            Err("TableDefChanged".into())
                        } else if (if k.created.is_none() {
                            // Impuesta en esta transacción: lo último confirmado.
                            self.latest_rows(i, s.id)
                        } else {
                            self.snapshot_rows(i, s.id)
                        })
                        .values()
                        .any(|r| !k.form.holds(&s, &s.render_phys(r)))
                        {
                            Err(format!("Check({})", k.name))
                        } else {
                            Ok(Some(k.name.clone()))
                        }
                    }
                };
                match (r, got) {
                    (Ok(n), Ok(_)) => {
                        if let Some(n) = n {
                            let sess = &mut self.sessions[i];
                            sess.trusted.insert((s.id, n));
                            sess.wrote = true;
                            self.t.checks_validated += 1;
                        }
                    }
                    (Err(e), got) => {
                        if e.starts_with("Check(") {
                            self.t.validations_failed += 1;
                        }
                        assert_eq!(got.err(), Some(e), "{op:?}");
                    }
                    (Ok(_), got) => panic!("{op:?} falla: {:?}", got.err()),
                }
                return;
            }
            Op::Create(..) | Op::Undrop(..) | Op::CreateSchema | Op::DropSchema => unreachable!(),
        };
        // DDL sobre una tabla existente.
        match (expected, got) {
            (Ok(()), Ok(_)) => {
                if !matches!(op, Op::Drop(..)) {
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
        if self.rng.chance(0.04) {
            return self.savepoint_op(i);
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

    /// `SAVEPOINT`, `ROLLBACK TO SAVEPOINT` o `RELEASE SAVEPOINT` con un nombre al azar
    /// (pocos, para que se repitan y para que a veces no existan). Volver a un punto deja
    /// lo propio como estaba entonces; los bloqueos se conservan.
    fn savepoint_op(&mut self, i: usize) -> Result<(), TxnError> {
        let txn = self.sessions[i].txn.expect("transacción");
        let name = format!("sp{}", self.rng.below(3));
        // Los nombres no distinguen mayúsculas.
        let asked = if self.rng.chance(0.2) {
            name.to_uppercase()
        } else {
            name.clone()
        };
        let at = self.sessions[i]
            .savepoints
            .iter()
            .position(|(n, _)| *n == name);
        let kind = self.rng.below(3);
        if std::env::var_os("KABI_SIM_TRACE").is_some() {
            let what = ["SAVEPOINT", "ROLLBACK TO", "RELEASE"][kind as usize];
            eprintln!("s{i} txn{txn} {what} {asked} (existe: {})", at.is_some());
        }
        if kind == 0 {
            self.db().savepoint(txn, &asked).map_err(unwrap_txn)?;
            let own = self.sessions[i].own();
            let sps = &mut self.sessions[i].savepoints;
            sps.retain(|(n, _)| *n != name);
            sps.push((name, own));
            self.t.savepoints += 1;
            return Ok(());
        }
        let r = if kind == 1 {
            self.db().rollback_to_savepoint(txn, &asked)
        } else {
            self.db().release_savepoint(txn, &asked)
        };
        let Some(at) = at else {
            match r {
                Err(DbError::NoSuchSavepoint(n)) => assert_eq!(n, asked),
                other => panic!("punto de guardado {name} inexistente: {other:?}"),
            }
            self.t.missing_savepoints += 1;
            return Ok(());
        };
        r.map_err(unwrap_txn)?;
        let sess = &mut self.sessions[i];
        if kind == 1 {
            let own = sess.savepoints[at].1.clone();
            sess.restore(own);
            sess.savepoints.truncate(at + 1);
            self.t.savepoint_rollbacks += 1;
        } else {
            sess.savepoints.truncate(at);
            self.t.savepoint_releases += 1;
        }
        Ok(())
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
                    for c in &mut sch.checks {
                        c.created.get_or_insert(ts);
                    }
                    next.schemas.insert(name.clone(), sch);
                }
                None => {
                    next.schemas.remove(name);
                }
            }
        }
        if let Some(d) = s.own_db {
            next.db_exists = d;
        }
        next.bin.retain(|b| !s.bin_removed.contains(&b.def.id));
        next.bin.extend(s.bin_added.iter().map(|b| {
            let mut b = MBin {
                dropped: ts,
                ..b.clone()
            };
            // Índices creados en la misma transacción que mandó la tabla a la papelera.
            for x in &mut b.def.indexes {
                x.created.get_or_insert(ts);
            }
            for c in &mut b.def.checks {
                c.created.get_or_insert(ts);
            }
            b
        }));
        for sch in next.schemas.values_mut() {
            patch_trust(sch, &s.trusted);
        }
        for b in &mut next.bin {
            patch_trust(&mut b.def, &s.trusted);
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
        let r = self.db().commit(txn);
        if std::env::var_os("KABI_SIM_TRACE").is_some() {
            eprintln!("s{i} txn{txn} COMMIT -> {r:?}");
        }
        match r {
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
                    self.ambiguous = Some((self.apply(i, 0), Some(txn)));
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
        self.t.checks_verified += report.checks as u64;
        // La verificación lee lo confirmado, también las tablas de la papelera.
        let st = self.latest();
        let all = st
            .schemas
            .values()
            .chain(st.bin.iter().map(|b| &b.def))
            .flat_map(|s| &s.checks);
        let (mut trusted, mut untrusted) = (0, 0);
        for c in all {
            if c.trusted {
                trusted += 1;
            } else {
                untrusted += 1;
            }
        }
        assert_eq!(
            (report.checks, report.untrusted_checks),
            (trusted, untrusted),
            "CHECK fiables y no fiables"
        );
        Ok(())
    }

    /// Estado del motor en el mismo formato que [`State::summary`].
    fn engine_summary(db: &mut Database<SimDisk>) -> Summary {
        let txn = db.begin().expect("begin");
        let mut out = Tables::new();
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
                    d.checks
                        .iter()
                        .map(|c| (c.name.clone(), c.enforced, c.trusted))
                        .collect(),
                    rows.into_iter().map(|(_, v)| v).collect(),
                ),
            );
        }
        let mut bin: Vec<(String, u64)> = db
            .recycle_bin(txn)
            .expect("papelera")
            .into_iter()
            .rev()
            .map(|e| {
                assert_eq!(e.schema, SCHEMA);
                (e.name, e.id)
            })
            .collect();
        let db_exists = db.schemas(txn).expect("esquemas") == [SCHEMA];
        db.rollback(txn).expect("rollback");
        // El orden de la papelera es el de los borrados; dos tablas con distinto nombre
        // pueden borrarse en un orden y confirmarse en el otro.
        bin.sort_by(|a, b| a.0.cmp(&b.0));
        (out, bin, db_exists)
    }

    /// La papelera del modelo en el mismo formato que [`Self::engine_summary`].
    fn model_summary(st: &State) -> Summary {
        let (t, mut bin, e) = st.summary();
        bin.sort_by(|a, b| a.0.cmp(&b.0));
        (t, bin, e)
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
        let store = Store::open(
            self.cfg.clone(),
            data,
            dw,
            wal,
            control,
            self.rng.fork(),
            self.crypt_keys.enc(&mut self.rng),
        )
        .unwrap_or_else(|e| panic!("la recuperación falla: {e}"));
        let mut db = Database::open(store).unwrap_or_else(|e| panic!("abrir tras caída: {e}"));
        db.txn_manager().check().expect("estructura tras recuperar");
        let got = Self::engine_summary(&mut db);
        let latest = self.latest().clone();
        // Un commit dudoso de una transacción conocida se decide por su estado, no por el
        // aspecto de los datos: dos estados pueden verse iguales (0.0 y -0.0 son iguales
        // como `f64`, y un borrado más una inserción pueden dejar las mismas filas).
        if let Some((a, Some(txn))) = self.ambiguous.clone() {
            self.ambiguous = None;
            let state = match db.txn_manager().commit_ts(txn).expect("estado") {
                Some(ts) => {
                    self.t.ambiguous_kept += 1;
                    let mut a = a;
                    for b in &mut a.bin {
                        if b.dropped == 0 {
                            b.dropped = ts;
                        }
                    }
                    a
                }
                None => {
                    self.t.ambiguous_lost += 1;
                    latest
                }
            };
            assert_eq!(
                got,
                Self::model_summary(&state),
                "tras la caída el estado no es el del commit dudoso decidido por su estado"
            );
            return self.reopened(db, state);
        }
        let state = if got == Self::model_summary(&latest) {
            if let Some((a, txn)) = self.ambiguous.take() {
                self.t.ambiguous_lost += 1;
                // Si se distingue del confirmado, el motor debe decir que no quedó.
                if let Some(txn) = txn
                    && Self::model_summary(&a) != got
                {
                    assert_eq!(db.txn_manager().commit_ts(txn).expect("estado"), None);
                }
            }
            latest
        } else {
            match self.ambiguous.take() {
                Some((mut a, txn)) if Self::model_summary(&a) == got => {
                    self.t.ambiguous_kept += 1;
                    if let Some(txn) = txn {
                        let ts = db
                            .txn_manager()
                            .commit_ts(txn)
                            .expect("estado")
                            .expect("la transacción quedó: tiene commit");
                        for b in &mut a.bin {
                            if b.dropped == 0 {
                                b.dropped = ts;
                            }
                        }
                    }
                    a
                }
                _ => panic!(
                    "tras la caída el estado no es el confirmado:\nmodelo {:?}\nmotor  {:?}",
                    Self::model_summary(&latest),
                    got
                ),
            }
        };
        self.reopened(db, state);
    }

    fn reopened(&mut self, db: Database<SimDisk>, state: State) {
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
        self.now += self.rng.below(20);
        let now = self.now;
        self.db().set_now(now);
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
            48..56 => self.purge()?,
            56..58 => self.full_check()?,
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
        if let Err(e) = self.full_check() {
            match e {
                TxnError::Storage(_) => self.t.io_failures += 1,
                e => panic!("error inesperado: {e}"),
            }
        }
        self.crash();
        let db = self.db.take().expect("abierta");
        self.t.absorb(db.stats());
        self.t
    }

    /// Purga por timestamp o por retención y comprueba que la papelera pierde justo las
    /// tablas borradas hasta el horizonte que no tiene bloqueadas un `UNDROP`.
    fn purge(&mut self) -> Result<(), TxnError> {
        let r = if self.rng.chance(0.5) {
            let now = self.now;
            let retention = self.rng.below(now + 1);
            self.db().purge(now, retention)
        } else {
            let last = self.db().txn_manager().last_commit();
            let keep = if self.rng.chance(0.2) {
                Ts::MAX
            } else {
                self.rng.below(last + 2)
            };
            self.db().purge_to(keep)
        };
        let locked: BTreeSet<u64> = self
            .sessions
            .iter()
            .flat_map(|s| s.bin_locked.iter().copied())
            .collect();
        let eligible = |st: &State, h: Ts| -> Vec<u64> {
            st.bin
                .iter()
                .filter(|b| b.dropped <= h && !locked.contains(&b.def.id))
                .map(|b| b.def.id)
                .collect()
        };
        let without = |st: &State, gone: &[u64]| -> State {
            let mut next = st.clone();
            next.bin.retain(|b| !gone.contains(&b.def.id));
            for id in gone {
                next.rows.remove(id);
            }
            next
        };
        let r = match r {
            Ok(r) => r,
            Err(e) => {
                // Si llegó a confirmar la transacción de purga, la caída la conserva.
                let h = self.db().txn_manager().horizon();
                let gone = eligible(self.latest(), h);
                if !gone.is_empty() {
                    self.ambiguous = Some((without(self.latest(), &gone), None));
                }
                return Err(unwrap_txn(e));
            }
        };
        let oldest = self.db().txn_manager().oldest_snapshot();
        assert!(
            r.horizon <= oldest,
            "horizonte por encima de una instantánea viva"
        );
        // Un `UNDROP` que espera un bloqueo de fila ya tiene el de metadatos de la tabla
        // que eligió (la más reciente con ese nombre entonces; quizá otra ahora): la purga
        // quizá la salte.
        let pending: BTreeSet<&String> = self
            .sessions
            .iter()
            .filter_map(|s| match &s.pending {
                Some(Op::Undrop(n, _)) => Some(n),
                _ => None,
            })
            .collect();
        let maybe: BTreeSet<u64> = self
            .latest()
            .bin
            .iter()
            .filter(|b| pending.contains(&b.name))
            .map(|b| b.def.id)
            .chain(
                self.sessions
                    .iter()
                    .flat_map(|s| s.bin_maybe_locked.iter().copied()),
            )
            .collect();
        let db = self.db();
        let txn = db.begin().map_err(unwrap_txn)?;
        let left: BTreeSet<u64> = db
            .recycle_bin(txn)
            .map_err(unwrap_txn)?
            .into_iter()
            .map(|e| e.id)
            .collect();
        db.rollback(txn).map_err(unwrap_txn)?;
        let candidates = eligible(self.latest(), r.horizon);
        if std::env::var_os("KABI_SIM_TRACE").is_some() {
            let bin: Vec<(&str, u64, Ts)> = self
                .latest()
                .bin
                .iter()
                .map(|b| (b.name.as_str(), b.def.id, b.dropped))
                .collect();
            eprintln!(
                "purge h={} tables={} modelo {bin:?} motor {left:?}",
                r.horizon, r.tables
            );
        }
        let gone: Vec<u64> = candidates
            .iter()
            .copied()
            .filter(|id| !left.contains(id))
            .collect();
        for id in &candidates {
            assert!(
                gone.contains(id) || maybe.contains(id),
                "la purga dejó la tabla {id} (h={})",
                r.horizon
            );
        }
        let model_ids: BTreeSet<u64> = self.latest().bin.iter().map(|b| b.def.id).collect();
        let kept: BTreeSet<u64> = model_ids
            .difference(&gone.iter().copied().collect())
            .copied()
            .collect();
        assert_eq!(left, kept, "papelera tras purgar (h={})", r.horizon);
        assert_eq!(r.tables, gone.len(), "tablas purgadas (h={})", r.horizon);
        if !gone.is_empty() {
            let ts = self.db().txn_manager().last_commit();
            let next = without(self.latest(), &gone);
            self.history.push((ts, next));
        }
        self.t.purges += 1;
        self.t.purged_tables += gone.len() as u64;
        Ok(())
    }

    /// Aborta todas las sesiones, purga todo y comprueba que no queda ninguna versión ni
    /// nada en la papelera, y que cada página está en un árbol vivo o en la lista libre.
    fn full_check(&mut self) -> Result<(), TxnError> {
        for i in 0..self.sessions.len() {
            if let Some(txn) = self.sessions[i].txn {
                self.db().rollback(txn).map_err(unwrap_txn)?;
            }
            self.sessions[i].clear();
        }
        self.purge_all()?;
        let db = self.db();
        let txn = db.begin().map_err(unwrap_txn)?;
        assert_eq!(db.recycle_bin(txn).map_err(unwrap_txn)?, vec![], "papelera");
        let mut trees = vec![CATALOG_ROOT];
        for (schema, name) in db.tables(txn).map_err(unwrap_txn)? {
            let d = db.table(txn, &schema, &name).map_err(unwrap_txn)?;
            trees.extend(
                std::iter::once(&d.primary)
                    .chain(&d.secondary)
                    .map(|i| i.root),
            );
        }
        let purged = db.purge_status(txn).map_err(unwrap_txn)?;
        db.rollback(txn).map_err(unwrap_txn)?;
        let schema_alive = self.latest().db_exists;
        let db = self.db();
        let tm = db.txn_manager();
        // Claves: una por árbol vivo, la del esquema si existe y, retiradas, las de
        // esquemas borrados de los que cuelga alguna tabla recuperada con UNDROP.
        if tm.store_mut().encrypted() {
            use kabi_storage::KeyState;
            let mut tree_keys = BTreeSet::new();
            for &tree in &trees[1..] {
                let k = tm.tree_key(tree)?.expect("árbol vivo");
                assert!(tree_keys.insert(k), "clave compartida");
            }
            let live = tm.store_mut().live_keys();
            assert!(tree_keys.is_subset(&live), "árbol sin clave viva");
            for &k in &tree_keys {
                assert_eq!(tm.store_mut().key_state(k), KeyState::Live);
            }
            let extra: Vec<_> = live.difference(&tree_keys).copied().collect();
            let in_use = extra
                .iter()
                .filter(|&&k| tm.store_mut().key_state(k) == KeyState::Live)
                .count();
            assert_eq!(
                in_use,
                usize::from(schema_alive),
                "claves sobrantes {extra:?}"
            );
            assert!(
                extra.len() - in_use <= tree_keys.len(),
                "claves retiradas sin tablas {extra:?}"
            );
        }
        // Un esquema borrado espera mientras cuelgue de su clave alguna tabla recuperada
        // con UNDROP; todo lo demás ya no espera a la purga.
        let waiting = |p: &kabi_catalog::PurgeStatus, tm: &mut kabi_txn::TxnManager<SimDisk>| {
            p.kind == kabi_catalog::PurgeKind::Schema
                && p.state == PurgeState::PendingPurge
                && p.keys.iter().all(|&k| {
                    tm.key_state(k).expect("estado de la clave") == kabi_storage::KeyState::Retired
                })
        };
        for p in &purged {
            assert!(
                waiting(p, tm)
                    || matches!(
                        p.state,
                        PurgeState::NotEncrypted
                            | PurgeState::PendingCheckpoint
                            | PurgeState::Complete
                    ),
                "borrado sin terminar tras purgarlo todo: {p:?}"
            );
        }
        tm.store_mut().checkpoint()?;
        let db = self.db();
        let txn = db.begin().map_err(unwrap_txn)?;
        let purged = db.purge_status(txn).map_err(unwrap_txn)?;
        db.rollback(txn).map_err(unwrap_txn)?;
        let tm = db.txn_manager();
        for p in &purged {
            assert!(
                waiting(p, tm)
                    || matches!(p.state, PurgeState::NotEncrypted | PurgeState::Complete),
                "borrado sin completar tras el checkpoint: {p:?}"
            );
        }
        self.t.shredded_purges += purged
            .iter()
            .filter(|p| p.state == PurgeState::Complete)
            .count() as u64;
        let db = self.db();
        let tm = db.txn_manager();
        assert_eq!(tm.residue()?, (0, 0), "versiones sin purgar");
        for &tree in &trees[1..] {
            assert!(tm.fully_purged(tree)?, "tabla {tree:?} sin limpiar");
        }
        // El nodo tiene exactamente los árboles que el catálogo nombra.
        let known: BTreeSet<_> = tm.trees()?.into_iter().map(|(t, _)| t).collect();
        assert_eq!(known, trees.iter().copied().collect(), "árboles del nodo");
        let mut roots = vec![STATUS_ROOT, VERSIONS_ROOT];
        for &tree in &trees {
            roots.push(tm.tree_root(tree)?.expect("árbol vivo"));
        }
        let store = tm.store_mut();
        let mut owner: BTreeMap<PageId, PageId> = BTreeMap::new();
        for root in roots {
            let tree = BTree::open(store, root);
            for p in tree.pages(store)? {
                if let Some(prev) = owner.insert(p, root) {
                    panic!("{p:?} está en los árboles {prev:?} y {root:?}");
                }
            }
        }
        for &p in store.free_pages() {
            if let Some(prev) = owner.insert(p, PageId::new(0, 1)) {
                panic!("{p:?} está libre y en el árbol {prev:?}");
            }
        }
        let all: BTreeSet<PageId> = (1..=store.high_water(0))
            .map(|n| PageId::new(0, n))
            .collect();
        let seen: BTreeSet<PageId> = owner.keys().copied().collect();
        assert_eq!(
            all.difference(&seen).collect::<Vec<_>>(),
            Vec::<&PageId>::new(),
            "páginas perdidas"
        );
        assert!(seen.is_subset(&all), "páginas por encima del máximo");
        self.t.full_checks += 1;
        Ok(())
    }

    /// Purga hasta el último commit sin sesiones vivas: la papelera queda vacía.
    fn purge_all(&mut self) -> Result<(), TxnError> {
        let r = match self.db().purge_to(Ts::MAX) {
            Ok(r) => r,
            Err(e) => {
                let mut next = self.latest().clone();
                if !next.bin.is_empty() {
                    let gone: Vec<u64> = next.bin.drain(..).map(|b| b.def.id).collect();
                    for id in gone {
                        next.rows.remove(&id);
                    }
                    self.ambiguous = Some((next, None));
                }
                return Err(unwrap_txn(e));
            }
        };
        let n = self.latest().bin.len();
        assert_eq!(r.tables, n, "purga total");
        if n > 0 {
            let ts = self.db().txn_manager().last_commit();
            let mut next = self.latest().clone();
            for b in std::mem::take(&mut next.bin) {
                next.rows.remove(&b.def.id);
            }
            self.history.push((ts, next));
        }
        self.t.purges += 1;
        self.t.purged_tables += n as u64;
        Ok(())
    }
}

/// Fila que dejaría un `INSERT` de `vals` sobre `rows`, o su error.
fn model_insert(
    s: &MSchema,
    rows: &Rows,
    vals: &[Value],
) -> Result<(Option<RowId>, Vec<Value>), String> {
    let phys = s.physical(vals)?;
    if let Some(e) = s.check_error(&phys) {
        return Err(e);
    }
    let rid = s.row_id(&phys);
    if rid.as_ref().is_some_and(|r| rows.contains_key(r)) {
        return Err("Dup(PRIMARY)".into());
    }
    for idx in &s.indexes {
        if let Some(clash) = unique_clash(s, idx, rows, &phys, None) {
            return Err(clash);
        }
    }
    Ok((rid, phys))
}

impl Sim {
    /// Si un `Dup` lo causan dos textos distintos que `utf8mb4_0900_ai_ci` iguala.
    fn ai_ci_clash(&self, i: usize, op: &Op) -> bool {
        let (Op::Insert(n, vals) | Op::Update(n, _, vals)) = op else {
            return false;
        };
        let Some(s) = self.schema(i, n) else {
            return false;
        };
        let rows = self.latest_rows(i, s.id);
        s.visible().zip(vals).any(|((p, c), v)| {
            c.ty == AI_CI
                && rows.values().any(|r| {
                    let old = s.render_phys(r);
                    matches!((&old[p], v), (Value::Bytes(a), Value::Bytes(b)) if a != b
                        && kabi_types::uca::equal(
                            std::str::from_utf8(a).unwrap_or(""),
                            std::str::from_utf8(b).unwrap_or("")))
                })
        })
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
    let t = tuple(s, &idx.cols, phys);
    if let Some((_, old_phys)) = old {
        let old_null = idx.cols.iter().any(|&(p, _)| old_phys[p] == Value::Null);
        if !old_null && tuple(s, &idx.cols, old_phys) == t {
            return None;
        }
    }
    let clash = rows.iter().any(|(rid, r)| {
        old.is_none_or(|(o, _)| o != rid) && tuple(s, &idx.cols, &s.render_phys(r)) == t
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
            RowId::Pk(tuple(s, &s.pk, &phys))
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
    if seeds().len() >= 64 {
        assert!(total.undrops > 0 && total.renamed_undrops > 0, "sin UNDROP");
        assert!(total.schema_drops > 0, "sin DROP DATABASE");
        assert!(total.shredded_purges > 0, "ningún borrado completo");
        assert!(total.multi_inserts > 0 && total.statements_undone > 0);
        assert!(total.savepoints > 0 && total.savepoint_rollbacks > 0);
        assert!(total.savepoint_releases > 0 && total.missing_savepoints > 0);
        assert!(
            total.purged_tables > 0 && total.full_checks > 0,
            "sin purga"
        );
        assert!(
            total.ai_ci_duplicates > 0,
            "sin duplicados por intercalación"
        );
        assert!(
            total.checks_created > 0 && total.checks_deferred > 0,
            "sin CHECK"
        );
        assert!(total.check_violations > 0, "ningún CHECK incumplido");
        assert!(total.checks_validated > 0 && total.validations_failed > 0);
        assert!(total.checks_altered > 0 && total.checks_verified > 0);
        assert!(
            total.rows_rejected_by_check > 0,
            "ninguna fila rechazada por un CHECK"
        );
    }
}
