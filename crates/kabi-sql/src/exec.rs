//! Ejecución de sentencias: motor, sesiones y transacciones. Ver "Diseño del hito 6b".
//!
//! Un [`Engine`] tiene la base de datos y cada [`Session`] su esquema, su transacción,
//! sus variables y sus avisos. Cada sentencia es atómica: si falla, se deshace solo
//! ella y la transacción sigue. Con `autocommit`, una sentencia fuera de una
//! transacción explícita es su propia transacción.
//!
//! El DDL es transaccional y no confirma la transacción en curso (MySQL la confirma sin
//! avisar; PostgreSQL y SQL Server, no).

mod access;
mod bind;
mod ddl;
mod dml;
mod query;

use crate::ast::{Assigned, Isolation, SetItem, Statement, VarScope};
use crate::parse::{SqlError, parse};
use kabi_catalog::{Database, DbError};
use kabi_env::Disk;
use kabi_expr::{BindError, Coercibility, Ctx, EvalError, Ty};
use kabi_txn::{TxnError, TxnId};
use kabi_types::{DateTime, Value};
use std::collections::HashMap;
use std::fmt;

/// Error de una sentencia, con el código de MySQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecError {
    /// Código de error de MySQL.
    pub code: u16,
    /// Mensaje.
    pub message: String,
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ERROR {}: {}", self.code, self.message)
    }
}

impl std::error::Error for ExecError {}

/// Por qué no terminó una sentencia.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Falló: se deshizo entera y la transacción sigue, salvo un interbloqueo (1213),
    /// que la aborta.
    Error(ExecError),
    /// Una fila la tiene bloqueada esa transacción. La sentencia se deshizo: se repite
    /// cuando la otra termine.
    Wait(TxnId),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Error(e) => e.fmt(f),
            Failure::Wait(t) => write!(f, "espera a la transacción {t}"),
        }
    }
}

impl std::error::Error for Failure {}

impl From<DbError> for Failure {
    fn from(e: DbError) -> Self {
        match e {
            DbError::Txn(TxnError::Wait(holder)) => Failure::Wait(holder),
            e => Failure::Error(ExecError {
                code: e.code(),
                message: e.to_string(),
            }),
        }
    }
}

impl From<SqlError> for Failure {
    fn from(e: SqlError) -> Self {
        Failure::Error(ExecError {
            code: e.code,
            message: e.message,
        })
    }
}

impl From<BindError> for Failure {
    fn from(e: BindError) -> Self {
        fail(e.code(), e.to_string())
    }
}

impl From<EvalError> for Failure {
    fn from(e: EvalError) -> Self {
        fail(e.code(), e.to_string())
    }
}

pub(crate) type Run<T> = Result<T, Failure>;

pub(crate) fn fail(code: u16, message: impl Into<String>) -> Failure {
    Failure::Error(ExecError {
        code,
        message: message.into(),
    })
}

/// `ER_NOT_SUPPORTED_YET` (1235).
pub(crate) fn pending(what: &str) -> Failure {
    fail(1235, format!("{what} aún no se admite"))
}

/// Columna de un resultado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultColumn {
    /// Nombre: el alias, el nombre de la columna o el texto de la expresión.
    pub name: String,
    /// Tipo.
    pub ty: Ty,
}

/// Resultado de una sentencia.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Filas de una consulta.
    Rows {
        /// Columnas.
        columns: Vec<ResultColumn>,
        /// Filas.
        rows: Vec<Vec<Value>>,
    },
    /// Sentencia sin filas.
    Done {
        /// Filas afectadas, contadas como MySQL: las cambiadas de verdad en un
        /// `UPDATE`, y 2 por cada fila que `ON DUPLICATE KEY UPDATE` cambia.
        affected: u64,
    },
}

/// Aviso de una sentencia (`SHOW WARNINGS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// Código de MySQL.
    pub code: u16,
    /// Mensaje.
    pub message: String,
}

/// Sesión: el estado de una conexión.
#[derive(Debug)]
pub struct Session {
    id: u64,
    schema: Option<String>,
    txn: Option<TxnId>,
    autocommit: bool,
    vars: HashMap<String, Value>,
    warnings: Vec<Notice>,
    user: String,
    pub(crate) last_insert_id: u64,
}

impl Session {
    /// Identificador de la conexión (`CONNECTION_ID()`).
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Esquema actual (`USE`).
    pub fn schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    /// Transacción abierta, si la hay.
    pub fn txn(&self) -> Option<TxnId> {
        self.txn
    }

    /// Primer valor `AUTO_INCREMENT` que generó el último `INSERT` que generó alguno
    /// (`LAST_INSERT_ID()`).
    pub fn last_insert_id(&self) -> u64 {
        self.last_insert_id
    }

    /// Avisos de la última sentencia.
    pub fn warnings(&self) -> &[Notice] {
        &self.warnings
    }

    pub(crate) fn warn(&mut self, code: u16, message: impl Into<String>) {
        // Como `max_error_count` de MySQL.
        if self.warnings.len() < 1024 {
            self.warnings.push(Notice {
                code,
                message: message.into(),
            });
        }
    }
}

/// Trabajo de lectura hecho por las sentencias.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecStats {
    /// Filas leídas de las tablas, antes de filtrar.
    pub rows_read: u64,
    /// Recorridos completos de una tabla.
    pub full_scans: u64,
    /// Lecturas por un rango de la clave primaria o de un índice.
    pub range_scans: u64,
}

/// Lo que una sentencia necesita de su sesión y del momento en que se ejecuta.
pub(crate) struct Cx<'a> {
    pub s: &'a mut Session,
    /// Valores de los marcadores `?`.
    pub params: &'a [Value],
    /// `NOW()`: el mismo en toda la sentencia, en UTC.
    pub now: DateTime,
    /// Lecturas de esta sentencia.
    pub stats: std::cell::Cell<ExecStats>,
}

impl Cx<'_> {
    /// Apunta una lectura de `rows` filas, por un rango o recorriendo la tabla.
    pub fn read(&self, rows: usize, range: bool) {
        let mut s = self.stats.get();
        s.rows_read += rows as u64;
        if range {
            s.range_scans += 1;
        } else {
            s.full_scans += 1;
        }
        self.stats.set(s);
    }

    /// Contexto de evaluación; `strict` en las sentencias que escriben.
    pub fn eval(&self, strict: bool) -> Ctx {
        Ctx::new(strict)
    }

    /// Pasa a la sesión los avisos de una evaluación.
    pub fn absorb(&mut self, cx: &Ctx) {
        for w in cx.warnings() {
            self.s.warn(w.code(), w.to_string());
        }
    }

    /// Esquema de un nombre sin calificar (`ER_NO_DB_ERROR`, 1046, si no hay).
    pub fn schema_of(&self, schema: &Option<String>) -> Run<String> {
        schema
            .clone()
            .or_else(|| self.s.schema.clone())
            .ok_or_else(|| fail(1046, "no se ha elegido un esquema (USE)"))
    }
}

/// Motor SQL sobre una base de datos.
#[derive(Debug)]
pub struct Engine<D> {
    db: Database<D>,
    now_ms: u64,
    sessions: u64,
    stats: ExecStats,
}

impl<D: Disk> Engine<D> {
    /// Motor sobre `db`.
    pub fn new(db: Database<D>) -> Self {
        Engine {
            db,
            now_ms: 0,
            sessions: 0,
            stats: ExecStats::default(),
        }
    }

    /// La base de datos.
    pub fn database(&mut self) -> &mut Database<D> {
        &mut self.db
    }

    /// Lecturas hechas por todas las sentencias (para medir un plan).
    pub fn stats(&self) -> ExecStats {
        self.stats
    }

    /// Devuelve la base de datos.
    pub fn into_database(self) -> Database<D> {
        self.db
    }

    /// Fija el reloj, en milisegundos desde 1970 (UTC): lo ven `NOW()` y la retención
    /// de la papelera.
    pub fn set_now(&mut self, ms: u64) {
        self.now_ms = ms;
        self.db.set_now(ms);
    }

    /// Abre una sesión.
    pub fn session(&mut self) -> Session {
        self.sessions += 1;
        Session {
            id: self.sessions,
            schema: None,
            txn: None,
            autocommit: true,
            vars: HashMap::new(),
            warnings: Vec::new(),
            user: "root@localhost".to_string(),
            last_insert_id: 0,
        }
    }

    /// Cierra una sesión: deshace su transacción.
    pub fn close(&mut self, mut s: Session) {
        if let Some(t) = s.txn.take() {
            let _ = self.db.rollback(t);
        }
    }

    fn commit(&mut self, s: &mut Session) -> Run<()> {
        if let Some(t) = s.txn.take() {
            self.db.commit(t)?;
        }
        Ok(())
    }

    /// Ejecuta una sentencia con los valores de sus marcadores `?`.
    pub fn execute(&mut self, s: &mut Session, sql: &str, params: &[Value]) -> Run<Outcome> {
        s.warnings.clear();
        let parsed = parse(sql)?;
        if parsed.params as usize != params.len() {
            // `ER_WRONG_ARGUMENTS`.
            return Err(fail(
                1210,
                format!(
                    "la sentencia tiene {} marcadores y se dieron {} valores",
                    parsed.params,
                    params.len()
                ),
            ));
        }
        for w in parsed.warnings {
            s.warn(1105, w);
        }
        let done = Ok(Outcome::Done { affected: 0 });
        match &parsed.statement {
            Statement::Begin { read_only } => {
                if *read_only {
                    return Err(pending("START TRANSACTION READ ONLY"));
                }
                // Como MySQL: confirma la que hubiera.
                self.commit(s)?;
                s.txn = Some(self.db.begin()?);
                done
            }
            Statement::Commit => {
                self.commit(s)?;
                done
            }
            Statement::Rollback => {
                if let Some(t) = s.txn.take() {
                    self.db.rollback(t)?;
                }
                done
            }
            Statement::Savepoint(name) => {
                // Fuera de una transacción no hay nada que guardar, como en MySQL.
                if let Some(t) = s.txn {
                    self.db.savepoint(t, name)?;
                }
                done
            }
            Statement::RollbackTo(name) | Statement::Release(name) => {
                let Some(t) = s.txn else {
                    return Err(DbError::NoSuchSavepoint(name.clone()).into());
                };
                if matches!(parsed.statement, Statement::RollbackTo(_)) {
                    self.db.rollback_to_savepoint(t, name)?;
                } else {
                    self.db.release_savepoint(t, name)?;
                }
                done
            }
            Statement::Set(items) => {
                self.set(s, items, params)?;
                done
            }
            Statement::LockTables(_) | Statement::UnlockTables => {
                s.warn(
                    1105,
                    "LOCK TABLES no hace nada: las filas se bloquean solas",
                );
                done
            }
            statement => self.in_txn(s, statement, params),
        }
    }

    /// Ejecuta una sentencia dentro de la transacción de la sesión, o de una propia.
    fn in_txn(&mut self, s: &mut Session, statement: &Statement, params: &[Value]) -> Run<Outcome> {
        let (txn, own) = match s.txn {
            Some(t) => (t, false),
            None => (self.db.begin()?, true),
        };
        let now = DateTime::from_epoch_micros(self.now_ms as i64 * 1000)
            .ok_or_else(|| fail(1030, "reloj fuera de rango"))?;
        let sp = self.db.txn_manager().savepoint(txn).map_err(DbError::Txn)?;
        let mut cx = Cx {
            s,
            params,
            now,
            stats: Default::default(),
        };
        let r = self.run(&mut cx, txn, statement);
        let read = cx.stats.get();
        self.stats.rows_read += read.rows_read;
        self.stats.full_scans += read.full_scans;
        self.stats.range_scans += read.range_scans;
        let s = cx.s;
        match r {
            Ok(out) => {
                if own && s.autocommit {
                    self.db.commit(txn)?;
                } else {
                    s.txn = Some(txn);
                }
                Ok(out)
            }
            Err(e) => {
                // Un interbloqueo ya abortó la transacción.
                let alive = self.db.txn_manager().read_ts(txn).is_some();
                if !alive {
                    s.txn = None;
                } else if own {
                    self.db.rollback(txn)?;
                } else {
                    self.db
                        .txn_manager()
                        .rollback_to(txn, sp)
                        .map_err(DbError::Txn)?;
                }
                Err(e)
            }
        }
    }

    fn run(&mut self, cx: &mut Cx<'_>, txn: TxnId, statement: &Statement) -> Run<Outcome> {
        let db = &mut self.db;
        match statement {
            Statement::Select(q) => {
                let (columns, rows) = query::query(db, cx, txn, q)?;
                Ok(Outcome::Rows { columns, rows })
            }
            Statement::Insert(i) => dml::insert(db, cx, txn, i),
            Statement::Update(u) => dml::update(db, cx, txn, u),
            Statement::Delete(d) => dml::delete(db, cx, txn, d),
            Statement::Show(_) => Err(pending("SHOW")),
            Statement::Explain {
                analyze,
                format,
                statement,
            } => {
                let (columns, rows) = query::explain(db, cx, txn, statement, *analyze, *format)?;
                Ok(Outcome::Rows { columns, rows })
            }
            Statement::Analyze(tables) => {
                // Como MySQL: una fila por tabla con el resultado.
                let text = |s: String| Value::Bytes(s.into_bytes());
                let mut rows = Vec::new();
                for t in tables {
                    let (schema, d) = bind::table_of(db, cx, txn, t)?;
                    db.analyze(txn, &d)?;
                    rows.push(vec![
                        text(format!("{schema}.{}", d.name)),
                        text("analyze".to_string()),
                        text("status".to_string()),
                        text("OK".to_string()),
                    ]);
                }
                let ty = Ty::Str(kabi_types::Collation::Utf8mb4AiCi, Coercibility::Coercible);
                let columns = ["Table", "Op", "Msg_type", "Msg_text"]
                    .iter()
                    .map(|n| ResultColumn {
                        name: n.to_string(),
                        ty,
                    })
                    .collect();
                Ok(Outcome::Rows { columns, rows })
            }
            Statement::Export(_) => Err(pending("EXPORT SCHEMA")),
            Statement::PurgeTable(_) | Statement::PurgeRecycleBin => Err(pending("PURGE")),
            other => ddl::run(db, cx, txn, other),
        }
    }

    fn set(&mut self, s: &mut Session, items: &[SetItem], params: &[Value]) -> Run<()> {
        let now = DateTime::from_epoch_micros(self.now_ms as i64 * 1000)
            .ok_or_else(|| fail(1030, "reloj fuera de rango"))?;
        for item in items {
            match item {
                SetItem::UserVar { name, value } => {
                    let mut cx = Cx {
                        s,
                        params,
                        now,
                        stats: Default::default(),
                    };
                    let t = bind::typed(&cx, value, None)?;
                    let mut ev = cx.eval(false);
                    let v = t.eval(&[], &mut ev)?;
                    cx.absorb(&ev);
                    s.vars.insert(name.to_lowercase(), v);
                }
                SetItem::SysVar {
                    scope: VarScope::Global,
                    name,
                    ..
                } => return Err(pending(&format!("SET GLOBAL {name}"))),
                SetItem::SysVar { name, value, .. } if name == "autocommit" => {
                    let on = match value {
                        Assigned::Default => true,
                        Assigned::Expr(e) => {
                            let cx = Cx {
                                s,
                                params,
                                now,
                                stats: Default::default(),
                            };
                            let t = bind::typed(&cx, e, None)?;
                            match t.eval(&[], &mut cx.eval(false))? {
                                Value::Int(0) => false,
                                Value::Int(1) => true,
                                Value::Bytes(b) if b.eq_ignore_ascii_case(b"on") => true,
                                Value::Bytes(b) if b.eq_ignore_ascii_case(b"off") => false,
                                // `ER_WRONG_VALUE_FOR_VAR`.
                                _ => return Err(fail(1231, "autocommit solo admite 0 y 1")),
                            }
                        }
                    };
                    // Como MySQL: encenderlo confirma la transacción abierta.
                    if on && !s.autocommit {
                        self.commit(s)?;
                    }
                    s.autocommit = on;
                }
                SetItem::SysVar { name, .. } => {
                    return Err(pending(&format!("la variable {name}")));
                }
                // Los nombres y las cadenas son siempre utf8mb4.
                SetItem::Names(_) => {}
                SetItem::Transaction {
                    isolation,
                    read_only,
                    ..
                } => {
                    if !matches!(isolation, None | Some(Isolation::RepeatableRead))
                        || *read_only == Some(true)
                    {
                        return Err(pending(
                            "otro aislamiento que REPEATABLE READ con lectura y escritura",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}
