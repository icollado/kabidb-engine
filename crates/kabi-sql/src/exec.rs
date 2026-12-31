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
mod auth;
mod bind;
mod ddl;
mod dml;
mod query;
mod show;
mod vars;

use crate::ast::{
    Assigned, Export, Expr, Isolation, ObjectName, PrepareFrom, SetItem, Show, Statement, VarScope,
};
use crate::parse::{SqlError, parse};
use kabi_catalog::{Database, DbError, ExportOptions, Level, Target, Who, export_tables, privs};
use kabi_env::Disk;
use kabi_expr::{BindError, Coercibility, Ctx, EvalError, Ty};
use kabi_storage::Entropy;
use kabi_txn::{TxnError, TxnId};
use kabi_types::{DateTime, Value};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

pub use auth::{DEFAULT_LOCK_MINUTES, DEFAULT_MAX_FAILURES, KDF_ITERATIONS, MIN_PASSWORD};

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
    /// De qué columna sale, si es una columna de una tabla tal cual.
    pub origin: Option<Origin>,
}

/// La columna de una tabla de la que sale, sin cambios, una columna de un resultado.
/// Una expresión, o una columna de una tabla derivada o de una unión, no tiene.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// Esquema de la tabla.
    pub schema: String,
    /// Tabla.
    pub table: String,
    /// Alias con el que se leyó, o su nombre.
    pub alias: String,
    /// Columna.
    pub column: String,
    /// Es de la clave primaria.
    pub primary: bool,
    /// Tiene un índice único para ella sola.
    pub unique: bool,
    /// Es `AUTO_INCREMENT`.
    pub auto_increment: bool,
}

/// Lo que el motor pregunta mientras ejecuta una sentencia, cada [`QUANTUM`] filas de
/// trabajo ([`Engine::set_quantum`]). Ver "Diseño del hito 12".
pub trait Watch {
    /// Un reloj que solo avanza, en milisegundos: con él se mide `max_execution_time`.
    fn now_ms(&mut self) -> u64;
    /// La sesión de quien ha pedido que la sentencia pare (`KILL`), si alguien lo ha
    /// pedido. Cada petición se enseña una vez. El motor comprueba si puede.
    fn killer(&mut self) -> Option<&Session>;
    /// `true` si quien lanzó la sentencia ya no está para recibir el resultado: se
    /// corta, porque nadie lo va a leer.
    fn abandoned(&mut self) -> bool {
        false
    }
    /// El motor ofrece su puerta: con ella se puede autenticar a quien llega mientras
    /// la sentencia sigue. Ver "Diseño del hito 14".
    fn attend(&mut self, door: &mut dyn Door) {
        let _ = door;
    }
    /// Las demás conexiones que hay, para `SHOW PROCESSLIST`. La que ejecuta la
    /// sentencia no va: la añade el motor.
    fn processes(&mut self) -> Vec<Process> {
        Vec::new()
    }
}

/// La puerta del motor: lo único que se le puede pedir mientras ejecuta la sentencia
/// de otro. Autentica cuentas y elige su esquema inicial; por ella no se ejecuta
/// ninguna sentencia. [`Engine`] también lo es, para entrar cuando está libre.
pub trait Door {
    /// Como [`Engine::authenticate`].
    fn authenticate(&mut self, user: &str, host: &str, password: &str) -> Run<Session>;
    /// Como [`Engine::fast_authenticate`].
    fn fast_authenticate(
        &mut self,
        user: &str,
        host: &str,
        nonce: &[u8],
        scramble: &[u8],
    ) -> Run<Option<Session>>;
    /// El esquema con el que una sesión recién abierta empieza: como su primer `USE`.
    fn choose(&mut self, s: &mut Session, schema: &str) -> Run<()>;
    /// `SHOW [FULL] PROCESSLIST` para la sesión `s`: la única sentencia que se
    /// responde por la puerta, porque es la que dice qué tiene ocupado al motor.
    /// `others` son las demás conexiones; la que ejecuta la añade el motor.
    fn processlist(&mut self, s: &mut Session, full: bool, others: Vec<Process>) -> Run<Outcome>;
    /// Un `SET` de una sesión sin transacción abierta: cambia la sesión y no toca
    /// datos. Es lo que un cliente envía nada más conectar (`SET NAMES`,
    /// `SET autocommit`); sin esto, entrar con el motor ocupado no le serviría.
    /// Cualquier otra sentencia, o una transacción abierta, es un error.
    fn set(&mut self, s: &mut Session, sql: &str) -> Run<Outcome>;
}

/// Una conexión, tal como la enseña `SHOW PROCESSLIST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub(crate) id: u64,
    pub(crate) host: String,
    /// Cuenta con la que entró; `None` si aún no se ha autenticado.
    pub(crate) account: Option<Who>,
    pub(crate) schema: Option<String>,
    pub(crate) seconds: u64,
    pub(crate) doing: Doing,
}

/// Lo que hace una conexión.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Doing {
    /// Nada.
    Idle,
    /// Espera un bloqueo, con ese texto tal como llegó: se enseña solo si es discreto.
    Waiting(Option<String>),
    /// Ejecuta esa sentencia: el texto lo da el motor, ya sin contraseñas.
    Running(Option<String>),
}

impl Process {
    /// La conexión `id`, que llegó desde `host` y lleva `seconds` segundos como está.
    /// `session` es su sesión, si ya se autenticó.
    pub fn new(id: u64, host: &str, session: Option<&Session>, seconds: u64) -> Self {
        Process {
            id,
            host: host.to_string(),
            account: session.map(|s| s.account.clone()),
            schema: session.and_then(|s| s.schema.clone()),
            seconds,
            doing: Doing::Idle,
        }
    }

    /// Espera un bloqueo con esa sentencia (`None` si no hay texto que enseñar).
    pub fn waiting(mut self, sql: Option<&str>) -> Self {
        self.doing = Doing::Waiting(sql.map(str::to_string));
        self
    }
}

/// Caracteres de una sentencia que enseña `SHOW PROCESSLIST` sin `FULL`.
pub const INFO_SHOWN: usize = 100;

/// El texto de una sentencia, si se puede enseñar a otros: `None` si lleva una
/// contraseña, o si no se puede analizar y por tanto no se sabe si la lleva.
pub fn discreet(sql: &str) -> Option<&str> {
    match parse(sql) {
        Ok(p) if !p.statement.carries_secret() => Some(sql),
        _ => None,
    }
}

/// El vigilante de quien no vigila: nadie pide parar y el tiempo no pasa.
#[derive(Debug, Clone, Copy, Default)]
pub struct Unwatched;

impl Watch for Unwatched {
    fn now_ms(&mut self) -> u64 {
        0
    }

    fn killer(&mut self) -> Option<&Session> {
        None
    }
}

/// Filas de trabajo entre dos preguntas al vigilante.
pub const QUANTUM: usize = 1024;

/// `ER_QUERY_INTERRUPTED` (1317): alguien la canceló con `KILL`.
pub const INTERRUPTED: u16 = 1317;
/// `ER_QUERY_TIMEOUT` (3024): pasó de `max_execution_time`.
pub const TIMED_OUT: u16 = 3024;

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
    /// `KILL`: el motor no tiene las conexiones. Quien las tiene busca esa, pregunta a
    /// [`Engine::may_kill`] y la corta.
    Kill {
        /// Solo la sentencia en curso; si no, la conexión entera.
        query: bool,
        /// Identificador de la conexión.
        id: u64,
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
    /// Quién se conectó y desde dónde (`USER()`).
    pub(crate) user: String,
    /// Cuenta con la que entró: sus permisos son los de la sesión.
    pub(crate) account: Who,
    /// Roles activos.
    pub(crate) roles: Vec<Who>,
    /// Contraseña caducada: solo puede cambiarla.
    pub(crate) must_change: bool,
    pub(crate) last_insert_id: u64,
    /// Variables de sistema cambiadas en la sesión.
    pub(crate) sys: HashMap<&'static str, Value>,
    /// Sentencias preparadas con `PREPARE`, por nombre en minúsculas.
    prepared: HashMap<String, Stored>,
    /// Sentencias preparadas por [`Engine::prepare`], por identificador.
    handles: HashMap<u32, Stored>,
    next_handle: u32,
}

/// Sentencia preparada: su árbol y cuántos marcadores tiene.
type Stored = Arc<(Statement, u32)>;

/// Sentencias preparadas que puede tener una sesión.
pub const MAX_PREPARED: usize = 1024;

impl Session {
    /// Identificador de la conexión (`CONNECTION_ID()`).
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Cambia el identificador: el servidor pone el de su saludo, para que
    /// `CONNECTION_ID()` y `KILL` hablen del mismo número.
    pub fn set_id(&mut self, id: u64) {
        self.id = id;
    }

    /// Esquema actual (`USE`).
    pub fn schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    /// `wait_timeout`: segundos que la conexión puede estar sin enviar nada.
    pub fn wait_timeout(&self) -> u64 {
        match vars::get(self, "wait_timeout") {
            Ok(Value::Int(n)) if n > 0 => n as u64,
            _ => 28_800,
        }
    }

    /// `autocommit`.
    pub fn autocommit(&self) -> bool {
        self.autocommit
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
    /// Permisos de la sesión, leídos del catálogo la primera vez que hacen falta.
    pub acl: std::cell::OnceCell<Vec<(Level, u16)>>,
    /// Con qué se derivan las contraseñas nuevas.
    pub kdf: Option<&'a RefCell<auth::Kdf>>,
    /// Quien vigila la sentencia.
    pub watch: RefCell<Option<&'a mut dyn Watch>>,
    /// Trabajo hecho desde la última pregunta al vigilante.
    pub work: std::cell::Cell<usize>,
    /// Hora del vigilante a la que la sentencia tiene que haber acabado.
    pub deadline: Option<u64>,
    /// Trabajo entre dos preguntas al vigilante.
    pub quantum: usize,
    /// Lo que hace falta para abrir la puerta a quien llega durante la sentencia.
    pub way: Option<Way<'a>>,
}

/// Lo que la autenticación necesita del motor, además de la base de datos.
#[derive(Clone, Copy)]
pub(crate) struct Way<'a> {
    kdf: &'a RefCell<auth::Kdf>,
    fast: &'a RefCell<auth::Fast>,
    sessions: &'a Cell<u64>,
    now_ms: u64,
    now: Option<DateTime>,
    /// Hora del vigilante al empezar la sentencia: lo que ha pasado desde entonces
    /// también cuenta para los bloqueos de cuenta.
    started: u64,
    /// La sentencia en curso.
    statement: Option<&'a Statement>,
}

/// La puerta: la base de datos y lo que la autenticación necesita.
struct Gate<'a, D> {
    db: &'a mut Database<D>,
    way: Way<'a>,
    /// La sesión que ejecuta la sentencia en curso y los milisegundos que lleva.
    running: Option<(&'a Session, u64)>,
}

impl<D> Gate<'_, D> {
    /// La sentencia en curso, como la enseña `SHOW PROCESSLIST`, con su texto
    /// normalizado.
    fn busy_with(&self) -> Option<Process> {
        let (s, ms) = self.running?;
        // El texto normalizado nunca lleva una contraseña ([`crate::ast::Secret`]).
        let text = self.way.statement.map(|st| st.to_string());
        let host = s.user.rsplit_once('@').map_or("", |(_, h)| h);
        let mut p = Process::new(s.id, host, Some(s), ms / 1000);
        p.doing = Doing::Running(text);
        Some(p)
    }
}

/// `ER_CON_COUNT_ERROR`: el motor no puede atender la puerta ahora.
fn busy() -> Failure {
    fail(1040, "el servidor está ocupado")
}

/// Una sesión nueva, aún de nadie.
fn new_session(sessions: &Cell<u64>) -> Session {
    sessions.set(sessions.get() + 1);
    Session {
        id: sessions.get(),
        schema: None,
        txn: None,
        autocommit: true,
        vars: HashMap::new(),
        warnings: Vec::new(),
        user: "root@localhost".to_string(),
        account: ("root".to_string(), "localhost".to_string()),
        roles: Vec::new(),
        must_change: false,
        last_insert_id: 0,
        sys: HashMap::new(),
        prepared: HashMap::new(),
        handles: HashMap::new(),
        next_handle: 0,
    }
}

impl<D: Disk> Door for Gate<'_, D> {
    fn authenticate(&mut self, user: &str, host: &str, password: &str) -> Run<Session> {
        let w = self.way;
        let (Ok(kdf), Ok(mut fast)) = (w.kdf.try_borrow(), w.fast.try_borrow_mut()) else {
            return Err(busy());
        };
        let s = new_session(w.sessions);
        auth::authenticate(self.db, &kdf, &mut fast, w.now_ms, s, host, user, password)
    }

    fn fast_authenticate(
        &mut self,
        user: &str,
        host: &str,
        nonce: &[u8],
        scramble: &[u8],
    ) -> Run<Option<Session>> {
        let w = self.way;
        let Ok(mut fast) = w.fast.try_borrow_mut() else {
            return Err(busy());
        };
        let s = new_session(w.sessions);
        auth::fast_authenticate(self.db, &mut fast, w.now_ms, s, host, user, nonce, scramble)
    }

    fn choose(&mut self, s: &mut Session, schema: &str) -> Run<()> {
        let now = self
            .way
            .now
            .ok_or_else(|| fail(1030, "reloj fuera de rango"))?;
        let statement = Statement::Use(schema.to_string());
        s.warnings.clear();
        auth::check_expired(s, &statement)?;
        let txn = self.db.begin()?;
        let mut cx = Cx {
            s,
            params: &[],
            now,
            stats: Default::default(),
            acl: Default::default(),
            kdf: None,
            watch: RefCell::new(None),
            work: Default::default(),
            deadline: None,
            quantum: QUANTUM,
            way: None,
        };
        let r = Engine::<D>::run(self.db, &mut cx, txn, &statement);
        // `USE` no escribe: no hay nada que confirmar.
        self.db.rollback(txn)?;
        r.map(|_| ())
    }

    fn processlist(
        &mut self,
        s: &mut Session,
        full: bool,
        mut others: Vec<Process>,
    ) -> Run<Outcome> {
        let now = self
            .way
            .now
            .ok_or_else(|| fail(1030, "reloj fuera de rango"))?;
        s.warnings.clear();
        auth::check_expired(s, &Statement::Show(Show::Processlist { full }))?;
        others.extend(self.busy_with());
        let txn = self.db.begin()?;
        let cx = Cx {
            s,
            params: &[],
            now,
            stats: Default::default(),
            acl: Default::default(),
            kdf: None,
            watch: RefCell::new(None),
            work: Default::default(),
            deadline: None,
            quantum: QUANTUM,
            way: None,
        };
        let r = show::processlist(self.db, &cx, txn, full, others);
        // Solo lee los permisos de quien pregunta.
        self.db.rollback(txn)?;
        r.map(|(columns, rows)| Outcome::Rows { columns, rows })
    }

    fn set(&mut self, s: &mut Session, sql: &str) -> Run<Outcome> {
        let parsed = match parse(sql) {
            Ok(p) => p,
            Err(e) => {
                s.warnings.clear();
                return Err(e.into());
            }
        };
        let Statement::Set(items) = &parsed.statement else {
            return Err(busy());
        };
        // Con una transacción abierta, `SET autocommit = 1` la confirmaría.
        if s.txn.is_some() {
            return Err(busy());
        }
        Engine::<D>::admit(s, &parsed.statement, parsed.params, 0, parsed.warnings)?;
        Engine::<D>::set(self.db, self.way.now, s, items, &[])?;
        Ok(Outcome::Done { affected: 0 })
    }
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

    /// Apunta `work` filas de trabajo y, cada [`QUANTUM`], pregunta al vigilante si
    /// la sentencia tiene que parar: por tiempo (3024) o porque alguien que puede lo
    /// ha pedido (1317). Quien pide sin poder no cambia nada.
    pub fn tick<D: Disk>(&self, db: &mut Database<D>, work: usize) -> Run<()> {
        let done = self.work.get().saturating_add(work.max(1));
        if done < self.quantum {
            self.work.set(done);
            return Ok(());
        }
        self.work.set(0);
        let mut guard = self.watch.borrow_mut();
        let Some(watch) = guard.as_mut() else {
            return Ok(());
        };
        // La hora se mira una vez por pregunta.
        let now = watch.now_ms();
        if let Some(deadline) = self.deadline
            && now >= deadline
        {
            return Err(fail(
                TIMED_OUT,
                "la consulta se interrumpió: pasó de max_execution_time",
            ));
        }
        if let Some(mut way) = self.way {
            let elapsed = now.saturating_sub(way.started);
            way.now_ms = way.now_ms.saturating_add(elapsed);
            let running = Some((&*self.s, elapsed));
            watch.attend(&mut Gate { db, way, running });
        }
        if watch.abandoned() {
            return Err(fail(
                INTERRUPTED,
                "la sentencia se interrumpió: su cliente cerró la conexión",
            ));
        }
        if let Some(by) = watch.killer()
            && auth::may_kill(db, by, self.s)
        {
            return Err(fail(
                INTERRUPTED,
                "se interrumpió la ejecución de la sentencia",
            ));
        }
        Ok(())
    }

    /// Derivación de contraseñas.
    pub fn kdf(&self) -> Run<std::cell::RefMut<'_, auth::Kdf>> {
        match self.kdf {
            Some(k) => Ok(k.borrow_mut()),
            None => Err(pending("esta sentencia aquí")),
        }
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

impl<D: Disk> Door for Engine<D> {
    fn authenticate(&mut self, user: &str, host: &str, password: &str) -> Run<Session> {
        Engine::authenticate(self, user, host, password)
    }

    fn fast_authenticate(
        &mut self,
        user: &str,
        host: &str,
        nonce: &[u8],
        scramble: &[u8],
    ) -> Run<Option<Session>> {
        Engine::fast_authenticate(self, user, host, nonce, scramble)
    }

    fn choose(&mut self, s: &mut Session, schema: &str) -> Run<()> {
        self.gate().choose(s, schema)
    }

    fn processlist(&mut self, s: &mut Session, full: bool, others: Vec<Process>) -> Run<Outcome> {
        self.gate().processlist(s, full, others)
    }

    fn set(&mut self, s: &mut Session, sql: &str) -> Run<Outcome> {
        self.gate().set(s, sql)
    }
}

/// Motor SQL sobre una base de datos.
#[derive(Debug)]
pub struct Engine<D> {
    db: Database<D>,
    now_ms: u64,
    sessions: Cell<u64>,
    stats: ExecStats,
    kdf: RefCell<auth::Kdf>,
    /// Cuentas que pueden usar la autenticación rápida.
    fast: RefCell<auth::Fast>,
    /// Filas de trabajo entre dos preguntas al vigilante.
    quantum: usize,
}

impl<D: Disk> Engine<D> {
    /// Motor sobre `db`.
    pub fn new(db: Database<D>) -> Self {
        Engine {
            db,
            now_ms: 0,
            sessions: Cell::new(0),
            stats: ExecStats::default(),
            kdf: RefCell::new(auth::Kdf {
                entropy: Entropy::System,
                iterations: auth::KDF_ITERATIONS,
            }),
            fast: RefCell::new(auth::Fast::new()),
            quantum: QUANTUM,
        }
    }

    /// Filas de trabajo entre dos preguntas al vigilante de una sentencia. Menos de
    /// [`QUANTUM`] solo tiene sentido en pruebas: preguntar cuesta.
    pub fn set_quantum(&mut self, rows: usize) {
        self.quantum = rows.max(1);
    }

    /// Fuente de aleatoriedad para las sales de las contraseñas (en producción, la del
    /// sistema; en la simulación, una con semilla).
    pub fn set_entropy(&mut self, entropy: Entropy) {
        self.kdf.get_mut().entropy = entropy;
    }

    /// Vueltas de la derivación de las contraseñas nuevas. Las ya guardadas conservan
    /// las suyas. Menos de [`KDF_ITERATIONS`] solo tiene sentido en pruebas.
    pub fn set_password_iterations(&mut self, iterations: u32) {
        self.kdf.get_mut().iterations = iterations.max(1);
    }

    /// La puerta, con el motor libre.
    fn gate(&mut self) -> Gate<'_, D> {
        let way = Way {
            kdf: &self.kdf,
            fast: &self.fast,
            sessions: &self.sessions,
            now_ms: self.now_ms,
            now: self.now(),
            started: 0,
            statement: None,
        };
        Gate {
            db: &mut self.db,
            way,
            running: None,
        }
    }

    /// Abre la sesión de `user`, que se conecta desde `host`, si su contraseña es esa.
    /// Los fallos se cuentan y bloquean la cuenta al pasar de su máximo.
    pub fn authenticate(&mut self, user: &str, host: &str, password: &str) -> Run<Session> {
        self.gate().authenticate(user, host, password)
    }

    /// Autenticación rápida de `caching_sha2_password`: `scramble` es la respuesta del
    /// cliente al reto `nonce`. `Ok(None)` es que hace falta la completa, con
    /// [`Engine::authenticate`]; un error, que la cuenta está bloqueada.
    pub fn fast_authenticate(
        &mut self,
        user: &str,
        host: &str,
        nonce: &[u8],
        scramble: &[u8],
    ) -> Run<Option<Session>> {
        self.gate().fast_authenticate(user, host, nonce, scramble)
    }

    /// Devuelve la sesión a como estaba al entrar (`COM_RESET_CONNECTION`): deshace su
    /// transacción y olvida su esquema, sus variables y sus sentencias preparadas. La
    /// cuenta es la misma.
    pub fn reset_session(&mut self, s: &mut Session) -> Run<()> {
        if let Some(t) = s.txn.take() {
            self.db.rollback(t)?;
        }
        let txn = self.db.begin()?;
        let account = self.db.account(txn, &s.account.0, &s.account.1);
        self.db.rollback(txn)?;
        s.roles = account?.map(|a| a.default_roles).unwrap_or_default();
        s.schema = None;
        s.autocommit = true;
        s.vars.clear();
        s.sys.clear();
        s.warnings.clear();
        s.prepared.clear();
        s.handles.clear();
        s.last_insert_id = 0;
        Ok(())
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
        new_session(&self.sessions)
    }

    /// Cierra una sesión: deshace su transacción.
    pub fn close(&mut self, mut s: Session) {
        if let Some(t) = s.txn.take() {
            let _ = self.db.rollback(t);
        }
    }

    /// El reloj como fecha y hora; `None` si no cabe.
    fn now(&self) -> Option<DateTime> {
        let micros = i64::try_from(self.now_ms).ok()?.checked_mul(1000)?;
        DateTime::from_epoch_micros(micros)
    }

    fn commit(&mut self, s: &mut Session) -> Run<()> {
        if let Some(t) = s.txn.take() {
            self.db.commit(t)?;
        }
        Ok(())
    }

    /// Devuelve a `root@localhost` la entrada y todos los permisos, con esa contraseña
    /// (1819 si es corta). No mira permisos ni hace falta sesión: es de quien tiene el
    /// nodo en sus manos, con el servidor parado.
    pub fn restore_root(&mut self, password: &str) -> Run<()> {
        auth::restore_root(&mut self.db, self.kdf.get_mut(), password)
    }

    /// `true` si la sesión `by` puede cortar con `KILL` a la sesión `target`: es de la
    /// misma cuenta o tiene `CREATE USER` global. Se mira en lo último confirmado.
    pub fn may_kill(&mut self, by: &Session, target: &Session) -> bool {
        auth::may_kill(&mut self.db, by, target)
    }

    /// Ejecuta una sentencia con los valores de sus marcadores `?`.
    pub fn execute(&mut self, s: &mut Session, sql: &str, params: &[Value]) -> Run<Outcome> {
        self.execute_watched(s, sql, params, &mut Unwatched)
    }

    /// Como [`Engine::execute`], con quien vigila la sentencia: puede cortarla.
    pub fn execute_watched(
        &mut self,
        s: &mut Session,
        sql: &str,
        params: &[Value],
        watch: &mut dyn Watch,
    ) -> Run<Outcome> {
        let parsed = match parse(sql) {
            Ok(p) => p,
            Err(e) => {
                s.warnings.clear();
                return Err(e.into());
            }
        };
        let (statement, wanted) = (&parsed.statement, parsed.params);
        self.run_statement(s, statement, wanted, params, parsed.warnings, watch)
    }

    /// Prepara una sentencia (el `COM_STMT_PREPARE` del protocolo): la analiza una vez y
    /// devuelve su identificador en la sesión y cuántos marcadores tiene.
    pub fn prepare(&mut self, s: &mut Session, sql: &str) -> Run<(u32, u32)> {
        let stored = Self::stored(sql)?;
        if s.prepared.len() + s.handles.len() >= MAX_PREPARED {
            return Err(too_many());
        }
        s.next_handle += 1;
        let params = stored.1;
        s.handles.insert(s.next_handle, stored);
        Ok((s.next_handle, params))
    }

    /// Ejecuta una sentencia preparada con [`Engine::prepare`].
    pub fn execute_prepared(&mut self, s: &mut Session, id: u32, params: &[Value]) -> Run<Outcome> {
        self.execute_prepared_watched(s, id, params, &mut Unwatched)
    }

    /// Como [`Engine::execute_prepared`], con quien vigila la sentencia.
    pub fn execute_prepared_watched(
        &mut self,
        s: &mut Session,
        id: u32,
        params: &[Value],
        watch: &mut dyn Watch,
    ) -> Run<Outcome> {
        let Some(stored) = s.handles.get(&id).cloned() else {
            return Err(unknown_statement(&id.to_string()));
        };
        self.run_statement(s, &stored.0, stored.1, params, Vec::new(), watch)
    }

    /// Olvida una sentencia preparada con [`Engine::prepare`]. `false` si no existía.
    pub fn close_prepared(&mut self, s: &mut Session, id: u32) -> bool {
        s.handles.remove(&id).is_some()
    }

    /// Analiza el texto de una sentencia que se va a preparar.
    fn stored(sql: &str) -> Run<Stored> {
        let p = parse(sql)?;
        if matches!(
            p.statement,
            Statement::Prepare { .. } | Statement::Execute { .. } | Statement::Deallocate(_)
        ) {
            // `ER_UNSUPPORTED_PS`.
            return Err(fail(1295, "esta sentencia no se puede preparar"));
        }
        Ok(Arc::new((p.statement, p.params)))
    }

    /// Lo que se comprueba antes de ejecutar cualquier sentencia: sus marcadores, los
    /// avisos del analizador y la contraseña caducada.
    fn admit(
        s: &mut Session,
        statement: &Statement,
        wanted: u32,
        given: usize,
        warnings: Vec<String>,
    ) -> Run<()> {
        // `SHOW WARNINGS` enseña los de la sentencia anterior.
        if !matches!(statement, Statement::Show(Show::Warnings)) {
            s.warnings.clear();
        }
        if wanted as usize != given {
            // `ER_WRONG_ARGUMENTS`.
            return Err(fail(
                1210,
                format!(
                    "la sentencia tiene {wanted} marcadores y se dieron {} valores",
                    given
                ),
            ));
        }
        for w in warnings {
            s.warn(1105, w);
        }
        auth::check_expired(s, statement)
    }

    fn run_statement(
        &mut self,
        s: &mut Session,
        statement: &Statement,
        wanted: u32,
        params: &[Value],
        warnings: Vec<String>,
        watch: &mut dyn Watch,
    ) -> Run<Outcome> {
        Self::admit(s, statement, wanted, params.len(), warnings)?;
        let done = Ok(Outcome::Done { affected: 0 });
        match statement {
            Statement::Prepare { name, from } => {
                let text = match from {
                    PrepareFrom::Text(t) => t.clone(),
                    PrepareFrom::Var(v) => match s.vars.get(&v.to_lowercase()) {
                        Some(Value::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
                        _ => {
                            return Err(fail(
                                1064,
                                format!("@{v} no tiene el texto de una sentencia"),
                            ));
                        }
                    },
                };
                let stored = Self::stored(&text)?;
                let key = name.to_lowercase();
                if !s.prepared.contains_key(&key)
                    && s.prepared.len() + s.handles.len() >= MAX_PREPARED
                {
                    return Err(too_many());
                }
                s.prepared.insert(key, stored);
                done
            }
            Statement::Execute { name, using } => {
                let Some(stored) = s.prepared.get(&name.to_lowercase()).cloned() else {
                    return Err(unknown_statement(name));
                };
                let values: Vec<Value> = using
                    .iter()
                    .map(|v| {
                        s.vars
                            .get(&v.to_lowercase())
                            .cloned()
                            .unwrap_or(Value::Null)
                    })
                    .collect();
                self.run_statement(s, &stored.0, stored.1, &values, Vec::new(), watch)
            }
            Statement::Deallocate(name) => match s.prepared.remove(&name.to_lowercase()) {
                Some(_) => done,
                None => Err(unknown_statement(name)),
            },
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
                if matches!(statement, Statement::RollbackTo(_)) {
                    self.db.rollback_to_savepoint(t, name)?;
                } else {
                    self.db.release_savepoint(t, name)?;
                }
                done
            }
            Statement::Set(items) => {
                let now = self.now();
                Self::set(&mut self.db, now, s, items, params)?;
                done
            }
            Statement::LockTables(_) | Statement::UnlockTables => {
                s.warn(
                    1105,
                    "LOCK TABLES no hace nada: las filas se bloquean solas",
                );
                done
            }
            Statement::Kill { query, id } => Ok(Outcome::Kill {
                query: *query,
                id: *id,
            }),
            statement => self.in_txn(s, statement, params, watch),
        }
    }

    /// Ejecuta una sentencia dentro de la transacción de la sesión, o de una propia.
    fn in_txn(
        &mut self,
        s: &mut Session,
        statement: &Statement,
        params: &[Value],
        watch: &mut dyn Watch,
    ) -> Run<Outcome> {
        let (txn, own) = match s.txn {
            Some(t) => (t, false),
            None => (self.db.begin()?, true),
        };
        let now = self
            .now()
            .ok_or_else(|| fail(1030, "reloj fuera de rango"))?;
        let sp = self.db.txn_manager().savepoint(txn).map_err(DbError::Txn)?;
        // `max_execution_time` solo corta consultas, como en MySQL.
        let started = watch.now_ms();
        let deadline = match (statement, vars::get(s, "max_execution_time")) {
            (Statement::Select(_), Ok(Value::Int(ms))) if ms > 0 => {
                Some(started.saturating_add(ms as u64))
            }
            _ => None,
        };
        let mut cx = Cx {
            s,
            params,
            now,
            stats: Default::default(),
            acl: Default::default(),
            kdf: Some(&self.kdf),
            watch: RefCell::new(Some(watch)),
            work: Default::default(),
            deadline,
            quantum: self.quantum,
            way: Some(Way {
                kdf: &self.kdf,
                fast: &self.fast,
                sessions: &self.sessions,
                now_ms: self.now_ms,
                now: Some(now),
                started,
                statement: Some(statement),
            }),
        };
        let r = Self::run(&mut self.db, &mut cx, txn, statement);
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

    fn run(
        db: &mut Database<D>,
        cx: &mut Cx<'_>,
        txn: TxnId,
        statement: &Statement,
    ) -> Run<Outcome> {
        if let Some(r) = auth::run(db, cx, txn, statement) {
            return r;
        }
        match statement {
            Statement::Select(q) => {
                let (columns, rows) = query::query(db, cx, txn, q)?;
                Ok(Outcome::Rows { columns, rows })
            }
            Statement::Insert(i) => unchecked(db, cx, txn, &[&i.table], |db, cx| {
                dml::insert(db, cx, txn, i)
            }),
            Statement::Update(u) => unchecked(db, cx, txn, &[&u.table], |db, cx| {
                dml::update(db, cx, txn, u)
            }),
            Statement::Delete(d) => unchecked(db, cx, txn, &[&d.table], |db, cx| {
                dml::delete(db, cx, txn, d)
            }),
            // Sin comprobar claves foráneas, dejan de ser fiables las de todas las
            // tablas que nombran: de más, nunca de menos.
            Statement::UpdateJoin(u) => {
                unchecked(db, cx, txn, &dml::tables_of(&u.from), |db, cx| {
                    dml::update_join(db, cx, txn, u)
                })
            }
            Statement::DeleteJoin(d) => {
                unchecked(db, cx, txn, &dml::tables_of(&d.from), |db, cx| {
                    dml::delete_join(db, cx, txn, d)
                })
            }
            Statement::Show(what) => {
                let (columns, rows) = show::show(db, cx, txn, what)?;
                Ok(Outcome::Rows { columns, rows })
            }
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
                    let need = privs::SELECT | privs::INSERT;
                    let (schema, d) = bind::table_of(db, cx, txn, t, need)?;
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
                        origin: None,
                    })
                    .collect();
                Ok(Outcome::Rows { columns, rows })
            }
            Statement::Export(e) => export(db, cx, txn, e),
            Statement::PurgeTable(t) => {
                let schema = cx.schema_of(&t.schema)?;
                auth::need_schema(db, cx, txn, &schema, privs::DROP)?;
                db.purge_table(txn, &schema, &t.name)?;
                Ok(Outcome::Done { affected: 0 })
            }
            Statement::PurgeRecycleBin => {
                auth::need_global(db, cx, txn, privs::DROP, "DROP en *.*")?;
                let n = db.purge_recycle_bin(txn)?;
                Ok(Outcome::Done { affected: n as u64 })
            }
            other => ddl::run(db, cx, txn, other),
        }
    }

    /// `SET`. Solo toca la base de datos al encender `autocommit` con una transacción
    /// abierta, que se confirma: sin transacción, no la toca.
    fn set(
        db: &mut Database<D>,
        now: Option<DateTime>,
        s: &mut Session,
        items: &[SetItem],
        params: &[Value],
    ) -> Run<()> {
        let now = now.ok_or_else(|| fail(1030, "reloj fuera de rango"))?;
        for item in items {
            match item {
                SetItem::UserVar { name, value } => {
                    let mut cx = Cx {
                        s,
                        params,
                        now,
                        stats: Default::default(),
                        acl: Default::default(),
                        kdf: None,
                        watch: RefCell::new(None),
                        work: Default::default(),
                        deadline: None,
                        quantum: QUANTUM,
                        way: None,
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
                SetItem::SysVar { name, value, .. } => {
                    let value = match value {
                        Assigned::Default => None,
                        // Como MySQL: una palabra suelta es su texto (`SET x = ON`).
                        Assigned::Expr(Expr::Col(word)) => {
                            Some(Value::Bytes(word.clone().into_bytes()))
                        }
                        Assigned::Expr(e) => {
                            let cx = Cx {
                                s,
                                params,
                                now,
                                stats: Default::default(),
                                acl: Default::default(),
                                kdf: None,
                                watch: RefCell::new(None),
                                work: Default::default(),
                                deadline: None,
                                quantum: QUANTUM,
                                way: None,
                            };
                            let t = bind::typed(&cx, e, None)?;
                            Some(t.eval(&[], &mut cx.eval(false))?)
                        }
                    };
                    let (name, v) = vars::check(s, name, value)?;
                    if name == "autocommit" {
                        let on = v == Value::Int(1);
                        // Como MySQL: encenderlo confirma la transacción abierta.
                        if on
                            && !s.autocommit
                            && let Some(t) = s.txn.take()
                        {
                            db.commit(t)?;
                        }
                        s.autocommit = on;
                    } else {
                        s.sys.insert(name, v);
                    }
                }
                // Los nombres y las cadenas son siempre utf8mb4, con su colación por
                // defecto.
                SetItem::Names(c) => {
                    if *c != kabi_types::Collation::Utf8mb4AiCi {
                        return Err(pending("SET NAMES con otra colación"));
                    }
                }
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

/// `ER_UNKNOWN_STMT_HANDLER`.
fn unknown_statement(name: &str) -> Failure {
    fail(1243, format!("no hay una sentencia preparada '{name}'"))
}

/// `ER_MAX_PREPARED_STMT_COUNT_REACHED`.
fn too_many() -> Failure {
    fail(
        1461,
        format!("la sesión ya tiene {MAX_PREPARED} sentencias preparadas"),
    )
}

/// Ejecuta una escritura sobre `tables`. Con `foreign_key_checks = 0` no comprueba las
/// claves foráneas, y antes marca como no fiables las de cada tabla y las que apuntan a
/// ella: lo que se escriba ya no está validado.
fn unchecked<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    tables: &[&ObjectName],
    write: impl FnOnce(&mut Database<D>, &mut Cx<'_>) -> Run<Outcome>,
) -> Run<Outcome> {
    if vars::on(cx.s, "foreign_key_checks") {
        return write(db, cx);
    }
    for table in tables {
        let schema = cx.schema_of(&table.schema)?;
        match db.distrust_foreign_keys(txn, &schema, &table.name) {
            // El error lo da la sentencia.
            Err(DbError::NoSuchTable) => {}
            r => r?,
        }
    }
    db.set_foreign_key_checks(false);
    let r = write(db, cx);
    db.set_foreign_key_checks(true);
    r
}

/// `EXPORT SCHEMA`: una fila por sentencia del DDL traducido al destino; los avisos de
/// la traducción quedan en la sesión. Con `DRY RUN`, las filas son los avisos.
fn export<D: Disk>(db: &mut Database<D>, cx: &mut Cx<'_>, txn: TxnId, e: &Export) -> Run<Outcome> {
    if e.datasource.is_some() {
        return Err(pending("EXPORT SCHEMA ... TO DATASOURCE"));
    }
    // `ER_WRONG_ARGUMENTS`.
    let target = Target::parse(&e.target).map_err(|b| {
        fail(
            1210,
            format!("destino de exportación desconocido: '{}'", b.0),
        )
    })?;
    let mut opts = ExportOptions::default();
    for (name, value) in &e.options {
        let on = match value.as_deref().map(str::to_ascii_lowercase).as_deref() {
            None | Some("1" | "true" | "on") => true,
            Some("0" | "false" | "off") => false,
            Some(v) => return Err(fail(1210, format!("la opción {name} no admite '{v}'"))),
        };
        match name.as_str() {
            "encryption" => opts.encryption = on,
            "if_not_exists" => opts.if_not_exists = on,
            "qualify" => opts.qualify = on,
            _ => {
                return Err(fail(
                    1210,
                    format!("opción de exportación desconocida: {name}"),
                ));
            }
        }
    }
    let known = db.schemas(txn)?;
    for schema in &e.schemas {
        if !known.contains(schema) {
            return Err(DbError::NoSuchSchema(schema.clone()).into());
        }
        auth::need_schema(db, cx, txn, schema, privs::SELECT)?;
    }
    let mut defs = Vec::new();
    for (schema, name) in db.tables(txn)? {
        if e.schemas.contains(&schema) {
            defs.push(db.table(txn, &schema, &name)?);
        }
    }
    let out = export_tables(defs.iter().map(|d| &**d), &target, &opts);
    for w in &out.warnings {
        cx.s.warn(1105, w.clone());
    }
    let (name, lines) = if e.dry_run {
        ("Warning", out.warnings)
    } else {
        ("Statement", out.statements)
    };
    let column = ResultColumn {
        name: name.to_string(),
        ty: Ty::Str(kabi_types::Collation::Utf8mb4AiCi, Coercibility::Coercible),
        origin: None,
    };
    let rows = lines
        .into_iter()
        .map(|l| vec![Value::Bytes(l.into_bytes())])
        .collect();
    Ok(Outcome::Rows {
        columns: vec![column],
        rows,
    })
}
