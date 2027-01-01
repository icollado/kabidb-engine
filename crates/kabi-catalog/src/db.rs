//! Base de datos de un nodo: catálogo transaccional, DDL y acceso a filas.
//!
//! - **Esquemas** (`CREATE DATABASE` / `DROP DATABASE`): objetos del catálogo con su
//!   propio bloqueo de metadatos; crear una tabla lo toma compartido.
//! - **Papelera** (la de Oracle): `DROP TABLE` quita el nombre y deja la tabla en la
//!   papelera, con sus árboles intactos; [`Database::undrop_table`] la recupera (con otro
//!   nombre si hace falta). `DROP TABLE ... PURGE` y la purga la eliminan de verdad.
//! - **DDL transaccional**: los árboles de tablas e índices se crean dentro de la
//!   transacción; si aborta, se liberan.
//! - **Purga** ([`Database::purge_to`]): purga las versiones hasta el instante pedido y
//!   elimina las tablas de la papelera borradas antes, liberando sus páginas.
//! - **Claves** (borrado por destrucción de clave): cada esquema tiene su clave, y cada
//!   árbol de tabla o índice, la suya, hija de la del esquema. Al liberar un árbol se
//!   destruye su clave; al borrar un esquema, la suya se destruye con su última tabla.
//!   [`Database::purge_status`] es la vista del estado de cada borrado.
//! - **`CHECK`** (MySQL 8.4, con el `NOVALIDATE` de Oracle): se imponen en cada `insert`
//!   y `update`, sobre la fila ya convertida y antes de tomar bloqueos. Al añadirlos se
//!   validan las filas existentes ([`Validate::Now`]) o se deja para
//!   [`Database::validate_check`], que recorre la tabla sin parar las escrituras.

use crate::def::{
    self, Check, Column, Compiled, FkAction, ForeignKey, Index, ObjectId, Referrer, TableDef,
};
use kabi_env::Disk;
use kabi_expr::{Ctx, EvalError, Expr};
use kabi_storage::{KeyState, Store, TreeError};
use kabi_txn::{
    KeyRef, LockMode, META_SPACE, Savepoint, TreeId, Ts, TxnError, TxnId, TxnManager, TxnStats,
};
use kabi_types::{ColumnType, TypeError, Value, key, row};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

mod acl;
mod fk;
mod stats;
pub use acl::{Account, Level, LoginState, MAX_HOST, MAX_USER, Password, Who, privs};
use fk::child_index;
pub use stats::{
    AUTO_ANALYZE_MAX_ROWS, AUTO_ANALYZE_MIN, Bucket, ColumnStats, STATS_BUCKETS, STATS_PREFIX,
    TableStats, stats_key,
};

/// Raíz del árbol del catálogo: la tercera página fija, tras las del gestor de
/// transacciones (como el `bootstrap$` de Oracle o la página de arranque de SQL Server).
pub const CATALOG_ROOT: TreeId = TreeId::system(1);

const NAME: u8 = b'N';
const SCHEMA: u8 = b'S';
const BIN: u8 = b'B';
const PURGED: u8 = b'P';
/// Nombres de los `CHECK`, únicos por esquema: `K` + esquema + 0 + clave de orden del
/// nombre (sin mayúsculas ni acentos) → identificador de la tabla.
const CHECK_NAME: u8 = b'K';
/// Nombres de las claves foráneas por esquema (un espacio aparte del de los `CHECK`, como
/// en MySQL): `F` + esquema + 0 + clave de orden del nombre → tabla hija.
const FK_NAME: u8 = b'F';
/// Contador `AUTO_INCREMENT` de una tabla: `A` + identificador → último valor reservado.
const AUTO: u8 = b'A';
/// Valores `AUTO_INCREMENT` que se reservan de una vez. El contador se guarda al
/// reservar, no en cada fila: tras una caída sigue después de lo reservado, así que
/// puede saltarse valores pero nunca repite uno (la `CACHE` de las secuencias de Oracle).
pub const AUTO_CHUNK: u64 = 64;
/// Profundidad máxima de un `CHECK`: se evalúa en cada escritura y en cualquier hilo, así
/// que su pila debe caber de sobra también en debug.
pub const MAX_CHECK_DEPTH: usize = 64;
/// Filas por lote al recorrer una tabla para validar.
const SCAN_BATCH: usize = 1024;
const MAX_NAME: usize = 64;
/// Espacio de bloqueos de los esquemas (los de tablas van en [`META_SPACE`]).
const SCHEMA_SPACE: u64 = META_SPACE - 1;
/// Espacio de los bloqueos de valores de clave referenciados por claves foráneas: índice
/// y valor, aparte del bloqueo de la fila (el `FOR KEY SHARE` de PostgreSQL).
const KEY_SPACE: u64 = META_SPACE - 2;

/// Niveles máximos de cascada de una clave foránea (los de MySQL).
pub const MAX_FK_DEPTH: usize = 15;

/// Columna de un `CREATE TABLE` o un `ADD COLUMN`.
#[derive(Debug, Clone, PartialEq)]
pub struct ColumnSpec {
    /// Nombre.
    pub name: String,
    /// Tipo.
    pub ty: ColumnType,
    /// Admite `NULL`.
    pub nullable: bool,
    /// Cláusula `DEFAULT`.
    pub default: Option<Value>,
    /// `AUTO_INCREMENT`: un entero, primera columna de la clave primaria o de un índice,
    /// como mucho uno por tabla. Es `NOT NULL` aunque no se diga.
    pub auto_increment: bool,
    /// `DEFAULT (expr)` que no es una constante. No puede usar columnas. Quien la da ya
    /// la evaluó una vez: ese valor va en `default` y es el de las filas que ya existen
    /// en un `ADD COLUMN`.
    pub default_expr: Option<Expr>,
}

/// Índice de un `CREATE TABLE` o un `CREATE INDEX`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexSpec {
    /// Nombre.
    pub name: String,
    /// Único.
    pub unique: bool,
    /// Columnas por nombre, y si son descendentes.
    pub columns: Vec<(String, bool)>,
}

/// Un `CREATE TABLE`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TableSpec {
    /// Columnas en orden.
    pub columns: Vec<ColumnSpec>,
    /// Columnas de la clave primaria; vacía para usar un identificador de fila oculto.
    pub primary_key: Vec<(String, bool)>,
    /// Índices secundarios.
    pub indexes: Vec<IndexSpec>,
    /// Restricciones `CHECK`.
    pub checks: Vec<CheckSpec>,
    /// Claves foráneas.
    pub foreign_keys: Vec<ForeignKeySpec>,
}

/// Un `[CONSTRAINT [nombre]] FOREIGN KEY (columnas) REFERENCES madre (columnas) [ON
/// DELETE acción] [ON UPDATE acción] [[NOT] ENFORCED]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKeySpec {
    /// Nombre; sin él se genera `<tabla>_ibfk_<n>`.
    pub name: Option<String>,
    /// Columnas de la hija.
    pub columns: Vec<String>,
    /// Esquema de la madre.
    pub parent_schema: String,
    /// Tabla madre (puede ser la misma).
    pub parent_table: String,
    /// Columnas de la madre: su clave primaria o un índice único completo.
    pub parent_columns: Vec<String>,
    /// `ON DELETE` (`RESTRICT` si no se dice, como MySQL).
    pub on_delete: FkAction,
    /// `ON UPDATE`.
    pub on_update: FkAction,
    /// `ENFORCED`.
    pub enforced: bool,
}

/// Un `[CONSTRAINT [nombre]] CHECK (expr) [[NOT] ENFORCED]`.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckSpec {
    /// Nombre; sin él se genera `<tabla>_chk_<n>`.
    pub name: Option<String>,
    /// Expresión.
    pub expr: Expr,
    /// `ENFORCED` (por defecto en MySQL).
    pub enforced: bool,
}

/// Qué hacer con las filas que ya existen al imponer un `CHECK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validate {
    /// Comprobarlas ya, con el bloqueo exclusivo de metadatos, como MySQL: si alguna no
    /// cumple, falla con 3819 y no cambia nada. La restricción queda fiable.
    Now,
    /// Imponerla solo a lo nuevo y dejarla no fiable (el `ENABLE NOVALIDATE` de Oracle,
    /// el `WITH NOCHECK` de SQL Server) hasta [`Database::validate_check`].
    Later,
}

/// Errores de la base de datos. Los que no son de [`DbError::Txn`] no cambian nada:
/// la sentencia falla entera y la transacción sigue viva.
#[derive(Debug)]
pub enum DbError {
    /// Error de la transacción: espera, interbloqueo (ya abortada) o E/S.
    Txn(TxnError),
    /// Valor rechazado por el tipo de una columna.
    Type {
        /// Columna.
        column: String,
        /// Motivo.
        error: TypeError,
    },
    /// `NULL` en una columna `NOT NULL` (`ER_BAD_NULL_ERROR`, 1048).
    NotNull(String),
    /// Número de valores distinto del de columnas (`ER_WRONG_VALUE_COUNT_ON_ROW`, 1136).
    ColumnCount {
        /// Columnas de la tabla.
        expected: usize,
        /// Valores recibidos.
        got: usize,
    },
    /// Clave duplicada en el índice nombrado (`ER_DUP_ENTRY`, 1062).
    DuplicateKey(String),
    /// La tabla no existe (`ER_NO_SUCH_TABLE`, 1146).
    NoSuchTable,
    /// La tabla ya existe (`ER_TABLE_EXISTS_ERROR`, 1050).
    TableExists,
    /// El esquema no existe (`ER_BAD_DB_ERROR`, 1049).
    NoSuchSchema(String),
    /// El esquema ya existe (`ER_DB_CREATE_EXISTS`, 1007).
    SchemaExists(String),
    /// La columna no existe (`ER_BAD_FIELD_ERROR`, 1054).
    NoSuchColumn(String),
    /// Columna repetida (`ER_DUP_FIELDNAME`, 1060).
    DuplicateColumn(String),
    /// El índice no existe (`ER_CANT_DROP_FIELD_OR_KEY`, 1091).
    NoSuchIndex(String),
    /// Índice repetido (`ER_DUP_KEYNAME`, 1061).
    DuplicateIndex(String),
    /// Nombre vacío, demasiado largo o con un byte nulo.
    InvalidName(String),
    /// La columna forma parte de un índice y no se puede quitar todavía.
    ColumnInIndex(String),
    /// No se puede quitar la última columna (`ER_CANT_REMOVE_ALL_FIELDS`, 1090).
    LastColumn,
    /// La fila o la clave no caben en una página.
    TooLarge,
    /// La tabla no tiene clave primaria visible: se accede a sus filas por recorrido.
    HiddenKey,
    /// La instantánea es anterior al índice que se quiere leer: repetir la transacción
    /// (`ER_TABLE_DEF_CHANGED`, 1412, como InnoDB).
    TableDefChanged,
    /// El punto de guardado no existe (`ER_SP_DOES_NOT_EXIST`, 1305).
    NoSuchSavepoint(String),
    /// Una fila no cumple el `CHECK` (`ER_CHECK_CONSTRAINT_VIOLATED`, 3819).
    CheckViolated(String),
    /// La expresión del `CHECK` no es booleana
    /// (`ER_NON_BOOLEAN_EXPR_FOR_CHECK_CONSTRAINT`, 3812).
    CheckNotBoolean(String),
    /// Función no determinista en un `CHECK`
    /// (`ER_CHECK_CONSTRAINT_NAMED_FUNCTION_IS_NOT_ALLOWED`, 3814).
    CheckFunction {
        /// Restricción.
        check: String,
        /// Función.
        function: &'static str,
    },
    /// El `CHECK` usa una columna que no existe
    /// (`ER_CHECK_CONSTRAINT_REFERS_UNKNOWN_COLUMN`, 3820).
    CheckUnknownColumn {
        /// Restricción.
        check: String,
        /// Columna.
        column: String,
    },
    /// El `CHECK` no existe (`ER_CHECK_CONSTRAINT_NOT_FOUND`, 3821).
    NoSuchCheck(String),
    /// Ya hay un `CHECK` con ese nombre en el esquema (`ER_CHECK_CONSTRAINT_DUP_NAME`,
    /// 3822).
    DuplicateCheck(String),
    /// La columna la usa un `CHECK` (`ER_DEPENDENT_BY_CHECK_CONSTRAINT`, 3959).
    ColumnInCheck {
        /// Restricción.
        check: String,
        /// Columna.
        column: String,
    },
    /// El `CHECK` anida demasiado (`ER_TOO_HIGH_LEVEL_OF_NESTING_FOR_SELECT`, 1473).
    CheckTooDeep(String),
    /// La expresión del `CHECK` no enlaza: mezcla de colaciones (1267) u otra (ver
    /// [`kabi_expr::BindError::code`]).
    CheckBind {
        /// Restricción.
        check: String,
        /// Error.
        error: kabi_expr::BindError,
    },
    /// Error al evaluar un `CHECK`: desbordamiento (1690) o un aviso de conversión, que
    /// es error como en el modo estricto (ver [`EvalError::code`]).
    CheckEval {
        /// Restricción.
        check: String,
        /// Error.
        error: EvalError,
    },
    /// Solo se puede validar un `CHECK` impuesto.
    CheckNotEnforced(String),
    /// La fila hija no tiene madre (`ER_NO_REFERENCED_ROW_2`, 1452).
    NoReferencedRow(String),
    /// La fila madre tiene hijas (`ER_ROW_IS_REFERENCED_2`, 1451).
    RowIsReferenced(String),
    /// La tabla madre no existe (`ER_FK_CANNOT_OPEN_PARENT`, 1824).
    FkNoParent {
        /// Clave foránea.
        fk: String,
        /// Tabla madre.
        table: String,
    },
    /// La madre no tiene un índice con esas columnas (`ER_FK_NO_INDEX_PARENT`, 1822).
    FkNoIndex(String),
    /// La madre tiene un índice con esas columnas, pero no es único ni la clave primaria
    /// (`ER_FK_NO_UNIQUE_INDEX_PARENT`, 6125).
    FkNoUniqueIndex(String),
    /// La columna de la madre no existe (`ER_FK_NO_COLUMN_PARENT`, 3734).
    FkNoParentColumn {
        /// Clave foránea.
        fk: String,
        /// Columna.
        column: String,
    },
    /// Distinto número de columnas en la hija y en la madre (`ER_WRONG_FK_DEF`, 1239).
    FkWrongDefinition(String),
    /// Tipos incompatibles entre hija y madre (`ER_FK_INCOMPATIBLE_COLUMNS`, 3780).
    FkIncompatible {
        /// Clave foránea.
        fk: String,
        /// Columna de la hija.
        column: String,
        /// Columna de la madre.
        parent_column: String,
    },
    /// `SET NULL` sobre una columna `NOT NULL` (`ER_FK_COLUMN_NOT_NULL`, 1830).
    FkSetNullNotNull {
        /// Clave foránea.
        fk: String,
        /// Columna.
        column: String,
    },
    /// Nombre de clave foránea repetido en el esquema (`ER_FK_DUP_NAME`, 1826).
    DuplicateForeignKey(String),
    /// La clave foránea no existe (`ER_CANT_DROP_FIELD_OR_KEY`, 1091).
    NoSuchForeignKey(String),
    /// Cascada de más de [`MAX_FK_DEPTH`] niveles (`ER_FK_DEPTH_EXCEEDED`, 3008).
    FkDepth,
    /// La tabla es madre de otra (`ER_FK_CANNOT_DROP_PARENT`, 3730).
    FkCannotDropParent {
        /// Tabla madre.
        table: String,
        /// Clave foránea.
        fk: String,
        /// Tabla hija.
        child: String,
    },
    /// El índice lo usa una clave foránea (`ER_DROP_INDEX_FK`, 1553).
    IndexInForeignKey {
        /// Índice.
        index: String,
        /// Clave foránea.
        fk: String,
    },
    /// La columna la usa una clave foránea: de la hija (`ER_FK_COLUMN_CANNOT_DROP`, 1828)
    /// o de la madre (`ER_FK_COLUMN_CANNOT_DROP_CHILD`, 1829).
    ColumnInForeignKey {
        /// Columna.
        column: String,
        /// Clave foránea.
        fk: String,
        /// `true` si la columna es de la madre.
        parent: bool,
    },
    /// Solo se puede validar una clave foránea impuesta.
    FkNotEnforced(String),
    /// Más de una columna `AUTO_INCREMENT`, o no es la primera de una clave
    /// (`ER_WRONG_AUTO_KEY`, 1075).
    AutoKey,
    /// `AUTO_INCREMENT` en una columna que no es un entero o que tiene `DEFAULT`
    /// (`ER_WRONG_FIELD_SPEC`, 1063).
    AutoType(String),
    /// El contador `AUTO_INCREMENT` ya no cabe en la columna (`ER_AUTOINC_READ_FAILED`,
    /// 1467).
    AutoExhausted(String),
    /// `DEFAULT (expr)` no válido: usa columnas, anida demasiado o no enlaza
    /// (`ER_INVALID_DEFAULT`, 1067).
    InvalidDefault(String),
    /// La cuenta o el rol ya existe (`ER_CANNOT_USER`, 1396).
    AccountExists(String),
    /// La cuenta o el rol no existe (`ER_CANNOT_USER`, 1396).
    NoSuchAccount(String),
    /// La cuenta no tiene permisos en ese nivel (`ER_NONEXISTING_GRANT`, 1141).
    NoSuchGrant(String),
    /// Datos o catálogo corruptos.
    Corrupt(String),
}

impl DbError {
    /// Código de error de MySQL. Lo que MySQL no tiene usa el más cercano: 1030
    /// (`ER_GET_ERRNO`) para la corrupción y la E/S, 1235 para lo que aquí no se puede
    /// hacer todavía.
    pub fn code(&self) -> u16 {
        match self {
            DbError::Txn(TxnError::Wait(_)) => 1205,
            DbError::Txn(TxnError::Deadlock) => 1213,
            DbError::Txn(TxnError::NotActive(_)) => 1180,
            DbError::Txn(TxnError::SnapshotTooOld { .. }) => 1412,
            // Como un servidor con `super_read_only` en un grupo de MySQL.
            DbError::Txn(TxnError::ReadOnly) => 1290,
            DbError::Txn(TxnError::InDoubt(_)) => 1180,
            // `ER_TRANSACTION_ROLLBACK_DURING_COMMIT`, el de Group Replication.
            DbError::Txn(TxnError::Fenced(_)) => 3101,
            // `ER_TRANS_CACHE_FULL`: la transacción no cabe en lo que se replica.
            DbError::Txn(TxnError::TooBig { .. }) => 1197,
            DbError::Txn(
                TxnError::Storage(_)
                | TxnError::NoTree(_)
                | TxnError::Replica(_)
                | TxnError::Format(_),
            )
            | DbError::Corrupt(_) => 1030,
            DbError::AccountExists(_) | DbError::NoSuchAccount(_) => 1396,
            DbError::NoSuchGrant(_) => 1141,
            DbError::Type { error, .. } => match error {
                TypeError::OutOfRange => 1264,
                TypeError::TooLong => 1406,
                TypeError::WrongValue | TypeError::InvalidUtf8 => 1366,
            },
            DbError::NotNull(_) => 1048,
            DbError::ColumnCount { .. } => 1136,
            DbError::DuplicateKey(_) => 1062,
            DbError::NoSuchTable => 1146,
            DbError::TableExists => 1050,
            DbError::NoSuchSchema(_) => 1049,
            DbError::SchemaExists(_) => 1007,
            DbError::NoSuchColumn(_) => 1054,
            DbError::DuplicateColumn(_) => 1060,
            DbError::NoSuchIndex(_) | DbError::NoSuchForeignKey(_) => 1091,
            DbError::DuplicateIndex(_) => 1061,
            DbError::InvalidName(_) => 1103,
            DbError::LastColumn => 1090,
            DbError::TooLarge => 1118,
            DbError::TableDefChanged => 1412,
            DbError::NoSuchSavepoint(_) => 1305,
            DbError::CheckViolated(_) => 3819,
            DbError::CheckNotBoolean(_) => 3812,
            DbError::CheckFunction { .. } => 3814,
            DbError::CheckUnknownColumn { .. } => 3820,
            DbError::NoSuchCheck(_) => 3821,
            DbError::DuplicateCheck(_) => 3822,
            DbError::ColumnInCheck { .. } => 3959,
            DbError::CheckTooDeep(_) => 1473,
            DbError::CheckBind { error, .. } => error.code(),
            DbError::CheckEval { error, .. } => error.code(),
            DbError::NoReferencedRow(_) => 1452,
            DbError::RowIsReferenced(_) => 1451,
            DbError::FkNoParent { .. } => 1824,
            DbError::FkNoIndex(_) => 1822,
            DbError::FkNoUniqueIndex(_) => 6125,
            DbError::FkNoParentColumn { .. } => 3734,
            DbError::FkWrongDefinition(_) => 1239,
            DbError::FkIncompatible { .. } => 3780,
            DbError::FkSetNullNotNull { .. } => 1830,
            DbError::DuplicateForeignKey(_) => 1826,
            DbError::FkDepth => 3008,
            DbError::FkCannotDropParent { .. } => 3730,
            DbError::IndexInForeignKey { .. } => 1553,
            DbError::ColumnInForeignKey { parent, .. } => {
                if *parent {
                    1829
                } else {
                    1828
                }
            }
            DbError::AutoKey => 1075,
            DbError::AutoType(_) => 1063,
            DbError::AutoExhausted(_) => 1467,
            DbError::InvalidDefault(_) => 1067,
            DbError::ColumnInIndex(_)
            | DbError::HiddenKey
            | DbError::CheckNotEnforced(_)
            | DbError::FkNotEnforced(_) => 1235,
        }
    }
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbError::Txn(e) => e.fmt(f),
            DbError::Type { column, error } => write!(f, "columna '{column}': {error}"),
            DbError::NotNull(c) => write!(f, "la columna '{c}' no admite NULL"),
            DbError::ColumnCount { expected, got } => {
                write!(f, "{got} valores para {expected} columnas")
            }
            DbError::DuplicateKey(i) => write!(f, "clave duplicada en el índice '{i}'"),
            DbError::NoSuchTable => f.write_str("la tabla no existe"),
            DbError::TableExists => f.write_str("la tabla ya existe"),
            DbError::NoSuchSchema(s) => write!(f, "el esquema '{s}' no existe"),
            DbError::SchemaExists(s) => write!(f, "el esquema '{s}' ya existe"),
            DbError::NoSuchColumn(c) => write!(f, "la columna '{c}' no existe"),
            DbError::DuplicateColumn(c) => write!(f, "columna '{c}' repetida"),
            DbError::NoSuchIndex(i) => write!(f, "el índice '{i}' no existe"),
            DbError::DuplicateIndex(i) => write!(f, "índice '{i}' repetido"),
            DbError::InvalidName(n) => write!(f, "nombre no válido: '{n}'"),
            DbError::ColumnInIndex(c) => write!(f, "la columna '{c}' está en un índice"),
            DbError::LastColumn => f.write_str("no se pueden quitar todas las columnas"),
            DbError::TooLarge => f.write_str("fila o clave demasiado grande"),
            DbError::HiddenKey => f.write_str("la tabla no tiene clave primaria"),
            DbError::NoSuchSavepoint(n) => write!(f, "el punto de guardado '{n}' no existe"),
            DbError::TableDefChanged => {
                f.write_str("la definición de la tabla cambió: repetir la transacción")
            }
            DbError::CheckViolated(c) => write!(f, "no se cumple la restricción '{c}'"),
            DbError::CheckNotBoolean(c) => {
                write!(f, "la expresión de la restricción '{c}' no es booleana")
            }
            DbError::CheckFunction { check, function } => write!(
                f,
                "la restricción '{check}' usa una función no permitida: {function}"
            ),
            DbError::CheckUnknownColumn { check, column } => write!(
                f,
                "la restricción '{check}' usa la columna '{column}', que no existe"
            ),
            DbError::NoSuchCheck(c) => write!(f, "la restricción '{c}' no existe"),
            DbError::DuplicateCheck(c) => write!(f, "restricción '{c}' repetida"),
            DbError::ColumnInCheck { check, column } => write!(
                f,
                "la restricción '{check}' usa la columna '{column}': no se puede quitar"
            ),
            DbError::CheckTooDeep(c) => write!(
                f,
                "la restricción '{c}' anida más de {MAX_CHECK_DEPTH} niveles"
            ),
            DbError::CheckBind { check, error } => write!(f, "restricción '{check}': {error}"),
            DbError::CheckEval { check, error } => write!(f, "restricción '{check}': {error}"),
            DbError::CheckNotEnforced(c) => {
                write!(
                    f,
                    "la restricción '{c}' no está impuesta: no se puede validar"
                )
            }
            DbError::NoReferencedRow(fk) => write!(
                f,
                "no se puede añadir o cambiar la fila hija: no existe la fila madre que exige \
                 la clave foránea '{fk}'"
            ),
            DbError::RowIsReferenced(fk) => write!(
                f,
                "no se puede borrar o cambiar la fila madre: tiene filas hijas por la clave \
                 foránea '{fk}'"
            ),
            DbError::FkNoParent { fk, table } => {
                write!(
                    f,
                    "clave foránea '{fk}': no existe la tabla madre '{table}'"
                )
            }
            DbError::FkNoIndex(fk) => write!(
                f,
                "clave foránea '{fk}': la tabla madre no tiene un índice con esas columnas"
            ),
            DbError::FkNoUniqueIndex(fk) => write!(
                f,
                "clave foránea '{fk}': las columnas de la madre deben ser su clave primaria o \
                 un índice único completo"
            ),
            DbError::FkNoParentColumn { fk, column } => {
                write!(
                    f,
                    "clave foránea '{fk}': la madre no tiene la columna '{column}'"
                )
            }
            DbError::FkWrongDefinition(fk) => write!(
                f,
                "clave foránea '{fk}': distinto número de columnas en la hija y en la madre"
            ),
            DbError::FkIncompatible {
                fk,
                column,
                parent_column,
            } => write!(
                f,
                "clave foránea '{fk}': '{column}' y '{parent_column}' no son del mismo tipo"
            ),
            DbError::FkSetNullNotNull { fk, column } => write!(
                f,
                "clave foránea '{fk}': SET NULL sobre la columna NOT NULL '{column}'"
            ),
            DbError::DuplicateForeignKey(fk) => {
                write!(f, "clave foránea '{fk}' repetida en el esquema")
            }
            DbError::NoSuchForeignKey(fk) => write!(f, "no existe la clave foránea '{fk}'"),
            DbError::FkDepth => write!(
                f,
                "la cascada de claves foráneas pasa de {MAX_FK_DEPTH} niveles"
            ),
            DbError::FkCannotDropParent { table, fk, child } => write!(
                f,
                "no se puede borrar '{table}': la clave foránea '{fk}' de '{child}' apunta a \
                 ella"
            ),
            DbError::IndexInForeignKey { index, fk } => write!(
                f,
                "no se puede quitar el índice '{index}': lo usa la clave foránea '{fk}'"
            ),
            DbError::ColumnInForeignKey { column, fk, .. } => write!(
                f,
                "no se puede quitar la columna '{column}': la usa la clave foránea '{fk}'"
            ),
            DbError::FkNotEnforced(fk) => write!(
                f,
                "la clave foránea '{fk}' no está impuesta: no se puede validar"
            ),
            DbError::AutoKey => f.write_str(
                "solo puede haber una columna AUTO_INCREMENT y tiene que ser la primera de una clave",
            ),
            DbError::AutoType(c) => write!(
                f,
                "la columna '{c}' no puede ser AUTO_INCREMENT: tiene que ser un entero sin DEFAULT"
            ),
            DbError::AutoExhausted(c) => {
                write!(f, "el contador AUTO_INCREMENT ya no cabe en la columna '{c}'")
            }
            DbError::InvalidDefault(c) => {
                write!(f, "valor por defecto no válido para '{c}'")
            }
            DbError::Corrupt(what) => write!(f, "corrupción: {what}"),
            DbError::AccountExists(a) => write!(f, "la cuenta {a} ya existe"),
            DbError::NoSuchAccount(a) => write!(f, "la cuenta {a} no existe"),
            DbError::NoSuchGrant(a) => write!(f, "{a} no tiene permisos en ese nivel"),
        }
    }
}

impl std::error::Error for DbError {}

impl From<TxnError> for DbError {
    fn from(e: TxnError) -> Self {
        match e {
            TxnError::Storage(TreeError::TooLarge) => DbError::TooLarge,
            e => DbError::Txn(e),
        }
    }
}

/// Resultado de una operación de la base de datos.
pub type Result<T> = std::result::Result<T, DbError>;

/// Filas leídas: clave primaria codificada (para `update` y `delete`) y valores de las
/// columnas visibles.
pub type Rows = Vec<(Vec<u8>, Vec<Value>)>;

/// Tabla en la papelera.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinEntry {
    /// Esquema que tenía.
    pub schema: String,
    /// Nombre que tenía.
    pub name: String,
    /// Identificador de la tabla.
    pub id: ObjectId,
    /// Orden de borrado (mayor = más reciente).
    pub seq: u64,
}

/// Qué se borró.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeKind {
    /// Un esquema (su clave).
    Schema,
    /// Una tabla con sus índices.
    Table,
    /// Un índice.
    Index,
}

/// En qué punto está un borrado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeState {
    /// Almacén sin cifrar: las páginas se liberan, pero no hay clave que destruir.
    NotEncrypted,
    /// Esperando a la purga: el árbol sigue retenido (lecturas `AS OF`) o al esquema
    /// le quedan tablas en la papelera.
    PendingPurge,
    /// Claves destruidas; queda una copia envuelta en el control o en el log hasta el
    /// próximo checkpoint.
    PendingCheckpoint,
    /// No queda en el nodo ninguna copia legible de las claves.
    Complete,
}

/// Fila de la vista del estado de los borrados ([`Database::purge_status`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeStatus {
    /// Orden del borrado.
    pub seq: u64,
    /// Qué se borró.
    pub kind: PurgeKind,
    /// Esquema.
    pub schema: String,
    /// Tabla (vacío para un esquema).
    pub table: String,
    /// Índice (vacío salvo para un índice).
    pub index: String,
    /// Lo que se destruye: la clave del esquema, o los árboles de la tabla o el índice
    /// (cada uno con su clave). Son nombres que valen en todos los nodos; el estado es
    /// el de este.
    pub keys: Vec<u64>,
    /// Estado.
    pub state: PurgeState,
}

fn encode_purged(kind: PurgeKind, schema: &str, table: &str, index: &str, keys: &[u64]) -> Vec<u8> {
    let mut v = vec![match kind {
        PurgeKind::Schema => b'S',
        PurgeKind::Table => b'T',
        PurgeKind::Index => b'I',
    }];
    for part in [schema, table, index] {
        v.extend_from_slice(part.as_bytes());
        v.push(0);
    }
    v.extend_from_slice(&(keys.len() as u16).to_le_bytes());
    for k in keys {
        v.extend_from_slice(&k.to_le_bytes());
    }
    v
}

fn decode_purged(k: &[u8], v: &[u8]) -> Result<PurgeStatus> {
    let bad = || corrupt("borrado");
    let seq = u64::from_be_bytes(k.get(1..9).ok_or_else(bad)?.try_into().map_err(|_| bad())?);
    let kind = match v.first() {
        Some(b'S') => PurgeKind::Schema,
        Some(b'T') => PurgeKind::Table,
        Some(b'I') => PurgeKind::Index,
        _ => return Err(bad()),
    };
    let mut at = 1;
    let mut parts = Vec::new();
    for _ in 0..3 {
        let end = at + v[at..].iter().position(|&b| b == 0).ok_or_else(bad)?;
        parts.push(String::from_utf8(v[at..end].to_vec()).map_err(|_| bad())?);
        at = end + 1;
    }
    let n = usize::from(u16::from_le_bytes(
        v.get(at..at + 2)
            .ok_or_else(bad)?
            .try_into()
            .map_err(|_| bad())?,
    ));
    at += 2;
    let keys = (0..n)
        .map(|i| {
            let b = v.get(at + 8 * i..at + 8 * i + 8).ok_or_else(bad)?;
            Ok(u64::from_le_bytes(b.try_into().map_err(|_| bad())?))
        })
        .collect::<Result<Vec<_>>>()?;
    let index = parts.pop().expect("3");
    let table = parts.pop().expect("3");
    let schema = parts.pop().expect("3");
    Ok(PurgeStatus {
        seq,
        kind,
        schema,
        table,
        index,
        keys,
        state: PurgeState::NotEncrypted,
    })
}

/// Clave del esquema guardada en su registro del catálogo: `id u64 | clave u64`. Es
/// su nombre en el grupo, no la clave de un nodo.
fn schema_record_key(v: &[u8]) -> Result<KeyRef> {
    let b = v.get(8..16).ok_or_else(|| corrupt("esquema"))?;
    Ok(u64::from_le_bytes(b.try_into().expect("8")))
}

/// Resultado de [`Database::purge_to`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PurgeReport {
    /// Horizonte resultante: las lecturas `AS OF` anteriores ya no son posibles.
    pub horizon: Ts,
    /// Tablas eliminadas de la papelera.
    pub tables: usize,
}

/// Resultado de [`Database::verify`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VerifyReport {
    /// Tablas comprobadas.
    pub tables: usize,
    /// Filas visibles.
    pub rows: usize,
    /// Entradas de índices secundarios.
    pub entries: usize,
    /// `CHECK` fiables comprobados en todas las filas.
    pub checks: usize,
    /// `CHECK` no fiables (no impuestos o sin validar), que no se comprueban.
    pub untrusted_checks: usize,
    /// Claves foráneas fiables comprobadas en todas las filas.
    pub foreign_keys: usize,
    /// Claves foráneas no fiables, que no se comprueban.
    pub untrusted_foreign_keys: usize,
}

/// Base de datos de un nodo, dueña del gestor de transacciones.
///
/// El DML recibe la [`TableDef`] que devolvió [`Database::table`] en la misma
/// transacción: ese método toma el bloqueo de metadatos compartido, que dura hasta el
/// final de la transacción, así que la definición no cambia mientras se usa. El DDL toma
/// el bloqueo exclusivo (el MDL de MySQL).
#[derive(Debug)]
pub struct Database<D> {
    tm: TxnManager<D>,
    cache: BTreeMap<ObjectId, Arc<TableDef>>,
    ddl: BTreeSet<TxnId>,
    /// Puntos de guardado con nombre de cada transacción, del más viejo al más nuevo.
    savepoints: BTreeMap<TxnId, Vec<(String, Savepoint)>>,
    /// Contadores `AUTO_INCREMENT` en memoria: siguiente valor y último reservado.
    auto: BTreeMap<ObjectId, (u64, u64)>,
    /// Las escrituras comprueban las claves foráneas (`foreign_key_checks`).
    fk_checks: bool,
    /// Filas insertadas, cambiadas o borradas en cada tabla desde su último `ANALYZE`
    /// (o desde que se abrió la base de datos). En memoria y sin transacción: solo
    /// decide cuándo recalcular las estadísticas.
    mods: BTreeMap<ObjectId, u64>,
    /// Tablas demasiado grandes para recalcular solas sus estadísticas.
    too_big: BTreeSet<ObjectId>,
}

fn auto_key(id: ObjectId) -> Vec<u8> {
    let mut k = vec![AUTO];
    k.extend_from_slice(&id.to_be_bytes());
    k
}

fn schema_key(schema: &str) -> Vec<u8> {
    let mut k = vec![SCHEMA];
    k.extend_from_slice(schema.as_bytes());
    k
}

fn bin_key(seq: u64, id: ObjectId) -> Vec<u8> {
    let mut k = vec![BIN];
    k.extend_from_slice(&seq.to_be_bytes());
    k.extend_from_slice(&id.to_be_bytes());
    k
}

fn bin_entry(k: &[u8], v: &[u8]) -> Result<BinEntry> {
    let bad = || corrupt("papelera");
    let seq = u64::from_be_bytes(k.get(1..9).ok_or_else(bad)?.try_into().map_err(|_| bad())?);
    let id = u64::from_be_bytes(
        k.get(9..17)
            .ok_or_else(bad)?
            .try_into()
            .map_err(|_| bad())?,
    );
    let sep = v.iter().position(|&b| b == 0).ok_or_else(bad)?;
    Ok(BinEntry {
        schema: String::from_utf8(v[..sep].to_vec()).map_err(|_| bad())?,
        name: String::from_utf8(v[sep + 1..].to_vec()).map_err(|_| bad())?,
        id,
        seq,
    })
}

fn check_name_key(schema: &str, check: &str) -> Vec<u8> {
    let mut k = vec![CHECK_NAME];
    k.extend_from_slice(schema.as_bytes());
    k.push(0);
    kabi_types::uca::sort_key(check, &mut k);
    k
}

/// Ordinal de un nombre generado `<tabla><infijo><n>` (`_chk_`, `_ibfk_`).
fn generated_ordinal(table: &str, infix: &str, name: &str) -> Option<u64> {
    let rest = name.strip_prefix(table)?.strip_prefix(infix)?;
    if rest.is_empty() || rest.starts_with('0') || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

/// Evalúa los `CHECK` impuestos sobre los valores físicos de una fila, en su orden.
fn check_row(d: &TableDef, phys: &[Value]) -> Result<()> {
    for c in d.checks.iter().filter(|c| c.enforced) {
        holds(c, phys)?;
    }
    Ok(())
}

/// Comprueba un `CHECK` sobre una fila: `NULL` pasa; `FALSE`, un desbordamiento o un
/// aviso de conversión no.
fn holds(c: &Check, phys: &[Value]) -> Result<()> {
    let t = c
        .compiled()
        .ok_or_else(|| corrupt("restricción sin enlazar"))?;
    let mut cx = Ctx::new(true);
    match t.truth(phys, &mut cx) {
        Ok(Some(false)) => Err(DbError::CheckViolated(c.name.clone())),
        Ok(_) => Ok(()),
        Err(error) => Err(DbError::CheckEval {
            check: c.name.clone(),
            error,
        }),
    }
}

fn name_key(schema: &str, name: &str) -> Vec<u8> {
    let mut k = vec![NAME];
    k.extend_from_slice(schema.as_bytes());
    k.push(0);
    k.extend_from_slice(name.as_bytes());
    k
}

/// Separa los registros del catálogo (en orden de clave) en definiciones de tabla.
fn group(recs: Vec<(Vec<u8>, Vec<u8>)>) -> Result<Vec<TableDef>> {
    let mut out = Vec::new();
    let mut cur: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for r in recs {
        if cur.first().is_some_and(|(k, _)| k.get(..9) != r.0.get(..9)) {
            out.push(def::assemble(&cur).ok_or_else(|| corrupt("definición de tabla"))?);
            cur.clear();
        }
        cur.push(r);
    }
    if !cur.is_empty() {
        out.push(def::assemble(&cur).ok_or_else(|| corrupt("definición de tabla"))?);
    }
    Ok(out)
}

const ALL: [u8; 1] = [def::ALL_TABLES];
const ALL_END: [u8; 1] = [def::ALL_TABLES + 1];

fn check_name(n: &str) -> Result<()> {
    if n.is_empty() || n.chars().count() > MAX_NAME || n.contains('\0') {
        return Err(DbError::InvalidName(n.to_string()));
    }
    Ok(())
}

fn corrupt(what: &str) -> DbError {
    DbError::Corrupt(what.to_string())
}

impl<D: Disk> Database<D> {
    /// Prepara un almacén vacío.
    pub fn create(store: Store<D>) -> Result<Self> {
        Self::found(TxnManager::create(store)?)
    }

    /// Prepara la base de datos sobre un gestor recién creado. En un grupo lo hace el
    /// primer nodo, ya como líder: la primera cuenta viaja a los demás en su lote.
    pub fn found(tm: TxnManager<D>) -> Result<Self> {
        let mut db = Self::attach(tm)?;
        // La primera cuenta: sin contraseña, solo desde la propia máquina y con todo.
        let txn = db.tm.begin()?;
        db.create_account(
            txn,
            &Account {
                user: "root".to_string(),
                host: "localhost".to_string(),
                password: None,
                role: false,
                locked: false,
                expired: false,
                max_failures: 0,
                lock_minutes: 0,
                roles: Vec::new(),
                default_roles: Vec::new(),
            },
        )?;
        let all = privs::ALL | privs::GRANT_OPTION;
        db.grant(txn, "root", "localhost", &Level::Global, all)?;
        db.tm.commit(txn)?;
        Ok(db)
    }

    /// Prepara un nodo vacío que va a recibir la base de datos de su grupo: solo crea
    /// el árbol del catálogo, que se llama igual en todos los nodos. Todo lo demás llega
    /// por el log.
    pub fn attach(mut tm: TxnManager<D>) -> Result<Self> {
        let root = tm.create_table()?;
        assert_eq!(root, CATALOG_ROOT);
        Ok(Self::with(tm))
    }

    /// Abre un almacén preparado (por ejemplo, tras una caída) y registra los árboles de
    /// todas las tablas.
    pub fn open(store: Store<D>) -> Result<Self> {
        let mut tm = TxnManager::open(store)?;
        tm.open_table(CATALOG_ROOT)?;
        let mut db = Self::with(tm);
        let txn = db.tm.begin()?;
        let recs = db
            .tm
            .scan_latest(txn, CATALOG_ROOT, &ALL, Some(&ALL_END), usize::MAX)?;
        db.tm.commit(txn)?;
        for d in group(recs)? {
            for i in std::iter::once(&d.primary).chain(&d.secondary) {
                db.tm.open_table(i.root)?;
            }
        }
        Ok(db)
    }

    fn with(tm: TxnManager<D>) -> Self {
        Self {
            tm,
            cache: BTreeMap::new(),
            ddl: BTreeSet::new(),
            savepoints: BTreeMap::new(),
            auto: BTreeMap::new(),
            fk_checks: true,
            mods: BTreeMap::new(),
            too_big: BTreeSet::new(),
        }
    }

    /// Gestor de transacciones (para checkpoints, estadísticas e inyección de fallos).
    pub fn txn_manager(&mut self) -> &mut TxnManager<D> {
        &mut self.tm
    }

    /// Devuelve el almacén (las transacciones vivas se pierden, como en una caída).
    pub fn into_store(self) -> Store<D> {
        self.tm.into_store()
    }

    /// Contadores de las transacciones.
    pub fn stats(&self) -> &TxnStats {
        self.tm.stats()
    }

    /// Empieza una transacción.
    pub fn begin(&mut self) -> Result<TxnId> {
        Ok(self.tm.begin()?)
    }

    /// Confirma la transacción. Si hizo DDL, la caché de definiciones se vacía.
    pub fn commit(&mut self, txn: TxnId) -> Result<Ts> {
        let r = self.tm.commit(txn);
        self.end(txn);
        Ok(r?)
    }

    /// Aborta la transacción, DDL incluido: los árboles que hubiera creado se liberan.
    pub fn rollback(&mut self, txn: TxnId) -> Result<()> {
        let r = self.tm.rollback(txn);
        self.end(txn);
        Ok(r?)
    }

    fn end(&mut self, txn: TxnId) {
        if self.ddl.remove(&txn) {
            self.cache.clear();
        }
        // Puntos de guardado de `txn` y de las víctimas de interbloqueo que el gestor
        // abortó por su cuenta.
        let tm = &self.tm;
        self.ddl.retain(|t| tm.read_ts(*t).is_some());
        self.savepoints.retain(|t, _| tm.read_ts(*t).is_some());
    }

    // ---- Puntos de guardado -----------------------------------------------------------

    /// `SAVEPOINT name`. Si ya había uno con ese nombre (sin distinguir mayúsculas), el
    /// viejo desaparece, como en MySQL.
    pub fn savepoint(&mut self, txn: TxnId, name: &str) -> Result<()> {
        check_name(name)?;
        let sp = self.tm.savepoint(txn)?;
        let list = self.savepoints.entry(txn).or_default();
        list.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        list.push((name.to_string(), sp));
        Ok(())
    }

    fn savepoint_at(&self, txn: TxnId, name: &str) -> Result<usize> {
        self.savepoints
            .get(&txn)
            .and_then(|l| l.iter().position(|(n, _)| n.eq_ignore_ascii_case(name)))
            .ok_or_else(|| DbError::NoSuchSavepoint(name.to_string()))
    }

    /// `ROLLBACK TO SAVEPOINT name`: deshace lo posterior, DDL incluido, y conserva los
    /// bloqueos. El punto sigue valiendo; los posteriores desaparecen.
    pub fn rollback_to_savepoint(&mut self, txn: TxnId, name: &str) -> Result<()> {
        self.tm.ensure_active(txn)?;
        let at = self.savepoint_at(txn, name)?;
        let list = self.savepoints.get_mut(&txn).expect("puntos");
        list.truncate(at + 1);
        let sp = list[at].1;
        self.tm.rollback_to(txn, sp)?;
        Ok(())
    }

    /// `RELEASE SAVEPOINT name`: lo quita, con los posteriores, sin deshacer nada.
    pub fn release_savepoint(&mut self, txn: TxnId, name: &str) -> Result<()> {
        self.tm.ensure_active(txn)?;
        let at = self.savepoint_at(txn, name)?;
        self.savepoints.get_mut(&txn).expect("puntos").truncate(at);
        Ok(())
    }

    /// Ejecuta `f` como una sentencia atómica: si falla, se deshace solo lo que hizo
    /// ella (con sus cascadas) y la transacción sigue viva, como en MySQL. Un
    /// [`TxnError::Wait`] también la deshace: se repite entera cuando el titular termine.
    /// Si el gestor abortó la transacción (interbloqueo), no queda nada que deshacer.
    pub fn statement<T>(
        &mut self,
        txn: TxnId,
        f: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let sp = self.tm.savepoint(txn)?;
        let r = f(self);
        if r.is_err() && self.tm.read_ts(txn).is_some() {
            self.tm.rollback_to(txn, sp)?;
        }
        r
    }

    // ---- Catálogo -------------------------------------------------------------------

    /// Tablas que existen para `txn` (última versión confirmada o propia), por esquema y
    /// nombre.
    pub fn tables(&mut self, txn: TxnId) -> Result<Vec<(String, String)>> {
        let rows =
            self.tm
                .scan_latest(txn, CATALOG_ROOT, &[NAME], Some(&[NAME + 1]), usize::MAX)?;
        rows.into_iter()
            .map(|(k, _)| {
                let rest = &k[1..];
                let sep = rest
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or_else(|| corrupt("nombre"))?;
                let s = String::from_utf8(rest[..sep].to_vec()).map_err(|_| corrupt("nombre"))?;
                let n =
                    String::from_utf8(rest[sep + 1..].to_vec()).map_err(|_| corrupt("nombre"))?;
                Ok((s, n))
            })
            .collect()
    }

    /// Esquemas que existen para `txn`.
    pub fn schemas(&mut self, txn: TxnId) -> Result<Vec<String>> {
        let rows = self.tm.scan_latest(
            txn,
            CATALOG_ROOT,
            &[SCHEMA],
            Some(&[SCHEMA + 1]),
            usize::MAX,
        )?;
        rows.into_iter()
            .map(|(k, _)| String::from_utf8(k[1..].to_vec()).map_err(|_| corrupt("esquema")))
            .collect()
    }

    fn lock_schema(&mut self, txn: TxnId, schema: &str, mode: LockMode) -> Result<()> {
        self.tm
            .lock_object(txn, SCHEMA_SPACE, schema.as_bytes(), mode)?;
        Ok(())
    }

    /// Bloquea el esquema en modo compartido, comprueba que existe y devuelve su clave.
    fn use_schema(&mut self, txn: TxnId, schema: &str) -> Result<KeyRef> {
        self.lock_schema(txn, schema, LockMode::Shared)?;
        match self.tm.get_latest(txn, CATALOG_ROOT, &schema_key(schema))? {
            None => Err(DbError::NoSuchSchema(schema.to_string())),
            Some(v) => schema_record_key(&v),
        }
    }

    /// Anota un borrado en la vista del estado de los borrados.
    fn record_purge(
        &mut self,
        txn: TxnId,
        kind: PurgeKind,
        names: [&str; 3],
        keys: &[u64],
    ) -> Result<()> {
        let seq = self.tm.allocate_id()?;
        let mut k = vec![PURGED];
        k.extend_from_slice(&seq.to_be_bytes());
        let v = encode_purged(kind, names[0], names[1], names[2], keys);
        self.tm.put(txn, CATALOG_ROOT, &k, &v)?;
        Ok(())
    }

    /// Árboles de una tabla: cada uno tiene su clave.
    fn table_keys(d: &TableDef) -> Vec<u64> {
        std::iter::once(&d.primary)
            .chain(&d.secondary)
            .map(|i| i.root.raw())
            .collect()
    }

    /// Vista del estado de los borrados: cada esquema, tabla o índice eliminado de
    /// verdad, con sus claves y si su destrucción ya terminó. Así un auditor o un agente
    /// puede comprobar que un borrado se ha completado.
    pub fn purge_status(&mut self, txn: TxnId) -> Result<Vec<PurgeStatus>> {
        let rows = self.tm.scan_latest(
            txn,
            CATALOG_ROOT,
            &[PURGED],
            Some(&[PURGED + 1]),
            usize::MAX,
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            let mut p = decode_purged(&k, &v)?;
            let mut states = Vec::with_capacity(p.keys.len());
            for &k in &p.keys {
                states.push(match p.kind {
                    PurgeKind::Schema => self.tm.key_state(k)?,
                    PurgeKind::Table | PurgeKind::Index => match TreeId::from_raw(k) {
                        Some(tree) => self.tm.tree_key_state(tree)?,
                        None => return Err(corrupt("borrado")),
                    },
                });
            }
            p.state = if states.iter().all(|s| *s == KeyState::None) {
                PurgeState::NotEncrypted
            } else if states
                .iter()
                .any(|s| matches!(s, KeyState::Live | KeyState::Retired))
            {
                PurgeState::PendingPurge
            } else if states.contains(&KeyState::Pending) {
                PurgeState::PendingCheckpoint
            } else {
                PurgeState::Complete
            };
            out.push(p);
        }
        Ok(out)
    }

    /// `CREATE DATABASE`.
    pub fn create_schema(&mut self, txn: TxnId, schema: &str) -> Result<()> {
        check_name(schema)?;
        self.lock_schema(txn, schema, LockMode::Exclusive)?;
        let k = schema_key(schema);
        if self.tm.get_for_update(txn, CATALOG_ROOT, &k)?.is_some() {
            return Err(DbError::SchemaExists(schema.to_string()));
        }
        let id = self.tm.allocate_id()?;
        let key = self.tm.create_key(txn)?;
        let mut v = id.to_be_bytes().to_vec();
        v.extend_from_slice(&key.to_le_bytes());
        self.tm.put(txn, CATALOG_ROOT, &k, &v)?;
        Ok(())
    }

    /// `DROP DATABASE`: sus tablas pasan a la papelera (en MySQL se borran sin vuelta
    /// atrás). Devuelve cuántas había.
    pub fn drop_schema(&mut self, txn: TxnId, schema: &str) -> Result<usize> {
        self.lock_schema(txn, schema, LockMode::Exclusive)?;
        let k = schema_key(schema);
        let Some(rec) = self.tm.get_for_update(txn, CATALOG_ROOT, &k)? else {
            return Err(DbError::NoSuchSchema(schema.to_string()));
        };
        let key = schema_record_key(&rec)?;
        let names: Vec<String> = self
            .tables(txn)?
            .into_iter()
            .filter(|(s, _)| s == schema)
            .map(|(_, n)| n)
            .collect();
        // Primero todos los bloqueos y comprobaciones: una espera o un error no dejan el
        // borrado a medias.
        let mut ids = BTreeSet::new();
        for n in &names {
            let id = self.table_id(txn, schema, n)?.ok_or(DbError::NoSuchTable)?;
            self.lock_meta(txn, id, LockMode::Exclusive)?;
            ids.insert(id);
        }
        for n in &names {
            let id = self.table_id(txn, schema, n)?.ok_or(DbError::NoSuchTable)?;
            self.tm
                .get_for_update(txn, CATALOG_ROOT, &name_key(schema, n))?;
            let d = self.load(txn, id)?.ok_or(DbError::NoSuchTable)?;
            self.check_no_children(txn, &d, &ids)?;
            self.lock_for_drop(txn, &d)?;
        }
        for n in &names {
            self.drop_table_in(txn, schema, n, false, &ids)?;
        }
        self.tm.delete(txn, CATALOG_ROOT, &k)?;
        // La clave del esquema se destruye con su última tabla (las de la papelera la
        // siguen usando hasta que se purguen).
        self.tm.drop_key(txn, key)?;
        self.record_purge(txn, PurgeKind::Schema, [schema, "", ""], &[key])?;
        self.ddl.insert(txn);
        Ok(names.len())
    }

    fn table_id(&mut self, txn: TxnId, schema: &str, name: &str) -> Result<Option<ObjectId>> {
        let v = self
            .tm
            .get_latest(txn, CATALOG_ROOT, &name_key(schema, name))?;
        v.map(|v| {
            v.as_slice()
                .try_into()
                .map(u64::from_be_bytes)
                .map_err(|_| corrupt("identificador de tabla"))
        })
        .transpose()
    }

    fn load(&mut self, txn: TxnId, id: ObjectId) -> Result<Option<TableDef>> {
        let p = def::table_prefix(id);
        let end = key::prefix_end(&p).expect("prefijo de tabla");
        let recs = self
            .tm
            .scan_latest(txn, CATALOG_ROOT, &p, Some(&end), usize::MAX)?;
        if recs.is_empty() {
            return Ok(None);
        }
        def::assemble(&recs)
            .map(Some)
            .ok_or_else(|| corrupt("definición de tabla"))
    }

    /// Escribe los registros del catálogo que cambian de `old` a `new` (todos si no hay
    /// `old`, ninguno de `new` si `new` es `None`). Comprueba antes que caben.
    fn save(&mut self, txn: TxnId, old: Option<&TableDef>, new: Option<&TableDef>) -> Result<()> {
        let before = old.map(def::records).unwrap_or_default();
        let after = new.map(def::records).unwrap_or_default();
        for (k, v) in &after {
            if !self.tm.fits(k.len(), v.len()) {
                return Err(DbError::TooLarge);
            }
        }
        for k in before.keys() {
            if !after.contains_key(k) {
                self.tm.delete(txn, CATALOG_ROOT, k)?;
            }
        }
        for (k, v) in &after {
            if before.get(k) != Some(v) {
                self.tm.put(txn, CATALOG_ROOT, k, v)?;
            }
        }
        Ok(())
    }

    fn lock_meta(&mut self, txn: TxnId, id: ObjectId, mode: LockMode) -> Result<()> {
        self.tm
            .lock_object(txn, META_SPACE, &id.to_be_bytes(), mode)?;
        Ok(())
    }

    /// Definición de la tabla, con el bloqueo de metadatos compartido hasta el final de
    /// la transacción. Puede devolver [`TxnError::Wait`] si hay DDL en curso sobre ella.
    pub fn table(&mut self, txn: TxnId, schema: &str, name: &str) -> Result<Arc<TableDef>> {
        let id = self
            .table_id(txn, schema, name)?
            .ok_or(DbError::NoSuchTable)?;
        self.lock_meta(txn, id, LockMode::Shared)?;
        let own_ddl = self.ddl.contains(&txn);
        if !own_ddl && let Some(d) = self.cache.get(&id) {
            return Ok(d.clone());
        }
        let d = Arc::new(self.load(txn, id)?.ok_or(DbError::NoSuchTable)?);
        if !own_ddl {
            self.cache.insert(id, d.clone());
        }
        Ok(d)
    }

    /// Bloqueo exclusivo de metadatos y definición actual, para un DDL.
    fn alter(&mut self, txn: TxnId, schema: &str, name: &str) -> Result<TableDef> {
        let id = self
            .table_id(txn, schema, name)?
            .ok_or(DbError::NoSuchTable)?;
        self.lock_meta(txn, id, LockMode::Exclusive)?;
        self.ddl.insert(txn);
        self.load(txn, id)?.ok_or(DbError::NoSuchTable)
    }

    fn new_column(spec: &ColumnSpec) -> Result<Column> {
        check_name(&spec.name)?;
        let default = spec
            .default
            .as_ref()
            .map(|v| {
                spec.ty.coerce(v).map_err(|error| DbError::Type {
                    column: spec.name.clone(),
                    error,
                })
            })
            .transpose()?;
        if default == Some(Value::Null) && !spec.nullable {
            return Err(DbError::NotNull(spec.name.clone()));
        }
        if let Some(e) = &spec.default_expr {
            // Sin columnas a la vista: una expresión que use alguna no enlaza.
            let none: [(&str, ColumnType); 0] = [];
            if spec.auto_increment
                || e.depth() > MAX_CHECK_DEPTH
                || kabi_expr::bind(e, &none[..]).is_err()
            {
                return Err(DbError::InvalidDefault(spec.name.clone()));
            }
        }
        if spec.auto_increment {
            use ColumnType::*;
            let integer = matches!(
                spec.ty,
                TinyInt { .. } | SmallInt { .. } | MediumInt { .. } | Int { .. } | BigInt { .. }
            );
            if !integer || default.is_some() {
                return Err(DbError::AutoType(spec.name.clone()));
            }
        }
        Ok(Column {
            name: spec.name.clone(),
            ty: spec.ty,
            nullable: spec.nullable && !spec.auto_increment,
            // Con expresión, el valor ya evaluado solo sirve a las filas que existen.
            default: if spec.default_expr.is_some() {
                None
            } else {
                default
            },
            missing: Value::Null,
            dropped: false,
            auto_increment: spec.auto_increment,
            default_expr: spec.default_expr.clone(),
        })
    }

    fn index_columns(d: &TableDef, cols: &[(String, bool)]) -> Result<Vec<(u16, bool)>> {
        let mut out: Vec<(u16, bool)> = Vec::with_capacity(cols.len());
        for (name, desc) in cols {
            let pos = d
                .column(name)
                .ok_or_else(|| DbError::NoSuchColumn(name.clone()))?;
            if out.iter().any(|&(p, _)| p as usize == pos) {
                return Err(DbError::DuplicateColumn(name.clone()));
            }
            out.push((pos as u16, *desc));
        }
        Ok(out)
    }

    /// Comprueba un `CHECK` nuevo contra las columnas de `d` y lo enlaza.
    fn new_check(d: &TableDef, name: String, spec: &CheckSpec, txn: TxnId) -> Result<Check> {
        check_name(&name)?;
        if spec.expr.depth() > MAX_CHECK_DEPTH {
            return Err(DbError::CheckTooDeep(name));
        }
        if let Some(f) = spec.expr.nondeterministic().first() {
            return Err(DbError::CheckFunction {
                check: name,
                function: f.name(),
            });
        }
        for c in spec.expr.columns() {
            if d.column(&c).is_none() {
                return Err(DbError::CheckUnknownColumn {
                    check: name,
                    column: c,
                });
            }
        }
        if !spec.expr.is_boolean() {
            return Err(DbError::CheckNotBoolean(name));
        }
        let schema = d.expr_schema();
        let t = kabi_expr::bind(&spec.expr, &schema[..]).map_err(|error| DbError::CheckBind {
            check: name.clone(),
            error,
        })?;
        Ok(Check {
            name,
            expr: spec.expr.clone(),
            enforced: spec.enforced,
            trusted: false,
            created_by: txn,
            compiled: Compiled(Some(Arc::new(t))),
        })
    }

    /// Nombres de los `CHECK` nuevos: los dados o `<tabla>_chk_<n>`, con `n` uno más que
    /// el mayor generado de la tabla (como MySQL), saltando los que ya usa el esquema.
    fn check_names(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        specs: &[CheckSpec],
    ) -> Result<Vec<String>> {
        let mut next = d
            .checks
            .iter()
            .filter_map(|c| generated_ordinal(&d.name, "_chk_", &c.name))
            .chain(
                specs
                    .iter()
                    .filter_map(|s| s.name.as_deref())
                    .filter_map(|n| generated_ordinal(&d.name, "_chk_", n)),
            )
            .max()
            .unwrap_or(0);
        let mut out: Vec<String> = Vec::with_capacity(specs.len());
        for s in specs {
            let n = match &s.name {
                Some(n) => n.clone(),
                None => loop {
                    next += 1;
                    let n = format!("{}_chk_{next}", d.name);
                    let taken = out.iter().any(|o| kabi_types::uca::equal(o, &n))
                        || self
                            .tm
                            .get_latest(txn, CATALOG_ROOT, &check_name_key(&d.schema, &n))?
                            .is_some();
                    if !taken {
                        break n;
                    }
                },
            };
            if out.iter().any(|o| kabi_types::uca::equal(o, &n))
                || d.checks.iter().any(|c| kabi_types::uca::equal(&c.name, &n))
            {
                return Err(DbError::DuplicateCheck(n));
            }
            out.push(n);
        }
        Ok(out)
    }

    /// Bloquea los nombres de `CHECK` en el esquema y comprueba que están libres. No
    /// escribe nada: [`Database::take_check_names`] los apunta después.
    fn claim_check_names<'a>(
        &mut self,
        txn: TxnId,
        schema: &str,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<()> {
        for n in names {
            if self
                .tm
                .get_for_update(txn, CATALOG_ROOT, &check_name_key(schema, n))?
                .is_some()
            {
                return Err(DbError::DuplicateCheck(n.to_string()));
            }
        }
        Ok(())
    }

    fn take_check_names<'a>(
        &mut self,
        txn: TxnId,
        schema: &str,
        id: ObjectId,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<()> {
        for n in names {
            self.tm.put(
                txn,
                CATALOG_ROOT,
                &check_name_key(schema, n),
                &id.to_be_bytes(),
            )?;
        }
        Ok(())
    }

    /// Bloquea los nombres de los `CHECK` de `d`, para quitarlos después sin esperas a
    /// medias (otra transacción pudo bloquear uno al intentar tomarlo).
    fn lock_check_names(&mut self, txn: TxnId, d: &TableDef) -> Result<()> {
        for c in &d.checks {
            self.tm
                .get_for_update(txn, CATALOG_ROOT, &check_name_key(&d.schema, &c.name))?;
        }
        Ok(())
    }

    /// Quita los nombres de los `CHECK` de `d`, ya bloqueados.
    fn release_check_names(&mut self, txn: TxnId, d: &TableDef) -> Result<()> {
        for c in &d.checks {
            self.tm
                .delete(txn, CATALOG_ROOT, &check_name_key(&d.schema, &c.name))?;
        }
        Ok(())
    }

    /// Recorre las filas de la tabla por lotes: las últimas confirmadas (con el bloqueo
    /// exclusivo de metadatos no hay otras) o las de la instantánea.
    fn each_row(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        latest: bool,
        mut f: impl FnMut(&[Value]) -> Result<()>,
    ) -> Result<()> {
        let mut lo = Vec::new();
        loop {
            let batch = if latest {
                self.tm
                    .scan_latest(txn, d.primary.root, &lo, None, SCAN_BATCH)?
            } else {
                self.tm.scan(txn, d.primary.root, &lo, None, SCAN_BATCH)?
            };
            for (_, bytes) in &batch {
                f(&self.physical_of(d, bytes)?)?;
            }
            match batch.last() {
                Some((k, _)) if batch.len() == SCAN_BATCH => {
                    lo = k.clone();
                    lo.push(0);
                }
                _ => return Ok(()),
            }
        }
    }

    /// `CREATE TABLE`. Devuelve el identificador de la tabla.
    pub fn create_table(
        &mut self,
        txn: TxnId,
        schema: &str,
        name: &str,
        spec: &TableSpec,
    ) -> Result<ObjectId> {
        check_name(schema)?;
        check_name(name)?;
        if spec.columns.is_empty() {
            return Err(DbError::LastColumn);
        }
        let mut columns: Vec<Column> = Vec::with_capacity(spec.columns.len());
        for c in &spec.columns {
            if columns.iter().any(|o| o.name.eq_ignore_ascii_case(&c.name)) {
                return Err(DbError::DuplicateColumn(c.name.clone()));
            }
            columns.push(Self::new_column(c)?);
        }
        // Como mucho una columna `AUTO_INCREMENT`, y la primera de una clave.
        let autos: Vec<&ColumnSpec> = spec.columns.iter().filter(|c| c.auto_increment).collect();
        if let Some(a) = autos.first() {
            let first = |cols: &[(String, bool)]| {
                cols.first()
                    .is_some_and(|(n, _)| n.eq_ignore_ascii_case(&a.name))
            };
            if autos.len() > 1
                || !(first(&spec.primary_key) || spec.indexes.iter().any(|i| first(&i.columns)))
            {
                return Err(DbError::AutoKey);
            }
        }
        let mut d = TableDef {
            id: 0,
            schema: schema.to_string(),
            name: name.to_string(),
            columns,
            primary: Index {
                id: 0,
                name: "PRIMARY".into(),
                root: CATALOG_ROOT,
                created_by: txn,
                unique: true,
                columns: Vec::new(),
            },
            secondary: Vec::new(),
            checks: Vec::new(),
            foreign_keys: Vec::new(),
            referenced_by: Vec::new(),
        };
        d.primary.columns = Self::index_columns(&d, &spec.primary_key)?;
        // Las columnas de la clave primaria son NOT NULL, como en MySQL.
        for &(p, _) in &d.primary.columns {
            d.columns[p as usize].nullable = false;
            if d.columns[p as usize].default == Some(Value::Null) {
                return Err(DbError::NotNull(d.columns[p as usize].name.clone()));
            }
        }
        let mut secondary = Vec::new();
        for i in &spec.indexes {
            check_name(&i.name)?;
            if i.name.eq_ignore_ascii_case("PRIMARY")
                || secondary
                    .iter()
                    .any(|(n, _): &(String, _)| n.eq_ignore_ascii_case(&i.name))
            {
                return Err(DbError::DuplicateIndex(i.name.clone()));
            }
            secondary.push((i.name.clone(), Self::index_columns(&d, &i.columns)?));
        }
        let key = self.use_schema(txn, schema)?;
        let nk = name_key(schema, name);
        if self.tm.get_for_update(txn, CATALOG_ROOT, &nk)?.is_some() {
            return Err(DbError::TableExists);
        }
        let names = self.check_names(txn, &d, &spec.checks)?;
        for (n, c) in names.into_iter().zip(&spec.checks) {
            let mut c = Self::new_check(&d, n, c, txn)?;
            // Sin filas, uno impuesto ya es fiable.
            c.trusted = c.enforced;
            d.checks.push(c);
        }
        self.claim_check_names(txn, schema, d.checks.iter().map(|c| c.name.as_str()))?;
        // Los identificadores se reservan antes de las claves foráneas, que apuntan a
        // índices (también de esta misma tabla); reservar no escribe nada.
        d.id = self.tm.allocate_id()?;
        d.primary.id = self.tm.allocate_id()?;
        for ((name, columns), spec) in secondary.into_iter().zip(&spec.indexes) {
            d.secondary.push(Index {
                id: self.tm.allocate_id()?,
                name,
                root: CATALOG_ROOT,
                created_by: txn,
                unique: spec.unique,
                columns,
            });
        }
        let parents = self.new_foreign_keys(txn, &mut d, &spec.foreign_keys)?;
        // Validado y bloqueado: a partir de aquí se escribe.
        self.ddl.insert(txn);
        d.primary.root = self.tm.create_tree(txn, key)?;
        for i in &mut d.secondary {
            i.root = self.tm.create_tree(txn, key)?;
        }
        for f in &mut d.foreign_keys {
            // Sin filas, una impuesta ya es fiable.
            f.trusted = f.enforced;
        }
        let own: Vec<Referrer> = d
            .foreign_keys
            .iter()
            .filter(|f| f.parent == d.id)
            .map(|f| Referrer {
                child: d.id,
                name: f.name.clone(),
            })
            .collect();
        d.referenced_by = own;
        d.referenced_by.sort();
        self.lock_meta(txn, d.id, LockMode::Exclusive)?;
        self.save(txn, None, Some(&d))?;
        for p in &parents {
            self.add_referrers(txn, p, &d)?;
        }
        self.tm.put(txn, CATALOG_ROOT, &nk, &d.id.to_be_bytes())?;
        let names: Vec<String> = d.checks.iter().map(|c| c.name.clone()).collect();
        self.take_check_names(txn, schema, d.id, names.iter().map(String::as_str))?;
        self.take_fk_names(txn, &d)?;
        Ok(d.id)
    }

    /// Resuelve las claves foráneas nuevas de `d` (sin escribir nada): bloquea en
    /// exclusiva cada madre y los nombres, y añade a `d` los índices que falten para
    /// buscar a las hijas. Devuelve las madres distintas de `d`, como estaban.
    fn new_foreign_keys(
        &mut self,
        txn: TxnId,
        d: &mut TableDef,
        specs: &[ForeignKeySpec],
    ) -> Result<Vec<TableDef>> {
        let names = self.fk_names(txn, d, specs)?;
        let mut parents: Vec<TableDef> = Vec::new();
        for (n, fs) in names.into_iter().zip(specs) {
            let fk = if fs.parent_schema == d.schema && fs.parent_table == d.name {
                Self::new_foreign_key(d, d, n, fs, txn)?
            } else {
                let at = parents
                    .iter()
                    .position(|p| p.schema == fs.parent_schema && p.name == fs.parent_table);
                let at = match at {
                    Some(i) => i,
                    None => {
                        let p = self.alter_parent(txn, fs, &n)?;
                        parents.push(p);
                        parents.len() - 1
                    }
                };
                Self::new_foreign_key(d, &parents[at], n, fs, txn)?
            };
            if child_index(d, &fk).is_none() {
                // Índice con el nombre de la restricción, como MySQL.
                if fk.name.eq_ignore_ascii_case("PRIMARY") || d.index(&fk.name).is_some() {
                    return Err(DbError::DuplicateIndex(fk.name.clone()));
                }
                d.secondary.push(Index {
                    id: self.tm.allocate_id()?,
                    name: fk.name.clone(),
                    root: CATALOG_ROOT,
                    created_by: txn,
                    unique: false,
                    columns: fk.columns.iter().map(|&c| (c, false)).collect(),
                });
            }
            d.foreign_keys.push(fk);
        }
        let names: Vec<String> = d.foreign_keys.iter().map(|f| f.name.clone()).collect();
        self.claim_fk_names(txn, &d.schema, names.iter().map(String::as_str))?;
        Ok(parents)
    }

    /// `DROP TABLE`: la tabla pasa a la papelera con sus datos, o con `purge` (el
    /// `DROP TABLE ... PURGE` de Oracle) se elimina; sus páginas se liberan cuando la
    /// purga alcanza el commit, así que las lecturas `AS OF` anteriores la siguen viendo.
    pub fn drop_table(&mut self, txn: TxnId, schema: &str, name: &str, purge: bool) -> Result<()> {
        self.drop_table_in(txn, schema, name, purge, &BTreeSet::new())
    }

    /// Hijas de `d` fuera de `d` y de `together` (las tablas que se borran a la vez): si
    /// hay alguna, `d` no se puede borrar (3730).
    fn check_no_children(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        together: &BTreeSet<ObjectId>,
    ) -> Result<()> {
        if let Some(r) = d
            .referenced_by
            .iter()
            .find(|r| r.child != d.id && !together.contains(&r.child))
        {
            let child = self.load(txn, r.child)?.map(|c| c.name).unwrap_or_default();
            return Err(DbError::FkCannotDropParent {
                table: d.name.clone(),
                fk: r.name.clone(),
                child,
            });
        }
        Ok(())
    }

    /// Bloquea lo que el borrado de `d` va a escribir: los nombres de sus restricciones
    /// y sus madres. Devuelve las madres (distintas de `d`) que siguen existiendo.
    fn lock_for_drop(&mut self, txn: TxnId, d: &TableDef) -> Result<Vec<TableDef>> {
        self.lock_check_names(txn, d)?;
        self.lock_fk_names(txn, d)?;
        let ids: BTreeSet<ObjectId> = d
            .foreign_keys
            .iter()
            .map(|f| f.parent)
            .filter(|&p| p != d.id)
            .collect();
        let mut parents = Vec::new();
        for id in ids {
            if let Some(p) = self.alter_by_id(txn, id)? {
                parents.push(p);
            }
        }
        Ok(parents)
    }

    fn drop_table_in(
        &mut self,
        txn: TxnId,
        schema: &str,
        name: &str,
        purge: bool,
        together: &BTreeSet<ObjectId>,
    ) -> Result<()> {
        let nk = name_key(schema, name);
        if self.tm.get_for_update(txn, CATALOG_ROOT, &nk)?.is_none() {
            return Err(DbError::NoSuchTable);
        }
        let d = self.alter(txn, schema, name)?;
        self.check_no_children(txn, &d, together)?;
        let parents = self.lock_for_drop(txn, &d)?;
        // Los nombres de sus restricciones quedan libres; `UNDROP` los recupera si siguen
        // libres. Las madres dejan de tenerla como hija.
        self.release_check_names(txn, &d)?;
        self.release_fk_names(txn, &d)?;
        for p in &parents {
            self.remove_referrers(txn, p, d.id)?;
        }
        if purge {
            self.erase(txn, &d, schema, name, true)?;
        } else {
            let seq = self.tm.allocate_id()?;
            let mut v = schema.as_bytes().to_vec();
            v.push(0);
            v.extend_from_slice(name.as_bytes());
            self.tm.put(txn, CATALOG_ROOT, &bin_key(seq, d.id), &v)?;
        }
        self.tm.delete(txn, CATALOG_ROOT, &nk)?;
        Ok(())
    }

    /// Tablas en la papelera, la más reciente primero.
    pub fn recycle_bin(&mut self, txn: TxnId) -> Result<Vec<BinEntry>> {
        let rows = self
            .tm
            .scan_latest(txn, CATALOG_ROOT, &[BIN], Some(&[BIN + 1]), usize::MAX)?;
        let mut out = rows
            .iter()
            .map(|(k, v)| bin_entry(k, v))
            .collect::<Result<Vec<_>>>()?;
        out.reverse();
        Ok(out)
    }

    /// `UNDROP TABLE` (el `FLASHBACK TABLE ... TO BEFORE DROP` de Oracle): saca de la
    /// papelera la tabla borrada más recientemente con ese esquema y nombre, con su
    /// nombre o con `rename`.
    pub fn undrop_table(
        &mut self,
        txn: TxnId,
        schema: &str,
        name: &str,
        rename: Option<&str>,
    ) -> Result<()> {
        let target = rename.unwrap_or(name);
        check_name(target)?;
        let Some(e) = self
            .recycle_bin(txn)?
            .into_iter()
            .find(|e| e.schema == schema && e.name == name)
        else {
            return Err(DbError::NoSuchTable);
        };
        self.use_schema(txn, schema)?;
        self.lock_meta(txn, e.id, LockMode::Exclusive)?;
        let bk = bin_key(e.seq, e.id);
        // Bajo el bloqueo: otra transacción pudo sacarla o purgarla mientras tanto.
        if self.tm.get_for_update(txn, CATALOG_ROOT, &bk)?.is_none() {
            return Err(DbError::NoSuchTable);
        }
        let nk = name_key(schema, target);
        if self.tm.get_for_update(txn, CATALOG_ROOT, &nk)?.is_some() {
            return Err(DbError::TableExists);
        }
        let old = self
            .load(txn, e.id)?
            .ok_or_else(|| corrupt("tabla de la papelera"))?;
        self.claim_check_names(txn, schema, old.checks.iter().map(|c| c.name.as_str()))?;
        self.claim_fk_names(
            txn,
            schema,
            old.foreign_keys.iter().map(|f| f.name.as_str()),
        )?;
        // Cada madre debe seguir viva y con su índice. Mientras la hija estuvo en la
        // papelera nada comprobó sus filas: sus claves hacia otras tablas vuelven
        // impuestas pero no fiables, hasta validarlas.
        let mut d = old.clone();
        d.name = target.to_string();
        let mut parents = Vec::new();
        for f in &mut d.foreign_keys {
            if f.parent == e.id {
                continue;
            }
            let missing = || DbError::FkNoParent {
                fk: f.name.clone(),
                table: String::new(),
            };
            let p = self.load(txn, f.parent)?.ok_or_else(missing)?;
            if self.table_id(txn, &p.schema, &p.name)? != Some(p.id) {
                return Err(DbError::FkNoParent {
                    fk: f.name.clone(),
                    table: p.name,
                });
            }
            if p.index_by_id(f.parent_index).is_none() {
                return Err(DbError::FkNoUniqueIndex(f.name.clone()));
            }
            f.trusted = false;
            if !parents.iter().any(|q: &TableDef| q.id == p.id) {
                let p = self.alter_by_id(txn, p.id)?.ok_or_else(missing)?;
                parents.push(p);
            }
        }
        self.ddl.insert(txn);
        let names: Vec<String> = old.checks.iter().map(|c| c.name.clone()).collect();
        self.take_check_names(txn, schema, e.id, names.iter().map(String::as_str))?;
        self.take_fk_names(txn, &d)?;
        if d != old {
            self.save(txn, Some(&old), Some(&d))?;
        }
        for p in &parents {
            self.add_referrers(txn, p, &d)?;
        }
        self.tm.delete(txn, CATALOG_ROOT, &bk)?;
        self.tm.put(txn, CATALOG_ROOT, &nk, &e.id.to_be_bytes())?;
        Ok(())
    }

    /// Informa del instante actual en milisegundos (para [`Database::purge`]).
    pub fn set_now(&mut self, ms: u64) {
        self.tm.set_now(ms);
    }

    /// Purga con una retención en milisegundos (24 horas por defecto en el servidor):
    /// ver [`Database::purge_to`].
    pub fn purge(&mut self, now_ms: u64, retention_ms: u64) -> Result<PurgeReport> {
        self.tm.set_now(now_ms);
        let keep_from = self.tm.ts_at(now_ms.saturating_sub(retention_ms))?;
        self.purge_to(keep_from)
    }

    /// Purga las versiones anteriores a `keep_from` (recortado a la instantánea más vieja
    /// viva) y elimina de la papelera las tablas borradas antes, liberando sus páginas.
    ///
    /// El orden importa: primero se purgan las transacciones hasta el horizonte, que
    /// incluyen todas las que escribieron en esas tablas (escribieron antes del borrado,
    /// que exige el bloqueo exclusivo de metadatos); después se eliminan las tablas en
    /// una transacción que libera sus árboles sin retención, y una segunda purga los
    /// libera. Una tabla que otra transacción tiene bloqueada se deja para la próxima.
    pub fn purge_to(&mut self, keep_from: Ts) -> Result<PurgeReport> {
        let h = self.tm.purge(keep_from)?;
        let txn = self.tm.begin()?;
        let r = self.purge_bin(txn, h);
        let tables = match r {
            Ok(n) => {
                self.commit(txn)?;
                n
            }
            Err(e) => {
                if self.tm.read_ts(txn).is_some() {
                    let _ = self.rollback(txn);
                }
                return Err(e);
            }
        };
        let horizon = self.tm.purge(keep_from)?;
        Ok(PurgeReport { horizon, tables })
    }

    fn purge_bin(&mut self, txn: TxnId, h: Ts) -> Result<usize> {
        // Lo que estaba en la papelera en el horizonte: borrado (confirmado) antes.
        let old = self
            .tm
            .scan_as_of(txn, h, CATALOG_ROOT, &[BIN], Some(&[BIN + 1]), usize::MAX)?;
        let mut n = 0;
        for (k, v) in old {
            let e = bin_entry(&k, &v)?;
            match self.lock_meta(txn, e.id, LockMode::Exclusive) {
                Ok(()) => {}
                Err(DbError::Txn(TxnError::Wait(_))) => continue,
                Err(e) => return Err(e),
            }
            // Sigue en la papelera (nadie la sacó después del horizonte).
            if self.tm.get_for_update(txn, CATALOG_ROOT, &k)?.is_none() {
                continue;
            }
            let d = self
                .load(txn, e.id)?
                .ok_or_else(|| corrupt("tabla de la papelera"))?;
            self.ddl.insert(txn);
            self.tm.delete(txn, CATALOG_ROOT, &k)?;
            self.erase(txn, &d, &e.schema, &e.name, false)?;
            n += 1;
        }
        Ok(n)
    }

    /// Elimina de verdad la tabla `d`, que ya no tiene nombre: su definición, su
    /// contador, sus estadísticas y sus árboles, cuyas claves se destruyen. Con
    /// `retain`, los árboles se conservan hasta que la purga pase de este instante.
    fn erase(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        schema: &str,
        name: &str,
        retain: bool,
    ) -> Result<()> {
        self.save(txn, Some(d), None)?;
        let ak = auto_key(d.id);
        if self.tm.get_for_update(txn, CATALOG_ROOT, &ak)?.is_some() {
            self.tm.delete(txn, CATALOG_ROOT, &ak)?;
        }
        self.auto.remove(&d.id);
        self.mods.remove(&d.id);
        self.too_big.remove(&d.id);
        self.drop_stats(txn, d.id)?;
        let keys = Self::table_keys(d);
        for i in std::iter::once(&d.primary).chain(&d.secondary) {
            self.tm.drop_tree(txn, i.root, retain)?;
        }
        self.record_purge(txn, PurgeKind::Table, [schema, name, ""], &keys)
    }

    /// Saca de la papelera, dentro de `txn`, la tabla `e` y la elimina.
    fn purge_entry(&mut self, txn: TxnId, e: &BinEntry) -> Result<bool> {
        self.lock_meta(txn, e.id, LockMode::Exclusive)?;
        let bk = bin_key(e.seq, e.id);
        // Bajo el bloqueo: otra transacción pudo recuperarla o purgarla mientras tanto.
        if self.tm.get_for_update(txn, CATALOG_ROOT, &bk)?.is_none() {
            return Ok(false);
        }
        let d = self
            .load(txn, e.id)?
            .ok_or_else(|| corrupt("tabla de la papelera"))?;
        self.ddl.insert(txn);
        self.tm.delete(txn, CATALOG_ROOT, &bk)?;
        self.erase(txn, &d, &e.schema, &e.name, true)?;
        Ok(true)
    }

    /// `PURGE TABLE` (Oracle): elimina de la papelera la tabla con ese nombre que lleva
    /// más tiempo en ella. Ya no se puede recuperar.
    pub fn purge_table(&mut self, txn: TxnId, schema: &str, name: &str) -> Result<()> {
        let Some(e) = self
            .recycle_bin(txn)?
            .into_iter()
            .rev()
            .find(|e| e.schema == schema && e.name == name)
        else {
            return Err(DbError::NoSuchTable);
        };
        match self.purge_entry(txn, &e)? {
            true => Ok(()),
            false => Err(DbError::NoSuchTable),
        }
    }

    /// `PURGE RECYCLEBIN`: elimina todas las tablas de la papelera. Devuelve cuántas.
    pub fn purge_recycle_bin(&mut self, txn: TxnId) -> Result<usize> {
        let mut n = 0;
        for e in self.recycle_bin(txn)? {
            n += usize::from(self.purge_entry(txn, &e)?);
        }
        Ok(n)
    }

    /// `foreign_key_checks`: con `false`, las escrituras no comprueban las claves
    /// foráneas ni actúan sobre las hijas. Quien lo apaga llama antes a
    /// [`Database::distrust_foreign_keys`] con cada tabla que va a escribir.
    pub fn set_foreign_key_checks(&mut self, on: bool) {
        self.fk_checks = on;
    }

    /// Marca como no fiables las claves foráneas de la tabla y las que apuntan a ella:
    /// se va a escribir en ella sin comprobarlas. Siguen impuestas; vuelven a ser
    /// fiables con [`Database::validate_foreign_key`].
    pub fn distrust_foreign_keys(&mut self, txn: TxnId, schema: &str, name: &str) -> Result<()> {
        let d = self.table(txn, schema, name)?;
        if d.foreign_keys.iter().any(|f| f.trusted) {
            let old = self.alter(txn, schema, name)?;
            let mut new = old.clone();
            for f in &mut new.foreign_keys {
                f.trusted = false;
            }
            self.save(txn, Some(&old), Some(&new))?;
        }
        let children: BTreeSet<ObjectId> = d
            .referenced_by
            .iter()
            .map(|r| r.child)
            .filter(|c| *c != d.id)
            .collect();
        for child in children {
            let c = self.table_by_id(txn, child)?;
            let points = |f: &ForeignKey| f.parent == d.id && f.trusted;
            if !c.foreign_keys.iter().any(points) {
                continue;
            }
            let old = self
                .alter_by_id(txn, child)?
                .ok_or_else(|| corrupt("hija de una clave foránea"))?;
            let mut new = old.clone();
            for f in new.foreign_keys.iter_mut().filter(|f| f.parent == d.id) {
                f.trusted = false;
            }
            self.save(txn, Some(&old), Some(&new))?;
        }
        Ok(())
    }

    /// `ALTER TABLE ... ADD COLUMN` (al final), instantáneo: solo cambia el catálogo. Las
    /// filas ya escritas toman el valor por defecto (o el implícito de MySQL si la
    /// columna es `NOT NULL` sin `DEFAULT`).
    pub fn add_column(
        &mut self,
        txn: TxnId,
        schema: &str,
        name: &str,
        spec: &ColumnSpec,
    ) -> Result<()> {
        if spec.auto_increment {
            // Aún no es la primera columna de ninguna clave.
            return Err(DbError::AutoKey);
        }
        let mut col = Self::new_column(spec)?;
        let old = self.alter(txn, schema, name)?;
        let mut d = old.clone();
        if d.column(&spec.name).is_some() {
            return Err(DbError::DuplicateColumn(spec.name.clone()));
        }
        col.missing = match (&spec.default, col.nullable) {
            (Some(v), _) => spec.ty.coerce(v).map_err(|error| DbError::Type {
                column: spec.name.clone(),
                error,
            })?,
            (None, true) => Value::Null,
            (None, false) => col.ty.implicit_default(),
        };
        d.columns.push(col);
        self.save(txn, Some(&old), Some(&d))
    }

    /// `ALTER TABLE ... DROP COLUMN`, instantáneo: la columna deja de verse y su posición
    /// física queda hasta reconstruir la tabla.
    pub fn drop_column(
        &mut self,
        txn: TxnId,
        schema: &str,
        name: &str,
        column: &str,
    ) -> Result<()> {
        let old = self.alter(txn, schema, name)?;
        let mut d = old.clone();
        let pos = d
            .column(column)
            .ok_or_else(|| DbError::NoSuchColumn(column.to_string()))?;
        if d.width() == 1 {
            return Err(DbError::LastColumn);
        }
        if let Some(f) = d
            .foreign_keys
            .iter()
            .find(|f| f.columns.contains(&(pos as u16)))
        {
            return Err(DbError::ColumnInForeignKey {
                column: d.columns[pos].name.clone(),
                fk: f.name.clone(),
                parent: false,
            });
        }
        for r in d.referenced_by.clone() {
            let child = if r.child == d.id {
                None
            } else {
                Some(self.table_by_id(txn, r.child)?)
            };
            let c = child.as_deref().unwrap_or(&d);
            let used = c
                .foreign_keys
                .iter()
                .filter(|f| f.name == r.name && f.parent == d.id)
                .filter_map(|f| d.index_by_id(f.parent_index))
                .any(|i| i.columns.iter().any(|&(p, _)| p as usize == pos));
            if used {
                return Err(DbError::ColumnInForeignKey {
                    column: d.columns[pos].name.clone(),
                    fk: r.name.clone(),
                    parent: true,
                });
            }
        }
        let in_index = std::iter::once(&d.primary)
            .chain(&d.secondary)
            .any(|i| i.columns.iter().any(|&(p, _)| p as usize == pos));
        if in_index {
            return Err(DbError::ColumnInIndex(column.to_string()));
        }
        if let Some(c) = d.checks.iter().find(|c| {
            c.expr
                .columns()
                .iter()
                .any(|n| n.eq_ignore_ascii_case(column))
        }) {
            return Err(DbError::ColumnInCheck {
                check: c.name.clone(),
                column: d.columns[pos].name.clone(),
            });
        }
        d.columns[pos].dropped = true;
        self.save(txn, Some(&old), Some(&d))
    }

    /// `CREATE INDEX`: crea el árbol y lo llena con las filas de la tabla. Con el bloqueo
    /// exclusivo de metadatos no hay escrituras concurrentes en ella.
    pub fn create_index(
        &mut self,
        txn: TxnId,
        schema: &str,
        name: &str,
        spec: &IndexSpec,
    ) -> Result<()> {
        check_name(&spec.name)?;
        let old = self.alter(txn, schema, name)?;
        let key = self.use_schema(txn, schema)?;
        let mut d = old.clone();
        if spec.name.eq_ignore_ascii_case("PRIMARY") || d.index(&spec.name).is_some() {
            return Err(DbError::DuplicateIndex(spec.name.clone()));
        }
        let columns = Self::index_columns(&d, &spec.columns)?;
        let idx = self.build_index(txn, &d, key, &spec.name, spec.unique, columns)?;
        d.secondary.push(idx);
        self.save(txn, Some(&old), Some(&d))
    }

    /// Crea el árbol de un índice nuevo de `d` y lo llena con sus filas (con el bloqueo
    /// exclusivo de metadatos no hay escrituras concurrentes).
    fn build_index(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        key: KeyRef,
        name: &str,
        unique: bool,
        columns: Vec<(u16, bool)>,
    ) -> Result<Index> {
        let rows = self
            .tm
            .scan_latest(txn, d.primary.root, &[], None, usize::MAX)?;
        // El índice se llena con la última versión de cada fila. Si la instantánea de la
        // transacción no es esa, sus lecturas por el índice no cuadrarían con las de la
        // tabla: como InnoDB, hay que repetir la transacción.
        if self.tm.scan(txn, d.primary.root, &[], None, usize::MAX)? != rows {
            return Err(DbError::TableDefChanged);
        }
        let mut idx = Index {
            id: 0,
            name: name.to_string(),
            root: CATALOG_ROOT,
            created_by: txn,
            unique,
            columns,
        };
        let types = d.types();
        let mut entries = BTreeMap::new();
        let mut values = BTreeSet::new();
        for (pk, bytes) in &rows {
            let phys = self.physical_of(d, bytes)?;
            if let Some(v) = unique_value(&idx, &types, &phys)
                && !values.insert(v)
            {
                return Err(DbError::DuplicateKey(name.to_string()));
            }
            entries.insert(entry_key(&idx, &types, &phys, pk), pk.clone());
        }
        idx.id = self.tm.allocate_id()?;
        idx.root = self.tm.create_tree(txn, key)?;
        for (k, pk) in &entries {
            if !self.tm.fits(k.len(), pk.len()) {
                return Err(DbError::TooLarge);
            }
        }
        for (k, pk) in entries {
            self.tm.put(txn, idx.root, &k, &pk)?;
        }
        Ok(idx)
    }

    /// `DROP INDEX`.
    pub fn drop_index(&mut self, txn: TxnId, schema: &str, name: &str, index: &str) -> Result<()> {
        let old = self.alter(txn, schema, name)?;
        let mut d = old.clone();
        let i = d
            .secondary
            .iter()
            .position(|i| i.name.eq_ignore_ascii_case(index))
            .ok_or_else(|| DbError::NoSuchIndex(index.to_string()))?;
        let gone = d.secondary.remove(i);
        // La columna `AUTO_INCREMENT` tiene que seguir siendo la primera de una clave.
        if let Some(a) = d.auto_column() {
            let first = |i: &Index| i.columns.first().is_some_and(|(c, _)| usize::from(*c) == a);
            if !first(&d.primary) && !d.secondary.iter().any(first) {
                return Err(DbError::AutoKey);
            }
        }
        // Ni el índice de la madre ni el único que sirve para buscar a las hijas.
        for r in d.referenced_by.clone() {
            let child = if r.child == d.id {
                None
            } else {
                Some(self.table_by_id(txn, r.child)?)
            };
            let c = child.as_deref().unwrap_or(&old);
            if c.foreign_keys
                .iter()
                .any(|f| f.name == r.name && f.parent == d.id && f.parent_index == gone.id)
            {
                return Err(DbError::IndexInForeignKey {
                    index: gone.name.clone(),
                    fk: r.name.clone(),
                });
            }
        }
        if let Some(f) = d.foreign_keys.iter().find(|f| child_index(&d, f).is_none()) {
            return Err(DbError::IndexInForeignKey {
                index: gone.name.clone(),
                fk: f.name.clone(),
            });
        }
        self.save(txn, Some(&old), Some(&d))?;
        // Retenido: las lecturas `AS OF` anteriores al commit aún pueden usarlo.
        let key = gone.root.raw();
        self.tm.drop_tree(txn, gone.root, true)?;
        self.record_purge(txn, PurgeKind::Index, [schema, name, &gone.name], &[key])?;
        Ok(())
    }

    // ---- Restricciones CHECK ----------------------------------------------------------

    /// `ALTER TABLE ... ADD [CONSTRAINT [nombre]] CHECK (expr) [[NOT] ENFORCED]`. Con
    /// [`Validate::Now`] comprueba las filas existentes y falla con 3819 si alguna no
    /// cumple; con [`Validate::Later`] la deja no fiable. Devuelve el nombre.
    pub fn add_check(
        &mut self,
        txn: TxnId,
        schema: &str,
        name: &str,
        spec: &CheckSpec,
        validate: Validate,
    ) -> Result<String> {
        let old = self.alter(txn, schema, name)?;
        let mut d = old.clone();
        let n = self
            .check_names(txn, &d, std::slice::from_ref(spec))?
            .pop()
            .expect("un nombre");
        let mut c = Self::new_check(&d, n.clone(), spec, txn)?;
        if c.enforced && validate == Validate::Now {
            self.each_row(txn, &d, true, |phys| holds(&c, phys))?;
            c.trusted = true;
        }
        self.claim_check_names(txn, schema, [n.as_str()])?;
        d.checks.push(c);
        self.save(txn, Some(&old), Some(&d))?;
        self.take_check_names(txn, schema, d.id, [n.as_str()])?;
        Ok(n)
    }

    /// `ALTER TABLE ... DROP CHECK nombre`.
    pub fn drop_check(&mut self, txn: TxnId, schema: &str, name: &str, check: &str) -> Result<()> {
        let old = self.alter(txn, schema, name)?;
        let mut d = old.clone();
        let i = d
            .checks
            .iter()
            .position(|c| kabi_types::uca::equal(&c.name, check))
            .ok_or_else(|| DbError::NoSuchCheck(check.to_string()))?;
        let gone = d.checks.remove(i);
        let nk = check_name_key(schema, &gone.name);
        self.tm.get_for_update(txn, CATALOG_ROOT, &nk)?;
        self.save(txn, Some(&old), Some(&d))?;
        self.tm.delete(txn, CATALOG_ROOT, &nk)?;
        Ok(())
    }

    /// `ALTER TABLE ... ALTER CHECK nombre [NOT] ENFORCED`. Al imponerla se trata como al
    /// añadirla (ver [`Database::add_check`]); al dejar de imponerla deja de ser fiable.
    pub fn alter_check(
        &mut self,
        txn: TxnId,
        schema: &str,
        name: &str,
        check: &str,
        enforced: bool,
        validate: Validate,
    ) -> Result<()> {
        let old = self.alter(txn, schema, name)?;
        let mut d = old.clone();
        let i = d
            .checks
            .iter()
            .position(|c| kabi_types::uca::equal(&c.name, check))
            .ok_or_else(|| DbError::NoSuchCheck(check.to_string()))?;
        if d.checks[i].enforced == enforced {
            return Ok(());
        }
        if enforced {
            if validate == Validate::Now {
                let c = d.checks[i].clone();
                self.each_row(txn, &d, true, |phys| holds(&c, phys))?;
            }
            let c = &mut d.checks[i];
            c.enforced = true;
            c.trusted = validate == Validate::Now;
            c.created_by = txn;
        } else {
            let c = &mut d.checks[i];
            c.enforced = false;
            c.trusted = false;
        }
        self.save(txn, Some(&old), Some(&d))
    }

    /// Valida un `CHECK` impuesto pero no fiable (el `VALIDATE` de Oracle, el `SET
    /// INTEGRITY` de Db2) y lo marca fiable. Recorre la instantánea con el bloqueo de
    /// metadatos compartido, así que no para las escrituras: lo escrito después de la
    /// instantánea ya se comprobó al escribirse, porque la instantánea ve la transacción
    /// que impuso la restricción (si no, [`DbError::TableDefChanged`]: repetir con una
    /// transacción nueva). Si la impuso la misma transacción, recorre lo último
    /// confirmado. Falla con 3819 si una fila no cumple, sin cambiar nada.
    pub fn validate_check(
        &mut self,
        txn: TxnId,
        schema: &str,
        name: &str,
        check: &str,
    ) -> Result<()> {
        let d = self.table(txn, schema, name)?;
        let i = d
            .checks
            .iter()
            .position(|c| kabi_types::uca::equal(&c.name, check))
            .ok_or_else(|| DbError::NoSuchCheck(check.to_string()))?;
        let c = d.checks[i].clone();
        if !c.enforced {
            return Err(DbError::CheckNotEnforced(c.name));
        }
        if c.trusted {
            return Ok(());
        }
        // Si la impuso esta misma transacción, su instantánea puede ser anterior a filas
        // que otras confirmaron antes de que tomara el bloqueo exclusivo: se valida lo
        // último confirmado, que con ese bloqueo está completo. Si la impuso otra, lo
        // escrito sin imponerla se confirmó antes que ella, y basta una instantánea que
        // la vea.
        let own = c.created_by == txn;
        if !own && !self.tm.sees(txn, c.created_by)? {
            return Err(DbError::TableDefChanged);
        }
        self.each_row(txn, &d, own, |phys| holds(&c, phys))?;
        let mut new = (*d).clone();
        new.checks[i].trusted = true;
        // Escribe el catálogo con el bloqueo compartido: ningún DDL puede cruzarse, y
        // dos validaciones a la vez chocan en el registro como cualquier escritura.
        self.ddl.insert(txn);
        self.save(txn, Some(&d), Some(&new))
    }

    // ---- Filas ----------------------------------------------------------------------

    /// Valores físicos (uno por columna, `NULL` en las quitadas) de una fila visible.
    fn physical(d: &TableDef, row: &[Value]) -> Result<Vec<Value>> {
        let expected = d.width();
        if row.len() != expected {
            return Err(DbError::ColumnCount {
                expected,
                got: row.len(),
            });
        }
        let mut vals = row.iter();
        let mut out = Vec::with_capacity(d.columns.len());
        for c in &d.columns {
            if c.dropped {
                out.push(Value::Null);
                continue;
            }
            let v =
                c.ty.coerce(vals.next().expect("contadas"))
                    .map_err(|error| DbError::Type {
                        column: c.name.clone(),
                        error,
                    })?;
            if v == Value::Null && !c.nullable {
                return Err(DbError::NotNull(c.name.clone()));
            }
            out.push(v);
        }
        Ok(out)
    }

    /// Valores físicos de una fila guardada, con el valor de `missing` para las columnas
    /// añadidas después de escribirla.
    fn physical_of(&self, d: &TableDef, bytes: &[u8]) -> Result<Vec<Value>> {
        let mut vals = row::decode(&d.types(), bytes).map_err(|_| corrupt("fila"))?;
        for c in &d.columns[vals.len()..] {
            vals.push(c.missing.clone());
        }
        Ok(vals)
    }

    fn visible_of(d: &TableDef, phys: Vec<Value>) -> Vec<Value> {
        phys.into_iter()
            .zip(&d.columns)
            .filter(|(_, c)| !c.dropped)
            .map(|(v, _)| v)
            .collect()
    }

    /// Clave codificada de un prefijo de las columnas de `idx`.
    fn prefix(d: &TableDef, idx: &Index, vals: &[Value]) -> Result<Vec<u8>> {
        if vals.len() > idx.columns.len() {
            return Err(DbError::ColumnCount {
                expected: idx.columns.len(),
                got: vals.len(),
            });
        }
        let mut out = Vec::new();
        for (&(pos, desc), v) in idx.columns.iter().zip(vals) {
            let c = &d.columns[pos as usize];
            let v = c.ty.coerce(v).map_err(|error| DbError::Type {
                column: c.name.clone(),
                error,
            })?;
            key::encode(&mut out, c.ty, &v, desc);
        }
        Ok(out)
    }

    // ---- AUTO_INCREMENT ------------------------------------------------------------

    /// Guarda `reserved` como último valor reservado de la tabla, en una transacción
    /// propia que se confirma ya: el contador no vuelve atrás aunque quien lo pidió se
    /// deshaga (como en InnoDB).
    fn auto_reserve(&mut self, id: ObjectId, reserved: u64) -> Result<()> {
        let t = self.tm.begin()?;
        let r = self
            .tm
            .put(t, CATALOG_ROOT, &auto_key(id), &reserved.to_be_bytes());
        match r {
            Ok(_) => {
                self.tm.commit(t)?;
                Ok(())
            }
            Err(e) => {
                if self.tm.read_ts(t).is_some() {
                    self.tm.rollback(t)?;
                }
                Err(e.into())
            }
        }
    }

    /// Contador de la tabla: siguiente valor y último reservado. Al abrir la base de
    /// datos sigue después de lo reservado.
    fn auto_state(&mut self, id: ObjectId) -> Result<(u64, u64)> {
        if let Some(s) = self.auto.get(&id) {
            return Ok(*s);
        }
        let t = self.tm.begin()?;
        let rec = self.tm.get(t, CATALOG_ROOT, &auto_key(id));
        self.tm.rollback(t)?;
        let reserved = match rec? {
            None => 0,
            Some(v) => u64::from_be_bytes(
                v.as_slice()
                    .try_into()
                    .map_err(|_| corrupt("contador AUTO_INCREMENT"))?,
            ),
        };
        let s = (reserved.saturating_add(1), reserved);
        self.auto.insert(id, s);
        Ok(s)
    }

    fn auto_column(d: &TableDef) -> Result<&Column> {
        d.auto_column()
            .map(|i| &d.columns[i])
            .ok_or(DbError::AutoKey)
    }

    /// Siguiente valor `AUTO_INCREMENT` de la tabla. No es transaccional: un valor dado
    /// no se repite aunque la transacción se deshaga.
    pub fn auto_next(&mut self, d: &TableDef) -> Result<u64> {
        let col = Self::auto_column(d)?;
        let (next, reserved) = self.auto_state(d.id)?;
        if next == u64::MAX || col.ty.coerce(&Value::UInt(next)).is_err() {
            return Err(DbError::AutoExhausted(col.name.clone()));
        }
        let reserved = if next > reserved {
            let r = next.saturating_add(AUTO_CHUNK - 1);
            self.auto_reserve(d.id, r)?;
            r
        } else {
            reserved
        };
        self.auto.insert(d.id, (next + 1, reserved));
        Ok(next)
    }

    /// Avisa de un valor escrito a mano en la columna `AUTO_INCREMENT`: el contador
    /// sigue después del mayor, como en MySQL.
    pub fn auto_observe(&mut self, d: &TableDef, value: u64) -> Result<()> {
        Self::auto_column(d)?;
        let (next, reserved) = self.auto_state(d.id)?;
        if value < next {
            return Ok(());
        }
        let next = value.saturating_add(1);
        let reserved = if value > reserved {
            self.auto_reserve(d.id, value)?;
            value
        } else {
            reserved
        };
        self.auto.insert(d.id, (next, reserved));
        Ok(())
    }

    /// Clave primaria codificada a partir de los valores de sus columnas.
    pub fn primary_key(&self, d: &TableDef, vals: &[Value]) -> Result<Vec<u8>> {
        if d.hidden_key() {
            return Err(DbError::HiddenKey);
        }
        if vals.len() != d.primary.columns.len() {
            return Err(DbError::ColumnCount {
                expected: d.primary.columns.len(),
                got: vals.len(),
            });
        }
        Self::prefix(d, &d.primary, vals)
    }

    /// Lectura de la instantánea por clave primaria (valores de sus columnas).
    pub fn get(&mut self, txn: TxnId, d: &TableDef, pk: &[Value]) -> Result<Option<Vec<Value>>> {
        let k = self.primary_key(d, pk)?;
        self.get_by_key(txn, d, &k)
    }

    /// Lectura de la instantánea por clave primaria codificada.
    pub fn get_by_key(&mut self, txn: TxnId, d: &TableDef, k: &[u8]) -> Result<Option<Vec<Value>>> {
        match self.tm.get(txn, d.primary.root, k)? {
            None => Ok(None),
            Some(bytes) => Ok(Some(Self::visible_of(d, self.physical_of(d, &bytes)?))),
        }
    }

    fn range(
        d: &TableDef,
        idx: &Index,
        lo: &[Value],
        hi: &[Value],
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let lo = Self::prefix(d, idx, lo)?;
        // Sin sucesor (prefijo todo 0xFF), el límite superior es el final del árbol.
        let hi = if hi.is_empty() {
            None
        } else {
            key::prefix_end(&Self::prefix(d, idx, hi)?)
        };
        Ok((lo, hi))
    }

    /// Hasta `limit` filas de la instantánea en orden de clave primaria, con
    /// `lo <= clave <= hi` comparando prefijos en el orden del índice (un prefijo vacío no
    /// limita).
    pub fn scan(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        lo: &[Value],
        hi: &[Value],
        limit: usize,
    ) -> Result<Rows> {
        let (lo, hi) = Self::range(d, &d.primary, lo, hi)?;
        let raw = self
            .tm
            .scan(txn, d.primary.root, &lo, hi.as_deref(), limit)?;
        raw.into_iter()
            .map(|(k, v)| Ok((k, Self::visible_of(d, self.physical_of(d, &v)?))))
            .collect()
    }

    /// Como [`Database::scan`] pero por un índice secundario: filas en el orden del índice.
    pub fn scan_index(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        index: &str,
        lo: &[Value],
        hi: &[Value],
        limit: usize,
    ) -> Result<Rows> {
        let idx = d
            .index(index)
            .ok_or_else(|| DbError::NoSuchIndex(index.to_string()))?
            .clone();
        if !self.tm.sees(txn, idx.created_by)? {
            return Err(DbError::TableDefChanged);
        }
        let (lo, hi) = Self::range(d, &idx, lo, hi)?;
        let entries = self
            .tm
            .scan(txn, idx.root, &lo, hi.as_deref(), usize::MAX)?;
        let types = d.types();
        let mut out = Vec::new();
        for (k, pk) in entries {
            if out.len() >= limit {
                break;
            }
            // La entrada puede ser de otra versión de la fila: una transacción que
            // escribe sobre un cambio posterior a su instantánea ve la entrada vieja de la
            // instantánea, y la fila quizá ya no (la borró) o tiene otra clave (ve su
            // versión). Vale solo la entrada de la versión visible (InnoDB:
            // row_sel_sec_rec_is_for_clust_rec). Las incoherencias reales las busca
            // `verify`, que lee sin escrituras propias.
            let Some(bytes) = self.tm.get(txn, d.primary.root, &pk)? else {
                continue;
            };
            let phys = self.physical_of(d, &bytes)?;
            if entry_key(&idx, &types, &phys, &pk) != k {
                continue;
            }
            out.push((pk, Self::visible_of(d, phys)));
        }
        Ok(out)
    }

    /// Lectura bloqueante (`SELECT ... FOR UPDATE`) por clave primaria codificada.
    pub fn get_for_update(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        pk: &[u8],
    ) -> Result<Option<Vec<Value>>> {
        match self.tm.get_for_update(txn, d.primary.root, pk)? {
            None => Ok(None),
            Some(bytes) => Ok(Some(Self::visible_of(d, self.physical_of(d, &bytes)?))),
        }
    }

    /// Entradas de los índices secundarios para una fila.
    fn entries(d: &TableDef, phys: &[Value], pk: &[u8]) -> Vec<(TreeId, Vec<u8>)> {
        let types = d.types();
        d.secondary
            .iter()
            .map(|i| (i.root, entry_key(i, &types, phys, pk)))
            .collect()
    }

    /// Bloquea las entradas nuevas y comprueba la unicidad. Las entradas de índices no
    /// únicos llevan la clave primaria, así que no pueden chocar.
    /// Comprueba que ninguna fila viva, salvo las de `allowed`, tenga `value` en el
    /// índice único `idx`. Bloquea antes el valor, como el bloqueo del hueco de InnoDB,
    /// así que quien escriba el mismo valor espera: lo que se lee es lo confirmado o lo
    /// propio.
    fn check_unique(
        &mut self,
        txn: TxnId,
        idx: &Index,
        value: &[u8],
        allowed: &[&[u8]],
    ) -> Result<()> {
        self.tm
            .lock_object(txn, idx.root.raw(), value, LockMode::Exclusive)?;
        let end = key::prefix_end(value);
        let live = self
            .tm
            .scan_latest(txn, idx.root, value, end.as_deref(), usize::MAX)?;
        if live.iter().any(|(_, pk)| !allowed.contains(&pk.as_slice())) {
            return Err(DbError::DuplicateKey(idx.name.clone()));
        }
        Ok(())
    }

    /// Bloquea las entradas nuevas de una fila y comprueba los índices únicos.
    fn claim(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        phys: &[Value],
        entries: &[(TreeId, Vec<u8>)],
        allowed: &[&[u8]],
    ) -> Result<()> {
        let types = d.types();
        for (i, (root, k)) in d.secondary.iter().zip(entries) {
            debug_assert_eq!(i.root, *root);
            if let Some(v) = unique_value(i, &types, phys) {
                self.check_unique(txn, i, &v, allowed)?;
            }
            self.tm.get_for_update(txn, *root, k)?;
        }
        Ok(())
    }

    fn check_fits(&self, pk: &[u8], value: &[u8], entries: &[(TreeId, Vec<u8>)]) -> Result<()> {
        let ok = self.tm.fits(pk.len(), value.len())
            && entries.iter().all(|(_, k)| self.tm.fits(k.len(), pk.len()));
        if ok { Ok(()) } else { Err(DbError::TooLarge) }
    }

    /// `INSERT`: devuelve la clave primaria codificada de la fila. Primero bloquea y
    /// comprueba todas las claves y después escribe, así que un error no deja la
    /// sentencia a medias.
    pub fn insert(&mut self, txn: TxnId, d: &TableDef, row_vals: &[Value]) -> Result<Vec<u8>> {
        let phys = Self::physical(d, row_vals)?;
        check_row(d, &phys)?;
        let value = row::encode(&d.types(), &phys).map_err(|_| DbError::TooLarge)?;
        let pk = if d.hidden_key() {
            self.tm.allocate_id()?.to_be_bytes().to_vec()
        } else {
            encode_columns(&d.primary, &d.types(), &phys)
        };
        let entries = Self::entries(d, &phys, &pk);
        self.check_fits(&pk, &value, &entries)?;
        if self.tm.get_for_update(txn, d.primary.root, &pk)?.is_some() {
            return Err(DbError::DuplicateKey("PRIMARY".into()));
        }
        self.claim(txn, d, &phys, &entries, &[])?;
        self.check_parents(txn, d, &phys, None)?;
        self.lock_own_keys(txn, d, &phys, None)?;
        self.tm.put(txn, d.primary.root, &pk, &value)?;
        for (root, k) in entries {
            self.tm.put(txn, root, &k, &pk)?;
        }
        self.touch(d.id);
        Ok(pk)
    }

    /// Apunta un cambio de fila en la tabla.
    fn touch(&mut self, id: ObjectId) {
        let n = self.mods.entry(id).or_insert(0);
        *n = n.saturating_add(1);
    }

    /// `DELETE` de la fila con esa clave primaria codificada. Devuelve si existía. Si la
    /// tabla tiene hijas, sus acciones van en la misma sentencia atómica.
    pub fn delete(&mut self, txn: TxnId, d: &TableDef, pk: &[u8]) -> Result<bool> {
        let deleted = if d.referenced_by.is_empty() {
            self.delete_at(txn, d, pk, 0)
        } else {
            self.statement(txn, |db| db.delete_at(txn, d, pk, 0))
        }?;
        if deleted {
            self.touch(d.id);
        }
        Ok(deleted)
    }

    fn delete_at(&mut self, txn: TxnId, d: &TableDef, pk: &[u8], depth: usize) -> Result<bool> {
        if depth > MAX_FK_DEPTH {
            return Err(DbError::FkDepth);
        }
        let Some(bytes) = self.tm.get_for_update(txn, d.primary.root, pk)? else {
            return Ok(false);
        };
        let phys = self.physical_of(d, &bytes)?;
        let entries = Self::entries(d, &phys, pk);
        for (root, k) in &entries {
            self.tm.get_for_update(txn, *root, k)?;
        }
        self.lock_own_keys(txn, d, &phys, None)?;
        for (root, k) in &entries {
            self.tm.delete(txn, *root, k)?;
        }
        self.tm.delete(txn, d.primary.root, pk)?;
        if !d.referenced_by.is_empty() {
            self.act_on_children(txn, d, &phys, None, depth)?;
        }
        Ok(true)
    }

    /// `UPDATE` de la fila con esa clave primaria codificada, sustituyendo todas sus
    /// columnas visibles. Devuelve la clave nueva (cambia si cambia la clave primaria), o
    /// `None` si la fila no existe.
    pub fn update(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        pk: &[u8],
        row_vals: &[Value],
    ) -> Result<Option<Vec<u8>>> {
        let updated = if d.referenced_by.is_empty() {
            self.update_at(txn, d, pk, row_vals, 0)
        } else {
            self.statement(txn, |db| db.update_at(txn, d, pk, row_vals, 0))
        }?;
        if updated.is_some() {
            self.touch(d.id);
        }
        Ok(updated)
    }

    fn update_at(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        pk: &[u8],
        row_vals: &[Value],
        depth: usize,
    ) -> Result<Option<Vec<u8>>> {
        if depth > MAX_FK_DEPTH {
            return Err(DbError::FkDepth);
        }
        let new_phys = Self::physical(d, row_vals)?;
        check_row(d, &new_phys)?;
        let value = row::encode(&d.types(), &new_phys).map_err(|_| DbError::TooLarge)?;
        let new_pk = if d.hidden_key() {
            pk.to_vec()
        } else {
            encode_columns(&d.primary, &d.types(), &new_phys)
        };
        let new_entries = Self::entries(d, &new_phys, &new_pk);
        self.check_fits(&new_pk, &value, &new_entries)?;
        let Some(bytes) = self.tm.get_for_update(txn, d.primary.root, pk)? else {
            return Ok(None);
        };
        let old_phys = self.physical_of(d, &bytes)?;
        let old_entries = Self::entries(d, &old_phys, pk);
        if new_pk != pk
            && self
                .tm
                .get_for_update(txn, d.primary.root, &new_pk)?
                .is_some()
        {
            return Err(DbError::DuplicateKey("PRIMARY".into()));
        }
        for (root, k) in &old_entries {
            self.tm.get_for_update(txn, *root, k)?;
        }
        self.claim(txn, d, &new_phys, &new_entries, &[pk, &new_pk])?;
        self.check_parents(txn, d, &new_phys, Some(&old_phys))?;
        self.lock_own_keys(txn, d, &old_phys, Some(&new_phys))?;
        self.lock_own_keys(txn, d, &new_phys, Some(&old_phys))?;
        // Todo bloqueado y comprobado: escribir.
        for (old, new) in old_entries.iter().zip(&new_entries) {
            if old.1 != new.1 {
                self.tm.delete(txn, old.0, &old.1)?;
            }
            // Una entrada que no cambia se reescribe solo si la instantánea no la ve (la
            // escribió una transacción posterior): si no, la propia transacción no
            // encontraría su fila al leer por el índice.
            let rewrite = old.1 != new.1
                || new_pk != pk
                || self.tm.get(txn, new.0, &new.1)?.as_deref() != Some(new_pk.as_slice());
            if rewrite {
                self.tm.put(txn, new.0, &new.1, &new_pk)?;
            }
        }
        if new_pk != pk {
            self.tm.delete(txn, d.primary.root, pk)?;
        }
        self.tm.put(txn, d.primary.root, &new_pk, &value)?;
        if !d.referenced_by.is_empty() {
            self.act_on_children(txn, d, &old_phys, Some(&new_phys), depth)?;
        }
        Ok(Some(new_pk))
    }

    /// Comprueba todas las tablas (como `CHECK TABLE`): cada fila se decodifica, y cada
    /// índice secundario tiene exactamente las entradas de las filas de la instantánea.
    pub fn verify(&mut self, txn: TxnId) -> Result<VerifyReport> {
        let mut report = VerifyReport::default();
        let recs = self
            .tm
            .scan(txn, CATALOG_ROOT, &ALL, Some(&ALL_END), usize::MAX)?;
        let defs: BTreeMap<ObjectId, TableDef> =
            group(recs)?.into_iter().map(|d| (d.id, d)).collect();
        self.verify_foreign_keys(txn, &defs, &mut report)?;
        for d in defs.into_values() {
            report.tables += 1;
            let rows = self.tm.scan(txn, d.primary.root, &[], None, usize::MAX)?;
            let mut expected: Vec<BTreeMap<Vec<u8>, Vec<u8>>> =
                vec![BTreeMap::new(); d.secondary.len()];
            let mut unique: Vec<BTreeSet<Vec<u8>>> = vec![BTreeSet::new(); d.secondary.len()];
            for (pk, bytes) in &rows {
                let phys = self.physical_of(&d, bytes)?;
                if !d.hidden_key() && encode_columns(&d.primary, &d.types(), &phys) != *pk {
                    return Err(corrupt("clave primaria distinta de la fila"));
                }
                let types = d.types();
                for ((e, seen), (i, (_, k))) in expected
                    .iter_mut()
                    .zip(unique.iter_mut())
                    .zip(d.secondary.iter().zip(Self::entries(&d, &phys, pk)))
                {
                    if let Some(v) = unique_value(i, &types, &phys)
                        && !seen.insert(v)
                    {
                        return Err(corrupt("valor único repetido"));
                    }
                    e.insert(k, pk.clone());
                }
            }
            report.rows += rows.len();
            // Un `CHECK` fiable se cumple en todas las filas; uno no fiable puede tener
            // filas viejas que no lo cumplen, y eso no es corrupción.
            for c in &d.checks {
                if !c.trusted {
                    report.untrusted_checks += 1;
                    continue;
                }
                report.checks += 1;
                for (_, bytes) in &rows {
                    let phys = self.physical_of(&d, bytes)?;
                    // Al escribirla se cumplió, y la evaluación es determinista.
                    if let Err(e) = holds(c, &phys) {
                        return Err(DbError::Corrupt(format!(
                            "fila de {} y restricción fiable '{}': {e}",
                            d.name, c.name
                        )));
                    }
                }
            }
            for (i, e) in d.secondary.iter().zip(expected) {
                let actual: BTreeMap<_, _> = self
                    .tm
                    .scan(txn, i.root, &[], None, usize::MAX)?
                    .into_iter()
                    .collect();
                if actual != e {
                    return Err(DbError::Corrupt(format!(
                        "índice {}.{}: {} entradas, {} esperadas",
                        d.name,
                        i.name,
                        actual.len(),
                        e.len()
                    )));
                }
                report.entries += actual.len();
            }
        }
        Ok(report)
    }
}

/// Columnas de `idx` codificadas desde los valores físicos de la fila.
fn encode_columns(idx: &Index, types: &[ColumnType], phys: &[Value]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(pos, desc) in &idx.columns {
        key::encode(&mut out, types[pos as usize], &phys[pos as usize], desc);
    }
    out
}

/// Clave de la entrada de un índice secundario: sus columnas y la clave primaria detrás,
/// también en los únicos (InnoDB). Así dos versiones de filas distintas con el mismo
/// valor son entradas distintas, y una instantánea ve la suya.
fn entry_key(idx: &Index, types: &[ColumnType], phys: &[Value], pk: &[u8]) -> Vec<u8> {
    let mut k = encode_columns(idx, types, phys);
    k.extend_from_slice(pk);
    k
}

/// Valor que debe ser único: las columnas de un índice único si ninguna es `NULL`
/// (MySQL admite varios `NULL` en un índice único).
fn unique_value(idx: &Index, types: &[ColumnType], phys: &[Value]) -> Option<Vec<u8>> {
    let has_null = idx
        .columns
        .iter()
        .any(|&(p, _)| phys[p as usize] == Value::Null);
    (idx.unique && !has_null).then(|| encode_columns(idx, types, phys))
}
