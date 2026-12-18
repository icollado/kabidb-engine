//! Catálogo transaccional y tablas de un nodo.
//!
//! Ver la tabla "Catálogo y formato de filas: qué se toma de cada motor" del documento
//! de diseño. En resumen:
//!
//! - **Catálogo** (MySQL 8, SQL Server, Db2): las definiciones viven en un B+tree MVCC
//!   del propio motor, con raíz fija ([`CATALOG_ROOT`], como el `bootstrap$` de Oracle).
//!   Cada tabla es un registro con su definición serializada (la SDI de MySQL 8) y otro
//!   que traduce su nombre a su identificador.
//! - **DDL transaccional** (SQL Server, Db2): el DDL escribe en el catálogo dentro de la
//!   transacción, así que es atómico y sobrevive a caídas sin log de DDL aparte. La capa
//!   SQL emulará el commit implícito de MySQL.
//! - **Bloqueos de metadatos** (MySQL MDL): el DML toma la tabla en modo compartido y el
//!   DDL en exclusivo, en el mismo grafo de esperas que los bloqueos de fila.
//! - **Tablas en clúster** (InnoDB, SQL Server): la fila entera vive en el árbol de la
//!   clave primaria; sin ella, un identificador de fila oculto. Los índices secundarios
//!   guardan sus columnas y la clave primaria.
//! - **`ADD COLUMN` y `DROP COLUMN` instantáneos** (Oracle, SQL Server, MySQL 8): solo
//!   cambian el catálogo.
//!
//! - **`CHECK`** (MySQL 8.4): se imponen aquí, en cada escritura, con las expresiones de
//!   `kabi-expr`; ver [`db`].
//! - **Claves foráneas** (InnoDB, con el bloqueo del valor de la clave de PostgreSQL):
//!   se imponen en cada escritura, con cascadas en la misma sentencia atómica; ver
//!   [`Database::add_foreign_key`].
//!
//! Límites de este hito: sin varios esquemas con permisos (el esquema es parte del
//! nombre).

pub mod db;
pub mod def;
mod dialect;
pub mod export;

pub use db::{
    AUTO_ANALYZE_MAX_ROWS, AUTO_ANALYZE_MIN, AUTO_CHUNK, BinEntry, Bucket, CATALOG_ROOT, CheckSpec,
    ColumnSpec, ColumnStats, Database, DbError, ForeignKeySpec, IndexSpec, MAX_CHECK_DEPTH,
    MAX_FK_DEPTH, PurgeKind, PurgeReport, PurgeState, PurgeStatus, Result, Rows, STATS_BUCKETS,
    STATS_PREFIX, TableSpec, TableStats, Validate, VerifyReport, stats_key,
};
pub use db::{Account, Level, LoginState, MAX_HOST, MAX_USER, Password, Who, privs};
pub use def::{Check, Column, FkAction, ForeignKey, Index, ObjectId, Referrer, TableDef};
pub use export::{
    Edition, Engine, Export, ExportOptions, Pack, Target, export_table, export_tables,
    export_with_parents,
};
