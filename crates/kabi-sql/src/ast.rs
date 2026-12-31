//! Árbol de las sentencias. Lo produce [`crate::parse`] y su `Display` (en
//! `print.rs`) es el texto normalizado: volver a analizarlo da el mismo árbol.

use kabi_catalog::FkAction;
use kabi_types::{Collation, ColumnType};

/// Expresión de una sentencia: las del catálogo más los nodos de [`Ext`].
pub type Expr = kabi_expr::Expr<Ext>;
/// Expresión que el catálogo puede guardar (`CHECK`, `DEFAULT`).
pub type PlainExpr = kabi_expr::Expr;

/// Nombre de una tabla, quizá con su esquema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectName {
    /// Esquema; sin él, el de la sesión.
    pub schema: Option<String>,
    /// Nombre.
    pub name: String,
}

/// Ámbito de una variable de sistema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarScope {
    /// `@@x`: la de la sesión si existe, si no la global.
    Any,
    /// `@@session.x`.
    Session,
    /// `@@global.x`.
    Global,
}

/// Función de agregado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggFunc {
    /// `COUNT`.
    Count,
    /// `SUM`.
    Sum,
    /// `AVG`.
    Avg,
    /// `MIN`.
    Min,
    /// `MAX`.
    Max,
}

impl AggFunc {
    /// Nombre en SQL.
    pub fn name(self) -> &'static str {
        match self {
            AggFunc::Count => "COUNT",
            AggFunc::Sum => "SUM",
            AggFunc::Avg => "AVG",
            AggFunc::Min => "MIN",
            AggFunc::Max => "MAX",
        }
    }

    /// Agregado con ese nombre (en mayúsculas).
    pub fn by_name(up: &str) -> Option<AggFunc> {
        Some(match up {
            "COUNT" => AggFunc::Count,
            "SUM" => AggFunc::Sum,
            "AVG" => AggFunc::Avg,
            "MIN" => AggFunc::Min,
            "MAX" => AggFunc::Max,
            _ => return None,
        })
    }
}

/// Función de ventana.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinFunc {
    /// `ROW_NUMBER()`: posición de la fila en su partición.
    RowNumber,
    /// `RANK()`: posición de la primera fila igual a ella, con huecos.
    Rank,
    /// `DENSE_RANK()`: lo mismo, sin huecos.
    DenseRank,
    /// `PERCENT_RANK()`: `(RANK() - 1) / (filas - 1)`.
    PercentRank,
    /// `CUME_DIST()`: parte de las filas que van antes o son iguales.
    CumeDist,
    /// `NTILE(n)`: en cuál de `n` grupos de igual tamaño cae la fila.
    Ntile,
    /// `LAG(e [, n [, por defecto]])`: `e` en la fila `n` puestos antes.
    Lag,
    /// `LEAD(e [, n [, por defecto]])`: `e` en la fila `n` puestos después.
    Lead,
    /// `FIRST_VALUE(e)`: `e` en la primera fila del marco.
    FirstValue,
    /// `LAST_VALUE(e)`: `e` en la última fila del marco.
    LastValue,
    /// `NTH_VALUE(e, n)`: `e` en la fila `n` del marco.
    NthValue,
    /// Un agregado sobre las filas del marco.
    Agg(AggFunc),
}

impl WinFunc {
    /// Nombre en SQL.
    pub fn name(self) -> &'static str {
        match self {
            WinFunc::RowNumber => "ROW_NUMBER",
            WinFunc::Rank => "RANK",
            WinFunc::DenseRank => "DENSE_RANK",
            WinFunc::PercentRank => "PERCENT_RANK",
            WinFunc::CumeDist => "CUME_DIST",
            WinFunc::Ntile => "NTILE",
            WinFunc::Lag => "LAG",
            WinFunc::Lead => "LEAD",
            WinFunc::FirstValue => "FIRST_VALUE",
            WinFunc::LastValue => "LAST_VALUE",
            WinFunc::NthValue => "NTH_VALUE",
            WinFunc::Agg(a) => a.name(),
        }
    }

    /// Función que solo existe con `OVER`, por su nombre (en mayúsculas).
    pub fn by_name(up: &str) -> Option<WinFunc> {
        Some(match up {
            "ROW_NUMBER" => WinFunc::RowNumber,
            "RANK" => WinFunc::Rank,
            "DENSE_RANK" => WinFunc::DenseRank,
            "PERCENT_RANK" => WinFunc::PercentRank,
            "CUME_DIST" => WinFunc::CumeDist,
            "NTILE" => WinFunc::Ntile,
            "LAG" => WinFunc::Lag,
            "LEAD" => WinFunc::Lead,
            "FIRST_VALUE" => WinFunc::FirstValue,
            "LAST_VALUE" => WinFunc::LastValue,
            "NTH_VALUE" => WinFunc::NthValue,
            _ => return None,
        })
    }

    /// Cuántos argumentos admite, como mínimo y como máximo.
    pub fn arity(self) -> (usize, usize) {
        match self {
            WinFunc::RowNumber
            | WinFunc::Rank
            | WinFunc::DenseRank
            | WinFunc::PercentRank
            | WinFunc::CumeDist => (0, 0),
            WinFunc::Ntile | WinFunc::FirstValue | WinFunc::LastValue => (1, 1),
            WinFunc::Lag | WinFunc::Lead => (1, 3),
            WinFunc::NthValue => (2, 2),
            // `COUNT(*)` no lleva ninguno.
            WinFunc::Agg(_) => (0, 1),
        }
    }
}

/// Límite de un marco.
#[derive(Debug, Clone, PartialEq)]
pub enum Bound {
    /// `UNBOUNDED PRECEDING`: la primera fila de la partición.
    UnboundedPreceding,
    /// `n PRECEDING`: un entero o un marcador.
    Preceding(Expr),
    /// `CURRENT ROW`.
    CurrentRow,
    /// `n FOLLOWING`.
    Following(Expr),
    /// `UNBOUNDED FOLLOWING`: la última fila de la partición.
    UnboundedFollowing,
}

/// Marco de una ventana: `ROWS|RANGE BETWEEN inicio AND fin`.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    /// `ROWS`: cuenta filas. Si no (`RANGE`), valores de la clave de orden.
    pub rows: bool,
    /// Inicio.
    pub start: Bound,
    /// Fin; sin `BETWEEN` es `CURRENT ROW`.
    pub end: Bound,
}

/// Ventana: `([base] [PARTITION BY ...] [ORDER BY ...] [marco])`.
#[derive(Debug, Clone, PartialEq)]
pub struct WindowSpec {
    /// Ventana con nombre de la que hereda la partición y el orden.
    pub base: Option<String>,
    /// `PARTITION BY`.
    pub partition_by: Vec<Expr>,
    /// `ORDER BY`.
    pub order_by: Vec<OrderItem>,
    /// Marco.
    pub frame: Option<Frame>,
}

/// Lo que va tras `OVER`.
#[derive(Debug, Clone, PartialEq)]
pub enum Over {
    /// `OVER nombre`: una ventana de la cláusula `WINDOW`, tal cual.
    Named(String),
    /// `OVER (...)`.
    Spec(Box<WindowSpec>),
}

/// `nombre AS (...)` de una cláusula `WINDOW`.
#[derive(Debug, Clone, PartialEq)]
pub struct NamedWindow {
    /// Nombre.
    pub name: String,
    /// Ventana.
    pub spec: WindowSpec,
}

/// Nodos de expresión que solo existen en las sentencias.
#[derive(Debug, Clone, PartialEq)]
pub enum Ext {
    /// Columna calificada: `t.c` o `s.t.c`.
    Column {
        /// Esquema.
        schema: Option<String>,
        /// Tabla o alias.
        table: String,
        /// Columna.
        column: String,
    },
    /// Marcador `?`, numerado desde 0 en orden de aparición.
    Param(u32),
    /// Variable de usuario `@x`.
    UserVar(String),
    /// Variable de sistema `@@x`.
    SysVar {
        /// Ámbito.
        scope: VarScope,
        /// Nombre, en minúsculas.
        name: String,
    },
    /// Agregado; `arg` es `None` en `COUNT(*)`.
    Agg {
        /// Función.
        func: AggFunc,
        /// `DISTINCT`.
        distinct: bool,
        /// Argumento.
        arg: Option<Box<Expr>>,
    },
    /// Función de ventana: `f(args) OVER ventana`.
    Window {
        /// Función.
        func: WinFunc,
        /// Argumentos; ninguno en `COUNT(*)`.
        args: Vec<Expr>,
        /// Ventana.
        over: Box<Over>,
    },
    /// Subconsulta escalar.
    Subquery(Box<Query>),
    /// `EXISTS (subconsulta)`.
    Exists(Box<Query>),
    /// `e [NOT] IN (subconsulta)`.
    InSubquery {
        /// Valor.
        e: Box<Expr>,
        /// Subconsulta.
        query: Box<Query>,
        /// `NOT IN`.
        negated: bool,
    },
}

/// `WITH [RECURSIVE] nombre [(columnas)] AS (consulta), ...`.
#[derive(Debug, Clone, PartialEq)]
pub struct With {
    /// `RECURSIVE`: una expresión puede nombrarse a sí misma.
    pub recursive: bool,
    /// Las expresiones, en orden: cada una ve las anteriores.
    pub ctes: Vec<Cte>,
}

/// Expresión de tabla común: una consulta con nombre.
#[derive(Debug, Clone, PartialEq)]
pub struct Cte {
    /// Nombre.
    pub name: String,
    /// Nombres de sus columnas; vacío si son los de la consulta.
    pub columns: Vec<String>,
    /// Consulta.
    pub query: Box<Query>,
}

/// Consulta: un `SELECT` o una unión, con su orden y su límite.
#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    /// `WITH`.
    pub with: Option<With>,
    /// Cuerpo.
    pub body: SetExpr,
    /// `ORDER BY`.
    pub order_by: Vec<OrderItem>,
    /// `LIMIT`.
    pub limit: Option<Limit>,
    /// `FOR UPDATE` o `FOR SHARE`.
    pub lock: Option<Lock>,
}

/// Cuerpo de una consulta.
#[derive(Debug, Clone, PartialEq)]
pub enum SetExpr {
    /// `SELECT`.
    Select(Box<Select>),
    /// Consulta entre paréntesis, con su propio orden y límite.
    Query(Box<Query>),
    /// `UNION`, `INTERSECT` o `EXCEPT`, con o sin `ALL`.
    Set {
        /// Operación.
        op: SetOp,
        /// Lado izquierdo.
        left: Box<SetExpr>,
        /// Lado derecho.
        right: Box<SetExpr>,
        /// `ALL`: sin quitar repetidas.
        all: bool,
    },
}

/// Operación entre dos consultas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOp {
    /// `UNION`: las filas de los dos lados.
    Union,
    /// `INTERSECT`: las que están en los dos. Liga más fuerte que las otras.
    Intersect,
    /// `EXCEPT`: las de la izquierda que no están a la derecha.
    Except,
}

impl SetOp {
    /// Palabra en SQL.
    pub fn name(self) -> &'static str {
        match self {
            SetOp::Union => "UNION",
            SetOp::Intersect => "INTERSECT",
            SetOp::Except => "EXCEPT",
        }
    }
}

/// Un `SELECT`.
#[derive(Debug, Clone, PartialEq)]
pub struct Select {
    /// `DISTINCT`.
    pub distinct: bool,
    /// Lista de selección.
    pub items: Vec<SelectItem>,
    /// `FROM`; vacío en `SELECT 1`.
    pub from: Vec<TableRef>,
    /// `WHERE`.
    pub filter: Option<Expr>,
    /// `GROUP BY`.
    pub group_by: Vec<Expr>,
    /// `HAVING`.
    pub having: Option<Expr>,
    /// `WINDOW`: ventanas con nombre.
    pub windows: Vec<NamedWindow>,
}

/// Elemento de la lista de selección.
#[derive(Debug, Clone, PartialEq)]
pub enum SelectItem {
    /// `*`.
    Star,
    /// `t.*`.
    TableStar(ObjectName),
    /// Expresión con su alias.
    Expr {
        /// Expresión.
        expr: Expr,
        /// `AS alias`.
        alias: Option<String>,
    },
}

/// Tipo de `JOIN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinKind {
    /// `[INNER] JOIN` y `CROSS JOIN` (en MySQL son lo mismo).
    Inner,
    /// `LEFT [OUTER] JOIN`.
    Left,
    /// `RIGHT [OUTER] JOIN`.
    Right,
}

/// Condición de un `JOIN`.
#[derive(Debug, Clone, PartialEq)]
pub enum JoinOn {
    /// Sin condición (producto).
    None,
    /// `ON expr`.
    On(Expr),
    /// `USING (columnas)`.
    Using(Vec<String>),
}

/// Tabla de un `FROM`.
#[derive(Debug, Clone, PartialEq)]
pub enum TableRef {
    /// Tabla con su alias.
    Table {
        /// Nombre.
        name: ObjectName,
        /// Alias.
        alias: Option<String>,
    },
    /// Subconsulta con su alias (obligatorio).
    Derived {
        /// Subconsulta.
        query: Box<Query>,
        /// Alias.
        alias: String,
    },
    /// `JOIN`.
    Join {
        /// Lado izquierdo.
        left: Box<TableRef>,
        /// Lado derecho.
        right: Box<TableRef>,
        /// Tipo.
        kind: JoinKind,
        /// Condición.
        on: JoinOn,
    },
}

/// Elemento de un `ORDER BY`.
#[derive(Debug, Clone, PartialEq)]
pub struct OrderItem {
    /// Expresión.
    pub expr: Expr,
    /// `DESC`.
    pub desc: bool,
}

/// `LIMIT [desplazamiento,] cuenta`: literales enteros o marcadores.
#[derive(Debug, Clone, PartialEq)]
pub struct Limit {
    /// Filas como mucho.
    pub count: Expr,
    /// Filas que se saltan.
    pub offset: Option<Expr>,
}

/// Qué hace una lectura bloqueante con una fila ya bloqueada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockWait {
    /// Espera.
    Wait,
    /// Falla (`NOWAIT`).
    NoWait,
    /// Se la salta (`SKIP LOCKED`).
    SkipLocked,
}

/// `FOR UPDATE` o `FOR SHARE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lock {
    /// `FOR UPDATE` (si no, `FOR SHARE`).
    pub exclusive: bool,
    /// Espera.
    pub wait: LockWait,
}

/// Tipo de una columna tal como se escribió.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataType {
    /// Tipo. En los de texto sin colación propia lleva la de la conexión, y la decide
    /// [`DataType::resolve`].
    pub ty: ColumnType,
    /// Colación escrita en la columna (`COLLATE` o `CHARACTER SET`).
    pub collation: Option<Collation>,
}

impl DataType {
    /// Tipo definitivo: los de texto sin colación propia toman `default`, la de la
    /// tabla.
    pub fn resolve(self, default: Collation) -> ColumnType {
        let c = self.collation.unwrap_or(default);
        match self.ty {
            ColumnType::Char { len, .. } => ColumnType::Char { len, collation: c },
            ColumnType::VarChar { len, .. } => ColumnType::VarChar { len, collation: c },
            ColumnType::Text { .. } => ColumnType::Text { collation: c },
            other => other,
        }
    }
}

/// Columna de una clave, con su sentido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPart {
    /// Columna.
    pub column: String,
    /// `DESC`.
    pub desc: bool,
}

/// Columna de un `CREATE TABLE` o un `ADD COLUMN`. Lo que se escribe en la propia
/// columna (`PRIMARY KEY`, `UNIQUE`, `CHECK`, `REFERENCES`) sale como restricción de la
/// tabla. A diferencia de MySQL, que analiza un `REFERENCES` de columna y lo ignora,
/// aquí crea la clave foránea.
#[derive(Debug, Clone, PartialEq)]
pub struct ColumnDef {
    /// Nombre.
    pub name: String,
    /// Tipo.
    pub ty: DataType,
    /// `NULL` o `NOT NULL`, si se dijo.
    pub nullable: Option<bool>,
    /// `DEFAULT`.
    pub default: Option<PlainExpr>,
    /// `AUTO_INCREMENT`.
    pub auto_increment: bool,
    /// `COMMENT`.
    pub comment: Option<String>,
}

/// Restricción o índice de una tabla.
#[derive(Debug, Clone, PartialEq)]
pub enum TableConstraint {
    /// `PRIMARY KEY (columnas)`.
    PrimaryKey(Vec<KeyPart>),
    /// `UNIQUE [KEY] [nombre] (columnas)` o `KEY [nombre] (columnas)`.
    Index {
        /// Nombre.
        name: Option<String>,
        /// Único.
        unique: bool,
        /// Columnas.
        columns: Vec<KeyPart>,
    },
    /// `[CONSTRAINT [nombre]] CHECK (expr) [[NOT] ENFORCED]`.
    Check {
        /// Nombre.
        name: Option<String>,
        /// Expresión.
        expr: PlainExpr,
        /// `ENFORCED`.
        enforced: bool,
    },
    /// `[CONSTRAINT [nombre]] FOREIGN KEY (columnas) REFERENCES madre (columnas) ...`.
    ForeignKey {
        /// Nombre.
        name: Option<String>,
        /// Columnas de la hija.
        columns: Vec<String>,
        /// Tabla madre.
        parent: ObjectName,
        /// Columnas de la madre.
        parent_columns: Vec<String>,
        /// `ON DELETE`.
        on_delete: FkAction,
        /// `ON UPDATE`.
        on_update: FkAction,
        /// `ENFORCED`.
        enforced: bool,
    },
}

/// Opción de tabla.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableOption {
    /// `ENGINE = nombre`.
    Engine(String),
    /// `[DEFAULT] COLLATE = colación` o `[DEFAULT] CHARSET = juego`.
    Collation(Collation),
    /// `AUTO_INCREMENT = n`.
    AutoIncrement(u64),
    /// `COMMENT = 'texto'`.
    Comment(String),
    /// Opción de almacenamiento de InnoDB sin efecto aquí (`ROW_FORMAT`,
    /// `STATS_PERSISTENT`...): nombre en mayúsculas y valor.
    Ignored(String, String),
}

/// `CREATE TABLE`.
#[derive(Debug, Clone, PartialEq)]
pub struct CreateTable {
    /// Nombre.
    pub name: ObjectName,
    /// `IF NOT EXISTS`.
    pub if_not_exists: bool,
    /// Columnas.
    pub columns: Vec<ColumnDef>,
    /// Restricciones e índices.
    pub constraints: Vec<TableConstraint>,
    /// Opciones.
    pub options: Vec<TableOption>,
}

/// Acción de un `ALTER TABLE`.
#[derive(Debug, Clone, PartialEq)]
pub enum AlterAction {
    /// `ADD [COLUMN] columna`.
    AddColumn(ColumnDef),
    /// `DROP [COLUMN] nombre`.
    DropColumn(String),
    /// `ADD restricción [NOT VALID]`: con `NOT VALID` (PostgreSQL) las filas que ya
    /// existen no se comprueban y la restricción queda no fiable.
    Add {
        /// Restricción o índice.
        constraint: TableConstraint,
        /// Comprobar las filas que ya existen.
        validate: bool,
    },
    /// `DROP INDEX nombre` o `DROP KEY nombre`.
    DropIndex(String),
    /// `DROP PRIMARY KEY`.
    DropPrimaryKey,
    /// `DROP FOREIGN KEY nombre`.
    DropForeignKey(String),
    /// `DROP CHECK nombre`.
    DropCheck(String),
    /// `DROP CONSTRAINT nombre`: un `CHECK` o una clave foránea.
    DropConstraint(String),
    /// `ALTER CHECK nombre [NOT] ENFORCED` o `ALTER CONSTRAINT nombre [NOT] ENFORCED`.
    Enforce {
        /// Nombre.
        name: String,
        /// Solo un `CHECK` (`ALTER CHECK`); si no, también una clave foránea.
        check_only: bool,
        /// `ENFORCED`.
        enforced: bool,
    },
    /// `VALIDATE CONSTRAINT nombre` (PostgreSQL): comprueba las filas y deja la
    /// restricción fiable.
    Validate(String),
    /// `RENAME [TO|AS] nombre`.
    Rename(ObjectName),
    /// `ENABLE KEYS` (`true`) o `DISABLE KEYS`: lo escribe `mysqldump` y, como en
    /// InnoDB, no hace nada.
    Keys(bool),
}

/// Valor de un `INSERT` o de una asignación.
#[derive(Debug, Clone, PartialEq)]
pub enum Assigned {
    /// `DEFAULT`.
    Default,
    /// Expresión.
    Expr(Expr),
}

/// `columna = valor`.
#[derive(Debug, Clone, PartialEq)]
pub struct Assignment {
    /// Columna.
    pub column: String,
    /// Valor.
    pub value: Assigned,
}

/// De dónde salen las filas de un `INSERT`.
#[derive(Debug, Clone, PartialEq)]
pub enum InsertSource {
    /// `VALUES (...), (...)`.
    Values(Vec<Vec<Assigned>>),
    /// `SELECT ...`.
    Query(Box<Query>),
}

/// `INSERT` o `REPLACE`.
#[derive(Debug, Clone, PartialEq)]
pub struct Insert {
    /// `REPLACE`: borra la fila que choca y pone la nueva.
    pub replace: bool,
    /// `IGNORE`.
    pub ignore: bool,
    /// Tabla.
    pub table: ObjectName,
    /// Columnas; `None` si no se dieron (todas, en orden).
    pub columns: Option<Vec<String>>,
    /// Filas. `INSERT ... SET a = 1` es una fila con sus columnas.
    pub source: InsertSource,
    /// `ON DUPLICATE KEY UPDATE`.
    pub on_duplicate: Vec<Assignment>,
}

/// `UPDATE` de una tabla.
#[derive(Debug, Clone, PartialEq)]
pub struct Update {
    /// Tabla.
    pub table: ObjectName,
    /// Alias.
    pub alias: Option<String>,
    /// `SET`.
    pub set: Vec<Assignment>,
    /// `WHERE`.
    pub filter: Option<Expr>,
    /// `ORDER BY`.
    pub order_by: Vec<OrderItem>,
    /// `LIMIT`.
    pub limit: Option<Expr>,
}

/// `DELETE` de una tabla.
#[derive(Debug, Clone, PartialEq)]
pub struct Delete {
    /// Tabla.
    pub table: ObjectName,
    /// Alias.
    pub alias: Option<String>,
    /// `WHERE`.
    pub filter: Option<Expr>,
    /// `ORDER BY`.
    pub order_by: Vec<OrderItem>,
    /// `LIMIT`.
    pub limit: Option<Expr>,
}

/// `[[esquema.]tabla.]columna = valor` de un `UPDATE` de varias tablas.
#[derive(Debug, Clone, PartialEq)]
pub struct JoinSet {
    /// Esquema.
    pub schema: Option<String>,
    /// Tabla o alias; sin él, la única tabla del `FROM` que tiene esa columna.
    pub table: Option<String>,
    /// Columna.
    pub column: String,
    /// Valor.
    pub value: Assigned,
}

/// `UPDATE` de varias tablas: `UPDATE a JOIN b ON ... SET a.x = b.y WHERE ...`. Se
/// escriben las tablas que tienen alguna columna en el `SET`.
#[derive(Debug, Clone, PartialEq)]
pub struct UpdateJoin {
    /// Tablas: nunca una sola tabla sin más (eso es un [`Update`]).
    pub from: Vec<TableRef>,
    /// `SET`.
    pub set: Vec<JoinSet>,
    /// `WHERE`.
    pub filter: Option<Expr>,
}

/// `DELETE` de varias tablas: `DELETE a, b FROM a JOIN b ON ... WHERE ...` (o
/// `DELETE FROM a, b USING ...`). Se borran filas de las tablas que se nombran.
#[derive(Debug, Clone, PartialEq)]
pub struct DeleteJoin {
    /// Tablas de las que se borra, por su alias si lo tienen.
    pub targets: Vec<ObjectName>,
    /// Tablas que se leen.
    pub from: Vec<TableRef>,
    /// `WHERE`.
    pub filter: Option<Expr>,
}

/// Nivel de aislamiento de `SET TRANSACTION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    /// `READ UNCOMMITTED`.
    ReadUncommitted,
    /// `READ COMMITTED`.
    ReadCommitted,
    /// `REPEATABLE READ`.
    RepeatableRead,
    /// `SERIALIZABLE`.
    Serializable,
}

/// Elemento de un `SET`.
#[derive(Debug, Clone, PartialEq)]
pub enum SetItem {
    /// Variable de sistema.
    SysVar {
        /// Ámbito.
        scope: VarScope,
        /// Nombre, en minúsculas.
        name: String,
        /// Valor (`DEFAULT` vuelve al valor de arranque).
        value: Assigned,
    },
    /// Variable de usuario.
    UserVar {
        /// Nombre.
        name: String,
        /// Valor.
        value: Expr,
    },
    /// `SET NAMES juego [COLLATE colación]`.
    Names(Collation),
    /// `SET [SESSION|GLOBAL] TRANSACTION ...`.
    Transaction {
        /// Ámbito; `Any` es solo la próxima transacción.
        scope: VarScope,
        /// `ISOLATION LEVEL`.
        isolation: Option<Isolation>,
        /// `READ ONLY` (`true`) o `READ WRITE`.
        read_only: Option<bool>,
    },
}

/// `SHOW`.
#[derive(Debug, Clone, PartialEq)]
pub enum Show {
    /// `SHOW DATABASES` o `SHOW SCHEMAS`.
    Databases {
        /// `LIKE 'patrón'`.
        like: Option<String>,
    },
    /// `SHOW TABLES [FROM esquema]`.
    Tables {
        /// Esquema.
        schema: Option<String>,
        /// `LIKE 'patrón'`.
        like: Option<String>,
    },
    /// `SHOW COLUMNS FROM tabla`, `DESCRIBE tabla`.
    Columns(ObjectName),
    /// `SHOW INDEX FROM tabla`.
    Index(ObjectName),
    /// `SHOW CREATE TABLE tabla`.
    CreateTable(ObjectName),
    /// `SHOW [GLOBAL|SESSION] VARIABLES`.
    Variables {
        /// Ámbito.
        scope: VarScope,
        /// `LIKE 'patrón'`.
        like: Option<String>,
    },
    /// `SHOW WARNINGS`.
    Warnings,
    /// `SHOW RECYCLEBIN`: tablas borradas que aún se pueden recuperar.
    RecycleBin,
    /// `SHOW GRANTS [FOR cuenta]`.
    Grants(Option<AccountName>),
    /// `SHOW [FULL] PROCESSLIST`: las conexiones que la sesión puede ver.
    Processlist {
        /// Con `FULL`, el texto de cada sentencia va entero.
        full: bool,
    },
}

/// Una contraseña en claro. No se enseña al depurar ni en el texto normalizado.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// Cuenta o rol: `'usuario'@'host'`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountName {
    /// Usuario.
    pub user: String,
    /// Host; `%` si no se dio.
    pub host: String,
}

/// Cuenta de un `CREATE USER` o un `ALTER USER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSpec {
    /// Cuenta.
    pub name: AccountName,
    /// `IDENTIFIED BY`.
    pub password: Option<Secret>,
}

/// Opciones de una cuenta.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserOptions {
    /// `ACCOUNT LOCK` (`true`) o `ACCOUNT UNLOCK`.
    pub lock: Option<bool>,
    /// `PASSWORD EXPIRE`.
    pub expire: bool,
    /// `FAILED_LOGIN_ATTEMPTS n`.
    pub max_failures: Option<u8>,
    /// `PASSWORD_LOCK_TIME n` (días) o `UNBOUNDED` (`Some(None)`).
    pub lock_days: Option<Option<u32>>,
}

/// Permiso de un `GRANT` o un `REVOKE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privilege {
    All,
    Select,
    Insert,
    Update,
    Delete,
    Create,
    Drop,
    Alter,
    Index,
    References,
    CreateUser,
    GrantOption,
    /// Ningún permiso.
    Usage,
}

/// Nivel de un `GRANT` o un `REVOKE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantLevel {
    /// `*.*`.
    Global,
    /// `*`: el esquema actual.
    CurrentSchema,
    /// `esquema.*`.
    Schema(String),
    /// `[esquema.]tabla`.
    Table(ObjectName),
}

/// Roles de un `SET ROLE` o un `SET DEFAULT ROLE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleSet {
    /// Los que la cuenta tiene por defecto.
    Default,
    None,
    /// Todos los concedidos.
    All,
    Roles(Vec<AccountName>),
}

/// Texto de un `PREPARE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepareFrom {
    /// Un literal.
    Text(String),
    /// Una variable de usuario.
    Var(String),
}

/// Formato de `EXPLAIN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExplainFormat {
    /// `FORMAT=TREE` (el que usa `EXPLAIN ANALYZE`).
    Tree,
    /// `FORMAT=JSON`.
    Json,
}

/// `EXPORT SCHEMA`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    /// Esquemas.
    pub schemas: Vec<String>,
    /// Destino: `'oracle:19c:enterprise'`.
    pub target: String,
    /// `OPTIONS (...)`: nombre en minúsculas y valor.
    pub options: Vec<(String, Option<String>)>,
    /// `DRY RUN`: solo los avisos.
    pub dry_run: bool,
    /// `TO DATASOURCE nombre`.
    pub datasource: Option<String>,
}

/// Sentencia.
#[derive(Debug, Clone, PartialEq)]
pub enum Statement {
    /// `CREATE DATABASE` o `CREATE SCHEMA`.
    CreateSchema {
        /// Nombre.
        name: String,
        /// `IF NOT EXISTS`.
        if_not_exists: bool,
        /// `[DEFAULT] COLLATE` o `[DEFAULT] CHARACTER SET`.
        collation: Option<Collation>,
    },
    /// `DROP DATABASE` o `DROP SCHEMA`.
    DropSchema {
        /// Nombre.
        name: String,
        /// `IF EXISTS`.
        if_exists: bool,
    },
    /// `USE esquema`.
    Use(String),
    /// `CREATE TABLE`.
    CreateTable(CreateTable),
    /// `DROP TABLE`.
    DropTable {
        /// Tablas.
        tables: Vec<ObjectName>,
        /// `IF EXISTS`.
        if_exists: bool,
        /// `PURGE` (Oracle): sin pasar por la papelera.
        purge: bool,
    },
    /// `ALTER TABLE`.
    AlterTable {
        /// Tabla.
        table: ObjectName,
        /// Acciones.
        actions: Vec<AlterAction>,
    },
    /// `CREATE [UNIQUE] INDEX nombre ON tabla (columnas)`.
    CreateIndex {
        /// Nombre.
        name: String,
        /// Único.
        unique: bool,
        /// Tabla.
        table: ObjectName,
        /// Columnas.
        columns: Vec<KeyPart>,
    },
    /// `DROP INDEX nombre ON tabla`.
    DropIndex {
        /// Nombre.
        name: String,
        /// Tabla.
        table: ObjectName,
    },
    /// `INSERT` o `REPLACE`.
    Insert(Insert),
    /// `UPDATE`.
    Update(Update),
    /// `DELETE`.
    Delete(Delete),
    /// `UPDATE` de varias tablas.
    UpdateJoin(UpdateJoin),
    /// `DELETE` de varias tablas.
    DeleteJoin(DeleteJoin),
    /// `SELECT`.
    Select(Query),
    /// `BEGIN` o `START TRANSACTION`.
    Begin {
        /// `READ ONLY`.
        read_only: bool,
    },
    /// `COMMIT`.
    Commit,
    /// `ROLLBACK`.
    Rollback,
    /// `SAVEPOINT nombre`.
    Savepoint(String),
    /// `ROLLBACK TO [SAVEPOINT] nombre`.
    RollbackTo(String),
    /// `RELEASE SAVEPOINT nombre`.
    Release(String),
    /// `SET`.
    Set(Vec<SetItem>),
    /// `SHOW`.
    Show(Show),
    /// `EXPLAIN [ANALYZE] [FORMAT=...] sentencia`.
    Explain {
        /// `ANALYZE`: la ejecuta y da las filas y el tiempo reales.
        analyze: bool,
        /// Formato.
        format: ExplainFormat,
        /// Sentencia.
        statement: Box<Statement>,
    },
    /// `FLASHBACK TABLE t TO BEFORE DROP [RENAME TO nombre]` (Oracle) o `UNDROP TABLE t`.
    Flashback {
        /// Tabla.
        table: ObjectName,
        /// Nombre nuevo.
        rename: Option<String>,
    },
    /// `PURGE TABLE t` (Oracle): la saca de la papelera.
    PurgeTable(ObjectName),
    /// `PURGE RECYCLEBIN`.
    PurgeRecycleBin,
    /// `KILL [CONNECTION | QUERY] id`.
    Kill {
        /// `QUERY`: solo la sentencia en curso; si no, la conexión entera.
        query: bool,
        /// Identificador de la conexión (`CONNECTION_ID()`).
        id: u64,
    },
    /// `EXPORT SCHEMA`.
    Export(Export),
    /// `CREATE USER` o `CREATE ROLE`.
    CreateUser {
        /// Es un rol.
        role: bool,
        /// `IF NOT EXISTS`.
        if_not_exists: bool,
        /// Cuentas.
        users: Vec<UserSpec>,
        /// Opciones, para todas.
        options: UserOptions,
    },
    /// `ALTER USER`.
    AlterUser {
        /// `IF EXISTS`.
        if_exists: bool,
        /// Cuentas, con su contraseña nueva si cambia.
        users: Vec<UserSpec>,
        /// Opciones, para todas.
        options: UserOptions,
    },
    /// `DROP USER` o `DROP ROLE`.
    DropUser {
        /// Se escribió `ROLE`.
        role: bool,
        /// `IF EXISTS`.
        if_exists: bool,
        /// Cuentas.
        users: Vec<AccountName>,
    },
    /// `SET PASSWORD [FOR cuenta] = 'contraseña'`.
    SetPassword {
        /// Cuenta; `None` es la propia.
        user: Option<AccountName>,
        /// Contraseña nueva.
        password: Secret,
    },
    /// `GRANT permisos ON nivel TO cuentas`.
    Grant {
        /// Permisos.
        privs: Vec<Privilege>,
        /// Nivel.
        level: GrantLevel,
        /// A quién.
        to: Vec<AccountName>,
    },
    /// `REVOKE permisos ON nivel FROM cuentas`.
    Revoke {
        /// Permisos.
        privs: Vec<Privilege>,
        /// Nivel.
        level: GrantLevel,
        /// A quién.
        from: Vec<AccountName>,
    },
    /// `GRANT roles TO cuentas`.
    GrantRole {
        /// Roles.
        roles: Vec<AccountName>,
        /// A quién.
        to: Vec<AccountName>,
    },
    /// `REVOKE roles FROM cuentas`.
    RevokeRole {
        /// Roles.
        roles: Vec<AccountName>,
        /// A quién.
        from: Vec<AccountName>,
    },
    /// `SET ROLE`.
    SetRole(RoleSet),
    /// `SET DEFAULT ROLE ... TO cuentas`.
    SetDefaultRole {
        /// Roles.
        roles: RoleSet,
        /// De quién.
        to: Vec<AccountName>,
    },
    /// `PREPARE nombre FROM 'texto' | @variable`.
    Prepare {
        /// Nombre de la sentencia preparada.
        name: String,
        /// De dónde sale su texto.
        from: PrepareFrom,
    },
    /// `EXECUTE nombre [USING @a, ...]`.
    Execute {
        /// Nombre.
        name: String,
        /// Variables de usuario con los valores de los marcadores.
        using: Vec<String>,
    },
    /// `DEALLOCATE PREPARE nombre` o `DROP PREPARE nombre`.
    Deallocate(String),
    /// `ANALYZE TABLE t, ...`: calcula las estadísticas del optimizador.
    Analyze(Vec<ObjectName>),
    /// `LOCK TABLES t READ|WRITE, ...`; el `bool` es `WRITE`.
    LockTables(Vec<(ObjectName, bool)>),
    /// `UNLOCK TABLES`.
    UnlockTables,
}

impl Statement {
    /// `true` si el texto de la sentencia puede llevar una contraseña: no se enseña a
    /// otras conexiones. Un `PREPARE` cuenta, porque su texto es otra sentencia.
    pub fn carries_secret(&self) -> bool {
        match self {
            Statement::CreateUser { users, .. } | Statement::AlterUser { users, .. } => {
                users.iter().any(|u| u.password.is_some())
            }
            Statement::SetPassword { .. } | Statement::Prepare { .. } => true,
            _ => false,
        }
    }
}
