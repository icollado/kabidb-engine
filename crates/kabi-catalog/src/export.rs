//! Exportación del DDL de las tablas a otros motores, según versión, edición y opciones
//! con licencia aparte (paquetes).
//!
//! El destino se describe con [`Target`], que se puede leer de un texto como
//! `mysql:8.4`, `mariadb:10.6`, `oracle:19c:enterprise+advanced-security`,
//! `sqlserver:2019:standard`, `db2:11.5` o `postgresql:16`. La exportación nunca
//! pierde semántica en silencio: lo que el destino no puede expresar igual sale en
//! [`Export::warnings`]. Lo que se respeta en cada motor:
//!
//! - **Rango de los enteros**: sin `UNSIGNED` fuera de MySQL y MariaDB, se usa el tipo
//!   siguiente con un `CHECK` del rango (el `TINYINT` de SQL Server es sin signo).
//! - **Orden binario del texto**: `utf8mb4_0900_bin` en MySQL 8, `utf8mb4_nopad_bin`
//!   en MariaDB, `BIN2` (y `_UTF8` desde 2019) en SQL Server, `COLLATE "C"` en
//!   PostgreSQL; en Oracle y Db2 depende de la base de datos (aviso).
//! - **Varios `NULL` en índices únicos** (MySQL): índice filtrado en SQL Server; en
//!   Oracle y Db2 una clave compuesta con `NULL` parciales choca (aviso).
//! - **Cifrado** (KabiDB cifra todo): `ENCRYPTION='Y'` en MySQL, `ENCRYPTED=YES` en
//!   MariaDB; en SQL Server TDE pide Enterprise antes de 2019; en Oracle, Enterprise con
//!   Advanced Security; en Db2 es de la base de datos; PostgreSQL no lo tiene.
//! - **Índices descendentes**: MySQL 5.7 y MariaDB anterior a 10.8 los ignoran (aviso).

use crate::def::{Index, TableDef};
use kabi_types::{Collation, ColumnType, Value};
use std::collections::BTreeSet;
use std::fmt;

/// Motor de destino.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Engine {
    /// MySQL.
    MySql,
    /// MariaDB.
    MariaDb,
    /// Oracle Database.
    Oracle,
    /// Microsoft SQL Server.
    SqlServer,
    /// IBM Db2 para Linux, UNIX y Windows (antes Db2 UDB).
    Db2,
    /// PostgreSQL.
    PostgreSql,
}

/// Edición del motor. Las que no aplican a un motor se tratan como la comunitaria.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Edition {
    /// Comunitaria o gratuita (MySQL Community, Oracle Free, PostgreSQL...).
    Community,
    /// SQL Server Express.
    Express,
    /// SQL Server Web.
    Web,
    /// Standard (SQL Server Standard, Oracle Standard Edition 2, Db2 Standard).
    Standard,
    /// Enterprise.
    Enterprise,
    /// SQL Server Developer: las funciones de Enterprise sin licencia de producción.
    Developer,
}

/// Opción con licencia aparte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Pack {
    /// Oracle Advanced Security (TDE).
    AdvancedSecurity,
    /// Oracle Partitioning.
    Partitioning,
    /// Oracle Advanced Compression.
    AdvancedCompression,
}

/// Motor, versión, edición y paquetes de destino.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Motor.
    pub engine: Engine,
    /// Versión `(mayor, menor)`. SQL Server por año (2019) y Oracle por número (19).
    pub version: (u16, u16),
    /// Edición.
    pub edition: Edition,
    /// Paquetes con licencia.
    pub packs: BTreeSet<Pack>,
}

/// Opciones de la exportación.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportOptions {
    /// Exigir cifrado de las tablas (KabiDB cifra por defecto).
    pub encryption: bool,
    /// Emitir `IF NOT EXISTS` donde el destino lo admite.
    pub if_not_exists: bool,
    /// Prefijar las tablas con su esquema.
    pub qualify: bool,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            encryption: true,
            if_not_exists: false,
            qualify: true,
        }
    }
}

/// DDL exportado: sentencias (sin `;`) y avisos de lo que no se traduce igual.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Export {
    /// Sentencias en orden de ejecución.
    pub statements: Vec<String>,
    /// Diferencias de semántica, nombres cambiados y requisitos del destino.
    pub warnings: Vec<String>,
}

impl Export {
    /// Script con las sentencias terminadas en `;` y los avisos como comentarios.
    pub fn script(&self) -> String {
        let mut out = String::new();
        for w in &self.warnings {
            out.push_str("-- AVISO: ");
            out.push_str(w);
            out.push('\n');
        }
        for s in &self.statements {
            out.push_str(s);
            out.push_str(";\n");
        }
        out
    }
}

/// Destino que no se entiende.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadTarget(pub String);

impl fmt::Display for BadTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "destino no válido: {}", self.0)
    }
}

impl std::error::Error for BadTarget {}

impl Target {
    /// Destino con la edición comunitaria y sin paquetes.
    pub fn new(engine: Engine, major: u16, minor: u16) -> Self {
        Self {
            engine,
            version: (major, minor),
            edition: Edition::Community,
            packs: BTreeSet::new(),
        }
    }

    /// Lee `motor[:versión[:edición[+paquete...]]]`, por ejemplo
    /// `oracle:19c:enterprise+advanced-security` o `sqlserver:2022:standard`. Sin
    /// versión se toma la actual de soporte largo.
    pub fn parse(s: &str) -> Result<Self, BadTarget> {
        let bad = || BadTarget(s.to_string());
        let mut parts = s.split(':');
        let engine = match parts.next().unwrap_or("").to_ascii_lowercase().as_str() {
            "mysql" => Engine::MySql,
            "mariadb" => Engine::MariaDb,
            "oracle" => Engine::Oracle,
            "sqlserver" | "mssql" => Engine::SqlServer,
            "db2" | "udb" => Engine::Db2,
            "postgresql" | "postgres" | "pg" => Engine::PostgreSql,
            _ => return Err(bad()),
        };
        let version = match parts.next() {
            None => match engine {
                Engine::MySql => (8, 4),
                Engine::MariaDb => (11, 4),
                Engine::Oracle => (23, 0),
                Engine::SqlServer => (2022, 0),
                Engine::Db2 => (12, 1),
                Engine::PostgreSql => (17, 0),
            },
            Some(v) => {
                let v = v.to_ascii_lowercase();
                let digits = v.trim_end_matches(|c: char| c.is_ascii_alphabetic());
                let mut nums = digits.split('.');
                let major: u16 = nums.next().and_then(|n| n.parse().ok()).ok_or_else(bad)?;
                let minor: u16 = match nums.next() {
                    Some(n) => n.parse().map_err(|_| bad())?,
                    None => 0,
                };
                (major, minor)
            }
        };
        let mut t = Target::new(engine, version.0, version.1);
        if let Some(e) = parts.next() {
            let mut items = e.split('+');
            t.edition = match items.next().unwrap_or("").to_ascii_lowercase().as_str() {
                "community" | "free" | "xe" | "" => Edition::Community,
                "express" => Edition::Express,
                "web" => Edition::Web,
                "standard" | "se" | "se2" => Edition::Standard,
                "enterprise" | "ee" => Edition::Enterprise,
                "developer" => Edition::Developer,
                _ => return Err(bad()),
            };
            for p in items {
                t.packs.insert(match p.to_ascii_lowercase().as_str() {
                    "advanced-security" | "ads" | "tde" => Pack::AdvancedSecurity,
                    "partitioning" => Pack::Partitioning,
                    "advanced-compression" | "compression" => Pack::AdvancedCompression,
                    _ => return Err(bad()),
                });
            }
        }
        if parts.next().is_some() {
            return Err(bad());
        }
        Ok(t)
    }

    fn at_least(&self, major: u16, minor: u16) -> bool {
        self.version >= (major, minor)
    }

    fn enterprise(&self) -> bool {
        matches!(self.edition, Edition::Enterprise | Edition::Developer)
    }

    /// Bytes máximos de un identificador.
    fn max_identifier(&self) -> usize {
        match self.engine {
            Engine::MySql | Engine::MariaDb => 64,
            Engine::Oracle if !self.at_least(12, 2) => 30,
            Engine::PostgreSql => 63,
            Engine::Oracle | Engine::SqlServer | Engine::Db2 => 128,
        }
    }

    fn quote(&self, id: &str) -> String {
        match self.engine {
            Engine::MySql | Engine::MariaDb => format!("`{}`", id.replace('`', "``")),
            Engine::SqlServer => format!("[{}]", id.replace(']', "]]")),
            _ => format!("\"{}\"", id.replace('"', "\"\"")),
        }
    }

    /// Los nombres de índice son únicos por esquema, no por tabla.
    fn schema_scoped_indexes(&self) -> bool {
        matches!(
            self.engine,
            Engine::Oracle | Engine::Db2 | Engine::PostgreSql
        )
    }
}

/// Tipo traducido: texto, `CHECK` que conserva el rango y si admite ir en una clave.
struct Mapped {
    sql: String,
    check: Option<String>,
    indexable: bool,
}

fn int_bounds(ty: ColumnType) -> Option<(i128, i128)> {
    use ColumnType::*;
    let (bits, unsigned) = match ty {
        TinyInt { unsigned } => (8, unsigned),
        SmallInt { unsigned } => (16, unsigned),
        MediumInt { unsigned } => (24, unsigned),
        Int { unsigned } => (32, unsigned),
        BigInt { unsigned } => (64, unsigned),
        _ => return None,
    };
    Some(if unsigned {
        (0, (1i128 << bits) - 1)
    } else {
        (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1)
    })
}

struct Ctx<'a> {
    t: &'a Target,
    warnings: Vec<String>,
}

impl Ctx<'_> {
    fn warn(&mut self, w: String) {
        if !self.warnings.contains(&w) {
            self.warnings.push(w);
        }
    }

    /// Tipo entero del destino que cubre `[lo, hi]`, con `CHECK` si no lo ajusta.
    fn int_type(&self, col: &str, lo: i128, hi: i128) -> Mapped {
        let candidates: &[(&str, i128, i128)] = match self.t.engine {
            Engine::SqlServer => &[
                ("TINYINT", 0, 255),
                ("SMALLINT", i16::MIN as i128, i16::MAX as i128),
                ("INT", i32::MIN as i128, i32::MAX as i128),
                ("BIGINT", i64::MIN as i128, i64::MAX as i128),
            ],
            Engine::Db2 => &[
                ("SMALLINT", i16::MIN as i128, i16::MAX as i128),
                ("INTEGER", i32::MIN as i128, i32::MAX as i128),
                ("BIGINT", i64::MIN as i128, i64::MAX as i128),
            ],
            Engine::PostgreSql => &[
                ("smallint", i16::MIN as i128, i16::MAX as i128),
                ("integer", i32::MIN as i128, i32::MAX as i128),
                ("bigint", i64::MIN as i128, i64::MAX as i128),
            ],
            // Oracle: NUMBER con los dígitos justos y siempre con CHECK.
            _ => &[],
        };
        let q = self.t.quote(col);
        let check = |lo: i128, hi: i128| Some(format!("{q} BETWEEN {lo} AND {hi}"));
        if self.t.engine == Engine::Oracle {
            let digits = hi.max(-lo).to_string().len();
            return Mapped {
                sql: format!("NUMBER({digits})"),
                check: check(lo, hi),
                indexable: true,
            };
        }
        for &(name, tlo, thi) in candidates {
            if tlo <= lo && hi <= thi {
                let exact = tlo == lo && thi == hi;
                return Mapped {
                    sql: name.to_string(),
                    check: if exact { None } else { check(lo, hi) },
                    indexable: true,
                };
            }
        }
        let decimal = if self.t.engine == Engine::PostgreSql {
            "numeric(20)"
        } else {
            "DECIMAL(20,0)"
        };
        Mapped {
            sql: decimal.to_string(),
            check: check(lo, hi),
            indexable: true,
        }
    }

    fn text_type(&mut self, col: &str, ty: ColumnType) -> Mapped {
        use ColumnType::*;
        let t = self.t;
        let (len, fixed) = match ty {
            Char { len, .. } => (Some(len), true),
            VarChar { len, .. } => (Some(len), false),
            _ => (None, false),
        };
        let collation = match ty {
            Char { collation, .. } | VarChar { collation, .. } | Text { collation } => collation,
            _ => Collation::Utf8mb4Bin,
        };
        let binary_collation = collation == Collation::Binary;
        match t.engine {
            Engine::MySql | Engine::MariaDb => {
                let coll = if t.engine == Engine::MariaDb {
                    "utf8mb4_nopad_bin"
                } else if t.at_least(8, 0) {
                    "utf8mb4_0900_bin"
                } else {
                    self.warn(format!(
                        "MySQL {}.{} no tiene utf8mb4_0900_bin: se usa utf8mb4_bin, que ignora \
                         los espacios finales al comparar",
                        t.version.0, t.version.1
                    ));
                    "utf8mb4_bin"
                };
                let base = match (len, fixed) {
                    (Some(n), true) => format!("CHAR({n})"),
                    (Some(n), false) => format!("VARCHAR({n})"),
                    (None, _) => "TEXT".to_string(),
                };
                let sql = if binary_collation {
                    format!("{base} CHARACTER SET binary")
                } else {
                    format!("{base} CHARACTER SET utf8mb4 COLLATE {coll}")
                };
                Mapped {
                    sql,
                    check: None,
                    indexable: len.is_some(),
                }
            }
            Engine::Oracle => {
                self.warn(
                    "Oracle trata la cadena vacía como NULL: una columna de texto NOT NULL \
                     rechazará ''"
                        .into(),
                );
                self.warn(
                    "Oracle: el orden binario del texto exige una base AL32UTF8 con \
                     NLS_SORT=BINARY y NLS_COMP=BINARY"
                        .into(),
                );
                match len {
                    Some(n) if n as usize * 4 > 4000 && !t.at_least(12, 1) => {
                        self.warn(format!(
                            "Oracle {}: '{col}' no cabe en VARCHAR2 (4000 bytes): se usa CLOB",
                            t.version.0
                        ));
                        Mapped {
                            sql: "CLOB".into(),
                            check: None,
                            indexable: false,
                        }
                    }
                    Some(n) => {
                        if n as usize * 4 > 4000 {
                            self.warn(format!(
                                "Oracle: '{col}' puede pasar de 4000 bytes: requiere \
                                 MAX_STRING_SIZE=EXTENDED"
                            ));
                        }
                        let name = if fixed { "CHAR" } else { "VARCHAR2" };
                        Mapped {
                            sql: format!("{name}({n} CHAR)"),
                            check: None,
                            indexable: true,
                        }
                    }
                    None => Mapped {
                        sql: "CLOB".into(),
                        check: None,
                        indexable: false,
                    },
                }
            }
            Engine::SqlServer => {
                if t.at_least(2019, 0) {
                    let coll = "Latin1_General_100_BIN2_UTF8";
                    let sql = match len {
                        Some(n) if n as usize * 4 <= 8000 => {
                            let name = if fixed { "CHAR" } else { "VARCHAR" };
                            format!("{name}({}) COLLATE {coll}", n as usize * 4)
                        }
                        _ => format!("VARCHAR(MAX) COLLATE {coll}"),
                    };
                    let indexable = len.is_some_and(|n| n as usize * 4 <= 8000);
                    if fixed {
                        self.warn(format!(
                            "SQL Server: CHAR cuenta bytes; '{col}' se declara con 4 bytes por \
                             carácter y se rellena con espacios"
                        ));
                    }
                    Mapped {
                        sql,
                        check: None,
                        indexable,
                    }
                } else {
                    self.warn(
                        "SQL Server anterior a 2019 no tiene UTF-8: NVARCHAR (UTF-16) ordena \
                         distinto los caracteres fuera del plano básico"
                            .into(),
                    );
                    let coll = "Latin1_General_100_BIN2";
                    let sql = match len {
                        Some(n) if n <= 4000 => {
                            let name = if fixed { "NCHAR" } else { "NVARCHAR" };
                            format!("{name}({n}) COLLATE {coll}")
                        }
                        _ => format!("NVARCHAR(MAX) COLLATE {coll}"),
                    };
                    Mapped {
                        sql,
                        check: None,
                        indexable: len.is_some_and(|n| n <= 4000),
                    }
                }
            }
            Engine::Db2 => {
                self.warn(
                    "Db2: el orden binario del texto exige una base Unicode creada con \
                     COLLATE USING IDENTITY"
                        .into(),
                );
                match len {
                    Some(n) => {
                        let name = if fixed { "CHAR" } else { "VARCHAR" };
                        Mapped {
                            sql: format!("{name}({n} CODEUNITS32)"),
                            check: None,
                            indexable: true,
                        }
                    }
                    None => Mapped {
                        sql: "CLOB(64K)".into(),
                        check: None,
                        indexable: false,
                    },
                }
            }
            Engine::PostgreSql => {
                let base = match (len, fixed) {
                    (Some(n), true) => format!("char({n})"),
                    (Some(n), false) => format!("varchar({n})"),
                    (None, _) => "text".to_string(),
                };
                Mapped {
                    sql: format!("{base} COLLATE \"C\""),
                    check: None,
                    indexable: true,
                }
            }
        }
    }

    fn binary_type(&mut self, col: &str, ty: ColumnType) -> Mapped {
        use ColumnType::*;
        let t = self.t;
        let (len, fixed) = match ty {
            Binary { len } => (Some(len), true),
            VarBinary { len } => (Some(len), false),
            _ => (None, false),
        };
        let q = t.quote(col);
        let m = |sql: String, check: Option<String>, indexable: bool| Mapped {
            sql,
            check,
            indexable,
        };
        match t.engine {
            Engine::MySql | Engine::MariaDb => match (len, fixed) {
                (Some(n), true) => m(format!("BINARY({n})"), None, true),
                (Some(n), false) => m(format!("VARBINARY({n})"), None, true),
                (None, _) => m("BLOB".into(), None, false),
            },
            Engine::Oracle => match len {
                Some(n) if n <= 2000 => {
                    let check = fixed.then(|| format!("LENGTH({q}) = {n}"));
                    m(format!("RAW({n})"), check, true)
                }
                _ => m("BLOB".into(), None, false),
            },
            Engine::SqlServer => match (len, fixed) {
                (Some(n), true) if n <= 8000 => m(format!("BINARY({n})"), None, true),
                (Some(n), false) if n <= 8000 => m(format!("VARBINARY({n})"), None, true),
                _ => m("VARBINARY(MAX)".into(), None, false),
            },
            Engine::Db2 => match (len, fixed) {
                (Some(n), true) if n <= 255 => m(format!("BINARY({n})"), None, true),
                (Some(n), _) => m(format!("VARBINARY({n})"), None, true),
                (None, _) => m("BLOB(64K)".into(), None, false),
            },
            Engine::PostgreSql => {
                let check = len.map(|n| {
                    if fixed {
                        format!("octet_length({q}) = {n}")
                    } else {
                        format!("octet_length({q}) <= {n}")
                    }
                });
                m("bytea".into(), check, true)
            }
        }
    }

    fn map(&mut self, col: &str, ty: ColumnType) -> Mapped {
        use ColumnType::*;
        let t = self.t;
        if let Some((lo, hi)) = int_bounds(ty) {
            if matches!(t.engine, Engine::MySql | Engine::MariaDb) {
                let name = match ty {
                    TinyInt { .. } => "TINYINT",
                    SmallInt { .. } => "SMALLINT",
                    MediumInt { .. } => "MEDIUMINT",
                    Int { .. } => "INT",
                    _ => "BIGINT",
                };
                let unsigned = if ty.is_unsigned() { " UNSIGNED" } else { "" };
                return Mapped {
                    sql: format!("{name}{unsigned}"),
                    check: None,
                    indexable: true,
                };
            }
            return self.int_type(col, lo, hi);
        }
        let simple = |s: &str| Mapped {
            sql: s.to_string(),
            check: None,
            indexable: true,
        };
        match ty {
            Float => simple(match t.engine {
                Engine::MySql | Engine::MariaDb => "FLOAT",
                Engine::Oracle => "BINARY_FLOAT",
                Engine::SqlServer | Engine::Db2 => "REAL",
                Engine::PostgreSql => "real",
            }),
            Double => simple(match t.engine {
                Engine::MySql | Engine::MariaDb | Engine::Db2 => "DOUBLE",
                Engine::Oracle => "BINARY_DOUBLE",
                Engine::SqlServer => "FLOAT(53)",
                Engine::PostgreSql => "double precision",
            }),
            Char { .. } | VarChar { .. } | Text { .. } => self.text_type(col, ty),
            Binary { .. } | VarBinary { .. } | Blob => self.binary_type(col, ty),
            _ => unreachable!("enteros tratados arriba"),
        }
    }

    fn literal(&self, ty: ColumnType, v: &Value) -> String {
        let t = self.t;
        match v {
            Value::Null => "NULL".into(),
            Value::Int(n) => n.to_string(),
            Value::UInt(n) => n.to_string(),
            Value::Double(x) => format!("{x:?}"),
            Value::Bytes(b) if is_text(ty) => {
                let s = String::from_utf8_lossy(b).replace('\'', "''");
                let s = if matches!(t.engine, Engine::MySql | Engine::MariaDb) {
                    s.replace('\\', "\\\\")
                } else {
                    s
                };
                let prefix = if t.engine == Engine::SqlServer && !t.at_least(2019, 0) {
                    "N"
                } else {
                    ""
                };
                format!("{prefix}'{s}'")
            }
            Value::Bytes(b) => {
                let hex: String = b.iter().map(|x| format!("{x:02X}")).collect();
                match t.engine {
                    Engine::MySql | Engine::MariaDb => format!("X'{hex}'"),
                    Engine::Oracle => format!("HEXTORAW('{hex}')"),
                    Engine::SqlServer => format!("0x{hex}"),
                    Engine::Db2 => format!("BX'{hex}'"),
                    Engine::PostgreSql => format!("'\\x{hex}'::bytea"),
                }
            }
        }
    }
}

fn is_text(ty: ColumnType) -> bool {
    matches!(
        ty,
        ColumnType::Char { .. } | ColumnType::VarChar { .. } | ColumnType::Text { .. }
    )
}

/// DDL de una tabla y sus índices para `target`.
pub fn export_table(def: &TableDef, target: &Target, opts: &ExportOptions) -> Export {
    let mut cx = Ctx {
        t: target,
        warnings: Vec::new(),
    };
    let t = target;
    let max_id = t.max_identifier();
    let mut names: Vec<&str> = vec![&def.name];
    names.extend(def.visible().map(|(_, c)| c.name.as_str()));
    for n in names {
        if n.len() > max_id {
            cx.warn(format!(
                "el nombre '{n}' pasa de {max_id} bytes, el máximo del destino"
            ));
        }
    }
    let table = if opts.qualify {
        format!("{}.{}", t.quote(&def.schema), t.quote(&def.name))
    } else {
        t.quote(&def.name)
    };
    let mut lines = Vec::new();
    let mut indexable = vec![true; def.columns.len()];
    for (pos, c) in def.visible() {
        let m = cx.map(&c.name, c.ty);
        indexable[pos] = m.indexable;
        let mut line = format!("  {} {}", t.quote(&c.name), m.sql);
        let default = c.default.as_ref().filter(|v| **v != Value::Null);
        let lob = matches!(c.ty, ColumnType::Text { .. } | ColumnType::Blob);
        let default = match default {
            Some(v) if lob && t.engine == Engine::MySql => {
                if t.at_least(8, 0) {
                    if t.version == (8, 0) {
                        cx.warn(format!(
                            "MySQL 8.0: el DEFAULT de '{}' (TEXT/BLOB) es una expresión y                              exige la 8.0.13 o posterior",
                            c.name
                        ));
                    }
                    Some(format!("({})", cx.literal(c.ty, v)))
                } else {
                    cx.warn(format!(
                        "MySQL {}.{} no admite DEFAULT en '{}' (TEXT/BLOB): se omite",
                        t.version.0, t.version.1, c.name
                    ));
                    None
                }
            }
            Some(v) => Some(cx.literal(c.ty, v)),
            None => None,
        };
        // Oracle exige DEFAULT antes de NOT NULL; los demás lo aceptan en ese orden.
        if let Some(d) = &default {
            line.push_str(&format!(" DEFAULT {d}"));
        }
        if !c.nullable {
            line.push_str(" NOT NULL");
        } else if t.engine == Engine::SqlServer {
            line.push_str(" NULL");
        }
        if let Some(chk) = m.check {
            line.push_str(&format!(" CHECK ({chk})"));
        }
        lines.push(line);
    }
    let col_list = |cx: &mut Ctx, idx: &Index, allow_desc: bool, what: &str| -> String {
        idx.columns
            .iter()
            .map(|&(p, desc)| {
                let c = &def.columns[p as usize];
                if !indexable[p as usize] {
                    cx.warn(format!(
                        "'{}' no se puede indexar en el destino con su tipo ({what} '{}')",
                        c.name, idx.name
                    ));
                }
                let mut s = t.quote(&c.name);
                if matches!(t.engine, Engine::MySql | Engine::MariaDb)
                    && matches!(c.ty, ColumnType::Text { .. } | ColumnType::Blob)
                {
                    cx.warn(format!(
                        "MySQL indexa '{}' (TEXT/BLOB) solo por un prefijo de 255: la \
                         unicidad se comprueba sobre él",
                        c.name
                    ));
                    s.push_str("(255)");
                }
                if desc {
                    if allow_desc {
                        s.push_str(" DESC");
                    } else {
                        cx.warn(format!(
                            "{what} '{}': el destino no admite DESC ahí; '{}' queda ascendente",
                            idx.name, c.name
                        ));
                    }
                }
                s
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let desc_honored = match t.engine {
        Engine::MySql => t.at_least(8, 0),
        Engine::MariaDb => t.at_least(10, 8),
        _ => true,
    };
    let any_desc = std::iter::once(&def.primary)
        .chain(&def.secondary)
        .any(|i| i.columns.iter().any(|&(_, d)| d));
    if any_desc && !desc_honored {
        cx.warn(format!(
            "{:?} {}.{} acepta DESC en los índices pero lo ignora",
            t.engine, t.version.0, t.version.1
        ));
    }
    let pk_desc = matches!(
        t.engine,
        Engine::MySql | Engine::MariaDb | Engine::SqlServer
    );
    if !def.hidden_key() {
        let cols = col_list(&mut cx, &def.primary, pk_desc, "clave primaria");
        let clustered = if t.engine == Engine::SqlServer {
            " CLUSTERED"
        } else {
            ""
        };
        lines.push(format!("  PRIMARY KEY{clustered} ({cols})"));
    }
    let inline_indexes = matches!(t.engine, Engine::MySql | Engine::MariaDb);
    let mut after = Vec::new();
    for idx in &def.secondary {
        let cols = col_list(&mut cx, idx, true, "índice");
        let nullable_cols: Vec<&str> = idx
            .columns
            .iter()
            .map(|&(p, _)| &def.columns[p as usize])
            .filter(|c| c.nullable)
            .map(|c| c.name.as_str())
            .collect();
        let unique = if idx.unique { "UNIQUE " } else { "" };
        if inline_indexes {
            let kind = if idx.unique { "UNIQUE KEY" } else { "KEY" };
            lines.push(format!("  {kind} {} ({cols})", t.quote(&idx.name)));
            continue;
        }
        let name = if t.schema_scoped_indexes() {
            let n = format!("{}_{}", def.name, idx.name);
            cx.warn(format!(
                "los nombres de índice son únicos por esquema en el destino: '{}' pasa a \
                 llamarse '{n}'",
                idx.name
            ));
            n
        } else {
            idx.name.clone()
        };
        let mut stmt = format!(
            "CREATE {unique}INDEX {} ON {table} ({cols})",
            t.quote(&name)
        );
        if idx.unique && !nullable_cols.is_empty() {
            match t.engine {
                Engine::SqlServer => {
                    let filter = nullable_cols
                        .iter()
                        .map(|c| format!("{} IS NOT NULL", t.quote(c)))
                        .collect::<Vec<_>>()
                        .join(" AND ");
                    stmt.push_str(&format!(" WHERE {filter}"));
                }
                Engine::Oracle | Engine::Db2 if idx.columns.len() > 1 => cx.warn(format!(
                    "índice único '{}': en {:?} dos claves con los mismos valores no nulos y \
                     algún NULL chocan; en MySQL no",
                    idx.name, t.engine
                )),
                Engine::Db2 => {
                    if t.at_least(10, 5) {
                        stmt.push_str(" EXCLUDE NULL KEYS");
                    } else {
                        cx.warn(format!(
                            "índice único '{}': Db2 {}.{} admite un solo NULL",
                            idx.name, t.version.0, t.version.1
                        ));
                    }
                }
                _ => {}
            }
        }
        if t.engine == Engine::SqlServer && t.enterprise() {
            stmt.push_str(" WITH (ONLINE = ON)");
        }
        if t.engine == Engine::Oracle && t.enterprise() {
            stmt.push_str(" ONLINE");
        }
        after.push(stmt);
    }
    let if_not_exists = opts.if_not_exists
        && match t.engine {
            Engine::MySql | Engine::MariaDb => true,
            Engine::PostgreSql => t.at_least(9, 1),
            Engine::Oracle => t.at_least(23, 0),
            Engine::SqlServer | Engine::Db2 => false,
        };
    if opts.if_not_exists && !if_not_exists {
        cx.warn(format!(
            "{:?} {} no admite IF NOT EXISTS en CREATE TABLE",
            t.engine, t.version.0
        ));
    }
    let mut create = format!(
        "CREATE TABLE {}{table} (\n{}\n)",
        if if_not_exists { "IF NOT EXISTS " } else { "" },
        lines.join(",\n")
    );
    match t.engine {
        Engine::MySql => {
            create.push_str(" ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
            if opts.encryption {
                if t.at_least(5, 7) {
                    create.push_str(" ENCRYPTION='Y'");
                    cx.warn("MySQL: ENCRYPTION='Y' exige un keyring configurado".into());
                } else {
                    cx.warn(format!(
                        "MySQL {}.{} no cifra tablas",
                        t.version.0, t.version.1
                    ));
                }
            }
        }
        Engine::MariaDb => {
            create.push_str(" ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
            if opts.encryption {
                create.push_str(" ENCRYPTED=YES");
                cx.warn("MariaDB: ENCRYPTED=YES exige un plugin de gestión de claves".into());
            }
        }
        Engine::Oracle => {
            if !def.hidden_key() {
                // Tabla organizada por índice: el equivalente a la tabla en clúster.
                create.push_str(" ORGANIZATION INDEX");
            }
            if opts.encryption {
                let tde = t.enterprise() && t.packs.contains(&Pack::AdvancedSecurity);
                if tde {
                    cx.warn(
                        "Oracle: crear la tabla en un tablespace cifrado (TDE, Advanced \
                         Security)"
                            .into(),
                    );
                } else {
                    cx.warn(
                        "Oracle sin Enterprise Edition y Advanced Security no tiene TDE: la \
                         tabla no quedará cifrada"
                            .into(),
                    );
                }
            }
        }
        Engine::SqlServer => {
            if opts.encryption {
                let tde = t.enterprise() || (t.edition == Edition::Standard && t.at_least(2019, 0));
                if tde {
                    cx.warn(
                        "SQL Server: activar TDE en la base de datos (ALTER DATABASE ... SET \
                         ENCRYPTION ON)"
                            .into(),
                    );
                } else {
                    cx.warn(format!(
                        "SQL Server {} {:?} no tiene TDE (Standard lo tiene desde 2019): la \
                         tabla no quedará cifrada",
                        t.version.0, t.edition
                    ));
                }
            }
        }
        Engine::Db2 => {
            if opts.encryption {
                cx.warn(
                    "Db2: el cifrado es de la base de datos (CREATE DATABASE ... ENCRYPT)".into(),
                );
            }
        }
        Engine::PostgreSql => {
            if opts.encryption {
                cx.warn(
                    "PostgreSQL no cifra tablas: hace falta cifrado del sistema de ficheros".into(),
                );
            }
        }
    }
    let mut statements = vec![create];
    statements.extend(after);
    Export {
        statements,
        warnings: cx.warnings,
    }
}

/// DDL de varias tablas, con los avisos sin repetir.
pub fn export_tables<'a>(
    defs: impl IntoIterator<Item = &'a TableDef>,
    target: &Target,
    opts: &ExportOptions,
) -> Export {
    let mut out = Export::default();
    for d in defs {
        let e = export_table(d, target, opts);
        out.statements.extend(e.statements);
        for w in e.warnings {
            if !out.warnings.contains(&w) {
                out.warnings.push(w);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::def::Column;
    use kabi_storage::PageId;

    fn col(name: &str, ty: ColumnType, nullable: bool, default: Option<Value>) -> Column {
        Column {
            name: name.into(),
            ty,
            nullable,
            default,
            missing: Value::Null,
            dropped: false,
        }
    }

    /// La tabla de sysbench (`sbtest1`) más una columna sin signo, una binaria y un índice
    /// único compuesto con columnas nulas.
    fn sbtest() -> TableDef {
        let text = |len| ColumnType::Char {
            len,
            collation: Collation::Utf8mb4Bin,
        };
        let idx = |id, name: &str, unique, columns| Index {
            id,
            name: name.into(),
            root: PageId::new(0, 9),
            created_by: 1,
            unique,
            columns,
        };
        TableDef {
            id: 1,
            schema: "sbtest".into(),
            name: "sbtest1".into(),
            columns: vec![
                col("id", ColumnType::Int { unsigned: false }, false, None),
                col(
                    "k",
                    ColumnType::Int { unsigned: false },
                    false,
                    Some(Value::Int(0)),
                ),
                col("c", text(120), false, Some(Value::Bytes(Vec::new()))),
                col("pad", text(60), false, Some(Value::Bytes(b"it's".to_vec()))),
                col("hits", ColumnType::BigInt { unsigned: true }, true, None),
                col(
                    "tag",
                    ColumnType::Binary { len: 2 },
                    true,
                    Some(Value::Bytes(vec![0, 0xAB])),
                ),
                Column {
                    dropped: true,
                    ..col("old", ColumnType::Double, true, None)
                },
            ],
            primary: idx(2, "PRIMARY", true, vec![(0, false)]),
            secondary: vec![
                idx(3, "k_1", false, vec![(1, false)]),
                idx(4, "u_tag", true, vec![(5, false), (4, true)]),
            ],
        }
    }

    fn export(target: &str) -> Export {
        export_table(
            &sbtest(),
            &Target::parse(target).unwrap(),
            &ExportOptions::default(),
        )
    }

    #[test]
    fn parses_targets() {
        let t = Target::parse("oracle:19c:enterprise+advanced-security").unwrap();
        assert_eq!(t.engine, Engine::Oracle);
        assert_eq!(t.version, (19, 0));
        assert_eq!(t.edition, Edition::Enterprise);
        assert!(t.packs.contains(&Pack::AdvancedSecurity));
        assert_eq!(
            Target::parse("sqlserver:2019:standard").unwrap().version,
            (2019, 0)
        );
        assert_eq!(Target::parse("mariadb:10.6").unwrap().version, (10, 6));
        assert_eq!(Target::parse("mysql").unwrap().version, (8, 4));
        assert!(Target::parse("sybase:15").is_err());
        assert!(Target::parse("oracle:19c:platinum").is_err());
    }

    #[test]
    fn mysql_8_keeps_everything() {
        let e = export("mysql:8.4");
        let s = &e.statements[0];
        assert!(s.starts_with("CREATE TABLE `sbtest`.`sbtest1` ("), "{s}");
        assert!(s.contains("`hits` BIGINT UNSIGNED"), "{s}");
        assert!(
            s.contains("CHAR(120) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin"),
            "{s}"
        );
        assert!(s.contains("DEFAULT 'it''s' NOT NULL"), "{s}");
        assert!(s.contains("DEFAULT X'00AB'"), "{s}");
        assert!(s.contains("UNIQUE KEY `u_tag` (`tag`, `hits` DESC)"), "{s}");
        assert!(s.contains("ENCRYPTION='Y'"), "{s}");
        assert!(
            !s.contains("`old`"),
            "las columnas quitadas no se exportan: {s}"
        );
        assert_eq!(e.statements.len(), 1);
    }

    #[test]
    fn old_versions_warn_about_lost_semantics() {
        let e = export("mysql:5.7");
        assert!(e.statements[0].contains("utf8mb4_bin"));
        assert!(e.warnings.iter().any(|w| w.contains("espacios finales")));
        assert!(e.warnings.iter().any(|w| w.contains("ignora")));
        let m = export("mariadb:10.6");
        assert!(m.statements[0].contains("utf8mb4_nopad_bin"));
        assert!(m.statements[0].contains("ENCRYPTED=YES"));
        assert!(m.warnings.iter().any(|w| w.contains("ignora")));
        assert!(
            !export("mariadb:10.8")
                .warnings
                .iter()
                .any(|w| w.contains("ignora"))
        );
    }

    #[test]
    fn sql_server_by_version_and_edition() {
        let e = export("sqlserver:2019:standard");
        let s = &e.statements[0];
        assert!(
            s.contains(
                "[hits] DECIMAL(20,0) NULL CHECK ([hits] BETWEEN 0 AND 18446744073709551615)"
            ),
            "{s}"
        );
        assert!(s.contains("[id] INT NOT NULL"), "{s}");
        assert!(s.contains("COLLATE Latin1_General_100_BIN2_UTF8"), "{s}");
        assert!(s.contains("PRIMARY KEY CLUSTERED ([id])"), "{s}");
        let u = &e.statements[2];
        assert!(
            u.contains("WHERE [tag] IS NOT NULL AND [hits] IS NOT NULL"),
            "{u}"
        );
        assert!(
            !u.contains("ONLINE"),
            "Standard no tiene índices en línea: {u}"
        );
        assert!(e.warnings.iter().any(|w| w.contains("activar TDE")));

        let old = export("sqlserver:2017:standard");
        assert!(old.statements[0].contains("NCHAR(120) COLLATE Latin1_General_100_BIN2"));
        assert!(old.warnings.iter().any(|w| w.contains("no tiene TDE")));
        assert!(old.statements[0].contains("DEFAULT N'it''s'"));

        let ent = export("sqlserver:2022:enterprise");
        assert!(ent.statements[1].ends_with("WITH (ONLINE = ON)"));
    }

    #[test]
    fn oracle_by_edition_and_packs() {
        let e = export("oracle:19c:standard");
        let s = &e.statements[0];
        assert!(
            s.contains(
                "\"id\" NUMBER(10) NOT NULL CHECK (\"id\" BETWEEN -2147483648 AND 2147483647)"
            ),
            "{s}"
        );
        assert!(
            s.contains("VARCHAR2") || s.contains("CHAR(120 CHAR)"),
            "{s}"
        );
        assert!(s.contains("DEFAULT HEXTORAW('00AB')"), "{s}");
        assert!(s.contains("ORGANIZATION INDEX"), "{s}");
        assert!(e.warnings.iter().any(|w| w.contains("no tiene TDE")));
        assert!(e.warnings.iter().any(|w| w.contains("cadena vacía")));
        assert!(e.warnings.iter().any(|w| w.contains("sbtest1_k_1")));
        assert!(e.warnings.iter().any(|w| w.contains("algún NULL")));
        assert!(e.statements[1].starts_with("CREATE INDEX \"sbtest1_k_1\""));

        let ee = export("oracle:19c:enterprise+advanced-security");
        assert!(ee.warnings.iter().any(|w| w.contains("tablespace cifrado")));
        assert!(ee.statements[1].ends_with(" ONLINE"));
        let ee_no_pack = export("oracle:19c:enterprise");
        assert!(
            ee_no_pack
                .warnings
                .iter()
                .any(|w| w.contains("no tiene TDE"))
        );
        // Oracle 11g: identificadores de 30 bytes.
        let mut long = sbtest();
        long.name = "una_tabla_con_un_nombre_muy_largo".into();
        let e = export_table(
            &long,
            &Target::parse("oracle:11g").unwrap(),
            &ExportOptions::default(),
        );
        assert!(e.warnings.iter().any(|w| w.contains("30 bytes")));
    }

    #[test]
    fn db2_and_postgresql() {
        let d = export("db2:11.5");
        let s = &d.statements[0];
        assert!(s.contains("CHAR(120 CODEUNITS32)"), "{s}");
        assert!(s.contains("DEFAULT BX'00AB'"), "{s}");
        assert!(d.warnings.iter().any(|w| w.contains("IDENTITY")));
        let p = export("postgresql:16");
        let s = &p.statements[0];
        assert!(s.contains("\"hits\" numeric(20) CHECK"), "{s}");
        assert!(
            s.contains("\"tag\" bytea DEFAULT '\\x00AB'::bytea CHECK (octet_length(\"tag\") = 2)"),
            "{s}"
        );
        assert!(s.contains("char(120) COLLATE \"C\""), "{s}");
        assert!(p.warnings.iter().any(|w| w.contains("no cifra")));
        assert!(!p.warnings.iter().any(|w| w.contains("algún NULL")));
    }

    #[test]
    fn if_not_exists_depends_on_version() {
        let opts = ExportOptions {
            if_not_exists: true,
            ..ExportOptions::default()
        };
        let def = sbtest();
        let e = export_table(&def, &Target::parse("oracle:23ai").unwrap(), &opts);
        assert!(e.statements[0].starts_with("CREATE TABLE IF NOT EXISTS"));
        let e = export_table(&def, &Target::parse("oracle:19c").unwrap(), &opts);
        assert!(!e.statements[0].contains("IF NOT EXISTS"));
        assert!(e.warnings.iter().any(|w| w.contains("IF NOT EXISTS")));
    }
}
