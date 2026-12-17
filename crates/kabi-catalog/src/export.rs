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
//! - **`CHECK`**: la expresión se traduce al dialecto (ver `dialect`); lo que no tiene
//!   traducción exacta se deja fuera con aviso. `NOT ENFORCED` sale como `NOT ENFORCED`
//!   (MySQL 8.0.16+, Db2, PostgreSQL 18+), `DISABLE` (Oracle) o `NOCHECK CONSTRAINT`
//!   (SQL Server); donde no existe, la restricción se deja fuera con aviso.
//! - **Claves foráneas**: van como `ALTER TABLE ... ADD CONSTRAINT` después de todas las
//!   tablas ([`export_tables`]), así que los ciclos no importan. Una acción que el destino
//!   no tiene queda como `RESTRICT` (más estricta, nunca menos) con aviso; `NO ACTION` de
//!   MySQL es inmediata y sale como `RESTRICT` donde `NO ACTION` espera al final de la
//!   sentencia. Una clave no impuesta sale como tal donde existe y si no se deja fuera; una
//!   impuesta sin validar sale sin validar (`NOT VALID`, `ENABLE NOVALIDATE`, `WITH
//!   NOCHECK`) o con aviso.

use crate::def::{FkAction, ForeignKey, Index, TableDef};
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

    pub(crate) fn at_least(&self, major: u16, minor: u16) -> bool {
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

    pub(crate) fn quote(&self, id: &str) -> String {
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
    /// Sentencias que deben ir antes de la tabla (collations de PostgreSQL).
    prelude: Vec<String>,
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
        if collation == Collation::Utf8mb4AiCi {
            return self.ai_ci_text(col, len, fixed);
        }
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

    /// Texto con `utf8mb4_0900_ai_ci` (UCA 9.0.0, nivel primario, NO PAD): la collation
    /// más parecida de cada destino, y avisos de lo que cambia.
    fn ai_ci_text(&mut self, col: &str, len: Option<u16>, fixed: bool) -> Mapped {
        let t = self.t;
        let m = |sql: String, indexable: bool| Mapped {
            sql,
            check: None,
            indexable,
        };
        match t.engine {
            Engine::MySql | Engine::MariaDb => {
                let coll = match t.engine {
                    Engine::MySql if t.at_least(8, 0) => "utf8mb4_0900_ai_ci",
                    Engine::MariaDb if t.at_least(10, 10) => {
                        self.warn(
                            "MariaDB: utf8mb4_uca1400_nopad_ai_ci usa UCA 14.0; los caracteres                              añadidos a Unicode después de la 9.0 ordenan distinto"
                                .into(),
                        );
                        "utf8mb4_uca1400_nopad_ai_ci"
                    }
                    Engine::MariaDb => {
                        self.warn(format!(
                            "MariaDB {}.{}: utf8mb4_unicode_520_nopad_ci usa UCA 5.2 y                              distingue algunos caracteres que utf8mb4_0900_ai_ci iguala",
                            t.version.0, t.version.1
                        ));
                        "utf8mb4_unicode_520_nopad_ci"
                    }
                    _ if t.at_least(5, 7) => {
                        self.warn(format!(
                            "MySQL {}.{}: utf8mb4_unicode_520_ci usa UCA 5.2 e ignora los                              espacios finales (PAD SPACE)",
                            t.version.0, t.version.1
                        ));
                        "utf8mb4_unicode_520_ci"
                    }
                    _ => {
                        self.warn(format!(
                            "MySQL {}.{}: utf8mb4_unicode_ci usa UCA 4.0 e ignora los                              espacios finales (PAD SPACE)",
                            t.version.0, t.version.1
                        ));
                        "utf8mb4_unicode_ci"
                    }
                };
                let base = match (len, fixed) {
                    (Some(n), true) => format!("CHAR({n})"),
                    (Some(n), false) => format!("VARCHAR({n})"),
                    (None, _) => "TEXT".to_string(),
                };
                m(
                    format!("{base} CHARACTER SET utf8mb4 COLLATE {coll}"),
                    len.is_some(),
                )
            }
            Engine::Oracle => {
                self.warn(
                    "Oracle trata la cadena vacía como NULL: una columna de texto NOT NULL                      rechazará ''"
                        .into(),
                );
                let coll = if t.at_least(12, 2) {
                    self.warn(
                        "Oracle: COLLATE UCA0700_DUCET_AI (UCA 7.0) exige                          MAX_STRING_SIZE=EXTENDED"
                            .into(),
                    );
                    " COLLATE UCA0700_DUCET_AI"
                } else {
                    self.warn(format!(
                        "Oracle {}: sin collation por columna; '{col}' compara sin                          distinguir acentos ni mayúsculas solo con NLS_SORT=BINARY_AI y                          NLS_COMP=LINGUISTIC en la sesión",
                        t.version.0
                    ));
                    ""
                };
                match len {
                    Some(n) => {
                        let name = if fixed { "CHAR" } else { "VARCHAR2" };
                        m(format!("{name}({n} CHAR){coll}"), true)
                    }
                    None => m(format!("CLOB{coll}"), false),
                }
            }
            Engine::SqlServer => {
                self.warn(
                    "SQL Server compara con relleno de espacios (PAD SPACE): 'a ' y 'a' son                      iguales"
                        .into(),
                );
                if t.at_least(2019, 0) {
                    let coll = "Latin1_General_100_CI_AI_SC_UTF8";
                    let sql = match len {
                        Some(n) if n as usize * 4 <= 8000 => {
                            let name = if fixed { "CHAR" } else { "VARCHAR" };
                            format!("{name}({}) COLLATE {coll}", n as usize * 4)
                        }
                        _ => format!("VARCHAR(MAX) COLLATE {coll}"),
                    };
                    m(sql, len.is_some_and(|n| n as usize * 4 <= 8000))
                } else {
                    let coll = "Latin1_General_100_CI_AI_SC";
                    let sql = match len {
                        Some(n) if n <= 4000 => {
                            let name = if fixed { "NCHAR" } else { "NVARCHAR" };
                            format!("{name}({n}) COLLATE {coll}")
                        }
                        _ => format!("NVARCHAR(MAX) COLLATE {coll}"),
                    };
                    m(sql, len.is_some_and(|n| n <= 4000))
                }
            }
            Engine::Db2 => {
                self.warn(
                    "Db2: sin collation por columna; comparar sin acentos ni mayúsculas exige                      una base creada con COLLATE USING UCA500R1_S1 (UCA 5.0, nivel primario)"
                        .into(),
                );
                match len {
                    Some(n) => {
                        let name = if fixed { "CHAR" } else { "VARCHAR" };
                        m(format!("{name}({n} CODEUNITS32)"), true)
                    }
                    None => m("CLOB(64K)".into(), false),
                }
            }
            Engine::PostgreSql => {
                if t.at_least(12, 0) {
                    let create = "CREATE COLLATION IF NOT EXISTS kabi_0900_ai_ci                                   (provider = icu, locale = 'und-u-ks-level1',                                   deterministic = false);"
                        .to_string();
                    if !self.prelude.contains(&create) {
                        self.prelude.push(create);
                    }
                    self.warn(
                        "PostgreSQL: la collation ICU no determinista kabi_0900_ai_ci usa la                          versión de UCA de la ICU instalada, y LIKE no la admite antes de la 18"
                            .into(),
                    );
                    let base = match (len, fixed) {
                        (Some(n), true) => format!("char({n})"),
                        (Some(n), false) => format!("varchar({n})"),
                        (None, _) => "text".to_string(),
                    };
                    m(format!("{base} COLLATE kabi_0900_ai_ci"), true)
                } else {
                    self.warn(format!(
                        "PostgreSQL {}: sin collations no deterministas; '{col}' distingue                          mayúsculas y acentos",
                        t.version.0
                    ));
                    let base = match (len, fixed) {
                        (Some(n), true) => format!("char({n})"),
                        (Some(n), false) => format!("varchar({n})"),
                        (None, _) => "text".to_string(),
                    };
                    m(base, true)
                }
            }
        }
    }

    fn decimal_type(&mut self, col: &str, p: u8, s: u8) -> Mapped {
        let t = self.t;
        let simple = |sql: String| Mapped {
            sql,
            check: None,
            indexable: true,
        };
        match t.engine {
            Engine::MySql | Engine::MariaDb => simple(format!("DECIMAL({p},{s})")),
            Engine::PostgreSql => simple(format!("numeric({p},{s})")),
            Engine::Oracle | Engine::SqlServer => {
                let name = if t.engine == Engine::Oracle {
                    "NUMBER"
                } else {
                    "DECIMAL"
                };
                if p <= 38 {
                    simple(format!("{name}({p},{s})"))
                } else {
                    self.warn(format!(
                        "{:?}: '{col}' DECIMAL({p},{s}) pasa de 38 dígitos: se declara                          {name}(38,{}) y pierde parte entera",
                        t.engine,
                        s.min(38)
                    ));
                    simple(format!("{name}(38,{})", s.min(38)))
                }
            }
            Engine::Db2 => {
                self.warn(
                    "Db2 trunca los decimales sobrantes al guardar; MySQL los redondea".into(),
                );
                if p <= 31 {
                    simple(format!("DECIMAL({p},{s})"))
                } else {
                    self.warn(format!(
                        "Db2: '{col}' DECIMAL({p},{s}) pasa de 31 dígitos: se declara                          DECFLOAT(34){}",
                        if p > 34 {
                            ", que guarda solo 34 dígitos significativos"
                        } else {
                            ""
                        }
                    ));
                    simple("DECFLOAT(34)".into())
                }
            }
        }
    }

    fn temporal_type(&mut self, col: &str, ty: ColumnType) -> Mapped {
        use ColumnType::*;
        let t = self.t;
        let q = t.quote(col);
        let m = |sql: String, check: Option<String>| Mapped {
            sql,
            check,
            indexable: true,
        };
        let fsp_of = |f: u8| {
            if f > 0 {
                format!("({f})")
            } else {
                String::new()
            }
        };
        match (ty, t.engine) {
            (Date, Engine::Oracle) => {
                self.warn("Oracle: DATE guarda también la hora; se exige medianoche".into());
                m("DATE".into(), Some(format!("{q} = TRUNC({q})")))
            }
            (Date, Engine::PostgreSql) => m("date".into(), None),
            (Date, _) => m("DATE".into(), None),
            (DateTime { fsp }, Engine::MySql) if fsp > 0 && !t.at_least(5, 6) => {
                self.warn(format!(
                    "MySQL {}.{} no guarda fracciones de segundo: '{col}' las pierde",
                    t.version.0, t.version.1
                ));
                m("DATETIME".into(), None)
            }
            (DateTime { fsp }, Engine::MySql | Engine::MariaDb) => {
                m(format!("DATETIME{}", fsp_of(fsp)), None)
            }
            (DateTime { fsp }, Engine::Oracle | Engine::Db2) => {
                m(format!("TIMESTAMP({fsp})"), None)
            }
            (DateTime { fsp }, Engine::SqlServer) => m(format!("datetime2({fsp})"), None),
            (DateTime { fsp }, Engine::PostgreSql) => m(format!("timestamp({fsp})"), None),
            (Timestamp { fsp }, Engine::MySql | Engine::MariaDb) => {
                m(format!("TIMESTAMP{}", fsp_of(fsp)), None)
            }
            (Timestamp { fsp }, Engine::Oracle) => {
                m(format!("TIMESTAMP({fsp}) WITH LOCAL TIME ZONE"), None)
            }
            (Timestamp { fsp }, Engine::PostgreSql) => m(format!("timestamptz({fsp})"), None),
            (Timestamp { fsp }, Engine::SqlServer) => {
                self.warn(format!(
                    "SQL Server: '{col}' es datetimeoffset: guarda el desfase de cada valor y                      no convierte a la zona de la sesión"
                ));
                m(format!("datetimeoffset({fsp})"), None)
            }
            (Timestamp { fsp }, _) => {
                self.warn(format!(
                    "Db2: '{col}' no tiene zona horaria: la aplicación debe guardar UTC"
                ));
                m(format!("TIMESTAMP({fsp})"), None)
            }
            (Time { fsp }, Engine::MySql | Engine::MariaDb) => {
                m(format!("TIME{}", fsp_of(fsp)), None)
            }
            (Time { fsp }, Engine::Oracle) => m(
                format!("INTERVAL DAY(2) TO SECOND({fsp})"),
                Some(format!(
                    "{q} BETWEEN INTERVAL '-34 22:59:59' DAY TO SECOND AND                      INTERVAL '34 22:59:59' DAY TO SECOND"
                )),
            ),
            (Time { fsp }, Engine::PostgreSql) => m(
                format!("interval({fsp})"),
                Some(format!(
                    "{q} BETWEEN interval '-838:59:59' AND interval '838:59:59'"
                )),
            ),
            (Time { fsp }, Engine::SqlServer) => {
                self.warn(format!(
                    "SQL Server: time solo cubre 00:00:00 a 23:59:59; '{col}' no admite                      negativos ni más de 24 horas"
                ));
                m(format!("time({fsp})"), None)
            }
            (Time { fsp }, _) => {
                self.warn(format!(
                    "Db2: TIME solo cubre 00:00:00 a 24:00:00 sin fracciones; '{col}' no                      admite negativos, más de 24 horas ni {fsp} decimales"
                ));
                m("TIME".into(), None)
            }
            (Year, Engine::MySql | Engine::MariaDb) => m("YEAR".into(), None),
            (Year, engine) => {
                let sql = match engine {
                    Engine::Oracle => "NUMBER(4)",
                    Engine::PostgreSql => "smallint",
                    _ => "SMALLINT",
                };
                m(
                    sql.into(),
                    Some(format!("{q} = 0 OR {q} BETWEEN 1901 AND 2155")),
                )
            }
            _ => unreachable!("tipo no temporal"),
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
            Decimal { precision, scale } => self.decimal_type(col, precision, scale),
            Date | DateTime { .. } | Timestamp { .. } | Time { .. } | Year => {
                self.temporal_type(col, ty)
            }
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
            Value::Decimal(d) => d.to_string(),
            Value::Date(d) => match t.engine {
                Engine::Oracle | Engine::PostgreSql | Engine::MySql | Engine::MariaDb => {
                    format!("DATE '{d}'")
                }
                Engine::SqlServer | Engine::Db2 => format!("'{d}'"),
            },
            Value::DateTime(dt) => {
                let fsp = match ty {
                    ColumnType::DateTime { fsp } => fsp,
                    _ => 6,
                };
                let s = kabi_types::temporal::Shown(*dt, fsp).to_string();
                match t.engine {
                    Engine::SqlServer | Engine::Db2 => format!("'{s}'"),
                    _ => format!("TIMESTAMP '{s}'"),
                }
            }
            Value::Timestamp(n) => {
                let fsp = match ty {
                    ColumnType::Timestamp { fsp } => fsp,
                    _ => 6,
                };
                let dt =
                    kabi_types::DateTime::from_epoch_micros(*n).unwrap_or(kabi_types::DateTime {
                        date: kabi_types::Date::ZERO,
                        micros: 0,
                    });
                let s = kabi_types::temporal::Shown(dt, fsp).to_string();
                match t.engine {
                    Engine::PostgreSql | Engine::Oracle => format!("TIMESTAMP '{s} +00:00'"),
                    Engine::SqlServer => format!("'{s} +00:00'"),
                    Engine::MySql | Engine::MariaDb | Engine::Db2 => format!("'{s}'"),
                }
            }
            Value::Time(n) => {
                let fsp = match ty {
                    ColumnType::Time { fsp } => fsp,
                    _ => 6,
                };
                let s = kabi_types::temporal::ShownTime(*n, fsp).to_string();
                match t.engine {
                    Engine::PostgreSql => format!("interval '{s}'"),
                    Engine::Oracle => {
                        let secs = n.unsigned_abs() / 1_000_000;
                        let sign = if *n < 0 { "-" } else { "" };
                        format!(
                            "INTERVAL '{sign}{} {:02}:{:02}:{:02}' DAY TO SECOND",
                            secs / 86_400,
                            secs / 3600 % 24,
                            secs / 60 % 60,
                            secs % 60
                        )
                    }
                    _ => format!("'{s}'"),
                }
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
        prelude: Vec::new(),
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
                            "MySQL 8.0: el DEFAULT de '{}' (TEXT/BLOB) es una expresión y \
                             exige la 8.0.13 o posterior",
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
        // `DEFAULT (expr)`: traducida desde el árbol, o fuera con su motivo.
        let default = match &c.default_expr {
            None => default,
            Some(e) => {
                let mut notes = Vec::new();
                let r = crate::dialect::default_sql(e, t, &mut notes);
                for n in notes {
                    cx.warn(n);
                }
                match r {
                    Ok(sql) => Some(sql),
                    Err(why) => {
                        cx.warn(format!(
                            "el DEFAULT de '{}' no tiene traducción ({why}): se omite",
                            c.name
                        ));
                        None
                    }
                }
            }
        };
        // `AUTO_INCREMENT`: la columna de identidad de cada motor.
        let mysql_like = matches!(t.engine, Engine::MySql | Engine::MariaDb);
        if c.auto_increment && !mysql_like {
            let identity = match t.engine {
                Engine::PostgreSql if t.at_least(10, 0) => {
                    Some(" GENERATED BY DEFAULT AS IDENTITY")
                }
                // `ON NULL` da el siguiente valor también a un `NULL` explícito.
                Engine::Oracle if t.at_least(12, 1) => {
                    Some(" GENERATED BY DEFAULT ON NULL AS IDENTITY")
                }
                Engine::SqlServer => Some(" IDENTITY(1,1)"),
                Engine::Db2 => Some(" GENERATED BY DEFAULT AS IDENTITY"),
                _ => None,
            };
            match identity {
                Some(sql) => {
                    line.push_str(sql);
                    cx.warn(format!(
                        "'{}' es AUTO_INCREMENT: en el destino un 0 no pide el siguiente valor{}",
                        c.name,
                        if t.engine == Engine::SqlServer {
                            ", y escribir un valor a mano exige SET IDENTITY_INSERT"
                        } else {
                            ""
                        }
                    ));
                }
                None => cx.warn(format!(
                    "'{}' es AUTO_INCREMENT y esta versión del destino no tiene columnas de                      identidad: se omite (hace falta una secuencia y un disparador)",
                    c.name
                )),
            }
        }
        // Oracle exige DEFAULT antes de NOT NULL; los demás lo aceptan en ese orden.
        if let Some(d) = &default {
            line.push_str(&format!(" DEFAULT {d}"));
        }
        if !c.nullable {
            line.push_str(" NOT NULL");
        } else if t.engine == Engine::SqlServer {
            line.push_str(" NULL");
        }
        if c.auto_increment && mysql_like {
            line.push_str(" AUTO_INCREMENT");
            let first = |i: &Index| {
                i.columns
                    .first()
                    .is_some_and(|(p, _)| usize::from(*p) == pos)
            };
            if !first(&def.primary) {
                cx.warn(format!(
                    "'{}' es AUTO_INCREMENT y su clave no es la primaria: el índice va en un                      CREATE INDEX aparte y el destino rechazará el CREATE TABLE hasta juntarlos",
                    c.name
                ));
            }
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
    for c in &def.checks {
        if c.name.len() > max_id {
            cx.warn(format!(
                "el nombre '{}' pasa de {max_id} bytes, el máximo del destino",
                c.name
            ));
        }
        let mut notes = Vec::new();
        let sql = match crate::dialect::check_sql(&c.expr, t, &mut notes) {
            Ok(sql) => sql,
            Err(why) => {
                cx.warn(format!("CHECK '{}' se deja fuera: {why}", c.name));
                continue;
            }
        };
        for n in notes {
            cx.warn(format!("CHECK '{}': {n}", c.name));
        }
        let mysql_checks = match t.engine {
            Engine::MySql => (8, 0),
            Engine::MariaDb => (10, 2),
            _ => (0, 0),
        };
        if !t.at_least(mysql_checks.0, mysql_checks.1) {
            cx.warn(format!(
                "{:?} {}.{} acepta CHECK pero no lo comprueba: '{}' no se impone",
                t.engine, t.version.0, t.version.1, c.name
            ));
        } else if t.engine == Engine::MySql && t.version == (8, 0) {
            cx.warn(format!(
                "MySQL 8.0: CHECK '{}' solo se comprueba desde la 8.0.16",
                c.name
            ));
        }
        let name = t.quote(&c.name);
        let mut line = format!("  CONSTRAINT {name} CHECK ({sql})");
        if !c.enforced {
            match t.engine {
                Engine::MySql | Engine::Db2 => line.push_str(" NOT ENFORCED"),
                Engine::PostgreSql if t.at_least(18, 0) => line.push_str(" NOT ENFORCED"),
                Engine::Oracle => line.push_str(" DISABLE"),
                Engine::SqlServer => {
                    after.push(format!("ALTER TABLE {table} NOCHECK CONSTRAINT {name}"));
                }
                Engine::MariaDb | Engine::PostgreSql => {
                    cx.warn(format!(
                        "{:?} {} no tiene CHECK sin imponer: '{}' se deja fuera",
                        t.engine, t.version.0, c.name
                    ));
                    continue;
                }
            }
        } else if !c.trusted {
            cx.warn(format!(
                "CHECK '{}' no está validado en el origen: cargar los datos puede fallar",
                c.name
            ));
        }
        lines.push(line);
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
    let mut statements = std::mem::take(&mut cx.prelude);
    statements.push(create);
    statements.extend(after);
    Export {
        statements,
        warnings: cx.warnings,
    }
}

/// La sentencia de una clave foránea de `child` hacia `parent`, o `None` (con aviso) si
/// el destino no puede expresarla.
fn foreign_key_sql(
    child: &TableDef,
    parent: &TableDef,
    fk: &ForeignKey,
    t: &Target,
    opts: &ExportOptions,
    warn: &mut dyn FnMut(String),
) -> Vec<String> {
    let name = |d: &TableDef| {
        if opts.qualify {
            format!("{}.{}", t.quote(&d.schema), t.quote(&d.name))
        } else {
            t.quote(&d.name)
        }
    };
    if fk.name.len() > t.max_identifier() {
        warn(format!(
            "el nombre '{}' pasa de {} bytes, el máximo del destino",
            fk.name,
            t.max_identifier()
        ));
    }
    let Some(idx) = parent.index_by_id(fk.parent_index) else {
        warn(format!(
            "clave foránea '{}': sin el índice de la madre",
            fk.name
        ));
        return vec![];
    };
    let cols: Vec<String> = fk
        .columns
        .iter()
        .map(|&c| t.quote(&child.columns[c as usize].name))
        .collect();
    let pcols: Vec<String> = idx
        .columns
        .iter()
        .map(|&(p, _)| t.quote(&parent.columns[p as usize].name))
        .collect();
    let mysql_like = matches!(t.engine, Engine::MySql | Engine::MariaDb);
    let not_enforced_ok = match t.engine {
        Engine::Db2 | Engine::Oracle | Engine::SqlServer => true,
        Engine::PostgreSql => t.at_least(18, 0),
        Engine::MySql | Engine::MariaDb => false,
    };
    if !fk.enforced && !not_enforced_ok {
        warn(format!(
            "{:?} {} no tiene claves foráneas sin imponer: '{}' se deja fuera",
            t.engine, t.version.0, fk.name
        ));
        return vec![];
    }
    // Acción en el destino; `None` = la que no se escribe (la de por defecto, inmediata).
    let mut action = |what: &str, a: FkAction| -> Option<&'static str> {
        let supported = match (t.engine, what, a) {
            (_, _, FkAction::Restrict | FkAction::NoAction) => true,
            (Engine::MySql | Engine::MariaDb, _, FkAction::SetDefault) => false,
            (Engine::Oracle, "UPDATE", _) => false,
            (Engine::Oracle, _, FkAction::SetDefault) => false,
            (Engine::Db2, "UPDATE", _) => false,
            (Engine::Db2, _, FkAction::SetDefault) => false,
            _ => true,
        };
        if !supported {
            warn(format!(
                "clave foránea '{}': {:?} no tiene ON {what} {}; queda RESTRICT",
                fk.name,
                t.engine,
                a.sql()
            ));
        }
        match a {
            _ if !supported => None,
            FkAction::Restrict | FkAction::NoAction => None,
            other => Some(other.sql()),
        }
    };
    let on_delete = action("DELETE", fk.on_delete);
    let on_update = action("UPDATE", fk.on_update);
    if t.engine == Engine::SqlServer
        && (on_delete.is_some() || on_update.is_some())
        && (child.id == parent.id
            || parent.referenced_by.len() > 1
            || !child.referenced_by.is_empty())
    {
        warn(format!(
            "clave foránea '{}': SQL Server rechaza las cascadas con ciclos o con varios \
             caminos hasta una tabla",
            fk.name
        ));
    }
    let mut stmt = format!("ALTER TABLE {} ", name(child));
    let untrusted = fk.enforced && !fk.trusted;
    if untrusted && t.engine == Engine::SqlServer {
        stmt.push_str("WITH NOCHECK ");
    }
    stmt.push_str(&format!(
        "ADD CONSTRAINT {} FOREIGN KEY ({}) REFERENCES {} ({})",
        t.quote(&fk.name),
        cols.join(", "),
        name(parent),
        pcols.join(", ")
    ));
    // Lo que no se escribe es inmediato, como `RESTRICT` de MySQL; en MySQL se escribe.
    match on_delete {
        Some(a) => stmt.push_str(&format!(" ON DELETE {a}")),
        None if mysql_like || t.engine == Engine::PostgreSql => {
            stmt.push_str(" ON DELETE RESTRICT")
        }
        None => {}
    }
    match on_update {
        Some(a) => stmt.push_str(&format!(" ON UPDATE {a}")),
        None if mysql_like || t.engine == Engine::PostgreSql => {
            stmt.push_str(" ON UPDATE RESTRICT")
        }
        None => {}
    }
    let mut out = Vec::new();
    match t.engine {
        _ if !fk.enforced && t.engine == Engine::Oracle => stmt.push_str(" DISABLE"),
        _ if !fk.enforced && t.engine == Engine::SqlServer => {}
        _ if !fk.enforced => stmt.push_str(" NOT ENFORCED"),
        Engine::Oracle if untrusted => stmt.push_str(" ENABLE NOVALIDATE"),
        Engine::PostgreSql if untrusted => stmt.push_str(" NOT VALID"),
        _ if untrusted && t.engine != Engine::SqlServer => warn(format!(
            "clave foránea '{}' no está validada en el origen: cargar los datos puede fallar",
            fk.name
        )),
        _ => {}
    }
    out.push(stmt);
    if !fk.enforced && t.engine == Engine::SqlServer {
        out.push(format!(
            "ALTER TABLE {} NOCHECK CONSTRAINT {}",
            name(child),
            t.quote(&fk.name)
        ));
    }
    out
}

/// DDL de varias tablas, con los avisos sin repetir. Las claves foráneas van al final;
/// las que apuntan a una tabla que no se exporta se dejan fuera con aviso.
pub fn export_tables<'a>(
    defs: impl IntoIterator<Item = &'a TableDef>,
    target: &Target,
    opts: &ExportOptions,
) -> Export {
    let defs: Vec<&TableDef> = defs.into_iter().collect();
    let mut out = export_each(defs.iter().copied(), target, opts);
    let mut warnings = std::mem::take(&mut out.warnings);
    let mut warn = |w: String| {
        if !warnings.contains(&w) {
            warnings.push(w);
        }
    };
    for d in &defs {
        for fk in &d.foreign_keys {
            match defs.iter().find(|p| p.id == fk.parent) {
                Some(p) => {
                    let st = foreign_key_sql(d, p, fk, target, opts, &mut warn);
                    out.statements.extend(st);
                }
                None => warn(format!(
                    "clave foránea '{}' de '{}': su tabla madre no se exporta; se deja fuera",
                    fk.name, d.name
                )),
            }
        }
    }
    out.warnings = warnings;
    out
}

/// DDL de una tabla con sus claves foráneas. `others` son las demás tablas: entre ellas
/// están sus madres. Es el `SHOW CREATE TABLE`.
pub fn export_with_parents<'a>(
    def: &TableDef,
    others: impl IntoIterator<Item = &'a TableDef>,
    target: &Target,
    opts: &ExportOptions,
) -> Export {
    let mut out = export_table(def, target, opts);
    let others: Vec<&TableDef> = others.into_iter().collect();
    let mut warnings = std::mem::take(&mut out.warnings);
    let mut warn = |w: String| {
        if !warnings.contains(&w) {
            warnings.push(w);
        }
    };
    for fk in &def.foreign_keys {
        let parent = if fk.parent == def.id {
            Some(def)
        } else {
            others.iter().copied().find(|p| p.id == fk.parent)
        };
        if let Some(p) = parent {
            let st = foreign_key_sql(def, p, fk, target, opts, &mut warn);
            out.statements.extend(st);
        }
    }
    out.warnings = warnings;
    out
}

fn export_each<'a>(
    defs: impl IntoIterator<Item = &'a TableDef>,
    target: &Target,
    opts: &ExportOptions,
) -> Export {
    let mut out = Export::default();
    for d in defs {
        let e = export_table(d, target, opts);
        for st in e.statements {
            // Una collation creada por una tabla anterior no se repite.
            if !(st.starts_with("CREATE COLLATION") && out.statements.contains(&st)) {
                out.statements.push(st);
            }
        }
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
            auto_increment: false,
            default_expr: None,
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
            checks: vec![],
            foreign_keys: vec![],
            referenced_by: vec![],
        }
    }

    fn export(target: &str) -> Export {
        export_table(
            &sbtest(),
            &Target::parse(target).unwrap(),
            &ExportOptions::default(),
        )
    }

    /// `AUTO_INCREMENT` sale como la columna de identidad de cada motor, con aviso de lo
    /// que cambia.
    #[test]
    fn auto_increment_becomes_an_identity_column() {
        let run = |target: &str, on_k: bool| {
            let mut d = sbtest();
            d.columns[usize::from(on_k)].auto_increment = true;
            let e = export_table(
                &d,
                &Target::parse(target).unwrap(),
                &ExportOptions::default(),
            );
            (e.statements[0].clone(), e.warnings)
        };
        let warns = |w: &[String], what: &str| w.iter().any(|w| w.contains(what));
        for (target, want) in [
            ("mysql:8.4", "`id` INT NOT NULL AUTO_INCREMENT"),
            ("mariadb:11.4", "`id` INT NOT NULL AUTO_INCREMENT"),
            (
                "postgresql:16",
                "\"id\" integer GENERATED BY DEFAULT AS IDENTITY NOT NULL",
            ),
            ("sqlserver:2022", "[id] INT IDENTITY(1,1) NOT NULL"),
            ("db2:11.5", "GENERATED BY DEFAULT AS IDENTITY NOT NULL"),
            (
                "oracle:19c",
                "GENERATED BY DEFAULT ON NULL AS IDENTITY NOT NULL",
            ),
        ] {
            let (sql, w) = run(target, false);
            assert!(sql.contains(want), "{target}: {sql}");
            let mysql = target.starts_with("my") || target.starts_with("maria");
            assert_eq!(warns(&w, "un 0 no pide"), !mysql, "{target}: {w:?}");
            assert_eq!(
                warns(&w, "IDENTITY_INSERT"),
                target.starts_with("sqlserver"),
                "{target}"
            );
            assert!(!warns(&w, "CREATE INDEX aparte"), "{target}");
        }
        // Sin columnas de identidad en esa versión: se omite y se avisa.
        for target in ["oracle:11g", "postgresql:9.6"] {
            let (sql, w) = run(target, false);
            assert!(!sql.contains("IDENTITY"), "{target}: {sql}");
            assert!(warns(&w, "se omite"), "{target}: {w:?}");
        }
        // Con la clave en un índice secundario, MySQL necesita juntarlo con la tabla.
        let (sql, w) = run("mysql:8.4", true);
        assert!(
            sql.contains("`k` INT DEFAULT 0 NOT NULL AUTO_INCREMENT"),
            "{sql}"
        );
        assert!(warns(&w, "CREATE INDEX aparte"), "{w:?}");
        assert!(!warns(&run("mysql:8.4", false).1, "AUTO_INCREMENT"));
    }

    #[test]
    fn expression_defaults_are_translated() {
        let run = |target: &str, text: &str| {
            let mut d = sbtest();
            d.columns[1].default = None;
            d.columns[1].default_expr = Some(kabi_expr::parse(text).unwrap());
            let e = export_table(
                &d,
                &Target::parse(target).unwrap(),
                &ExportOptions::default(),
            );
            (e.statements[0].clone(), e.warnings)
        };
        for target in ["mysql:8.4", "postgresql:16", "oracle:19c", "db2:11.5"] {
            let (sql, w) = run(target, "NOW(3)");
            assert!(
                sql.contains("DEFAULT CURRENT_TIMESTAMP(3) NOT NULL"),
                "{target}: {sql}"
            );
            assert!(!w.iter().any(|w| w.contains("DEFAULT")), "{target}: {w:?}");
        }
        assert!(
            run("mysql:8.4", "NOW()")
                .0
                .contains("DEFAULT CURRENT_TIMESTAMP NOT NULL")
        );
        let (sql, w) = run("sqlserver:2022", "NOW(3)");
        assert!(sql.contains("DEFAULT CURRENT_TIMESTAMP NOT NULL"), "{sql}");
        assert!(
            w.iter().any(|w| w.contains("CURRENT_TIMESTAMP(3)")),
            "{w:?}"
        );
        assert!(
            run("sqlserver:2022", "NOW()")
                .1
                .iter()
                .all(|w| !w.contains("CURRENT_TIMESTAMP"))
        );
        // Otras expresiones salen del árbol; lo que no tiene traducción se omite.
        assert!(
            run("mysql:8.4", "ABS(-3) + 1")
                .0
                .contains("DEFAULT ((ABS((-3)) + 1)) NOT NULL")
        );
        assert!(
            run("postgresql:16", "ABS(-3) + 1")
                .0
                .contains("DEFAULT (ABS((-3)) + 1) NOT NULL")
        );
        assert!(
            run("sqlserver:2022", "ABS(-3) + 1")
                .0
                .contains("DEFAULT ((ABS((-3)) + 1)) NOT NULL")
        );
        for (target, text) in [("db2:11.5", "ABS(-3) + 1"), ("postgresql:16", "RAND()")] {
            let (sql, w) = run(target, text);
            assert!(
                sql.contains("\"k\" INTEGER NOT NULL") || sql.contains("\"k\" integer NOT NULL"),
                "{target}: {sql}"
            );
            assert!(
                w.iter().any(|w| w.contains("no tiene traducción")),
                "{target}: {w:?}"
            );
        }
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
    fn decimals_dates_and_ai_ci() {
        use kabi_types::{Date, Decimal};
        let def = TableDef {
            id: 9,
            schema: "app".into(),
            name: "facturas".into(),
            columns: vec![
                col("id", ColumnType::Int { unsigned: false }, false, None),
                col(
                    "importe",
                    ColumnType::Decimal {
                        precision: 40,
                        scale: 2,
                    },
                    false,
                    Some(Value::Decimal(Decimal::parse("0.00").unwrap())),
                ),
                col(
                    "dia",
                    ColumnType::Date,
                    true,
                    Some(Value::Date(Date::new(2024, 1, 31).unwrap())),
                ),
                col("creada", ColumnType::Timestamp { fsp: 3 }, true, None),
                col("duracion", ColumnType::Time { fsp: 0 }, true, None),
                col("anio", ColumnType::Year, true, None),
                col(
                    "cliente",
                    ColumnType::VarChar {
                        len: 50,
                        collation: Collation::Utf8mb4AiCi,
                    },
                    false,
                    None,
                ),
            ],
            primary: Index {
                id: 10,
                name: "PRIMARY".into(),
                root: PageId::new(0, 9),
                created_by: 1,
                unique: true,
                columns: vec![(0, false)],
            },
            secondary: vec![],
            checks: vec![],
            foreign_keys: vec![],
            referenced_by: vec![],
        };
        let run = |target: &str| {
            export_table(
                &def,
                &Target::parse(target).unwrap(),
                &ExportOptions::default(),
            )
        };
        let my = run("mysql:8.4");
        let sql = my.script();
        assert!(
            sql.contains("DECIMAL(40,2) NOT NULL DEFAULT 0.00")
                || sql.contains("DECIMAL(40,2) DEFAULT 0.00 NOT NULL"),
            "{sql}"
        );
        assert!(
            sql.contains("TIMESTAMP(3)") && sql.contains("YEAR"),
            "{sql}"
        );
        assert!(sql.contains("COLLATE utf8mb4_0900_ai_ci"), "{sql}");
        assert!(sql.contains("DATE '2024-01-31'"), "{sql}");
        let old = run("mysql:5.7");
        assert!(old.script().contains("utf8mb4_unicode_520_ci"));
        assert!(old.warnings.iter().any(|w| w.contains("PAD SPACE")));

        let ora = run("oracle:19c");
        let sql = ora.script();
        assert!(sql.contains("NUMBER(38,2)"), "{sql}");
        assert!(
            sql.contains("WITH LOCAL TIME ZONE") && sql.contains("INTERVAL DAY(2)"),
            "{sql}"
        );
        assert!(sql.contains("COLLATE UCA0700_DUCET_AI"), "{sql}");
        assert!(ora.warnings.iter().any(|w| w.contains("38 dígitos")));

        let ss = run("sqlserver:2022");
        let sql = ss.script();
        assert!(
            sql.contains("datetimeoffset(3)") && sql.contains("Latin1_General_100_CI_AI_SC_UTF8"),
            "{sql}"
        );

        let db2 = run("db2:11.5");
        assert!(db2.script().contains("DECFLOAT(34)"));
        assert!(db2.warnings.iter().any(|w| w.contains("trunca")));

        let pg = run("postgresql:16");
        assert!(pg.statements[0].starts_with("CREATE COLLATION IF NOT EXISTS kabi_0900_ai_ci"));
        assert!(pg.script().contains("timestamptz(3)") && pg.script().contains("numeric(40,2)"));
        let both = export_tables(
            [&def, &def],
            &Target::parse("pg:16").unwrap(),
            &ExportOptions::default(),
        );
        assert_eq!(
            both.statements
                .iter()
                .filter(|s| s.starts_with("CREATE COLLATION"))
                .count(),
            1
        );
        let pg11 = run("postgresql:11");
        assert!(!pg11.script().contains("CREATE COLLATION"));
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

    fn with_checks(checks: &[(&str, &str, bool, bool)]) -> TableDef {
        let mut def = sbtest();
        def.checks = checks
            .iter()
            .map(|&(name, text, enforced, trusted)| crate::def::Check {
                name: name.into(),
                expr: kabi_expr::parse(text).unwrap(),
                enforced,
                trusted,
                created_by: 1,
                compiled: Default::default(),
            })
            .collect();
        def
    }

    fn export_def(def: &TableDef, target: &str) -> Export {
        export_table(
            def,
            &Target::parse(target).unwrap(),
            &ExportOptions::default(),
        )
    }

    fn sql(e: &Export) -> String {
        e.statements.join(";\n")
    }

    #[test]
    fn checks_by_engine() {
        let def = with_checks(&[
            ("k_pos", "k > 0 AND k <=> k", true, true),
            ("c_like", "c LIKE 'a[b]%'", true, true),
        ]);
        let my = export_def(&def, "mysql:8.4");
        assert!(
            sql(&my).contains("CONSTRAINT `k_pos` CHECK (((`k` > 0) AND (`k` <=> `k`)))"),
            "{}",
            sql(&my)
        );
        let pg = export_def(&def, "postgresql:16");
        assert!(
            sql(&pg).contains(
                "CONSTRAINT \"k_pos\" CHECK (((\"k\" > 0) AND (\"k\" IS NOT DISTINCT FROM \"k\")))"
            ),
            "{}",
            sql(&pg)
        );
        assert!(
            sql(&pg).contains("(\"c\" LIKE 'a[b]%' ESCAPE '\\')"),
            "{}",
            sql(&pg)
        );
        let ora = export_def(&def, "oracle:19c");
        assert!(
            sql(&ora).contains("(DECODE(\"k\", \"k\", 1, 0) = 1)"),
            "{}",
            sql(&ora)
        );
        let ms = export_def(&def, "sqlserver:2019");
        assert!(
            sql(&ms).contains("([c] LIKE 'a\\[b]%' ESCAPE '\\')"),
            "{}",
            sql(&ms)
        );
        assert!(
            sql(&ms).contains("CASE WHEN [k] = [k] OR ([k] IS NULL AND [k] IS NULL)"),
            "{}",
            sql(&ms)
        );
        let ms22 = export_def(&def, "sqlserver:2022");
        assert!(
            sql(&ms22).contains("([k] IS NOT DISTINCT FROM [k])"),
            "{}",
            sql(&ms22)
        );
        let db2 = export_def(&def, "db2:11.5");
        assert!(
            sql(&db2).contains("CONSTRAINT \"c_like\" CHECK"),
            "{}",
            sql(&db2)
        );
    }

    #[test]
    fn not_enforced_by_engine() {
        let def = with_checks(&[("k_pos", "k > 0", false, false)]);
        assert!(sql(&export_def(&def, "mysql:8.4")).contains("CHECK ((`k` > 0)) NOT ENFORCED"));
        assert!(sql(&export_def(&def, "db2:11.5")).contains("CHECK ((\"k\" > 0)) NOT ENFORCED"));
        assert!(sql(&export_def(&def, "postgresql:18")).contains("NOT ENFORCED"));
        assert!(sql(&export_def(&def, "oracle:19c")).contains("CHECK ((\"k\" > 0)) DISABLE"));
        let ms = export_def(&def, "sqlserver:2019");
        assert_eq!(
            ms.statements.last().unwrap(),
            "ALTER TABLE [sbtest].[sbtest1] NOCHECK CONSTRAINT [k_pos]"
        );
        for t in ["postgresql:16", "mariadb:10.6"] {
            let e = export_def(&def, t);
            assert!(!sql(&e).contains("k_pos"), "{t}");
            assert!(e.warnings.iter().any(|w| w.contains("sin imponer")), "{t}");
        }
    }

    #[test]
    fn checks_warn_what_they_lose() {
        // Sin traducción exacta: fuera, con el motivo.
        let def = with_checks(&[("bits", "(k & 1) = 0", true, true)]);
        let e = export_def(&def, "postgresql:16");
        assert!(!sql(&e).contains("bits"));
        assert!(
            e.warnings
                .iter()
                .any(|w| w.contains("'bits' se deja fuera")),
            "{:?}",
            e.warnings
        );
        assert!(sql(&export_def(&def, "mysql:8.4")).contains("`bits`"));
        // Versiones que aceptan CHECK sin comprobarlo.
        let def = with_checks(&[("k_pos", "k > 0", true, true)]);
        for t in ["mysql:5.7", "mariadb:10.1"] {
            let e = export_def(&def, t);
            assert!(
                e.warnings.iter().any(|w| w.contains("no lo comprueba")),
                "{t}"
            );
        }
        assert!(
            export_def(&def, "mysql:8.0")
                .warnings
                .iter()
                .any(|w| w.contains("8.0.16"))
        );
        // Sin validar en origen.
        let def = with_checks(&[("k_pos", "k > 0", true, false)]);
        let e = export_def(&def, "oracle:19c");
        assert!(e.warnings.iter().any(|w| w.contains("no está validado")));
        // Nombres largos para Oracle 12.1.
        let long = "c".repeat(40);
        let def = with_checks(&[(long.as_str(), "k > 0", true, true)]);
        let e = export_def(&def, "oracle:12.1");
        assert!(e.warnings.iter().any(|w| w.contains("pasa de 30 bytes")));
        // Un texto vacío en Oracle es NULL.
        let def = with_checks(&[("c_ne", "c <> ''", true, true)]);
        let e = export_def(&def, "oracle:19c");
        assert!(
            e.warnings.iter().any(|w| w.contains("texto vacío")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn check_expressions_translate() {
        let def = with_checks(&[
            ("x", "k XOR k", true, true),
            (
                "d",
                "k DIV 2 >= 0 AND k MOD 3 <> 1 AND k / 2 < 9",
                true,
                true,
            ),
            (
                "f",
                "CONCAT(c, pad) IS NOT NULL AND (k IS TRUE)",
                true,
                true,
            ),
            ("i", "k IN (1, 2) AND k NOT BETWEEN 3 AND 4", true, true),
        ]);
        let pg = sql(&export_def(&def, "postgresql:16"));
        // XOR con la lógica de tres valores, y un número como condición con `<> 0`.
        assert!(pg.contains(
            "CONSTRAINT \"x\" CHECK ((((\"k\" <> 0) AND (NOT (\"k\" <> 0))) OR ((NOT (\"k\" <> 0)) AND (\"k\" <> 0))))"
        ), "{pg}");
        for t in ["postgresql:16", "oracle:19c", "sqlserver:2019", "db2:11.5"] {
            let e = export_def(&def, t);
            for name in ["x", "d", "f", "i"] {
                let quoted = Target::parse(t).unwrap().quote(name);
                assert!(
                    sql(&e).contains(&format!("CONSTRAINT {quoted} CHECK")),
                    "{t} {name}: {}\n{:?}",
                    sql(&e),
                    e.warnings
                );
            }
        }
    }

    /// `sbtest1` y una hija `hijas` cuya columna `k` apunta a su clave primaria.
    fn family(fk: impl FnOnce(&mut crate::def::ForeignKey)) -> (TableDef, TableDef) {
        let mut parent = sbtest();
        let mut child = sbtest();
        child.id = 2;
        child.name = "hijas".into();
        let mut f = crate::def::ForeignKey {
            name: "hijas_ibfk_1".into(),
            columns: vec![1],
            parent: parent.id,
            parent_index: parent.primary.id,
            on_delete: FkAction::Cascade,
            on_update: FkAction::SetDefault,
            enforced: true,
            trusted: true,
            created_by: 1,
        };
        fk(&mut f);
        parent.referenced_by = vec![crate::def::Referrer {
            child: 2,
            name: f.name.clone(),
        }];
        child.foreign_keys = vec![f];
        (parent, child)
    }

    fn export_family(fk: impl FnOnce(&mut crate::def::ForeignKey), target: &str) -> Export {
        let (p, c) = family(fk);
        export_tables(
            [&c, &p],
            &Target::parse(target).unwrap(),
            &ExportOptions::default(),
        )
    }

    #[test]
    fn foreign_keys_by_engine() {
        let e = export_family(|_| {}, "mysql:8.4");
        assert_eq!(
            e.statements.last().unwrap(),
            "ALTER TABLE `sbtest`.`hijas` ADD CONSTRAINT `hijas_ibfk_1` FOREIGN KEY (`k`) \
             REFERENCES `sbtest`.`sbtest1` (`id`) ON DELETE CASCADE ON UPDATE RESTRICT"
        );
        // Después de todas las tablas, aunque la hija vaya primero.
        let creates = e
            .statements
            .iter()
            .rposition(|s| s.starts_with("CREATE TABLE"))
            .unwrap();
        assert!(creates < e.statements.len() - 1);
        assert!(
            e.warnings
                .iter()
                .any(|w| w.contains("ON UPDATE SET DEFAULT; queda RESTRICT"))
        );
        let pg = export_family(|_| {}, "postgresql:16");
        assert!(
            pg.statements
                .last()
                .unwrap()
                .ends_with("ON DELETE CASCADE ON UPDATE SET DEFAULT")
        );
        let ora = export_family(|_| {}, "oracle:19c");
        assert!(
            ora.statements
                .last()
                .unwrap()
                .ends_with("(\"id\") ON DELETE CASCADE")
        );
        assert!(
            ora.warnings
                .iter()
                .any(|w| w.contains("ON UPDATE SET DEFAULT"))
        );
        let ms = export_family(|_| {}, "sqlserver:2019");
        assert!(
            ms.statements
                .last()
                .unwrap()
                .ends_with("ON DELETE CASCADE ON UPDATE SET DEFAULT")
        );
        assert!(!ms.warnings.iter().any(|w| w.contains("varios caminos")));
        // Una tabla que se apunta a sí misma con cascada: SQL Server la rechaza.
        let mut emp = sbtest();
        emp.foreign_keys = vec![crate::def::ForeignKey {
            name: "emp_ibfk_1".into(),
            columns: vec![1],
            parent: emp.id,
            parent_index: emp.primary.id,
            on_delete: FkAction::Cascade,
            on_update: FkAction::Restrict,
            enforced: true,
            trusted: true,
            created_by: 1,
        }];
        emp.referenced_by = vec![crate::def::Referrer {
            child: emp.id,
            name: "emp_ibfk_1".into(),
        }];
        let ms = export_tables(
            [&emp],
            &Target::parse("sqlserver:2019").unwrap(),
            &ExportOptions::default(),
        );
        assert!(ms.warnings.iter().any(|w| w.contains("varios caminos")));
        assert!(
            ms.statements
                .last()
                .unwrap()
                .contains("REFERENCES [sbtest].[sbtest1] ([id]) ON DELETE CASCADE")
        );
        let db2 = export_family(|f| f.on_delete = FkAction::SetDefault, "db2:11.5");
        assert!(db2.statements.last().unwrap().ends_with("(\"id\")"));
        assert_eq!(
            db2.warnings
                .iter()
                .filter(|w| w.contains("queda RESTRICT"))
                .count(),
            2
        );
    }

    #[test]
    fn foreign_key_actions_the_target_lacks_or_omits() {
        // Sin acción, MySQL y PostgreSQL escriben RESTRICT (su defecto es NO ACTION,
        // que en PostgreSQL puede diferirse); los demás no escriben nada.
        let plain = |f: &mut crate::def::ForeignKey| {
            f.on_delete = FkAction::Restrict;
            f.on_update = FkAction::NoAction;
        };
        for t in ["mysql:8.4", "mariadb:10.6", "postgresql:16"] {
            let e = export_family(plain, t);
            assert!(
                e.statements
                    .last()
                    .unwrap()
                    .ends_with(" ON DELETE RESTRICT ON UPDATE RESTRICT"),
                "{t}"
            );
            assert!(
                !e.warnings.iter().any(|w| w.contains("clave foránea")),
                "{t}"
            );
        }
        for t in ["oracle:19c", "sqlserver:2019", "db2:11.5"] {
            let e = export_family(plain, t);
            assert!(!e.statements.last().unwrap().contains(" ON "), "{t}");
            assert!(
                !e.warnings.iter().any(|w| w.contains("clave foránea")),
                "{t}"
            );
        }
        // Oracle y Db2 no tienen ON UPDATE CASCADE ni SET NULL.
        for t in ["oracle:19c", "db2:11.5"] {
            let e = export_family(|f| f.on_update = FkAction::Cascade, t);
            assert!(
                e.statements.last().unwrap().ends_with(" ON DELETE CASCADE"),
                "{t}"
            );
            assert!(
                e.warnings
                    .iter()
                    .any(|w| w.contains("ON UPDATE CASCADE; queda RESTRICT")),
                "{t}"
            );
        }
        // SQL Server: avisa si la madre tiene más de una hija o si la hija es madre a su vez.
        let ms = Target::parse("sqlserver:2019").unwrap();
        let (mut p, c) = family(|_| {});
        p.referenced_by.push(crate::def::Referrer {
            child: 3,
            name: "otras_ibfk_1".into(),
        });
        let e = export_tables([&p, &c], &ms, &ExportOptions::default());
        assert!(e.warnings.iter().any(|w| w.contains("varios caminos")));
        let (p, mut c) = family(|_| {});
        c.referenced_by.push(crate::def::Referrer {
            child: 3,
            name: "nietas_ibfk_1".into(),
        });
        let e = export_tables([&p, &c], &ms, &ExportOptions::default());
        assert!(e.warnings.iter().any(|w| w.contains("varios caminos")));
        // Sin cascadas no hay nada que avisar.
        let (mut p, mut c) = family(plain);
        p.referenced_by.push(crate::def::Referrer {
            child: 3,
            name: "otras_ibfk_1".into(),
        });
        c.referenced_by.push(crate::def::Referrer {
            child: 3,
            name: "nietas_ibfk_1".into(),
        });
        let e = export_tables([&p, &c], &ms, &ExportOptions::default());
        assert!(!e.warnings.iter().any(|w| w.contains("varios caminos")));
    }

    #[test]
    fn foreign_keys_not_enforced_or_untrusted() {
        let off = |f: &mut crate::def::ForeignKey| {
            f.enforced = false;
            f.trusted = false;
        };
        for t in ["mysql:8.4", "mariadb:10.6", "postgresql:16"] {
            let e = export_family(off, t);
            assert!(
                !e.statements.iter().any(|s| s.contains("FOREIGN KEY")),
                "{t}"
            );
            assert!(e.warnings.iter().any(|w| w.contains("sin imponer")), "{t}");
        }
        assert!(
            export_family(off, "postgresql:18")
                .statements
                .last()
                .unwrap()
                .ends_with("NOT ENFORCED")
        );
        assert!(
            export_family(off, "db2:11.5")
                .statements
                .last()
                .unwrap()
                .ends_with("NOT ENFORCED")
        );
        assert!(
            export_family(off, "oracle:19c")
                .statements
                .last()
                .unwrap()
                .ends_with(" DISABLE")
        );
        assert_eq!(
            export_family(off, "sqlserver:2019")
                .statements
                .last()
                .unwrap(),
            "ALTER TABLE [sbtest].[hijas] NOCHECK CONSTRAINT [hijas_ibfk_1]"
        );
        let later = |f: &mut crate::def::ForeignKey| f.trusted = false;
        assert!(
            export_family(later, "postgresql:16")
                .statements
                .last()
                .unwrap()
                .ends_with("NOT VALID")
        );
        assert!(
            export_family(later, "oracle:19c")
                .statements
                .last()
                .unwrap()
                .ends_with("ENABLE NOVALIDATE")
        );
        assert!(
            export_family(later, "sqlserver:2019")
                .statements
                .last()
                .unwrap()
                .contains("WITH NOCHECK ADD")
        );
        let my = export_family(later, "mysql:8.4");
        assert!(my.warnings.iter().any(|w| w.contains("no está validada")));
        // Sin la madre en la exportación, se deja fuera.
        let (_, c) = family(|_| {});
        let e = export_tables(
            [&c],
            &Target::parse("mysql:8.4").unwrap(),
            &ExportOptions::default(),
        );
        assert!(!e.statements.iter().any(|s| s.contains("FOREIGN KEY")));
        assert!(e.warnings.iter().any(|w| w.contains("no se exporta")));
    }
}
