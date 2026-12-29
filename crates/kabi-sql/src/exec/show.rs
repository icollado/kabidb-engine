//! `SHOW` e `information_schema`: el catálogo visto desde SQL. Ver "Diseño del hito
//! 6e". Todo sale del catálogo que ve la transacción.

use super::{Cx, ResultColumn, Run, auth, bind, fail, vars};
use crate::ast::{Show, VarScope};
use kabi_catalog::{
    Database, Engine, ExportOptions, FkAction, Index, TableDef, TableStats, Target,
    export_with_parents, privs,
};
use kabi_env::Disk;
use kabi_expr::{Coercibility, Ty};
use kabi_txn::TxnId;
use kabi_types::{Collation, ColumnType, Value};
use std::sync::Arc;

/// Esquema virtual con el catálogo.
pub(crate) const INFO: &str = "information_schema";

type Row = Vec<Value>;

fn s(v: impl Into<String>) -> Value {
    Value::Bytes(v.into().into_bytes())
}

fn n(v: usize) -> Value {
    Value::Int(v as i64)
}

fn yes(b: bool) -> Value {
    s(if b { "YES" } else { "NO" })
}

/// `true` si `text` casa con el patrón de `LIKE` (`%`, `_` y `\`), sin distinguir
/// mayúsculas.
pub(crate) fn like(pattern: &str, text: &str) -> bool {
    fn go(p: &[char], t: &[char]) -> bool {
        match p.split_first() {
            None => t.is_empty(),
            Some(('%', rest)) => (0..=t.len()).any(|i| go(rest, &t[i..])),
            Some(('_', rest)) => !t.is_empty() && go(rest, &t[1..]),
            Some(('\\', rest)) if !rest.is_empty() => {
                t.first() == Some(&rest[0]) && go(&rest[1..], &t[1..])
            }
            Some((c, rest)) => t.first() == Some(c) && go(rest, &t[1..]),
        }
    }
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    go(&p, &t)
}

fn matches(pattern: &Option<String>, text: &str) -> bool {
    pattern.as_deref().is_none_or(|p| like(p, text))
}

/// Las tablas sobre las que la sesión tiene algún permiso, por esquema y nombre.
fn defs<D: Disk>(db: &mut Database<D>, cx: &Cx<'_>, txn: TxnId) -> Run<Vec<Arc<TableDef>>> {
    let mut out = Vec::new();
    for (schema, name) in db.tables(txn)? {
        if auth::have(db, cx, txn, Some(&schema), Some(&name))? & privs::ALL != 0 {
            out.push(db.table(txn, &schema, &name)?);
        }
    }
    Ok(out)
}

/// Los esquemas en los que la sesión tiene algún permiso.
fn schemas<D: Disk>(db: &mut Database<D>, cx: &Cx<'_>, txn: TxnId) -> Run<Vec<String>> {
    let mut out = Vec::new();
    for schema in db.schemas(txn)? {
        if auth::sees_schema(db, cx, txn, &schema)? {
            out.push(schema);
        }
    }
    Ok(out)
}

/// Nombre del tipo en MySQL: el corto (`DATA_TYPE`) y el completo (`COLUMN_TYPE`).
fn type_name(ty: ColumnType) -> (&'static str, String) {
    use ColumnType::*;
    let int = |name: &'static str, unsigned: bool| {
        let full = if unsigned {
            format!("{name} unsigned")
        } else {
            name.to_string()
        };
        (name, full)
    };
    let timed = |name: &'static str, fsp: u8| {
        let full = if fsp > 0 {
            format!("{name}({fsp})")
        } else {
            name.to_string()
        };
        (name, full)
    };
    match ty {
        TinyInt { unsigned } => int("tinyint", unsigned),
        SmallInt { unsigned } => int("smallint", unsigned),
        MediumInt { unsigned } => int("mediumint", unsigned),
        Int { unsigned } => int("int", unsigned),
        BigInt { unsigned } => int("bigint", unsigned),
        Float => ("float", "float".to_string()),
        Double => ("double", "double".to_string()),
        Char { len, .. } => ("char", format!("char({len})")),
        VarChar { len, .. } => ("varchar", format!("varchar({len})")),
        Binary { len } => ("binary", format!("binary({len})")),
        VarBinary { len } => ("varbinary", format!("varbinary({len})")),
        Text { .. } => ("text", "text".to_string()),
        Blob => ("blob", "blob".to_string()),
        Decimal { precision, scale } => ("decimal", format!("decimal({precision},{scale})")),
        Date => ("date", "date".to_string()),
        DateTime { fsp } => timed("datetime", fsp),
        Timestamp { fsp } => timed("timestamp", fsp),
        Time { fsp } => timed("time", fsp),
        Year => ("year", "year".to_string()),
    }
}

fn collation_of(ty: ColumnType) -> Option<Collation> {
    match ty {
        ColumnType::Char { collation, .. }
        | ColumnType::VarChar { collation, .. }
        | ColumnType::Text { collation } => Some(collation),
        _ => None,
    }
}

/// Lo que `SHOW COLUMNS` e `information_schema.COLUMNS` cuentan de una columna.
struct ColumnInfo {
    name: String,
    ty: ColumnType,
    nullable: bool,
    /// `PRI`, `UNI`, `MUL` o vacío.
    key: &'static str,
    default: Option<String>,
    extra: &'static str,
}

/// Valor como lo enseña MySQL: sin comillas.
fn plain(v: &Value) -> Option<String> {
    Some(match v {
        Value::Null => return None,
        Value::Int(n) => n.to_string(),
        Value::UInt(n) => n.to_string(),
        Value::Double(x) => x.to_string(),
        Value::Decimal(d) => d.to_string(),
        Value::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        v => {
            let text = kabi_expr::literal(v)?.to_string();
            let inner = text.split('\'').nth(1).map(str::to_string);
            inner.unwrap_or(text)
        }
    })
}

fn columns(d: &TableDef) -> Vec<ColumnInfo> {
    d.visible()
        .map(|(phys, c)| {
            let first = |i: &Index| {
                i.columns
                    .first()
                    .is_some_and(|(p, _)| usize::from(*p) == phys)
            };
            let key = if d
                .primary
                .columns
                .iter()
                .any(|(p, _)| usize::from(*p) == phys)
            {
                "PRI"
            } else if d.secondary.iter().any(|i| i.unique && first(i)) {
                "UNI"
            } else if d.secondary.iter().any(first) {
                "MUL"
            } else {
                ""
            };
            let (default, extra) = match &c.default_expr {
                Some(e) => (Some(e.to_string()), "DEFAULT_GENERATED"),
                None if c.auto_increment => (None, "auto_increment"),
                None => (c.default.as_ref().and_then(plain), ""),
            };
            ColumnInfo {
                name: c.name.clone(),
                ty: c.ty,
                nullable: c.nullable,
                key,
                default,
                extra,
            }
        })
        .collect()
}

/// Índices de una tabla, el primario primero (si tiene columnas).
fn indexes(d: &TableDef) -> Vec<(&Index, bool)> {
    std::iter::once((&d.primary, true))
        .filter(|_| !d.hidden_key())
        .chain(d.secondary.iter().map(|i| (i, false)))
        .collect()
}

fn opt(v: Option<String>) -> Value {
    v.map_or(Value::Null, s)
}

/// Valores distintos de una columna, si la tabla está analizada.
fn distinct(stats: &Option<TableStats>, phys: u16) -> Value {
    stats
        .as_ref()
        .and_then(|st| st.column(phys))
        .map_or(Value::Null, |c| Value::Int(c.distinct as i64))
}

fn rule(a: FkAction) -> &'static str {
    match a {
        FkAction::Restrict => "RESTRICT",
        FkAction::NoAction => "NO ACTION",
        FkAction::Cascade => "CASCADE",
        FkAction::SetNull => "SET NULL",
        FkAction::SetDefault => "SET DEFAULT",
    }
}

/// Columnas de una tabla virtual: nombre y si es un entero.
type Shape = &'static [(&'static str, bool)];

const T: bool = false;
const I: bool = true;

const SCHEMATA: Shape = &[
    ("CATALOG_NAME", T),
    ("SCHEMA_NAME", T),
    ("DEFAULT_CHARACTER_SET_NAME", T),
    ("DEFAULT_COLLATION_NAME", T),
];
const TABLES: Shape = &[
    ("TABLE_CATALOG", T),
    ("TABLE_SCHEMA", T),
    ("TABLE_NAME", T),
    ("TABLE_TYPE", T),
    ("ENGINE", T),
    ("TABLE_ROWS", I),
    ("TABLE_COLLATION", T),
];
const COLUMNS: Shape = &[
    ("TABLE_CATALOG", T),
    ("TABLE_SCHEMA", T),
    ("TABLE_NAME", T),
    ("COLUMN_NAME", T),
    ("ORDINAL_POSITION", I),
    ("COLUMN_DEFAULT", T),
    ("IS_NULLABLE", T),
    ("DATA_TYPE", T),
    ("CHARACTER_MAXIMUM_LENGTH", I),
    ("NUMERIC_PRECISION", I),
    ("NUMERIC_SCALE", I),
    ("DATETIME_PRECISION", I),
    ("COLLATION_NAME", T),
    ("COLUMN_TYPE", T),
    ("COLUMN_KEY", T),
    ("EXTRA", T),
];
const STATISTICS: Shape = &[
    ("TABLE_CATALOG", T),
    ("TABLE_SCHEMA", T),
    ("TABLE_NAME", T),
    ("NON_UNIQUE", I),
    ("INDEX_SCHEMA", T),
    ("INDEX_NAME", T),
    ("SEQ_IN_INDEX", I),
    ("COLUMN_NAME", T),
    ("COLLATION", T),
    ("CARDINALITY", I),
    ("NULLABLE", T),
    ("INDEX_TYPE", T),
];
const TABLE_CONSTRAINTS: Shape = &[
    ("CONSTRAINT_CATALOG", T),
    ("CONSTRAINT_SCHEMA", T),
    ("CONSTRAINT_NAME", T),
    ("TABLE_SCHEMA", T),
    ("TABLE_NAME", T),
    ("CONSTRAINT_TYPE", T),
    ("ENFORCED", T),
];
const KEY_COLUMN_USAGE: Shape = &[
    ("CONSTRAINT_CATALOG", T),
    ("CONSTRAINT_SCHEMA", T),
    ("CONSTRAINT_NAME", T),
    ("TABLE_CATALOG", T),
    ("TABLE_SCHEMA", T),
    ("TABLE_NAME", T),
    ("COLUMN_NAME", T),
    ("ORDINAL_POSITION", I),
    ("POSITION_IN_UNIQUE_CONSTRAINT", I),
    ("REFERENCED_TABLE_SCHEMA", T),
    ("REFERENCED_TABLE_NAME", T),
    ("REFERENCED_COLUMN_NAME", T),
];
const REFERENTIAL_CONSTRAINTS: Shape = &[
    ("CONSTRAINT_CATALOG", T),
    ("CONSTRAINT_SCHEMA", T),
    ("CONSTRAINT_NAME", T),
    ("UNIQUE_CONSTRAINT_SCHEMA", T),
    ("UNIQUE_CONSTRAINT_NAME", T),
    ("UPDATE_RULE", T),
    ("DELETE_RULE", T),
    ("TABLE_NAME", T),
    ("REFERENCED_TABLE_NAME", T),
    // Propia de KabiDB: si todas las filas hijas tienen madre.
    ("TRUSTED", T),
];
const USER_PRIVILEGES: Shape = &[
    ("GRANTEE", T),
    ("TABLE_CATALOG", T),
    ("PRIVILEGE_TYPE", T),
    ("IS_GRANTABLE", T),
    // Propias de KabiDB: si es un rol y si está bloqueada a mano.
    ("IS_ROLE", T),
    ("ACCOUNT_LOCKED", T),
];
const CHECK_CONSTRAINTS: Shape = &[
    ("CONSTRAINT_CATALOG", T),
    ("CONSTRAINT_SCHEMA", T),
    ("CONSTRAINT_NAME", T),
    ("CHECK_CLAUSE", T),
];

/// Tabla de `information_schema`: sus columnas y sus filas.
pub(crate) type InfoTable = (Vec<(String, ColumnType)>, Vec<Row>);

/// Columnas y filas de la tabla `name` de `information_schema`; `None` si no existe.
pub(crate) fn info_table<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    name: &str,
) -> Run<Option<InfoTable>> {
    let def = || s("def");
    let col_name = |d: &TableDef, phys: u16| s(d.columns[usize::from(phys)].name.clone());
    let mut rows: Vec<Row> = Vec::new();
    let shape = match name.to_ascii_uppercase().as_str() {
        "SCHEMATA" => {
            let mut names = schemas(db, cx, txn)?;
            names.push(INFO.to_string());
            names.sort();
            for schema in names {
                rows.push(vec![
                    def(),
                    s(schema),
                    s("utf8mb4"),
                    s("utf8mb4_0900_ai_ci"),
                ]);
            }
            SCHEMATA
        }
        "TABLES" => {
            for d in defs(db, cx, txn)? {
                let stats = db.table_stats(txn, &d)?;
                rows.push(vec![
                    def(),
                    s(d.schema.clone()),
                    s(d.name.clone()),
                    s("BASE TABLE"),
                    s("KabiDB"),
                    stats.map_or(Value::Null, |st| Value::Int(st.rows as i64)),
                    s("utf8mb4_0900_ai_ci"),
                ]);
            }
            TABLES
        }
        "COLUMNS" => {
            for d in defs(db, cx, txn)? {
                for (i, c) in columns(&d).into_iter().enumerate() {
                    use ColumnType::*;
                    let (data, full) = type_name(c.ty);
                    let len = match c.ty {
                        Char { len, .. }
                        | VarChar { len, .. }
                        | Binary { len }
                        | VarBinary { len } => n(usize::from(len)),
                        _ => Value::Null,
                    };
                    let (precision, scale) = match c.ty {
                        Decimal { precision, scale } => {
                            (n(usize::from(precision)), n(usize::from(scale)))
                        }
                        TinyInt { .. } => (n(3), n(0)),
                        SmallInt { .. } => (n(5), n(0)),
                        MediumInt { .. } => (n(7), n(0)),
                        Int { .. } => (n(10), n(0)),
                        BigInt { unsigned } => (n(if unsigned { 20 } else { 19 }), n(0)),
                        _ => (Value::Null, Value::Null),
                    };
                    let fsp = match c.ty {
                        DateTime { fsp } | Timestamp { fsp } | Time { fsp } => n(usize::from(fsp)),
                        _ => Value::Null,
                    };
                    rows.push(vec![
                        def(),
                        s(d.schema.clone()),
                        s(d.name.clone()),
                        s(c.name),
                        n(i + 1),
                        opt(c.default),
                        yes(c.nullable),
                        s(data),
                        len,
                        precision,
                        scale,
                        fsp,
                        opt(collation_of(c.ty).map(|c| c.name().to_string())),
                        s(full),
                        s(c.key),
                        s(c.extra),
                    ]);
                }
            }
            COLUMNS
        }
        "STATISTICS" => {
            for d in defs(db, cx, txn)? {
                let stats = db.table_stats(txn, &d)?;
                for (idx, primary) in indexes(&d) {
                    for (seq, (phys, desc)) in idx.columns.iter().enumerate() {
                        let c = &d.columns[usize::from(*phys)];
                        rows.push(vec![
                            def(),
                            s(d.schema.clone()),
                            s(d.name.clone()),
                            n(usize::from(!(primary || idx.unique))),
                            s(d.schema.clone()),
                            s(idx.name.clone()),
                            n(seq + 1),
                            s(c.name.clone()),
                            s(if *desc { "D" } else { "A" }),
                            distinct(&stats, *phys),
                            s(if c.nullable { "YES" } else { "" }),
                            s("BTREE"),
                        ]);
                    }
                }
            }
            STATISTICS
        }
        "TABLE_CONSTRAINTS" => {
            for d in defs(db, cx, txn)? {
                let mut add = |name: &str, kind: &str, enforced: bool| {
                    rows.push(vec![
                        def(),
                        s(d.schema.clone()),
                        s(name),
                        s(d.schema.clone()),
                        s(d.name.clone()),
                        s(kind),
                        yes(enforced),
                    ]);
                };
                for (idx, primary) in indexes(&d) {
                    if primary {
                        add("PRIMARY", "PRIMARY KEY", true);
                    } else if idx.unique {
                        add(&idx.name, "UNIQUE", true);
                    }
                }
                for f in &d.foreign_keys {
                    add(&f.name, "FOREIGN KEY", f.enforced);
                }
                for c in &d.checks {
                    add(&c.name, "CHECK", c.enforced);
                }
            }
            TABLE_CONSTRAINTS
        }
        "KEY_COLUMN_USAGE" => {
            let all = defs(db, cx, txn)?;
            for d in &all {
                for (idx, primary) in indexes(d) {
                    if !(primary || idx.unique) {
                        continue;
                    }
                    for (seq, (phys, _)) in idx.columns.iter().enumerate() {
                        rows.push(vec![
                            def(),
                            s(d.schema.clone()),
                            s(idx.name.clone()),
                            def(),
                            s(d.schema.clone()),
                            s(d.name.clone()),
                            col_name(d, *phys),
                            n(seq + 1),
                            Value::Null,
                            Value::Null,
                            Value::Null,
                            Value::Null,
                        ]);
                    }
                }
                for f in &d.foreign_keys {
                    let Some(p) = all.iter().find(|p| p.id == f.parent) else {
                        continue;
                    };
                    let Some(pi) = p.index_by_id(f.parent_index) else {
                        continue;
                    };
                    for (seq, (phys, (pphys, _))) in f.columns.iter().zip(&pi.columns).enumerate() {
                        rows.push(vec![
                            def(),
                            s(d.schema.clone()),
                            s(f.name.clone()),
                            def(),
                            s(d.schema.clone()),
                            s(d.name.clone()),
                            col_name(d, *phys),
                            n(seq + 1),
                            n(seq + 1),
                            s(p.schema.clone()),
                            s(p.name.clone()),
                            col_name(p, *pphys),
                        ]);
                    }
                }
            }
            KEY_COLUMN_USAGE
        }
        "REFERENTIAL_CONSTRAINTS" => {
            let all = defs(db, cx, txn)?;
            for d in &all {
                for f in &d.foreign_keys {
                    let Some(p) = all.iter().find(|p| p.id == f.parent) else {
                        continue;
                    };
                    let unique = p.index_by_id(f.parent_index).map(|i| i.name.clone());
                    rows.push(vec![
                        def(),
                        s(d.schema.clone()),
                        s(f.name.clone()),
                        s(p.schema.clone()),
                        opt(unique),
                        s(rule(f.on_update)),
                        s(rule(f.on_delete)),
                        s(d.name.clone()),
                        s(p.name.clone()),
                        yes(f.trusted),
                    ]);
                }
            }
            REFERENTIAL_CONSTRAINTS
        }
        "USER_PRIVILEGES" => {
            for p in auth::user_privileges(db, cx, txn)? {
                rows.push(vec![
                    s(p.grantee),
                    def(),
                    s(p.privilege),
                    s(if p.grantable { "YES" } else { "NO" }),
                    s(if p.role { "YES" } else { "NO" }),
                    s(if p.locked { "YES" } else { "NO" }),
                ]);
            }
            USER_PRIVILEGES
        }
        "CHECK_CONSTRAINTS" => {
            for d in defs(db, cx, txn)? {
                for c in &d.checks {
                    rows.push(vec![
                        def(),
                        s(d.schema.clone()),
                        s(c.name.clone()),
                        s(c.expr.to_string()),
                    ]);
                }
            }
            CHECK_CONSTRAINTS
        }
        _ => return Ok(None),
    };
    let text = ColumnType::VarChar {
        len: u16::MAX,
        collation: Collation::Utf8mb4AiCi,
    };
    let int = ColumnType::BigInt { unsigned: false };
    let cols = shape
        .iter()
        .map(|(name, is_int)| (name.to_string(), if *is_int { int } else { text }))
        .collect();
    Ok(Some((cols, rows)))
}

/// Resultado de un `SHOW`: nombres de columna (los que acaban en `#` son enteros) y
/// filas.
fn result(names: &[&str], rows: Vec<Row>) -> (Vec<ResultColumn>, Vec<Row>) {
    let columns = names
        .iter()
        .map(|name| match name.strip_suffix('#') {
            Some(name) => ResultColumn {
                name: name.to_string(),
                ty: Ty::Int,
                origin: None,
            },
            None => ResultColumn {
                name: name.to_string(),
                ty: Ty::Str(Collation::Utf8mb4AiCi, Coercibility::Implicit),
                origin: None,
            },
        })
        .collect();
    (columns, rows)
}

/// Texto de un valor de una variable.
fn shown(v: &Value) -> Value {
    match v {
        Value::Int(n) => s(n.to_string()),
        v => v.clone(),
    }
}

pub(crate) fn show<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    what: &Show,
) -> Run<(Vec<ResultColumn>, Vec<Row>)> {
    Ok(match what {
        Show::Databases { like: pattern } => {
            let mut names = schemas(db, cx, txn)?;
            names.push(INFO.to_string());
            names.sort();
            let rows = names
                .into_iter()
                .filter(|x| matches(pattern, x))
                .map(|x| vec![s(x)])
                .collect();
            result(&["Database"], rows)
        }
        Show::Tables {
            schema,
            like: pattern,
        } => {
            let schema = cx.schema_of(schema)?;
            // Un esquema que no se ve es un esquema que no existe.
            if !schemas(db, cx, txn)?.contains(&schema) {
                // `ER_BAD_DB_ERROR`.
                return Err(fail(1049, format!("esquema desconocido '{schema}'")));
            }
            let rows = defs(db, cx, txn)?
                .into_iter()
                .filter(|d| d.schema == schema && matches(pattern, &d.name))
                .map(|d| vec![s(d.name.clone())])
                .collect();
            let title = format!("Tables_in_{schema}");
            result(&[title.as_str()], rows)
        }
        Show::Columns(t) => {
            let (_, d) = bind::table_of(db, cx, txn, t, 0)?;
            let rows = columns(&d)
                .into_iter()
                .map(|c| {
                    vec![
                        s(c.name),
                        s(type_name(c.ty).1),
                        yes(c.nullable),
                        s(c.key),
                        opt(c.default),
                        s(c.extra),
                    ]
                })
                .collect();
            result(&["Field", "Type", "Null", "Key", "Default", "Extra"], rows)
        }
        Show::Index(t) => {
            let (_, d) = bind::table_of(db, cx, txn, t, 0)?;
            let stats = db.table_stats(txn, &d)?;
            let mut rows = Vec::new();
            for (idx, primary) in indexes(&d) {
                for (seq, (phys, desc)) in idx.columns.iter().enumerate() {
                    let c = &d.columns[usize::from(*phys)];
                    rows.push(vec![
                        s(d.name.clone()),
                        n(usize::from(!(primary || idx.unique))),
                        s(idx.name.clone()),
                        n(seq + 1),
                        s(c.name.clone()),
                        s(if *desc { "D" } else { "A" }),
                        distinct(&stats, *phys),
                        Value::Null,
                        Value::Null,
                        s(if c.nullable { "YES" } else { "" }),
                        s("BTREE"),
                        s(""),
                        s(""),
                        s("YES"),
                        Value::Null,
                    ]);
                }
            }
            result(
                &[
                    "Table",
                    "Non_unique#",
                    "Key_name",
                    "Seq_in_index#",
                    "Column_name",
                    "Collation",
                    "Cardinality#",
                    "Sub_part#",
                    "Packed",
                    "Null",
                    "Index_type",
                    "Comment",
                    "Index_comment",
                    "Visible",
                    "Expression",
                ],
                rows,
            )
        }
        Show::CreateTable(t) => {
            let (_, d) = bind::table_of(db, cx, txn, t, 0)?;
            let all = defs(db, cx, txn)?;
            let opts = ExportOptions {
                qualify: false,
                ..ExportOptions::default()
            };
            let target = Target::new(Engine::MySql, 8, 4);
            let e = export_with_parents(&d, all.iter().map(|x| &**x), &target, &opts);
            let rows = vec![vec![s(d.name.clone()), s(e.statements.join(";\n"))]];
            result(&["Table", "Create Table"], rows)
        }
        Show::Variables {
            scope,
            like: pattern,
        } => {
            let mut rows = Vec::new();
            for v in vars::VARS {
                if !matches(pattern, v.name) {
                    continue;
                }
                let value = match scope {
                    VarScope::Global => v.initial(),
                    _ => vars::get(cx.s, v.name)?,
                };
                rows.push(vec![s(v.name), shown(&value)]);
            }
            result(&["Variable_name", "Value"], rows)
        }
        Show::Warnings => {
            let rows =
                cx.s.warnings
                    .iter()
                    .map(|w| vec![s("Warning"), n(usize::from(w.code)), s(w.message.clone())])
                    .collect();
            result(&["Level", "Code#", "Message"], rows)
        }
        Show::Grants(whom) => auth::show_grants(db, cx, txn, whom)?,
        Show::Processlist { full } => {
            let others = match cx.watch.borrow_mut().as_mut() {
                Some(watch) => watch.processes(),
                None => Vec::new(),
            };
            processlist(db, cx, txn, *full, others)?
        }
        Show::RecycleBin => {
            // Lo que se puede recuperar o purgar: hace falta `DROP` en su esquema.
            let mut rows = Vec::new();
            for e in db.recycle_bin(txn)? {
                if auth::have(db, cx, txn, Some(&e.schema), None)? & privs::DROP != 0 {
                    rows.push(vec![s(e.schema), s(e.name), Value::Int(e.seq as i64)]);
                }
            }
            result(&["Schema", "Table", "Dropped#"], rows)
        }
    })
}

/// `SHOW [FULL] PROCESSLIST`. Ver "Diseño del hito 14". Una sesión ve sus conexiones
/// y, con `CREATE USER` en `*.*`, todas: lo mismo que puede cortar con `KILL`.
pub(crate) fn processlist<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    full: bool,
    others: Vec<super::Process>,
) -> Run<(Vec<ResultColumn>, Vec<Row>)> {
    let all = auth::have(db, cx, txn, None, None)? & privs::CREATE_USER != 0;
    let text = |sql: &str| match full {
        true => sql.to_string(),
        false => sql.chars().take(super::INFO_SHOWN).collect(),
    };
    let own = if full {
        "SHOW FULL PROCESSLIST"
    } else {
        "SHOW PROCESSLIST"
    };
    let host = cx.s.user.rsplit_once('@').map_or("", |(_, h)| h);
    let mut rows = vec![(
        cx.s.id,
        vec![
            Value::Int(cx.s.id as i64),
            s(cx.s.account.0.clone()),
            s(host),
            cx.s.schema.clone().map_or(Value::Null, s),
            s("Query"),
            n(0),
            s("ejecutando"),
            s(own),
        ],
    )];
    for p in others {
        let seen = match &p.account {
            Some(a) => all || *a == cx.s.account,
            None => all,
        };
        if !seen || p.id == cx.s.id {
            continue;
        }
        use super::Doing;
        let (user, command, state, info) = match (&p.account, &p.doing) {
            (None, _) => ("unauthenticated user", "Connect", "entrando", None),
            (Some(a), Doing::Waiting(sql)) => (
                a.0.as_str(),
                "Query",
                "esperando un bloqueo",
                // Lo que lleva una contraseña no se enseña.
                sql.as_deref().and_then(super::discreet).map(text),
            ),
            (Some(a), Doing::Running(sql)) => (
                a.0.as_str(),
                "Query",
                "ejecutando",
                sql.as_deref().map(text),
            ),
            (Some(a), Doing::Idle) => (a.0.as_str(), "Sleep", "", None),
        };
        rows.push((
            p.id,
            vec![
                Value::Int(p.id as i64),
                s(user),
                s(p.host.clone()),
                p.schema.clone().map_or(Value::Null, s),
                s(command),
                Value::Int(i64::try_from(p.seconds).unwrap_or(i64::MAX)),
                s(state),
                info.map_or(Value::Null, s),
            ],
        ));
    }
    rows.sort_by_key(|(id, _)| *id);
    let rows = rows.into_iter().map(|(_, r)| r).collect();
    Ok(result(
        &[
            "Id#", "User", "Host", "db", "Command", "Time#", "State", "Info",
        ],
        rows,
    ))
}
