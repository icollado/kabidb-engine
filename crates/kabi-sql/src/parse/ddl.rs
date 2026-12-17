//! `CREATE`, `DROP`, `ALTER` y las sentencias propias (`FLASHBACK`, `PURGE`, `EXPORT`).

use super::{
    P, Res, Stored, coded, eat_any, eat_kws, name, name_list, object_name, plain, string,
    unsupported, word,
};
use crate::ast::{
    AlterAction, ColumnDef, CreateTable, DataType, Export, KeyPart, ObjectName, PlainExpr,
    Statement, TableConstraint, TableOption,
};
use kabi_catalog::FkAction;
use kabi_expr::{CONNECTION_COLLATION, Expr, LEVEL_UNARY, Lit, Tok};
use kabi_types::{Collation, ColumnType};

/// Juego de caracteres por su nombre: da su colación por defecto.
pub(crate) fn charset(p: &mut P) -> Res<Collation> {
    let n = match p.peek() {
        Tok::Lit(Lit::Str(_)) => string(p)?,
        Tok::Word(_) | Tok::Quoted(_) => super::name_any(p)?,
        _ => return Err(p.syntax("se esperaba un juego de caracteres")),
    };
    match n.to_ascii_lowercase().as_str() {
        "utf8mb4" => Ok(Collation::Utf8mb4AiCi),
        "binary" => Ok(Collation::Binary),
        "utf8" | "utf8mb3" => {
            p.state
                .warnings
                .push(format!("el juego de caracteres {n} se guarda como utf8mb4"));
            Ok(Collation::Utf8mb4AiCi)
        }
        // `ER_UNKNOWN_CHARACTER_SET`.
        _ => Err(coded(
            p,
            1115,
            format!("juego de caracteres desconocido: '{}'", short(&n)),
        )),
    }
}

/// Colación por su nombre.
pub(crate) fn collation(p: &mut P) -> Res<Collation> {
    let n = match p.peek() {
        Tok::Lit(Lit::Str(_)) => string(p)?,
        Tok::Word(_) | Tok::Quoted(_) => super::name_any(p)?,
        _ => return Err(p.syntax("se esperaba una colación")),
    };
    // `ER_UNKNOWN_COLLATION`.
    kabi_expr::collation_by_name(&n)
        .ok_or_else(|| coded(p, 1273, format!("colación desconocida: '{}'", short(&n))))
}

fn short(s: &str) -> String {
    s.chars().take(64).collect()
}

/// `[=] `.
fn eq(p: &mut P) {
    p.eat_op("=");
}

pub(crate) fn if_not_exists(p: &mut P) -> Res<bool> {
    if p.eat_kw("IF") {
        p.expect_kw("NOT")?;
        p.expect_kw("EXISTS")?;
        return Ok(true);
    }
    Ok(false)
}

pub(crate) fn if_exists(p: &mut P) -> Res<bool> {
    if p.eat_kw("IF") {
        p.expect_kw("EXISTS")?;
        return Ok(true);
    }
    Ok(false)
}

pub(crate) fn create(p: &mut P) -> Res<Statement> {
    p.bump();
    let w = word(p).unwrap_or_default();
    match w.as_str() {
        "USER" => super::acl::create(p, false),
        "ROLE" => super::acl::create(p, true),
        "DATABASE" | "SCHEMA" => {
            p.bump();
            let if_not_exists = if_not_exists(p)?;
            let name = name(p)?;
            let mut coll = None;
            loop {
                p.eat_kw("DEFAULT");
                if p.eat_kw("COLLATE") {
                    eq(p);
                    coll = Some(collation(p)?);
                } else if p.eat_kw("CHARSET") || eat_kws(p, &["CHARACTER", "SET"]) {
                    eq(p);
                    let c = charset(p)?;
                    coll.get_or_insert(c);
                } else if p.is_kw("ENCRYPTION") {
                    return Err(unsupported(p, "ENCRYPTION en CREATE DATABASE"));
                } else {
                    break;
                }
            }
            Ok(Statement::CreateSchema {
                name,
                if_not_exists,
                collation: coll,
            })
        }
        "TABLE" => {
            p.bump();
            create_table(p)
        }
        "UNIQUE" | "INDEX" => {
            let unique = p.eat_kw("UNIQUE");
            p.expect_kw("INDEX")?;
            let name = name(p)?;
            using(p)?;
            p.expect_kw("ON")?;
            let table = object_name(p)?;
            let columns = key_parts(p)?;
            index_options(p)?;
            loop {
                if eat_any(p, &["ALGORITHM", "LOCK"]) {
                    eq(p);
                    p.bump();
                } else {
                    break;
                }
            }
            Ok(Statement::CreateIndex {
                name,
                unique,
                table,
                columns,
            })
        }
        "" => Err(p.syntax("se esperaba qué crear")),
        _ => Err(unsupported(p, &format!("CREATE {w}"))),
    }
}

fn create_table(p: &mut P) -> Res<Statement> {
    let if_not_exists = if_not_exists(p)?;
    let table = object_name(p)?;
    if p.is_kw("LIKE") || p.is_kw("AS") || p.is_kw("SELECT") {
        return Err(unsupported(p, "CREATE TABLE ... LIKE y ... SELECT"));
    }
    p.expect_op("(")?;
    if p.is_kw("LIKE") {
        return Err(unsupported(p, "CREATE TABLE ... LIKE"));
    }
    let mut columns = Vec::new();
    let mut constraints = Vec::new();
    loop {
        if let Some(c) = table_constraint(p, &table)? {
            constraints.push(c);
        } else {
            columns.push(column_def(p, &table, &mut constraints)?);
        }
        if !p.eat_op(",") {
            break;
        }
    }
    p.expect_op(")")?;
    let options = table_options(p)?;
    if p.is_kw("PARTITION") {
        return Err(unsupported(p, "PARTITION BY"));
    }
    if p.is_kw("AS") || p.is_kw("SELECT") || p.is_kw("IGNORE") || p.is_kw("REPLACE") {
        return Err(unsupported(p, "CREATE TABLE ... SELECT"));
    }
    Ok(Statement::CreateTable(CreateTable {
        name: table,
        if_not_exists,
        columns,
        constraints,
        options,
    }))
}

/// Valor de una opción sin efecto, como texto.
fn option_value(p: &mut P) -> Res<String> {
    match p.bump() {
        Tok::Word(w) | Tok::Quoted(w) => Ok(w),
        Tok::Lit(Lit::Str(s)) => Ok(s),
        Tok::Lit(l @ (Lit::Int(_) | Lit::UInt(_))) => Ok(l.to_string()),
        _ => Err(p.syntax("se esperaba el valor de la opción")),
    }
}

fn table_options(p: &mut P) -> Res<Vec<TableOption>> {
    let mut out = Vec::new();
    loop {
        p.eat_op(",");
        p.eat_kw("DEFAULT");
        let Some(w) = word(p) else { break };
        match w.as_str() {
            "ENGINE" => {
                p.bump();
                eq(p);
                let e = option_value(p)?;
                match e.to_ascii_uppercase().as_str() {
                    "INNODB" => {}
                    "MYISAM" | "MEMORY" | "HEAP" | "ARIA" | "CSV" | "ARCHIVE" | "MRG_MYISAM" => {
                        p.state.warnings.push(format!(
                            "el motor {} no existe: la tabla es transaccional",
                            short(&e)
                        ));
                    }
                    // `ER_UNKNOWN_STORAGE_ENGINE`.
                    _ => {
                        return Err(coded(
                            p,
                            1286,
                            format!("motor desconocido: '{}'", short(&e)),
                        ));
                    }
                }
                out.push(TableOption::Engine(e));
            }
            "CHARSET" => {
                p.bump();
                eq(p);
                out.push(TableOption::Collation(charset(p)?));
            }
            "CHARACTER" => {
                p.bump();
                p.expect_kw("SET")?;
                eq(p);
                out.push(TableOption::Collation(charset(p)?));
            }
            "COLLATE" => {
                p.bump();
                eq(p);
                out.push(TableOption::Collation(collation(p)?));
            }
            "AUTO_INCREMENT" => {
                p.bump();
                eq(p);
                out.push(TableOption::AutoIncrement(p.uint()?));
            }
            "COMMENT" => {
                p.bump();
                eq(p);
                out.push(TableOption::Comment(string(p)?));
            }
            "ROW_FORMAT" | "STATS_PERSISTENT" | "STATS_AUTO_RECALC" | "STATS_SAMPLE_PAGES"
            | "KEY_BLOCK_SIZE" | "PACK_KEYS" | "CHECKSUM" | "DELAY_KEY_WRITE"
            | "AVG_ROW_LENGTH" | "MAX_ROWS" | "MIN_ROWS" | "ENCRYPTION" | "COMPRESSION" => {
                p.bump();
                eq(p);
                let v = option_value(p)?;
                p.state
                    .warnings
                    .push(format!("la opción {w} no tiene efecto"));
                out.push(TableOption::Ignored(w, v));
            }
            "TABLESPACE" | "DATA" | "INDEX" | "UNION" | "INSERT_METHOD" | "CONNECTION"
            | "SECONDARY_ENGINE" | "AUTOEXTEND_SIZE" | "ENGINE_ATTRIBUTE" => {
                return Err(unsupported(p, &format!("la opción de tabla {w}")));
            }
            _ => break,
        }
    }
    Ok(out)
}

/// `[USING BTREE|HASH]`.
fn using(p: &mut P) -> Res<()> {
    if p.eat_kw("USING") {
        match word(p).as_deref() {
            Some("BTREE") => {}
            Some("HASH") => p
                .state
                .warnings
                .push("USING HASH: el índice es un árbol B, como en InnoDB".to_string()),
            _ => return Err(p.syntax("se esperaba BTREE o HASH")),
        }
        p.bump();
    }
    Ok(())
}

/// Opciones tras las columnas de un índice.
fn index_options(p: &mut P) -> Res<()> {
    loop {
        if p.is_kw("USING") {
            using(p)?;
        } else if p.eat_kw("COMMENT") {
            string(p)?;
        } else if p.eat_kw("VISIBLE") {
        } else if p.eat_kw("KEY_BLOCK_SIZE") {
            eq(p);
            p.uint()?;
        } else if p.is_kw("INVISIBLE") {
            return Err(unsupported(p, "los índices invisibles"));
        } else if p.is_kw("WITH") {
            return Err(unsupported(p, "WITH PARSER"));
        } else {
            return Ok(());
        }
    }
}

/// `(columna [ASC|DESC], ...)`.
fn key_parts(p: &mut P) -> Res<Vec<KeyPart>> {
    p.expect_op("(")?;
    let mut out = Vec::new();
    loop {
        if p.is_op("(") {
            return Err(unsupported(p, "los índices sobre expresiones"));
        }
        let column = name(p)?;
        if p.is_op("(") {
            return Err(unsupported(p, "los índices sobre un prefijo de la columna"));
        }
        let desc = if p.eat_kw("DESC") {
            true
        } else {
            p.eat_kw("ASC");
            false
        };
        out.push(KeyPart { column, desc });
        if !p.eat_op(",") {
            break;
        }
    }
    p.expect_op(")")?;
    Ok(out)
}

/// `[NOT] ENFORCED`, si lo hay; por defecto, `ENFORCED`.
fn enforced(p: &mut P) -> Res<bool> {
    if p.is_kw("NOT") && matches!(p.peek2(), Tok::Word(w) if w.eq_ignore_ascii_case("ENFORCED")) {
        p.bump();
        p.bump();
        return Ok(false);
    }
    p.eat_kw("ENFORCED");
    Ok(true)
}

/// `CHECK (expr) [[NOT] ENFORCED]`, con el cursor tras `CHECK`.
fn check(p: &mut P, table: &ObjectName, name: Option<String>) -> Res<TableConstraint> {
    p.expect_op("(")?;
    let pos = p.pos();
    let e = super::expr(p)?;
    p.expect_op(")")?;
    let expr = plain(p, pos, e, Stored::Check(table))?;
    Ok(TableConstraint::Check {
        name,
        expr,
        enforced: enforced(p)?,
    })
}

fn fk_action(p: &mut P) -> Res<FkAction> {
    if p.eat_kw("RESTRICT") {
        Ok(FkAction::Restrict)
    } else if p.eat_kw("CASCADE") {
        Ok(FkAction::Cascade)
    } else if eat_kws(p, &["SET", "NULL"]) {
        Ok(FkAction::SetNull)
    } else if eat_kws(p, &["SET", "DEFAULT"]) {
        Ok(FkAction::SetDefault)
    } else if eat_kws(p, &["NO", "ACTION"]) {
        Ok(FkAction::NoAction)
    } else {
        Err(p.syntax("se esperaba RESTRICT, CASCADE, SET NULL, SET DEFAULT o NO ACTION"))
    }
}

/// `REFERENCES madre (columnas) [MATCH SIMPLE] [ON DELETE a] [ON UPDATE a] [[NOT]
/// ENFORCED]`, con el cursor tras `REFERENCES`.
fn references(p: &mut P, name: Option<String>, columns: Vec<String>) -> Res<TableConstraint> {
    let parent = object_name(p)?;
    let parent_columns = name_list(p)?;
    if p.eat_kw("MATCH") {
        match word(p).as_deref() {
            Some("SIMPLE") => {
                p.bump();
            }
            // MySQL los acepta y los ignora; aquí no se pierde nada en silencio.
            Some(w @ ("FULL" | "PARTIAL")) => return Err(unsupported(p, &format!("MATCH {w}"))),
            _ => return Err(p.syntax("se esperaba SIMPLE")),
        }
    }
    let (mut on_delete, mut on_update) = (None, None);
    while p.is_kw("ON") {
        let slot = match p.peek2() {
            Tok::Word(w) if w.eq_ignore_ascii_case("DELETE") => &mut on_delete,
            Tok::Word(w) if w.eq_ignore_ascii_case("UPDATE") => &mut on_update,
            _ => return Err(p.syntax("se esperaba ON DELETE u ON UPDATE")),
        };
        if slot.is_some() {
            return Err(p.syntax("acción repetida"));
        }
        p.bump();
        p.bump();
        *slot = Some(fk_action(p)?);
    }
    Ok(TableConstraint::ForeignKey {
        name,
        columns,
        parent,
        parent_columns,
        on_delete: on_delete.unwrap_or(FkAction::Restrict),
        on_update: on_update.unwrap_or(FkAction::Restrict),
        enforced: enforced(p)?,
    })
}

/// Nombre opcional de un índice: lo hay si no sigue `(` ni `USING`.
fn index_name(p: &mut P) -> Res<Option<String>> {
    if p.is_op("(") || p.is_kw("USING") {
        return Ok(None);
    }
    Ok(Some(name(p)?))
}

/// Restricción o índice de tabla, si el cursor está en uno (si no, es una columna).
fn table_constraint(p: &mut P, table: &ObjectName) -> Res<Option<TableConstraint>> {
    let mut constraint = None;
    let named = p.is_kw("CONSTRAINT");
    if named {
        p.bump();
        if !matches!(
            word(p).as_deref(),
            Some("PRIMARY" | "UNIQUE" | "FOREIGN" | "CHECK")
        ) {
            constraint = Some(name(p)?);
        }
    }
    let w = word(p).unwrap_or_default();
    Ok(Some(match w.as_str() {
        "PRIMARY" => {
            p.bump();
            p.expect_kw("KEY")?;
            using(p)?;
            let parts = key_parts(p)?;
            index_options(p)?;
            TableConstraint::PrimaryKey(parts)
        }
        "UNIQUE" => {
            p.bump();
            eat_any(p, &["KEY", "INDEX"]);
            let name = index_name(p)?.or(constraint);
            using(p)?;
            let columns = key_parts(p)?;
            index_options(p)?;
            TableConstraint::Index {
                name,
                unique: true,
                columns,
            }
        }
        "KEY" | "INDEX" if !named => {
            p.bump();
            let name = index_name(p)?;
            using(p)?;
            let columns = key_parts(p)?;
            index_options(p)?;
            TableConstraint::Index {
                name,
                unique: false,
                columns,
            }
        }
        "FULLTEXT" | "SPATIAL" if !named => {
            return Err(unsupported(p, &format!("los índices {w}")));
        }
        "FOREIGN" => {
            p.bump();
            p.expect_kw("KEY")?;
            // El nombre de índice que MySQL admite aquí se ignora también allí.
            if !p.is_op("(") {
                name(p)?;
            }
            let columns = name_list(p)?;
            p.expect_kw("REFERENCES")?;
            references(p, constraint, columns)?
        }
        "CHECK" => {
            p.bump();
            check(p, table, constraint)?
        }
        _ if named => return Err(p.syntax("se esperaba PRIMARY, UNIQUE, FOREIGN o CHECK")),
        _ => return Ok(None),
    }))
}

/// Entero entre paréntesis dentro de `lo..=hi`, si lo hay.
fn len(p: &mut P, what: &str, max: u64) -> Res<Option<u64>> {
    match p.paren_int()? {
        // `ER_TOO_BIG_FIELDLENGTH`.
        Some(n) if n > max => Err(coded(
            p,
            1074,
            format!("{what}({n}) es demasiado largo: el máximo es {max}"),
        )),
        n => Ok(n),
    }
}

fn fsp(p: &mut P) -> Res<u8> {
    match p.paren_int()? {
        None => Ok(0),
        Some(n) if n <= 6 => Ok(n as u8),
        // `ER_TOO_BIG_PRECISION`.
        Some(n) => Err(coded(
            p,
            1426,
            format!("precisión de segundos {n}: el máximo es 6"),
        )),
    }
}

/// Tipo de una columna. El segundo resultado es `true` en `SERIAL`.
fn data_type(p: &mut P) -> Res<(DataType, bool)> {
    let Some(w) = word(p) else {
        return Err(p.syntax("se esperaba un tipo"));
    };
    let c = CONNECTION_COLLATION;
    let int = |p: &mut P, make: fn(bool) -> ColumnType| -> Res<ColumnType> {
        // El ancho de presentación (`INT(11)`) no cambia nada.
        p.paren_int()?;
        let mut unsigned = false;
        loop {
            if p.eat_kw("UNSIGNED") {
                unsigned = true;
            } else if p.eat_kw("SIGNED") {
            } else if p.is_kw("ZEROFILL") {
                return Err(unsupported(p, "ZEROFILL"));
            } else {
                return Ok(make(unsigned));
            }
        }
    };
    let pending = |p: &P| Err(unsupported(p, &format!("el tipo {w}")));
    let mut text = false;
    p.bump();
    let ty = match w.as_str() {
        "TINYINT" | "INT1" => int(p, |unsigned| ColumnType::TinyInt { unsigned })?,
        "SMALLINT" | "INT2" => int(p, |unsigned| ColumnType::SmallInt { unsigned })?,
        "MEDIUMINT" | "INT3" => int(p, |unsigned| ColumnType::MediumInt { unsigned })?,
        "INT" | "INTEGER" | "INT4" => int(p, |unsigned| ColumnType::Int { unsigned })?,
        "BIGINT" | "INT8" => int(p, |unsigned| ColumnType::BigInt { unsigned })?,
        "BOOL" | "BOOLEAN" => ColumnType::TinyInt { unsigned: false },
        "SERIAL" => {
            return Ok((
                DataType {
                    ty: ColumnType::BigInt { unsigned: true },
                    collation: None,
                },
                true,
            ));
        }
        "FLOAT" | "FLOAT4" => {
            let mut ty = ColumnType::Float;
            if p.eat_op("(") {
                let n = p.uint()?;
                if p.is_op(",") {
                    return Err(unsupported(p, "FLOAT(M,D)"));
                }
                p.expect_op(")")?;
                match n {
                    0..=24 => {}
                    25..=53 => ty = ColumnType::Double,
                    _ => return Err(coded(p, 1063, format!("FLOAT({n}) no es válido"))),
                }
            }
            ty
        }
        "DOUBLE" | "REAL" | "FLOAT8" => {
            p.eat_kw("PRECISION");
            if p.is_op("(") {
                return Err(unsupported(p, "DOUBLE(M,D)"));
            }
            ColumnType::Double
        }
        "DECIMAL" | "DEC" | "NUMERIC" | "FIXED" => {
            let (precision, scale) = if p.eat_op("(") {
                let m = p.uint()?;
                let d = if p.eat_op(",") { p.uint()? } else { 0 };
                p.expect_op(")")?;
                (m, d)
            } else {
                (10, 0)
            };
            if precision == 0 || precision > 65 {
                return Err(coded(p, 1426, format!("precisión {precision}: de 1 a 65")));
            }
            if scale > 30 {
                return Err(coded(p, 1425, format!("escala {scale}: el máximo es 30")));
            }
            if scale > precision {
                return Err(coded(p, 1427, "la escala no puede superar la precisión"));
            }
            ColumnType::Decimal {
                precision: precision as u8,
                scale: scale as u8,
            }
        }
        "CHAR" | "CHARACTER" => {
            if p.is_kw("VARYING") {
                return Err(unsupported(p, "CHARACTER VARYING (use VARCHAR)"));
            }
            text = true;
            ColumnType::Char {
                len: len(p, "CHAR", 255)?.unwrap_or(1) as u16,
                collation: c,
            }
        }
        "VARCHAR" => {
            text = true;
            let Some(n) = len(p, "VARCHAR", 65_535)? else {
                return Err(p.syntax("VARCHAR necesita una longitud"));
            };
            ColumnType::VarChar {
                len: n as u16,
                collation: c,
            }
        }
        "BINARY" => ColumnType::Binary {
            len: len(p, "BINARY", 255)?.unwrap_or(1) as u16,
        },
        "VARBINARY" => {
            let Some(n) = len(p, "VARBINARY", 65_535)? else {
                return Err(p.syntax("VARBINARY necesita una longitud"));
            };
            ColumnType::VarBinary { len: n as u16 }
        }
        "TEXT" => {
            text = true;
            if len(p, "TEXT", 65_535)?.is_some_and(|n| n <= 255) {
                p.state
                    .warnings
                    .push("TEXT(n) con n hasta 255 se guarda como TEXT".to_string());
            }
            ColumnType::Text { collation: c }
        }
        "BLOB" => {
            len(p, "BLOB", 65_535)?;
            ColumnType::Blob
        }
        "DATE" => ColumnType::Date,
        "DATETIME" => ColumnType::DateTime { fsp: fsp(p)? },
        "TIMESTAMP" => ColumnType::Timestamp { fsp: fsp(p)? },
        "TIME" => ColumnType::Time { fsp: fsp(p)? },
        "YEAR" => {
            if let Some(n) = p.paren_int()?
                && n != 4
            {
                return Err(coded(p, 1818, "YEAR solo admite 4 dígitos"));
            }
            ColumnType::Year
        }
        "TINYTEXT" | "MEDIUMTEXT" | "LONGTEXT" | "TINYBLOB" | "MEDIUMBLOB" | "LONGBLOB"
        | "LONG" | "ENUM" | "JSON" | "BIT" | "GEOMETRY" | "POINT" | "LINESTRING" | "POLYGON"
        | "MULTIPOINT" | "MULTILINESTRING" | "MULTIPOLYGON" | "GEOMETRYCOLLECTION" | "NCHAR"
        | "NVARCHAR" | "NATIONAL" | "VECTOR" => return pending(p),
        _ => {
            // `SET` es palabra reservada y llega aquí como cualquier otra.
            return if w == "SET" {
                pending(p)
            } else {
                Err(coded(p, 1064, format!("tipo desconocido: {}", short(&w))))
            };
        }
    };
    let mut collation = None;
    if text {
        loop {
            if p.eat_kw("CHARSET") || eat_kws(p, &["CHARACTER", "SET"]) {
                let cs = charset(p)?;
                if cs == Collation::Binary {
                    return Err(unsupported(p, "CHARACTER SET binary (use BINARY o BLOB)"));
                }
                collation.get_or_insert(cs);
            } else if p.is_kw("BINARY") {
                p.bump();
                collation = Some(Collation::Utf8mb4Bin);
            } else if p.is_kw("ASCII") || p.is_kw("UNICODE") {
                return Err(unsupported(p, "los atributos ASCII y UNICODE"));
            } else {
                break;
            }
        }
    }
    Ok((DataType { ty, collation }, false))
}

/// `DEFAULT valor`, con el cursor tras `DEFAULT`. Un `COLLATE` suelto detrás es de la
/// columna, no del valor.
fn default(p: &mut P, column: &str, ty: &mut DataType) -> Res<PlainExpr> {
    let pos = p.pos();
    let parenthesized = p.is_op("(");
    let (e, _) = p.climb(LEVEL_UNARY)?;
    let e = match e {
        Expr::Collate(inner, c) if !parenthesized => {
            ty.collation = Some(c);
            *inner
        }
        e => e,
    };
    plain(p, pos, e, Stored::Default(column))
}

/// Columna; lo que lleva escrito de más (`PRIMARY KEY`, `UNIQUE`, `CHECK`,
/// `REFERENCES`) va a `constraints`.
fn column_def(
    p: &mut P,
    table: &ObjectName,
    constraints: &mut Vec<TableConstraint>,
) -> Res<ColumnDef> {
    let name = name(p)?;
    let (mut ty, serial) = data_type(p)?;
    let mut col = ColumnDef {
        name: name.clone(),
        ty,
        nullable: None,
        default: None,
        auto_increment: serial,
        comment: None,
    };
    let part = || {
        vec![KeyPart {
            column: name.clone(),
            desc: false,
        }]
    };
    if serial {
        col.nullable = Some(false);
        constraints.push(TableConstraint::Index {
            name: None,
            unique: true,
            columns: part(),
        });
    }
    while let Some(w) = word(p) {
        match w.as_str() {
            "NOT" => {
                p.bump();
                p.expect_kw("NULL")?;
                col.nullable = Some(false);
            }
            "NULL" => {
                p.bump();
                col.nullable = Some(true);
            }
            "DEFAULT" => {
                p.bump();
                col.default = Some(default(p, &name, &mut ty)?);
            }
            "AUTO_INCREMENT" => {
                p.bump();
                col.auto_increment = true;
            }
            "SERIAL" => {
                p.bump();
                p.expect_kw("DEFAULT")?;
                p.expect_kw("VALUE")?;
                col.nullable = Some(false);
                col.auto_increment = true;
                constraints.push(TableConstraint::Index {
                    name: None,
                    unique: true,
                    columns: part(),
                });
            }
            "PRIMARY" => {
                p.bump();
                p.expect_kw("KEY")?;
                constraints.push(TableConstraint::PrimaryKey(part()));
            }
            "KEY" => {
                p.bump();
                constraints.push(TableConstraint::PrimaryKey(part()));
            }
            "UNIQUE" => {
                p.bump();
                p.eat_kw("KEY");
                constraints.push(TableConstraint::Index {
                    name: None,
                    unique: true,
                    columns: part(),
                });
            }
            "COMMENT" => {
                p.bump();
                col.comment = Some(string(p)?);
            }
            "COLLATE" => {
                p.bump();
                let c = collation(p)?;
                if !matches!(
                    ty.ty,
                    ColumnType::Char { .. } | ColumnType::VarChar { .. } | ColumnType::Text { .. }
                ) {
                    return Err(coded(p, 1064, "COLLATE solo vale en una columna de texto"));
                }
                ty.collation = Some(c);
            }
            "CONSTRAINT" | "CHECK" => {
                let mut cname = None;
                if p.eat_kw("CONSTRAINT") && !p.is_kw("CHECK") {
                    cname = Some(super::name(p)?);
                }
                p.expect_kw("CHECK")?;
                constraints.push(check(p, table, cname)?);
            }
            "REFERENCES" => {
                p.bump();
                constraints.push(references(p, None, vec![name.clone()])?);
            }
            "ON" => return Err(unsupported(p, "ON UPDATE CURRENT_TIMESTAMP")),
            "GENERATED" | "AS" => return Err(unsupported(p, "las columnas generadas")),
            "INVISIBLE" => return Err(unsupported(p, "las columnas invisibles")),
            "VISIBLE" => {
                p.bump();
            }
            "COLUMN_FORMAT" | "STORAGE" => {
                p.bump();
                p.bump();
            }
            "SRID" | "ENGINE_ATTRIBUTE" | "SECONDARY_ENGINE_ATTRIBUTE" => {
                return Err(unsupported(p, &w));
            }
            _ => break,
        }
    }
    col.ty = ty;
    Ok(col)
}

pub(crate) fn drop(p: &mut P) -> Res<Statement> {
    p.bump();
    let w = word(p).unwrap_or_default();
    match w.as_str() {
        "PREPARE" => {
            p.bump();
            Ok(Statement::Deallocate(name(p)?))
        }
        "USER" => super::acl::drop(p, false),
        "ROLE" => super::acl::drop(p, true),
        "DATABASE" | "SCHEMA" => {
            p.bump();
            let if_exists = if_exists(p)?;
            Ok(Statement::DropSchema {
                name: name(p)?,
                if_exists,
            })
        }
        "TABLE" | "TABLES" => {
            p.bump();
            let if_exists = if_exists(p)?;
            let mut tables = Vec::new();
            loop {
                tables.push(object_name(p)?);
                if !p.eat_op(",") {
                    break;
                }
            }
            // En MySQL no hacen nada.
            eat_any(p, &["RESTRICT", "CASCADE"]);
            let purge = p.eat_kw("PURGE");
            Ok(Statement::DropTable {
                tables,
                if_exists,
                purge,
            })
        }
        "INDEX" => {
            p.bump();
            let name = name(p)?;
            p.expect_kw("ON")?;
            let table = object_name(p)?;
            while eat_any(p, &["ALGORITHM", "LOCK"]) {
                eq(p);
                p.bump();
            }
            Ok(Statement::DropIndex { name, table })
        }
        "TEMPORARY" => Err(unsupported(p, "las tablas temporales")),
        "" => Err(p.syntax("se esperaba qué borrar")),
        _ => Err(unsupported(p, &format!("DROP {w}"))),
    }
}

pub(crate) fn alter(p: &mut P) -> Res<Statement> {
    p.bump();
    if p.is_kw("USER") {
        return super::acl::alter(p);
    }
    if !p.eat_kw("TABLE") {
        let w = word(p).unwrap_or_default();
        return Err(unsupported(p, &format!("ALTER {w}")));
    }
    let table = object_name(p)?;
    let mut actions = Vec::new();
    loop {
        alter_action(p, &table, &mut actions)?;
        if !p.eat_op(",") {
            break;
        }
    }
    Ok(Statement::AlterTable { table, actions })
}

fn alter_action(p: &mut P, table: &ObjectName, out: &mut Vec<AlterAction>) -> Res<()> {
    let w = word(p).unwrap_or_default();
    match w.as_str() {
        "ADD" => {
            p.bump();
            if let Some(constraint) = table_constraint(p, table)? {
                let validate = !eat_kws(p, &["NOT", "VALID"]);
                out.push(AlterAction::Add {
                    constraint,
                    validate,
                });
                return Ok(());
            }
            p.eat_kw("COLUMN");
            if p.is_op("(") {
                return Err(unsupported(
                    p,
                    "ADD COLUMN de varias columnas entre paréntesis",
                ));
            }
            let mut constraints = Vec::new();
            let col = column_def(p, table, &mut constraints)?;
            if p.is_kw("FIRST") || p.is_kw("AFTER") {
                return Err(unsupported(p, "FIRST y AFTER"));
            }
            out.push(AlterAction::AddColumn(col));
            out.extend(constraints.into_iter().map(|constraint| AlterAction::Add {
                constraint,
                validate: true,
            }));
        }
        "DROP" => {
            p.bump();
            out.push(if eat_kws(p, &["PRIMARY", "KEY"]) {
                AlterAction::DropPrimaryKey
            } else if eat_kws(p, &["FOREIGN", "KEY"]) {
                AlterAction::DropForeignKey(name(p)?)
            } else if eat_any(p, &["INDEX", "KEY"]) {
                AlterAction::DropIndex(name(p)?)
            } else if p.eat_kw("CHECK") {
                AlterAction::DropCheck(name(p)?)
            } else if p.eat_kw("CONSTRAINT") {
                AlterAction::DropConstraint(name(p)?)
            } else {
                p.eat_kw("COLUMN");
                AlterAction::DropColumn(name(p)?)
            });
        }
        "ALTER" => {
            p.bump();
            let check_only = if p.eat_kw("CHECK") {
                true
            } else if p.eat_kw("CONSTRAINT") {
                false
            } else {
                return Err(unsupported(p, "ALTER COLUMN y ALTER INDEX"));
            };
            let name = name(p)?;
            let enforced = if eat_kws(p, &["NOT", "ENFORCED"]) {
                false
            } else {
                p.expect_kw("ENFORCED")?;
                true
            };
            out.push(AlterAction::Enforce {
                name,
                check_only,
                enforced,
            });
        }
        "VALIDATE" => {
            p.bump();
            p.expect_kw("CONSTRAINT")?;
            out.push(AlterAction::Validate(name(p)?));
        }
        "RENAME" => {
            p.bump();
            if p.is_kw("COLUMN") || p.is_kw("INDEX") || p.is_kw("KEY") {
                return Err(unsupported(p, "RENAME COLUMN y RENAME INDEX"));
            }
            eat_any(p, &["TO", "AS"]);
            out.push(AlterAction::Rename(object_name(p)?));
        }
        "ENABLE" | "DISABLE" => {
            p.bump();
            p.expect_kw("KEYS")?;
            out.push(AlterAction::Keys(w == "ENABLE"));
        }
        "ALGORITHM" | "LOCK" => {
            p.bump();
            eq(p);
            p.bump();
        }
        "" => return Err(p.syntax("se esperaba una acción")),
        _ => return Err(unsupported(p, &format!("ALTER TABLE ... {w}"))),
    }
    Ok(())
}

/// `FLASHBACK TABLE`, `UNDROP TABLE`, `PURGE` y `EXPORT SCHEMA`.
pub(crate) fn own(p: &mut P) -> Res<Statement> {
    let w = word(p).unwrap_or_default();
    p.bump();
    match w.as_str() {
        "FLASHBACK" => {
            p.expect_kw("TABLE")?;
            let table = object_name(p)?;
            p.expect_kw("TO")?;
            p.expect_kw("BEFORE")?;
            p.expect_kw("DROP")?;
            let rename = if eat_kws(p, &["RENAME", "TO"]) {
                Some(name(p)?)
            } else {
                None
            };
            Ok(Statement::Flashback { table, rename })
        }
        "UNDROP" => {
            p.expect_kw("TABLE")?;
            Ok(Statement::Flashback {
                table: object_name(p)?,
                rename: None,
            })
        }
        "PURGE" => {
            if p.eat_kw("RECYCLEBIN") {
                Ok(Statement::PurgeRecycleBin)
            } else if p.eat_kw("TABLE") {
                Ok(Statement::PurgeTable(object_name(p)?))
            } else {
                Err(unsupported(p, "PURGE BINARY LOGS"))
            }
        }
        _ => {
            p.expect_kw("SCHEMA")?;
            let mut schemas = Vec::new();
            loop {
                schemas.push(name(p)?);
                if !p.eat_op(",") {
                    break;
                }
            }
            p.expect_kw("TARGET")?;
            let target = string(p)?;
            let mut e = Export {
                schemas,
                target,
                options: Vec::new(),
                dry_run: false,
                datasource: None,
            };
            if p.eat_kw("OPTIONS") {
                p.expect_op("(")?;
                loop {
                    let Tok::Word(n) = p.bump() else {
                        return Err(p.syntax("se esperaba el nombre de una opción"));
                    };
                    let value = if matches!(p.peek(), Tok::Lit(Lit::Str(_))) {
                        Some(string(p)?)
                    } else {
                        None
                    };
                    e.options.push((n.to_ascii_lowercase(), value));
                    if !p.eat_op(",") {
                        break;
                    }
                }
                p.expect_op(")")?;
            }
            if eat_kws(p, &["DRY", "RUN"]) {
                e.dry_run = true;
            }
            if eat_kws(p, &["TO", "DATASOURCE"]) {
                e.datasource = Some(name(p)?);
            }
            Ok(Statement::Export(e))
        }
    }
}
