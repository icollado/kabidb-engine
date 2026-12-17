//! DDL: del árbol de la sentencia a las operaciones del catálogo.

use super::bind::{bind_plain, lower};
use super::{Cx, Failure, Outcome, Run, auth, fail, pending};
use crate::ast::{
    AlterAction, ColumnDef, CreateTable, Expr, ObjectName, PlainExpr, Statement, TableConstraint,
    TableOption,
};
use kabi_catalog::{
    CheckSpec, ColumnSpec, Database, DbError, ForeignKeySpec, IndexSpec, TableDef, TableSpec,
    Validate, privs,
};
use kabi_env::Disk;
use kabi_expr::CONNECTION_COLLATION;
use kabi_txn::TxnId;
use kabi_types::{Collation, ColumnType, Value};

const DONE: Outcome = Outcome::Done { affected: 0 };

/// Valor de un `DEFAULT` para una columna de tipo `ty`, evaluado ahora. El segundo
/// resultado es `true` si no es una constante (`NOW()`): entonces se guarda la expresión
/// y se evalúa en cada `INSERT`.
fn default_value(cx: &mut Cx<'_>, col: &str, e: &PlainExpr, ty: ColumnType) -> Run<(Value, bool)> {
    let invalid = || fail(1067, format!("valor por defecto no válido para '{col}'"));
    let wide: Expr = match e.clone().try_map_ext(&mut |x| match x {}) {
        Ok(e) => e,
        Err::<_, std::convert::Infallible>(never) => match never {},
    };
    // La resolución de nombres sustituye `NOW()` por el reloj de la sentencia, y rechaza
    // lo que aún no se puede evaluar (`RAND()`).
    let plain = lower(cx, &wide, None)?;
    let t = bind_plain(&plain, None).map_err(|_| invalid())?;
    let mut ev = cx.eval(true);
    let v = t.eval(&[], &mut ev).map_err(|_| invalid())?;
    let v = kabi_expr::assign(v, t.ty(), ty, &mut ev).map_err(|_| invalid())?;
    let v = ty.coerce(&v).map_err(|_| invalid())?;
    Ok((v, !e.nondeterministic().is_empty()))
}

fn column_spec(cx: &mut Cx<'_>, c: &ColumnDef, coll: Collation, in_pk: bool) -> Run<ColumnSpec> {
    if c.comment.is_some() {
        cx.s.warn(1105, format!("el comentario de '{}' no se guarda", c.name));
    }
    let ty = c.ty.resolve(coll);
    // Como MySQL: las columnas de la clave primaria son NOT NULL.
    let nullable = c.nullable.unwrap_or(true) && !in_pk;
    let (default, default_expr) = match &c.default {
        None => (None, None),
        Some(e) => {
            let (v, varies) = default_value(cx, &c.name, e, ty)?;
            if v == Value::Null && !nullable {
                return Err(fail(
                    1067,
                    format!("valor por defecto no válido para '{}'", c.name),
                ));
            }
            if varies {
                (Some(v), Some(e.clone()))
            } else {
                // `DEFAULT NULL` es no tener `DEFAULT`.
                ((v != Value::Null).then_some(v), None)
            }
        }
    };
    Ok(ColumnSpec {
        name: c.name.clone(),
        ty,
        nullable,
        default,
        auto_increment: c.auto_increment,
        default_expr,
    })
}

/// Nombre de un índice sin nombre: el de su primera columna, con `_2`, `_3`... si ya
/// existe (como MySQL).
fn index_name(first: &str, taken: &[String]) -> String {
    let free = |n: &str| !taken.iter().any(|t| t.eq_ignore_ascii_case(n));
    if free(first) && !first.eq_ignore_ascii_case("PRIMARY") {
        return first.to_string();
    }
    (2..)
        .map(|i| format!("{first}_{i}"))
        .find(|n| free(n))
        .expect("algún nombre libre")
}

fn fk_spec(cx: &Cx<'_>, c: &TableConstraint, schema: &str) -> Run<ForeignKeySpec> {
    let TableConstraint::ForeignKey {
        name,
        columns,
        parent,
        parent_columns,
        on_delete,
        on_update,
        enforced,
    } = c
    else {
        unreachable!("es una clave foránea")
    };
    let _ = cx;
    Ok(ForeignKeySpec {
        name: name.clone(),
        columns: columns.clone(),
        parent_schema: parent.schema.clone().unwrap_or_else(|| schema.to_string()),
        parent_table: parent.name.clone(),
        parent_columns: parent_columns.clone(),
        on_delete: *on_delete,
        on_update: *on_update,
        enforced: *enforced,
    })
}

fn create_table<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    t: &CreateTable,
) -> Run<()> {
    let schema = cx.schema_of(&t.name.schema)?;
    let mut coll = CONNECTION_COLLATION;
    for o in &t.options {
        match o {
            TableOption::Collation(c) if *c == Collation::Binary => {
                return Err(pending("una tabla con el juego de caracteres binary"));
            }
            TableOption::Collation(c) => coll = *c,
            TableOption::AutoIncrement(_) => {}
            TableOption::Comment(_) => {
                cx.s.warn(1105, "el comentario de la tabla no se guarda");
            }
            TableOption::Engine(_) | TableOption::Ignored(..) => {}
        }
    }
    let mut spec = TableSpec::default();
    let mut has_pk = false;
    for c in &t.constraints {
        if let TableConstraint::PrimaryKey(parts) = c {
            if has_pk {
                // `ER_MULTIPLE_PRI_KEY`.
                return Err(fail(1068, "más de una clave primaria"));
            }
            has_pk = true;
            spec.primary_key = parts.iter().map(|k| (k.column.clone(), k.desc)).collect();
        }
    }
    for c in &t.columns {
        let in_pk = spec
            .primary_key
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case(&c.name));
        spec.columns.push(column_spec(cx, c, coll, in_pk)?);
    }
    let mut taken: Vec<String> = t
        .constraints
        .iter()
        .filter_map(|c| match c {
            TableConstraint::Index { name: Some(n), .. } => Some(n.clone()),
            _ => None,
        })
        .collect();
    for c in &t.constraints {
        match c {
            TableConstraint::PrimaryKey(_) => {}
            TableConstraint::Index {
                name,
                unique,
                columns,
            } => {
                let name = match name {
                    Some(n) => n.clone(),
                    None => {
                        let n = index_name(&columns[0].column, &taken);
                        taken.push(n.clone());
                        n
                    }
                };
                spec.indexes.push(IndexSpec {
                    name,
                    unique: *unique,
                    columns: columns.iter().map(|k| (k.column.clone(), k.desc)).collect(),
                });
            }
            TableConstraint::Check {
                name,
                expr,
                enforced,
            } => spec.checks.push(CheckSpec {
                name: name.clone(),
                expr: expr.clone(),
                enforced: *enforced,
            }),
            fk @ TableConstraint::ForeignKey { .. } => {
                spec.foreign_keys.push(fk_spec(cx, fk, &schema)?);
            }
        }
    }
    match db.create_table(txn, &schema, &t.name.name, &spec) {
        Err(DbError::TableExists) if t.if_not_exists => {
            cx.s.warn(1050, format!("la tabla '{}' ya existe", t.name.name));
            return Ok(());
        }
        r => r?,
    };
    // `AUTO_INCREMENT = n`: el contador empieza en n.
    for o in &t.options {
        if let TableOption::AutoIncrement(n) = o
            && *n > 1
        {
            let d = db.table(txn, &schema, &t.name.name)?;
            if d.auto_column().is_some() {
                db.auto_observe(&d, n - 1)?;
            }
        }
    }
    Ok(())
}

/// Qué es la restricción `name` de la tabla.
enum Named {
    Check,
    ForeignKey,
}

fn named(d: &TableDef, name: &str) -> Run<Named> {
    if d.check(name).is_some() {
        Ok(Named::Check)
    } else if d.foreign_key(name).is_some() {
        Ok(Named::ForeignKey)
    } else {
        // `ER_CONSTRAINT_NOT_FOUND`.
        Err(fail(3940, format!("la restricción '{name}' no existe")))
    }
}

fn alter<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    table: &ObjectName,
    actions: &[AlterAction],
) -> Run<()> {
    let schema = cx.schema_of(&table.schema)?;
    let (s, n) = (schema.as_str(), table.name.as_str());
    let validate = |v: bool| if v { Validate::Now } else { Validate::Later };
    for a in actions {
        match a {
            AlterAction::AddColumn(c) => {
                let spec = column_spec(cx, c, CONNECTION_COLLATION, false)?;
                db.add_column(txn, s, n, &spec)?;
            }
            AlterAction::DropColumn(c) => db.drop_column(txn, s, n, c)?,
            AlterAction::Add {
                constraint,
                validate: v,
            } => match constraint {
                TableConstraint::PrimaryKey(_) => return Err(pending("ADD PRIMARY KEY")),
                TableConstraint::Index {
                    name,
                    unique,
                    columns,
                } => {
                    let name = match name {
                        Some(x) => x.clone(),
                        None => {
                            let d = db.table(txn, s, n)?;
                            let taken: Vec<String> =
                                d.secondary.iter().map(|i| i.name.clone()).collect();
                            index_name(&columns[0].column, &taken)
                        }
                    };
                    db.create_index(
                        txn,
                        s,
                        n,
                        &IndexSpec {
                            name,
                            unique: *unique,
                            columns: columns.iter().map(|k| (k.column.clone(), k.desc)).collect(),
                        },
                    )?;
                }
                TableConstraint::Check {
                    name,
                    expr,
                    enforced,
                } => {
                    let spec = CheckSpec {
                        name: name.clone(),
                        expr: expr.clone(),
                        enforced: *enforced,
                    };
                    db.add_check(txn, s, n, &spec, validate(*v))?;
                }
                fk @ TableConstraint::ForeignKey { .. } => {
                    let spec = fk_spec(cx, fk, s)?;
                    db.add_foreign_key(txn, s, n, &spec, validate(*v))?;
                }
            },
            AlterAction::DropIndex(i) => db.drop_index(txn, s, n, i)?,
            AlterAction::DropPrimaryKey => return Err(pending("DROP PRIMARY KEY")),
            AlterAction::DropForeignKey(f) => db.drop_foreign_key(txn, s, n, f)?,
            AlterAction::DropCheck(c) => db.drop_check(txn, s, n, c)?,
            AlterAction::DropConstraint(c) => {
                let d = db.table(txn, s, n)?;
                match named(&d, c)? {
                    Named::Check => db.drop_check(txn, s, n, c)?,
                    Named::ForeignKey => db.drop_foreign_key(txn, s, n, c)?,
                }
            }
            AlterAction::Enforce {
                name,
                check_only,
                enforced,
            } => {
                let d = db.table(txn, s, n)?;
                let kind = if *check_only {
                    Named::Check
                } else {
                    named(&d, name)?
                };
                match kind {
                    Named::Check => db.alter_check(txn, s, n, name, *enforced, Validate::Now)?,
                    Named::ForeignKey => {
                        db.alter_foreign_key(txn, s, n, name, *enforced, Validate::Now)?
                    }
                }
            }
            AlterAction::Validate(name) => {
                let d = db.table(txn, s, n)?;
                match named(&d, name)? {
                    Named::Check => db.validate_check(txn, s, n, name)?,
                    Named::ForeignKey => db.validate_foreign_key(txn, s, n, name)?,
                }
            }
            AlterAction::Rename(_) => return Err(pending("RENAME")),
            AlterAction::Keys(_) => {
                cx.s.warn(1105, "ENABLE KEYS y DISABLE KEYS no hacen nada");
            }
        }
    }
    Ok(())
}

/// `REFERENCES` sobre la madre de cada clave foránea nueva.
fn check_parents<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    schema: &str,
    constraints: &[&TableConstraint],
) -> Run<()> {
    for c in constraints {
        if let TableConstraint::ForeignKey { .. } = c {
            let fk = fk_spec(cx, c, schema)?;
            auth::need_table(
                db,
                cx,
                txn,
                &fk.parent_schema,
                &fk.parent_table,
                privs::REFERENCES,
            )?;
        }
    }
    Ok(())
}

/// Permisos del DDL, antes de tocar nada.
fn check<D: Disk>(db: &mut Database<D>, cx: &Cx<'_>, txn: TxnId, statement: &Statement) -> Run<()> {
    match statement {
        Statement::CreateSchema { name, .. } => auth::need_schema(db, cx, txn, name, privs::CREATE),
        Statement::DropSchema { name, .. } => auth::need_schema(db, cx, txn, name, privs::DROP),
        Statement::Use(name) if !name.eq_ignore_ascii_case(super::show::INFO) => {
            let known = db.schemas(txn)?;
            let found = known.iter().find(|s| s.eq_ignore_ascii_case(name));
            match found {
                Some(s) if !auth::sees_schema(db, cx, txn, s)? => {
                    Err(fail(1044, format!("acceso denegado al esquema '{name}'")))
                }
                _ => Ok(()),
            }
        }
        Statement::CreateTable(t) => {
            let schema = cx.schema_of(&t.name.schema)?;
            let have = auth::have(db, cx, txn, Some(&schema), Some(&t.name.name))?;
            if have & privs::CREATE == 0 {
                return Err(fail(
                    1142,
                    format!(
                        "permiso denegado para crear la tabla '{schema}.{}'",
                        t.name.name
                    ),
                ));
            }
            let all: Vec<&TableConstraint> = t.constraints.iter().collect();
            check_parents(db, cx, txn, &schema, &all)
        }
        Statement::AlterTable { table, actions } => {
            let schema = cx.schema_of(&table.schema)?;
            auth::need_table(db, cx, txn, &schema, &table.name, privs::ALTER)?;
            let added: Vec<&TableConstraint> = actions
                .iter()
                .filter_map(|a| match a {
                    AlterAction::Add { constraint, .. } => Some(constraint),
                    _ => None,
                })
                .collect();
            check_parents(db, cx, txn, &schema, &added)
        }
        Statement::CreateIndex { table, .. } | Statement::DropIndex { table, .. } => {
            let schema = cx.schema_of(&table.schema)?;
            auth::need_table(db, cx, txn, &schema, &table.name, privs::INDEX)
        }
        Statement::Flashback { table, .. } => {
            let schema = cx.schema_of(&table.schema)?;
            auth::need_schema(db, cx, txn, &schema, privs::CREATE)
        }
        _ => Ok(()),
    }
}

pub(crate) fn run<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    statement: &Statement,
) -> Run<Outcome> {
    check(db, cx, txn, statement)?;
    match statement {
        Statement::CreateSchema {
            name,
            if_not_exists,
            collation,
        } => {
            if collation.is_some_and(|c| c != CONNECTION_COLLATION) {
                return Err(pending("un esquema con otra colación por defecto"));
            }
            match db.create_schema(txn, name) {
                Err(DbError::SchemaExists(_)) if *if_not_exists => {
                    cx.s.warn(1007, format!("el esquema '{name}' ya existe"));
                }
                r => r?,
            }
        }
        Statement::DropSchema { name, if_exists } => {
            match db.drop_schema(txn, name) {
                Err(DbError::NoSuchSchema(_)) if *if_exists => {
                    cx.s.warn(1008, format!("el esquema '{name}' no existe"));
                }
                r => {
                    r?;
                }
            }
            if cx
                .s
                .schema
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(name))
            {
                cx.s.schema = None;
            }
        }
        Statement::Use(name) if name.eq_ignore_ascii_case(super::show::INFO) => {
            cx.s.schema = Some(super::show::INFO.to_string());
        }
        Statement::Use(name) => {
            let known = db.schemas(txn)?;
            let Some(found) = known.iter().find(|s| s.eq_ignore_ascii_case(name)) else {
                return Err(DbError::NoSuchSchema(name.clone()).into());
            };
            cx.s.schema = Some(found.clone());
        }
        Statement::CreateTable(t) => create_table(db, cx, txn, t)?,
        Statement::DropTable {
            tables,
            if_exists,
            purge,
        } => {
            for t in tables {
                let schema = cx.schema_of(&t.schema)?;
                // El permiso, tabla a tabla. Sin ninguno sobre ella no se sabe si
                // existe: el error es el de tabla inexistente, y con `IF EXISTS` se da
                // por ausente sin tocarla.
                let allowed = auth::need_table(db, cx, txn, &schema, &t.name, privs::DROP);
                let dropped = match allowed {
                    Ok(()) => db.drop_table(txn, &schema, &t.name, *purge),
                    Err(Failure::Error(e)) if e.code == 1146 => Err(DbError::NoSuchTable),
                    Err(e) => return Err(e),
                };
                match dropped {
                    Err(DbError::NoSuchTable) if *if_exists => {
                        cx.s.warn(1051, format!("la tabla '{}' no existe", t.name));
                    }
                    r => r?,
                }
            }
        }
        Statement::AlterTable { table, actions } => alter(db, cx, txn, table, actions)?,
        Statement::CreateIndex {
            name,
            unique,
            table,
            columns,
        } => {
            let schema = cx.schema_of(&table.schema)?;
            db.create_index(
                txn,
                &schema,
                &table.name,
                &IndexSpec {
                    name: name.clone(),
                    unique: *unique,
                    columns: columns.iter().map(|k| (k.column.clone(), k.desc)).collect(),
                },
            )?;
        }
        Statement::DropIndex { name, table } => {
            let schema = cx.schema_of(&table.schema)?;
            db.drop_index(txn, &schema, &table.name, name)?;
        }
        Statement::Flashback { table, rename } => {
            let schema = cx.schema_of(&table.schema)?;
            db.undrop_table(txn, &schema, &table.name, rename.as_deref())?;
        }
        _ => return Err(pending("esta sentencia")),
    }
    Ok(DONE)
}
