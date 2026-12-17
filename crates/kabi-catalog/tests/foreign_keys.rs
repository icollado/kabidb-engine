//! Claves foráneas con la semántica y los errores de InnoDB en MySQL 8.4, el bloqueo
//! del valor de la clave de PostgreSQL y la validación en línea de Oracle.

use kabi_catalog::{
    ColumnSpec, Database, DbError, FkAction, ForeignKeySpec, IndexSpec, MAX_FK_DEPTH, TableSpec,
    Validate,
};
use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_types::{Collation, ColumnType, Value};
use std::sync::Arc;

type Db = Database<SimDisk>;

fn cfg() -> BufferConfig {
    BufferConfig {
        base_page_size: 1024,
        classes: 1,
        memory_budget: 1 << 20,
        cooling_percent: 20,
    }
}

fn enc(rng: &mut Rng) -> Encryption {
    Encryption::On {
        master: Arc::new(LocalMasterKey::new("pruebas", [7; 32])),
        entropy: Entropy::seeded(rng.fork()),
    }
}

fn db() -> Db {
    let mut rng = Rng::new(1);
    let d = SimDisk::new;
    let store = Store::open(cfg(), vec![d()], d(), d(), d(), rng.fork(), enc(&mut rng)).unwrap();
    let mut db = Database::create(store).unwrap();
    let txn = db.begin().unwrap();
    db.create_schema(txn, "app").unwrap();
    db.create_schema(txn, "otro").unwrap();
    db.commit(txn).unwrap();
    db
}

fn reopen(db: Db) -> Db {
    let mut rng = Rng::new(2);
    let (data, dw, wal, control) = db.into_store().into_disks();
    let store = Store::open(cfg(), data, dw, wal, control, rng.fork(), enc(&mut rng)).unwrap();
    Database::open(store).unwrap()
}

const INT: ColumnType = ColumnType::Int { unsigned: false };

fn text(collation: Collation) -> ColumnType {
    ColumnType::VarChar { len: 10, collation }
}

fn col(name: &str, ty: ColumnType, nullable: bool, default: Option<Value>) -> ColumnSpec {
    ColumnSpec {
        name: name.into(),
        ty,
        nullable,
        default,
        auto_increment: false,
        default_expr: None,
    }
}

fn fk(cols: &[&str], parent: &str, pcols: &[&str]) -> ForeignKeySpec {
    ForeignKeySpec {
        name: None,
        columns: cols.iter().map(|c| c.to_string()).collect(),
        parent_schema: "app".into(),
        parent_table: parent.into(),
        parent_columns: pcols.iter().map(|c| c.to_string()).collect(),
        on_delete: FkAction::Restrict,
        on_update: FkAction::Restrict,
        enforced: true,
    }
}

fn named(mut f: ForeignKeySpec, name: &str) -> ForeignKeySpec {
    f.name = Some(name.into());
    f
}

fn actions(mut f: ForeignKeySpec, on_delete: FkAction, on_update: FkAction) -> ForeignKeySpec {
    f.on_delete = on_delete;
    f.on_update = on_update;
    f
}

/// Ejecuta `f` en su transacción: confirma si va bien y deshace si falla.
fn ddl<T>(
    db: &mut Db,
    f: impl FnOnce(&mut Db, u64) -> kabi_catalog::Result<T>,
) -> kabi_catalog::Result<T> {
    let txn = db.begin().unwrap();
    match f(db, txn) {
        Ok(v) => {
            db.commit(txn).unwrap();
            Ok(v)
        }
        Err(e) => {
            if db.txn_manager().read_ts(txn).is_some() {
                db.rollback(txn).unwrap();
            }
            Err(e)
        }
    }
}

/// `p (id INT PRIMARY KEY, code VARCHAR(10) _bin NULL UNIQUE, v INT NULL)`.
fn parent(db: &mut Db, name: &str) {
    let spec = TableSpec {
        columns: vec![
            col("id", INT, false, None),
            col("code", text(Collation::Utf8mb4Bin), true, None),
            col("v", INT, true, None),
        ],
        primary_key: vec![("id".into(), false)],
        indexes: vec![IndexSpec {
            name: "u_code".into(),
            unique: true,
            columns: vec![("code".into(), false)],
        }],
        ..Default::default()
    };
    ddl(db, |db, txn| db.create_table(txn, "app", name, &spec)).unwrap();
}

/// `c (id INT PRIMARY KEY, pid INT NULL DEFAULT 0, code VARCHAR(10) _bin NULL)` con las
/// claves dadas.
fn child(db: &mut Db, name: &str, fks: Vec<ForeignKeySpec>) -> kabi_catalog::Result<()> {
    let spec = TableSpec {
        columns: vec![
            col("id", INT, false, None),
            col("pid", INT, true, Some(Value::Int(0))),
            col("code", text(Collation::Utf8mb4Bin), true, None),
        ],
        primary_key: vec![("id".into(), false)],
        foreign_keys: fks,
        ..Default::default()
    };
    ddl(db, |db, txn| db.create_table(txn, "app", name, &spec)).map(|_| ())
}

fn int(n: Option<i64>) -> Value {
    n.map_or(Value::Null, Value::Int)
}

fn s(x: &str) -> Value {
    Value::Bytes(x.as_bytes().to_vec())
}

/// Una sentencia en su transacción, que se confirma.
fn run<T>(
    db: &mut Db,
    f: impl FnOnce(&mut Db, u64) -> kabi_catalog::Result<T>,
) -> kabi_catalog::Result<T> {
    let txn = db.begin().unwrap();
    let r = db.statement(txn, |db| f(db, txn));
    if db.txn_manager().read_ts(txn).is_some() {
        db.commit(txn).unwrap();
    }
    r
}

fn insert(db: &mut Db, t: &str, row: Vec<Value>) -> kabi_catalog::Result<()> {
    run(db, |db, txn| {
        let d = db.table(txn, "app", t)?;
        db.insert(txn, &d, &row).map(|_| ())
    })
}

fn delete(db: &mut Db, t: &str, id: i64) -> kabi_catalog::Result<bool> {
    run(db, |db, txn| {
        let d = db.table(txn, "app", t)?;
        let pk = db.primary_key(&d, &[Value::Int(id)])?;
        db.delete(txn, &d, &pk)
    })
}

fn update(db: &mut Db, t: &str, id: i64, row: Vec<Value>) -> kabi_catalog::Result<()> {
    run(db, |db, txn| {
        let d = db.table(txn, "app", t)?;
        let pk = db.primary_key(&d, &[Value::Int(id)])?;
        db.update(txn, &d, &pk, &row).map(|_| ())
    })
}

fn rows(db: &mut Db, t: &str) -> Vec<Vec<Value>> {
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", t).unwrap();
    let r = db.scan(txn, &d, &[], &[], usize::MAX).unwrap();
    db.commit(txn).unwrap();
    r.into_iter().map(|(_, v)| v).collect()
}

fn verify(db: &mut Db) -> kabi_catalog::VerifyReport {
    ddl(db, |db, txn| db.verify(txn)).unwrap()
}

fn fk_state(db: &mut Db, t: &str) -> Vec<(String, bool, bool)> {
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", t).unwrap();
    db.commit(txn).unwrap();
    d.foreign_keys
        .iter()
        .map(|f| (f.name.clone(), f.enforced, f.trusted))
        .collect()
}

fn is<T: std::fmt::Debug>(r: kabi_catalog::Result<T>, f: impl Fn(&DbError) -> bool) {
    match &r {
        Err(e) if f(e) => {}
        _ => panic!("{r:?}"),
    }
}

#[test]
fn child_rows_need_a_parent() {
    let mut db = db();
    parent(&mut db, "p");
    child(&mut db, "c", vec![fk(&["pid"], "p", &["id"])]).unwrap();
    insert(&mut db, "p", vec![int(Some(1)), s("a"), int(None)]).unwrap();
    is(
        insert(&mut db, "c", vec![int(Some(10)), int(Some(2)), int(None)]),
        |e| matches!(e, DbError::NoReferencedRow(n) if n == "c_ibfk_1"),
    );
    // `MATCH SIMPLE`: con un `NULL` no hace falta madre.
    insert(&mut db, "c", vec![int(Some(10)), int(None), int(None)]).unwrap();
    insert(&mut db, "c", vec![int(Some(11)), int(Some(1)), int(None)]).unwrap();
    is(
        update(
            &mut db,
            "c",
            11,
            vec![int(Some(11)), int(Some(3)), int(None)],
        ),
        |e| matches!(e, DbError::NoReferencedRow(_)),
    );
    // Cambiar otra columna no vuelve a buscar la madre.
    update(&mut db, "c", 11, vec![int(Some(11)), int(Some(1)), s("x")]).unwrap();
    assert_eq!(rows(&mut db, "c").len(), 2);
    let r = verify(&mut db);
    assert_eq!((r.foreign_keys, r.untrusted_foreign_keys), (1, 0));
}

#[test]
fn restrict_protects_the_parent_key_only() {
    let mut db = db();
    parent(&mut db, "p");
    child(&mut db, "c", vec![fk(&["pid"], "p", &["id"])]).unwrap();
    insert(&mut db, "p", vec![int(Some(1)), s("a"), int(None)]).unwrap();
    insert(&mut db, "c", vec![int(Some(10)), int(Some(1)), int(None)]).unwrap();
    is(
        delete(&mut db, "p", 1),
        |e| matches!(e, DbError::RowIsReferenced(n) if n == "c_ibfk_1"),
    );
    is(
        update(&mut db, "p", 1, vec![int(Some(2)), s("a"), int(None)]),
        |e| matches!(e, DbError::RowIsReferenced(_)),
    );
    update(&mut db, "p", 1, vec![int(Some(1)), s("b"), int(Some(7))]).unwrap();
    assert_eq!(
        rows(&mut db, "p"),
        vec![vec![int(Some(1)), s("b"), int(Some(7))]]
    );
    delete(&mut db, "c", 10).unwrap();
    assert!(delete(&mut db, "p", 1).unwrap());
    verify(&mut db);
}

#[test]
fn actions_cascade_set_null_and_set_default() {
    let mut db = db();
    parent(&mut db, "p");
    child(
        &mut db,
        "cas",
        vec![actions(
            fk(&["pid"], "p", &["id"]),
            FkAction::Cascade,
            FkAction::Cascade,
        )],
    )
    .unwrap();
    child(
        &mut db,
        "nul",
        vec![actions(
            fk(&["pid"], "p", &["id"]),
            FkAction::SetNull,
            FkAction::SetNull,
        )],
    )
    .unwrap();
    child(
        &mut db,
        "def",
        vec![actions(
            fk(&["pid"], "p", &["id"]),
            FkAction::SetDefault,
            FkAction::SetDefault,
        )],
    )
    .unwrap();
    for id in [0, 1, 2] {
        insert(&mut db, "p", vec![int(Some(id)), int(None), int(None)]).unwrap();
    }
    for t in ["cas", "nul", "def"] {
        insert(&mut db, t, vec![int(Some(10)), int(Some(1)), int(None)]).unwrap();
        insert(&mut db, t, vec![int(Some(11)), int(Some(2)), int(None)]).unwrap();
    }
    // ON UPDATE: la clave nueva, NULL o el DEFAULT (0).
    update(&mut db, "p", 1, vec![int(Some(5)), int(None), int(None)]).unwrap();
    assert_eq!(rows(&mut db, "cas")[0][1], int(Some(5)));
    assert_eq!(rows(&mut db, "nul")[0][1], int(None));
    assert_eq!(rows(&mut db, "def")[0][1], int(Some(0)));
    // ON DELETE.
    delete(&mut db, "p", 2).unwrap();
    assert_eq!(rows(&mut db, "cas").len(), 1);
    assert_eq!(rows(&mut db, "nul")[1][1], int(None));
    assert_eq!(rows(&mut db, "def")[1][1], int(Some(0)));
    // SET DEFAULT hacia una madre que no existe: falla y no cambia nada.
    is(
        delete(&mut db, "p", 0),
        |e| matches!(e, DbError::NoReferencedRow(n) if n == "def_ibfk_1"),
    );
    assert_eq!(rows(&mut db, "p").len(), 2);
    assert_eq!(rows(&mut db, "def")[0][1], int(Some(0)));
    let r = verify(&mut db);
    assert_eq!(r.foreign_keys, 3);
}

#[test]
fn a_failing_cascade_undoes_the_whole_statement() {
    let mut db = db();
    parent(&mut db, "p");
    child(
        &mut db,
        "cas",
        vec![actions(
            fk(&["pid"], "p", &["id"]),
            FkAction::Cascade,
            FkAction::Cascade,
        )],
    )
    .unwrap();
    // `nieta` impide borrar filas de `cas`.
    let spec = TableSpec {
        columns: vec![col("id", INT, false, None), col("cid", INT, true, None)],
        primary_key: vec![("id".into(), false)],
        foreign_keys: vec![fk(&["cid"], "cas", &["id"])],
        ..Default::default()
    };
    ddl(&mut db, |db, txn| {
        db.create_table(txn, "app", "nieta", &spec)
    })
    .unwrap();
    insert(&mut db, "p", vec![int(Some(1)), int(None), int(None)]).unwrap();
    insert(&mut db, "cas", vec![int(Some(10)), int(Some(1)), int(None)]).unwrap();
    insert(&mut db, "cas", vec![int(Some(11)), int(Some(1)), int(None)]).unwrap();
    insert(&mut db, "nieta", vec![int(Some(100)), int(Some(11))]).unwrap();
    is(
        delete(&mut db, "p", 1),
        |e| matches!(e, DbError::RowIsReferenced(n) if n == "nieta_ibfk_1"),
    );
    assert_eq!(rows(&mut db, "p").len(), 1);
    assert_eq!(rows(&mut db, "cas").len(), 2);
    // Sin la nieta, la cascada pasa.
    delete(&mut db, "nieta", 100).unwrap();
    delete(&mut db, "p", 1).unwrap();
    assert!(rows(&mut db, "cas").is_empty());
}

#[test]
fn self_reference_and_cascade_depth() {
    let mut db = db();
    let spec = TableSpec {
        columns: vec![col("id", INT, false, None), col("boss", INT, true, None)],
        primary_key: vec![("id".into(), false)],
        foreign_keys: vec![actions(
            fk(&["boss"], "emp", &["id"]),
            FkAction::Cascade,
            FkAction::Cascade,
        )],
        ..Default::default()
    };
    ddl(&mut db, |db, txn| db.create_table(txn, "app", "emp", &spec)).unwrap();
    // Una fila que se apunta a sí misma es su propia madre.
    insert(&mut db, "emp", vec![int(Some(1)), int(Some(1))]).unwrap();
    update(&mut db, "emp", 1, vec![int(Some(2)), int(Some(2))]).unwrap();
    insert(&mut db, "emp", vec![int(Some(3)), int(Some(2))]).unwrap();
    // Cambiar la clave de la raíz arrastra a su subordinado.
    update(&mut db, "emp", 2, vec![int(Some(4)), int(Some(4))]).unwrap();
    assert_eq!(
        rows(&mut db, "emp"),
        vec![
            vec![int(Some(3)), int(Some(4))],
            vec![int(Some(4)), int(Some(4))]
        ]
    );
    delete(&mut db, "emp", 4).unwrap();
    assert!(rows(&mut db, "emp").is_empty());
    // Una cadena más larga que el límite de cascadas: el borrado falla entero.
    let n = MAX_FK_DEPTH as i64 + 3;
    insert(&mut db, "emp", vec![int(Some(1)), int(None)]).unwrap();
    for id in 2..=n {
        insert(&mut db, "emp", vec![int(Some(id)), int(Some(id - 1))]).unwrap();
    }
    is(delete(&mut db, "emp", 1), |e| matches!(e, DbError::FkDepth));
    assert_eq!(rows(&mut db, "emp").len(), n as usize);
    // Dentro del límite, pasa.
    delete(&mut db, "emp", 4).unwrap();
    assert_eq!(rows(&mut db, "emp").len(), 3);
    verify(&mut db);
}

#[test]
fn creation_errors_follow_mysql() {
    let mut db = db();
    parent(&mut db, "p");
    type Case = (ForeignKeySpec, fn(&DbError) -> bool);
    let cases: Vec<Case> = vec![
        (fk(&["pid"], "nada", &["id"]), |e| {
            matches!(e, DbError::FkNoParent { .. })
        }),
        (fk(&["pid"], "p", &["nada"]), |e| {
            matches!(e, DbError::FkNoParentColumn { .. })
        }),
        (fk(&["nada"], "p", &["id"]), |e| {
            matches!(e, DbError::NoSuchColumn(_))
        }),
        (fk(&["pid"], "p", &["v"]), |e| {
            matches!(e, DbError::FkNoIndex(_))
        }),
        (fk(&["pid", "code"], "p", &["id"]), |e| {
            matches!(e, DbError::FkWrongDefinition(_))
        }),
        (fk(&["code"], "p", &["id"]), |e| {
            matches!(e, DbError::FkIncompatible { .. })
        }),
    ];
    for (spec, ok) in cases {
        let r = child(&mut db, "c", vec![spec.clone()]);
        assert!(matches!(&r, Err(e) if ok(e)), "{spec:?}: {r:?}");
    }
    // Un índice con esas columnas que no es único (6125).
    ddl(&mut db, |db, txn| {
        db.create_index(
            txn,
            "app",
            "p",
            &IndexSpec {
                name: "i_v".into(),
                unique: false,
                columns: vec![("v".into(), false)],
            },
        )
    })
    .unwrap();
    is(child(&mut db, "c", vec![fk(&["pid"], "p", &["v"])]), |e| {
        matches!(e, DbError::FkNoUniqueIndex(_))
    });
    // Colación distinta (3780).
    let spec = TableSpec {
        columns: vec![
            col("id", INT, false, None),
            col("code", text(Collation::Utf8mb4AiCi), true, None),
        ],
        primary_key: vec![("id".into(), false)],
        foreign_keys: vec![fk(&["code"], "p", &["code"])],
        ..Default::default()
    };
    is(
        ddl(&mut db, |db, txn| db.create_table(txn, "app", "c", &spec)),
        |e| matches!(e, DbError::FkIncompatible { .. }),
    );
    // SET NULL sobre una columna NOT NULL (1830).
    let spec = TableSpec {
        columns: vec![col("id", INT, false, None), col("pid", INT, false, None)],
        primary_key: vec![("id".into(), false)],
        foreign_keys: vec![actions(
            fk(&["pid"], "p", &["id"]),
            FkAction::SetNull,
            FkAction::Restrict,
        )],
        ..Default::default()
    };
    is(
        ddl(&mut db, |db, txn| db.create_table(txn, "app", "c", &spec)),
        |e| matches!(e, DbError::FkSetNullNotNull { .. }),
    );
    // Nombres únicos por esquema (1826), en otro espacio que los `CHECK`.
    child(&mut db, "c1", vec![named(fk(&["pid"], "p", &["id"]), "f")]).unwrap();
    is(
        child(&mut db, "c2", vec![named(fk(&["pid"], "p", &["id"]), "F")]),
        |e| matches!(e, DbError::DuplicateForeignKey(_)),
    );
    // Ninguna creación fallida dejó nada.
    let txn = db.begin().unwrap();
    assert!(db.table(txn, "app", "c").is_err());
    db.commit(txn).unwrap();
    verify(&mut db);
}

#[test]
fn names_indexes_and_parent_keys() {
    let mut db = db();
    parent(&mut db, "p");
    // Nombres generados y el índice de la hija, creado con el nombre de la clave.
    child(
        &mut db,
        "c",
        vec![fk(&["pid"], "p", &["id"]), fk(&["code"], "p", &["code"])],
    )
    .unwrap();
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", "c").unwrap();
    db.commit(txn).unwrap();
    let names: Vec<&str> = d.foreign_keys.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["c_ibfk_1", "c_ibfk_2"]);
    assert!(d.index("c_ibfk_1").is_some() && d.index("c_ibfk_2").is_some());
    // Por el índice único de la madre.
    insert(&mut db, "p", vec![int(Some(1)), s("a"), int(None)]).unwrap();
    insert(&mut db, "c", vec![int(Some(10)), int(None), s("a")]).unwrap();
    is(
        insert(&mut db, "c", vec![int(Some(11)), int(None), s("A")]),
        |e| matches!(e, DbError::NoReferencedRow(n) if n == "c_ibfk_2"),
    );
    is(
        update(&mut db, "p", 1, vec![int(Some(1)), s("b"), int(None)]),
        |e| matches!(e, DbError::RowIsReferenced(n) if n == "c_ibfk_2"),
    );
    // Una clave cubierta por el principio de la clave primaria no crea índice.
    let spec = TableSpec {
        columns: vec![col("pid", INT, false, None), col("n", INT, false, None)],
        primary_key: vec![("pid".into(), false), ("n".into(), false)],
        foreign_keys: vec![actions(
            fk(&["pid"], "p", &["id"]),
            FkAction::Cascade,
            FkAction::Cascade,
        )],
        ..Default::default()
    };
    ddl(&mut db, |db, txn| {
        db.create_table(txn, "app", "lineas", &spec)
    })
    .unwrap();
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", "lineas").unwrap();
    db.commit(txn).unwrap();
    assert!(d.secondary.is_empty());
    insert(&mut db, "lineas", vec![int(Some(1)), int(Some(1))]).unwrap();
    insert(&mut db, "lineas", vec![int(Some(1)), int(Some(2))]).unwrap();
    delete(&mut db, "c", 10).unwrap();
    delete(&mut db, "p", 1).unwrap();
    assert!(rows(&mut db, "lineas").is_empty());
}

#[test]
fn ddl_keeps_keys_whole() {
    let mut db = db();
    parent(&mut db, "p");
    child(
        &mut db,
        "c",
        vec![fk(&["pid"], "p", &["id"]), fk(&["code"], "p", &["code"])],
    )
    .unwrap();
    is(
        ddl(&mut db, |db, txn| db.drop_table(txn, "app", "p", false)),
        |e| matches!(e, DbError::FkCannotDropParent { child, .. } if child == "c"),
    );
    is(
        ddl(&mut db, |db, txn| db.drop_column(txn, "app", "p", "code")),
        |e| matches!(e, DbError::ColumnInForeignKey { parent: true, .. }),
    );
    is(
        ddl(&mut db, |db, txn| db.drop_column(txn, "app", "c", "pid")),
        |e| matches!(e, DbError::ColumnInForeignKey { parent: false, .. }),
    );
    is(
        ddl(&mut db, |db, txn| db.drop_index(txn, "app", "p", "u_code")),
        |e| matches!(e, DbError::IndexInForeignKey { .. }),
    );
    is(
        ddl(&mut db, |db, txn| {
            db.drop_index(txn, "app", "c", "c_ibfk_1")
        }),
        |e| matches!(e, DbError::IndexInForeignKey { .. }),
    );
    // Sin la clave, el índice se queda y ya se puede quitar.
    ddl(&mut db, |db, txn| {
        db.drop_foreign_key(txn, "app", "c", "C_IBFK_2")
    })
    .unwrap();
    ddl(&mut db, |db, txn| {
        db.drop_index(txn, "app", "c", "c_ibfk_2")
    })
    .unwrap();
    ddl(&mut db, |db, txn| db.drop_index(txn, "app", "p", "u_code")).unwrap();
    is(
        ddl(&mut db, |db, txn| {
            db.drop_foreign_key(txn, "app", "c", "c_ibfk_2")
        }),
        |e| matches!(e, DbError::NoSuchForeignKey(_)),
    );
    // El nombre quitado queda libre.
    ddl(&mut db, |db, txn| {
        db.add_foreign_key(
            txn,
            "app",
            "c",
            &named(fk(&["pid"], "p", &["id"]), "c_ibfk_2"),
            Validate::Now,
        )
    })
    .unwrap();
    // Borrar la hija libera a la madre.
    ddl(&mut db, |db, txn| db.drop_table(txn, "app", "c", false)).unwrap();
    ddl(&mut db, |db, txn| db.drop_table(txn, "app", "p", false)).unwrap();
    verify(&mut db);
}

#[test]
fn drop_database_with_children_outside() {
    let mut db = db();
    parent(&mut db, "p");
    let spec = TableSpec {
        columns: vec![col("id", INT, false, None), col("pid", INT, true, None)],
        primary_key: vec![("id".into(), false)],
        foreign_keys: vec![fk(&["pid"], "p", &["id"])],
        ..Default::default()
    };
    ddl(&mut db, |db, txn| db.create_table(txn, "otro", "c", &spec)).unwrap();
    insert(&mut db, "p", vec![int(Some(1)), int(None), int(None)]).unwrap();
    is(ddl(&mut db, |db, txn| db.drop_schema(txn, "app")), |e| {
        matches!(e, DbError::FkCannotDropParent { .. })
    });
    assert_eq!(rows(&mut db, "p").len(), 1);
    // Con madre e hija en el mismo esquema, se borra todo.
    child(&mut db, "c", vec![fk(&["pid"], "p", &["id"])]).unwrap();
    ddl(&mut db, |db, txn| db.drop_schema(txn, "otro")).unwrap();
    ddl(&mut db, |db, txn| db.drop_schema(txn, "app")).unwrap();
    verify(&mut db);
}

#[test]
fn undrop_brings_keys_back_untrusted() {
    let mut db = db();
    parent(&mut db, "p");
    child(&mut db, "c", vec![fk(&["pid"], "p", &["id"])]).unwrap();
    insert(&mut db, "p", vec![int(Some(1)), int(None), int(None)]).unwrap();
    insert(&mut db, "c", vec![int(Some(10)), int(Some(1)), int(None)]).unwrap();
    ddl(&mut db, |db, txn| db.drop_table(txn, "app", "c", false)).unwrap();
    // En la papelera nada protege a sus filas.
    delete(&mut db, "p", 1).unwrap();
    ddl(&mut db, |db, txn| db.undrop_table(txn, "app", "c", None)).unwrap();
    assert_eq!(
        fk_state(&mut db, "c"),
        vec![("c_ibfk_1".into(), true, false)]
    );
    let r = verify(&mut db);
    assert_eq!(r.untrusted_foreign_keys, 1);
    is(
        ddl(&mut db, |db, txn| {
            db.validate_foreign_key(txn, "app", "c", "c_ibfk_1")
        }),
        |e| matches!(e, DbError::NoReferencedRow(_)),
    );
    // Impuesta: lo nuevo se comprueba.
    is(
        insert(&mut db, "c", vec![int(Some(11)), int(Some(9)), int(None)]),
        |e| matches!(e, DbError::NoReferencedRow(_)),
    );
    insert(&mut db, "p", vec![int(Some(1)), int(None), int(None)]).unwrap();
    ddl(&mut db, |db, txn| {
        db.validate_foreign_key(txn, "app", "c", "c_ibfk_1")
    })
    .unwrap();
    assert_eq!(
        fk_state(&mut db, "c"),
        vec![("c_ibfk_1".into(), true, true)]
    );
    // Sin madre viva, no se recupera.
    ddl(&mut db, |db, txn| db.drop_table(txn, "app", "c", false)).unwrap();
    ddl(&mut db, |db, txn| db.drop_table(txn, "app", "p", false)).unwrap();
    is(
        ddl(&mut db, |db, txn| db.undrop_table(txn, "app", "c", None)),
        |e| matches!(e, DbError::FkNoParent { .. }),
    );
    ddl(&mut db, |db, txn| db.undrop_table(txn, "app", "p", None)).unwrap();
    ddl(&mut db, |db, txn| db.undrop_table(txn, "app", "c", None)).unwrap();
    verify(&mut db);
}

#[test]
fn adding_to_existing_rows_validates_or_defers() {
    let mut db = db();
    parent(&mut db, "p");
    child(&mut db, "c", vec![]).unwrap();
    insert(&mut db, "c", vec![int(Some(10)), int(Some(1)), int(None)]).unwrap();
    is(
        ddl(&mut db, |db, txn| {
            db.add_foreign_key(txn, "app", "c", &fk(&["pid"], "p", &["id"]), Validate::Now)
        }),
        |e| matches!(e, DbError::NoReferencedRow(_)),
    );
    let n = ddl(&mut db, |db, txn| {
        db.add_foreign_key(
            txn,
            "app",
            "c",
            &fk(&["pid"], "p", &["id"]),
            Validate::Later,
        )
    })
    .unwrap();
    assert_eq!(n, "c_ibfk_1");
    assert_eq!(
        fk_state(&mut db, "c"),
        vec![("c_ibfk_1".into(), true, false)]
    );
    assert_eq!(verify(&mut db).untrusted_foreign_keys, 1);
    is(
        ddl(&mut db, |db, txn| {
            db.validate_foreign_key(txn, "app", "c", "c_ibfk_1")
        }),
        |e| matches!(e, DbError::NoReferencedRow(_)),
    );
    insert(&mut db, "p", vec![int(Some(1)), int(None), int(None)]).unwrap();
    ddl(&mut db, |db, txn| {
        db.validate_foreign_key(txn, "app", "c", "c_ibfk_1")
    })
    .unwrap();
    assert_eq!(verify(&mut db).foreign_keys, 1);
    // NOT ENFORCED: no se comprueba, y al volver a imponerla se valida.
    ddl(&mut db, |db, txn| {
        db.alter_foreign_key(txn, "app", "c", "c_ibfk_1", false, Validate::Now)
    })
    .unwrap();
    insert(&mut db, "c", vec![int(Some(11)), int(Some(5)), int(None)]).unwrap();
    is(
        ddl(&mut db, |db, txn| {
            db.validate_foreign_key(txn, "app", "c", "c_ibfk_1")
        }),
        |e| matches!(e, DbError::FkNotEnforced(_)),
    );
    is(
        ddl(&mut db, |db, txn| {
            db.alter_foreign_key(txn, "app", "c", "c_ibfk_1", true, Validate::Now)
        }),
        |e| matches!(e, DbError::NoReferencedRow(_)),
    );
    ddl(&mut db, |db, txn| {
        db.alter_foreign_key(txn, "app", "c", "c_ibfk_1", true, Validate::Later)
    })
    .unwrap();
    assert_eq!(
        fk_state(&mut db, "c"),
        vec![("c_ibfk_1".into(), true, false)]
    );
    verify(&mut db);
}

/// Una hija que se inserta y su madre que se borra a la vez: la segunda espera a la
/// primera y después ve lo que confirmó. Sin sesgo de escritura en ningún orden.
#[test]
fn no_write_skew_between_child_insert_and_parent_delete() {
    let mut db = db();
    parent(&mut db, "p");
    child(&mut db, "c", vec![fk(&["pid"], "p", &["id"])]).unwrap();
    insert(&mut db, "p", vec![int(Some(1)), int(None), int(None)]).unwrap();
    insert(&mut db, "p", vec![int(Some(2)), int(None), int(None)]).unwrap();
    let pk = |db: &mut Db, txn, id| {
        let d = db.table(txn, "app", "p").unwrap();
        (db.primary_key(&d, &[Value::Int(id)]).unwrap(), d)
    };
    // La hija primero.
    let t1 = db.begin().unwrap();
    let c = db.table(t1, "app", "c").unwrap();
    db.insert(t1, &c, &[int(Some(10)), int(Some(1)), int(None)])
        .unwrap();
    let t2 = db.begin().unwrap();
    let (k, d) = pk(&mut db, t2, 1);
    is(db.statement(t2, |db| db.delete(t2, &d, &k)), |e| {
        matches!(e, DbError::Txn(_))
    });
    db.commit(t1).unwrap();
    is(db.statement(t2, |db| db.delete(t2, &d, &k)), |e| {
        matches!(e, DbError::RowIsReferenced(_))
    });
    db.commit(t2).unwrap();
    // La madre primero.
    let t2 = db.begin().unwrap();
    let (k, d) = pk(&mut db, t2, 2);
    db.statement(t2, |db| db.delete(t2, &d, &k)).unwrap();
    let t1 = db.begin().unwrap();
    let c = db.table(t1, "app", "c").unwrap();
    let row = [int(Some(11)), int(Some(2)), int(None)];
    is(db.statement(t1, |db| db.insert(t1, &c, &row)), |e| {
        matches!(e, DbError::Txn(_))
    });
    db.commit(t2).unwrap();
    is(db.statement(t1, |db| db.insert(t1, &c, &row)), |e| {
        matches!(e, DbError::NoReferencedRow(_))
    });
    db.commit(t1).unwrap();
    verify(&mut db);
}

/// Como el `FOR KEY SHARE` de PostgreSQL: una hija pendiente no bloquea los cambios de
/// la madre que no tocan su clave.
#[test]
fn a_pending_child_does_not_block_non_key_updates() {
    let mut db = db();
    parent(&mut db, "p");
    child(&mut db, "c", vec![fk(&["pid"], "p", &["id"])]).unwrap();
    insert(&mut db, "p", vec![int(Some(1)), s("a"), int(None)]).unwrap();
    let t1 = db.begin().unwrap();
    let c = db.table(t1, "app", "c").unwrap();
    db.insert(t1, &c, &[int(Some(10)), int(Some(1)), int(None)])
        .unwrap();
    let t2 = db.begin().unwrap();
    let d = db.table(t2, "app", "p").unwrap();
    let k = db.primary_key(&d, &[Value::Int(1)]).unwrap();
    db.statement(t2, |db| {
        db.update(t2, &d, &k, &[int(Some(1)), s("a"), int(Some(5))])
    })
    .unwrap();
    db.commit(t2).unwrap();
    db.commit(t1).unwrap();
    verify(&mut db);
}

#[test]
fn keys_survive_reopening_and_roll_back() {
    let mut db = db();
    parent(&mut db, "p");
    child(&mut db, "c", vec![]).unwrap();
    // Un ADD FOREIGN KEY deshecho no deja hijas en la madre.
    let txn = db.begin().unwrap();
    db.add_foreign_key(txn, "app", "c", &fk(&["pid"], "p", &["id"]), Validate::Now)
        .unwrap();
    db.rollback(txn).unwrap();
    assert!(fk_state(&mut db, "c").is_empty());
    ddl(&mut db, |db, txn| {
        db.add_foreign_key(txn, "app", "c", &fk(&["pid"], "p", &["id"]), Validate::Now)
    })
    .unwrap();
    let mut db = reopen(db);
    is(
        insert(&mut db, "c", vec![int(Some(10)), int(Some(1)), int(None)]),
        |e| matches!(e, DbError::NoReferencedRow(_)),
    );
    is(
        ddl(&mut db, |db, txn| db.drop_table(txn, "app", "p", false)),
        |e| matches!(e, DbError::FkCannotDropParent { .. }),
    );
    verify(&mut db);
}

/// Validar en la instantánea después de borrar la madre en la misma transacción: la
/// entrada del índice único que la instantánea aún ve (otra transacción cambió después
/// la clave, y el borrado quitó la entrada de la versión última) no cuenta como madre.
#[test]
fn validating_after_deleting_the_parent_ignores_stale_index_entries() {
    let mut db = db();
    parent(&mut db, "p");
    child(&mut db, "c", vec![]).unwrap();
    insert(&mut db, "p", vec![int(Some(3)), s("a"), int(None)]).unwrap();
    insert(&mut db, "c", vec![int(Some(2)), int(None), s("a")]).unwrap();
    let spec = actions(
        fk(&["code"], "p", &["code"]),
        FkAction::Restrict,
        FkAction::SetNull,
    );
    ddl(&mut db, |db, txn| {
        db.add_foreign_key(txn, "app", "c", &spec, Validate::Later)
    })
    .unwrap();
    let t1 = db.begin().unwrap();
    let c = db.table(t1, "app", "c").unwrap();
    assert_eq!(db.scan(t1, &c, &[], &[], usize::MAX).unwrap().len(), 1);
    // Otra transacción quita la clave de la madre: la hija queda con NULL.
    update(&mut db, "p", 3, vec![int(Some(3)), int(None), int(None)]).unwrap();
    assert_eq!(
        rows(&mut db, "c"),
        vec![vec![int(Some(2)), int(None), int(None)]]
    );
    // t1 borra la madre (lo último confirmado: sin clave ni hijas) y valida: en su
    // instantánea la hija aún apunta a 'a', que ya no tiene fila madre.
    let p = db.table(t1, "app", "p").unwrap();
    let pk = db.primary_key(&p, &[Value::Int(3)]).unwrap();
    assert!(db.statement(t1, |db| db.delete(t1, &p, &pk)).unwrap());
    is(db.validate_foreign_key(t1, "app", "c", "c_ibfk_1"), |e| {
        matches!(e, DbError::NoReferencedRow(_))
    });
    db.rollback(t1).unwrap();
    ddl(&mut db, |db, txn| {
        db.validate_foreign_key(txn, "app", "c", "c_ibfk_1")
    })
    .unwrap();
    assert_eq!(verify(&mut db).foreign_keys, 1);
    // Lo mismo si la transacción no borra la madre sino que le cambia la clave: la fila
    // sigue ahí, pero ya no con el valor de la entrada vieja.
    ddl(&mut db, |db, txn| {
        db.alter_foreign_key(txn, "app", "c", "c_ibfk_1", false, Validate::Now)
    })
    .unwrap();
    update(&mut db, "p", 3, vec![int(Some(3)), s("a"), int(None)]).unwrap();
    update(&mut db, "c", 2, vec![int(Some(2)), int(None), s("a")]).unwrap();
    ddl(&mut db, |db, txn| {
        db.alter_foreign_key(txn, "app", "c", "c_ibfk_1", true, Validate::Later)
    })
    .unwrap();
    let t1 = db.begin().unwrap();
    let c = db.table(t1, "app", "c").unwrap();
    assert_eq!(db.scan(t1, &c, &[], &[], usize::MAX).unwrap().len(), 1);
    update(&mut db, "p", 3, vec![int(Some(3)), s("b"), int(None)]).unwrap();
    let p = db.table(t1, "app", "p").unwrap();
    let pk = db.primary_key(&p, &[Value::Int(3)]).unwrap();
    db.statement(t1, |db| {
        db.update(t1, &p, &pk, &[int(Some(3)), s("c"), int(None)])
    })
    .unwrap();
    is(db.validate_foreign_key(t1, "app", "c", "c_ibfk_1"), |e| {
        matches!(e, DbError::NoReferencedRow(_))
    });
    db.rollback(t1).unwrap();
    verify(&mut db);
}

/// Una hija que apunta a una clave que su madre aún no ha confirmado (fila nueva o clave
/// cambiada) espera a la madre, como en InnoDB, en lugar de fallar con 1452; si la madre
/// se deshace, falla entonces.
#[test]
fn a_child_waits_for_an_uncommitted_parent_key() {
    let mut db = db();
    parent(&mut db, "p");
    child(
        &mut db,
        "c",
        vec![fk(&["pid"], "p", &["id"]), fk(&["code"], "p", &["code"])],
    )
    .unwrap();
    insert(&mut db, "p", vec![int(Some(1)), s("a"), int(None)]).unwrap();
    insert(&mut db, "c", vec![int(Some(9)), int(None), int(None)]).unwrap();
    // La madre cambia sus dos claves (la primaria y la única) sin confirmar.
    let t1 = db.begin().unwrap();
    let p = db.table(t1, "app", "p").unwrap();
    let k = db.primary_key(&p, &[Value::Int(1)]).unwrap();
    db.statement(t1, |db| {
        db.update(t1, &p, &k, &[int(Some(2)), s("b"), int(None)])
    })
    .unwrap();
    let t2 = db.begin().unwrap();
    let c = db.table(t2, "app", "c").unwrap();
    let by_id = [int(Some(10)), int(Some(2)), int(None)];
    let by_code = [int(Some(11)), int(None), s("b")];
    is(db.statement(t2, |db| db.insert(t2, &c, &by_id)), |e| {
        matches!(e, DbError::Txn(_))
    });
    is(db.statement(t2, |db| db.insert(t2, &c, &by_code)), |e| {
        matches!(e, DbError::Txn(_))
    });
    db.commit(t1).unwrap();
    db.statement(t2, |db| db.insert(t2, &c, &by_id)).unwrap();
    db.statement(t2, |db| db.insert(t2, &c, &by_code)).unwrap();
    db.commit(t2).unwrap();
    // Una madre nueva sin confirmar, que al final se deshace.
    let t1 = db.begin().unwrap();
    let p = db.table(t1, "app", "p").unwrap();
    db.insert(t1, &p, &[int(Some(3)), s("z"), int(None)])
        .unwrap();
    let t2 = db.begin().unwrap();
    let c = db.table(t2, "app", "c").unwrap();
    let row = [int(Some(12)), int(Some(3)), int(None)];
    let ck = db.primary_key(&c, &[Value::Int(9)]).unwrap();
    is(db.statement(t2, |db| db.insert(t2, &c, &row)), |e| {
        matches!(e, DbError::Txn(_))
    });
    // Cambiar la clave de una hija hacia la madre pendiente espera igual.
    is(
        db.statement(t2, |db| {
            db.update(t2, &c, &ck, &[int(Some(9)), int(None), s("z")])
        }),
        |e| matches!(e, DbError::Txn(_)),
    );
    db.rollback(t1).unwrap();
    is(db.statement(t2, |db| db.insert(t2, &c, &row)), |e| {
        matches!(e, DbError::NoReferencedRow(_))
    });
    db.commit(t2).unwrap();
    verify(&mut db);
}

/// `delete` y `update` son atómicos por sí mismos cuando la tabla tiene hijas: sin que
/// quien llama abra una sentencia, una cascada que falla a medias no deja nada escrito
/// en la transacción.
#[test]
fn delete_and_update_are_atomic_without_an_outer_statement() {
    let mut db = db();
    parent(&mut db, "p");
    let cascade = actions(
        fk(&["pid"], "p", &["id"]),
        FkAction::Cascade,
        FkAction::Cascade,
    );
    child(&mut db, "cas", vec![cascade]).unwrap();
    let spec = TableSpec {
        columns: vec![col("id", INT, false, None), col("cid", INT, true, None)],
        primary_key: vec![("id".into(), false)],
        foreign_keys: vec![fk(&["cid"], "cas", &["id"])],
        ..Default::default()
    };
    ddl(&mut db, |db, txn| {
        db.create_table(txn, "app", "nieta", &spec)
    })
    .unwrap();
    insert(&mut db, "p", vec![int(Some(1)), int(None), int(None)]).unwrap();
    insert(&mut db, "cas", vec![int(Some(10)), int(Some(1)), int(None)]).unwrap();
    insert(&mut db, "cas", vec![int(Some(11)), int(Some(1)), int(None)]).unwrap();
    insert(&mut db, "nieta", vec![int(Some(100)), int(Some(11))]).unwrap();
    let txn = db.begin().unwrap();
    let p = db.table(txn, "app", "p").unwrap();
    let cas = db.table(txn, "app", "cas").unwrap();
    let k = db.primary_key(&p, &[Value::Int(1)]).unwrap();
    let count = |db: &mut Db, d| db.scan(txn, d, &[], &[], usize::MAX).unwrap().len();
    // La primera hija se borra en cascada; la segunda tiene una nieta que lo impide.
    is(db.delete(txn, &p, &k), |e| {
        matches!(e, DbError::RowIsReferenced(_))
    });
    assert_eq!((count(&mut db, &p), count(&mut db, &cas)), (1, 2));
    // Lo mismo al borrar una hija con nieta desde su propia tabla, y al cambiar la clave.
    let ck = db.primary_key(&cas, &[Value::Int(11)]).unwrap();
    is(db.delete(txn, &cas, &ck), |e| {
        matches!(e, DbError::RowIsReferenced(_))
    });
    is(
        db.update(txn, &cas, &ck, &[int(Some(12)), int(Some(1)), int(None)]),
        |e| matches!(e, DbError::RowIsReferenced(_)),
    );
    assert_eq!(count(&mut db, &cas), 2);
    db.commit(txn).unwrap();
    assert_eq!(rows(&mut db, "p").len(), 1);
    assert_eq!(rows(&mut db, "cas").len(), 2);
    assert_eq!(rows(&mut db, "cas")[1][0], int(Some(11)));
    verify(&mut db);
}

/// Dentro de una cascada, cada hija se relee tras bloquearla: actuar sobre una puede
/// haber cambiado a otra de la misma lista, que entonces ya no apunta a la madre.
#[test]
fn a_cascade_rereads_each_child_before_acting() {
    let mut db = db();
    parent(&mut db, "p");
    // `pid` apunta a `p` (borrado en cascada) y a la propia `c` (SET NULL).
    child(
        &mut db,
        "c",
        vec![
            actions(
                fk(&["pid"], "p", &["id"]),
                FkAction::Cascade,
                FkAction::Restrict,
            ),
            actions(
                fk(&["pid"], "c", &["id"]),
                FkAction::SetNull,
                FkAction::Restrict,
            ),
        ],
    )
    .unwrap();
    insert(&mut db, "p", vec![int(Some(1)), int(None), int(None)]).unwrap();
    insert(&mut db, "c", vec![int(Some(1)), int(Some(1)), int(None)]).unwrap();
    insert(&mut db, "c", vec![int(Some(2)), int(Some(1)), int(None)]).unwrap();
    // Borrar la madre borra la hija 1, y eso deja a la hija 2 con NULL: cuando la
    // cascada llega a ella ya no apunta a la madre, y se queda.
    delete(&mut db, "p", 1).unwrap();
    assert_eq!(
        rows(&mut db, "c"),
        vec![vec![int(Some(2)), int(None), int(None)]]
    );
    verify(&mut db);
}

/// El límite de cascadas vale también para los cambios de clave: una cadena de tablas
/// cuya clave primaria apunta a la anterior con `ON UPDATE CASCADE` pasa con
/// `MAX_FK_DEPTH` niveles y falla entera con uno más.
#[test]
fn update_cascades_stop_at_the_depth_limit() {
    let mut db = db();
    let table = |db: &mut Db, i: usize, id: i64| {
        let fks = if i == 0 {
            vec![]
        } else {
            let prev = format!("t{}", i - 1);
            vec![actions(
                fk(&["id"], &prev, &["id"]),
                FkAction::Restrict,
                FkAction::Cascade,
            )]
        };
        let spec = TableSpec {
            columns: vec![col("id", INT, false, None)],
            primary_key: vec![("id".into(), false)],
            foreign_keys: fks,
            ..Default::default()
        };
        let name = format!("t{i}");
        ddl(db, |db, txn| db.create_table(txn, "app", &name, &spec)).unwrap();
        insert(db, &name, vec![int(Some(id))]).unwrap();
    };
    for i in 0..=MAX_FK_DEPTH {
        table(&mut db, i, 1);
    }
    let last = format!("t{MAX_FK_DEPTH}");
    update(&mut db, "t0", 1, vec![int(Some(2))]).unwrap();
    assert_eq!(rows(&mut db, &last), vec![vec![int(Some(2))]]);
    // Un nivel más: falla y no cambia nada.
    table(&mut db, MAX_FK_DEPTH + 1, 2);
    is(update(&mut db, "t0", 2, vec![int(Some(3))]), |e| {
        matches!(e, DbError::FkDepth)
    });
    assert_eq!(rows(&mut db, "t0"), vec![vec![int(Some(2))]]);
    assert_eq!(rows(&mut db, &last), vec![vec![int(Some(2))]]);
    verify(&mut db);
}

/// Una clave compuesta usa el índice de la hija que empieza por sus columnas en
/// cualquier orden: no se crea otro, y las cascadas encuentran las hijas por él.
#[test]
fn a_composite_key_uses_a_child_index_in_another_order() {
    let mut db = db();
    let pp = TableSpec {
        columns: vec![col("x", INT, false, None), col("y", INT, false, None)],
        primary_key: vec![("x".into(), false), ("y".into(), false)],
        ..Default::default()
    };
    ddl(&mut db, |db, txn| db.create_table(txn, "app", "pp", &pp)).unwrap();
    let cc = TableSpec {
        columns: vec![
            col("id", INT, false, None),
            col("b", INT, true, None),
            col("a", INT, true, None),
        ],
        primary_key: vec![("id".into(), false)],
        indexes: vec![IndexSpec {
            name: "i_ba".into(),
            unique: false,
            columns: vec![("b".into(), false), ("a".into(), true)],
        }],
        foreign_keys: vec![actions(
            fk(&["a", "b"], "pp", &["x", "y"]),
            FkAction::Cascade,
            FkAction::Cascade,
        )],
        ..Default::default()
    };
    ddl(&mut db, |db, txn| db.create_table(txn, "app", "cc", &cc)).unwrap();
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", "cc").unwrap();
    db.commit(txn).unwrap();
    assert_eq!(d.secondary.len(), 1);
    insert(&mut db, "pp", vec![int(Some(1)), int(Some(2))]).unwrap();
    insert(&mut db, "pp", vec![int(Some(2)), int(Some(2))]).unwrap();
    insert(
        &mut db,
        "cc",
        vec![int(Some(10)), int(Some(2)), int(Some(1))],
    )
    .unwrap();
    insert(
        &mut db,
        "cc",
        vec![int(Some(11)), int(Some(2)), int(Some(2))],
    )
    .unwrap();
    // Las columnas se emparejan por la clave, no por su orden en el índice.
    is(
        insert(
            &mut db,
            "cc",
            vec![int(Some(12)), int(Some(1)), int(Some(2))],
        ),
        |e| matches!(e, DbError::NoReferencedRow(_)),
    );
    let on_pp = |db: &mut Db, y: i64, new: Option<Vec<Value>>| {
        run(db, |db, txn| {
            let d = db.table(txn, "app", "pp")?;
            let pk = db.primary_key(&d, &[Value::Int(1), Value::Int(y)])?;
            match new {
                Some(row) => db.update(txn, &d, &pk, &row).map(|_| ()),
                None => db.delete(txn, &d, &pk).map(|_| ()),
            }
        })
    };
    on_pp(&mut db, 2, Some(vec![int(Some(1)), int(Some(3))])).unwrap();
    assert_eq!(
        rows(&mut db, "cc")[0],
        vec![int(Some(10)), int(Some(3)), int(Some(1))]
    );
    on_pp(&mut db, 3, None).unwrap();
    assert_eq!(
        rows(&mut db, "cc"),
        vec![vec![int(Some(11)), int(Some(2)), int(Some(2))]]
    );
    verify(&mut db);
}

/// `TEXT` y `BLOB` no pueden formar parte de una clave foránea (3780), aunque los dos
/// lados sean del mismo tipo y la madre tenga un índice único sobre la columna.
#[test]
fn text_and_blob_columns_cannot_be_foreign_keys() {
    let mut db = db();
    for (name, ty) in [
        (
            "t",
            ColumnType::Text {
                collation: Collation::Utf8mb4Bin,
            },
        ),
        ("b", ColumnType::Blob),
    ] {
        let parent = format!("p_{name}");
        let spec = TableSpec {
            columns: vec![col("id", INT, false, None), col("doc", ty, true, None)],
            primary_key: vec![("id".into(), false)],
            indexes: vec![IndexSpec {
                name: "u_doc".into(),
                unique: true,
                columns: vec![("doc".into(), false)],
            }],
            ..Default::default()
        };
        ddl(&mut db, |db, txn| {
            db.create_table(txn, "app", &parent, &spec)
        })
        .unwrap();
        let child = TableSpec {
            columns: vec![col("id", INT, false, None), col("doc", ty, true, None)],
            primary_key: vec![("id".into(), false)],
            foreign_keys: vec![fk(&["doc"], &parent, &["doc"])],
            ..Default::default()
        };
        is(
            ddl(&mut db, |db, txn| {
                db.create_table(txn, "app", &format!("c_{name}"), &child)
            }),
            |e| matches!(e, DbError::FkIncompatible { .. }),
        );
    }
    verify(&mut db);
}

/// La clave referenciada debe ser un índice único completo: el principio de una clave
/// única compuesta no basta (6125), porque no identifica una sola fila madre.
#[test]
fn a_prefix_of_a_unique_key_is_not_a_parent_key() {
    let mut db = db();
    let pp = TableSpec {
        columns: vec![col("x", INT, false, None), col("y", INT, false, None)],
        primary_key: vec![("x".into(), false), ("y".into(), false)],
        ..Default::default()
    };
    ddl(&mut db, |db, txn| db.create_table(txn, "app", "pp", &pp)).unwrap();
    let cc = |cols: &[&str], pcols: &[&str]| TableSpec {
        columns: vec![
            col("id", INT, false, None),
            col("a", INT, true, None),
            col("b", INT, true, None),
        ],
        primary_key: vec![("id".into(), false)],
        foreign_keys: vec![fk(cols, "pp", pcols)],
        ..Default::default()
    };
    is(
        ddl(&mut db, |db, txn| {
            db.create_table(txn, "app", "cc", &cc(&["a"], &["x"]))
        }),
        |e| matches!(e, DbError::FkNoUniqueIndex(_)),
    );
    // Sin ningún índice que empiece por la columna: 1822.
    is(
        ddl(&mut db, |db, txn| {
            db.create_table(txn, "app", "cc", &cc(&["a"], &["y"]))
        }),
        |e| matches!(e, DbError::FkNoIndex(_)),
    );
    ddl(&mut db, |db, txn| {
        db.create_table(txn, "app", "cc", &cc(&["b", "a"], &["y", "x"]))
    })
    .unwrap();
    verify(&mut db);
}

/// Repetir una columna de la madre es una definición incorrecta (1239), no un índice
/// que falta.
#[test]
fn repeated_parent_columns_are_a_wrong_definition() {
    let mut db = db();
    parent(&mut db, "p");
    let spec = TableSpec {
        columns: vec![
            col("id", INT, false, None),
            col("a", INT, true, None),
            col("b", INT, true, None),
        ],
        primary_key: vec![("id".into(), false)],
        foreign_keys: vec![fk(&["a", "b"], "p", &["id", "id"])],
        ..Default::default()
    };
    is(
        ddl(&mut db, |db, txn| db.create_table(txn, "app", "c", &spec)),
        |e| matches!(e, DbError::FkWrongDefinition(_)),
    );
}

/// El nombre generado sigue al mayor ordinal generado de la tabla, como en MySQL, aunque
/// haya huecos por debajo.
#[test]
fn generated_names_follow_the_highest_ordinal() {
    let mut db = db();
    parent(&mut db, "p");
    child(
        &mut db,
        "c",
        vec![
            named(fk(&["pid"], "p", &["id"]), "c_ibfk_2"),
            named(fk(&["code"], "p", &["code"]), "c_ibfk_7"),
        ],
    )
    .unwrap();
    let n = ddl(&mut db, |db, txn| {
        db.add_foreign_key(txn, "app", "c", &fk(&["pid"], "p", &["id"]), Validate::Now)
    })
    .unwrap();
    assert_eq!(n, "c_ibfk_8");
}

/// Un nombre generado salta los que ya usa otra tabla del esquema, en lugar de chocar
/// con ellos (1826).
#[test]
fn generated_names_skip_those_taken_in_the_schema() {
    let mut db = db();
    parent(&mut db, "p");
    child(
        &mut db,
        "d",
        vec![named(fk(&["pid"], "p", &["id"]), "c_ibfk_1")],
    )
    .unwrap();
    child(&mut db, "c", vec![fk(&["pid"], "p", &["id"])]).unwrap();
    assert_eq!(
        fk_state(&mut db, "c"),
        vec![("c_ibfk_2".into(), true, true)]
    );
    let n = ddl(&mut db, |db, txn| {
        db.add_foreign_key(
            txn,
            "app",
            "c",
            &named(fk(&["pid"], "p", &["id"]), "c_ibfk_3"),
            Validate::Now,
        )?;
        db.add_foreign_key(
            txn,
            "app",
            "d",
            &named(fk(&["pid"], "p", &["id"]), "c_ibfk_4"),
            Validate::Now,
        )?;
        db.add_foreign_key(txn, "app", "c", &fk(&["pid"], "p", &["id"]), Validate::Now)
    })
    .unwrap();
    assert_eq!(n, "c_ibfk_5");
}

/// `DROP FOREIGN KEY` suelta a la madre: deja de tener a la hija apuntada, sus filas se
/// pueden borrar y la tabla también. Igual con una clave hacia la propia tabla.
#[test]
fn dropping_a_key_frees_the_parent() {
    let mut db = db();
    parent(&mut db, "p");
    child(
        &mut db,
        "c",
        vec![
            fk(&["pid"], "p", &["id"]),
            fk(&["code"], "p", &["code"]),
            fk(&["pid"], "c", &["id"]),
        ],
    )
    .unwrap();
    insert(&mut db, "p", vec![int(Some(1)), s("a"), int(None)]).unwrap();
    insert(&mut db, "c", vec![int(Some(1)), int(Some(1)), s("a")]).unwrap();
    let referrers = |db: &mut Db, t: &str| {
        let txn = db.begin().unwrap();
        let d = db.table(txn, "app", t).unwrap();
        db.commit(txn).unwrap();
        d.referenced_by
            .iter()
            .map(|r| r.name.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(referrers(&mut db, "p"), ["c_ibfk_1", "c_ibfk_2"]);
    assert_eq!(referrers(&mut db, "c"), ["c_ibfk_3"]);
    ddl(&mut db, |db, txn| {
        db.drop_foreign_key(txn, "app", "c", "c_ibfk_1")
    })
    .unwrap();
    assert_eq!(referrers(&mut db, "p"), ["c_ibfk_2"]);
    verify(&mut db);
    ddl(&mut db, |db, txn| {
        db.drop_foreign_key(txn, "app", "c", "c_ibfk_3")
    })
    .unwrap();
    assert!(referrers(&mut db, "c").is_empty());
    verify(&mut db);
    is(
        delete(&mut db, "p", 1),
        |e| matches!(e, DbError::RowIsReferenced(n) if n == "c_ibfk_2"),
    );
    ddl(&mut db, |db, txn| {
        db.drop_foreign_key(txn, "app", "c", "c_ibfk_2")
    })
    .unwrap();
    assert!(referrers(&mut db, "p").is_empty());
    assert_eq!(verify(&mut db).foreign_keys, 0);
    delete(&mut db, "p", 1).unwrap();
    ddl(&mut db, |db, txn| db.drop_table(txn, "app", "p", false)).unwrap();
    verify(&mut db);
}

/// Añadir o volver a imponer una clave valida lo último confirmado, no la instantánea de
/// la transacción: con las tablas bloqueadas en exclusiva, eso es todo lo que hay.
#[test]
fn adding_a_key_validates_the_latest_rows() {
    let mut db = db();
    parent(&mut db, "p");
    child(&mut db, "c", vec![]).unwrap();
    insert(&mut db, "c", vec![int(Some(10)), int(Some(1)), int(None)]).unwrap();
    // La madre llega después de que la transacción fije su instantánea.
    let t1 = db.begin().unwrap();
    let c = db.table(t1, "app", "c").unwrap();
    assert_eq!(db.scan(t1, &c, &[], &[], usize::MAX).unwrap().len(), 1);
    insert(&mut db, "p", vec![int(Some(1)), int(None), int(None)]).unwrap();
    db.add_foreign_key(t1, "app", "c", &fk(&["pid"], "p", &["id"]), Validate::Now)
        .unwrap();
    db.alter_foreign_key(t1, "app", "c", "c_ibfk_1", false, Validate::Now)
        .unwrap();
    db.commit(t1).unwrap();
    // Y una huérfana que llega después también se ve.
    let t1 = db.begin().unwrap();
    let c = db.table(t1, "app", "c").unwrap();
    assert_eq!(db.scan(t1, &c, &[], &[], usize::MAX).unwrap().len(), 1);
    insert(&mut db, "c", vec![int(Some(11)), int(Some(7)), int(None)]).unwrap();
    is(
        db.alter_foreign_key(t1, "app", "c", "c_ibfk_1", true, Validate::Now),
        |e| matches!(e, DbError::NoReferencedRow(_)),
    );
    db.rollback(t1).unwrap();
    let t1 = db.begin().unwrap();
    let c = db.table(t1, "app", "c").unwrap();
    assert_eq!(db.scan(t1, &c, &[], &[], usize::MAX).unwrap().len(), 2);
    insert(&mut db, "p", vec![int(Some(7)), int(None), int(None)]).unwrap();
    db.alter_foreign_key(t1, "app", "c", "c_ibfk_1", true, Validate::Now)
        .unwrap();
    db.commit(t1).unwrap();
    assert_eq!(verify(&mut db).foreign_keys, 1);
}

/// `verify` denuncia un catálogo en el que la clave y su registro inverso no coinciden.
/// El motor no produce ese estado: aquí se estropea a mano, registro a registro.
#[test]
fn verify_catches_keys_and_referrers_that_disagree() {
    use kabi_catalog::db::CATALOG_ROOT;
    let mut db = db();
    parent(&mut db, "p");
    child(&mut db, "c", vec![fk(&["pid"], "p", &["id"])]).unwrap();
    let txn = db.begin().unwrap();
    let (p, c) = (
        db.table(txn, "app", "p").unwrap(),
        db.table(txn, "app", "c").unwrap(),
    );
    db.commit(txn).unwrap();
    // Registro inverso de `p`: 'T' + tabla + 5 + hija + nombre.
    let mut key = vec![b'T'];
    key.extend_from_slice(&p.id.to_be_bytes());
    key.push(5);
    key.extend_from_slice(&c.id.to_be_bytes());
    key.extend_from_slice(b"c_ibfk_1");
    let corrupt = |db: &mut Db, txn| {
        is(db.verify(txn), |e| matches!(e, DbError::Corrupt(_)));
        db.rollback(txn).unwrap();
    };
    // La clave sin su registro inverso.
    let txn = db.begin().unwrap();
    let value = db
        .txn_manager()
        .get(txn, CATALOG_ROOT, &key)
        .unwrap()
        .expect("registro inverso");
    db.txn_manager().delete(txn, CATALOG_ROOT, &key).unwrap();
    corrupt(&mut db, txn);
    // Un registro inverso de una clave que no existe.
    let txn = db.begin().unwrap();
    let mut other = key.clone();
    other.pop();
    other.push(b'9');
    db.txn_manager()
        .put(txn, CATALOG_ROOT, &other, &value)
        .unwrap();
    corrupt(&mut db, txn);
    verify(&mut db);
}
