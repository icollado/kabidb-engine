//! Esquemas, papelera, `UNDROP` y purga, paso a paso (la simulación los prueba al azar).

use kabi_catalog::{ColumnSpec, Database, DbError, PurgeKind, PurgeState, TableSpec};
use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_types::{ColumnType, Value};
use std::sync::Arc;

fn db() -> Database<SimDisk> {
    let cfg = BufferConfig {
        base_page_size: 1024,
        classes: 1,
        memory_budget: 1 << 20,
        cooling_percent: 20,
    };
    let mut rng = Rng::new(1);
    let d = SimDisk::new;
    let enc = Encryption::On {
        master: Arc::new(LocalMasterKey::new("pruebas", [7; 32])),
        entropy: Entropy::seeded(rng.fork()),
    };
    let store = Store::open(cfg, vec![d()], d(), d(), d(), rng.fork(), enc).unwrap();
    Database::create(store).unwrap()
}

fn spec() -> TableSpec {
    TableSpec {
        columns: vec![ColumnSpec {
            name: "id".into(),
            ty: ColumnType::Int { unsigned: false },
            nullable: false,
            default: None,
            auto_increment: false,
            default_expr: None,
        }],
        primary_key: vec![("id".into(), false)],
        indexes: vec![],
        checks: vec![],
        foreign_keys: vec![],
    }
}

fn rows(db: &mut Database<SimDisk>, schema: &str, name: &str) -> Vec<Vec<Value>> {
    let txn = db.begin().unwrap();
    let d = db.table(txn, schema, name).unwrap();
    let out = db.scan(txn, &d, &[], &[], usize::MAX).unwrap();
    db.commit(txn).unwrap();
    out.into_iter().map(|(_, v)| v).collect()
}

/// Crea `name` con las filas `ids` en una transacción propia.
fn table_with(db: &mut Database<SimDisk>, name: &str, ids: &[i64]) {
    let txn = db.begin().unwrap();
    db.create_table(txn, "app", name, &spec()).unwrap();
    let d = db.table(txn, "app", name).unwrap();
    for &id in ids {
        db.insert(txn, &d, &[Value::Int(id)]).unwrap();
    }
    db.commit(txn).unwrap();
}

fn ddl(
    db: &mut Database<SimDisk>,
    f: impl FnOnce(&mut Database<SimDisk>, u64) -> kabi_catalog::Result<()>,
) {
    let txn = db.begin().unwrap();
    f(db, txn).unwrap();
    db.commit(txn).unwrap();
}

#[test]
fn schemas_are_catalog_objects() {
    let mut db = db();
    let txn = db.begin().unwrap();
    assert!(matches!(
        db.create_table(txn, "app", "t", &spec()),
        Err(DbError::NoSuchSchema(_))
    ));
    db.create_schema(txn, "app").unwrap();
    assert!(matches!(
        db.create_schema(txn, "app"),
        Err(DbError::SchemaExists(_))
    ));
    db.commit(txn).unwrap();
    table_with(&mut db, "t", &[1, 2]);

    // `DROP DATABASE` manda sus tablas a la papelera.
    let txn = db.begin().unwrap();
    assert_eq!(db.drop_schema(txn, "app").unwrap(), 1);
    assert!(db.tables(txn).unwrap().is_empty());
    assert!(matches!(
        db.undrop_table(txn, "app", "t", None),
        Err(DbError::NoSuchSchema(_))
    ));
    db.commit(txn).unwrap();
    ddl(&mut db, |db, txn| db.create_schema(txn, "app"));
    ddl(&mut db, |db, txn| db.undrop_table(txn, "app", "t", None));
    assert_eq!(
        rows(&mut db, "app", "t"),
        vec![vec![Value::Int(1)], vec![Value::Int(2)]]
    );
}

#[test]
fn drop_goes_to_the_bin_and_undrop_brings_it_back() {
    let mut db = db();
    ddl(&mut db, |db, txn| db.create_schema(txn, "app"));
    table_with(&mut db, "t", &[1]);
    ddl(&mut db, |db, txn| db.drop_table(txn, "app", "t", false));
    table_with(&mut db, "t", &[2]);
    ddl(&mut db, |db, txn| db.drop_table(txn, "app", "t", false));
    table_with(&mut db, "t", &[3]);

    let txn = db.begin().unwrap();
    let bin = db.recycle_bin(txn).unwrap();
    assert_eq!(bin.len(), 2);
    assert!(bin[0].seq > bin[1].seq, "la más reciente primero");
    // El nombre está ocupado: hay que renombrar.
    assert!(matches!(
        db.undrop_table(txn, "app", "t", None),
        Err(DbError::TableExists)
    ));
    // Sale la borrada más recientemente.
    db.undrop_table(txn, "app", "t", Some("t2")).unwrap();
    db.undrop_table(txn, "app", "t", Some("t1")).unwrap();
    assert!(matches!(
        db.undrop_table(txn, "app", "t", Some("t0")),
        Err(DbError::NoSuchTable)
    ));
    db.commit(txn).unwrap();
    assert_eq!(rows(&mut db, "app", "t1"), vec![vec![Value::Int(1)]]);
    assert_eq!(rows(&mut db, "app", "t2"), vec![vec![Value::Int(2)]]);
    assert_eq!(rows(&mut db, "app", "t"), vec![vec![Value::Int(3)]]);

    // `PURGE` se salta la papelera; un rollback la deja como estaba.
    ddl(&mut db, |db, txn| db.drop_table(txn, "app", "t1", true));
    let txn = db.begin().unwrap();
    db.drop_table(txn, "app", "t2", false).unwrap();
    db.rollback(txn).unwrap();
    let txn = db.begin().unwrap();
    assert!(db.recycle_bin(txn).unwrap().is_empty());
    db.commit(txn).unwrap();
}

#[test]
fn purge_honours_snapshots_and_retention_and_frees_pages() {
    let mut db = db();
    db.set_now(1_000);
    ddl(&mut db, |db, txn| db.create_schema(txn, "app"));
    let ids: Vec<i64> = (0..300).collect();
    table_with(&mut db, "old", &ids);
    // Una instantánea anterior al borrado lo retiene.
    let reader = db.begin().unwrap();
    // Las muestras de tiempo son de una por segundo: el borrado deja la suya.
    db.set_now(2_000);
    ddl(&mut db, |db, txn| db.drop_table(txn, "app", "old", false));
    db.set_now(10_000);
    table_with(&mut db, "new", &[1]);
    ddl(&mut db, |db, txn| db.drop_table(txn, "app", "new", false));
    assert_eq!(db.purge_to(u64::MAX).unwrap().tables, 0);
    db.commit(reader).unwrap();

    // Con 5 s de retención, a los 12 s solo se va la borrada a los 2 s.
    let free_before = db.txn_manager().store_mut().free_pages().len();
    let r = db.purge(12_000, 5_000).unwrap();
    assert_eq!(r.tables, 1);
    assert!(db.txn_manager().store_mut().free_pages().len() > free_before);
    let txn = db.begin().unwrap();
    let bin = db.recycle_bin(txn).unwrap();
    assert_eq!(
        bin.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        ["new"]
    );
    db.commit(txn).unwrap();

    assert_eq!(db.purge_to(u64::MAX).unwrap().tables, 1);
    assert_eq!(db.txn_manager().residue().unwrap(), (0, 0));
}

fn purge_states(db: &mut Database<SimDisk>) -> Vec<(PurgeKind, String, PurgeState)> {
    let txn = db.begin().unwrap();
    let out = db
        .purge_status(txn)
        .unwrap()
        .into_iter()
        .map(|p| {
            (
                p.kind,
                format!("{}.{}{}", p.schema, p.table, p.index),
                p.state,
            )
        })
        .collect();
    db.commit(txn).unwrap();
    out
}

#[test]
fn the_purge_status_view_follows_each_deletion_to_the_end() {
    let mut db = db();
    ddl(&mut db, |db, t| db.create_schema(t, "app"));
    table_with(&mut db, "a", &[1, 2]);
    table_with(&mut db, "b", &[3]);
    // DROP ... PURGE: retenida hasta que la purga pase su commit.
    ddl(&mut db, |db, t| db.drop_table(t, "app", "a", true));
    assert_eq!(
        purge_states(&mut db),
        vec![(PurgeKind::Table, "app.a".into(), PurgeState::PendingPurge)]
    );
    db.purge_to(u64::MAX).unwrap();
    assert_eq!(purge_states(&mut db)[0].2, PurgeState::PendingCheckpoint);
    db.txn_manager().store_mut().checkpoint().unwrap();
    assert_eq!(purge_states(&mut db)[0].2, PurgeState::Complete);
    // DROP DATABASE: la tabla va a la papelera y la clave del esquema espera a que se
    // purgue; después, todo completo.
    let txn = db.begin().unwrap();
    db.drop_schema(txn, "app").unwrap();
    db.commit(txn).unwrap();
    let states = purge_states(&mut db);
    assert_eq!(
        states[1],
        (PurgeKind::Schema, "app.".into(), PurgeState::PendingPurge)
    );
    db.purge_to(u64::MAX).unwrap();
    let states = purge_states(&mut db);
    assert_eq!(states.len(), 3, "{states:?}");
    assert!(
        states[1..]
            .iter()
            .all(|s| s.2 == PurgeState::PendingCheckpoint),
        "{states:?}"
    );
    db.txn_manager().store_mut().checkpoint().unwrap();
    assert!(
        purge_states(&mut db)
            .iter()
            .all(|s| s.2 == PurgeState::Complete)
    );
    assert!(db.txn_manager().store_mut().live_keys().is_empty());
}

#[test]
fn an_aborted_create_leaves_no_key_behind() {
    let mut db = db();
    let txn = db.begin().unwrap();
    db.create_schema(txn, "app").unwrap();
    db.create_table(txn, "app", "t", &spec()).unwrap();
    assert_eq!(db.txn_manager().store_mut().live_keys().len(), 2);
    db.rollback(txn).unwrap();
    assert!(db.txn_manager().store_mut().live_keys().is_empty());
}
