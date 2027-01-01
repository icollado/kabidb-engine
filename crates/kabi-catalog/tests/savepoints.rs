//! Puntos de guardado con nombre y atomicidad de cada sentencia, paso a paso (la
//! simulación los prueba al azar).

use kabi_catalog::{ColumnSpec, Database, DbError, TableSpec};
use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BufferConfig, Encryption, Entropy, KeyState, LocalMasterKey, Store};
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
    let mut db = Database::create(store).unwrap();
    let txn = db.begin().unwrap();
    db.create_schema(txn, "app").unwrap();
    db.commit(txn).unwrap();
    db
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

fn ids(db: &mut Database<SimDisk>, txn: u64, name: &str) -> Vec<i64> {
    let d = db.table(txn, "app", name).unwrap();
    db.scan(txn, &d, &[], &[], usize::MAX)
        .unwrap()
        .into_iter()
        .map(|(_, v)| match v[0] {
            Value::Int(n) => n,
            ref other => panic!("{other:?}"),
        })
        .collect()
}

fn insert(db: &mut Database<SimDisk>, txn: u64, name: &str, id: i64) {
    let d = db.table(txn, "app", name).unwrap();
    db.insert(txn, &d, &[Value::Int(id)]).unwrap();
}

#[test]
fn savepoints_follow_mysql_rules() {
    let mut db = db();
    let txn = db.begin().unwrap();
    db.create_table(txn, "app", "t", &spec()).unwrap();
    insert(&mut db, txn, "t", 1);
    db.savepoint(txn, "a").unwrap();
    insert(&mut db, txn, "t", 2);
    db.savepoint(txn, "b").unwrap();
    insert(&mut db, txn, "t", 3);
    // Los nombres no distinguen mayúsculas.
    db.rollback_to_savepoint(txn, "B").unwrap();
    assert_eq!(ids(&mut db, txn, "t"), [1, 2]);
    // El punto sigue valiendo tras volver a él.
    insert(&mut db, txn, "t", 4);
    db.rollback_to_savepoint(txn, "b").unwrap();
    assert_eq!(ids(&mut db, txn, "t"), [1, 2]);
    // Volver a uno anterior borra los posteriores.
    db.rollback_to_savepoint(txn, "a").unwrap();
    assert_eq!(ids(&mut db, txn, "t"), [1]);
    assert!(matches!(
        db.rollback_to_savepoint(txn, "b"),
        Err(DbError::NoSuchSavepoint(n)) if n == "b"
    ));
    // Repetir un nombre mueve el punto.
    insert(&mut db, txn, "t", 5);
    db.savepoint(txn, "a").unwrap();
    insert(&mut db, txn, "t", 6);
    db.rollback_to_savepoint(txn, "a").unwrap();
    assert_eq!(ids(&mut db, txn, "t"), [1, 5]);
    // RELEASE quita el punto sin deshacer nada.
    db.savepoint(txn, "c").unwrap();
    insert(&mut db, txn, "t", 7);
    db.release_savepoint(txn, "a").unwrap();
    assert!(matches!(
        db.rollback_to_savepoint(txn, "c"),
        Err(DbError::NoSuchSavepoint(_))
    ));
    assert!(matches!(
        db.release_savepoint(txn, "a"),
        Err(DbError::NoSuchSavepoint(_))
    ));
    assert_eq!(ids(&mut db, txn, "t"), [1, 5, 7]);
    db.commit(txn).unwrap();
    // El commit borra los puntos.
    let txn = db.begin().unwrap();
    assert!(matches!(
        db.rollback_to_savepoint(txn, "c"),
        Err(DbError::NoSuchSavepoint(_))
    ));
    assert_eq!(ids(&mut db, txn, "t"), [1, 5, 7]);
    db.commit(txn).unwrap();
}

#[test]
fn a_savepoint_undoes_ddl_too() {
    let mut db = db();
    let txn = db.begin().unwrap();
    db.create_table(txn, "app", "keep", &spec()).unwrap();
    insert(&mut db, txn, "keep", 1);
    db.commit(txn).unwrap();
    let txn = db.begin().unwrap();
    db.savepoint(txn, "s").unwrap();
    db.create_table(txn, "app", "gone", &spec()).unwrap();
    insert(&mut db, txn, "gone", 1);
    let gone = db.table(txn, "app", "gone").unwrap();
    let key = db
        .txn_manager()
        .tree_key(gone.primary.root)
        .unwrap()
        .expect("árbol vivo");
    db.drop_table(txn, "app", "keep", false).unwrap();
    db.rollback_to_savepoint(txn, "s").unwrap();
    assert!(matches!(
        db.table(txn, "app", "gone"),
        Err(DbError::NoSuchTable)
    ));
    assert_eq!(ids(&mut db, txn, "keep"), [1]);
    let state = db.txn_manager().store_mut().key_state(key);
    assert!(
        matches!(state, KeyState::Pending | KeyState::Shredded),
        "la clave del árbol deshecho se destruye: {state:?}"
    );
    db.commit(txn).unwrap();
    let txn = db.begin().unwrap();
    assert_eq!(ids(&mut db, txn, "keep"), [1]);
    assert!(db.recycle_bin(txn).unwrap().is_empty());
    db.commit(txn).unwrap();
}

#[test]
fn a_failed_statement_undoes_only_itself() {
    let mut db = db();
    let txn = db.begin().unwrap();
    db.create_table(txn, "app", "t", &spec()).unwrap();
    insert(&mut db, txn, "t", 1);
    let d = db.table(txn, "app", "t").unwrap();
    // La tercera fila choca con la primera de la sentencia: no queda ninguna.
    let r = db.statement(txn, |db| {
        for id in [2, 3, 2] {
            db.insert(txn, &d, &[Value::Int(id)])?;
        }
        Ok(())
    });
    assert!(matches!(r, Err(DbError::DuplicateKey(_))), "{r:?}");
    assert_eq!(
        ids(&mut db, txn, "t"),
        [1],
        "la transacción sigue con lo anterior"
    );
    db.statement(txn, |db| {
        for id in [2, 3] {
            db.insert(txn, &d, &[Value::Int(id)])?;
        }
        Ok(())
    })
    .unwrap();
    db.commit(txn).unwrap();
    let txn = db.begin().unwrap();
    assert_eq!(ids(&mut db, txn, "t"), [1, 2, 3]);
    db.commit(txn).unwrap();
    db.purge_to(u64::MAX).unwrap();
    assert_eq!(db.txn_manager().residue().unwrap(), (0, 0));
}
