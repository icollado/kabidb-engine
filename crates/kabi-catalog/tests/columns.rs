//! Columnas `AUTO_INCREMENT` y `DEFAULT (expr)` en el catálogo, paso a paso.

use kabi_catalog::{
    CATALOG_ROOT, ColumnSpec, Database, DbError, IndexSpec, MAX_CHECK_DEPTH, TableSpec,
};
use kabi_expr::parse;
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
    let mut db = Database::create(store).unwrap();
    let txn = db.begin().unwrap();
    db.create_schema(txn, "app").unwrap();
    db.commit(txn).unwrap();
    db
}

const INT: ColumnType = ColumnType::Int { unsigned: false };

fn col(name: &str, ty: ColumnType) -> ColumnSpec {
    ColumnSpec {
        name: name.into(),
        ty,
        nullable: true,
        default: None,
        auto_increment: false,
        default_expr: None,
    }
}

fn auto(name: &str, ty: ColumnType) -> ColumnSpec {
    ColumnSpec {
        auto_increment: true,
        ..col(name, ty)
    }
}

fn table(columns: Vec<ColumnSpec>, pk: &[&str], keys: &[&[&str]]) -> TableSpec {
    TableSpec {
        columns,
        primary_key: pk.iter().map(|c| (c.to_string(), false)).collect(),
        indexes: keys
            .iter()
            .enumerate()
            .map(|(i, cols)| IndexSpec {
                name: format!("k{i}"),
                unique: false,
                columns: cols.iter().map(|c| (c.to_string(), false)).collect(),
            })
            .collect(),
        ..TableSpec::default()
    }
}

fn create(db: &mut Database<SimDisk>, name: &str, spec: &TableSpec) -> Result<(), DbError> {
    let txn = db.begin().unwrap();
    match db.create_table(txn, "app", name, spec) {
        Ok(_) => {
            db.commit(txn).unwrap();
            Ok(())
        }
        Err(e) => {
            db.rollback(txn).unwrap();
            Err(e)
        }
    }
}

/// Registros del catálogo con el contador de alguna tabla.
fn counters(db: &mut Database<SimDisk>) -> usize {
    let txn = db.begin().unwrap();
    let n = db
        .txn_manager()
        .scan_latest(txn, CATALOG_ROOT, b"A", Some(b"B"), usize::MAX)
        .unwrap()
        .len();
    db.rollback(txn).unwrap();
    n
}

#[test]
fn auto_increment_needs_one_integer_key_column() {
    let mut db = db();
    let bad = |db: &mut Database<SimDisk>, spec: TableSpec| create(db, "t", &spec).unwrap_err();
    // Sin clave, o sin ser la primera columna de ninguna.
    assert!(matches!(
        bad(&mut db, table(vec![auto("id", INT)], &[], &[])),
        DbError::AutoKey
    ));
    assert!(matches!(
        bad(
            &mut db,
            table(
                vec![col("a", INT), auto("id", INT)],
                &["a", "id"],
                &[&["a", "id"]]
            )
        ),
        DbError::AutoKey
    ));
    // Dos columnas, las dos primeras de una clave.
    assert!(matches!(
        bad(
            &mut db,
            table(vec![auto("a", INT), auto("b", INT)], &["a"], &[&["b"]])
        ),
        DbError::AutoKey
    ));
    // Solo enteros, y sin DEFAULT.
    let text = ColumnType::VarChar {
        len: 5,
        collation: kabi_types::Collation::Utf8mb4Bin,
    };
    assert!(matches!(
        bad(&mut db, table(vec![auto("id", text)], &["id"], &[])),
        DbError::AutoType(c) if c == "id"
    ));
    let with_default = ColumnSpec {
        default: Some(Value::Int(5)),
        ..auto("id", INT)
    };
    assert!(matches!(
        bad(&mut db, table(vec![with_default], &["id"], &[])),
        DbError::AutoType(_)
    ));
    // Vale como primera columna de un índice secundario, y queda NOT NULL.
    create(
        &mut db,
        "t",
        &table(
            vec![col("a", INT), auto("id", INT)],
            &["a"],
            &[&["id", "a"]],
        ),
    )
    .unwrap();
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", "t").unwrap();
    assert_eq!(d.auto_column(), Some(1));
    assert!(!d.columns[1].nullable && d.columns[0].nullable.eq(&false));
    assert!(matches!(
        db.drop_index(txn, "app", "t", "k0"),
        Err(DbError::AutoKey)
    ));
    assert!(matches!(
        db.add_column(txn, "app", "t", &auto("z", INT)),
        Err(DbError::AutoKey)
    ));
    assert_eq!(DbError::AutoKey.code(), 1075);
    assert_eq!(DbError::AutoType(String::new()).code(), 1063);
}

#[test]
fn the_counter_reserves_in_chunks_and_never_goes_back() {
    let mut db = db();
    let tiny = ColumnType::TinyInt { unsigned: false };
    create(&mut db, "t", &table(vec![auto("id", tiny)], &["id"], &[])).unwrap();
    assert_eq!(counters(&mut db), 0);
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", "t").unwrap();
    assert_eq!(db.auto_next(&d).unwrap(), 1);
    assert_eq!(db.auto_next(&d).unwrap(), 2);
    // Aunque quien los pidió se deshaga.
    db.rollback(txn).unwrap();
    assert_eq!(counters(&mut db), 1);
    assert_eq!(db.auto_next(&d).unwrap(), 3);
    // Un valor escrito a mano lo adelanta; uno menor no lo atrasa.
    db.auto_observe(&d, 100).unwrap();
    db.auto_observe(&d, 50).unwrap();
    assert_eq!(db.auto_next(&d).unwrap(), 101);
    // No pasa del máximo de la columna.
    db.auto_observe(&d, 126).unwrap();
    assert_eq!(db.auto_next(&d).unwrap(), 127);
    let e = db.auto_next(&d).unwrap_err();
    assert!(matches!(&e, DbError::AutoExhausted(c) if c == "id"));
    assert_eq!(e.code(), 1467);
    // Una tabla sin columna AUTO_INCREMENT no tiene contador.
    create(&mut db, "u", &table(vec![col("a", INT)], &["a"], &[])).unwrap();
    let txn = db.begin().unwrap();
    let u = db.table(txn, "app", "u").unwrap();
    assert!(matches!(db.auto_next(&u), Err(DbError::AutoKey)));
    assert!(matches!(db.auto_observe(&u, 5), Err(DbError::AutoKey)));
}

/// La purga de la tabla se lleva su contador.
#[test]
fn purging_a_table_removes_its_counter() {
    let mut db = db();
    create(&mut db, "t", &table(vec![auto("id", INT)], &["id"], &[])).unwrap();
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", "t").unwrap();
    db.auto_next(&d).unwrap();
    db.drop_table(txn, "app", "t", false).unwrap();
    db.commit(txn).unwrap();
    assert_eq!(counters(&mut db), 1);
    assert_eq!(db.purge_to(u64::MAX).unwrap().tables, 1);
    assert_eq!(counters(&mut db), 0);
    let txn = db.begin().unwrap();
    db.verify(txn).unwrap();
}

#[test]
fn expression_defaults_are_validated() {
    let mut db = db();
    let with = |text: &str| ColumnSpec {
        default: Some(Value::Int(1)),
        default_expr: Some(parse(text).unwrap()),
        ..col("a", INT)
    };
    let pk = col("id", INT);
    let bad = |db: &mut Database<SimDisk>, c: ColumnSpec| {
        let e = create(db, "t", &table(vec![col("id", INT), c], &["id"], &[])).unwrap_err();
        assert!(
            matches!(&e, DbError::InvalidDefault(c) if c == "a"),
            "{e:?}"
        );
        assert_eq!(e.code(), 1067);
    };
    // No puede usar columnas, ni anidar sin límite, ni mezclar colaciones.
    bad(&mut db, with("id + 1"));
    bad(
        &mut db,
        with(&format!(
            "{}1{}",
            "(-".repeat(MAX_CHECK_DEPTH),
            ")".repeat(MAX_CHECK_DEPTH)
        )),
    );
    bad(
        &mut db,
        with("('a' COLLATE utf8mb4_0900_bin) = ('a' COLLATE utf8mb4_0900_ai_ci)"),
    );
    // Ni ir en la columna AUTO_INCREMENT.
    let e = create(
        &mut db,
        "t",
        &table(
            vec![ColumnSpec {
                auto_increment: true,
                default: None,
                ..with("1 + 1")
            }],
            &["a"],
            &[],
        ),
    )
    .unwrap_err();
    assert!(matches!(e, DbError::InvalidDefault(_)), "{e:?}");
    // La expresión se guarda; el valor ya evaluado, no.
    create(&mut db, "t", &table(vec![pk, with("NOW()")], &["id"], &[])).unwrap();
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", "t").unwrap();
    assert_eq!(d.columns[1].default, None);
    assert_eq!(d.columns[1].default_expr, Some(parse("NOW()").unwrap()));
    // En un ADD COLUMN, el valor evaluado es el de las filas que ya existen.
    db.insert(txn, &d, &[Value::Int(1), Value::Int(7)]).unwrap();
    db.add_column(
        txn,
        "app",
        "t",
        &ColumnSpec {
            name: "b".into(),
            ..with("1 + 1")
        },
    )
    .unwrap();
    let d = db.table(txn, "app", "t").unwrap();
    assert_eq!(
        db.get(txn, &d, &[Value::Int(1)]).unwrap(),
        Some(vec![Value::Int(1), Value::Int(7), Value::Int(1)])
    );
    assert_eq!(
        (&d.columns[2].default, d.columns[2].default_expr.is_some()),
        (&None, true)
    );
}

/// `DROP TABLE ... PURGE` se lleva también el contador y las estadísticas.
#[test]
fn dropping_with_purge_removes_counter_and_statistics() {
    let mut db = db();
    create(&mut db, "t", &table(vec![auto("id", INT)], &["id"], &[])).unwrap();
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", "t").unwrap();
    db.auto_next(&d).unwrap();
    db.analyze(txn, &d).unwrap();
    db.commit(txn).unwrap();
    assert_eq!((counters(&mut db), stats_records(&mut db)), (1, 1));
    let txn = db.begin().unwrap();
    db.drop_table(txn, "app", "t", true).unwrap();
    db.commit(txn).unwrap();
    assert_eq!((counters(&mut db), stats_records(&mut db)), (0, 0));
    let txn = db.begin().unwrap();
    db.verify(txn).unwrap();
}

fn stats_records(db: &mut Database<SimDisk>) -> usize {
    let txn = db.begin().unwrap();
    let n = db
        .txn_manager()
        .scan_latest(txn, CATALOG_ROOT, b"H", Some(b"I"), usize::MAX)
        .unwrap()
        .len();
    db.rollback(txn).unwrap();
    n
}

/// Las estadísticas se guardan en el catálogo dentro de la transacción, sobreviven a
/// reabrir la base de datos y se van con la tabla.
#[test]
fn statistics_live_in_the_catalog() {
    let mut db = db();
    let text = ColumnType::VarChar {
        len: 100,
        collation: kabi_types::Collation::Utf8mb4AiCi,
    };
    let spec = table(
        vec![col("id", INT), col("v", INT), col("s", text)],
        &["id"],
        &[],
    );
    create(&mut db, "t", &spec).unwrap();
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", "t").unwrap();
    let long = "x".repeat(90);
    for i in 0..300i64 {
        let v = if i % 3 == 0 {
            Value::Null
        } else {
            Value::Int(i % 7)
        };
        // Mayúsculas y minúsculas son el mismo valor con esta colación.
        let s = if i % 2 == 0 {
            format!("{long}a")
        } else {
            format!("{long}A")
        };
        db.insert(txn, &d, &[Value::Int(i), v, Value::Bytes(s.into_bytes())])
            .unwrap();
    }
    assert_eq!(db.table_stats(txn, &d).unwrap(), None);
    let stats = db.analyze(txn, &d).unwrap();
    assert_eq!(stats.rows, 300);
    let (id, v, s) = (&stats.columns[0], &stats.columns[1], &stats.columns[2]);
    assert_eq!((id.column, id.nulls, id.distinct), (0, 0, 300));
    assert_eq!(id.buckets.len(), kabi_catalog::STATS_BUCKETS.min(300 / 5));
    assert_eq!((v.column, v.nulls, v.distinct), (1, 100, 7));
    assert_eq!(v.buckets.iter().map(|b| b.rows).sum::<u64>(), 200);
    // Los límites se recortan: no guardan un valor largo entero.
    assert_eq!((s.nulls, s.distinct, s.buckets.len()), (0, 1, 1));
    assert_eq!(s.buckets[0].upper.len(), kabi_catalog::STATS_PREFIX);
    assert_eq!(db.table_stats(txn, &d).unwrap().as_ref(), Some(&stats));
    // Otra transacción no las ve hasta que se confirman, y un ROLLBACK las deshace.
    let other = db.begin().unwrap();
    assert_eq!(db.table_stats(other, &d).unwrap(), None);
    db.rollback(other).unwrap();
    db.rollback(txn).unwrap();
    assert_eq!(stats_records(&mut db), 0);
    let txn = db.begin().unwrap();
    let empty = db.analyze(txn, &d).unwrap();
    assert_eq!((empty.rows, empty.columns[0].distinct), (0, 0));
    db.commit(txn).unwrap();
    assert_eq!(stats_records(&mut db), 1);
    // Al reabrir siguen ahí, y la definición de la tabla se carga igual.
    let mut db = Database::open(db.into_store()).unwrap();
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", "t").unwrap();
    assert_eq!(d.columns.len(), 3);
    assert_eq!(db.table_stats(txn, &d).unwrap(), Some(empty));
    db.verify(txn).unwrap();
    // La purga de la tabla se las lleva.
    db.drop_table(txn, "app", "t", false).unwrap();
    db.commit(txn).unwrap();
    assert_eq!(stats_records(&mut db), 1);
    assert_eq!(db.purge_to(u64::MAX).unwrap().tables, 1);
    assert_eq!(stats_records(&mut db), 0);
    let txn = db.begin().unwrap();
    db.verify(txn).unwrap();
}

/// Cuentas y permisos en el catálogo, sin la capa SQL por encima.
#[test]
fn accounts_and_grants_in_the_catalog() {
    use kabi_catalog::{Account, Level, LoginState, privs};
    let mut db = db();
    let account = |user: &str| Account {
        user: user.to_string(),
        host: "%".to_string(),
        password: None,
        role: false,
        locked: false,
        expired: false,
        max_failures: 5,
        lock_minutes: 15,
        roles: Vec::new(),
        default_roles: Vec::new(),
    };
    let txn = db.begin().unwrap();
    // La primera cuenta ya existe, con todo.
    let all = privs::ALL | privs::GRANT_OPTION;
    assert_eq!(
        db.grants(txn, "root", "localhost").unwrap(),
        [(Level::Global, all)]
    );
    assert_eq!(db.accounts(txn).unwrap().len(), 1);
    db.create_account(txn, &account("ana")).unwrap();
    assert!(matches!(
        db.create_account(txn, &account("ana")),
        Err(DbError::AccountExists(_))
    ));
    assert!(matches!(
        db.alter_account(txn, &account("bea")),
        Err(DbError::NoSuchAccount(_))
    ));
    assert!(matches!(
        db.drop_account(txn, "bea", "%"),
        Err(DbError::NoSuchAccount(_))
    ));
    // Los permisos son de una cuenta que existe.
    let table = Level::Table("app".into(), "t".into());
    assert!(matches!(
        db.grant(txn, "bea", "%", &table, privs::SELECT),
        Err(DbError::NoSuchAccount(_))
    ));
    assert_eq!(db.grants(txn, "bea", "%").unwrap(), []);
    assert!(matches!(
        db.revoke(txn, "ana", "%", &table, privs::SELECT),
        Err(DbError::NoSuchGrant(_))
    ));
    db.grant(txn, "ana", "%", &table, privs::SELECT).unwrap();
    db.grant(txn, "ana", "%", &table, privs::INSERT).unwrap();
    db.grant(txn, "ana", "%", &Level::Schema("app".into()), privs::CREATE)
        .unwrap();
    db.grant(txn, "ana", "%", &Level::Global, privs::CREATE_USER)
        .unwrap();
    assert_eq!(
        db.grants(txn, "ana", "%").unwrap(),
        [
            (Level::Global, privs::CREATE_USER),
            (Level::Schema("app".into()), privs::CREATE),
            (table.clone(), privs::SELECT | privs::INSERT),
        ]
    );
    db.revoke(txn, "ana", "%", &table, privs::SELECT | privs::DELETE)
        .unwrap();
    assert_eq!(
        db.grants(txn, "ana", "%").unwrap()[2],
        (table.clone(), privs::INSERT)
    );
    db.revoke(txn, "ana", "%", &table, privs::INSERT).unwrap();
    assert_eq!(db.grants(txn, "ana", "%").unwrap().len(), 2);
    // Una cuenta cuyo nombre es prefijo de otra no comparte sus permisos.
    db.create_account(txn, &account("an")).unwrap();
    assert_eq!(db.grants(txn, "an", "%").unwrap(), []);
    // Otra transacción no ve nada hasta que se confirma.
    let other = db.begin().unwrap();
    assert_eq!(db.accounts(other).unwrap().len(), 1);
    db.rollback(other).unwrap();
    db.commit(txn).unwrap();
    // Los fallos de acceso no son de ninguna transacción, y sobreviven a reabrir.
    let state = LoginState {
        failures: 3,
        locked_until: 99,
    };
    assert_eq!(db.login_state("ana", "%").unwrap(), LoginState::default());
    db.set_login_state("ana", "%", state).unwrap();
    let mut db = Database::open(db.into_store()).unwrap();
    assert_eq!(db.login_state("ana", "%").unwrap(), state);
    assert_eq!(db.login_state("an", "%").unwrap(), LoginState::default());
    db.set_login_state("ana", "%", LoginState::default())
        .unwrap();
    assert_eq!(db.login_state("ana", "%").unwrap(), LoginState::default());
    let txn = db.begin().unwrap();
    assert_eq!(db.accounts(txn).unwrap().len(), 3);
    db.drop_account(txn, "ana", "%").unwrap();
    assert_eq!(db.grants(txn, "ana", "%").unwrap(), []);
    db.verify(txn).unwrap();
}
