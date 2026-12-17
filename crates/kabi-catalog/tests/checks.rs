//! Restricciones `CHECK` con la semántica y los errores de MySQL 8.4, más la validación
//! en línea (el `NOVALIDATE` / `VALIDATE` de Oracle).

use kabi_catalog::{
    CheckSpec, ColumnSpec, Database, DbError, MAX_CHECK_DEPTH, TableSpec, Validate,
};
use kabi_expr::{EvalError, parse};
use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_types::{Collation, ColumnType, Value};
use std::sync::Arc;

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

fn db() -> Database<SimDisk> {
    let mut rng = Rng::new(1);
    let d = SimDisk::new;
    let store = Store::open(cfg(), vec![d()], d(), d(), d(), rng.fork(), enc(&mut rng)).unwrap();
    let mut db = Database::create(store).unwrap();
    let txn = db.begin().unwrap();
    db.create_schema(txn, "app").unwrap();
    db.commit(txn).unwrap();
    db
}

/// Cierra y vuelve a abrir la base de datos sobre los mismos discos.
fn reopen(db: Database<SimDisk>) -> Database<SimDisk> {
    let mut rng = Rng::new(2);
    let (data, dw, wal, control) = db.into_store().into_disks();
    let store = Store::open(cfg(), data, dw, wal, control, rng.fork(), enc(&mut rng)).unwrap();
    Database::open(store).unwrap()
}

fn col(name: &str, ty: ColumnType, nullable: bool) -> ColumnSpec {
    ColumnSpec {
        name: name.into(),
        ty,
        nullable,
        default: None,
        auto_increment: false,
        default_expr: None,
    }
}

fn chk(name: Option<&str>, text: &str) -> CheckSpec {
    CheckSpec {
        name: name.map(Into::into),
        expr: parse(text).unwrap(),
        enforced: true,
    }
}

const INT: ColumnType = ColumnType::Int { unsigned: false };
const BIG: ColumnType = ColumnType::BigInt { unsigned: false };

fn text() -> ColumnType {
    ColumnType::VarChar {
        len: 20,
        collation: Collation::Utf8mb4AiCi,
    }
}

/// `t (id INT PRIMARY KEY, a INT NULL, s VARCHAR(20) NULL)` con los `CHECK` dados.
fn spec(checks: Vec<CheckSpec>) -> TableSpec {
    TableSpec {
        columns: vec![
            col("id", INT, false),
            col("a", INT, true),
            col("s", text(), true),
        ],
        primary_key: vec![("id".into(), false)],
        indexes: vec![],
        checks,
        foreign_keys: vec![],
    }
}

fn row(id: i64, a: Option<i64>, s: &str) -> Vec<Value> {
    vec![
        Value::Int(id),
        a.map_or(Value::Null, Value::Int),
        Value::Bytes(s.as_bytes().to_vec()),
    ]
}

fn create(
    db: &mut Database<SimDisk>,
    name: &str,
    checks: Vec<CheckSpec>,
) -> kabi_catalog::Result<()> {
    let txn = db.begin().unwrap();
    let r = db.create_table(txn, "app", name, &spec(checks));
    match r {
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

/// Inserta una fila en una transacción propia.
fn insert(db: &mut Database<SimDisk>, name: &str, r: Vec<Value>) -> kabi_catalog::Result<()> {
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", name).unwrap();
    let res = db.statement(txn, |db| db.insert(txn, &d, &r).map(|_| ()));
    db.commit(txn).unwrap();
    res
}

fn ids(db: &mut Database<SimDisk>, name: &str) -> Vec<i64> {
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", name).unwrap();
    let rows = db.scan(txn, &d, &[], &[], usize::MAX).unwrap();
    db.commit(txn).unwrap();
    rows.into_iter()
        .map(|(_, v)| match v[0] {
            Value::Int(n) => n,
            ref o => panic!("{o:?}"),
        })
        .collect()
}

/// Ejecuta un DDL en su transacción: confirma si va bien y deshace si falla.
fn ddl<T>(
    db: &mut Database<SimDisk>,
    f: impl FnOnce(&mut Database<SimDisk>, u64) -> kabi_catalog::Result<T>,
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

fn names(db: &mut Database<SimDisk>, name: &str) -> Vec<(String, bool, bool)> {
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", name).unwrap();
    db.commit(txn).unwrap();
    d.checks
        .iter()
        .map(|c| (c.name.clone(), c.enforced, c.trusted))
        .collect()
}

#[test]
fn violations_and_unknown_follow_mysql() {
    let mut db = db();
    create(
        &mut db,
        "t",
        vec![chk(None, "a > 0"), chk(Some("corto"), "CHAR_LENGTH(s) < 5")],
    )
    .unwrap();
    insert(&mut db, "t", row(1, Some(5), "abc")).unwrap();
    // NULL es desconocido y pasa, como en el estándar.
    insert(&mut db, "t", row(2, None, "abc")).unwrap();
    match insert(&mut db, "t", row(3, Some(0), "abc")) {
        Err(DbError::CheckViolated(n)) => assert_eq!(n, "t_chk_1"),
        other => panic!("{other:?}"),
    }
    match insert(&mut db, "t", row(3, Some(1), "abcdef")) {
        Err(DbError::CheckViolated(n)) => assert_eq!(n, "corto"),
        other => panic!("{other:?}"),
    }
    // Se evalúan en orden: con las dos rotas, la primera.
    match insert(&mut db, "t", row(3, Some(-1), "abcdef")) {
        Err(DbError::CheckViolated(n)) => assert_eq!(n, "t_chk_1"),
        other => panic!("{other:?}"),
    }
    // UPDATE también, y la fila no cambia.
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", "t").unwrap();
    let pk = db.primary_key(&d, &[Value::Int(1)]).unwrap();
    let r = db.statement(txn, |db| db.update(txn, &d, &pk, &row(1, Some(-5), "abc")));
    assert!(matches!(r, Err(DbError::CheckViolated(_))), "{r:?}");
    assert_eq!(
        db.get(txn, &d, &[Value::Int(1)]).unwrap(),
        Some(row(1, Some(5), "abc"))
    );
    db.commit(txn).unwrap();
    assert_eq!(ids(&mut db, "t"), vec![1, 2]);
    assert_eq!(
        names(&mut db, "t"),
        vec![("t_chk_1".into(), true, true), ("corto".into(), true, true)]
    );
}

#[test]
fn conversion_and_overflow_are_errors() {
    let mut db = db();
    let mut sp = spec(vec![
        chk(Some("num"), "s > 0"),
        chk(Some("big"), "b * 10 > 0"),
    ]);
    sp.columns.push(col("b", BIG, true));
    let txn = db.begin().unwrap();
    db.create_table(txn, "app", "t", &sp).unwrap();
    db.commit(txn).unwrap();
    let r = |id, s: &str, b: i64| {
        vec![
            Value::Int(id),
            Value::Null,
            Value::Bytes(s.as_bytes().to_vec()),
            Value::Int(b),
        ]
    };
    insert(&mut db, "t", r(1, "7", 1)).unwrap();
    // Texto que no es un número: aviso 1292, que en un CHECK es error.
    match insert(&mut db, "t", r(2, "7x", 1)) {
        Err(DbError::CheckEval { check, error }) => {
            assert_eq!(check, "num");
            assert_eq!(error.code(), 1292);
        }
        other => panic!("{other:?}"),
    }
    match insert(&mut db, "t", r(3, "7", i64::MAX)) {
        Err(DbError::CheckEval { check, error }) => {
            assert_eq!(check, "big");
            assert!(matches!(error, EvalError::Overflow(_)), "{error:?}");
            assert_eq!(error.code(), 1690);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(ids(&mut db, "t"), vec![1]);
}

#[test]
fn creation_errors_follow_mysql() {
    let mut db = db();
    type Case = (CheckSpec, fn(&DbError) -> bool);
    let cases: Vec<Case> = vec![
        (
            chk(Some("c"), "a + 1"),
            |e| matches!(e, DbError::CheckNotBoolean(n) if n == "c"),
        ),
        (chk(Some("c"), "IF(a > 0, 1, 0)"), |e| {
            matches!(e, DbError::CheckNotBoolean(_))
        }),
        (
            chk(Some("c"), "a < UNIX_TIMESTAMP()"),
            |e| matches!(e, DbError::CheckFunction { check, function } if check == "c" && *function == "UNIX_TIMESTAMP"),
        ),
        (
            chk(Some("c"), "nada > 0"),
            |e| matches!(e, DbError::CheckUnknownColumn { check, column } if check == "c" && column == "nada"),
        ),
        (
            chk(
                Some("c"),
                "s COLLATE utf8mb4_bin = 'x' COLLATE utf8mb4_0900_ai_ci",
            ),
            |e| matches!(e, DbError::CheckBind { error, .. } if error.code() == 1267),
        ),
        (chk(Some(""), "a > 0"), |e| {
            matches!(e, DbError::InvalidName(_))
        }),
    ];
    for (c, ok) in cases {
        let text = c.expr.to_string();
        let r = create(&mut db, "t", vec![c]);
        assert!(r.as_ref().err().is_some_and(ok), "{text}: {r:?}");
    }
    // Demasiado profundo: más de MAX_CHECK_DEPTH niveles.
    let mut e = "a > 0".to_string();
    for _ in 0..MAX_CHECK_DEPTH {
        e = format!("NOT ({e})");
    }
    let r = create(&mut db, "t", vec![chk(Some("hondo"), &e)]);
    assert!(
        matches!(r, Err(DbError::CheckTooDeep(ref n)) if n == "hondo"),
        "{r:?}"
    );
    // Un nivel menos cabe.
    let mut e = "a > 0".to_string();
    for _ in 0..MAX_CHECK_DEPTH - 2 {
        e = format!("NOT ({e})");
    }
    create(&mut db, "t", vec![chk(Some("hondo"), &e)]).unwrap();
    // TRUE y FALSE son booleanos.
    create(&mut db, "u", vec![chk(None, "TRUE")]).unwrap();
}

#[test]
fn names_are_unique_per_schema() {
    let mut db = db();
    create(&mut db, "t", vec![chk(Some("Positivo"), "a > 0")]).unwrap();
    // Sin distinguir mayúsculas ni acentos, en otra tabla del esquema.
    for n in ["positivo", "POSITIVO", "pósitivo"] {
        let r = create(&mut db, "u", vec![chk(Some(n), "a > 0")]);
        assert!(matches!(r, Err(DbError::DuplicateCheck(_))), "{n}: {r:?}");
    }
    // Repetido en la misma sentencia.
    let r = create(
        &mut db,
        "u",
        vec![chk(Some("x"), "a > 0"), chk(Some("X"), "a > 1")],
    );
    assert!(matches!(r, Err(DbError::DuplicateCheck(_))), "{r:?}");
    // En otro esquema sí vale.
    ddl(&mut db, |db, txn| db.create_schema(txn, "otro")).unwrap();
    ddl(&mut db, |db, txn| {
        db.create_table(
            txn,
            "otro",
            "t",
            &spec(vec![chk(Some("positivo"), "a > 0")]),
        )
    })
    .unwrap();
    // Un nombre que falló no queda tomado.
    create(&mut db, "u", vec![chk(Some("x"), "a > 0")]).unwrap();
}

#[test]
fn generated_names_continue_after_the_largest() {
    let mut db = db();
    create(&mut db, "t", vec![chk(None, "a > 0"), chk(None, "a < 100")]).unwrap();
    ddl(&mut db, |db, txn| db.drop_check(txn, "app", "t", "T_CHK_1")).unwrap();
    let n = ddl(&mut db, |db, txn| {
        db.add_check(txn, "app", "t", &chk(None, "a <> 50"), Validate::Now)
    })
    .unwrap();
    assert_eq!(n, "t_chk_3");
    // El nombre generado salta los que usa otra tabla del esquema.
    create(&mut db, "u", vec![chk(Some("v_chk_1"), "a > 0")]).unwrap();
    create(&mut db, "v", vec![chk(None, "a > 0")]).unwrap();
    assert_eq!(names(&mut db, "v")[0].0, "v_chk_2");
    // El que se quitó queda libre.
    create(&mut db, "w", vec![chk(Some("t_chk_1"), "a > 0")]).unwrap();
    let r = ddl(&mut db, |db, txn| db.drop_check(txn, "app", "t", "t_chk_1"));
    assert!(matches!(r, Err(DbError::NoSuchCheck(_))), "{r:?}");
    // Solo cuenta como generado `<tabla>_chk_<n>` sin ceros a la izquierda.
    create(
        &mut db,
        "x",
        vec![chk(Some("x_chk_05"), "a > 0"), chk(None, "a < 9")],
    )
    .unwrap();
    assert_eq!(names(&mut db, "x")[1].0, "x_chk_1");
}

#[test]
fn adding_to_existing_rows_validates_or_defers() {
    let mut db = db();
    create(&mut db, "t", vec![]).unwrap();
    for (id, a) in [(1, 5), (2, -3), (3, 8)] {
        insert(&mut db, "t", row(id, Some(a), "")).unwrap();
    }
    // Como MySQL: una fila que no cumple impide añadirla, y no queda nada.
    let r = ddl(&mut db, |db, txn| {
        db.add_check(txn, "app", "t", &chk(Some("pos"), "a > 0"), Validate::Now)
    });
    assert!(
        matches!(r, Err(DbError::CheckViolated(ref n)) if n == "pos"),
        "{r:?}"
    );
    assert!(names(&mut db, "t").is_empty());
    // NOVALIDATE: se impone ya a lo nuevo y queda no fiable.
    ddl(&mut db, |db, txn| {
        db.add_check(txn, "app", "t", &chk(Some("pos"), "a > 0"), Validate::Later)
    })
    .unwrap();
    assert_eq!(names(&mut db, "t"), vec![("pos".into(), true, false)]);
    assert!(matches!(
        insert(&mut db, "t", row(4, Some(-1), "")),
        Err(DbError::CheckViolated(_))
    ));
    let rep = ddl(&mut db, |db, txn| db.verify(txn)).unwrap();
    assert_eq!((rep.checks, rep.untrusted_checks), (0, 1));
    // La validación encuentra la fila vieja y no cambia nada.
    let r = ddl(&mut db, |db, txn| db.validate_check(txn, "app", "t", "pos"));
    assert!(matches!(r, Err(DbError::CheckViolated(_))), "{r:?}");
    assert_eq!(names(&mut db, "t"), vec![("pos".into(), true, false)]);
    // Corregida la fila, valida y queda fiable.
    ddl(&mut db, |db, txn| {
        let d = db.table(txn, "app", "t")?;
        let pk = db.primary_key(&d, &[Value::Int(2)])?;
        db.delete(txn, &d, &pk).map(|_| ())
    })
    .unwrap();
    ddl(&mut db, |db, txn| db.validate_check(txn, "app", "t", "pos")).unwrap();
    assert_eq!(names(&mut db, "t"), vec![("pos".into(), true, true)]);
    let rep = ddl(&mut db, |db, txn| db.verify(txn)).unwrap();
    assert_eq!((rep.checks, rep.untrusted_checks), (1, 0));
}

#[test]
fn not_enforced_and_back() {
    let mut db = db();
    let mut c = chk(Some("pos"), "a > 0");
    c.enforced = false;
    create(&mut db, "t", vec![c]).unwrap();
    assert_eq!(names(&mut db, "t"), vec![("pos".into(), false, false)]);
    insert(&mut db, "t", row(1, Some(-1), "")).unwrap();
    let r = ddl(&mut db, |db, txn| db.validate_check(txn, "app", "t", "pos"));
    assert!(matches!(r, Err(DbError::CheckNotEnforced(_))), "{r:?}");
    // Volver a imponerla valida como al añadirla.
    let r = ddl(&mut db, |db, txn| {
        db.alter_check(txn, "app", "t", "pos", true, Validate::Now)
    });
    assert!(matches!(r, Err(DbError::CheckViolated(_))), "{r:?}");
    assert_eq!(names(&mut db, "t"), vec![("pos".into(), false, false)]);
    ddl(&mut db, |db, txn| {
        db.alter_check(txn, "app", "t", "pos", true, Validate::Later)
    })
    .unwrap();
    assert_eq!(names(&mut db, "t"), vec![("pos".into(), true, false)]);
    ddl(&mut db, |db, txn| {
        db.alter_check(txn, "app", "t", "pos", false, Validate::Now)
    })
    .unwrap();
    assert_eq!(names(&mut db, "t"), vec![("pos".into(), false, false)]);
    insert(&mut db, "t", row(2, Some(-2), "")).unwrap();
    let r = ddl(&mut db, |db, txn| {
        db.alter_check(txn, "app", "t", "nada", true, Validate::Now)
    });
    assert!(matches!(r, Err(DbError::NoSuchCheck(_))), "{r:?}");
}

#[test]
fn validation_runs_online() {
    let mut db = db();
    create(&mut db, "t", vec![]).unwrap();
    insert(&mut db, "t", row(1, Some(1), "")).unwrap();
    // Una transacción empezada antes de imponerla no puede validarla.
    let old = db.begin().unwrap();
    ddl(&mut db, |db, txn| {
        db.add_check(txn, "app", "t", &chk(Some("pos"), "a > 0"), Validate::Later)
    })
    .unwrap();
    let r = db.validate_check(old, "app", "t", "pos");
    assert!(matches!(r, Err(DbError::TableDefChanged)), "{r:?}");
    db.rollback(old).unwrap();
    // Un escritor con el bloqueo compartido no impide validar.
    let w = db.begin().unwrap();
    let d = db.table(w, "app", "t").unwrap();
    db.insert(w, &d, &row(2, Some(2), "")).unwrap();
    let v = db.begin().unwrap();
    db.validate_check(v, "app", "t", "pos").unwrap();
    db.commit(v).unwrap();
    assert!(matches!(
        db.insert(w, &d, &row(3, Some(-3), "")),
        Err(DbError::CheckViolated(_))
    ));
    db.commit(w).unwrap();
    assert_eq!(names(&mut db, "t"), vec![("pos".into(), true, true)]);
    assert_eq!(ids(&mut db, "t"), vec![1, 2]);
    ddl(&mut db, |db, txn| db.verify(txn)).unwrap();
}

#[test]
fn columns_in_checks_cannot_be_dropped() {
    let mut db = db();
    create(&mut db, "t", vec![chk(Some("pos"), "A > 0")]).unwrap();
    let r = ddl(&mut db, |db, txn| db.drop_column(txn, "app", "t", "a"));
    assert!(
        matches!(r, Err(DbError::ColumnInCheck { ref check, ref column }) if check == "pos" && column == "a"),
        "{r:?}"
    );
    ddl(&mut db, |db, txn| db.drop_column(txn, "app", "t", "s")).unwrap();
    // Con la columna quitada, los CHECK siguen enlazando bien con las posiciones.
    insert(&mut db, "t", vec![Value::Int(1), Value::Int(1)]).unwrap();
    assert!(matches!(
        insert(&mut db, "t", vec![Value::Int(2), Value::Int(-1)]),
        Err(DbError::CheckViolated(_))
    ));
    // Tras quitar el CHECK, la columna se puede quitar.
    ddl(&mut db, |db, txn| db.drop_check(txn, "app", "t", "pos")).unwrap();
    ddl(&mut db, |db, txn| db.drop_column(txn, "app", "t", "a")).unwrap();
    // Una columna nueva con el nombre de una quitada: el CHECK enlaza con la nueva, no
    // con la posición quitada (que siempre daría NULL y dejaría pasarlo todo).
    ddl(&mut db, |db, txn| {
        db.add_column(txn, "app", "t", &col("a", INT, true))
    })
    .unwrap();
    ddl(&mut db, |db, txn| {
        db.add_check(txn, "app", "t", &chk(Some("pos"), "a > 0"), Validate::Now)
    })
    .unwrap();
    insert(&mut db, "t", vec![Value::Int(3), Value::Int(1)]).unwrap();
    let r = insert(&mut db, "t", vec![Value::Int(4), Value::Int(-1)]);
    assert!(matches!(r, Err(DbError::CheckViolated(_))), "{r:?}");
    let db = reopen(db);
    let mut db = db;
    let r = insert(&mut db, "t", vec![Value::Int(5), Value::Int(-1)]);
    assert!(matches!(r, Err(DbError::CheckViolated(_))), "{r:?}");
}

#[test]
fn drop_and_undrop_release_and_reclaim_names() {
    let mut db = db();
    create(&mut db, "t", vec![chk(Some("pos"), "a > 0")]).unwrap();
    ddl(&mut db, |db, txn| db.drop_table(txn, "app", "t", false)).unwrap();
    // El nombre queda libre para otra tabla...
    create(&mut db, "u", vec![chk(Some("pos"), "a > 1")]).unwrap();
    // ...y entonces la tabla borrada no se puede recuperar.
    let r = ddl(&mut db, |db, txn| db.undrop_table(txn, "app", "t", None));
    assert!(matches!(r, Err(DbError::DuplicateCheck(_))), "{r:?}");
    ddl(&mut db, |db, txn| db.drop_table(txn, "app", "u", true)).unwrap();
    ddl(&mut db, |db, txn| db.undrop_table(txn, "app", "t", None)).unwrap();
    assert!(matches!(
        insert(&mut db, "t", row(1, Some(0), "")),
        Err(DbError::CheckViolated(_))
    ));
    let r = create(&mut db, "v", vec![chk(Some("pos"), "a > 0")]);
    assert!(matches!(r, Err(DbError::DuplicateCheck(_))), "{r:?}");
    // DROP DATABASE también los libera.
    ddl(&mut db, |db, txn| db.drop_schema(txn, "app").map(|_| ())).unwrap();
    ddl(&mut db, |db, txn| db.create_schema(txn, "app")).unwrap();
    create(&mut db, "t", vec![chk(Some("pos"), "a > 0")]).unwrap();
}

#[test]
fn checks_survive_reopening() {
    let mut db = db();
    let big = format!(
        "a NOT IN ({})",
        (1000..1600)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    create(
        &mut db,
        "t",
        vec![chk(Some("pos"), "a > 0"), chk(Some("lista"), &big)],
    )
    .unwrap();
    insert(&mut db, "t", row(1, Some(1), "")).unwrap();
    let mut db = reopen(db);
    assert_eq!(
        names(&mut db, "t"),
        vec![("pos".into(), true, true), ("lista".into(), true, true)]
    );
    assert!(matches!(
        insert(&mut db, "t", row(2, Some(1200), "")),
        Err(DbError::CheckViolated(ref n)) if n == "lista"
    ));
    insert(&mut db, "t", row(3, Some(1700), "")).unwrap();
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", "t").unwrap();
    assert_eq!(d.check("POS").unwrap().clause(), "(`a` > 0)");
    db.commit(txn).unwrap();
    let rep = ddl(&mut db, |db, txn| db.verify(txn)).unwrap();
    assert_eq!(rep.checks, 2);
}

#[test]
fn checks_roll_back_with_the_transaction() {
    let mut db = db();
    create(&mut db, "t", vec![]).unwrap();
    let txn = db.begin().unwrap();
    db.add_check(txn, "app", "t", &chk(Some("pos"), "a > 0"), Validate::Now)
        .unwrap();
    db.rollback(txn).unwrap();
    assert!(names(&mut db, "t").is_empty());
    insert(&mut db, "t", row(1, Some(-1), "")).unwrap();
    // El nombre no quedó tomado.
    create(&mut db, "u", vec![chk(Some("pos"), "a > 0")]).unwrap();
}

/// Quien impone sin validar y valida en la misma transacción ve también lo que otros
/// confirmaron después de su instantánea (lo encontró la simulación).
#[test]
fn validating_in_the_same_transaction_sees_later_commits() {
    let mut db = db();
    create(&mut db, "t", vec![]).unwrap();
    let v = db.begin().unwrap();
    // Otra transacción confirma una fila que no cumplirá, después de la instantánea de `v`.
    insert(&mut db, "t", row(1, Some(-1), "")).unwrap();
    db.add_check(v, "app", "t", &chk(Some("pos"), "a > 0"), Validate::Later)
        .unwrap();
    let r = db.validate_check(v, "app", "t", "pos");
    assert!(matches!(r, Err(DbError::CheckViolated(_))), "{r:?}");
    db.commit(v).unwrap();
    assert_eq!(names(&mut db, "t"), vec![("pos".into(), true, false)]);
    ddl(&mut db, |db, txn| db.verify(txn)).unwrap();
}
