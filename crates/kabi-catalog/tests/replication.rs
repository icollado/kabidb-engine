//! Una base de datos líder y otras que aplican sus lotes: el catálogo entero (DDL,
//! índices, claves foráneas, cuentas, papelera, contadores) llega a las réplicas por lo
//! que cada transacción escribe, y un relevo no repite nada.
//!
//! La simulación de `kabi-txn` (`repl_sim`) prueba el mecanismo al azar; aquí se prueba
//! que lo que el catálogo guarda significa lo mismo en todos los nodos.

use kabi_catalog::{
    Account, CATALOG_ROOT, ColumnSpec, Database, DbError, FkAction, ForeignKeySpec, IndexSpec,
    Level, PurgeKind, TableSpec, privs,
};
use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_txn::{
    Applied, Confirmed, ReplicateError, Replicator, TreeId, TxnError, TxnManager, node_of,
};
use kabi_types::{Collation, ColumnType, Value};
use std::sync::{Arc, Mutex};

type Db = Database<SimDisk>;
/// El log del grupo: término y lote de cada entrada confirmada.
type Log = Arc<Mutex<Vec<(u64, Option<Vec<u8>>)>>>;
/// Filas de un árbol: clave y valor.
type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

/// Añade cada lote al log y lo da por confirmado.
#[derive(Debug)]
struct Link {
    log: Log,
    term: u64,
}

impl Replicator for Link {
    fn replicate(&mut self, batch: &[u8]) -> Result<Vec<Confirmed>, ReplicateError> {
        let mut log = self.log.lock().unwrap();
        log.push((self.term, Some(batch.to_vec())));
        Ok(vec![Confirmed {
            index: log.len() as u64,
            term: self.term,
            batch: Some(batch.to_vec()),
        }])
    }
}

/// Un almacén vacío; con `key`, cifrado con esa clave maestra.
fn store(seed: u64, key: Option<u8>) -> Store<SimDisk> {
    let cfg = BufferConfig {
        base_page_size: 1024,
        classes: 1,
        memory_budget: 1 << 20,
        cooling_percent: 20,
    };
    let mut rng = Rng::new(seed);
    let d = SimDisk::new;
    let enc = match key {
        Some(k) => Encryption::On {
            master: Arc::new(LocalMasterKey::new("pruebas", [k; 32])),
            entropy: Entropy::seeded(rng.fork()),
        },
        None => Encryption::Off,
    };
    Store::open(cfg, vec![d()], d(), d(), d(), rng.fork(), enc).unwrap()
}

/// Aplica en `db` lo que le falta del log.
fn catch_up(db: &mut Db, log: &Log) {
    let entries = log.lock().unwrap().clone();
    let tm = db.txn_manager();
    for (i, (term, batch)) in entries.iter().enumerate().skip(tm.applied() as usize) {
        tm.apply(Applied {
            index: i as u64 + 1,
            term: *term,
            batch: batch.as_deref(),
        })
        .unwrap();
    }
}

/// `db` pasa a ser el líder de un término nuevo.
fn promote(db: &mut Db, log: &Log) -> u64 {
    catch_up(db, log);
    let term = log.lock().unwrap().last().map_or(1, |(t, _)| t + 1);
    log.lock().unwrap().push((term, None));
    catch_up(db, log);
    let tm = db.txn_manager();
    assert!(tm.lead(term));
    tm.join(Some(Box::new(Link {
        log: log.clone(),
        term,
    })))
    .unwrap();
    term
}

/// El primer nodo del grupo, ya como líder, con la base de datos recién fundada.
fn founder(log: &Log, node: u16, seed: u64, key: Option<u8>) -> Db {
    let mut tm = TxnManager::create_as(store(seed, key), node).unwrap();
    tm.join(Some(Box::new(Link {
        log: log.clone(),
        term: 1,
    })))
    .unwrap();
    log.lock().unwrap().push((1, None));
    tm.apply(Applied {
        index: 1,
        term: 1,
        batch: None,
    })
    .unwrap();
    assert!(tm.lead(1));
    Database::found(tm).unwrap()
}

/// Un nodo vacío que recibirá la base de datos por el log.
fn joiner(node: u16, seed: u64, key: Option<u8>) -> Db {
    let mut tm = TxnManager::create_as(store(seed, key), node).unwrap();
    tm.join(None).unwrap();
    Database::attach(tm).unwrap()
}

/// Vuelve a abrir la base de datos sobre el mismo almacén, como tras reiniciar.
fn reopen(db: Db) -> Db {
    Database::open(db.into_store()).unwrap()
}

/// Todo lo que el catálogo nombra, byte a byte: el catálogo y cada árbol de cada tabla.
fn dump(db: &mut Db) -> Vec<(TreeId, Pairs)> {
    let txn = db.begin().unwrap();
    let mut trees = vec![CATALOG_ROOT];
    for (schema, name) in db.tables(txn).unwrap() {
        let d = db.table(txn, &schema, &name).unwrap();
        trees.extend(
            std::iter::once(&d.primary)
                .chain(&d.secondary)
                .map(|i| i.root),
        );
    }
    let tm = db.txn_manager();
    let out = trees
        .into_iter()
        .map(|t| (t, tm.scan(txn, t, &[], None, usize::MAX).unwrap()))
        .collect();
    db.commit(txn).unwrap();
    out
}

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

fn int() -> ColumnType {
    ColumnType::Int { unsigned: false }
}

fn text() -> ColumnType {
    ColumnType::VarChar {
        len: 40,
        collation: Collation::Utf8mb4Bin,
    }
}

fn parent_spec() -> TableSpec {
    TableSpec {
        columns: vec![
            ColumnSpec {
                auto_increment: true,
                nullable: false,
                ..col("id", int())
            },
            col("name", text()),
        ],
        primary_key: vec![("id".into(), false)],
        ..Default::default()
    }
}

fn child_spec() -> TableSpec {
    TableSpec {
        columns: vec![
            ColumnSpec {
                nullable: false,
                ..col("id", int())
            },
            col("p", int()),
        ],
        primary_key: vec![("id".into(), false)],
        foreign_keys: vec![ForeignKeySpec {
            name: None,
            columns: vec!["p".into()],
            parent_schema: "app".into(),
            parent_table: "parent".into(),
            parent_columns: vec!["id".into()],
            on_delete: FkAction::Cascade,
            on_update: FkAction::Restrict,
            enforced: true,
        }],
        ..Default::default()
    }
}

/// Inserta en `parent` con el siguiente valor del contador y devuelve su `id`.
fn add_parent(db: &mut Db, txn: u64, name: &str) -> i64 {
    let d = db.table(txn, "app", "parent").unwrap();
    let id = db.auto_next(&d).unwrap() as i64;
    db.insert(
        txn,
        &d,
        &[Value::Int(id), Value::Bytes(name.as_bytes().to_vec())],
    )
    .unwrap();
    id
}

fn parent_ids(db: &mut Db) -> Vec<i64> {
    let txn = db.begin().unwrap();
    let d = db.table(txn, "app", "parent").unwrap();
    let ids = db
        .scan(txn, &d, &[], &[], usize::MAX)
        .unwrap()
        .into_iter()
        .map(|(_, v)| match v[0] {
            Value::Int(n) => n,
            ref other => panic!("{other:?}"),
        })
        .collect();
    db.commit(txn).unwrap();
    ids
}

/// Lo que el líder hace antes del relevo.
fn workload(db: &mut Db) {
    let txn = db.begin().unwrap();
    db.create_schema(txn, "app").unwrap();
    db.create_table(txn, "app", "parent", &parent_spec())
        .unwrap();
    db.create_table(txn, "app", "child", &child_spec()).unwrap();
    db.commit(txn).unwrap();

    let txn = db.begin().unwrap();
    let a = add_parent(db, txn, "ana");
    let b = add_parent(db, txn, "bea");
    let c = add_parent(db, txn, "cruz");
    let child = db.table(txn, "app", "child").unwrap();
    for (id, p) in [(1, a), (2, a), (3, b), (4, c)] {
        db.insert(txn, &child, &[Value::Int(id), Value::Int(p)])
            .unwrap();
    }
    db.commit(txn).unwrap();

    // Un índice creado con las filas ya dentro: el catálogo guarda quién lo creó.
    let txn = db.begin().unwrap();
    db.create_index(
        txn,
        "app",
        "parent",
        &IndexSpec {
            name: "by_name".into(),
            unique: true,
            columns: vec![("name".into(), false)],
        },
    )
    .unwrap();
    db.commit(txn).unwrap();

    // Cambios, un borrado en cascada y una vuelta a un punto de guardado.
    let txn = db.begin().unwrap();
    let parent = db.table(txn, "app", "parent").unwrap();
    let kb = db.primary_key(&parent, &[Value::Int(b)]).unwrap();
    db.update(
        txn,
        &parent,
        &kb,
        &[Value::Int(b), Value::Bytes(b"berta".to_vec())],
    )
    .unwrap();
    let ka = db.primary_key(&parent, &[Value::Int(a)]).unwrap();
    assert!(db.delete(txn, &parent, &ka).unwrap());
    db.savepoint(txn, "s").unwrap();
    add_parent(db, txn, "no llega");
    db.rollback_to_savepoint(txn, "s").unwrap();
    db.commit(txn).unwrap();

    // Una transacción que se deshace entera no deja lote.
    let txn = db.begin().unwrap();
    add_parent(db, txn, "tampoco");
    db.create_table(txn, "app", "ghost", &parent_spec())
        .unwrap();
    db.rollback(txn).unwrap();

    // Cuentas y permisos.
    let txn = db.begin().unwrap();
    db.create_account(
        txn,
        &Account {
            user: "lee".into(),
            host: "%".into(),
            password: None,
            role: false,
            locked: false,
            expired: false,
            max_failures: 0,
            lock_minutes: 0,
            roles: Vec::new(),
            default_roles: Vec::new(),
        },
    )
    .unwrap();
    db.grant(txn, "lee", "%", &Level::Schema("app".into()), privs::SELECT)
        .unwrap();
    db.commit(txn).unwrap();

    // Una tabla a la papelera, otra borrada del todo y un esquema entero.
    let txn = db.begin().unwrap();
    db.create_table(txn, "app", "bin", &parent_spec()).unwrap();
    db.create_table(txn, "app", "gone", &parent_spec()).unwrap();
    db.create_schema(txn, "tmp").unwrap();
    db.create_table(txn, "tmp", "t", &parent_spec()).unwrap();
    db.commit(txn).unwrap();
    let txn = db.begin().unwrap();
    db.drop_table(txn, "app", "bin", false).unwrap();
    db.drop_table(txn, "app", "gone", true).unwrap();
    db.drop_schema(txn, "tmp").unwrap();
    db.commit(txn).unwrap();
}

#[test]
fn a_replica_ends_up_with_the_same_database() {
    let log: Log = Default::default();
    let mut leader = founder(&log, 1, 10, Some(1));
    // Dos réplicas: una cifrada con otra clave maestra y una sin cifrar.
    let mut sealed = joiner(2, 20, Some(2));
    let mut plain = joiner(3, 30, None);
    workload(&mut leader);
    assert!(
        log.lock().unwrap().len() > 8,
        "cada commit deja una entrada"
    );

    for replica in [&mut sealed, &mut plain] {
        catch_up(replica, &log);
    }
    let want = dump(&mut leader);
    assert!(want.len() >= 4, "catálogo, parent, su índice y child");
    let mut sealed = reopen(sealed);
    let mut plain = reopen(plain);
    assert_eq!(dump(&mut sealed), want);
    assert_eq!(dump(&mut plain), want);

    // Lo que no es byte a byte: las comprobaciones, el índice y el estado de los borrados.
    let report = |db: &mut Db| {
        let txn = db.begin().unwrap();
        let r = db.verify(txn).unwrap();
        db.commit(txn).unwrap();
        r
    };
    let by_name = |db: &mut Db| {
        let txn = db.begin().unwrap();
        let d = db.table(txn, "app", "parent").unwrap();
        let rows = db
            .scan_index(txn, &d, "by_name", &[], &[], usize::MAX)
            .unwrap();
        db.commit(txn).unwrap();
        rows
    };
    let purged = |db: &mut Db| {
        let txn = db.begin().unwrap();
        let p: Vec<_> = db
            .purge_status(txn)
            .unwrap()
            .into_iter()
            .map(|p| (p.kind, p.schema, p.table, p.index, p.keys))
            .collect();
        db.commit(txn).unwrap();
        p
    };
    let want_report = report(&mut leader);
    // Las dos tablas vivas y las dos de la papelera.
    assert_eq!(want_report.tables, 4);
    assert_eq!(want_report.foreign_keys, 1);
    assert!(want_report.rows > 0 && want_report.entries > 0);
    let want_rows = by_name(&mut leader);
    assert_eq!(want_rows.len(), 2);
    let want_purged = purged(&mut leader);
    assert!(want_purged.iter().any(|p| p.0 == PurgeKind::Schema));
    assert!(want_purged.iter().any(|p| p.0 == PurgeKind::Table));
    for replica in [&mut sealed, &mut plain] {
        assert_eq!(report(replica), want_report);
        assert_eq!(by_name(replica), want_rows);
        assert_eq!(purged(replica), want_purged);
        // Una réplica no escribe: el error es el de un servidor de solo lectura.
        let txn = replica.begin().unwrap();
        let d = replica.table(txn, "app", "child").unwrap();
        let e = replica
            .insert(txn, &d, &[Value::Int(9), Value::Null])
            .unwrap_err();
        assert!(matches!(e, DbError::Txn(TxnError::ReadOnly)), "{e:?}");
        assert_eq!(e.code(), 1290);
        replica.rollback(txn).unwrap();
    }

    // Cada nodo purga lo suyo: la papelera y los borrados terminan en todos.
    for db in [&mut leader, &mut sealed, &mut plain] {
        db.txn_manager().purge(u64::MAX).unwrap();
        db.txn_manager().store_mut().checkpoint().unwrap();
    }
    assert_eq!(dump(&mut sealed), dump(&mut leader));
    assert_eq!(dump(&mut plain), dump(&mut leader));
    let states = |db: &mut Db| {
        let txn = db.begin().unwrap();
        let p: Vec<_> = db
            .purge_status(txn)
            .unwrap()
            .into_iter()
            .filter(|p| p.table == "gone" || p.schema == "tmp")
            .map(|p| p.state)
            .collect();
        db.commit(txn).unwrap();
        p
    };
    use kabi_catalog::PurgeState::{Complete, NotEncrypted};
    // La tabla borrada del todo ya no se puede leer en ningún nodo cifrado: cada uno
    // destruyó su propia clave. En el que no cifra no hay clave que destruir.
    assert!(
        states(&mut leader).contains(&Complete),
        "{:?}",
        states(&mut leader)
    );
    assert!(
        states(&mut sealed).contains(&Complete),
        "{:?}",
        states(&mut sealed)
    );
    assert!(states(&mut plain).iter().all(|s| *s == NotEncrypted));
}

#[test]
fn a_new_leader_repeats_nothing() {
    let log: Log = Default::default();
    let mut old = founder(&log, 1, 11, Some(1));
    let mut new = joiner(2, 21, Some(2));
    workload(&mut old);
    let before = parent_ids(&mut old);

    // El líder tenía una transacción a medias cuando llega el relevo.
    let stale = old.begin().unwrap();
    add_parent(&mut old, stale, "a medias");

    catch_up(&mut new, &log);
    let mut new = reopen(new);
    let term = promote(&mut new, &log);
    assert_eq!(term, 2);

    // El contador sigue después de todo lo que el líder anterior reservó, y lo nuevo
    // lleva el número del nodo nuevo.
    let txn = new.begin().unwrap();
    assert_eq!(node_of(txn), 2);
    let id = add_parent(&mut new, txn, "nuevo");
    assert!(
        before.iter().all(|&b| b < id),
        "{id} repite uno de {before:?}"
    );
    new.create_table(txn, "app", "later", &parent_spec())
        .unwrap();
    let later = new.table(txn, "app", "later").unwrap();
    assert_eq!(node_of(later.primary.root.raw()), 2);
    new.commit(txn).unwrap();
    let txn = new.begin().unwrap();
    let parent = new.table(txn, "app", "parent").unwrap();
    assert_eq!(node_of(parent.primary.root.raw()), 1);
    assert!(later.id > parent.id, "identificadores de tabla");
    assert!(later.primary.root > parent.primary.root);
    new.commit(txn).unwrap();

    // El anterior aún no lo sabe: su commit no llega al log y la transacción sigue.
    // (Este replicador de pruebas lo aceptaría; en un grupo de verdad Raft lo rechaza.)
    // En cuanto aplica la primera entrada del término nuevo, lo que tenía a medias se
    // aborta y deja de escribir.
    catch_up(&mut old, &log);
    assert!(!old.txn_manager().writable());
    let e = old.commit(stale).unwrap_err();
    assert!(matches!(e, DbError::Txn(TxnError::NotActive(_))), "{e:?}");
    let mut old = reopen(old);
    assert_eq!(dump(&mut old), dump(&mut new));
    assert!(!parent_ids(&mut old).is_empty());
    assert_eq!(parent_ids(&mut old), parent_ids(&mut new));
    let txn = old.begin().unwrap();
    let e = old
        .create_table(txn, "app", "nope", &parent_spec())
        .unwrap_err();
    assert!(matches!(e, DbError::Txn(TxnError::ReadOnly)), "{e:?}");
    old.rollback(txn).unwrap();

    // Y puede volver a mandar más adelante, sin repetir tampoco nada.
    let term = promote(&mut old, &log);
    assert_eq!(term, 3);
    let txn = old.begin().unwrap();
    let again = add_parent(&mut old, txn, "de vuelta");
    assert!(again > id, "{again} no sigue a {id}");
    old.commit(txn).unwrap();
    catch_up(&mut new, &log);
    let mut new = reopen(new);
    assert_eq!(dump(&mut new), dump(&mut old));
}
