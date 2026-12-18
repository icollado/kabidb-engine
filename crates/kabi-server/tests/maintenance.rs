//! Las tareas de fondo con un reloj falso, sobre un motor en memoria (hito 8c).

use kabi_catalog::Database;
use kabi_server::maintenance::{Counters, Maintenance, Settings};
use kabi_sim::{Rng, SimDisk};
use kabi_sql::Engine;
use kabi_storage::{BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use std::sync::Arc;

const NEVER: u64 = u64::MAX / 2;
const HOUR: u64 = 3_600_000;

fn engine() -> Engine<SimDisk> {
    let mut rng = Rng::new(1);
    let cfg = BufferConfig {
        base_page_size: 4096,
        classes: 1,
        memory_budget: 16 << 20,
        cooling_percent: 20,
    };
    let enc = Encryption::On {
        master: Arc::new(LocalMasterKey::new("pruebas", [7; 32])),
        entropy: Entropy::seeded(rng.fork()),
    };
    let d = SimDisk::new;
    let store = Store::open(cfg, vec![d()], d(), d(), d(), rng.fork(), enc).unwrap();
    let mut e = Engine::new(Database::create(store).unwrap());
    e.set_now(1_000 * HOUR);
    run(&mut e, "create database app");
    run(
        &mut e,
        "create table app.t (id int auto_increment primary key, n int)",
    );
    e
}

fn run(e: &mut Engine<SimDisk>, sql: &str) {
    let mut s = e.session();
    e.execute(&mut s, sql, &[])
        .unwrap_or_else(|x| panic!("{sql}: {x}"));
    e.close(s);
}

/// Inserta `n` filas en `app.t`.
fn insert(e: &mut Engine<SimDisk>, n: usize) {
    let mut left = n;
    while left > 0 {
        let batch = left.min(250);
        let values = vec!["(1)"; batch].join(",");
        run(e, &format!("insert into app.t (n) values {values}"));
        left -= batch;
    }
}

/// Filas de `app.t` según sus estadísticas, si las tiene.
fn stat_rows(e: &mut Engine<SimDisk>) -> Option<u64> {
    let db = e.database();
    let txn = db.txn_manager().begin().unwrap();
    let d = db.table(txn, "app", "t").unwrap();
    let rows = db.table_stats(txn, &d).unwrap().map(|s| s.rows);
    db.rollback(txn).unwrap();
    rows
}

fn in_bin(e: &mut Engine<SimDisk>) -> usize {
    let db = e.database();
    let txn = db.txn_manager().begin().unwrap();
    let n = db.recycle_bin(txn).unwrap().len();
    db.rollback(txn).unwrap();
    n
}

/// Solo la tarea que se prueba: las demás no tocan nunca.
fn only(tune: impl FnOnce(&mut Settings)) -> Settings {
    let mut s = Settings {
        checkpoint_every: NEVER,
        purge_every: NEVER,
        analyze_every: NEVER,
        ..Settings::default()
    };
    tune(&mut s);
    s
}

#[test]
fn defaults() {
    let s = Settings::default();
    assert_eq!(
        (s.checkpoint_every, s.purge_every, s.analyze_every),
        (60_000, 60_000, 10_000)
    );
    assert_eq!(
        (s.retention, s.auto_analyze, s.analyze_max_rows),
        (24 * HOUR, true, 200_000)
    );
}

#[test]
fn checkpoints_happen_when_something_was_written() {
    let mut e = engine();
    let mut m = Maintenance::new(only(|s| s.checkpoint_every = 1000), 5000);
    let wall = 1_000 * HOUR;
    // Antes de que pase el intervalo, nada.
    assert!(m.run(&mut e, 5999, wall).is_empty());
    assert_eq!(m.counters(), Counters::default());
    // Al pasar, el primero.
    assert!(m.run(&mut e, 6000, wall).is_empty());
    assert_eq!(m.counters().checkpoints, 1);
    // El siguiente toca un intervalo después de ese, no antes.
    insert(&mut e, 300);
    m.run(&mut e, 6999, wall);
    assert_eq!(m.counters().checkpoints, 1);
    // Y es un checkpoint de verdad: las páginas cambiadas van al disco.
    let written = |e: &mut Engine<SimDisk>| {
        let store = e.database().txn_manager().store_mut();
        store.buffer().stats().writes
    };
    let before = written(&mut e);
    m.run(&mut e, 7000, wall);
    assert_eq!(m.counters().checkpoints, 2);
    assert!(written(&mut e) > before);
    // Sin nada escrito desde el anterior, no se hace.
    m.run(&mut e, 8000, wall);
    m.run(&mut e, 9000, wall);
    let c = m.counters();
    assert_eq!((c.checkpoints, c.idle_checkpoints), (2, 2));
    insert(&mut e, 1);
    m.run(&mut e, 10_000, wall);
    let c = m.counters();
    assert_eq!((c.checkpoints, c.idle_checkpoints, c.errors), (3, 2, 0));
}

#[test]
fn purge_respects_the_retention() {
    let mut e = engine();
    let t0 = 1_000 * HOUR;
    insert(&mut e, 3);
    e.set_now(t0 + HOUR);
    run(&mut e, "drop table app.t");
    assert_eq!(in_bin(&mut e), 1);
    let mut m = Maintenance::new(
        only(|s| {
            s.purge_every = 1000;
            s.retention = 2 * HOUR;
        }),
        0,
    );
    // Antes del intervalo no se purga.
    m.run(&mut e, 999, t0 + 10 * HOUR);
    assert_eq!((m.counters().purges, in_bin(&mut e)), (0, 1));
    // Borrada hace menos que la retención: sigue en la papelera.
    e.set_now(t0 + 2 * HOUR);
    run(&mut e, "create table app.otra (id int primary key)");
    m.run(&mut e, 1000, t0 + 2 * HOUR);
    let c = m.counters();
    assert_eq!((c.purges, c.purged_tables, in_bin(&mut e)), (1, 0, 1));
    // Pasada la retención, se elimina.
    e.set_now(t0 + 4 * HOUR);
    run(&mut e, "insert into app.otra values (1)");
    m.run(&mut e, 2000, t0 + 4 * HOUR);
    let c = m.counters();
    assert_eq!((c.purges, c.purged_tables, c.errors), (2, 1, 0));
    assert_eq!(in_bin(&mut e), 0);
}

#[test]
fn statistics_follow_the_changes() {
    let mut e = engine();
    let mut m = Maintenance::new(only(|s| s.analyze_every = 1000), 0);
    let mut now = 0;
    let mut tick = |m: &mut Maintenance, e: &mut Engine<SimDisk>| {
        now += 1000;
        assert!(m.run(e, now, 0).is_empty());
        m.counters().analyzed
    };
    // Antes de que pase el intervalo no se mira nada, por mucho que haya cambiado.
    insert(&mut e, 600);
    m.run(&mut e, 999, 0);
    assert_eq!(m.counters().analyzed, 0);
    m.run(&mut e, 1000, 0);
    assert_eq!(m.counters().analyzed, 1);
    // Y la siguiente mirada es un intervalo después.
    insert(&mut e, 600);
    m.run(&mut e, 1999, 0);
    assert_eq!(m.counters().analyzed, 1);
    m.run(&mut e, 2000, 0);
    assert_eq!(m.counters().analyzed, 2);
    run(&mut e, "delete from app.t");
    run(&mut e, "drop table app.t purge");
    run(
        &mut e,
        "create table app.t (id int auto_increment primary key, n int)",
    );
    let mut m = Maintenance::new(only(|s| s.analyze_every = 1000), 0);
    // Con menos de 500 cambios, nada.
    insert(&mut e, 499);
    assert_eq!(tick(&mut m, &mut e), 0);
    assert_eq!(stat_rows(&mut e), None);
    // Con 500, estadísticas.
    insert(&mut e, 1);
    assert_eq!(tick(&mut m, &mut e), 1);
    assert_eq!(stat_rows(&mut e), Some(500));
    // El contador empezó de cero: otros 499 no bastan.
    insert(&mut e, 499);
    assert_eq!(tick(&mut m, &mut e), 1);
    // Los cambios y los borrados cuentan como las inserciones.
    run(&mut e, "update app.t set n = 2 where id = 1");
    assert_eq!(tick(&mut m, &mut e), 2);
    assert_eq!(stat_rows(&mut e), Some(999));
    run(&mut e, "delete from app.t where id <= 500");
    assert_eq!(tick(&mut m, &mut e), 3);
    assert_eq!(stat_rows(&mut e), Some(499));
    // Un cambio que no toca ninguna fila no cuenta.
    run(&mut e, "delete from app.t where id <= 500");
    let id = {
        let db = e.database();
        let txn = db.txn_manager().begin().unwrap();
        let id = db.table(txn, "app", "t").unwrap().id;
        db.rollback(txn).unwrap();
        id
    };
    assert_eq!(e.database().modifications(id), 0);
    {
        let db = e.database();
        let txn = db.txn_manager().begin().unwrap();
        let d = db.table(txn, "app", "t").unwrap();
        assert!(!db.delete(txn, &d, &[0xff; 5]).unwrap());
        db.rollback(txn).unwrap();
        assert_eq!(db.modifications(id), 0);
    }
    // En una tabla grande hacen falta cambios por la décima parte de sus filas.
    insert(&mut e, 5501);
    assert_eq!(tick(&mut m, &mut e), 4);
    assert_eq!(stat_rows(&mut e), Some(6000));
    insert(&mut e, 599);
    assert_eq!(e.database().modifications(id), 599);
    assert_eq!(tick(&mut m, &mut e), 4);
    insert(&mut e, 1);
    assert_eq!(tick(&mut m, &mut e), 5);
    assert_eq!(stat_rows(&mut e), Some(6600));
    // Un `ANALYZE` a mano también pone el contador a cero.
    insert(&mut e, 400);
    run(&mut e, "analyze table app.t");
    assert_eq!(e.database().modifications(id), 0);
    insert(&mut e, 400);
    assert_eq!(tick(&mut m, &mut e), 5);
    assert_eq!(stat_rows(&mut e), Some(7000));
}

#[test]
fn statistics_pick_the_table_that_changed_most_and_never_wait() {
    let mut e = engine();
    run(
        &mut e,
        "create table app.u (id int auto_increment primary key, n int)",
    );
    let values = vec!["(1)"; 250].join(",");
    for _ in 0..2 {
        run(&mut e, &format!("insert into app.u (n) values {values}"));
    }
    insert(&mut e, 600);
    let name = |x: Option<(String, String)>| x.map(|(s, t)| format!("{s}.{t}"));
    // Un DDL sin confirmar sobre la que más cambió: no se espera, se pasa a la otra.
    let db = e.database();
    let ddl = db.txn_manager().begin().unwrap();
    db.drop_table(ddl, "app", "t", false).unwrap();
    assert_eq!(
        name(db.auto_analyze(500, 1000).unwrap()),
        Some("app.u".into())
    );
    assert_eq!(name(db.auto_analyze(500, 1000).unwrap()), None);
    db.rollback(ddl).unwrap();
    assert_eq!(
        name(db.auto_analyze(500, 1000).unwrap()),
        Some("app.t".into())
    );
    assert_eq!(name(db.auto_analyze(500, 1000).unwrap()), None);
    // Una vuelta, una tabla como mucho; primero la que más ha cambiado.
    insert(&mut e, 500);
    for _ in 0..3 {
        run(&mut e, &format!("insert into app.u (n) values {values}"));
    }
    let db = e.database();
    assert_eq!(
        name(db.auto_analyze(500, 10_000).unwrap()),
        Some("app.u".into())
    );
    assert_eq!(
        name(db.auto_analyze(500, 10_000).unwrap()),
        Some("app.t".into())
    );
    // Una tabla que se borra del todo deja de contar.
    insert(&mut e, 500);
    let id = {
        let db = e.database();
        let txn = db.txn_manager().begin().unwrap();
        let id = db.table(txn, "app", "t").unwrap().id;
        db.rollback(txn).unwrap();
        id
    };
    assert_eq!(e.database().modifications(id), 500);
    run(&mut e, "drop table app.t purge");
    assert_eq!(e.database().modifications(id), 0);
    assert_eq!(name(e.database().auto_analyze(500, 10_000).unwrap()), None);
}

#[test]
fn big_tables_wait_for_a_manual_analyze() {
    let mut e = engine();
    let mut m = Maintenance::new(
        only(|s| {
            s.analyze_every = 1;
            s.analyze_max_rows = 700;
        }),
        0,
    );
    // Justo en el límite todavía se hace sola.
    insert(&mut e, 700);
    m.run(&mut e, 1, 0);
    assert_eq!((m.counters().analyzed, stat_rows(&mut e)), (1, Some(700)));
    // Por encima, no; y, una vez visto que es grande, no se vuelve a intentar.
    insert(&mut e, 500);
    m.run(&mut e, 2, 0);
    let before = e.database().txn_manager().stats().clone();
    m.run(&mut e, 3, 0);
    assert_eq!(e.database().txn_manager().stats(), &before);
    assert_eq!((m.counters().analyzed, stat_rows(&mut e)), (1, Some(700)));
    // El administrador la analiza. Si luego encoge, vuelve a hacerse sola.
    run(&mut e, "analyze table app.t");
    assert_eq!(stat_rows(&mut e), Some(1200));
    run(&mut e, "delete from app.t where id > 600");
    m.run(&mut e, 4, 0);
    assert_eq!((m.counters().analyzed, stat_rows(&mut e)), (2, Some(600)));
    assert_eq!(m.counters().errors, 0);
}

#[test]
fn automatic_statistics_can_be_turned_off() {
    let mut e = engine();
    let mut m = Maintenance::new(
        only(|s| {
            s.analyze_every = 1;
            s.auto_analyze = false;
        }),
        0,
    );
    insert(&mut e, 600);
    m.run(&mut e, 10, 0);
    assert_eq!((m.counters().analyzed, stat_rows(&mut e)), (0, None));
}

#[test]
fn an_idle_server_writes_nothing() {
    let mut e = engine();
    let mut m = Maintenance::new(Settings::default(), 0);
    let wall = 1_000 * HOUR;
    insert(&mut e, 600);
    // Diez minutos sin que nadie haga nada: un checkpoint, una tabla analizada y, desde
    // entonces, purgas que no encuentran nada y checkpoints que no hacen falta.
    for second in 1..=600 {
        assert!(
            m.run(&mut e, second * 1000, wall + second * 1000)
                .is_empty()
        );
    }
    let c = m.counters();
    assert_eq!((c.analyzed, c.purges, c.errors), (1, 10, 0));
    assert_eq!((c.checkpoints, c.idle_checkpoints), (1, 9), "{c:?}");
}
