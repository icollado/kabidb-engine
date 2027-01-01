//! Las reglas de una réplica, una a una (la simulación `repl_sim` las prueba al azar).

use kabi_sim::{Rng, SimDisk};
use kabi_storage::{BTree, BufferConfig, Encryption, Entropy, LocalMasterKey, Store};
use kabi_txn::batch::HEADER;
use kabi_txn::{
    Applied, Batch, Confirmed, LockMode, MAX_BATCH, MAX_NODE, META_SPACE, NO_KEY_REF, NODE_BITS,
    Op, Outcome, ReplicateError, Replicator, TreeId, TxnError, TxnManager, node_of,
};
use std::sync::{Arc, Mutex};

type Tm = TxnManager<SimDisk>;
const T0: TreeId = TreeId::system(1);

fn store(seed: u64, key: Option<u8>) -> Store<SimDisk> {
    let cfg = BufferConfig {
        base_page_size: 1024,
        classes: 1,
        memory_budget: 4 << 20,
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

/// Un nodo de un grupo, con su tabla de sistema, que aún no manda.
fn node(id: u16) -> Tm {
    let mut m = TxnManager::create_as(store(u64::from(id), Some(id as u8)), id).unwrap();
    assert_eq!(m.create_table().unwrap(), T0);
    m.join(None).unwrap();
    m
}

fn empty(index: u64, term: u64) -> Applied<'static> {
    Applied {
        index,
        term,
        batch: None,
    }
}

fn with(index: u64, term: u64, batch: &[u8]) -> Applied<'_> {
    Applied {
        index,
        term,
        batch: Some(batch),
    }
}

/// Un nodo que manda en el término 1 tras aplicar su entrada vacía.
fn leader(id: u16) -> Tm {
    let mut m = node(id);
    assert_eq!(m.apply(empty(1, 1)).unwrap(), Outcome::Empty);
    assert!(m.lead(1));
    m
}

/// Prepara una transacción que pone `key → value` en la tabla de sistema.
fn prepared(m: &mut Tm, key: &[u8], value: &[u8]) -> (u64, Vec<u8>) {
    let txn = m.begin().unwrap();
    m.put(txn, T0, key, value).unwrap();
    let batch = m.prepare(txn).unwrap();
    (txn, batch)
}

fn read(m: &mut Tm, key: &[u8]) -> Option<Vec<u8>> {
    let txn = m.begin().unwrap();
    let v = m.get(txn, T0, key).unwrap();
    m.commit(txn).unwrap();
    v
}

/// Lo que el replicador de pruebas hará con cada lote.
#[derive(Debug, Clone, Copy)]
enum Fate {
    Confirm,
    Refuse,
    Unknown,
    /// Dice que sí, pero no devuelve el lote entre lo confirmado.
    Forget,
}

#[derive(Debug)]
struct Link {
    fate: Fate,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    index: u64,
    term: u64,
}

impl Replicator for Link {
    fn replicate(&mut self, batch: &[u8]) -> Result<Vec<Confirmed>, ReplicateError> {
        self.seen.lock().unwrap().push(batch.to_vec());
        match self.fate {
            Fate::Confirm => {
                self.index += 1;
                Ok(vec![Confirmed {
                    index: self.index,
                    term: self.term,
                    batch: Some(batch.to_vec()),
                }])
            }
            Fate::Refuse => Err(ReplicateError::Refused),
            Fate::Unknown => Err(ReplicateError::Unknown),
            Fate::Forget => Ok(Vec::new()),
        }
    }
}

fn link(m: &mut Tm, fate: Fate) -> Arc<Mutex<Vec<Vec<u8>>>> {
    let seen: Arc<Mutex<Vec<Vec<u8>>>> = Default::default();
    let l = Link {
        fate,
        seen: seen.clone(),
        index: m.applied(),
        term: m.applied_term(),
    };
    m.join(Some(Box::new(l))).unwrap();
    seen
}

#[test]
fn everything_a_node_hands_out_carries_its_number() {
    for id in [1, 7, MAX_NODE] {
        let mut m = leader(id);
        let txn = m.begin().unwrap();
        let key = m.create_key(txn).unwrap();
        let tree = m.create_tree(txn, key).unwrap();
        let other = m.allocate_id().unwrap();
        for v in [txn, key, tree.raw(), other] {
            assert_eq!(node_of(v), id, "{v}");
            // Y no choca con los árboles de sistema.
            assert!(v >= 1 << NODE_BITS);
        }
        assert!(txn < key && key < tree.raw() && tree.raw() < other);
        assert_eq!(m.node(), id);
    }
    // Un nodo solo es el 0.
    let mut alone = TxnManager::create(store(1, None)).unwrap();
    assert_eq!(alone.node(), 0);
    assert_eq!(node_of(alone.begin().unwrap()), 0);
}

#[test]
#[should_panic(expected = "número de nodo fuera de rango")]
fn a_node_number_past_the_limit_is_refused() {
    let _ = TxnManager::create_as(store(1, None), MAX_NODE + 1);
}

#[test]
fn a_node_in_a_group_only_writes_when_it_leads() {
    let mut m = node(1);
    assert!(!m.writable());
    // No manda sin haber aplicado su entrada del término.
    assert!(!m.lead(1) && !m.lead(0));
    let txn = m.begin().unwrap();
    assert!(matches!(
        m.put(txn, T0, b"k", b"v"),
        Err(TxnError::ReadOnly)
    ));
    assert!(matches!(m.delete(txn, T0, b"k"), Err(TxnError::ReadOnly)));
    assert!(matches!(
        m.get_for_update(txn, T0, b"k"),
        Err(TxnError::ReadOnly)
    ));
    assert!(matches!(m.create_key(txn), Err(TxnError::ReadOnly)));
    assert!(matches!(
        m.create_tree(txn, NO_KEY_REF),
        Err(TxnError::ReadOnly)
    ));
    assert!(matches!(
        m.drop_tree(txn, T0, true),
        Err(TxnError::ReadOnly)
    ));
    assert!(matches!(m.drop_key(txn, 5), Err(TxnError::ReadOnly)));
    assert!(matches!(m.prepare(txn), Err(TxnError::ReadOnly)));
    // Leer sí, y los bloqueos de metadatos de un lector también.
    assert_eq!(m.get(txn, T0, b"k").unwrap(), None);
    m.lock_object(txn, META_SPACE, b"tabla", LockMode::Shared)
        .unwrap();
    m.commit(txn).unwrap();

    m.apply(empty(1, 3)).unwrap();
    assert!(!m.lead(2) && !m.lead(4), "otro término");
    assert!(!m.writable());
    assert!(m.lead(3));
    assert!(m.writable());
    let txn = m.begin().unwrap();
    m.put(txn, T0, b"k", b"v").unwrap();
    // Deja de mandar: lo que tenía sigue vivo, pero ya no escribe.
    m.follow();
    assert!(!m.writable());
    assert!(matches!(
        m.put(txn, T0, b"k", b"w"),
        Err(TxnError::ReadOnly)
    ));
    assert!(matches!(m.commit(txn), Err(TxnError::ReadOnly)));
    m.rollback(txn).unwrap();
}

#[test]
fn a_commit_goes_through_the_log_and_says_what_happened() {
    // Confirmado: el timestamp del lote, y el índice aplicado avanza.
    let mut m = leader(1);
    let seen = link(&mut m, Fate::Confirm);
    let txn = m.begin().unwrap();
    m.put(txn, T0, b"k", b"v").unwrap();
    let ts = m.commit(txn).unwrap();
    let sent = Batch::decode(&seen.lock().unwrap()[0]).unwrap();
    assert_eq!((sent.origin, sent.ts), (txn, ts));
    assert_eq!(
        sent.ops,
        [Op::Put {
            tree: T0,
            key: b"k".to_vec(),
            value: b"v".to_vec()
        }]
    );
    assert!(sent.clock > ts >> NODE_BITS, "el reloj va por delante");
    assert_eq!((m.applied(), m.last_commit()), (2, ts));
    assert_eq!(m.commit_ts(txn).unwrap(), Some(ts));
    assert_eq!(read(&mut m, b"k").as_deref(), Some(&b"v"[..]));
    assert_eq!((m.stats().confirmed, m.stats().replayed), (1, 0));
    // Una transacción que no escribió no pasa por el log.
    let txn = m.begin().unwrap();
    assert_eq!(m.get(txn, T0, b"k").unwrap().as_deref(), Some(&b"v"[..]));
    assert_eq!(m.commit(txn).unwrap(), ts);
    assert_eq!(seen.lock().unwrap().len(), 1);

    // Rechazado: no llegó al log. La transacción sigue viva y se puede repetir.
    let mut m = leader(1);
    link(&mut m, Fate::Refuse);
    let txn = m.begin().unwrap();
    m.put(txn, T0, b"k", b"v").unwrap();
    assert!(matches!(m.commit(txn), Err(TxnError::ReadOnly)));
    m.put(txn, T0, b"k", b"w").unwrap();
    assert_eq!(m.in_doubt(), Vec::<u64>::new());
    link(&mut m, Fate::Confirm);
    m.commit(txn).unwrap();
    assert_eq!(read(&mut m, b"k").as_deref(), Some(&b"w"[..]));

    // No se sabe: queda preparada, con sus bloqueos, y no admite nada.
    for fate in [Fate::Unknown, Fate::Forget] {
        let mut m = leader(1);
        link(&mut m, fate);
        let txn = m.begin().unwrap();
        m.put(txn, T0, b"k", b"v").unwrap();
        assert!(matches!(m.commit(txn), Err(TxnError::InDoubt(t)) if t == txn));
        assert_eq!(m.in_doubt(), [txn]);
        assert!(matches!(m.rollback(txn), Err(TxnError::InDoubt(_))));
        assert!(matches!(m.commit(txn), Err(TxnError::InDoubt(_))));
        assert!(matches!(m.get(txn, T0, b"k"), Err(TxnError::InDoubt(_))));
        assert!(matches!(m.savepoint(txn), Err(TxnError::InDoubt(_))));
        assert_eq!(m.commit_ts(txn).unwrap(), None);
        let other = m.begin().unwrap();
        assert!(matches!(
            m.put(other, T0, b"k", b"otra"),
            Err(TxnError::Wait(t)) if t == txn
        ));
        // Nadie ve lo que escribió.
        assert_eq!(m.get(other, T0, b"k").unwrap(), None);
    }

    // Un nodo de un grupo sin enlace: como rechazado.
    let mut m = leader(1);
    let txn = m.begin().unwrap();
    m.put(txn, T0, b"k", b"v").unwrap();
    assert!(matches!(m.commit(txn), Err(TxnError::ReadOnly)));
    m.ensure_active(txn).unwrap();
}

#[test]
fn a_prepared_transaction_is_settled_by_the_log() {
    // Su lote aparece confirmado: camino corto, sin volver a escribir nada.
    let mut m = leader(1);
    let (txn, batch) = prepared(&mut m, b"k", b"v");
    let ts = Batch::decode(&batch).unwrap().ts;
    assert_eq!(
        m.apply(with(2, 1, &batch)).unwrap(),
        Outcome::Committed(txn, ts)
    );
    assert_eq!(m.in_doubt(), Vec::<u64>::new());
    assert_eq!(read(&mut m, b"k").as_deref(), Some(&b"v"[..]));
    assert_eq!((m.stats().confirmed, m.stats().replayed), (1, 0));
    assert!(m.writable(), "sigue mandando");
    // Aplicarlo otra vez no hace nada.
    assert_eq!(m.apply(with(2, 1, &batch)).unwrap(), Outcome::Old);
    assert_eq!(m.apply(empty(1, 1)).unwrap(), Outcome::Old);

    // Llega una entrada de otro término antes que su lote: el lote no llegará nunca.
    let mut m = leader(1);
    let (txn, _) = prepared(&mut m, b"k", b"v");
    let reader = m.begin().unwrap();
    let locker = m.begin().unwrap();
    m.lock_object(locker, META_SPACE, b"tabla", LockMode::Shared)
        .unwrap();
    let writer = m.begin().unwrap();
    m.put(writer, T0, b"otra", b"x").unwrap();
    assert_eq!(m.apply(empty(2, 2)).unwrap(), Outcome::Empty);
    assert!(!m.writable());
    assert_eq!(m.stats().fenced, 3);
    for t in [txn, locker, writer] {
        assert!(matches!(m.ensure_active(t), Err(TxnError::NotActive(_))));
        assert_eq!(m.commit_ts(t).unwrap(), None);
    }
    // Quien solo leía su instantánea sigue.
    assert_eq!(m.get(reader, T0, b"k").unwrap(), None);
    m.commit(reader).unwrap();
    assert_eq!(read(&mut m, b"k"), None);
    assert_eq!(read(&mut m, b"otra"), None);
    m.purge(u64::MAX).unwrap();
    assert_eq!(m.residue().unwrap(), (0, 0));

    // Una entrada del mismo término no aborta nada.
    let mut m = leader(1);
    let (txn, batch) = prepared(&mut m, b"k", b"v");
    assert_eq!(m.apply(empty(2, 1)).unwrap(), Outcome::Empty);
    assert_eq!(m.in_doubt(), [txn]);
    assert!(m.writable());
    assert!(matches!(
        m.apply(with(3, 1, &batch)).unwrap(),
        Outcome::Committed(..)
    ));

    // Quien sabe que el lote no llegó al log la devuelve a como estaba.
    let mut m = leader(1);
    let (txn, first) = prepared(&mut m, b"k", b"v");
    m.abandon(txn);
    m.put(txn, T0, b"k", b"w").unwrap();
    let second = m.prepare(txn).unwrap();
    assert!(Batch::decode(&second).unwrap().ts > Batch::decode(&first).unwrap().ts);
    m.apply(with(2, 1, &second)).unwrap();
    assert_eq!(read(&mut m, b"k").as_deref(), Some(&b"w"[..]));
}

#[test]
fn a_replica_writes_what_the_batch_says() {
    let mut a = leader(1);
    let mut b = node(2);
    let txn = a.begin().unwrap();
    let key = a.create_key(txn).unwrap();
    let tree = a.create_tree(txn, key).unwrap();
    let doomed = a.create_tree(txn, NO_KEY_REF).unwrap();
    a.put(txn, T0, b"fila", b"uno").unwrap();
    a.put(txn, tree, b"x", b"1").unwrap();
    let sp = a.savepoint(txn).unwrap();
    a.put(txn, T0, b"fila", b"dos").unwrap();
    a.put(txn, T0, b"no", b"llega").unwrap();
    a.rollback_to(txn, sp).unwrap();
    a.put(txn, T0, b"fila", b"tres").unwrap();
    a.put(txn, T0, b"fugaz", b"x").unwrap();
    a.delete(txn, T0, b"fugaz").unwrap();
    a.drop_tree(txn, doomed, false).unwrap();
    let batch = a.prepare(txn).unwrap();
    let sent = Batch::decode(&batch).unwrap();
    // Cada fila una vez, con su valor final; lo deshecho no viaja.
    assert_eq!(
        sent.ops,
        [
            Op::CreateKey(key),
            Op::CreateTree { tree, parent: key },
            Op::CreateTree {
                tree: doomed,
                parent: NO_KEY_REF
            },
            Op::Put {
                tree: T0,
                key: b"fila".to_vec(),
                value: b"tres".to_vec()
            },
            Op::Put {
                tree,
                key: b"x".to_vec(),
                value: b"1".to_vec()
            },
            Op::Delete {
                tree: T0,
                key: b"fugaz".to_vec()
            },
            Op::DropTree {
                tree: doomed,
                retain: false
            },
        ]
    );
    a.apply(with(2, 1, &batch)).unwrap();
    b.apply(empty(1, 1)).unwrap();
    assert_eq!(
        b.apply(with(2, 1, &batch)).unwrap(),
        Outcome::Committed(txn, sent.ts)
    );
    assert_eq!((b.stats().replayed, b.stats().confirmed), (1, 0));
    for m in [&mut a, &mut b] {
        assert_eq!(m.last_commit(), sent.ts);
        assert_eq!(m.commit_ts(txn).unwrap(), Some(sent.ts));
        let r = m.begin().unwrap();
        assert_eq!(
            m.get(r, T0, b"fila").unwrap().as_deref(),
            Some(&b"tres"[..])
        );
        assert_eq!(m.get(r, T0, b"fugaz").unwrap(), None);
        assert_eq!(m.get(r, tree, b"x").unwrap().as_deref(), Some(&b"1"[..]));
        // Lo anterior sigue ahí para quien lee el pasado.
        assert_eq!(m.get_as_of(r, sent.ts - 1, T0, b"fila").unwrap(), None);
        m.commit(r).unwrap();
        // Cada nodo tiene su clave para el árbol, viva; y libera el borrado al purgar.
        assert!(m.tree_root(doomed).unwrap().is_some());
        m.purge(u64::MAX).unwrap();
        assert_eq!(m.tree_root(doomed).unwrap(), None);
        assert!(m.tree_root(tree).unwrap().is_some());
        assert_eq!(m.key_state(key).unwrap(), kabi_storage::KeyState::Live);
        assert_eq!(
            m.tree_key_state(tree).unwrap(),
            kabi_storage::KeyState::Live
        );
        assert_eq!(m.residue().unwrap(), (0, 0));
    }
    // El reloj de la réplica pasa de todo lo que el líder repartió: si manda después,
    // nada suyo se confunde con lo de antes.
    b.apply(empty(3, 2)).unwrap();
    assert!(b.lead(2));
    let next = b.begin().unwrap();
    assert!(next > sent.ts && next > tree.raw() && next > doomed.raw());
    assert_eq!(node_of(next), 2);
}

#[test]
fn a_batch_that_does_not_fit_stops_the_replica() {
    let mut a = leader(1);
    let (_, batch) = prepared(&mut a, b"k", b"v");
    let good = Batch::decode(&batch).unwrap();
    let fresh = || {
        let mut m = node(2);
        m.apply(empty(1, 1)).unwrap();
        m
    };
    let refused = |m: &mut Tm, e: Applied<'_>, why: &str| {
        let before = (m.applied(), m.last_commit());
        match m.apply(e) {
            Err(TxnError::Replica(got)) => assert!(got.contains(why), "{got}"),
            other => panic!("{why}: {other:?}"),
        }
        assert_eq!((m.applied(), m.last_commit()), before, "{why}");
    };
    // Un salto en el log, un término que retrocede, un lote que no se entiende.
    let mut m = fresh();
    refused(&mut m, with(3, 1, &batch), "falta una entrada");
    refused(&mut m, empty(3, 1), "falta una entrada");
    refused(
        &mut m,
        with(2, 1, &batch[..batch.len() - 1]),
        "no se entiende",
    );
    refused(&mut m, with(2, 1, &[]), "no se entiende");
    let mut m = fresh();
    m.apply(empty(2, 5)).unwrap();
    refused(&mut m, with(3, 4, &batch), "término anterior");
    refused(&mut m, empty(3, 4), "término anterior");
    // Un lote que no se entiende no aborta nada, aunque su término sea nuevo.
    let mut l = leader(1);
    let (txn, _) = prepared(&mut l, b"z", b"z");
    refused(&mut l, with(2, 9, &[1, 2, 3]), "no se entiende");
    assert_eq!(l.in_doubt(), [txn]);
    assert!(l.writable());

    // Lo que un lote no puede decir en un nodo que va al día.
    let batch_of = |ops: Vec<Op>| {
        Batch {
            ops,
            ..good.clone()
        }
        .encode()
    };
    let unknown = TreeId::from_raw(77 << NODE_BITS).unwrap();
    let cases = [
        (
            vec![Op::Put {
                tree: unknown,
                key: b"k".to_vec(),
                value: Vec::new(),
            }],
            "árbol que no existe",
        ),
        (
            vec![Op::Delete {
                tree: unknown,
                key: b"k".to_vec(),
            }],
            "árbol que no existe",
        ),
        (
            vec![Op::CreateTree {
                tree: T0,
                parent: NO_KEY_REF,
            }],
            "árbol que ya existe",
        ),
        (
            vec![Op::CreateTree {
                tree: unknown,
                parent: 12345,
            }],
            "clave que este nodo no tiene",
        ),
        (
            vec![Op::Put {
                tree: T0,
                key: vec![0; 4000],
                value: Vec::new(),
            }],
            "fila que no cabe",
        ),
    ];
    for (ops, why) in cases {
        let mut m = fresh();
        refused(&mut m, with(2, 1, &batch_of(ops)), why);
    }
}

#[test]
fn a_batch_with_an_old_timestamp_is_refused_everywhere() {
    let mut a = leader(1);
    let mut b = node(2);
    b.apply(empty(1, 1)).unwrap();
    let (first, one) = prepared(&mut a, b"uno", b"1");
    let (second, two) = prepared(&mut a, b"dos", b"2");
    // Llegan al log al revés: el segundo queda, el primero ya no vale en ningún nodo.
    let (ts1, ts2) = (
        Batch::decode(&one).unwrap().ts,
        Batch::decode(&two).unwrap().ts,
    );
    assert!(ts1 < ts2);
    for m in [&mut a, &mut b] {
        assert_eq!(
            m.apply(with(2, 1, &two)).unwrap(),
            Outcome::Committed(second, ts2)
        );
        assert_eq!(m.apply(with(3, 1, &one)).unwrap(), Outcome::Rejected(first));
        assert_eq!((m.applied(), m.last_commit()), (3, ts2));
        assert_eq!(m.commit_ts(first).unwrap(), None);
        assert_eq!(m.stats().rejected, 1);
        assert_eq!(read(m, b"uno"), None);
        assert_eq!(read(m, b"dos").as_deref(), Some(&b"2"[..]));
        assert_eq!(m.in_doubt(), Vec::<u64>::new());
    }
    // Con el mismo timestamp, igual.
    let same = Batch {
        origin: first + (1 << NODE_BITS),
        ..Batch::decode(&two).unwrap()
    }
    .encode();
    assert!(matches!(
        b.apply(with(4, 1, &same)).unwrap(),
        Outcome::Rejected(_)
    ));
}

#[test]
fn a_transaction_too_big_for_a_batch_does_not_commit() {
    let mut m = leader(1);
    link(&mut m, Fate::Confirm);
    let txn = m.begin().unwrap();
    // Filas de 60 KiB hasta pasar del tope.
    let value = vec![7u8; 60_000];
    let rows = MAX_BATCH / value.len() + 1;
    for i in 0..rows as u32 {
        m.put(txn, T0, &i.to_be_bytes(), &value).unwrap();
    }
    match m.commit(txn) {
        Err(TxnError::TooBig { size }) => assert!(size > MAX_BATCH),
        other => panic!("{other:?}"),
    }
    // Sigue viva, sin preparar: se puede aligerar y confirmar, o deshacer.
    assert_eq!(m.in_doubt(), Vec::<u64>::new());
    assert!(m.delete(txn, T0, &0u32.to_be_bytes()).unwrap());
    assert!(m.delete(txn, T0, &1u32.to_be_bytes()).unwrap());
    let ts = m.commit(txn).unwrap();
    assert_eq!(m.commit_ts(txn).unwrap(), Some(ts));
    // Justo en el tope cabe.
    let mut m = leader(1);
    let seen = link(&mut m, Fate::Confirm);
    let txn = m.begin().unwrap();
    let value = vec![7u8; 60_000];
    let per_row = 17 + 4 + value.len();
    let rows = (MAX_BATCH - HEADER) / per_row;
    for i in 0..rows as u32 {
        m.put(txn, T0, &i.to_be_bytes(), &value).unwrap();
    }
    let rest = MAX_BATCH - HEADER - rows * per_row;
    assert!(rest > 21 + 1, "hueco para una fila más");
    m.put(txn, T0, b"fin!", &vec![1; rest - 21]).unwrap();
    m.commit(txn).unwrap();
    assert_eq!(seen.lock().unwrap()[0].len(), MAX_BATCH);
}

#[test]
fn a_node_remembers_who_it_is_and_where_it_was() {
    let mut a = leader(5);
    let mut b = node(6);
    b.apply(empty(1, 1)).unwrap();
    let (_, batch) = prepared(&mut a, b"k", b"v");
    let ts = Batch::decode(&batch).unwrap().ts;
    b.apply(with(2, 1, &batch)).unwrap();
    // Justo tras un lote: el índice se guardó con su commit.
    b.store_mut().sync().unwrap();
    let mut b = TxnManager::open(b.into_store()).unwrap();
    assert_eq!((b.applied(), b.applied_term()), (2, 1));
    assert_eq!(b.last_commit(), ts);
    assert_eq!(b.apply(with(2, 1, &batch)).unwrap(), Outcome::Old);
    assert_eq!(b.stats().replayed, 0);
    b.apply(empty(3, 4)).unwrap();
    b.store_mut().sync().unwrap();
    let mut b = TxnManager::open(b.into_store()).unwrap();
    assert_eq!(b.node(), 6);
    assert_eq!((b.applied(), b.applied_term()), (3, 4));
    // Su instantánea es la de lo último aplicado, no la del reloj reservado.
    assert_eq!(b.last_commit(), ts);
    // Y sigue siendo una réplica: no escribe hasta que manda.
    assert!(!b.writable());
    assert!(!b.lead(1));
    assert!(b.lead(4));
    assert_eq!(read(&mut b, b"k").as_deref(), Some(&b"v"[..]));
    assert_eq!(b.apply(with(2, 1, &batch)).unwrap(), Outcome::Old);

    // Un nodo solo no es una réplica: escribe sin más, y sigue así al reabrir.
    let mut alone = TxnManager::create(store(9, None)).unwrap();
    let t = alone.create_table().unwrap();
    let txn = alone.begin().unwrap();
    alone.put(txn, t, b"k", b"v").unwrap();
    alone.commit(txn).unwrap();
    assert!(alone.writable());
    assert_eq!(alone.applied(), 0);
    let alone = TxnManager::open(alone.into_store()).unwrap();
    assert!(alone.writable());
}

#[test]
fn an_older_store_is_refused_untouched() {
    // Un almacén de antes de que el formato tuviera número: los dos árboles de sistema
    // y el reloj, nada más.
    let build = |format: Option<u32>| {
        let mut s = store(3, Some(3));
        let status = BTree::create(&mut s, 0).unwrap();
        BTree::create(&mut s, 0).unwrap();
        status
            .insert(&mut s, b"clock", &1024u64.to_le_bytes())
            .unwrap();
        if let Some(f) = format {
            status.insert(&mut s, b"format", &f.to_le_bytes()).unwrap();
        }
        s.sync().unwrap();
        s
    };
    match TxnManager::open(build(None)) {
        Err(e @ TxnError::Format(None)) => {
            assert!(e.to_string().contains("otra versión del motor"), "{e}")
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
    match TxnManager::open(build(Some(3))) {
        Err(TxnError::Format(Some(3))) => {}
        other => panic!("{:?}", other.map(|_| ())),
    }
    match TxnManager::open(build(Some(1))) {
        Err(TxnError::Format(Some(1))) => {}
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn what_a_crash_left_half_applied_is_undone_first() {
    // El líder escribe sus filas, su lote queda confirmado en el grupo y cae antes de
    // anotar el commit: al volver, las filas y el árbol están en su almacén sin estado.
    // Es lo mismo que le pasa a una réplica que cae a media aplicación.
    let mut a = leader(1);
    let txn = a.begin().unwrap();
    let tree = a.create_tree(txn, NO_KEY_REF).unwrap();
    a.put(txn, T0, b"k", b"nuevo").unwrap();
    a.put(txn, tree, b"x", b"1").unwrap();
    let batch = a.prepare(txn).unwrap();
    let sent = Batch::decode(&batch).unwrap();
    let mut b = node(2);
    b.apply(empty(1, 1)).unwrap();
    a.store_mut().sync().unwrap();
    let mut a = TxnManager::open(a.into_store()).unwrap();
    // Al reabrir, la transacción del líder no consta: está abortada, pero sus filas y
    // su árbol siguen en el almacén.
    assert_eq!(a.commit_ts(txn).unwrap(), None);
    assert!(a.tree_root(tree).unwrap().is_some());
    assert_eq!(read(&mut a, b"k"), None);
    // Su lote sí quedó confirmado en el grupo: al aplicarlo, primero se deshace el resto.
    assert_eq!(
        a.apply(with(2, 1, &batch)).unwrap(),
        Outcome::Committed(txn, sent.ts)
    );
    assert_eq!((a.stats().leftovers, a.stats().replayed), (1, 1));
    b.apply(with(2, 1, &batch)).unwrap();
    assert_eq!(b.stats().leftovers, 0);
    for m in [&mut a, &mut b] {
        assert_eq!(read(m, b"k").as_deref(), Some(&b"nuevo"[..]));
        let r = m.begin().unwrap();
        assert_eq!(m.get(r, tree, b"x").unwrap().as_deref(), Some(&b"1"[..]));
        m.commit(r).unwrap();
        m.purge(u64::MAX).unwrap();
        assert_eq!(m.residue().unwrap(), (0, 0));
        assert_eq!(m.trees().unwrap().len(), 2);
        m.check().unwrap();
    }
}

#[test]
fn a_batch_from_someone_else_ends_what_this_node_was_writing() {
    // Quien maneja el nodo no le ha dicho que ya no manda, y llega un lote de otro en el
    // mismo término: lo que estaba escribiendo no puede quedar debajo.
    let mut a = leader(1);
    let (_, batch) = prepared(&mut a, b"k", b"de otro");
    let mut b = leader(2);
    let writer = b.begin().unwrap();
    b.put(writer, T0, b"k", b"propia").unwrap();
    let reader = b.begin().unwrap();
    b.lock_object(reader, META_SPACE, b"tabla", LockMode::Shared)
        .unwrap();
    assert!(matches!(
        b.apply(with(2, 1, &batch)).unwrap(),
        Outcome::Committed(..)
    ));
    assert!(!b.writable(), "sigue mandando");
    assert!(matches!(
        b.ensure_active(writer),
        Err(TxnError::NotActive(_))
    ));
    assert_eq!(read(&mut b, b"k").as_deref(), Some(&b"de otro"[..]));
    // Un lector con sus bloqueos de metadatos no se entera: en un nodo que sigue al
    // líder llegan lotes todo el rato.
    assert_eq!(b.get(reader, T0, b"k").unwrap(), None);
    b.commit(reader).unwrap();
    b.purge(u64::MAX).unwrap();
    assert_eq!(b.residue().unwrap(), (0, 0));
}

#[test]
fn the_clock_of_another_node_survives_a_crash() {
    // Un lote de un líder cuyo reloj iba muy por delante de lo que esta réplica tenía
    // reservado.
    let far = 50_000u64;
    let batch = Batch {
        origin: (far << NODE_BITS) | 1,
        ts: ((far + 1) << NODE_BITS) | 1,
        clock: far + 2,
        now_ms: 0,
        ops: vec![Op::Put {
            tree: T0,
            key: b"k".to_vec(),
            value: b"v".to_vec(),
        }],
    };
    let mut b = node(2);
    b.apply(empty(1, 1)).unwrap();
    b.apply(with(2, 1, &batch.encode())).unwrap();
    b.apply(empty(3, 2)).unwrap();
    // Cae sin más: lo que el reloj avanzó ya era duradero.
    let (mut data, mut dw, mut wal, mut control) = b.into_store().into_disks();
    let mut rng = Rng::new(5);
    for disk in data.iter_mut().chain([&mut dw, &mut wal, &mut control]) {
        disk.crash(&mut rng);
    }
    let cfg = BufferConfig {
        base_page_size: 1024,
        classes: 1,
        memory_budget: 4 << 20,
        cooling_percent: 20,
    };
    let enc = Encryption::On {
        master: Arc::new(LocalMasterKey::new("pruebas", [2; 32])),
        entropy: Entropy::seeded(rng.fork()),
    };
    let store = Store::open(cfg, data, dw, wal, control, rng.fork(), enc).unwrap();
    let mut b = TxnManager::open(store).unwrap();
    // Lo aplicado puede haberse perdido (se repite desde el log); el reloj no.
    let txn = b.begin().unwrap();
    assert!(txn > batch.ts, "{txn} repite algo de antes de {}", batch.ts);
    assert_eq!(node_of(txn), 2);
}

#[test]
fn each_node_hangs_a_tree_from_its_own_schema_key() {
    use kabi_storage::KeyState;
    let mut a = leader(1);
    let mut b = node(2);
    b.apply(empty(1, 1)).unwrap();
    // Índice de la siguiente entrada del log, igual para los dos nodos.
    let mut next = 2;
    let mut both = |a: &mut Tm, b: &mut Tm, txn: u64| {
        let batch = a.prepare(txn).unwrap();
        for m in [&mut *a, &mut *b] {
            assert!(matches!(
                m.apply(with(next, 1, &batch)).unwrap(),
                Outcome::Committed(..)
            ));
            m.purge(u64::MAX).unwrap();
        }
        next += 1;
    };
    let txn = a.begin().unwrap();
    let schema = a.create_key(txn).unwrap();
    let tree = a.create_tree(txn, schema).unwrap();
    a.put(txn, tree, b"fila", b"secreta").unwrap();
    both(&mut a, &mut b, txn);
    // Cada nodo tiene sus dos claves, y no son las del otro: las envuelve su propia
    // clave maestra.
    for m in [&mut a, &mut b] {
        assert_eq!(m.key_state(schema).unwrap(), KeyState::Live);
        assert_eq!(m.tree_key_state(tree).unwrap(), KeyState::Live);
        assert_eq!(m.store_mut().live_keys().len(), 2);
    }
    // Se retira la clave del esquema: mientras le quede un árbol, sigue ahí.
    let txn = a.begin().unwrap();
    a.drop_key(txn, schema).unwrap();
    both(&mut a, &mut b, txn);
    for m in [&mut a, &mut b] {
        assert_eq!(m.key_state(schema).unwrap(), KeyState::Retired);
        assert_eq!(m.tree_key_state(tree).unwrap(), KeyState::Live);
    }
    // Se borra el árbol: con él se destruye su clave, y la del esquema con su última
    // hija. En cada nodo, la suya.
    let txn = a.begin().unwrap();
    a.drop_tree(txn, tree, true).unwrap();
    both(&mut a, &mut b, txn);
    for m in [&mut a, &mut b] {
        assert_eq!(m.tree_root(tree).unwrap(), None);
        assert_eq!(m.tree_key_state(tree).unwrap(), KeyState::Pending);
        assert_eq!(m.key_state(schema).unwrap(), KeyState::Pending);
        assert!(m.store_mut().live_keys().is_empty());
        m.store_mut().checkpoint().unwrap();
        assert_eq!(m.tree_key_state(tree).unwrap(), KeyState::Shredded);
        assert_eq!(m.key_state(schema).unwrap(), KeyState::Shredded);
        assert_eq!(m.residue().unwrap(), (0, 0));
    }
}
