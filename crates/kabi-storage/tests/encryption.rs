//! Cifrado en disco del almacén: nada de los datos llega en claro a ningún fichero, el
//! almacén no se abre sin su clave y cualquier manipulación de páginas, log o control se
//! detecta como tal, sin repararla en silencio.

use kabi_env::Disk;
use kabi_sim::{Rng, SimDisk};
use kabi_storage::crc::{crc32c, crc32c_parts};
use kabi_storage::{
    BTree, BufferConfig, Encryption, Entropy, Error, KeyError, KeyId, KeyState, LocalMasterKey,
    PageId, Store, Tamper, TreeError,
};
use std::sync::Arc;

const PAGE: usize = 1024;
/// Posición del CRC en la cabecera de página (ver `page.rs`).
const PAGE_CRC_AT: usize = 60;
/// Registros de control: detrás de las dos copias de la cabecera de claves (ver
/// `store.rs`).
const CONTROL_START: usize = 8192;
const CONTROL_SLOT: usize = 88;
/// Cabecera de cada registro del log: longitud, CRC, clave y 24 bytes aleatorios.
const WAL_FRAME: usize = 36;
const WAL_TAG: usize = 16;
const MARKER: &[u8] = b"TESTIGO-QUE-NUNCA-DEBE-VERSE";

type Disks = (Vec<SimDisk>, SimDisk, SimDisk, SimDisk);

fn cfg() -> BufferConfig {
    BufferConfig {
        base_page_size: PAGE,
        classes: 1,
        memory_budget: 64 * PAGE,
        cooling_percent: 20,
    }
}

fn master(id: &str, byte: u8) -> Arc<LocalMasterKey> {
    Arc::new(LocalMasterKey::new(id, [byte; 32]))
}

fn on(m: &Arc<LocalMasterKey>, seed: u64) -> Encryption {
    Encryption::On {
        master: m.clone(),
        entropy: Entropy::seeded(Rng::new(seed)),
    }
}

fn open(disks: Disks, enc: Encryption) -> Result<Store<SimDisk>, Error> {
    let (data, dw, wal, control) = disks;
    Store::open(cfg(), data, dw, wal, control, Rng::new(9), enc)
}

fn fresh(enc: Encryption) -> Store<SimDisk> {
    let d = SimDisk::new;
    open((vec![d()], d(), d(), d()), enc).expect("abrir")
}

/// Llena un árbol con valores que contienen el testigo. Con `tail`, deja además
/// registros en el log posteriores al último checkpoint.
fn fill(store: &mut Store<SimDisk>, tail: bool) -> BTree {
    let tree = BTree::create(store, 0).expect("árbol");
    for i in 0..400u32 {
        let mut v = MARKER.to_vec();
        v.extend_from_slice(&i.to_be_bytes());
        tree.insert(store, &i.to_be_bytes(), &v).expect("insertar");
    }
    store.sync().expect("sync");
    store.checkpoint().expect("checkpoint");
    if tail {
        for i in 400..420u32 {
            tree.insert(store, &i.to_be_bytes(), MARKER)
                .expect("insertar");
        }
        store.sync().expect("sync");
    }
    tree
}

fn bytes(d: &SimDisk) -> Vec<u8> {
    let mut b = vec![0; d.len() as usize];
    d.read_at(0, &mut b).expect("leer");
    b
}

/// Error de una página manipulada: al abrir (la recuperación la compara con su copia
/// del doublewrite) o, si no, al leerla.
fn page_error(disks: Disks, m: &Arc<LocalMasterKey>, tree: &BTree) -> Error {
    match open(disks, on(m, 2)) {
        Err(e) => e,
        Ok(mut store) => match tree.scan(&mut store, &[], None, usize::MAX) {
            Err(TreeError::Buffer(e)) => e,
            other => panic!("la página manipulada se aceptó: {other:?}"),
        },
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn overwrite(d: &mut SimDisk, at: usize, b: &[u8]) {
    d.write_at(at as u64, b).expect("escribir");
    d.sync().expect("sync");
}

#[test]
fn no_file_holds_data_in_clear() {
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    fill(&mut store, true);
    let (data, dw, wal, control) = store.into_disks();
    for (name, d) in [
        ("datos", &data[0]),
        ("doublewrite", &dw),
        ("log", &wal),
        ("control", &control),
    ] {
        assert!(
            !contains(&bytes(d), MARKER),
            "texto en claro en el fichero de {name}"
        );
        assert!(
            !contains(&bytes(d), &[1u8; 32]),
            "clave maestra en el fichero de {name}"
        );
    }
    // Comprobación de la propia prueba: sin cifrado, el testigo sí aparece.
    let mut plain = fresh(Encryption::Off);
    fill(&mut plain, true);
    let (data, _, wal, _) = plain.into_disks();
    assert!(contains(&bytes(&data[0]), MARKER) && contains(&bytes(&wal), MARKER));
}

#[test]
fn reopens_with_its_key_and_recovers_the_log() {
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    let tree = fill(&mut store, true);
    let mut store = open(store.into_disks(), on(&m, 2)).expect("reabrir");
    assert!(store.recovery_stats().records >= 20);
    let rows = tree.scan(&mut store, &[], None, usize::MAX).expect("leer");
    assert_eq!(rows.len(), 420);
    assert!(rows[7].1.starts_with(MARKER));
}

#[test]
fn does_not_open_without_the_right_key() {
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    fill(&mut store, false);
    let disks = store.into_disks();
    let (data, dw, wal, control) = disks;
    let copy = || (data.clone(), dw.clone(), wal.clone(), control.clone());
    assert!(matches!(
        open(copy(), Encryption::Off),
        Err(Error::Key(KeyError::Required))
    ));
    // Mismo identificador, otro secreto: la envoltura no se abre.
    let impostor = master("pruebas", 2);
    assert!(matches!(
        open(copy(), on(&impostor, 3)),
        Err(Error::Key(KeyError::Rejected(_)))
    ));
    // Otro identificador.
    let other = master("otra", 1);
    assert!(matches!(
        open(copy(), on(&other, 3)),
        Err(Error::Key(KeyError::Rejected(_)))
    ));
    // Un almacén sin cifrar no se abre como si lo estuviera.
    let mut plain = fresh(Encryption::Off);
    fill(&mut plain, false);
    assert!(matches!(
        open(plain.into_disks(), on(&m, 3)),
        Err(Error::Key(KeyError::NotEncrypted))
    ));
}

#[test]
fn a_tampered_page_is_reported_not_repaired() {
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    let tree = fill(&mut store, false);
    let (mut data, dw, wal, control) = store.into_disks();
    // Cambiar un byte cifrado de la raíz y rehacer el CRC, como haría un atacante.
    let mut page = vec![0; PAGE];
    data[0].read_at(0, &mut page).expect("leer");
    page[500] ^= 0x40;
    let crc = crc32c_parts(&[&page[..PAGE_CRC_AT], &page[PAGE_CRC_AT + 4..]]);
    page[PAGE_CRC_AT..PAGE_CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    overwrite(&mut data[0], 0, &page);
    let err = page_error(
        (data.clone(), dw.clone(), wal.clone(), control.clone()),
        &m,
        &tree,
    );
    assert!(
        matches!(err, Error::Tampered(Tamper::Page(p)) if p == PageId::new(0, 1)),
        "{err}"
    );
    // Sin doublewrite que la delate al abrir, se detecta al leerla.
    let empty = SimDisk::new();
    let err = page_error((data, empty, wal, control), &m, &tree);
    assert!(
        matches!(err, Error::Tampered(Tamper::Page(p)) if p == PageId::new(0, 1)),
        "{err}"
    );
}

#[test]
fn a_tampered_log_record_stops_recovery() {
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    fill(&mut store, true);
    let (data, dw, mut wal, control) = store.into_disks();
    let log = bytes(&wal);
    // Último registro del log, con un byte cambiado y el CRC rehecho.
    let mut at = 0;
    let mut last = 0;
    while at + WAL_FRAME <= log.len() {
        let n = u32::from_le_bytes(log[at..at + 4].try_into().unwrap()) as usize;
        last = at;
        at += WAL_FRAME + n + WAL_TAG;
    }
    let n = u32::from_le_bytes(log[last..last + 4].try_into().unwrap()) as usize;
    let mut frame = log[last..last + WAL_FRAME + n + WAL_TAG].to_vec();
    frame[WAL_FRAME + 3] ^= 1;
    let crc = crc32c(&frame[8..]);
    frame[4..8].copy_from_slice(&crc.to_le_bytes());
    overwrite(&mut wal, last, &frame);
    let err = open((data, dw, wal, control), on(&m, 2)).unwrap_err();
    assert!(
        matches!(err, Error::Tampered(Tamper::Log(o)) if o == last as u64),
        "{err}"
    );
}

#[test]
fn a_moved_log_record_is_detected() {
    // Un registro válido copiado en otra posición no pasa la autenticación: el offset
    // forma parte de ella.
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    fill(&mut store, true);
    let (data, dw, mut wal, control) = store.into_disks();
    let log = bytes(&wal);
    let n = u32::from_le_bytes(log[0..4].try_into().unwrap()) as usize;
    let first = log[..WAL_FRAME + n + WAL_TAG].to_vec();
    let end = log.len();
    overwrite(&mut wal, end, &first);
    // El registro copiado tiene el LSN del primero: aunque se aceptara, cortaría el log.
    // Lo que se comprueba es que nunca llega a descifrarse.
    let err = open((data, dw, wal, control), on(&m, 2)).unwrap_err();
    assert!(
        matches!(err, Error::Tampered(Tamper::Log(o)) if o == end as u64),
        "{err}"
    );
}

#[test]
fn a_tampered_control_record_is_detected() {
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    fill(&mut store, false);
    let (data, dw, wal, mut control) = store.into_disks();
    let all = bytes(&control);
    // Hacer retroceder el punto de recuperación en los registros válidos, con su CRC.
    let mut changed = 0;
    for slot in 0..2 {
        let at = CONTROL_START + slot * CONTROL_SLOT;
        let mut b = all[at..at + CONTROL_SLOT].to_vec();
        if u32::from_le_bytes(b[0..4].try_into().unwrap()) != crc32c(&b[8..]) {
            continue;
        }
        b[16..24].copy_from_slice(&0u64.to_le_bytes());
        let crc = crc32c(&b[8..]);
        b[0..4].copy_from_slice(&crc.to_le_bytes());
        overwrite(&mut control, at, &b);
        changed += 1;
    }
    assert!(changed > 0);
    let err = open((data, dw, wal, control), on(&m, 2)).unwrap_err();
    assert!(matches!(err, Error::Tampered(Tamper::Control)), "{err}");
}

#[test]
fn erasing_the_key_header_is_detected() {
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    fill(&mut store, false);
    let (data, dw, wal, mut control) = store.into_disks();
    overwrite(&mut control, 0, &vec![0; CONTROL_START]);
    // Ni con la clave ni sin ella: no se recrea un almacén nuevo encima del viejo.
    let copy = (data.clone(), dw.clone(), wal.clone(), control.clone());
    assert!(matches!(
        open(copy, on(&m, 2)),
        Err(Error::Tampered(Tamper::Control))
    ));
    assert!(matches!(
        open((data, dw, wal, control), Encryption::Off),
        Err(Error::Tampered(Tamper::Control))
    ));
}

#[test]
fn a_page_without_encryption_cannot_be_slipped_in() {
    // Un atacante que escribe una página válida pero sin cifrar en un almacén cifrado.
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    let tree = fill(&mut store, false);
    let mut plain = fresh(Encryption::Off);
    fill(&mut plain, false);
    let (pdata, ..) = plain.into_disks();
    let (mut data, dw, wal, control) = store.into_disks();
    let mut page = vec![0; PAGE];
    pdata[0].read_at(0, &mut page).expect("leer");
    overwrite(&mut data[0], 0, &page);
    let err = page_error((data, dw, wal, control), &m, &tree);
    assert!(matches!(err, Error::Tampered(Tamper::Page(_))), "{err}");
}

#[test]
fn a_plaintext_log_record_cannot_be_slipped_in() {
    // Registro sin cifrar (clave 0) añadido tras el último válido de un log cifrado.
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    fill(&mut store, true);
    let (data, dw, mut wal, control) = store.into_disks();
    let end = wal.len() as usize;
    let mut payload = 999_999u64.to_le_bytes().to_vec(); // LSN
    payload.extend_from_slice(&0u32.to_le_bytes()); // sin cambios
    let mut frame = Vec::new();
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&[0; 4]);
    frame.extend_from_slice(&0u32.to_le_bytes());
    frame.extend_from_slice(&[0; 24]);
    frame.extend_from_slice(&payload);
    frame.extend_from_slice(&[0; WAL_TAG]);
    let crc = crc32c(&frame[8..]);
    frame[4..8].copy_from_slice(&crc.to_le_bytes());
    overwrite(&mut wal, end, &frame);
    let err = open((data, dw, wal, control), on(&m, 2)).unwrap_err();
    assert!(
        matches!(err, Error::Tampered(Tamper::Log(o)) if o == end as u64),
        "{err}"
    );
}

#[test]
fn a_tampered_free_list_pointer_is_detected() {
    // Cambiar dónde está la lista de libres, o su CRC, en el registro vigente.
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    fill(&mut store, false);
    let (data, dw, wal, control) = store.into_disks();
    let all = bytes(&control);
    let seq = |at: usize| u64::from_le_bytes(all[at + 8..at + 16].try_into().unwrap());
    let valid = |at: usize| {
        u32::from_le_bytes(all[at..at + 4].try_into().unwrap())
            == crc32c(&all[at + 8..at + CONTROL_SLOT])
    };
    let newest = [CONTROL_START, CONTROL_START + CONTROL_SLOT]
        .into_iter()
        .filter(|&at| valid(at))
        .max_by_key(|&at| seq(at))
        .expect("registro vigente");
    for field in [32, 40, 48] {
        let mut c = control.clone();
        let mut b = all[newest..newest + CONTROL_SLOT].to_vec();
        b[field] ^= 8;
        let crc = crc32c(&b[8..]);
        b[0..4].copy_from_slice(&crc.to_le_bytes());
        overwrite(&mut c, newest, &b);
        let err = open((data.clone(), dw.clone(), wal.clone(), c), on(&m, 2)).unwrap_err();
        assert!(
            matches!(err, Error::Tampered(Tamper::Control)),
            "campo {field}: {err}"
        );
    }
}

#[test]
fn a_tampered_doublewrite_copy_is_detected() {
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    let tree = fill(&mut store, false);
    // El checkpoint vacía el doublewrite: más escrituras, que desalojan páginas a
    // través de él.
    for i in 0..300u32 {
        tree.insert(&mut store, &(1000 + i).to_be_bytes(), &[7; 900])
            .expect("insertar");
    }
    store.sync().expect("sync");
    let (data, mut dw, wal, control) = store.into_disks();
    // Primera copia del doublewrite: `longitud u32 | página`.
    let area = bytes(&dw);
    let n = u32::from_le_bytes(area[0..4].try_into().unwrap()) as usize;
    assert_eq!(n, PAGE);
    let mut page = area[4..4 + n].to_vec();
    page[700] ^= 2;
    let crc = crc32c_parts(&[&page[..PAGE_CRC_AT], &page[PAGE_CRC_AT + 4..]]);
    page[PAGE_CRC_AT..PAGE_CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    overwrite(&mut dw, 4, &page);
    let err = open((data, dw, wal, control), on(&m, 2)).unwrap_err();
    assert!(matches!(err, Error::Tampered(Tamper::Page(_))), "{err}");
}

#[test]
fn a_doublewrite_copy_cannot_pass_for_a_shredded_one() {
    // Una copia del doublewrite con la clave de la cabecera cambiada por una destruida
    // no se ignora: solo una página libre en el checkpoint puede tenerla.
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    let schema = store.create_key(None).unwrap();
    // Un árbol de una página: `fill` la reutiliza antes de su checkpoint, así que las
    // copias del doublewrite son de páginas que no estaban libres.
    let dead = BTree::create_keyed(&mut store, 0, schema).unwrap();
    dead.insert(&mut store, b"k", MARKER).unwrap();
    let key = dead.key(&mut store).unwrap();
    dead.free(&mut store).unwrap();
    store.checkpoint().unwrap();
    assert_eq!(store.key_state(key), KeyState::Shredded);
    let tree = fill(&mut store, false);
    for i in 0..300u32 {
        tree.insert(&mut store, &(1000 + i).to_be_bytes(), &[7; 900])
            .expect("insertar");
    }
    store.sync().expect("sync");
    let (data, mut dw, wal, control) = store.into_disks();
    let area = bytes(&dw);
    let n = u32::from_le_bytes(area[0..4].try_into().unwrap()) as usize;
    assert_eq!(n, PAGE);
    let mut page = area[4..4 + n].to_vec();
    assert_eq!(page_key(&page), 1);
    page[32..36].copy_from_slice(&key.to_le_bytes());
    let crc = crc32c_parts(&[&page[..PAGE_CRC_AT], &page[PAGE_CRC_AT + 4..]]);
    page[PAGE_CRC_AT..PAGE_CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    overwrite(&mut dw, 4, &page);
    let Err(err) = open((data, dw, wal, control), on(&m, 2)) else {
        panic!("la copia manipulada se ignoró");
    };
    assert!(matches!(err, Error::Tampered(Tamper::Page(_))), "{err}");
}

mod forensics;

/// Árbol con clave propia (hija de una clave de esquema) lleno de testigos.
fn keyed(store: &mut Store<SimDisk>, schema: KeyId) -> BTree {
    let tree = BTree::create_keyed(store, 0, schema).expect("árbol");
    for i in 0..300u32 {
        let mut v = MARKER.to_vec();
        v.extend_from_slice(&[0xAB; 600]);
        tree.insert(store, &i.to_be_bytes(), &v).expect("insertar");
    }
    tree
}

fn all_pages(disks: &Disks) -> Vec<Vec<u8>> {
    let mut pages: Vec<Vec<u8>> = bytes(&disks.0[0])
        .chunks_exact(PAGE)
        .map(<[u8]>::to_vec)
        .collect();
    let dw = bytes(&disks.1);
    let mut at = 0;
    while let Some(len) = dw.get(at..at + 4) {
        let n = u32::from_le_bytes(len.try_into().unwrap()) as usize;
        let Some(img) = dw.get(at + 4..at + 4 + n) else {
            break;
        };
        if n == 0 {
            break;
        }
        pages.push(img.to_vec());
        at += 4 + n;
    }
    pages
}

fn page_key(p: &[u8]) -> KeyId {
    u32::from_le_bytes(p[32..36].try_into().unwrap())
}

#[test]
fn a_freed_tree_is_shredded_even_for_whoever_holds_the_master_key() {
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    let system = BTree::create(&mut store, 0).expect("árbol del sistema");
    system.insert(&mut store, b"k", b"v").expect("insertar");
    let schema = store.create_key(None).expect("clave de esquema");
    let tree = keyed(&mut store, schema);
    let key = tree.key(&mut store).expect("clave");
    assert_ne!(key, store.system_key(), "el árbol tiene clave propia");
    store.sync().unwrap();
    store.checkpoint().unwrap();
    // Con la clave viva, el forense con la maestra sí lee sus páginas: la prueba vale.
    let (data, dw, wal, control) = store.into_disks();
    let before = forensics::Forensics::run(&m, &bytes(&control), &bytes(&wal));
    let disks = (data, dw, wal, control);
    // Copia de las páginas del árbol vivo: lo que quedaría en un SSD o en una copia de
    // seguridad del disco aunque el motor las borre.
    let remnants: Vec<Vec<u8>> = all_pages(&disks)
        .into_iter()
        .filter(|p| page_key(p) == key)
        .collect();
    let readable = remnants.iter().filter(|p| before.reads_page(p)).count();
    assert!(
        readable > 10,
        "el forense no lee el árbol vivo ({readable})"
    );
    let mut store = open(disks, on(&m, 2)).expect("reabrir");
    tree.clone().free(&mut store).expect("liberar");
    assert_eq!(store.key_state(key), KeyState::Pending);
    store.sync().unwrap();
    // Tras una caída antes del checkpoint, la destrucción sigue en el log y se completa
    // al abrir.
    let disks = store.into_disks();
    let mut store = open(disks, on(&m, 3)).expect("reabrir");
    assert_eq!(store.key_state(key), KeyState::Shredded);
    assert_eq!(store.key_state(schema), KeyState::Live);
    store.checkpoint().unwrap();
    let disks = store.into_disks();
    let after = forensics::Forensics::run(&m, &bytes(&disks.3), &bytes(&disks.2));
    let pages = all_pages(&disks);
    let left = pages.iter().filter(|p| page_key(p) == key).count();
    assert_eq!(left, 0, "las páginas liberadas se ponen a cero");
    for p in &remnants {
        assert!(
            !after.reads_page(p),
            "el forense lee una copia de una página destruida"
        );
    }
    assert!(
        pages
            .iter()
            .any(|p| page_key(p) == 1 && after.reads_page(p)),
        "el forense sí lee lo que sigue vivo"
    );
    assert_eq!(
        after.log_records, 0,
        "ningún registro del log anterior es legible"
    );
}

#[test]
fn a_live_page_cannot_pass_for_a_shredded_one() {
    // Cambiar la clave de la cabecera por una destruida haría pasar la página por libre
    // (ilegible, como ausente) y la recuperación la rehiciría desde el log: solo vale en
    // una página que estaba libre en el checkpoint.
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    let schema = store.create_key(None).unwrap();
    let dead = keyed(&mut store, schema);
    let key = dead.key(&mut store).unwrap();
    dead.free(&mut store).unwrap();
    store.checkpoint().unwrap();
    assert_eq!(store.key_state(key), KeyState::Shredded);
    let _tree = fill(&mut store, true);
    let (mut data, dw, wal, control) = store.into_disks();
    let disk = bytes(&data[0]);
    let mut changed = 0;
    for (n, chunk) in disk.chunks_exact(PAGE).enumerate() {
        if page_key(chunk) != 1 {
            continue;
        }
        let mut page = chunk.to_vec();
        page[32..36].copy_from_slice(&key.to_le_bytes());
        let crc = crc32c_parts(&[&page[..PAGE_CRC_AT], &page[PAGE_CRC_AT + 4..]]);
        page[PAGE_CRC_AT..PAGE_CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
        overwrite(&mut data[0], n * PAGE, &page);
        changed += 1;
    }
    assert!(changed > 0);
    let Err(err) = open((data, SimDisk::new(), wal, control), on(&m, 2)) else {
        panic!("la página manipulada se aceptó");
    };
    assert!(matches!(err, Error::Tampered(Tamper::Page(_))), "{err}");
    drop(dw);
}

#[test]
fn a_retired_schema_key_dies_with_its_last_tree() {
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    let schema = store.create_key(None).unwrap();
    let a = keyed(&mut store, schema);
    let b = BTree::create_keyed(&mut store, 0, schema).unwrap();
    store.retire_key(schema).unwrap();
    assert_eq!(store.key_state(schema), KeyState::Retired);
    a.free(&mut store).unwrap();
    assert_eq!(store.key_state(schema), KeyState::Retired);
    let kb = b.key(&mut store).unwrap();
    b.free(&mut store).unwrap();
    assert_eq!(store.key_state(kb), KeyState::Pending);
    assert_eq!(store.key_state(schema), KeyState::Pending);
    store.checkpoint().unwrap();
    assert_eq!(store.key_state(schema), KeyState::Shredded);
    assert!(store.live_keys().is_empty());
    // Sobrevive a reabrir.
    let mut store = open(store.into_disks(), on(&m, 2)).unwrap();
    assert_eq!(store.key_state(schema), KeyState::Shredded);
    assert!(store.live_keys().is_empty());
    let empty = store.create_key(None).unwrap();
    store.retire_key(empty).unwrap();
    assert_eq!(
        store.key_state(empty),
        KeyState::Pending,
        "sin hijas, se destruye ya"
    );
}

#[test]
fn sealed_values_bind_key_and_position() {
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    let schema = store.create_key(None).unwrap();
    let tree = BTree::create_keyed(&mut store, 0, schema).unwrap();
    let k = tree.key(&mut store).unwrap();
    let sealed = store.seal_value(k, b"pos-1", MARKER);
    assert!(!contains(&sealed, MARKER));
    assert_eq!(
        store.open_value(k, b"pos-1", &sealed).unwrap().unwrap(),
        MARKER
    );
    assert!(matches!(
        store.open_value(k, b"pos-2", &sealed),
        Err(Error::Tampered(Tamper::Value))
    ));
    assert!(matches!(
        store.open_value(schema, b"pos-1", &sealed),
        Err(Error::Tampered(Tamper::Value))
    ));
    let mut bad = sealed.clone();
    bad[30] ^= 1;
    assert!(store.open_value(k, b"pos-1", &bad).is_err());
    tree.free(&mut store).unwrap();
    assert_eq!(
        store.open_value(k, b"pos-1", &sealed).unwrap(),
        None,
        "destruida"
    );
    assert!(
        store.open_value(k + 100, b"pos-1", &sealed).is_err(),
        "inventada"
    );
}

#[test]
fn a_tampered_key_directory_is_detected() {
    let m = master("pruebas", 1);
    let mut store = fresh(on(&m, 1));
    let schema = store.create_key(None).unwrap();
    keyed(&mut store, schema);
    store.sync().unwrap();
    store.checkpoint().unwrap();
    let (data, dw, wal, mut control) = store.into_disks();
    let ctl = bytes(&control);
    // Registro vigente: el de mayor secuencia con CRC válido.
    let slot = (0..2)
        .map(|i| CONTROL_START + i * CONTROL_SLOT)
        .filter(|&at| {
            let crc = u32::from_le_bytes(ctl[at..at + 4].try_into().unwrap());
            crc == crc32c(&ctl[at + 8..at + CONTROL_SLOT])
        })
        .max_by_key(|&at| u64::from_le_bytes(ctl[at + 8..at + 16].try_into().unwrap()))
        .unwrap();
    let off = u64::from_le_bytes(ctl[slot + 32..slot + 40].try_into().unwrap()) as usize;
    let len = u64::from_le_bytes(ctl[slot + 40..slot + 48].try_into().unwrap()) as usize;
    // Cambia el último byte del bloque (una envoltura del directorio) y rehace su CRC
    // en el registro: solo el HMAC lo delata.
    let mut blob = ctl[off..off + len].to_vec();
    *blob.last_mut().unwrap() ^= 1;
    let mut rec = ctl[slot..slot + CONTROL_SLOT].to_vec();
    rec[48..56].copy_from_slice(&u64::from(crc32c(&blob)).to_le_bytes());
    let crc = crc32c(&rec[8..]);
    rec[0..4].copy_from_slice(&crc.to_le_bytes());
    overwrite(&mut control, off, &blob);
    overwrite(&mut control, slot, &rec);
    let err = open((data, dw, wal, control), on(&m, 2)).unwrap_err();
    assert!(matches!(err, Error::Tampered(Tamper::Control)), "{err}");
}
