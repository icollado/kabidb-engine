//! Cifrado en disco del almacén: nada de los datos llega en claro a ningún fichero, el
//! almacén no se abre sin su clave y cualquier manipulación de páginas, log o control se
//! detecta como tal, sin repararla en silencio.

use kabi_env::Disk;
use kabi_sim::{Rng, SimDisk};
use kabi_storage::crc::{crc32c, crc32c_parts};
use kabi_storage::{
    BTree, BufferConfig, Encryption, Entropy, Error, KeyError, LocalMasterKey, PageId, Store,
    Tamper, TreeError,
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
    fill(&mut store, false);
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
