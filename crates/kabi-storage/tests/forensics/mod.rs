//! Forense con la clave maestra: lo que podría leer quien se lleve los discos de un nodo
//! y, además, consiga la clave maestra.
//!
//! Es código de atacante, escrito a partir de los formatos documentados de `page.rs`,
//! `wal.rs`, `store.rs` y `crypt.rs`, sin usar el código del motor:
//!
//! 1. Prueba a desenvolver, con la clave maestra y con cada clave ya recuperada, cada
//!    ventana de 40 bytes del fichero de control y de todo lo que haya descifrado.
//! 2. Prueba cada clave recuperada contra cada registro del log; lo que descifre se
//!    añade a lo que se rastrea.
//! 3. Repite hasta que no aparece nada nuevo.
//!
//! Después, [`Forensics::reads_page`] dice si alguna clave recuperada abre una página.

#![allow(dead_code)]

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::kdf::{KbkdfCtrHmacAlgorithmId, get_kbkdf_ctr_hmac_algorithm, kbkdf_ctr_hmac};
use aws_lc_rs::key_wrap::{AES_256, KeyEncryptionKey, KeyWrapPadded};
use kabi_storage::{LocalMasterKey, MasterKey};

const WRAPPED: usize = 40;
const PAGE_LABEL: &[u8] = b"kabidb/page/v1";
const LOG_LABEL: &[u8] = b"kabidb/log/v1";
const WRAP_LABEL: &[u8] = b"kabidb/wrap/v1";
const WAL_FRAME: usize = 36;
const TAG: usize = 16;

type Key = [u8; 32];

fn derive(key: &Key, label: &[u8], salt: &[u8]) -> Key {
    let mut info = label.to_vec();
    info.push(0);
    info.extend_from_slice(salt);
    let alg = get_kbkdf_ctr_hmac_algorithm(KbkdfCtrHmacAlgorithmId::Sha256).expect("KBKDF");
    let mut out = [0u8; 32];
    kbkdf_ctr_hmac(alg, key, &info, &mut out).expect("KDF");
    out
}

fn open(
    key: &Key,
    label: &[u8],
    nonce: &[u8],
    aad: &[u8],
    tag: &[u8],
    body: &[u8],
) -> Option<Vec<u8>> {
    let k = derive(key, label, &nonce[..12]);
    let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &k).ok()?);
    let n = Nonce::try_assume_unique_for_key(&nonce[12..24]).ok()?;
    let mut b = body.to_vec();
    k.open_in_place_separate_tag(n, Aad::from(aad), tag, &mut b)
        .ok()?;
    Some(b)
}

fn unwrap_child(parent: &Key, wrapped: &[u8]) -> Option<Key> {
    let kek = derive(parent, WRAP_LABEL, &[]);
    let kek = KeyEncryptionKey::new(&AES_256, &kek).ok()?;
    let mut out = [0u8; WRAPPED];
    let plain = kek.unwrap_with_padding(wrapped, &mut out).ok()?;
    plain.try_into().ok()
}

/// Claves que el forense consiguió recuperar.
#[derive(Debug, Default)]
pub struct Forensics {
    pub keys: Vec<Key>,
    /// Registros del log que pudo descifrar.
    pub log_records: usize,
}

impl Forensics {
    /// Recupera todas las claves que pueda de los bytes del control y del log.
    pub fn run(master: &LocalMasterKey, control: &[u8], wal: &[u8]) -> Self {
        let mut keys: Vec<Key> = Vec::new();
        let mut sources: Vec<Vec<u8>> = vec![control.to_vec()];
        // Por fuente: si ya se probó la maestra y cuántas claves se han probado.
        let mut done: Vec<(bool, usize)> = vec![(false, 0)];
        let frames = frames(wal);
        // Por registro del log: descifrado, o cuántas claves se han probado.
        let mut tried: Vec<Option<usize>> = vec![Some(0); frames.len()];
        let add = |keys: &mut Vec<Key>, k: Key| {
            if !keys.contains(&k) {
                keys.push(k);
            }
        };
        loop {
            let (nkeys, nsources) = (keys.len(), sources.len());
            for si in 0..sources.len() {
                if sources[si].len() < WRAPPED {
                    continue;
                }
                if !done[si].0 {
                    for w in sources[si].windows(WRAPPED) {
                        if let Ok(k) = master.unwrap(w) {
                            add(&mut keys, *k);
                        }
                    }
                    done[si].0 = true;
                }
                while done[si].1 < keys.len() {
                    let parent = keys[done[si].1];
                    for w in sources[si].windows(WRAPPED) {
                        if let Some(k) = unwrap_child(&parent, w) {
                            add(&mut keys, k);
                        }
                    }
                    done[si].1 += 1;
                }
            }
            for (fi, f) in frames.iter().enumerate() {
                let Some(from) = tried[fi] else { continue };
                let r = &wal[f.0..f.1];
                let n = r.len() - WAL_FRAME - TAG;
                let mut aad = r[8..WAL_FRAME].to_vec();
                aad.extend_from_slice(&(f.0 as u64).to_le_bytes());
                let hit = keys[from..].iter().find_map(|k| {
                    open(
                        k,
                        LOG_LABEL,
                        &r[12..WAL_FRAME],
                        &aad,
                        &r[WAL_FRAME + n..],
                        &r[WAL_FRAME..WAL_FRAME + n],
                    )
                });
                match hit {
                    Some(p) => {
                        tried[fi] = None;
                        sources.push(p);
                        done.push((false, 0));
                    }
                    None => tried[fi] = Some(keys.len()),
                }
            }
            if keys.len() == nkeys && sources.len() == nsources {
                break;
            }
        }
        Self {
            keys,
            log_records: tried.iter().filter(|t| t.is_none()).count(),
        }
    }

    /// `true` si alguna clave recuperada abre la página cifrada `page`.
    pub fn reads_page(&self, page: &[u8]) -> bool {
        if page.len() < 72 {
            return false;
        }
        self.keys.iter().any(|k| {
            open(
                k,
                PAGE_LABEL,
                &page[36..60],
                &page[16..60],
                &page[..16],
                &page[64..],
            )
            .is_some()
        })
    }
}

/// Registros del log por su tamaño declarado: `(inicio, fin)`.
fn frames(wal: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(h) = wal.get(at..at + WAL_FRAME) {
        let n = u32::from_le_bytes(h[0..4].try_into().expect("4")) as usize;
        let end = at + WAL_FRAME + n + TAG;
        if n == 0 || end > wal.len() {
            break;
        }
        out.push((at, end));
        at = end;
    }
    out
}
