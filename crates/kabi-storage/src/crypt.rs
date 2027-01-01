//! Cifrado en disco: claves, cifrado autenticado de páginas y del log, y código de
//! autenticación del registro de control.
//!
//! # Claves
//!
//! Cifrado de sobre, como Oracle, SQL Server, MySQL y Db2: las claves de datos (DEK)
//! se guardan en el fichero de control envueltas con la clave maestra
//! ([`MasterKey`]), que vive en un gestor externo y nunca se escribe en el disco del
//! nodo. La envoltura es AES-256 Key Wrap with Padding (NIST SP 800-38F, RFC 5649).
//!
//! # Una clave por escritura
//!
//! Cada página o registro del log se cifra con AES-256-GCM bajo una clave propia,
//! derivada de la DEK con el KDF en modo contador de NIST SP 800-108 (HMAC-SHA256) y
//! 96 bits aleatorios; otros 96 bits aleatorios son el nonce de GCM. Los 192 bits se
//! guardan junto a los datos. Es la construcción de XAES-256-GCM: un nonce de GCM de 96
//! bits aleatorio solo admite unos 2^32 cifrados por clave, y un nonce derivado del LSN
//! se repite cuando una página cambia sin pasar por el log o tras una caída. Así no hay
//! contador que guardar ni límite de escrituras por DEK, y todas las piezas están
//! aprobadas por FIPS.
//!
//! Cada uso lleva su etiqueta de dominio en el KDF (páginas, log, control), así que la
//! misma DEK nunca produce la misma clave para dos fines.
//!
//! # Aleatoriedad
//!
//! En producción, el generador del sistema ([`Entropy::System`]). En la simulación, uno
//! determinista con semilla ([`Entropy::Seeded`]) que puede auditar que ningún nonce se
//! repite ([`Entropy::audited`]). Nunca se usa el generador xoshiro del buffer manager,
//! que no es criptográfico.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::constant_time;
use aws_lc_rs::hmac;
use aws_lc_rs::kdf::{KbkdfCtrHmacAlgorithmId, get_kbkdf_ctr_hmac_algorithm, kbkdf_ctr_hmac};
use aws_lc_rs::key_wrap::{AES_256, KeyEncryptionKey, KeyWrapPadded};
use kabi_env::Rng;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};
use zeroize::Zeroizing;

/// Bytes de una clave AES-256.
pub const KEY_LEN: usize = 32;
/// Bytes aleatorios guardados con cada escritura: 12 para derivar la clave y 12 de nonce.
pub const NONCE_LEN: usize = 24;
/// Bytes de la etiqueta de autenticación de GCM.
pub const TAG_LEN: usize = 16;
/// Bytes del código de autenticación del registro de control (HMAC-SHA256).
pub const MAC_LEN: usize = 32;

/// Identificador de una clave de datos.
pub type KeyId = u32;
/// Sin cifrar.
pub const NO_KEY: KeyId = 0;
/// Clave del sistema: árboles del sistema y del catálogo, código de autenticación del
/// control y envoltura de las claves del log. Es la única envuelta con la clave maestra
/// en la cabecera de claves.
pub const DATA_KEY: KeyId = 1;

/// Etiquetas de dominio del KDF.
pub(crate) const PAGE_LABEL: &[u8] = b"kabidb/page/v1";
pub(crate) const LOG_LABEL: &[u8] = b"kabidb/log/v1";
pub(crate) const VALUE_LABEL: &[u8] = b"kabidb/value/v1";
const CONTROL_LABEL: &[u8] = b"kabidb/control/v1";
const WRAP_LABEL: &[u8] = b"kabidb/wrap/v1";

/// Bytes aleatorios de una escritura.
pub type NonceBytes = [u8; NONCE_LEN];

/// Clave secreta que se borra de memoria al liberarse.
pub type Secret = Zeroizing<[u8; KEY_LEN]>;

/// Problema con las claves al abrir el almacén.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// El gestor de claves no responde: el almacén no se puede abrir todavía.
    Unavailable(String),
    /// El gestor rechaza la clave envuelta: clave maestra incorrecta o revocada.
    Rejected(String),
    /// El almacén está cifrado y no se dio clave maestra.
    Required,
    /// Se dio clave maestra, pero el almacén se creó sin cifrar.
    NotEncrypted,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::Unavailable(m) => write!(f, "gestor de claves no disponible: {m}"),
            KeyError::Rejected(m) => write!(f, "clave maestra rechazada: {m}"),
            KeyError::Required => f.write_str("el almacén está cifrado: falta la clave maestra"),
            KeyError::NotEncrypted => f.write_str("el almacén no está cifrado"),
        }
    }
}

/// Qué dato autenticado no cuadra. Es un incidente de seguridad (manipulación o clave
/// incorrecta), no una página rota por una caída: nunca se repara solo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tamper {
    /// Una página con el CRC bien y la etiqueta mal, de clave desconocida o sin cifrar
    /// en un almacén cifrado.
    Page(crate::PageId),
    /// Un registro del log, por su offset.
    Log(u64),
    /// El registro de control, la lista de páginas libres o el directorio de claves.
    Control,
    /// Un valor sellado aparte (versión anterior de una fila).
    Value,
}

impl fmt::Display for Tamper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Tamper::Page(p) => write!(f, "página {p:?}"),
            Tamper::Log(at) => write!(f, "registro del log en el offset {at}"),
            Tamper::Control => f.write_str("registro de control"),
            Tamper::Value => f.write_str("valor sellado"),
        }
    }
}

/// Clave maestra: envuelve y desenvuelve las claves de datos. Vive en un gestor externo
/// (Vault, un KMS, el llavero del sistema); el motor solo le pide estas dos operaciones.
pub trait MasterKey: fmt::Debug + Send + Sync {
    /// Identificador de la clave en su gestor. Se guarda en claro en el fichero de
    /// control; nunca es el secreto.
    fn id(&self) -> &str;

    /// Envuelve una clave de datos.
    fn wrap(&self, dek: &[u8; KEY_LEN]) -> Result<Vec<u8>, KeyError>;

    /// Desenvuelve una clave de datos. Falla con [`KeyError::Rejected`] si la envoltura
    /// no es de esta clave o se alteró.
    fn unwrap(&self, wrapped: &[u8]) -> Result<Secret, KeyError>;
}

/// Clave maestra en memoria, con AES-256 Key Wrap with Padding. Sirve para las pruebas,
/// la simulación y como base de los gestores locales (llavero del sistema).
pub struct LocalMasterKey {
    id: String,
    key: Secret,
}

impl LocalMasterKey {
    /// Clave maestra `key` con identificador `id`.
    pub fn new(id: impl Into<String>, key: [u8; KEY_LEN]) -> Self {
        Self {
            id: id.into(),
            key: Zeroizing::new(key),
        }
    }

    fn kek(&self) -> Result<KeyEncryptionKey<aws_lc_rs::key_wrap::AesBlockCipher>, KeyError> {
        KeyEncryptionKey::new(&AES_256, self.key.as_ref())
            .map_err(|_| KeyError::Rejected("clave maestra de longitud inválida".into()))
    }
}

impl fmt::Debug for LocalMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Nunca el secreto.
        f.debug_struct("LocalMasterKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl MasterKey for LocalMasterKey {
    fn id(&self) -> &str {
        &self.id
    }

    fn wrap(&self, dek: &[u8; KEY_LEN]) -> Result<Vec<u8>, KeyError> {
        let mut out = vec![0u8; KEY_LEN + 16];
        let n = self
            .kek()?
            .wrap_with_padding(dek, &mut out)
            .map_err(|_| KeyError::Rejected("no se pudo envolver la clave".into()))?
            .len();
        out.truncate(n);
        Ok(out)
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<Secret, KeyError> {
        let mut out = Zeroizing::new(vec![0u8; wrapped.len()]);
        let plain = self
            .kek()?
            .unwrap_with_padding(wrapped, &mut out)
            .map_err(|_| {
                KeyError::Rejected(format!("la clave '{}' no abre la envoltura", self.id))
            })?;
        let key: [u8; KEY_LEN] = plain
            .try_into()
            .map_err(|_| KeyError::Rejected("clave de datos de longitud inválida".into()))?;
        Ok(Zeroizing::new(key))
    }
}

/// Fuente de bytes aleatorios para nonces y claves nuevas.
#[derive(Debug)]
pub enum Entropy {
    /// Generador criptográfico del sistema. El de producción.
    System,
    /// Determinista, para la simulación. Si lleva registro, comprueba que ningún nonce
    /// se repite entre todas las fuentes que lo comparten.
    Seeded(Rng, Option<NonceAudit>),
}

/// Registro de los nonces emitidos, compartido entre las fuentes de una simulación.
pub type NonceAudit = Arc<Mutex<BTreeSet<NonceBytes>>>;

impl Entropy {
    /// Fuente determinista con semilla.
    pub fn seeded(rng: Rng) -> Self {
        Entropy::Seeded(rng, None)
    }

    /// Fuente determinista que anota cada nonce en `audit` y entra en pánico si alguno
    /// se repite.
    pub fn audited(rng: Rng, audit: NonceAudit) -> Self {
        Entropy::Seeded(rng, Some(audit))
    }

    /// Fuente independiente para otro componente.
    pub fn fork(&mut self) -> Self {
        match self {
            Entropy::System => Entropy::System,
            Entropy::Seeded(rng, audit) => Entropy::Seeded(rng.fork(), audit.clone()),
        }
    }

    /// Llena `buf` de bytes aleatorios.
    pub fn fill(&mut self, buf: &mut [u8]) {
        match self {
            Entropy::System => {
                aws_lc_rs::rand::fill(buf).expect("el generador del sistema no falla")
            }
            Entropy::Seeded(rng, _) => {
                for chunk in buf.chunks_mut(8) {
                    let v = rng.next_u64().to_le_bytes();
                    chunk.copy_from_slice(&v[..chunk.len()]);
                }
            }
        }
    }

    /// Bytes aleatorios para una escritura cifrada.
    pub fn nonce(&mut self) -> NonceBytes {
        let mut n = [0u8; NONCE_LEN];
        self.fill(&mut n);
        if let Entropy::Seeded(_, Some(audit)) = self {
            let fresh = audit.lock().expect("registro de nonces").insert(n);
            assert!(fresh, "nonce repetido: {n:02x?}");
        }
        n
    }

    /// Clave de datos nueva.
    pub fn key(&mut self) -> Secret {
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        self.fill(k.as_mut());
        k
    }
}

/// Estado de una clave según el anillo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Known {
    /// Disponible.
    Live,
    /// Existió y se destruyó: lo cifrado con ella es ilegible para siempre.
    Shredded,
    /// Nunca existió en este almacén.
    Unknown,
}

#[derive(Default)]
struct Ring {
    keys: BTreeMap<KeyId, Secret>,
    /// Próximo identificador: los menores que faltan en `keys` se destruyeron.
    next: KeyId,
}

/// Claves de datos desenvueltas de un almacén. Se comparte entre el buffer manager, el
/// log y el almacén; las claves se crean y destruyen con el almacén abierto.
pub struct Keyring {
    ring: RwLock<Ring>,
}

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let r = self.read();
        f.debug_struct("Keyring")
            .field("keys", &r.keys.keys().collect::<Vec<_>>())
            .field("next", &r.next)
            .finish()
    }
}

impl Keyring {
    pub(crate) fn new(keys: BTreeMap<KeyId, Secret>) -> Self {
        let next = keys.keys().next_back().map_or(DATA_KEY + 1, |k| k + 1);
        Self {
            ring: RwLock::new(Ring { keys, next }),
        }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Ring> {
        self.ring.read().expect("anillo de claves")
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Ring> {
        self.ring.write().expect("anillo de claves")
    }

    /// Añade una clave.
    pub(crate) fn insert(&self, id: KeyId, key: Secret) {
        let mut r = self.write();
        r.next = r.next.max(id + 1);
        r.keys.insert(id, key);
    }

    /// Olvida una clave: el secreto se borra de memoria.
    pub(crate) fn remove(&self, id: KeyId) {
        self.write().keys.remove(&id);
    }

    /// Reserva un identificador nuevo.
    pub(crate) fn allocate(&self) -> KeyId {
        let mut r = self.write();
        let id = r.next;
        r.next += 1;
        id
    }

    /// Próximo identificador.
    pub(crate) fn next_id(&self) -> KeyId {
        self.read().next
    }

    /// Fija el próximo identificador (nunca retrocede).
    pub(crate) fn set_next(&self, next: KeyId) {
        let mut r = self.write();
        r.next = r.next.max(next);
    }

    pub(crate) fn state(&self, id: KeyId) -> Known {
        let r = self.read();
        if r.keys.contains_key(&id) {
            Known::Live
        } else if id != NO_KEY && id < r.next {
            Known::Shredded
        } else {
            Known::Unknown
        }
    }

    /// Envuelve `key` con una clave derivada de `parent` (AES-256 KWP, RFC 5649).
    pub(crate) fn wrap(&self, parent: KeyId, key: &Secret) -> Option<Vec<u8>> {
        let kek = self.derive(parent, WRAP_LABEL, &[])?;
        let kek = KeyEncryptionKey::new(&AES_256, kek.as_ref()).expect("AES-256");
        let mut out = vec![0u8; KEY_LEN + 16];
        let n = kek.wrap_with_padding(key.as_ref(), &mut out).ok()?.len();
        out.truncate(n);
        Some(out)
    }

    /// Desenvuelve una clave envuelta con [`Self::wrap`]. `None` si `parent` no existe o
    /// la envoltura no es suya.
    pub(crate) fn unwrap(&self, parent: KeyId, wrapped: &[u8]) -> Option<Secret> {
        let kek = self.derive(parent, WRAP_LABEL, &[])?;
        let kek = KeyEncryptionKey::new(&AES_256, kek.as_ref()).expect("AES-256");
        let mut out = Zeroizing::new(vec![0u8; wrapped.len()]);
        let plain = kek.unwrap_with_padding(wrapped, &mut out).ok()?;
        let key: [u8; KEY_LEN] = plain.try_into().ok()?;
        Some(Zeroizing::new(key))
    }

    /// Deriva la clave de un uso: `etiqueta ‖ sal` como información del KDF.
    fn derive(&self, id: KeyId, label: &[u8], salt: &[u8]) -> Option<Secret> {
        let r = self.read();
        let dek = r.keys.get(&id)?;
        let mut info = Vec::with_capacity(label.len() + 1 + salt.len());
        info.extend_from_slice(label);
        info.push(0);
        info.extend_from_slice(salt);
        let alg = get_kbkdf_ctr_hmac_algorithm(KbkdfCtrHmacAlgorithmId::Sha256)
            .expect("KBKDF con HMAC-SHA256");
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        kbkdf_ctr_hmac(alg, dek.as_ref(), &info, out.as_mut()).expect("KDF");
        Some(out)
    }

    fn aead(&self, id: KeyId, label: &[u8], nonce: &NonceBytes) -> Option<(LessSafeKey, Nonce)> {
        let k = self.derive(id, label, &nonce[..12])?;
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, k.as_ref()).expect("AES-256"));
        let n = Nonce::try_assume_unique_for_key(&nonce[12..]).expect("12 bytes");
        Some((key, n))
    }

    /// Cifra `data` en su sitio con la clave `id`. Devuelve la etiqueta.
    pub(crate) fn seal(
        &self,
        id: KeyId,
        label: &[u8],
        nonce: &NonceBytes,
        aad: &[u8],
        data: &mut [u8],
    ) -> [u8; TAG_LEN] {
        let (key, n) = self
            .aead(id, label, nonce)
            .expect("clave de datos conocida");
        let tag = key
            .seal_in_place_separate_tag(n, Aad::from(aad), data)
            .expect("AES-GCM");
        tag.as_ref().try_into().expect("16 bytes")
    }

    /// Descifra `data` en su sitio. `false` si la clave no existe o la etiqueta no
    /// cuadra; entonces `data` queda indeterminado.
    #[must_use]
    pub(crate) fn open(
        &self,
        id: KeyId,
        label: &[u8],
        nonce: &NonceBytes,
        aad: &[u8],
        tag: &[u8],
        data: &mut [u8],
    ) -> bool {
        let Some((key, n)) = self.aead(id, label, nonce) else {
            return false;
        };
        key.open_in_place_separate_tag(n, Aad::from(aad), tag, data)
            .is_ok()
    }

    /// Código de autenticación de `parts` con una clave derivada de la de datos.
    pub(crate) fn mac(&self, parts: &[&[u8]]) -> [u8; MAC_LEN] {
        let k = self
            .derive(DATA_KEY, CONTROL_LABEL, &[])
            .expect("clave de datos");
        let key = hmac::Key::new(hmac::HMAC_SHA256, k.as_ref());
        let mut ctx = hmac::Context::with_key(&key);
        for p in parts {
            ctx.update(p);
        }
        ctx.sign().as_ref().try_into().expect("32 bytes")
    }

    /// Comprueba en tiempo constante un código de [`Self::mac`].
    pub(crate) fn verify_mac(&self, parts: &[&[u8]], mac: &[u8]) -> bool {
        constant_time::verify_slices_are_equal(&self.mac(parts), mac).is_ok()
    }
}

/// Claves y aleatoriedad de un componente que escribe datos cifrados.
#[derive(Debug)]
pub struct Crypto {
    pub(crate) ring: Arc<Keyring>,
    pub(crate) entropy: Entropy,
}

impl Crypto {
    pub(crate) fn new(ring: Arc<Keyring>, entropy: Entropy) -> Self {
        Self { ring, entropy }
    }

    /// Copia para otro componente, con su propia fuente de aleatoriedad.
    pub(crate) fn fork(&mut self) -> Self {
        Self {
            ring: Arc::clone(&self.ring),
            entropy: self.entropy.fork(),
        }
    }
}

/// Una clave de datos para un fichero que no es del almacén (el log de Raft), envuelta
/// con la clave maestra. Cifra como el resto: una clave por escritura, derivada de
/// esta con bytes aleatorios, y AES-256-GCM.
pub struct Sealer {
    ring: Keyring,
    entropy: Entropy,
}

impl fmt::Debug for Sealer {
    /// La clave no se enseña.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sealer")
    }
}

impl Sealer {
    fn with(key: Secret, entropy: Entropy) -> Self {
        let ring = Keyring::new(BTreeMap::from([(DATA_KEY, key)]));
        Self { ring, entropy }
    }

    /// Clave nueva. Devuelve también su envoltura, que es lo que se guarda.
    pub fn create(
        master: &dyn MasterKey,
        mut entropy: Entropy,
    ) -> Result<(Self, Vec<u8>), KeyError> {
        let key = entropy.key();
        let wrapped = master.wrap(&key)?;
        Ok((Self::with(key, entropy), wrapped))
    }

    /// La clave de una envoltura guardada. Falla con otra clave maestra.
    pub fn open(
        master: &dyn MasterKey,
        wrapped: &[u8],
        entropy: Entropy,
    ) -> Result<Self, KeyError> {
        Ok(Self::with(master.unwrap(wrapped)?, entropy))
    }

    /// Cifra `data` en su sitio. `aad` se autentica sin cifrarse. Devuelve los bytes
    /// aleatorios y la etiqueta, que hay que guardar con los datos.
    pub fn seal(
        &mut self,
        label: &[u8],
        aad: &[u8],
        data: &mut [u8],
    ) -> (NonceBytes, [u8; TAG_LEN]) {
        let nonce = self.entropy.nonce();
        let tag = self.ring.seal(DATA_KEY, label, &nonce, aad, data);
        (nonce, tag)
    }

    /// Descifra `data` en su sitio. `false` si algo no cuadra; entonces `data` queda
    /// indeterminado.
    #[must_use]
    pub fn unseal(
        &self,
        label: &[u8],
        nonce: &NonceBytes,
        aad: &[u8],
        tag: &[u8],
        data: &mut [u8],
    ) -> bool {
        self.ring.open(DATA_KEY, label, nonce, aad, tag, data)
    }
}

/// Cifrado del almacén al abrirlo.
#[derive(Debug)]
pub enum Encryption {
    /// Sin cifrar (`ENCRYPTION = 'N'`). Solo para quien lo pide de forma explícita.
    Off,
    /// Cifrado con la clave maestra `master`.
    On {
        /// Clave maestra.
        master: Arc<dyn MasterKey>,
        /// Aleatoriedad para nonces y claves nuevas.
        entropy: Entropy,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring() -> Keyring {
        let mut keys = BTreeMap::new();
        keys.insert(DATA_KEY, Zeroizing::new([7u8; KEY_LEN]));
        keys.insert(2, Zeroizing::new([9u8; KEY_LEN]));
        Keyring::new(keys)
    }

    #[test]
    fn seal_and_open_round_trip_and_detect_changes() {
        let r = ring();
        let nonce = [3u8; NONCE_LEN];
        let mut data = b"datos de usuario".to_vec();
        let tag = r.seal(DATA_KEY, PAGE_LABEL, &nonce, b"cabecera", &mut data);
        assert_ne!(&data, b"datos de usuario");
        let enc = data.clone();
        assert!(r.open(DATA_KEY, PAGE_LABEL, &nonce, b"cabecera", &tag, &mut data));
        assert_eq!(&data, b"datos de usuario");
        // Cualquier cambio de datos, cabecera, nonce, clave o dominio se detecta.
        let mut d = enc.clone();
        d[0] ^= 1;
        assert!(!r.open(DATA_KEY, PAGE_LABEL, &nonce, b"cabecera", &tag, &mut d));
        assert!(!r.open(
            DATA_KEY,
            PAGE_LABEL,
            &nonce,
            b"Cabecera",
            &tag,
            &mut enc.clone()
        ));
        let mut other = nonce;
        other[0] ^= 1;
        assert!(!r.open(
            DATA_KEY,
            PAGE_LABEL,
            &other,
            b"cabecera",
            &tag,
            &mut enc.clone()
        ));
        other = nonce;
        other[20] ^= 1;
        assert!(!r.open(
            DATA_KEY,
            PAGE_LABEL,
            &other,
            b"cabecera",
            &tag,
            &mut enc.clone()
        ));
        assert!(!r.open(2, PAGE_LABEL, &nonce, b"cabecera", &tag, &mut enc.clone()));
        assert!(!r.open(
            DATA_KEY,
            LOG_LABEL,
            &nonce,
            b"cabecera",
            &tag,
            &mut enc.clone()
        ));
        assert!(!r.open(77, PAGE_LABEL, &nonce, b"cabecera", &tag, &mut enc.clone()));
    }

    #[test]
    fn each_write_uses_its_own_key() {
        // Mismos datos con distinta sal: cifrados distintos aunque el nonce de GCM
        // coincida.
        let r = ring();
        let mut a = vec![0u8; 64];
        let mut b = vec![0u8; 64];
        let mut n1 = [0u8; NONCE_LEN];
        let mut n2 = [0u8; NONCE_LEN];
        n1[0] = 1;
        n2[0] = 2;
        r.seal(DATA_KEY, PAGE_LABEL, &n1, b"", &mut a);
        r.seal(DATA_KEY, PAGE_LABEL, &n2, b"", &mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn master_key_wraps_and_rejects_others() {
        let m = LocalMasterKey::new("pruebas", [1u8; KEY_LEN]);
        let dek = [5u8; KEY_LEN];
        let w = m.wrap(&dek).unwrap();
        assert!(
            !w.windows(KEY_LEN).any(|s| s == dek),
            "la envoltura no deja la clave en claro"
        );
        assert_eq!(*m.unwrap(&w).unwrap(), dek);
        let other = LocalMasterKey::new("otra", [2u8; KEY_LEN]);
        assert!(matches!(other.unwrap(&w), Err(KeyError::Rejected(_))));
        let mut bad = w.clone();
        bad[3] ^= 1;
        assert!(matches!(m.unwrap(&bad), Err(KeyError::Rejected(_))));
        assert!(
            !format!("{m:?}").contains("[1, 1"),
            "Debug no muestra el secreto"
        );
    }

    #[test]
    fn child_keys_wrap_under_their_parent_and_shred() {
        let r = ring();
        let child = Zeroizing::new([6u8; KEY_LEN]);
        let w = r.wrap(DATA_KEY, &child).unwrap();
        assert!(!w.windows(KEY_LEN).any(|s| s == *child));
        assert_eq!(*r.unwrap(DATA_KEY, &w).unwrap(), *child);
        assert!(r.unwrap(2, &w).is_none(), "otra madre no la abre");
        let id = r.allocate();
        r.insert(id, child);
        assert_eq!(r.state(id), Known::Live);
        r.remove(id);
        assert_eq!(r.state(id), Known::Shredded);
        assert_eq!(r.state(id + 10), Known::Unknown);
        assert_eq!(r.state(NO_KEY), Known::Unknown);
    }

    #[test]
    fn a_sealer_round_trips_and_detects_changes() {
        let master = LocalMasterKey::new("m", [7; KEY_LEN]);
        let other = LocalMasterKey::new("o", [8; KEY_LEN]);
        let (mut sealer, wrapped) = Sealer::create(&master, Entropy::seeded(Rng::new(1))).unwrap();
        let plain = b"una entrada del log".to_vec();
        let mut data = plain.clone();
        let (nonce, tag) = sealer.seal(b"etiqueta", b"aad", &mut data);
        assert_ne!(data, plain);
        // Dos escrituras de lo mismo no se parecen.
        let mut again = plain.clone();
        let (nonce2, _) = sealer.seal(b"etiqueta", b"aad", &mut again);
        assert_ne!(nonce, nonce2);
        assert_ne!(again, data);

        let reopened = Sealer::open(&master, &wrapped, Entropy::seeded(Rng::new(2))).unwrap();
        let mut back = data.clone();
        assert!(reopened.unseal(b"etiqueta", &nonce, b"aad", &tag, &mut back));
        assert_eq!(back, plain);

        // Otra etiqueta, otros datos autenticados, un bit cambiado u otra etiqueta de
        // GCM: nada de eso se abre.
        let tries: [(&[u8], &[u8], usize); 3] = [
            (b"otra", b"aad", 0),
            (b"etiqueta", b"aad2", 0),
            (b"etiqueta", b"aad", 1),
        ];
        for (label, aad, flip) in tries {
            let mut bad = data.clone();
            bad[0] ^= flip as u8;
            assert!(!reopened.unseal(label, &nonce, aad, &tag, &mut bad));
        }
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert!(!reopened.unseal(b"etiqueta", &nonce, b"aad", &bad_tag, &mut data.clone()));

        // Con otra clave maestra no hay clave.
        assert!(Sealer::open(&other, &wrapped, Entropy::seeded(Rng::new(3))).is_err());
        assert_eq!(format!("{sealer:?}"), "Sealer");
    }

    #[test]
    fn mac_detects_changes() {
        let r = ring();
        let mac = r.mac(&[b"abc", b"def"]);
        assert!(r.verify_mac(&[b"abc", b"def"], &mac));
        assert!(!r.verify_mac(&[b"abc", b"deF"], &mac));
    }

    #[test]
    #[should_panic(expected = "nonce repetido")]
    fn audit_catches_a_reused_seed() {
        let audit = NonceAudit::default();
        let mut a = Entropy::audited(Rng::new(5), Arc::clone(&audit));
        let mut b = Entropy::audited(Rng::new(5), audit);
        a.nonce();
        b.nonce();
    }
}
