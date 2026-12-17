//! Cuentas, roles y permisos. Ver "Diseño del hito 7b".
//!
//! Viven en el catálogo, dentro de la transacción: `U` + usuario + 0 + host es la
//! cuenta, y `G` + usuario + 0 + host + 0 + nivel, los permisos que tiene en ese nivel.
//! Un rol es una cuenta que no puede entrar. La contraseña nunca se guarda: solo su
//! derivación, que calcula quien llama.
//!
//! Los fallos de acceso (`L` + usuario + 0 + host) se apuntan en una transacción
//! propia que se confirma ya, como el contador `AUTO_INCREMENT`: un intento fallido no
//! se deshace.

use super::{CATALOG_ROOT, Database, DbError, Result, corrupt};
use kabi_env::Disk;
use kabi_txn::TxnId;

const ACCOUNT: u8 = b'U';
const GRANT: u8 = b'G';
const LOGIN: u8 = b'L';
const VERSION: u8 = 1;

/// Permisos, un bit cada uno.
pub mod privs {
    pub const SELECT: u16 = 1;
    pub const INSERT: u16 = 1 << 1;
    pub const UPDATE: u16 = 1 << 2;
    pub const DELETE: u16 = 1 << 3;
    pub const CREATE: u16 = 1 << 4;
    pub const DROP: u16 = 1 << 5;
    pub const ALTER: u16 = 1 << 6;
    pub const INDEX: u16 = 1 << 7;
    pub const REFERENCES: u16 = 1 << 8;
    /// Crear, cambiar y borrar cuentas y roles.
    pub const CREATE_USER: u16 = 1 << 9;
    /// Conceder a otros los permisos que se tienen en ese nivel.
    pub const GRANT_OPTION: u16 = 1 << 10;
    /// Todos menos `GRANT OPTION`, como el `ALL` de MySQL.
    pub const ALL: u16 = GRANT_OPTION - 1;
}

/// Longitud máxima del nombre de usuario (la de MySQL).
pub const MAX_USER: usize = 32;
/// Longitud máxima del host.
pub const MAX_HOST: usize = 255;

/// Derivación de una contraseña.
#[derive(Clone, PartialEq, Eq)]
pub struct Password {
    /// Sal aleatoria.
    pub salt: Vec<u8>,
    /// Vueltas de la derivación.
    pub iterations: u32,
    /// Resultado.
    pub hash: Vec<u8>,
}

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Password(***)")
    }
}

/// Nombre de una cuenta: usuario y host.
pub type Who = (String, String);

/// Cuenta o rol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Usuario.
    pub user: String,
    /// Host desde el que entra; admite `%` y `_`.
    pub host: String,
    /// Derivación de su contraseña; `None` si no tiene.
    pub password: Option<Password>,
    /// Es un rol: no puede entrar.
    pub role: bool,
    /// Bloqueada a mano (`ACCOUNT LOCK`).
    pub locked: bool,
    /// Tiene que cambiar la contraseña antes de hacer nada más.
    pub expired: bool,
    /// Fallos seguidos que la bloquean; 0 es sin límite.
    pub max_failures: u8,
    /// Minutos que dura ese bloqueo; `u32::MAX` es hasta que se desbloquee a mano.
    pub lock_minutes: u32,
    /// Roles que se le han concedido.
    pub roles: Vec<Who>,
    /// Roles que se activan al entrar.
    pub default_roles: Vec<Who>,
}

/// Nivel de un permiso.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// `*.*`.
    Global,
    /// `esquema.*`.
    Schema(String),
    /// `esquema.tabla`.
    Table(String, String),
}

/// Fallos de acceso de una cuenta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LoginState {
    /// Fallos seguidos.
    pub failures: u8,
    /// Bloqueada hasta este instante (milisegundos desde 1970); 0 si no lo está.
    pub locked_until: u64,
}

fn check_who(user: &str, host: &str) -> Result<()> {
    let bad = |s: &str, max: usize| s.chars().count() > max || s.contains('\0');
    if bad(user, MAX_USER) {
        return Err(DbError::InvalidName(user.to_string()));
    }
    if host.is_empty() || bad(host, MAX_HOST) {
        return Err(DbError::InvalidName(host.to_string()));
    }
    Ok(())
}

fn who_key(prefix: u8, user: &str, host: &str) -> Vec<u8> {
    let mut k = vec![prefix];
    k.extend_from_slice(user.as_bytes());
    k.push(0);
    // El host no distingue mayúsculas.
    k.extend_from_slice(host.to_lowercase().as_bytes());
    k
}

fn grant_key(user: &str, host: &str, level: &Level) -> Vec<u8> {
    let mut k = who_key(GRANT, user, host);
    k.push(0);
    match level {
        Level::Global => k.push(0),
        Level::Schema(s) => {
            k.push(1);
            k.extend_from_slice(s.as_bytes());
        }
        Level::Table(s, t) => {
            k.push(2);
            k.extend_from_slice(s.as_bytes());
            k.push(0);
            k.extend_from_slice(t.as_bytes());
        }
    }
    k
}

fn text(b: &[u8]) -> Result<String> {
    String::from_utf8(b.to_vec()).map_err(|_| corrupt("cuenta"))
}

fn level_of(b: &[u8]) -> Result<Level> {
    match b.split_first() {
        Some((0, [])) => Ok(Level::Global),
        Some((1, s)) => Ok(Level::Schema(text(s)?)),
        Some((2, rest)) => {
            let at = rest
                .iter()
                .position(|x| *x == 0)
                .ok_or_else(|| corrupt("permiso"))?;
            Ok(Level::Table(text(&rest[..at])?, text(&rest[at + 1..])?))
        }
        _ => Err(corrupt("permiso")),
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    out.extend_from_slice(b);
}

fn put_whos(out: &mut Vec<u8>, list: &[Who]) {
    out.extend_from_slice(&(list.len() as u16).to_be_bytes());
    for (user, host) in list {
        put_bytes(out, user.as_bytes());
        put_bytes(out, host.as_bytes());
    }
}

fn encode(a: &Account) -> Vec<u8> {
    let flags = u8::from(a.role)
        | u8::from(a.locked) << 1
        | u8::from(a.expired) << 2
        | u8::from(a.password.is_some()) << 3;
    let mut out = vec![VERSION, flags, a.max_failures];
    out.extend_from_slice(&a.lock_minutes.to_be_bytes());
    if let Some(p) = &a.password {
        put_bytes(&mut out, &p.salt);
        out.extend_from_slice(&p.iterations.to_be_bytes());
        put_bytes(&mut out, &p.hash);
    }
    put_whos(&mut out, &a.roles);
    put_whos(&mut out, &a.default_roles);
    out
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(corrupt("cuenta"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2")))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")))
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }

    fn whos(&mut self) -> Result<Vec<Who>> {
        let n = self.u16()?;
        let mut out = Vec::new();
        for _ in 0..n {
            let user = text(self.bytes()?)?;
            out.push((user, text(self.bytes()?)?));
        }
        Ok(out)
    }
}

fn decode(user: String, host: String, bytes: &[u8]) -> Result<Account> {
    let mut r = Reader(bytes);
    if r.u8()? != VERSION {
        return Err(corrupt("cuenta"));
    }
    let flags = r.u8()?;
    let max_failures = r.u8()?;
    let lock_minutes = r.u32()?;
    let password = if flags & 8 != 0 {
        let salt = r.bytes()?.to_vec();
        let iterations = r.u32()?;
        let hash = r.bytes()?.to_vec();
        Some(Password {
            salt,
            iterations,
            hash,
        })
    } else {
        None
    };
    let roles = r.whos()?;
    let default_roles = r.whos()?;
    if !r.0.is_empty() || flags > 15 {
        return Err(corrupt("cuenta"));
    }
    Ok(Account {
        user,
        host,
        password,
        role: flags & 1 != 0,
        locked: flags & 2 != 0,
        expired: flags & 4 != 0,
        max_failures,
        lock_minutes,
        roles,
        default_roles,
    })
}

/// Usuario y host de una clave `prefijo + usuario + 0 + host`.
fn who_of(k: &[u8]) -> Result<Who> {
    let at = k
        .iter()
        .position(|x| *x == 0)
        .ok_or_else(|| corrupt("cuenta"))?;
    Ok((text(&k[..at])?, text(&k[at + 1..])?))
}

fn name(user: &str, host: &str) -> String {
    format!("'{user}'@'{host}'")
}

impl<D: Disk> Database<D> {
    /// La cuenta con ese usuario y ese host exactos.
    pub fn account(&mut self, txn: TxnId, user: &str, host: &str) -> Result<Option<Account>> {
        let k = who_key(ACCOUNT, user, host);
        match self.tm.get_latest(txn, CATALOG_ROOT, &k)? {
            None => Ok(None),
            Some(v) => {
                let (user, host) = who_of(&k[1..])?;
                Ok(Some(decode(user, host, &v)?))
            }
        }
    }

    /// Todas las cuentas y roles, por usuario y host.
    pub fn accounts(&mut self, txn: TxnId) -> Result<Vec<Account>> {
        let rows = self.tm.scan_latest(
            txn,
            CATALOG_ROOT,
            &[ACCOUNT],
            Some(&[ACCOUNT + 1]),
            usize::MAX,
        )?;
        rows.iter()
            .map(|(k, v)| {
                let (user, host) = who_of(&k[1..])?;
                decode(user, host, v)
            })
            .collect()
    }

    /// Crea una cuenta o un rol (`ER_CANNOT_USER`, 1396, si ya existe).
    pub fn create_account(&mut self, txn: TxnId, a: &Account) -> Result<()> {
        check_who(&a.user, &a.host)?;
        let k = who_key(ACCOUNT, &a.user, &a.host);
        if self.tm.get_for_update(txn, CATALOG_ROOT, &k)?.is_some() {
            return Err(DbError::AccountExists(name(&a.user, &a.host)));
        }
        self.tm.put(txn, CATALOG_ROOT, &k, &encode(a))?;
        Ok(())
    }

    /// Guarda los cambios de una cuenta que existe.
    pub fn alter_account(&mut self, txn: TxnId, a: &Account) -> Result<()> {
        let k = who_key(ACCOUNT, &a.user, &a.host);
        if self.tm.get_for_update(txn, CATALOG_ROOT, &k)?.is_none() {
            return Err(DbError::NoSuchAccount(name(&a.user, &a.host)));
        }
        self.tm.put(txn, CATALOG_ROOT, &k, &encode(a))?;
        Ok(())
    }

    /// Borra una cuenta o un rol con sus permisos, y lo quita de los roles de las demás.
    pub fn drop_account(&mut self, txn: TxnId, user: &str, host: &str) -> Result<()> {
        let k = who_key(ACCOUNT, user, host);
        if self.tm.get_for_update(txn, CATALOG_ROOT, &k)?.is_none() {
            return Err(DbError::NoSuchAccount(name(user, host)));
        }
        self.tm.delete(txn, CATALOG_ROOT, &k)?;
        let mut from = who_key(GRANT, user, host);
        from.push(0);
        let mut to = from.clone();
        *to.last_mut().expect("clave") = 1;
        for (gk, _) in self
            .tm
            .scan_latest(txn, CATALOG_ROOT, &from, Some(&to), usize::MAX)?
        {
            self.tm.delete(txn, CATALOG_ROOT, &gk)?;
        }
        let me = |w: &Who| w.0 == user && w.1.eq_ignore_ascii_case(host);
        for mut other in self.accounts(txn)? {
            if other.roles.iter().any(me) || other.default_roles.iter().any(me) {
                other.roles.retain(|w| !me(w));
                other.default_roles.retain(|w| !me(w));
                self.alter_account(txn, &other)?;
            }
        }
        Ok(())
    }

    /// Permisos de una cuenta, por nivel.
    pub fn grants(&mut self, txn: TxnId, user: &str, host: &str) -> Result<Vec<(Level, u16)>> {
        let mut from = who_key(GRANT, user, host);
        from.push(0);
        let mut to = from.clone();
        *to.last_mut().expect("clave") = 1;
        let rows = self
            .tm
            .scan_latest(txn, CATALOG_ROOT, &from, Some(&to), usize::MAX)?;
        rows.iter()
            .map(|(k, v)| {
                let bits: [u8; 2] = v.as_slice().try_into().map_err(|_| corrupt("permiso"))?;
                Ok((level_of(&k[from.len()..])?, u16::from_be_bytes(bits)))
            })
            .collect()
    }

    /// Añade permisos a los que la cuenta tiene en ese nivel.
    pub fn grant(
        &mut self,
        txn: TxnId,
        user: &str,
        host: &str,
        level: &Level,
        bits: u16,
    ) -> Result<()> {
        if self
            .tm
            .get_for_update(txn, CATALOG_ROOT, &who_key(ACCOUNT, user, host))?
            .is_none()
        {
            return Err(DbError::NoSuchAccount(name(user, host)));
        }
        let k = grant_key(user, host, level);
        let old = match self.tm.get_for_update(txn, CATALOG_ROOT, &k)? {
            None => 0,
            Some(v) => u16::from_be_bytes(v.as_slice().try_into().map_err(|_| corrupt("permiso"))?),
        };
        self.tm
            .put(txn, CATALOG_ROOT, &k, &(old | bits).to_be_bytes())?;
        Ok(())
    }

    /// Quita permisos de ese nivel (`ER_NONEXISTING_GRANT`, 1141, si no tiene ninguno
    /// en él).
    pub fn revoke(
        &mut self,
        txn: TxnId,
        user: &str,
        host: &str,
        level: &Level,
        bits: u16,
    ) -> Result<()> {
        let k = grant_key(user, host, level);
        let Some(v) = self.tm.get_for_update(txn, CATALOG_ROOT, &k)? else {
            return Err(DbError::NoSuchGrant(name(user, host)));
        };
        let old = u16::from_be_bytes(v.as_slice().try_into().map_err(|_| corrupt("permiso"))?);
        match old & !bits {
            0 => {
                self.tm.delete(txn, CATALOG_ROOT, &k)?;
            }
            left => {
                self.tm.put(txn, CATALOG_ROOT, &k, &left.to_be_bytes())?;
            }
        }
        Ok(())
    }

    /// Fallos de acceso de una cuenta.
    pub fn login_state(&mut self, user: &str, host: &str) -> Result<LoginState> {
        let t = self.tm.begin()?;
        let rec = self.tm.get(t, CATALOG_ROOT, &who_key(LOGIN, user, host));
        self.tm.rollback(t)?;
        match rec? {
            None => Ok(LoginState::default()),
            Some(v) if v.len() == 9 => Ok(LoginState {
                failures: v[0],
                locked_until: u64::from_be_bytes(v[1..].try_into().expect("8")),
            }),
            Some(_) => Err(corrupt("fallos de acceso")),
        }
    }

    /// Guarda los fallos de acceso de una cuenta, en una transacción propia que se
    /// confirma ya. Sin fallos ni bloqueo, borra el registro.
    pub fn set_login_state(&mut self, user: &str, host: &str, s: LoginState) -> Result<()> {
        let k = who_key(LOGIN, user, host);
        let t = self.tm.begin()?;
        let r = if s == LoginState::default() {
            match self.tm.get_for_update(t, CATALOG_ROOT, &k) {
                Ok(Some(_)) => self.tm.delete(t, CATALOG_ROOT, &k).map(|_| ()),
                Ok(None) => Ok(()),
                Err(e) => Err(e),
            }
        } else {
            let mut v = vec![s.failures];
            v.extend_from_slice(&s.locked_until.to_be_bytes());
            self.tm.put(t, CATALOG_ROOT, &k, &v).map(|_| ())
        };
        match r {
            Ok(()) => {
                self.tm.commit(t)?;
                Ok(())
            }
            Err(e) => {
                if self.tm.read_ts(t).is_some() {
                    self.tm.rollback(t)?;
                }
                Err(e.into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip() {
        let who = |u: &str, h: &str| (u.to_string(), h.to_string());
        let full = Account {
            user: "ana".into(),
            host: "%".into(),
            password: Some(Password {
                salt: vec![1; 16],
                iterations: 210_000,
                hash: vec![2; 64],
            }),
            role: false,
            locked: true,
            expired: true,
            max_failures: 5,
            lock_minutes: u32::MAX,
            roles: vec![who("lector", "%"), who("admin", "localhost")],
            default_roles: vec![who("lector", "%")],
        };
        let bytes = encode(&full);
        assert_eq!(decode("ana".into(), "%".into(), &bytes).unwrap(), full);
        let role = Account {
            password: None,
            role: true,
            locked: false,
            expired: false,
            roles: Vec::new(),
            default_roles: Vec::new(),
            ..full.clone()
        };
        let small = encode(&role);
        assert_eq!(decode("ana".into(), "%".into(), &small).unwrap(), role);
        // Recortado, con bytes de más, de otra versión o con marcas que no existen.
        assert!(decode("a".into(), "%".into(), &bytes[..bytes.len() - 1]).is_err());
        let mut long = bytes.clone();
        long.push(0);
        assert!(decode("a".into(), "%".into(), &long).is_err());
        let mut version = bytes.clone();
        version[0] = 2;
        assert!(decode("a".into(), "%".into(), &version).is_err());
        let mut flags = small.clone();
        flags[1] = 16;
        assert!(decode("a".into(), "%".into(), &flags).is_err());
        // La contraseña no sale al depurar.
        assert!(!format!("{full:?}").contains("210000"));
        // Niveles.
        for level in [
            Level::Global,
            Level::Schema("app".into()),
            Level::Table("app".into(), "t".into()),
        ] {
            let k = grant_key("ana", "%", &level);
            let prefix = who_key(GRANT, "ana", "%").len() + 1;
            assert_eq!(level_of(&k[prefix..]).unwrap(), level);
        }
        assert!(level_of(&[]).is_err());
        assert!(level_of(&[0, 1]).is_err());
        assert!(level_of(&[2, b'a']).is_err());
        assert!(level_of(&[3]).is_err());
        // El host no distingue mayúsculas; el usuario, sí.
        assert_eq!(who_key(ACCOUNT, "a", "Host"), who_key(ACCOUNT, "a", "host"));
        assert_ne!(who_key(ACCOUNT, "A", "host"), who_key(ACCOUNT, "a", "host"));
        assert!(check_who("", "localhost").is_ok());
        assert!(check_who("a", "").is_err());
        assert!(check_who(&"u".repeat(33), "h").is_err());
        assert!(check_who("a\0b", "h").is_err());
    }
}
