//! Cuentas, contraseñas y permisos. Ver "Diseño del hito 7b".
//!
//! **Permisos.** Cada tabla que una sentencia toca se abre con
//! [`super::bind::table_of`], que pide un permiso concreto: no hay otro camino para
//! llegar a una tabla. Los permisos de la sesión son los de su cuenta más los de sus
//! roles activos, y se leen del catálogo una vez por sentencia.
//!
//! **Contraseñas.** Solo se guarda su derivación con PBKDF2-HMAC-SHA-512 y sal
//! aleatoria. La comparación es en tiempo constante, y un usuario que no existe cuesta
//! lo mismo que uno que sí.

use super::{Cx, Outcome, ResultColumn, Run, Session, fail, show};
use crate::ast::{
    AccountName, GrantLevel, Privilege, RoleSet, Secret, Statement, UserOptions, UserSpec,
};
use aws_lc_rs::{constant_time, digest, pbkdf2};
use kabi_catalog::{Account, Database, DbError, Level, LoginState, Password, Who, privs};
use kabi_env::Disk;
use kabi_expr::{Coercibility, Ty};
use kabi_storage::Entropy;
use kabi_txn::TxnId;
use kabi_types::{Collation, Value};
use std::collections::HashMap;
use std::num::NonZeroU32;

/// Vueltas de la derivación de una contraseña nueva (OWASP, PBKDF2-HMAC-SHA-512).
pub const KDF_ITERATIONS: u32 = 210_000;
/// Caracteres mínimos de una contraseña.
pub const MIN_PASSWORD: usize = 12;
/// Fallos seguidos que bloquean una cuenta nueva.
pub const DEFAULT_MAX_FAILURES: u8 = 5;
/// Minutos que dura ese bloqueo.
pub const DEFAULT_LOCK_MINUTES: u32 = 15;
const SALT: usize = 16;
const HASH: usize = 64;

/// Con qué se derivan las contraseñas nuevas.
#[derive(Debug)]
pub(crate) struct Kdf {
    pub entropy: Entropy,
    pub iterations: u32,
}

fn derive(password: &str, salt: &[u8], iterations: u32) -> Vec<u8> {
    let mut out = vec![0u8; HASH];
    let n = NonZeroU32::new(iterations.max(1)).expect("al menos una vuelta");
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA512,
        n,
        salt,
        password.as_bytes(),
        &mut out,
    );
    out
}

impl Kdf {
    /// Derivación de una contraseña nueva (`ER_NOT_VALID_PASSWORD`, 1819, si es corta).
    fn hash(&mut self, password: &Secret) -> Run<Password> {
        if password.0.chars().count() < MIN_PASSWORD {
            return Err(fail(
                1819,
                format!("la contraseña necesita al menos {MIN_PASSWORD} caracteres"),
            ));
        }
        let mut salt = vec![0u8; SALT];
        self.entropy.fill(&mut salt);
        let hash = derive(&password.0, &salt, self.iterations);
        Ok(Password {
            salt,
            iterations: self.iterations,
            hash,
        })
    }
}

/// `true` si `attempt` es la contraseña. En tiempo constante.
fn verify(p: &Password, attempt: &str) -> bool {
    let Some(n) = NonZeroU32::new(p.iterations) else {
        return false;
    };
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA512,
        n,
        &p.salt,
        attempt.as_bytes(),
        &p.hash,
    )
    .is_ok()
}

/// La cuenta con la que entra `user` desde `host`: la de host más concreto de las que
/// casan (sin comodines antes que con ellos; después, la de más caracteres fijos).
fn find<D: Disk>(db: &mut Database<D>, txn: TxnId, user: &str, host: &str) -> Run<Option<Account>> {
    let rank = |pattern: &str| {
        let wild = pattern.chars().filter(|c| matches!(c, '%' | '_')).count();
        (wild == 0, pattern.chars().count() - wild)
    };
    Ok(db
        .accounts(txn)?
        .into_iter()
        .filter(|a| a.user == user && !a.role && show::like(&a.host, host))
        .max_by_key(|a| rank(&a.host)))
}

/// `ER_ACCESS_DENIED_ERROR`: el mismo para un usuario que no existe y para una
/// contraseña equivocada.
fn denied(user: &str, host: &str) -> super::Failure {
    fail(1045, format!("acceso denegado a '{user}'@'{host}'"))
}

/// Lo que la autenticación rápida recuerda de una cuenta que ya entró con su
/// contraseña. Solo vive en memoria.
pub(crate) struct Cached {
    /// La derivación guardada de la contraseña con la que se creó la entrada: si la
    /// cuenta ya tiene otra, la entrada no vale.
    stored: Vec<u8>,
    /// `SHA256(SHA256(contraseña))`.
    digest: [u8; 32],
}

impl std::fmt::Debug for Cached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cached(***)")
    }
}

/// Entradas de la autenticación rápida, por cuenta.
pub(crate) type Fast = HashMap<Who, Cached>;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut cx = digest::Context::new(&digest::SHA256);
    for p in parts {
        cx.update(p);
    }
    cx.finish().as_ref().try_into().expect("32 bytes")
}

/// Deja `root@localhost` en condiciones de entrar y de administrar, con esa contraseña:
/// la crea si no existe, le quita el bloqueo, la caducidad y los fallos de acceso
/// apuntados, y le devuelve todos los permisos globales. Lo demás de la cuenta (sus
/// roles, su política de bloqueo) y las demás cuentas no se tocan.
///
/// No mira permisos: es para quien ya tiene el nodo en sus manos, con el servidor
/// parado (`kabid reset-root`).
pub(crate) fn restore_root<D: Disk>(
    db: &mut Database<D>,
    kdf: &mut Kdf,
    password: &str,
) -> Run<()> {
    const WHO: (&str, &str) = ("root", "localhost");
    let password = kdf.hash(&Secret(password.to_string()))?;
    let txn = db.begin()?;
    let done = (|| -> Run<()> {
        match db.account(txn, WHO.0, WHO.1)? {
            Some(mut a) => {
                a.password = Some(password);
                a.role = false;
                a.locked = false;
                a.expired = false;
                db.alter_account(txn, &a)?;
            }
            None => db.create_account(
                txn,
                &Account {
                    user: WHO.0.to_string(),
                    host: WHO.1.to_string(),
                    password: Some(password),
                    role: false,
                    locked: false,
                    expired: false,
                    max_failures: 0,
                    lock_minutes: 0,
                    roles: Vec::new(),
                    default_roles: Vec::new(),
                },
            )?,
        }
        let all = privs::ALL | privs::GRANT_OPTION;
        db.grant(txn, WHO.0, WHO.1, &Level::Global, all)?;
        Ok(())
    })();
    match done {
        Ok(()) => {
            db.commit(txn)?;
            db.set_login_state(WHO.0, WHO.1, LoginState::default())?;
            Ok(())
        }
        Err(e) => {
            let _ = db.rollback(txn);
            Err(e)
        }
    }
}

/// Comprueba que la cuenta puede intentar entrar y devuelve sus fallos anteriores (a
/// cero si un bloqueo ya pasó).
fn may_try<D: Disk>(
    db: &mut Database<D>,
    a: &Account,
    now_ms: u64,
    user: &str,
    host: &str,
) -> Run<LoginState> {
    let state = db.login_state(&a.user, &a.host)?;
    if a.locked {
        // `ER_ACCOUNT_HAS_BEEN_LOCKED`.
        return Err(fail(
            3118,
            format!("la cuenta '{user}'@'{host}' está bloqueada"),
        ));
    }
    if state.locked_until > now_ms {
        // `ER_USER_ACCESS_DENIED_FOR_USER_ACCOUNT_BLOCKED_BY_PASSWORD_LOCK`.
        return Err(fail(
            3955,
            format!("la cuenta '{user}'@'{host}' está bloqueada por fallos de acceso"),
        ));
    }
    if state.locked_until != 0 {
        // El bloqueo pasó: empieza de cero.
        return Ok(LoginState::default());
    }
    Ok(state)
}

/// Apunta un fallo de acceso, y bloquea la cuenta si pasa de su máximo.
fn failed<D: Disk>(
    db: &mut Database<D>,
    a: &Account,
    mut state: LoginState,
    now_ms: u64,
) -> Run<()> {
    state.failures = state.failures.saturating_add(1);
    if a.max_failures > 0 && state.failures >= a.max_failures {
        state.locked_until = match a.lock_minutes {
            u32::MAX => u64::MAX,
            m => now_ms.saturating_add(u64::from(m) * 60_000),
        };
    }
    db.set_login_state(&a.user, &a.host, state)?;
    Ok(())
}

/// Abre la sesión de una cuenta que acaba de autenticarse.
fn enter<D: Disk>(
    db: &mut Database<D>,
    mut s: Session,
    a: Account,
    user: &str,
    host: &str,
) -> Run<Session> {
    db.set_login_state(&a.user, &a.host, LoginState::default())?;
    s.user = format!("{user}@{host}");
    s.roles.clone_from(&a.default_roles);
    s.must_change = a.expired;
    s.account = (a.user, a.host);
    Ok(s)
}

fn lookup<D: Disk>(db: &mut Database<D>, user: &str, host: &str) -> Run<Option<Account>> {
    let txn = db.begin()?;
    let found = find(db, txn, user, host);
    db.rollback(txn)?;
    found
}

/// Comprueba la contraseña de `user`, que entra desde `host`, y abre su sesión.
/// Cuenta los fallos y bloquea la cuenta cuando pasan de su máximo.
#[allow(clippy::too_many_arguments)]
pub(crate) fn authenticate<D: Disk>(
    db: &mut Database<D>,
    kdf: &Kdf,
    fast: &mut Fast,
    now_ms: u64,
    s: Session,
    host: &str,
    user: &str,
    password: &str,
) -> Run<Session> {
    let Some(a) = lookup(db, user, host)? else {
        // Lo mismo que cuesta comprobar una contraseña: no se distingue por el tiempo.
        derive(password, &[0; SALT], kdf.iterations);
        return Err(denied(user, host));
    };
    let state = may_try(db, &a, now_ms, user, host)?;
    let ok = match &a.password {
        Some(p) => verify(p, password),
        None => {
            derive(password, &[0; SALT], kdf.iterations);
            password.is_empty()
        }
    };
    if !ok {
        failed(db, &a, state, now_ms)?;
        return Err(denied(user, host));
    }
    if let Some(p) = &a.password {
        // La próxima vez, esta cuenta puede entrar sin que la contraseña viaje.
        let cached = Cached {
            stored: p.hash.clone(),
            digest: sha256(&[&sha256(&[password.as_bytes()])]),
        };
        fast.insert((a.user.clone(), a.host.clone()), cached);
    }
    enter(db, s, a, user, host)
}

/// Autenticación rápida de `caching_sha2_password`: el cliente respondió al reto
/// `nonce` con `scramble` = `SHA256(contraseña) XOR SHA256(SHA256(SHA256(contraseña))
/// || nonce)`. Con `SHA256(SHA256(contraseña))` en memoria se comprueba sin que la
/// contraseña viaje.
///
/// `Ok(None)` es que hace falta la autenticación completa: la cuenta no existe, no ha
/// entrado aún con su contraseña, la cambió después, o la respuesta no casa. Esto
/// último cuenta como un fallo de acceso.
#[allow(clippy::too_many_arguments)]
pub(crate) fn fast_authenticate<D: Disk>(
    db: &mut Database<D>,
    fast: &mut Fast,
    now_ms: u64,
    s: Session,
    host: &str,
    user: &str,
    nonce: &[u8],
    scramble: &[u8],
) -> Run<Option<Session>> {
    let Some(a) = lookup(db, user, host)? else {
        return Ok(None);
    };
    let who = (a.user.clone(), a.host.clone());
    let Some(cached) = fast.get(&who) else {
        return Ok(None);
    };
    if a.password.as_ref().map(|p| &p.hash) != Some(&cached.stored) {
        // La cuenta ya tiene otra contraseña.
        fast.remove(&who);
        return Ok(None);
    }
    let state = may_try(db, &a, now_ms, user, host)?;
    let mask = sha256(&[&cached.digest, nonce]);
    let ok = scramble.len() == mask.len() && {
        let once: Vec<u8> = scramble.iter().zip(mask).map(|(x, m)| x ^ m).collect();
        constant_time::verify_slices_are_equal(&sha256(&[&once]), &cached.digest).is_ok()
    };
    if !ok {
        failed(db, &a, state, now_ms)?;
        return Ok(None);
    }
    Ok(Some(enter(db, s, a, user, host)?))
}

/// Permisos de la sesión, por nivel: los de su cuenta y los de sus roles activos que
/// aún tiene concedidos.
fn load<D: Disk>(db: &mut Database<D>, s: &Session, txn: TxnId) -> Run<Vec<(Level, u16)>> {
    let (user, host) = &s.account;
    let Some(a) = db.account(txn, user, host)? else {
        // La cuenta se borró con la sesión abierta: ya no puede nada.
        return Ok(Vec::new());
    };
    let mut all = db.grants(txn, user, host)?;
    for role in s.roles.iter().filter(|r| a.roles.contains(r)) {
        all.extend(db.grants(txn, &role.0, &role.1)?);
    }
    Ok(all)
}

/// `true` si `by` puede cortar con `KILL` a `target`: a las conexiones de su misma
/// cuenta, siempre; a las de otra, con `CREATE USER` global (quien puede bloquear o
/// borrar una cuenta ya puede echarla). Los permisos se leen en una transacción nueva,
/// que ve lo último confirmado: la sentencia que se va a cortar puede llevar horas con
/// su instantánea. Si no se pueden leer, no puede.
pub(crate) fn may_kill<D: Disk>(db: &mut Database<D>, by: &Session, target: &Session) -> bool {
    if by.must_change {
        return false;
    }
    if by.account == target.account {
        return true;
    }
    let Ok(txn) = db.begin() else {
        return false;
    };
    let all = load(db, by, txn);
    let _ = db.rollback(txn);
    all.is_ok_and(|all| {
        all.iter()
            .any(|(level, bits)| *level == Level::Global && bits & privs::CREATE_USER != 0)
    })
}

fn grants<'c, D: Disk>(
    db: &mut Database<D>,
    cx: &'c Cx<'_>,
    txn: TxnId,
) -> Run<&'c [(Level, u16)]> {
    if cx.acl.get().is_none() {
        let all = load(db, cx.s, txn)?;
        let _ = cx.acl.set(all);
    }
    Ok(cx.acl.get().expect("recién cargados"))
}

/// Permisos de la sesión sobre una tabla (o, sin tabla, sobre el esquema entero).
pub(crate) fn have<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    schema: Option<&str>,
    table: Option<&str>,
) -> Run<u16> {
    let mut bits = 0;
    for (level, b) in grants(db, cx, txn)? {
        let applies = match level {
            Level::Global => true,
            Level::Schema(s) => schema == Some(s.as_str()),
            Level::Table(s, t) => schema == Some(s.as_str()) && table == Some(t.as_str()),
        };
        if applies {
            bits |= b;
        }
    }
    Ok(bits)
}

/// `true` si la sesión tiene algún permiso sobre el esquema o sobre algo de dentro.
pub(crate) fn sees_schema<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    schema: &str,
) -> Run<bool> {
    // Poder conceder no es un permiso sobre los datos: no hace visible nada.
    Ok(grants(db, cx, txn)?.iter().any(|(level, bits)| {
        bits & privs::ALL != 0
            && match level {
                Level::Global => true,
                Level::Schema(s) | Level::Table(s, _) => s == schema,
            }
    }))
}

/// Exige `need` sobre una tabla. Sin ningún permiso sobre ella, el error es el de una
/// tabla que no existe: no se revela qué hay. Con alguno pero no el pedido,
/// `ER_TABLEACCESS_DENIED_ERROR` (1142).
pub(crate) fn need_table<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    schema: &str,
    table: &str,
    need: u16,
) -> Run<()> {
    let bits = have(db, cx, txn, Some(schema), Some(table))?;
    if bits & privs::ALL == 0 {
        return Err(DbError::NoSuchTable.into());
    }
    if bits & need != need {
        return Err(fail(
            1142,
            format!("permiso denegado sobre la tabla '{schema}.{table}'"),
        ));
    }
    Ok(())
}

/// Exige `need` sobre un esquema entero (`ER_DBACCESS_DENIED_ERROR`, 1044).
pub(crate) fn need_schema<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    schema: &str,
    need: u16,
) -> Run<()> {
    if have(db, cx, txn, Some(schema), None)? & need != need {
        return Err(fail(1044, format!("acceso denegado al esquema '{schema}'")));
    }
    Ok(())
}

/// Exige un permiso global (`ER_SPECIFIC_ACCESS_DENIED_ERROR`, 1227).
pub(crate) fn need_global<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    need: u16,
    what: &str,
) -> Run<()> {
    if have(db, cx, txn, None, None)? & need != need {
        return Err(fail(1227, format!("hace falta el permiso {what}")));
    }
    Ok(())
}

fn who(a: &AccountName) -> Who {
    (a.user.clone(), a.host.clone())
}

fn shown(user: &str, host: &str) -> String {
    format!("'{user}'@'{host}'")
}

fn is_self(cx: &Cx<'_>, a: &AccountName) -> bool {
    a.user == cx.s.account.0 && a.host.eq_ignore_ascii_case(&cx.s.account.1)
}

fn existing<D: Disk>(db: &mut Database<D>, txn: TxnId, a: &AccountName) -> Run<Account> {
    db.account(txn, &a.user, &a.host)?
        .ok_or_else(|| DbError::NoSuchAccount(shown(&a.user, &a.host)).into())
}

fn apply(a: &mut Account, o: &UserOptions) {
    if let Some(lock) = o.lock {
        a.locked = lock;
    }
    if o.expire {
        a.expired = true;
    }
    if let Some(n) = o.max_failures {
        a.max_failures = n;
    }
    if let Some(days) = o.lock_days {
        a.lock_minutes = match days {
            None => u32::MAX,
            Some(d) => d.saturating_mul(1440).min(u32::MAX - 1),
        };
    }
}

/// Bits de una lista de permisos en un nivel. `CREATE USER` solo es global.
fn bits_of(list: &[Privilege], level: &Level) -> Run<u16> {
    let mut bits = 0;
    for p in list {
        bits |= match p {
            Privilege::All if *level == Level::Global => privs::ALL,
            Privilege::All => privs::ALL & !privs::CREATE_USER,
            Privilege::Select => privs::SELECT,
            Privilege::Insert => privs::INSERT,
            Privilege::Update => privs::UPDATE,
            Privilege::Delete => privs::DELETE,
            Privilege::Create => privs::CREATE,
            Privilege::Drop => privs::DROP,
            Privilege::Alter => privs::ALTER,
            Privilege::Index => privs::INDEX,
            Privilege::References => privs::REFERENCES,
            Privilege::GrantOption => privs::GRANT_OPTION,
            Privilege::Usage => 0,
            Privilege::CreateUser if *level == Level::Global => privs::CREATE_USER,
            // `ER_WRONG_USAGE`.
            Privilege::CreateUser => {
                return Err(fail(1221, "CREATE USER solo se concede en *.*"));
            }
        };
    }
    Ok(bits)
}

const NAMES: [(u16, &str); 10] = [
    (privs::SELECT, "SELECT"),
    (privs::INSERT, "INSERT"),
    (privs::UPDATE, "UPDATE"),
    (privs::DELETE, "DELETE"),
    (privs::CREATE, "CREATE"),
    (privs::DROP, "DROP"),
    (privs::ALTER, "ALTER"),
    (privs::INDEX, "INDEX"),
    (privs::REFERENCES, "REFERENCES"),
    (privs::CREATE_USER, "CREATE USER"),
];

/// Nivel del catálogo de un nivel escrito. Una tabla tiene que existir.
fn level_of<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    level: &GrantLevel,
) -> Run<Level> {
    Ok(match level {
        GrantLevel::Global => Level::Global,
        GrantLevel::CurrentSchema => Level::Schema(cx.schema_of(&None)?),
        GrantLevel::Schema(s) => Level::Schema(s.clone()),
        GrantLevel::Table(t) => {
            let schema = cx.schema_of(&t.schema)?;
            db.table(txn, &schema, &t.name)?;
            Level::Table(schema, t.name.clone())
        }
    })
}

/// Quien concede o quita tiene que poder conceder en ese nivel y tener lo que da.
fn may_grant<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    level: &Level,
    bits: u16,
) -> Run<()> {
    let need = bits | privs::GRANT_OPTION;
    match level {
        Level::Global => need_global(db, cx, txn, need, "GRANT OPTION con esos permisos"),
        Level::Schema(s) => need_schema(db, cx, txn, s, need),
        Level::Table(s, t) => need_table(db, cx, txn, s, t, need),
    }
}

fn roles_of<D: Disk>(
    db: &mut Database<D>,
    txn: TxnId,
    a: &Account,
    set: &RoleSet,
) -> Run<Vec<Who>> {
    match set {
        RoleSet::Default => Ok(a.default_roles.clone()),
        RoleSet::None => Ok(Vec::new()),
        RoleSet::All => Ok(a.roles.clone()),
        RoleSet::Roles(list) => {
            let mut out = Vec::new();
            for r in list {
                existing(db, txn, r)?;
                let r = who(r);
                if !a.roles.contains(&r) {
                    // `ER_ROLE_NOT_GRANTED`.
                    return Err(fail(
                        3530,
                        format!(
                            "{} no tiene concedido el rol {}",
                            shown(&a.user, &a.host),
                            shown(&r.0, &r.1)
                        ),
                    ));
                }
                if !out.contains(&r) {
                    out.push(r);
                }
            }
            Ok(out)
        }
    }
}

const DONE: Outcome = Outcome::Done { affected: 0 };

/// Ejecuta una sentencia de cuentas, roles o permisos; `None` si no lo es.
pub(crate) fn run<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    statement: &Statement,
) -> Option<Run<Outcome>> {
    Some(match statement {
        Statement::CreateUser {
            role,
            if_not_exists,
            users,
            options,
        } => create(db, cx, txn, *role, *if_not_exists, users, options),
        Statement::AlterUser {
            if_exists,
            users,
            options,
        } => alter(db, cx, txn, *if_exists, users, options),
        Statement::DropUser {
            if_exists, users, ..
        } => drop(db, cx, txn, *if_exists, users),
        Statement::SetPassword { user, password } => {
            let name = user.clone().unwrap_or_else(|| AccountName {
                user: cx.s.account.0.clone(),
                host: cx.s.account.1.clone(),
            });
            let spec = UserSpec {
                name,
                password: Some(password.clone()),
            };
            alter(db, cx, txn, false, &[spec], &UserOptions::default())
        }
        Statement::Grant { privs, level, to } => grant(db, cx, txn, privs, level, to, false),
        Statement::Revoke { privs, level, from } => grant(db, cx, txn, privs, level, from, true),
        Statement::GrantRole { roles, to } => grant_role(db, cx, txn, roles, to, false),
        Statement::RevokeRole { roles, from } => grant_role(db, cx, txn, roles, from, true),
        Statement::SetRole(set) => (|| {
            let (user, host) = cx.s.account.clone();
            let a = existing(db, txn, &AccountName { user, host })?;
            cx.s.roles = roles_of(db, txn, &a, set)?;
            // Los permisos de esta sentencia ya no valen para la siguiente.
            Ok(DONE)
        })(),
        Statement::SetDefaultRole { roles, to } => (|| {
            if !to.iter().all(|a| is_self(cx, a)) {
                need_global(db, cx, txn, privs::CREATE_USER, "CREATE USER")?;
            }
            for name in to {
                let mut a = existing(db, txn, name)?;
                a.default_roles = roles_of(db, txn, &a, roles)?;
                db.alter_account(txn, &a)?;
            }
            Ok(DONE)
        })(),
        _ => return None,
    })
}

fn create<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    role: bool,
    if_not_exists: bool,
    users: &[UserSpec],
    options: &UserOptions,
) -> Run<Outcome> {
    need_global(db, cx, txn, privs::CREATE_USER, "CREATE USER")?;
    for u in users {
        let password = match &u.password {
            Some(p) => Some(cx.kdf()?.hash(p)?),
            None => None,
        };
        let mut a = Account {
            user: u.name.user.clone(),
            host: u.name.host.clone(),
            password,
            role,
            // Un rol no entra; una cuenta nueva se bloquea tras varios fallos.
            locked: role,
            expired: false,
            max_failures: if role { 0 } else { DEFAULT_MAX_FAILURES },
            lock_minutes: if role { 0 } else { DEFAULT_LOCK_MINUTES },
            roles: Vec::new(),
            default_roles: Vec::new(),
        };
        apply(&mut a, options);
        match db.create_account(txn, &a) {
            Err(DbError::AccountExists(name)) if if_not_exists => {
                // `ER_USER_ALREADY_EXISTS`.
                cx.s.warn(3163, format!("la cuenta {name} ya existe"));
            }
            r => r?,
        }
    }
    Ok(DONE)
}

fn alter<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    if_exists: bool,
    users: &[UserSpec],
    options: &UserOptions,
) -> Run<Outcome> {
    // Cambiar la contraseña propia no pide permiso; lo demás, `CREATE USER`.
    let own = *options == UserOptions::default() && users.iter().all(|u| is_self(cx, &u.name));
    if !own {
        need_global(db, cx, txn, privs::CREATE_USER, "CREATE USER")?;
    }
    for u in users {
        let Some(mut a) = db.account(txn, &u.name.user, &u.name.host)? else {
            if if_exists {
                // `ER_USER_DOES_NOT_EXIST`.
                cx.s.warn(
                    3162,
                    format!("la cuenta {} no existe", shown(&u.name.user, &u.name.host)),
                );
                continue;
            }
            return Err(DbError::NoSuchAccount(shown(&u.name.user, &u.name.host)).into());
        };
        if let Some(p) = &u.password {
            a.password = Some(cx.kdf()?.hash(p)?);
            a.expired = false;
            // Con la contraseña nueva, los fallos anteriores no cuentan.
            db.set_login_state(&a.user, &a.host, LoginState::default())?;
            if is_self(cx, &u.name) {
                cx.s.must_change = false;
            }
        }
        apply(&mut a, options);
        if options.lock == Some(false) {
            db.set_login_state(&a.user, &a.host, LoginState::default())?;
        }
        db.alter_account(txn, &a)?;
    }
    Ok(DONE)
}

fn drop<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    if_exists: bool,
    users: &[AccountName],
) -> Run<Outcome> {
    need_global(db, cx, txn, privs::CREATE_USER, "CREATE USER")?;
    for u in users {
        if is_self(cx, u) {
            return Err(fail(1396, "una cuenta no se puede borrar a sí misma"));
        }
        match db.drop_account(txn, &u.user, &u.host) {
            Err(DbError::NoSuchAccount(name)) if if_exists => {
                cx.s.warn(3162, format!("la cuenta {name} no existe"));
            }
            r => r?,
        }
        db.set_login_state(&u.user, &u.host, LoginState::default())?;
    }
    Ok(DONE)
}

fn grant<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    list: &[Privilege],
    level: &GrantLevel,
    to: &[AccountName],
    revoke: bool,
) -> Run<Outcome> {
    let level = level_of(db, cx, txn, level)?;
    let bits = bits_of(list, &level)?;
    may_grant(db, cx, txn, &level, bits)?;
    for a in to {
        existing(db, txn, a)?;
        if revoke {
            db.revoke(txn, &a.user, &a.host, &level, bits)?;
        } else {
            db.grant(txn, &a.user, &a.host, &level, bits)?;
        }
    }
    Ok(DONE)
}

fn grant_role<D: Disk>(
    db: &mut Database<D>,
    cx: &mut Cx<'_>,
    txn: TxnId,
    roles: &[AccountName],
    to: &[AccountName],
    revoke: bool,
) -> Run<Outcome> {
    need_global(db, cx, txn, privs::CREATE_USER, "CREATE USER")?;
    for r in roles {
        existing(db, txn, r)?;
    }
    for name in to {
        let mut a = existing(db, txn, name)?;
        for r in roles.iter().map(who) {
            if revoke {
                if !a.roles.contains(&r) {
                    return Err(fail(
                        3530,
                        format!(
                            "{} no tiene concedido el rol {}",
                            shown(&a.user, &a.host),
                            shown(&r.0, &r.1)
                        ),
                    ));
                }
                a.roles.retain(|x| *x != r);
                a.default_roles.retain(|x| *x != r);
            } else if r == (a.user.clone(), a.host.clone()) {
                // `ER_ROLE_GRANTED_TO_ITSELF`.
                return Err(fail(3632, "un rol no se concede a sí mismo"));
            } else if !a.roles.contains(&r) {
                a.roles.push(r);
            }
        }
        db.alter_account(txn, &a)?;
    }
    Ok(DONE)
}

/// Una fila de `information_schema.USER_PRIVILEGES`.
pub(crate) struct UserPrivilege {
    /// La cuenta, como `'usuario'@'host'`.
    pub grantee: String,
    /// Un permiso global, o `USAGE` si no tiene ninguno.
    pub privilege: &'static str,
    /// Puede concederlo a otros.
    pub grantable: bool,
    /// Es un rol.
    pub role: bool,
    /// Está bloqueada a mano.
    pub locked: bool,
}

/// Las filas de `information_schema.USER_PRIVILEGES`: los permisos globales de cada
/// cuenta, uno por fila; una cuenta sin ninguno sale con `USAGE`, así que la tabla
/// lista todas las cuentas. Con `CREATE USER` se ven todas; sin él, solo la propia,
/// como en `SHOW GRANTS`. Los permisos de un esquema o una tabla no salen aquí.
pub(crate) fn user_privileges<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
) -> Run<Vec<UserPrivilege>> {
    let all = have(db, cx, txn, None, None)? & privs::CREATE_USER != 0;
    let mut accounts = db.accounts(txn)?;
    accounts.sort_by(|a, b| (&a.user, &a.host).cmp(&(&b.user, &b.host)));
    let mut rows = Vec::new();
    for a in accounts {
        let me = a.user == cx.s.account.0 && a.host.eq_ignore_ascii_case(&cx.s.account.1);
        if !(all || me) {
            continue;
        }
        let bits = db
            .grants(txn, &a.user, &a.host)?
            .into_iter()
            .filter(|(level, _)| matches!(level, Level::Global))
            .fold(0, |sum, (_, bits)| sum | bits);
        let mut names: Vec<&'static str> = NAMES
            .iter()
            .filter(|(b, _)| bits & b != 0)
            .map(|(_, n)| *n)
            .collect();
        if names.is_empty() {
            names.push("USAGE");
        }
        for privilege in names {
            rows.push(UserPrivilege {
                grantee: shown(&a.user, &a.host),
                privilege,
                grantable: bits & privs::GRANT_OPTION != 0,
                role: a.role,
                locked: a.locked,
            });
        }
    }
    Ok(rows)
}

/// `SHOW GRANTS [FOR cuenta]`: una sentencia `GRANT` por nivel y otra por sus roles.
pub(crate) fn show_grants<D: Disk>(
    db: &mut Database<D>,
    cx: &Cx<'_>,
    txn: TxnId,
    whom: &Option<AccountName>,
) -> Run<(Vec<ResultColumn>, Vec<Vec<Value>>)> {
    let name = match whom {
        Some(a) if !is_self(cx, a) => {
            need_global(db, cx, txn, privs::CREATE_USER, "CREATE USER")?;
            a.clone()
        }
        _ => AccountName {
            user: cx.s.account.0.clone(),
            host: cx.s.account.1.clone(),
        },
    };
    let a = existing(db, txn, &name)?;
    let to = shown(&a.user, &a.host);
    let mut lines = Vec::new();
    for (level, bits) in db.grants(txn, &a.user, &a.host)? {
        let on = match &level {
            Level::Global => "*.*".to_string(),
            Level::Schema(s) => format!("`{s}`.*"),
            Level::Table(s, t) => format!("`{s}`.`{t}`"),
        };
        let all = match level {
            Level::Global => privs::ALL,
            _ => privs::ALL & !privs::CREATE_USER,
        };
        let what = if bits & all == all {
            "ALL".to_string()
        } else if bits & privs::ALL == 0 {
            "USAGE".to_string()
        } else {
            let names: Vec<&str> = NAMES
                .iter()
                .filter(|(b, _)| bits & b != 0)
                .map(|(_, n)| *n)
                .collect();
            names.join(", ")
        };
        let option = match bits & privs::GRANT_OPTION {
            0 => "",
            _ => " WITH GRANT OPTION",
        };
        lines.push(format!("GRANT {what} ON {on} TO {to}{option}"));
    }
    if lines.is_empty() {
        lines.push(format!("GRANT USAGE ON *.* TO {to}"));
    }
    if !a.roles.is_empty() {
        let roles: Vec<String> = a.roles.iter().map(|r| shown(&r.0, &r.1)).collect();
        lines.push(format!("GRANT {} TO {to}", roles.join(", ")));
    }
    let column = ResultColumn {
        name: format!("Grants for {}@{}", a.user, a.host),
        ty: Ty::Str(Collation::Utf8mb4AiCi, Coercibility::Implicit),
        origin: None,
    };
    let rows = lines
        .into_iter()
        .map(|l| vec![Value::Bytes(l.into_bytes())])
        .collect();
    Ok((vec![column], rows))
}

/// Con la contraseña caducada solo se puede cambiar (`ER_MUST_CHANGE_PASSWORD`, 1820).
pub(crate) fn check_expired(s: &Session, statement: &Statement) -> Run<()> {
    if !s.must_change {
        return Ok(());
    }
    let own = |a: &AccountName| a.user == s.account.0 && a.host.eq_ignore_ascii_case(&s.account.1);
    let allowed = match statement {
        Statement::SetPassword { user, .. } => user.as_ref().is_none_or(own),
        Statement::AlterUser { users, options, .. } => {
            *options == UserOptions::default()
                && users.iter().all(|u| own(&u.name) && u.password.is_some())
        }
        _ => false,
    };
    match allowed {
        true => Ok(()),
        false => Err(fail(
            1820,
            "la contraseña ha caducado: hay que cambiarla con SET PASSWORD",
        )),
    }
}
