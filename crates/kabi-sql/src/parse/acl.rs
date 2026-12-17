//! Sentencias de cuentas, roles y permisos.

use super::ddl::{if_exists, if_not_exists};
use super::{P, Res, string, unsupported, word};
use crate::ast::{
    AccountName, GrantLevel, ObjectName, Privilege, RoleSet, Secret, Statement, UserOptions,
    UserSpec,
};
use kabi_expr::{Lit, Tok};

/// `usuario[@host]`; sin host es `%`. Cada parte, un nombre o una cadena.
pub(crate) fn account(p: &mut P) -> Res<AccountName> {
    let part = |p: &mut P| match p.bump() {
        Tok::Word(w) | Tok::Quoted(w) => Ok(w),
        Tok::Lit(Lit::Str(s)) => Ok(s),
        _ => Err(p.syntax("se esperaba una cuenta")),
    };
    let user = part(p)?;
    let host = if p.eat_op("@") {
        part(p)?
    } else {
        "%".to_string()
    };
    if user.contains('\0') || host.is_empty() || host.contains('\0') {
        return Err(p.syntax("nombre de cuenta no válido"));
    }
    Ok(AccountName { user, host })
}

fn accounts(p: &mut P) -> Res<Vec<AccountName>> {
    let mut out = vec![account(p)?];
    while p.eat_op(",") {
        out.push(account(p)?);
    }
    Ok(out)
}

fn number(p: &mut P) -> Res<u64> {
    match p.bump() {
        Tok::Lit(Lit::Int(n)) if n >= 0 => Ok(n as u64),
        _ => Err(p.syntax("se esperaba un número")),
    }
}

/// `cuenta [IDENTIFIED BY 'contraseña'], ...` y las opciones de la cuenta.
fn users(p: &mut P) -> Res<(Vec<UserSpec>, UserOptions)> {
    let mut users = Vec::new();
    loop {
        let name = account(p)?;
        let mut password = None;
        if p.eat_kw("IDENTIFIED") {
            if p.is_kw("WITH") {
                return Err(unsupported(p, "IDENTIFIED WITH (elegir el método)"));
            }
            p.expect_kw("BY")?;
            if p.is_kw("RANDOM") {
                return Err(unsupported(p, "IDENTIFIED BY RANDOM PASSWORD"));
            }
            password = Some(Secret(string(p)?));
        }
        users.push(UserSpec { name, password });
        if !p.eat_op(",") {
            break;
        }
    }
    let mut o = UserOptions::default();
    loop {
        if p.eat_kw("ACCOUNT") {
            o.lock = Some(if p.eat_kw("LOCK") {
                true
            } else {
                p.expect_kw("UNLOCK")?;
                false
            });
        } else if p.eat_kw("FAILED_LOGIN_ATTEMPTS") {
            let n = number(p)?;
            o.max_failures =
                Some(u8::try_from(n).map_err(|_| p.syntax("como mucho 255 intentos"))?);
        } else if p.eat_kw("PASSWORD_LOCK_TIME") {
            o.lock_days = Some(if p.eat_kw("UNBOUNDED") {
                None
            } else {
                let n = number(p)?;
                Some(u32::try_from(n).map_err(|_| p.syntax("demasiados días"))?)
            });
        } else if p.is_kw("PASSWORD") {
            p.bump();
            p.expect_kw("EXPIRE")?;
            if !matches!(p.peek(), Tok::Op(";") | Tok::End)
                && ![
                    "ACCOUNT",
                    "FAILED_LOGIN_ATTEMPTS",
                    "PASSWORD_LOCK_TIME",
                    "PASSWORD",
                ]
                .iter()
                .any(|k| p.is_kw(k))
            {
                return Err(unsupported(p, "PASSWORD EXPIRE con intervalo"));
            }
            o.expire = true;
        } else if let Some(w) = word(p) {
            return Err(unsupported(p, &format!("la opción de cuenta {w}")));
        } else {
            return Ok((users, o));
        }
    }
}

/// `CREATE USER` o `CREATE ROLE`, con la palabra aún sin consumir.
pub(crate) fn create(p: &mut P, role: bool) -> Res<Statement> {
    p.bump();
    let if_not_exists = if_not_exists(p)?;
    let (users, options) = if role {
        let names = accounts(p)?;
        let users = names
            .into_iter()
            .map(|name| UserSpec {
                name,
                password: None,
            })
            .collect();
        (users, UserOptions::default())
    } else {
        users(p)?
    };
    Ok(Statement::CreateUser {
        role,
        if_not_exists,
        users,
        options,
    })
}

/// `ALTER USER`, con `USER` aún sin consumir.
pub(crate) fn alter(p: &mut P) -> Res<Statement> {
    p.bump();
    let if_exists = if_exists(p)?;
    let (users, options) = users(p)?;
    Ok(Statement::AlterUser {
        if_exists,
        users,
        options,
    })
}

/// `DROP USER` o `DROP ROLE`, con la palabra aún sin consumir.
pub(crate) fn drop(p: &mut P, role: bool) -> Res<Statement> {
    p.bump();
    let if_exists = if_exists(p)?;
    Ok(Statement::DropUser {
        role,
        if_exists,
        users: accounts(p)?,
    })
}

/// `SET PASSWORD [FOR cuenta] = 'contraseña'`, con `PASSWORD` aún sin consumir.
pub(crate) fn set_password(p: &mut P) -> Res<Statement> {
    p.bump();
    let user = match p.eat_kw("FOR") {
        true => Some(account(p)?),
        false => None,
    };
    p.expect_op("=")?;
    Ok(Statement::SetPassword {
        user,
        password: Secret(string(p)?),
    })
}

fn role_set(p: &mut P, default: bool) -> Res<RoleSet> {
    if default && p.eat_kw("DEFAULT") {
        return Ok(RoleSet::Default);
    }
    if p.eat_kw("NONE") {
        return Ok(RoleSet::None);
    }
    if p.eat_kw("ALL") {
        if p.is_kw("EXCEPT") {
            return Err(unsupported(p, "SET ROLE ALL EXCEPT"));
        }
        return Ok(RoleSet::All);
    }
    Ok(RoleSet::Roles(accounts(p)?))
}

/// `SET ROLE ...`, con `ROLE` aún sin consumir.
pub(crate) fn set_role(p: &mut P) -> Res<Statement> {
    p.bump();
    Ok(Statement::SetRole(role_set(p, true)?))
}

/// `SET DEFAULT ROLE ... TO cuenta, ...`, con `DEFAULT` aún sin consumir.
pub(crate) fn set_default_role(p: &mut P) -> Res<Statement> {
    p.bump();
    p.expect_kw("ROLE")?;
    let roles = role_set(p, false)?;
    p.expect_kw("TO")?;
    Ok(Statement::SetDefaultRole {
        roles,
        to: accounts(p)?,
    })
}

/// Un permiso, si lo que sigue lo es.
fn privilege(p: &mut P) -> Res<Option<Privilege>> {
    let Tok::Word(w) = p.peek() else {
        return Ok(None);
    };
    let up = w.to_ascii_uppercase();
    let next_is = |p: &P, kw: &str| matches!(p.peek2(), Tok::Word(n) if n.eq_ignore_ascii_case(kw));
    let found = match up.as_str() {
        "ALL" => {
            p.bump();
            p.eat_kw("PRIVILEGES");
            return Ok(Some(Privilege::All));
        }
        "CREATE" if next_is(p, "USER") => {
            p.bump();
            Privilege::CreateUser
        }
        "GRANT" if next_is(p, "OPTION") => {
            p.bump();
            Privilege::GrantOption
        }
        "SELECT" => Privilege::Select,
        "INSERT" => Privilege::Insert,
        "UPDATE" => Privilege::Update,
        "DELETE" => Privilege::Delete,
        "CREATE" => Privilege::Create,
        "DROP" => Privilege::Drop,
        "ALTER" => Privilege::Alter,
        "INDEX" => Privilege::Index,
        "REFERENCES" => Privilege::References,
        "USAGE" => Privilege::Usage,
        // Permisos de MySQL que aquí no existen: no se conceden en falso.
        "EXECUTE" | "TRIGGER" | "EVENT" | "FILE" | "PROCESS" | "RELOAD" | "SHUTDOWN" | "SUPER"
        | "SHOW" | "LOCK" | "REPLICATION" => {
            return Err(unsupported(p, &format!("el permiso {up}")));
        }
        _ => return Ok(None),
    };
    p.bump();
    if p.is_op("(") {
        return Err(unsupported(p, "los permisos de columna"));
    }
    Ok(Some(found))
}

/// `*.*`, `esquema.*`, `*` (el esquema actual) o `[esquema.]tabla`.
fn level(p: &mut P) -> Res<GrantLevel> {
    p.eat_kw("TABLE");
    if p.eat_op("*") {
        if p.eat_op(".") {
            p.expect_op("*")?;
            return Ok(GrantLevel::Global);
        }
        return Ok(GrantLevel::CurrentSchema);
    }
    let first = super::name(p)?;
    if p.eat_op(".") {
        if p.eat_op("*") {
            return Ok(GrantLevel::Schema(first));
        }
        return Ok(GrantLevel::Table(ObjectName {
            schema: Some(first),
            name: super::name(p)?,
        }));
    }
    Ok(GrantLevel::Table(ObjectName {
        schema: None,
        name: first,
    }))
}

/// `GRANT` o `REVOKE`, con la palabra aún sin consumir.
pub(crate) fn grant(p: &mut P, revoke: bool) -> Res<Statement> {
    p.bump();
    if revoke && p.is_kw("IF") {
        return Err(unsupported(p, "REVOKE IF EXISTS"));
    }
    let target = if revoke { "FROM" } else { "TO" };
    let Some(first) = privilege(p)? else {
        // Roles.
        let roles = accounts(p)?;
        p.expect_kw(target)?;
        let who = accounts(p)?;
        if p.is_kw("WITH") {
            return Err(unsupported(p, "WITH ADMIN OPTION"));
        }
        return Ok(match revoke {
            true => Statement::RevokeRole { roles, from: who },
            false => Statement::GrantRole { roles, to: who },
        });
    };
    let mut privs = vec![first];
    while p.eat_op(",") {
        match privilege(p)? {
            Some(x) => privs.push(x),
            None => return Err(p.syntax("se esperaba un permiso")),
        }
    }
    p.expect_kw("ON")?;
    let level = level(p)?;
    p.expect_kw(target)?;
    let who = accounts(p)?;
    if !revoke && p.eat_kw("WITH") {
        p.expect_kw("GRANT")?;
        p.expect_kw("OPTION")?;
        if !privs.contains(&Privilege::GrantOption) {
            privs.push(Privilege::GrantOption);
        }
    }
    Ok(match revoke {
        true => Statement::Revoke {
            privs,
            level,
            from: who,
        },
        false => Statement::Grant {
            privs,
            level,
            to: who,
        },
    })
}

/// `SHOW GRANTS [FOR cuenta]`, con `GRANTS` ya consumido.
pub(crate) fn show_grants(p: &mut P) -> Res<Option<AccountName>> {
    if !p.eat_kw("FOR") {
        return Ok(None);
    }
    let who = account(p)?;
    if p.is_kw("USING") {
        return Err(unsupported(p, "SHOW GRANTS ... USING"));
    }
    Ok(Some(who))
}
