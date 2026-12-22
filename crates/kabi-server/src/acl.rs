//! Quién puede leer un fichero en Windows (hito 10a).
//!
//! En Unix basta el modo `600`. En Windows el acceso lo decide la lista de control de
//! acceso (DACL) del fichero. Aquí se lee esa lista en SDDL, el formato de texto de
//! Windows, que no depende del idioma del sistema, y se decide si el fichero es privado:
//! solo pueden entrar su dueño, `SYSTEM` y el grupo de administradores, que en Windows
//! pueden leerlo todo igual que `root` en Unix.
//!
//! Leer el SDDL es código normal y se prueba en cualquier sistema. Lo que habla con
//! Windows (`icacls` y `whoami`, por su ruta completa en `System32`) solo existe allí.

/// `SYSTEM`.
pub const SYSTEM: &str = "S-1-5-18";
/// El grupo de administradores de la máquina.
pub const ADMINS: &str = "S-1-5-32-544";

/// Una entrada de la lista: a quién se refiere y si da o quita acceso.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    /// `false` si la entrada quita acceso.
    pub allow: bool,
    /// Identificador de la cuenta o grupo, con los alias de SDDL ya resueltos.
    pub sid: String,
}

/// El SID de un alias de SDDL; lo demás se deja como viene.
fn sid_of(text: &str) -> String {
    match text {
        "SY" => SYSTEM.to_string(),
        "BA" => ADMINS.to_string(),
        other => other.to_string(),
    }
}

/// Las entradas de la DACL de un descriptor en SDDL. Un descriptor sin DACL deja
/// entrar a todo el mundo, así que es un error, como todo lo que no se entienda.
pub fn parse(sddl: &str) -> Result<Vec<Ace>, &'static str> {
    let sddl = sddl.trim();
    // `D:` fuera de paréntesis abre la DACL. Va detrás del dueño y del grupo.
    let mut depth = 0usize;
    let mut start = None;
    let bytes = sddl.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = depth.checked_sub(1).ok_or("paréntesis sin abrir")?,
            b'D' if depth == 0 && bytes.get(i + 1) == Some(&b':') => {
                start = Some(i + 2);
                break;
            }
            _ => {}
        }
    }
    let mut rest = &sddl[start.ok_or("el fichero no tiene lista de control de acceso")?..];
    // Marcas de la lista (`P`, `AI`...), hasta la primera entrada.
    let flags = rest.find('(').unwrap_or(rest.len());
    if !rest[..flags].chars().all(|c| c.is_ascii_uppercase()) {
        return Err("marcas de la lista que no se entienden");
    }
    if rest[..flags].contains("NO_ACCESS_CONTROL") {
        return Err("el fichero no tiene lista de control de acceso");
    }
    rest = &rest[flags..];
    let mut aces = Vec::new();
    while let Some(body) = rest.strip_prefix('(') {
        let end = body.find(')').ok_or("entrada sin cerrar")?;
        let fields: Vec<&str> = body[..end].split(';').collect();
        // Tipo, marcas, derechos, dos GUID y la cuenta. Una entrada condicional lleva
        // un campo más, con paréntesis: no se entiende y no se acepta.
        if fields.len() != 6 || body[..end].contains('(') {
            return Err("entrada de la lista que no se entiende");
        }
        let allow = !matches!(fields[0], "D" | "OD");
        if fields[5].is_empty() {
            return Err("entrada sin cuenta");
        }
        aces.push(Ace {
            allow,
            sid: sid_of(fields[5]),
        });
        rest = &body[end + 1..];
    }
    // Detrás de la DACL solo puede ir la lista de auditoría.
    if !(rest.is_empty() || rest.starts_with("S:")) {
        return Err("sobra texto detrás de la lista");
    }
    Ok(aces)
}

/// `true` si `sid`, tal como lo escribe SDDL, es la cuenta `owner`. SDDL escribe la
/// cuenta de administrador que trae Windows (la que termina en `-500`) como `LA`.
fn is_owner(sid: &str, owner: &str) -> bool {
    sid == owner || (sid == "LA" && owner.starts_with("S-1-5-21-") && owner.ends_with("-500"))
}

/// `Ok` si, según ese SDDL, solo pueden entrar `owner`, `SYSTEM` y los
/// administradores. El error dice quién sobra.
pub fn private(sddl: &str, owner: &str) -> Result<(), String> {
    private_among(sddl, &[owner])
}

/// Como [`private`], cuando el fichero puede ser de cualquiera de esas cuentas: quien
/// lo mira y, por ejemplo, la cuenta del servicio al que pertenece el nodo.
pub fn private_among(sddl: &str, owners: &[&str]) -> Result<(), String> {
    let aces = parse(sddl)?;
    let known =
        |sid: &str| owners.iter().any(|o| is_owner(sid, o)) || sid == SYSTEM || sid == ADMINS;
    match aces.iter().find(|a| a.allow && !known(&a.sid)) {
        Some(extra) => Err(format!(
            "la pueden leer otros usuarios: {} (icacls /inheritance:r)",
            extra.sid
        )),
        None => Ok(()),
    }
}

/// El SDDL de lo que guarda `icacls /save`: texto en UTF-16, con el nombre del fichero
/// en una línea y su descriptor en la siguiente.
pub fn saved_sddl(bytes: &[u8]) -> Option<String> {
    let (pairs, odd) = bytes.as_chunks::<2>();
    if !odd.is_empty() {
        return None;
    }
    let units: Vec<u16> = pairs.iter().map(|c| u16::from_le_bytes(*c)).collect();
    let text = String::from_utf16(&units).ok()?;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let (_name, sddl) = (lines.next()?, lines.next()?);
    lines.next().is_none().then(|| sddl.to_string())
}

/// El SID de la cuenta en la salida de `whoami /user /fo csv /nh`: `"nombre","S-1-…"`.
pub fn whoami_sid(output: &str) -> Option<String> {
    let line = output.lines().map(str::trim).find(|l| !l.is_empty())?;
    let sid = line.rsplit(',').next()?.trim().trim_matches('"');
    let valid = sid.starts_with("S-1-")
        && sid[4..]
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    valid.then(|| sid.to_string())
}

/// El SID de un servicio en la salida de `sc showsid nombre`. Los de los servicios
/// empiezan todos por `S-1-5-80-`.
pub fn service_sid_in(output: &str) -> Option<String> {
    output
        .split(|c: char| c.is_whitespace())
        .find(|word| {
            word.strip_prefix("S-1-5-80-").is_some_and(|rest| {
                rest.split('-')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            })
        })
        .map(str::to_string)
}

#[cfg(windows)]
mod system {
    use super::{ADMINS, SYSTEM, private_among, saved_sddl, service_sid_in, whoami_sid};
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    /// Una herramienta de Windows por su ruta completa: nunca se busca en el `PATH`.
    pub fn tool(name: &str) -> Command {
        let root = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        let mut c = Command::new(root.join("System32").join(name));
        c.stdin(Stdio::null());
        c
    }

    fn failed(what: &str, detail: &[u8]) -> io::Error {
        io::Error::other(format!(
            "{what}: {}",
            String::from_utf8_lossy(detail).trim()
        ))
    }

    /// El SID de la cuenta que ejecuta el proceso.
    pub fn current_sid() -> io::Result<String> {
        let out = tool("whoami.exe")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()?;
        if !out.status.success() {
            return Err(failed("whoami", &out.stderr));
        }
        whoami_sid(&String::from_utf8_lossy(&out.stdout))
            .ok_or_else(|| io::Error::other("whoami no dio el identificador de la cuenta"))
    }

    /// Deja `path` solo para la cuenta que ejecuta el proceso, `SYSTEM` y los
    /// administradores, sin heredar nada de la carpeta de arriba. Lo que se cree
    /// dentro de un directorio hereda esa misma lista.
    pub fn restrict(path: &Path, dir: bool) -> io::Result<()> {
        restrict_for(path, dir, &current_sid()?)
    }

    /// El SID de la cuenta virtual del servicio `name` (`NT SERVICE\name`).
    pub fn service_sid(name: &str) -> io::Result<String> {
        let out = tool("sc.exe").args(["showsid", name]).output()?;
        service_sid_in(&String::from_utf8_lossy(&out.stdout))
            .ok_or_else(|| failed("sc showsid", &out.stdout))
    }

    /// Como [`restrict`], para la cuenta `me`. En un directorio también borra las
    /// listas de todo lo que tiene dentro, que pasa a heredar la suya.
    pub fn restrict_for(path: &Path, dir: bool, me: &str) -> io::Result<()> {
        // Primero se borra lo que la lista tuviera de suyo: `/grant:r` solo cambia las
        // entradas de las cuentas que nombra y dejaría las de otras.
        let mut reset = tool("icacls.exe");
        reset.arg(path).arg("/reset");
        if dir {
            reset.arg("/T");
        }
        let out = reset.output()?;
        if !out.status.success() {
            return Err(failed("icacls", &out.stdout));
        }
        let rights = if dir { "(OI)(CI)F" } else { "F" };
        let grant = |sid: &str| format!("*{sid}:{rights}");
        let out = tool("icacls.exe")
            .arg(path)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .args([grant(me), grant(SYSTEM), grant(ADMINS)])
            .output()?;
        if !out.status.success() {
            return Err(failed("icacls", &out.stdout));
        }
        Ok(())
    }

    /// Comprueba que `path` solo lo pueden leer su dueño, `SYSTEM` y los
    /// administradores. El `Err` de dentro dice por qué no.
    pub fn check(path: &Path) -> io::Result<Result<(), String>> {
        check_for(path, None)
    }

    /// Como [`check`], admitiendo también a la cuenta `also`: la del servicio, cuando
    /// quien mira es un administrador que no es el dueño del nodo.
    pub fn check_for(path: &Path, also: Option<&str>) -> io::Result<Result<(), String>> {
        let me = current_sid()?;
        let saved = path.with_extension("acl");
        let _ = std::fs::remove_file(&saved);
        let out = tool("icacls.exe")
            .arg(path)
            .arg("/save")
            .arg(&saved)
            .output()?;
        let bytes = std::fs::read(&saved);
        let _ = std::fs::remove_file(&saved);
        if !out.status.success() {
            return Err(failed("icacls", &out.stdout));
        }
        Ok(match saved_sddl(&bytes?) {
            Some(sddl) => match also {
                Some(other) => private_among(&sddl, &[&me, other]),
                None => private_among(&sddl, &[&me]),
            },
            None => Err("no se pudo leer su lista de control de acceso".to_string()),
        })
    }
}

#[cfg(windows)]
pub use system::{check, check_for, current_sid, restrict, restrict_for, service_sid, tool};

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";
    const OTHER: &str = "S-1-5-21-1004336348-1177238915-682003330-1002";

    fn ace(allow: bool, sid: &str) -> Ace {
        Ace {
            allow,
            sid: sid.to_string(),
        }
    }

    #[test]
    fn a_file_may_belong_to_the_service_when_an_administrator_looks() {
        let service = "S-1-5-80-1-2-3-4-5";
        let sddl = format!("D:P(A;;FA;;;{service})(A;;FA;;;SY)(A;;FA;;;BA)");
        // Para quien mira, la cuenta del servicio es otro usuario.
        assert!(private(&sddl, ME).unwrap_err().contains(service));
        // Salvo que se diga que el nodo es suyo.
        assert_eq!(private_among(&sddl, &[ME, service]), Ok(()));
        assert_eq!(private_among(&sddl, &[service]), Ok(()));
        // Y sigue sin poder entrar nadie más.
        let open = format!("D:P(A;;FA;;;{service})(A;;FA;;;{OTHER})");
        assert!(
            private_among(&open, &[ME, service])
                .unwrap_err()
                .contains(OTHER)
        );
        assert!(private_among(&sddl, &[]).is_err());
    }

    #[test]
    fn sddl_is_read() {
        let sddl = format!("D:PAI(A;OICI;FA;;;SY)(A;;FA;;;BA)(A;ID;0x1200a9;;;{ME})(D;;FA;;;WD)");
        assert_eq!(
            parse(&sddl).unwrap(),
            [
                ace(true, SYSTEM),
                ace(true, ADMINS),
                ace(true, ME),
                ace(false, "WD")
            ]
        );
        // Con dueño y grupo delante, y auditoría detrás. `G:DAD:` no confunde.
        let full = format!("O:{ME}G:DAD:(A;;FA;;;{ME})S:AI(AU;SA;FA;;;WD)");
        assert_eq!(parse(&full).unwrap(), [ace(true, ME)]);
        assert_eq!(
            parse("O:BAG:EDD:P(A;;FA;;;BA)").unwrap(),
            [ace(true, ADMINS)]
        );
        // Un `D:` entre paréntesis no abre la lista.
        assert_eq!(
            parse("S:(AU;SA;FA;;;D:P)D:(A;;FA;;;WD)").unwrap(),
            [ace(true, "WD")]
        );
        // Una lista vacía no deja entrar a nadie.
        assert_eq!(parse("D:P").unwrap(), []);
        assert_eq!(parse("  D:(OD;;FA;;;BU)\r\n").unwrap(), [ace(false, "BU")]);
        // Los tipos que no se conocen cuentan como acceso.
        assert_eq!(parse("D:(OA;;FA;;;BU)").unwrap(), [ace(true, "BU")]);

        for bad in [
            "",
            "O:BAG:BA",
            "O:BAG:BAS:AI(AU;SA;FA;;;WD)",
            "D:NO_ACCESS_CONTROL",
            "D:P(A;;FA;;;BA",
            "D:P(A;;FA;;BA)",
            "D:P(A;;FA;;;BA;x)",
            "D:P(A;;FA;;;)",
            "D:P(A;;FA;;;BA)x",
            "D:p(A;;FA;;;BA)",
            "D:P(XA;;FA;;;BA;(WIN://x))",
            "D:P)(A;;FA;;;BA)",
            ")D:P",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_owner_system_and_administrators() {
        let good = format!("D:AI(A;ID;FA;;;{ME})(A;ID;FA;;;SY)(A;ID;FA;;;BA)");
        assert_eq!(private(&good, ME), Ok(()));
        assert_eq!(private("D:P", ME), Ok(()));
        // Quitar acceso a alguien no molesta.
        assert_eq!(
            private(&format!("D:(D;;FA;;;WD)(A;;FA;;;{ME})"), ME),
            Ok(())
        );
        // Otro dueño no es el dueño.
        assert!(private(&good, OTHER).is_err());
        for who in [
            "WD",
            "BU",
            "AU",
            "S-1-1-0",
            OTHER,
            "S-1-5-32-545",
            "S-1-5-180",
        ] {
            let open = format!("{good}(A;;FR;;;{who})");
            let e = private(&open, ME).unwrap_err();
            assert!(
                e.contains("otros usuarios") && e.contains(who),
                "{who}: {e}"
            );
        }
        // SDDL llama `LA` a la cuenta de administrador que trae Windows.
        let admin = "S-1-5-21-1004336348-1177238915-682003330-500";
        assert_eq!(private("D:(A;;FA;;;LA)(A;;FA;;;SY)", admin), Ok(()));
        assert!(private("D:(A;;FA;;;LA)", ME).is_err());
        assert!(private("D:(A;;FA;;;LA)", "S-1-5-32-500").is_err());
        assert!(private("D:(A;;FA;;;LG)", admin).is_err());
        // Lo que no se entiende no es privado.
        assert!(private("O:BAG:BA", ME).is_err());
        assert!(private("", ME).is_err());
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn saved_lists_and_account_ids_are_read() {
        let sddl = "D:P(A;;FA;;;SY)";
        assert_eq!(
            saved_sddl(&utf16(&format!("master.key\r\n{sddl}\r\n"))).as_deref(),
            Some(sddl)
        );
        assert_eq!(
            saved_sddl(&utf16(&format!("\u{feff}master.key\n{sddl}"))).as_deref(),
            Some(sddl)
        );
        // Tiene que ser un fichero y su lista: ni menos ni más.
        assert_eq!(saved_sddl(&utf16("master.key\r\n")), None);
        assert_eq!(
            saved_sddl(&utf16(&format!("a\r\n{sddl}\r\nb\r\n{sddl}\r\n"))),
            None
        );
        assert_eq!(saved_sddl(&utf16("")), None);
        assert_eq!(saved_sddl(&[0x41]), None);
        let mut odd = utf16(&format!("master.key\r\n{sddl}"));
        odd.push(0);
        assert_eq!(saved_sddl(&odd), None);
        assert_eq!(saved_sddl(&[0x00, 0xD8, 0x41, 0x00]), None);

        let service = "S-1-5-80-3232712927-1625117661-2590453128-1738665065-3637740559";
        let shown = format!("\r\nNAME: KabiDB\r\nSERVICE SID: {service}\r\nSTATUS: Inactive\r\n");
        assert_eq!(service_sid_in(&shown).as_deref(), Some(service));
        for bad in [
            "",
            "SERVICE SID: S-1-5-18",
            "S-1-5-80-",
            "S-1-5-80-12-x",
            "S-1-5-80--1",
        ] {
            assert_eq!(service_sid_in(bad), None, "{bad}");
        }

        let line = format!("\"equipo\\ana\",\"{ME}\"\r\n");
        assert_eq!(whoami_sid(&line).as_deref(), Some(ME));
        assert_eq!(whoami_sid(&format!("\r\n{line}")).as_deref(), Some(ME));
        assert_eq!(
            whoami_sid("\"nt authority\\system\",\"S-1-5-18\"").as_deref(),
            Some(SYSTEM)
        );
        for bad in [
            "",
            "\"ana\",\"\"",
            "\"ana\"",
            "\"ana\",\"S-1-\"",
            "\"ana\",\"S-1-5-x\"",
            "\"ana\",\"S-1-5--18\"",
            "\"ana\",\"X-1-5-18\"",
        ] {
            assert_eq!(whoami_sid(bad), None, "{bad}");
        }
    }
}
