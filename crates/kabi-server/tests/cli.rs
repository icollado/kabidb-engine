//! Lo que `kabid` escribe por su salida y otros programas leen.

use std::path::PathBuf;
use std::process::Command;

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kabid-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// El cliente de escritorio inicializa el nodo de este equipo con `kabid init` y lee de
/// su salida la huella del certificado y la contraseña generada. Estas dos líneas son
/// un contrato: si cambian, el asistente del cliente deja de entenderlas.
#[test]
fn init_says_the_fingerprint_and_the_generated_password_on_lines_others_read() {
    let dir = temp("init");
    let out = Command::new(env!("CARGO_BIN_EXE_kabid"))
        .args(["init", "--dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert_eq!(lines[0], format!("Nodo inicializado en {}", dir.display()));
    let print = lines[1]
        .strip_prefix("Huella del certificado TLS: SHA256:")
        .expect("la línea de la huella");
    assert_eq!(print.len(), 64);
    assert!(print.chars().all(|c| c.is_ascii_hexdigit()));
    let password = lines[2]
        .strip_prefix("Contraseña de root@localhost (no se volverá a mostrar): ")
        .expect("la línea de la contraseña");
    assert!(password.len() >= 20, "{}", password.len());
    assert!(password.chars().all(|c| c.is_ascii_alphanumeric()));

    // Un directorio con un nodo no se vuelve a inicializar, y no se enseña nada.
    let again = Command::new(env!("CARGO_BIN_EXE_kabid"))
        .args(["init", "--dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(!again.status.success());
    assert!(again.stdout.is_empty());
    assert!(!again.stderr.is_empty());

    // Con la contraseña en un fichero no se enseña ninguna.
    let other = temp("init-file");
    let file = temp("init-pw");
    std::fs::write(&file, "una contraseña bien larga\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_kabid"))
        .args(["init", "--dir"])
        .arg(&other)
        .arg("--root-password-file")
        .arg(&file)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.lines().count(), 2, "{text}");
    assert!(!text.contains("Contraseña"));
    for d in [&dir, &other] {
        let _ = std::fs::remove_dir_all(d);
    }
    let _ = std::fs::remove_file(&file);
}

/// El cliente de escritorio también restablece la contraseña de `root` de este equipo
/// con `kabid reset-root`, y lee las mismas dos líneas que con `kabid init`.
#[test]
fn reset_root_says_the_fingerprint_and_the_new_password_on_the_same_lines() {
    let kabid = || Command::new(env!("CARGO_BIN_EXE_kabid"));
    let dir = temp("reset");
    // Donde no hay nodo falla sin enseñar nada.
    let out = kabid()
        .args(["reset-root", "--dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no es un nodo"));
    assert!(!dir.exists());

    let init = kabid().args(["init", "--dir"]).arg(&dir).output().unwrap();
    assert!(init.status.success());
    let init = String::from_utf8(init.stdout).unwrap();
    let out = kabid()
        .args(["reset-root", "--dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert_eq!(
        lines[0],
        format!(
            "Contraseña de root@localhost restablecida en {}",
            dir.display()
        )
    );
    // La huella es la del nodo: la misma que dijo `init`.
    assert!(lines[1].starts_with("Huella del certificado TLS: SHA256:"));
    assert_eq!(lines[1], init.lines().nth(1).unwrap());
    let prefix = "Contraseña de root@localhost (no se volverá a mostrar): ";
    let password = lines[2]
        .strip_prefix(prefix)
        .expect("la línea de la contraseña");
    assert!(password.len() >= 20);
    assert!(password.chars().all(|c| c.is_ascii_alphanumeric()));
    assert_ne!(lines[2], init.lines().nth(2).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}
