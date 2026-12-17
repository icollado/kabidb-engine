//! Binario del nodo KabiDB (`kabid`).

use kabi_server::node;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
kabid: servidor de KabiDB

  kabid init --dir <directorio> [--root-password-file <fichero>]
      Inicializa un nodo en un directorio vacío o que no existe. La contraseña de
      root@localhost se lee del fichero; sin él se genera una y se enseña una sola vez.

  kabid version
";

/// Valor de `--nombre` en los argumentos.
fn option(args: &[String], name: &str) -> Option<String> {
    let at = args.iter().position(|a| a == name)?;
    args.get(at + 1).cloned()
}

fn init(args: &[String]) -> Result<(), String> {
    let dir = option(args, "--dir").ok_or("falta --dir <directorio>")?;
    let password = match option(args, "--root-password-file") {
        None => None,
        Some(file) => {
            let text = std::fs::read_to_string(&file).map_err(|e| format!("{file}: {e}"))?;
            Some(text.trim_end_matches(['\r', '\n']).to_string())
        }
    };
    let generated =
        node::init(&PathBuf::from(&dir), password.as_deref()).map_err(|e| e.to_string())?;
    println!("Nodo inicializado en {dir}");
    if let Some(p) = generated {
        println!("Contraseña de root@localhost (no se volverá a mostrar): {p}");
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("init") => init(&args[1..]),
        Some("version" | "--version") => {
            println!("kabid {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kabid: {e}");
            ExitCode::FAILURE
        }
    }
}
