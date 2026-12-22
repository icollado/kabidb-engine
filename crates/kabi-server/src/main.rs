//! Binario del nodo KabiDB (`kabid`).

use kabi_server::log;
use kabi_server::node::{self, Node};
use kabi_server::server::{self, Config, Server};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(windows)]
mod service;

const USAGE: &str = "\
kabid: servidor de KabiDB

  kabid init --dir <directorio> [--root-password-file <fichero>]
      Inicializa un nodo en un directorio vacío o que no existe. La contraseña de
      root@localhost se lee del fichero; sin él se genera una y se enseña una sola vez.

  kabid reset-root --dir <directorio> [--name <nombre>]
      Cuando se ha perdido la contraseña de root@localhost: genera una nueva y la
      enseña una sola vez. Deja la cuenta sin bloqueos y con todos los permisos; los
      datos y las demás cuentas no se tocan. Solo con el servidor parado, y solo quien
      puede leer la clave maestra del nodo. En Windows, como administrador; `--name`
      es el nombre del servicio dueño del nodo (KabiDB si no se da).

  kabid run --dir <directorio>
      Arranca el servidor sobre un nodo inicializado. Lee su `kabid.conf`. Se para con
      Ctrl-C, de forma ordenada. Enseña la huella de su certificado TLS: es lo que un
      cliente compara la primera vez que se conecta.

  kabid service install --dir <directorio> [--name <nombre>]
  kabid service uninstall [--name <nombre>]
      Solo en Windows, como administrador. Registra kabid como servicio (KabiDB si no
      se da otro nombre) con su propia cuenta, sin privilegios, y deja el directorio
      del nodo solo para ella. En Linux y macOS el servicio se define con los ficheros
      de `packaging/`.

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
    let cert = Config::default_for(&PathBuf::from(&dir)).tls_cert;
    let print = server::fingerprint(&cert).map_err(|e| e.to_string())?;
    println!("Huella del certificado TLS: {print}");
    if let Some(p) = generated {
        println!("Contraseña de root@localhost (no se volverá a mostrar): {p}");
    }
    Ok(())
}

/// Lo que se espera a que el servidor, recién parado, suelte el nodo.
const RESET_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

fn reset_root(args: &[String]) -> Result<(), String> {
    let dir = option(args, "--dir").ok_or("falta --dir <directorio>")?;
    let path = PathBuf::from(&dir);
    // La huella, antes de cambiar nada: lo que falle después de cambiar la contraseña
    // la perdería.
    let cert = Config::load(&path)?.tls_cert;
    #[cfg(windows)]
    let owner =
        Some(kabi_server::acl::service_sid(&service::name_of(args)?).map_err(|e| e.to_string())?);
    #[cfg(not(windows))]
    let owner: Option<String> = None;
    if !path.join("data").join("control.kdb").exists() {
        return Err(node::NodeError::NotInitialized(path).to_string());
    }
    let print = server::fingerprint(&cert).map_err(|e| e.to_string())?;
    let password =
        node::reset_root(&path, RESET_WAIT, owner.as_deref()).map_err(|e| e.to_string())?;
    println!("Contraseña de root@localhost restablecida en {dir}");
    println!("Huella del certificado TLS: {print}");
    println!("Contraseña de root@localhost (no se volverá a mostrar): {password}");
    Ok(())
}

/// Dice algo a quien arrancó el servidor: por la consola o, si no la hay, en el
/// registro.
fn say(message: &str) {
    match log::has_file() {
        true => log::line(message),
        false => println!("{message}"),
    }
}

/// Abre el nodo y atiende hasta que alguien pone a `true` la señal de parada, que se
/// entrega a `ready` cuando el servidor ya escucha.
fn serve(
    dir: &Path,
    ready: impl FnOnce(Arc<AtomicBool>) -> Result<(), String>,
) -> Result<(), String> {
    let config = Config::load(dir)?;
    let print = server::fingerprint(&config.tls_cert).map_err(|e| e.to_string())?;
    let node = Node::open(dir, config.memory).map_err(|e| e.to_string())?;
    let server = Server::start(node, config).map_err(|e| e.to_string())?;
    ready(server.stop_handle())?;
    say(&format!("kabid escucha en {}", server.local_addr()));
    say(&format!("Huella del certificado TLS: {print}"));
    server.run().map_err(|e| e.to_string())?;
    say("kabid parado");
    Ok(())
}

fn run(args: &[String]) -> Result<(), String> {
    let dir = PathBuf::from(option(args, "--dir").ok_or("falta --dir <directorio>")?);
    serve(&dir, |stop| {
        ctrlc::set_handler(move || stop.store(true, Ordering::Relaxed)).map_err(|e| e.to_string())
    })
}

#[cfg(not(windows))]
fn service(_args: &[String]) -> Result<(), String> {
    Err(
        "`kabid service` es de Windows; en Linux y macOS el servicio se define con los \
         ficheros de packaging/ (systemd y launchd)"
            .to_string(),
    )
}

#[cfg(windows)]
fn service(args: &[String]) -> Result<(), String> {
    service::command(args)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("init") => init(&args[1..]),
        Some("reset-root") => reset_root(&args[1..]),
        Some("run") => run(&args[1..]),
        Some("service") => service(&args[1..]),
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
            log::line(&e);
            ExitCode::FAILURE
        }
    }
}
