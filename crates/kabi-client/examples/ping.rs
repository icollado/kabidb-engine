//! Comprueba una instalación: se conecta por TLS con la huella fijada y ejecuta una
//! consulta.
//!
//! ```text
//! KABI_PASSWORD=… ping <servidor> <puerto> <usuario> <huella>
//! ```
//!
//! La huella es la que enseña `kabid` al arrancar. La contraseña se lee de la variable
//! `KABI_PASSWORD`, para que no quede en la lista de procesos.

use kabi_client::{Client, Options, Tls, Trust, Value};
use std::process::ExitCode;

fn run(args: &[String]) -> Result<String, String> {
    let [host, port, user, pin] = args else {
        return Err("uso: ping <servidor> <puerto> <usuario> <huella>".to_string());
    };
    let pin = pin.parse().map_err(|e| format!("huella: {e}"))?;
    let password = std::env::var("KABI_PASSWORD").unwrap_or_default();
    let mut options = Options::new(host, user, password, Tls::Verify(Trust::Pin(pin)));
    options.port = port
        .parse()
        .map_err(|_| "el puerto no es un número".to_string())?;
    options.program = "kabi-ping".to_string();
    let mut db = Client::connect(&options).map_err(|e| e.to_string())?;
    let out = db.query("SELECT 40 + 2").map_err(|e| e.to_string())?;
    if out.rows != [[Value::Int(42)]] {
        return Err(format!("respuesta inesperada: {:?}", out.rows));
    }
    let version = db.server_version().to_string();
    db.quit();
    Ok(format!(
        "conectado por TLS a {host}:{port}, servidor {version}"
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ping: {e}");
            ExitCode::FAILURE
        }
    }
}
