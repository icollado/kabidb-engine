//! El registro del servidor: una línea por suceso.
//!
//! Con una consola (o con systemd y launchd, que la recogen) las líneas van a la salida
//! de errores. Un servicio de Windows no tiene consola: sus líneas van a un fichero
//! dentro del nodo, cada una con su hora.

use crate::node::now_ms;
use kabi_types::DateTime;
use kabi_types::temporal::Shown;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;

static FILE: Mutex<Option<File>> = Mutex::new(None);

/// Desde ahora las líneas se añaden a ese fichero.
pub fn to_file(path: &Path) -> io::Result<()> {
    let f = OpenOptions::new().create(true).append(true).open(path)?;
    *FILE.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
    Ok(())
}

/// `true` si las líneas van a un fichero.
pub fn has_file() -> bool {
    FILE.lock().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// La hora UTC de `ms` milisegundos desde 1970, con milisegundos.
pub fn stamp(ms: u64) -> String {
    let micros = i64::try_from(ms).unwrap_or(i64::MAX).saturating_mul(1000);
    match DateTime::from_epoch_micros(micros) {
        Some(d) => format!("{}Z", Shown(d, 3)),
        None => format!("{ms}ms"),
    }
}

/// Escribe una línea. Un fallo al escribir el registro no para el servidor.
pub fn line(message: &str) {
    let mut sink = FILE.lock().unwrap_or_else(|e| e.into_inner());
    match sink.as_mut() {
        Some(f) => {
            let _ = writeln!(f, "{} {message}", stamp(now_ms()));
        }
        None => eprintln!("kabid: {message}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_carry_their_time() {
        assert_eq!(stamp(0), "1970-01-01 00:00:00.000Z");
        assert_eq!(stamp(1_797_595_200_123), "2026-12-18 12:00:00.123Z");
        assert_eq!(stamp(u64::MAX), format!("{}ms", u64::MAX));
    }
}
