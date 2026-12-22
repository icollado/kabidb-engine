//! `kabid` como servicio de Windows (hito 10b).
//!
//! El servicio corre con su cuenta virtual, `NT SERVICE\<nombre>`: no es
//! administradora, no tiene contraseña y solo existe para este servicio. El directorio
//! del nodo se deja para ella, `SYSTEM` y los administradores.

use crate::{log, option, serve};
use kabi_server::acl;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

const DEFAULT_NAME: &str = "KabiDB";

/// Nombre y directorio con los que el gestor de servicios arrancó el proceso.
static STARTED: OnceLock<(String, PathBuf)> = OnceLock::new();

/// El nombre del servicio: letras, cifras, `_` y `-`, para que no pueda colar nada en
/// las órdenes que se dan a `sc`.
pub(crate) fn name_of(args: &[String]) -> Result<String, String> {
    let name = option(args, "--name").unwrap_or_else(|| DEFAULT_NAME.to_string());
    let valid = !name.is_empty()
        && name.len() <= 80
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    match valid {
        true => Ok(name),
        false => {
            Err("el nombre del servicio solo puede llevar letras, cifras, `_` y `-`".to_string())
        }
    }
}

/// Ejecuta `sc.exe` con esos argumentos.
fn sc(args: &[&str]) -> Result<(), String> {
    let out = acl::tool("sc.exe")
        .args(args)
        .output()
        .map_err(|e| format!("sc: {e}"))?;
    match out.status.success() {
        true => Ok(()),
        false => Err(format!(
            "sc {}: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&out.stdout).trim()
        )),
    }
}

fn install(args: &[String]) -> Result<(), String> {
    let name = name_of(args)?;
    let dir = PathBuf::from(option(args, "--dir").ok_or("falta --dir <directorio>")?);
    // Ruta completa, sin el prefijo `\\?\` que añade `canonicalize`.
    let dir = std::path::absolute(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !dir.join("data").join("control.kdb").exists() {
        return Err(format!(
            "{} no es un nodo: use `kabid init` antes",
            dir.display()
        ));
    }
    let (exe, dir_text) = (
        std::env::current_exe().map_err(|e| e.to_string())?,
        dir.display().to_string(),
    );
    if dir_text.contains('"') || exe.display().to_string().contains('"') {
        return Err("las rutas no pueden llevar comillas".to_string());
    }
    let bin = format!(
        "\"{}\" service run --name {name} --dir \"{dir_text}\"",
        exe.display()
    );
    let account = format!("NT SERVICE\\{name}");
    sc(&[
        "create",
        &name,
        "binPath=",
        &bin,
        "start=",
        "auto",
        "obj=",
        &account,
        "DisplayName=",
        "KabiDB",
    ])?;
    sc(&["description", &name, "KabiDB, servidor de base de datos"])?;
    // Su identificador de servicio entra en su testigo: es a quien se da el directorio.
    sc(&["sidtype", &name, "unrestricted"])?;
    // Si se cae, se vuelve a arrancar a los cinco segundos.
    sc(&[
        "failure",
        &name,
        "reset=",
        "86400",
        "actions=",
        "restart/5000/restart/5000/restart/5000",
    ])?;
    let sid = acl::service_sid(&name).map_err(|e| e.to_string())?;
    acl::restrict_for(&dir, true, &sid).map_err(|e| format!("{dir_text}: {e}"))?;
    println!("Servicio {name} registrado con la cuenta {account}.");
    println!("El directorio {dir_text} queda solo para esa cuenta, SYSTEM y los administradores.");
    println!("Para arrancarlo: sc start {name}");
    Ok(())
}

fn uninstall(args: &[String]) -> Result<(), String> {
    let name = name_of(args)?;
    // Puede que ya esté parado.
    let _ = sc(&["stop", &name]);
    sc(&["delete", &name])?;
    println!("Servicio {name} eliminado. El directorio del nodo no se ha tocado.");
    Ok(())
}

fn status(state: ServiceState, exit: u32) -> ServiceStatus {
    let running = state == ServiceState::Running;
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: match running {
            true => ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            false => ServiceControlAccept::empty(),
        },
        exit_code: match exit {
            0 => ServiceExitCode::Win32(0),
            n => ServiceExitCode::ServiceSpecific(n),
        },
        checkpoint: 0,
        wait_hint: Duration::from_secs(120),
        process_id: None,
    }
}

/// Lo que ejecuta el gestor de servicios.
fn service_main(_arguments: Vec<OsString>) {
    let Some((name, dir)) = STARTED.get() else {
        return;
    };
    // La orden de parar puede llegar antes de que el servidor escuche.
    let asked = Arc::new(AtomicBool::new(false));
    let stop: Arc<Mutex<Option<Arc<AtomicBool>>>> = Arc::new(Mutex::new(None));
    let (asked_by_handler, stop_for_handler) = (asked.clone(), stop.clone());
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            asked_by_handler.store(true, Ordering::Relaxed);
            if let Some(s) = stop_for_handler
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                s.store(true, Ordering::Relaxed);
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let handle = match service_control_handler::register(name, handler) {
        Ok(h) => h,
        Err(e) => return log::line(&format!("no se pudo registrar el servicio: {e}")),
    };
    let _ = handle.set_service_status(status(ServiceState::StartPending, 0));
    let result = serve(dir, |server_stop| {
        if asked.load(Ordering::Relaxed) {
            server_stop.store(true, Ordering::Relaxed);
        }
        *stop.lock().unwrap_or_else(|e| e.into_inner()) = Some(server_stop);
        handle
            .set_service_status(status(ServiceState::Running, 0))
            .map_err(|e| e.to_string())
    });
    let exit = match result {
        Ok(()) => 0,
        Err(e) => {
            log::line(&e);
            1
        }
    };
    let _ = handle.set_service_status(status(ServiceState::Stopped, exit));
}

define_windows_service!(ffi_service_main, service_main);

/// Arrancado por el gestor de servicios: el registro va a `kabid.log`, dentro del nodo.
fn run(args: &[String]) -> Result<(), String> {
    let name = name_of(args)?;
    let dir = PathBuf::from(option(args, "--dir").ok_or("falta --dir <directorio>")?);
    log_to(&dir)?;
    let _ = STARTED.set((name.clone(), dir));
    service_dispatcher::start(name, ffi_service_main).map_err(|e| {
        format!("`kabid service run` lo arranca el gestor de servicios de Windows: {e}")
    })
}

fn log_to(dir: &Path) -> Result<(), String> {
    let path = dir.join("kabid.log");
    log::to_file(&path).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn command(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("install") => install(&args[1..]),
        Some("uninstall") => uninstall(&args[1..]),
        Some("run") => run(&args[1..]),
        _ => {
            Err("use `kabid service install`, `kabid service uninstall` o vea `kabid`".to_string())
        }
    }
}
