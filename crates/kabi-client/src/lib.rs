//! Driver Rust de KabiDB (la usa también el cliente de escritorio). Ver "Hito 9a" en el
//! documento de diseño.
//!
//! Habla el protocolo de MySQL 8.4 con el códec de `kabi-wire`. Es síncrono y no tiene
//! hilos: una [`Client`] es una conexión, y cada llamada envía una orden y lee su
//! respuesta.
//!
//! **El servidor no es de fiar hasta que demuestra quién es.** Las reglas del driver:
//!
//! 1. TLS verificado es lo normal. Si se exige y el servidor no lo ofrece, no se envía
//!    nada: ni el nombre del usuario.
//! 2. Se confía en un certificado raíz (con comprobación del nombre) o en la huella
//!    SHA-256 del certificado del nodo. No existe «cifrar sin verificar».
//! 3. Sin TLS la contraseña nunca viaja: solo la respuesta al reto.
//! 4. Solo `caching_sha2_password`. Un servidor que pide otro método es rechazado.
//! 5. `LOCAL INFILE` no existe: un servidor no puede pedir ficheros del cliente.
//! 6. Todo lo que llega tiene límite: mensajes, columnas y bytes de un resultado.
//! 7. Tras un error de red o de protocolo la conexión queda rota y no se reutiliza.
//! 8. El driver no guarda la contraseña y borra las copias que hace al enviarla.
//!
//! ```no_run
//! use kabi_client::{Client, Options, Tls, Trust};
//!
//! let pin = "SHA256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
//! let tls = Tls::Verify(Trust::Pin(pin.parse().unwrap()));
//! let options = Options::new("127.0.0.1", "root", "la contraseña", tls);
//! let mut db = Client::connect(&options).unwrap();
//! let out = db.query("SELECT 1").unwrap();
//! assert_eq!(out.rows.len(), 1);
//! ```

mod client;
mod error;
mod net;
mod options;

pub use client::{Client, MAX_COLUMNS, Outcome, Statement, Transport};
pub use error::{Error, Refusal};
/// Los tipos de los valores: fechas, decimales y cómo se escriben.
pub use kabi_types as types;
pub use kabi_types::Value;
pub use kabi_wire::column::Column;
pub use kabi_wire::tls::{BadFingerprint, Fingerprint};
pub use net::{Net, Probe, probe};
pub use options::{DEFAULT_MAX_RESULT, Options, Password, Tls, Trust};
