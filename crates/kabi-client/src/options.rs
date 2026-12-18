//! Con qué se abre una conexión.

use crate::error::Error;
use kabi_wire::tls::Fingerprint;
use std::fmt;
use std::time::Duration;
use zeroize::Zeroizing;

/// Bytes que puede ocupar un resultado si no se dice otra cosa: 64 MiB.
pub const DEFAULT_MAX_RESULT: usize = 64 << 20;

/// Una contraseña. Se borra de la memoria al soltarla y nunca se imprime.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Password(Zeroizing<String>);

impl Password {
    /// La contraseña `text`.
    pub fn new(text: impl Into<String>) -> Self {
        Password(Zeroizing::new(text.into()))
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(***)")
    }
}

impl From<&str> for Password {
    fn from(text: &str) -> Self {
        Password::new(text)
    }
}

impl From<String> for Password {
    fn from(text: String) -> Self {
        Password::new(text)
    }
}

/// En qué se basa la confianza en el servidor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// Certificados raíz en PEM. El certificado del servidor tiene que venir de uno de
    /// ellos y valer para el nombre al que se conecta.
    Roots(Vec<u8>),
    /// La huella SHA-256 del certificado del servidor, como la de una clave de SSH. El
    /// nombre no se comprueba: la huella ya dice qué clave es.
    Pin(Fingerprint),
}

/// Cifrado de la conexión.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tls {
    /// TLS, y el servidor demuestra quién es. Es lo normal.
    Verify(Trust),
    /// Sin cifrar. Hay que pedirlo, y aun así la contraseña nunca viaja: solo entra una
    /// cuenta que ya entró antes por TLS, o que no tiene contraseña.
    Off,
}

/// Opciones de una conexión.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Nombre o dirección del servidor.
    pub host: String,
    /// Puerto (3306).
    pub port: u16,
    /// Usuario.
    pub user: String,
    /// Contraseña.
    pub password: Password,
    /// Esquema inicial.
    pub database: Option<String>,
    /// Cifrado y confianza.
    pub tls: Tls,
    /// Tiempo para conectar y autenticarse (10 s).
    pub connect_timeout: Duration,
    /// Tiempo que se espera una respuesta; `None` es sin límite.
    pub read_timeout: Option<Duration>,
    /// Bytes que puede ocupar un resultado en memoria (64 MiB). Un resultado mayor es
    /// un error, no una reserva de memoria.
    pub max_result: usize,
    /// Nombre del programa, para que el servidor sepa quién se conecta.
    pub program: String,
}

impl Options {
    /// Opciones para entrar en `host` como `user`, con lo demás por defecto.
    pub fn new(
        host: impl Into<String>,
        user: impl Into<String>,
        password: impl Into<Password>,
        tls: Tls,
    ) -> Self {
        Options {
            host: host.into(),
            port: 3306,
            user: user.into(),
            password: password.into(),
            database: None,
            tls,
            connect_timeout: Duration::from_secs(10),
            read_timeout: None,
            max_result: DEFAULT_MAX_RESULT,
            program: "kabi-client".to_string(),
        }
    }

    /// Comprueba lo que se puede comprobar sin red. Un byte nulo en un nombre cortaría
    /// el campo y dejaría el resto como si fuera otro.
    pub(crate) fn check(&self) -> Result<(), Error> {
        let fields = [
            ("el usuario", Some(&self.user)),
            ("el esquema", self.database.as_ref()),
            ("el nombre del programa", Some(&self.program)),
        ];
        for (what, text) in fields {
            if text.is_some_and(|t| t.contains('\0')) {
                return Err(Error::Usage(format!("{what} no puede llevar un byte nulo")));
            }
        }
        if self.user.is_empty() {
            return Err(Error::Usage("falta el usuario".to_string()));
        }
        Ok(())
    }
}
