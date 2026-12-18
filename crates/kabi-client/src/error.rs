//! Errores del driver.

use std::fmt;

/// Por qué falló una llamada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// La llamada está mal hecha: una opción que no vale o parámetros que no casan. No
    /// se envió nada y la conexión sigue sirviendo.
    Usage(String),
    /// La red falló o el servidor cerró. La conexión queda rota.
    Io(String),
    /// TLS no se pudo negociar o el certificado no es el esperado.
    Tls(String),
    /// El servidor envió algo que no es del protocolo. La conexión queda rota.
    Protocol(String),
    /// El servidor rechazó la orden. La conexión sigue sirviendo.
    Server {
        /// Código de MySQL.
        code: u16,
        /// `SQLSTATE`.
        state: String,
        /// Mensaje.
        message: String,
    },
    /// El driver se negó a hacer algo inseguro que el servidor pedía.
    Refused(Refusal),
    /// La respuesta pasa del límite de memoria del cliente. La conexión queda rota.
    TooLarge,
    /// La conexión ya estaba rota por un error anterior.
    Closed,
}

/// Lo que el driver no hace aunque el servidor lo pida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Se exige TLS y el servidor no lo ofrece.
    NoTls,
    /// El servidor pide la contraseña y el canal no está cifrado.
    PasswordWithoutTls,
    /// El servidor quiere un método de autenticación que no es
    /// `caching_sha2_password`.
    AuthMethod(String),
    /// El servidor pide un fichero del cliente (`LOCAL INFILE`).
    LocalFile,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(m) => write!(f, "{m}"),
            Error::Io(m) => write!(f, "red: {m}"),
            Error::Tls(m) => write!(f, "TLS: {m}"),
            Error::Protocol(m) => write!(f, "protocolo: {m}"),
            Error::Server {
                code,
                state,
                message,
            } => write!(f, "error {code} ({state}): {message}"),
            Error::Refused(r) => write!(f, "{r}"),
            Error::TooLarge => f.write_str("la respuesta pasa del límite de memoria del cliente"),
            Error::Closed => f.write_str("la conexión está cerrada por un error anterior"),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NoTls => f.write_str("el servidor no ofrece TLS y la conexión lo exige"),
            Refusal::PasswordWithoutTls => {
                f.write_str("el servidor pide la contraseña y el canal no está cifrado")
            }
            Refusal::AuthMethod(m) => write!(
                f,
                "el servidor pide el método de autenticación `{m}`: solo se admite \
                 caching_sha2_password"
            ),
            Refusal::LocalFile => f.write_str("el servidor pide un fichero del cliente"),
        }
    }
}

impl std::error::Error for Error {}
