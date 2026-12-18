//! El transporte de verdad: TCP, con TLS de `rustls` y las primitivas de `aws-lc-rs`.

use crate::client::{Client, Transport};
use crate::error::Error;
use crate::options::{Options, Tls, Trust};
use kabi_wire::caps::{self, Caps};
use kabi_wire::handshake::Hello;
use kabi_wire::tls::Fingerprint;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

/// Acepta un certificado por su huella. Las firmas del saludo se comprueban igual que
/// siempre: el servidor tiene que demostrar que tiene la clave de ese certificado.
#[derive(Debug)]
struct Pinned {
    /// La huella esperada; `None` solo en [`probe`], que no envía credenciales.
    pin: Option<Fingerprint>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self.pin {
            Some(pin) if Fingerprint::of(end_entity) != pin => Err(rustls::Error::General(
                "la huella del certificado del servidor no es la esperada".to_string(),
            )),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn tls_error(e: impl ToString) -> Error {
    Error::Tls(e.to_string())
}

/// Configuración de TLS para esa forma de confiar. `None` es la de [`probe`].
fn tls_config(trust: Option<&Trust>) -> Result<Arc<ClientConfig>, Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?;
    let pinned = |pin| Arc::new(Pinned { pin, provider });
    let config = match trust {
        Some(Trust::Roots(pem)) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(pem) {
                let cert = cert.map_err(|e| Error::Usage(format!("certificado raíz: {e}")))?;
                roots
                    .add(cert)
                    .map_err(|e| Error::Usage(format!("certificado raíz: {e}")))?;
            }
            if roots.is_empty() {
                return Err(Error::Usage("no hay ningún certificado raíz".to_string()));
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        Some(Trust::Pin(pin)) => builder
            .dangerous()
            .with_custom_certificate_verifier(pinned(Some(*pin)))
            .with_no_client_auth(),
        None => builder
            .dangerous()
            .with_custom_certificate_verifier(pinned(None))
            .with_no_client_auth(),
    };
    Ok(Arc::new(config))
}

#[derive(Debug)]
enum Stream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
    /// TLS falló a medias: no queda nada que usar.
    Gone,
}

/// Conexión TCP con un servidor, en claro o con TLS.
#[derive(Debug)]
pub struct Net {
    stream: Stream,
    tls: Option<(Arc<ClientConfig>, ServerName<'static>)>,
}

fn gone() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "la conexión ya no existe")
}

impl Net {
    fn socket(&self) -> Option<&TcpStream> {
        match &self.stream {
            Stream::Plain(s) => Some(s),
            Stream::Tls(s) => Some(&s.sock),
            Stream::Gone => None,
        }
    }

    fn set_read_timeout(&self, t: Option<Duration>) -> Result<(), Error> {
        match self.socket() {
            Some(s) => s.set_read_timeout(t).map_err(|e| Error::Io(e.to_string())),
            None => Ok(()),
        }
    }

    /// El certificado que presentó el servidor, en DER.
    fn certificate(&self) -> Option<Vec<u8>> {
        match &self.stream {
            Stream::Tls(s) => Some(s.conn.peer_certificates()?.first()?.to_vec()),
            _ => None,
        }
    }
}

impl Transport for Net {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.stream {
            Stream::Plain(s) => s.read(buf),
            Stream::Tls(s) => s.read(buf),
            Stream::Gone => Err(gone()),
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        match &mut self.stream {
            Stream::Plain(s) => s.write_all(bytes),
            Stream::Tls(s) => s.write_all(bytes).and_then(|()| s.flush()),
            Stream::Gone => Err(gone()),
        }
    }

    /// Negocia TLS hasta el final antes de volver: si el certificado no vale, se sabe
    /// aquí y no se ha enviado nada por el canal.
    fn start_tls(&mut self) -> Result<(), Error> {
        let Some((config, name)) = self.tls.clone() else {
            return Err(tls_error("esta conexión no tiene TLS configurado"));
        };
        let Stream::Plain(mut sock) = std::mem::replace(&mut self.stream, Stream::Gone) else {
            return Err(tls_error("TLS ya estaba negociado"));
        };
        let mut conn = ClientConnection::new(config, name).map_err(tls_error)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut sock).map_err(tls_error)?;
        }
        self.stream = Stream::Tls(Box::new(StreamOwned::new(conn, sock)));
        Ok(())
    }

    fn secure(&self) -> bool {
        matches!(self.stream, Stream::Tls(_))
    }
}

/// Abre el socket: prueba cada dirección del nombre hasta que una responde.
fn dial(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, Error> {
    let io = |e: io::Error| Error::Io(format!("{host}:{port}: {e}"));
    let mut last = None;
    for addr in (host, port).to_socket_addrs().map_err(io)? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                s.set_nodelay(true).map_err(io)?;
                s.set_read_timeout(Some(timeout)).map_err(io)?;
                s.set_write_timeout(Some(timeout)).map_err(io)?;
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(io(last.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "el nombre no tiene direcciones")
    })))
}

/// Nombre que se le da a TLS. Con una huella fijada el nombre no se comprueba, así que
/// uno que TLS no entienda se cambia por otro cualquiera.
fn server_name(host: &str, checked: bool) -> Result<ServerName<'static>, Error> {
    match ServerName::try_from(host.to_string()) {
        Ok(name) => Ok(name),
        Err(_) if !checked => Ok(ServerName::try_from("kabidb.invalid").expect("nombre válido")),
        Err(e) => Err(Error::Usage(format!("{host}: {e}"))),
    }
}

impl Client<Net> {
    /// Conecta con el servidor de las opciones y se autentica.
    pub fn connect(options: &Options) -> Result<Self, Error> {
        options.check()?;
        let tls = match &options.tls {
            Tls::Off => None,
            Tls::Verify(trust) => Some((
                tls_config(Some(trust))?,
                server_name(&options.host, matches!(trust, Trust::Roots(_)))?,
            )),
        };
        let sock = dial(&options.host, options.port, options.connect_timeout)?;
        let net = Net {
            stream: Stream::Plain(sock),
            tls,
        };
        let mut client = Client::start(net, options)?;
        client.transport().set_read_timeout(options.read_timeout)?;
        Ok(client)
    }
}

/// Lo que se sabe de un servidor sin haberse identificado ante él.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// Huella del certificado que presentó.
    pub fingerprint: Fingerprint,
    /// Ese certificado, en DER.
    pub certificate: Vec<u8>,
    /// Versión que dijo tener.
    pub version: String,
}

/// Pregunta a un servidor por su certificado, sin enviar usuario ni contraseña. Sirve
/// para enseñar la huella a una persona la primera vez, como hace SSH: quien la
/// compara con la que imprime `kabid` y la acepta, la fija con [`Trust::Pin`].
///
/// El certificado **no se verifica**: lo que devuelve no demuestra nada hasta que
/// alguien compara la huella por otro canal.
pub fn probe(host: &str, port: u16, timeout: Duration) -> Result<Probe, Error> {
    let net = Net {
        stream: Stream::Plain(dial(host, port, timeout)?),
        tls: Some((tls_config(None)?, server_name(host, false)?)),
    };
    let mut client = Client::raw(net, 0);
    client.greet(true)?;
    client.secure(Hello {
        caps: Caps(caps::PROTOCOL_41 | caps::SSL),
        max_packet: 1 << 24,
        charset: 255,
    })?;
    let certificate = client
        .transport()
        .certificate()
        .ok_or_else(|| tls_error("el servidor no presentó ningún certificado"))?;
    Ok(Probe {
        fingerprint: Fingerprint::of(&certificate),
        certificate,
        version: client.server_version().to_string(),
    })
}
