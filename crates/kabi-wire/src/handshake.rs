//! Mensajes de la fase de conexión: el saludo del servidor, la respuesta del cliente y
//! los de cambio de método y datos de autenticación.

use crate::caps::{self, Caps};
use crate::codec::{Malformed, Reader, Res, put_lenenc, put_lenenc_bytes, put_nul, put_uint, text};

/// Bytes del reto de autenticación.
pub const NONCE: usize = 20;

/// `HandshakeV10`: lo primero que envía el servidor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake {
    /// Versión del servidor.
    pub version: String,
    /// Identificador de la conexión.
    pub connection_id: u32,
    /// Reto: bytes aleatorios, sin ceros.
    pub nonce: [u8; NONCE],
    /// Capacidades del servidor.
    pub caps: Caps,
    /// Colación por defecto (su identificador, solo el byte bajo).
    pub charset: u8,
    /// Estado del servidor.
    pub status: u16,
    /// Método de autenticación por defecto.
    pub plugin: String,
}

impl Handshake {
    /// Escribe el mensaje.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(10);
        put_nul(out, self.version.as_bytes());
        put_uint(out, u64::from(self.connection_id), 4);
        out.extend_from_slice(&self.nonce[..8]);
        out.push(0);
        put_uint(out, u64::from(self.caps.0 & 0xFFFF), 2);
        out.push(self.charset);
        put_uint(out, u64::from(self.status), 2);
        put_uint(out, u64::from(self.caps.0 >> 16), 2);
        // Longitud del reto con su cero final.
        out.push(if self.caps.has(caps::PLUGIN_AUTH) {
            NONCE as u8 + 1
        } else {
            0
        });
        out.extend_from_slice(&[0; 10]);
        out.extend_from_slice(&self.nonce[8..]);
        out.push(0);
        if self.caps.has(caps::PLUGIN_AUTH) {
            put_nul(out, self.plugin.as_bytes());
        }
    }

    /// Lee el mensaje (lo hace el cliente).
    pub fn decode(payload: &[u8]) -> Res<Self> {
        let mut r = Reader::new(payload);
        if r.u8()? != 10 {
            return Err(Malformed("versión del protocolo desconocida"));
        }
        let version = text(r.nul_bytes()?)?;
        let connection_id = r.u32()?;
        let mut nonce = [0u8; NONCE];
        nonce[..8].copy_from_slice(r.take(8)?);
        r.take(1)?;
        let low = r.u16()?;
        let charset = r.u8()?;
        let status = r.u16()?;
        let high = r.u16()?;
        let caps = Caps(u32::from(low) | u32::from(high) << 16);
        let len = usize::from(r.u8()?);
        r.take(10)?;
        // La segunda parte ocupa al menos 13 bytes; solo valen los 12 del reto.
        let second = r.take(len.saturating_sub(8).max(13))?;
        nonce[8..].copy_from_slice(&second[..12]);
        let plugin = if caps.has(caps::PLUGIN_AUTH) {
            text(r.nul_bytes()?)?
        } else {
            String::new()
        };
        Ok(Handshake {
            version,
            connection_id,
            nonce,
            caps,
            charset,
            status,
            plugin,
        })
    }
}

/// Principio común de `SSLRequest` y `HandshakeResponse41`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    /// Capacidades que el cliente quiere usar.
    pub caps: Caps,
    /// Tamaño máximo de mensaje que el cliente acepta.
    pub max_packet: u32,
    /// Colación del cliente (byte bajo).
    pub charset: u8,
}

impl Hello {
    fn encode(&self, out: &mut Vec<u8>) {
        put_uint(out, u64::from(self.caps.0), 4);
        put_uint(out, u64::from(self.max_packet), 4);
        out.push(self.charset);
        out.extend_from_slice(&[0; 23]);
    }

    fn decode(r: &mut Reader<'_>) -> Res<Self> {
        let caps = Caps(r.u32()?);
        if !caps.has(caps::PROTOCOL_41) {
            return Err(Malformed("el cliente no habla el protocolo 4.1"));
        }
        let max_packet = r.u32()?;
        let charset = r.u8()?;
        r.take(23)?;
        Ok(Hello {
            caps,
            max_packet,
            charset,
        })
    }

    /// Escribe un `SSLRequest`: el cliente pide pasar a TLS antes de identificarse.
    pub fn encode_ssl_request(&self, out: &mut Vec<u8>) {
        self.encode(out);
    }

    /// `Some` si el mensaje es un `SSLRequest`: 32 bytes con `CLIENT_SSL`.
    pub fn decode_ssl_request(payload: &[u8]) -> Res<Option<Self>> {
        let mut r = Reader::new(payload);
        let hello = Hello::decode(&mut r)?;
        Ok((r.is_empty() && hello.caps.has(caps::SSL)).then_some(hello))
    }
}

/// `HandshakeResponse41`: quién es el cliente y su respuesta al reto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Capacidades, tamaño de mensaje y colación.
    pub hello: Hello,
    /// Usuario.
    pub user: String,
    /// Respuesta del método de autenticación.
    pub auth: Vec<u8>,
    /// Esquema inicial (`CLIENT_CONNECT_WITH_DB`).
    pub database: Option<String>,
    /// Método que usó el cliente (`CLIENT_PLUGIN_AUTH`).
    pub plugin: Option<String>,
    /// Atributos de la conexión (`CLIENT_CONNECT_ATTRS`).
    pub attrs: Vec<(String, String)>,
    /// Nivel de compresión zstd (`CLIENT_ZSTD_COMPRESSION_ALGORITHM`).
    pub zstd_level: Option<u8>,
}

impl Response {
    /// Escribe el mensaje (lo hace el cliente). Las capacidades deciden qué campos van.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let caps = self.hello.caps;
        self.hello.encode(out);
        put_nul(out, self.user.as_bytes());
        if caps.has(caps::PLUGIN_AUTH_LENENC_CLIENT_DATA) {
            put_lenenc_bytes(out, &self.auth);
        } else {
            out.push(self.auth.len() as u8);
            out.extend_from_slice(&self.auth);
        }
        if caps.has(caps::CONNECT_WITH_DB) {
            put_nul(out, self.database.as_deref().unwrap_or("").as_bytes());
        }
        if caps.has(caps::PLUGIN_AUTH) {
            put_nul(out, self.plugin.as_deref().unwrap_or("").as_bytes());
        }
        if caps.has(caps::CONNECT_ATTRS) {
            let mut all = Vec::new();
            for (k, v) in &self.attrs {
                put_lenenc_bytes(&mut all, k.as_bytes());
                put_lenenc_bytes(&mut all, v.as_bytes());
            }
            put_lenenc_bytes(out, &all);
        }
        if caps.has(caps::ZSTD_COMPRESSION_ALGORITHM) {
            out.push(self.zstd_level.unwrap_or(0));
        }
    }

    /// Lee el mensaje.
    pub fn decode(payload: &[u8]) -> Res<Self> {
        let mut r = Reader::new(payload);
        let hello = Hello::decode(&mut r)?;
        let caps = hello.caps;
        let user = text(r.nul_bytes()?)?;
        let auth = if caps.has(caps::PLUGIN_AUTH_LENENC_CLIENT_DATA) {
            r.lenenc_bytes()?.to_vec()
        } else {
            let n = usize::from(r.u8()?);
            r.take(n)?.to_vec()
        };
        let database = match caps.has(caps::CONNECT_WITH_DB) {
            true => Some(text(r.nul_bytes()?)?),
            false => None,
        };
        let plugin = match caps.has(caps::PLUGIN_AUTH) {
            true => Some(text(r.nul_bytes()?)?),
            false => None,
        };
        let mut attrs = Vec::new();
        if caps.has(caps::CONNECT_ATTRS) {
            let mut all = Reader::new(r.lenenc_bytes()?);
            while !all.is_empty() {
                let k = text(all.lenenc_bytes()?)?;
                let v = text(all.lenenc_bytes()?)?;
                attrs.push((k, v));
            }
        }
        let zstd_level = match caps.has(caps::ZSTD_COMPRESSION_ALGORITHM) {
            true => Some(r.u8()?),
            false => None,
        };
        Ok(Response {
            hello,
            user,
            auth,
            database,
            plugin,
            attrs,
            zstd_level,
        })
    }
}

/// `AuthSwitchRequest`: el servidor pide usar otro método, con un reto nuevo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSwitch {
    /// Método.
    pub plugin: String,
    /// Datos del método (su reto).
    pub data: Vec<u8>,
}

impl AuthSwitch {
    /// Escribe el mensaje.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(0xFE);
        put_nul(out, self.plugin.as_bytes());
        out.extend_from_slice(&self.data);
    }

    /// Lee el mensaje.
    pub fn decode(payload: &[u8]) -> Res<Self> {
        let mut r = Reader::new(payload);
        if r.u8()? != 0xFE {
            return Err(Malformed("no es un cambio de método"));
        }
        let plugin = text(r.nul_bytes()?)?;
        Ok(AuthSwitch {
            plugin,
            data: r.rest().to_vec(),
        })
    }
}

/// Escribe un `AuthMoreData`: datos del método de autenticación del servidor.
pub fn encode_more_data(data: &[u8], out: &mut Vec<u8>) {
    out.push(0x01);
    out.extend_from_slice(data);
}

/// Datos de un `AuthMoreData`.
pub fn decode_more_data(payload: &[u8]) -> Res<&[u8]> {
    match payload.split_first() {
        Some((0x01, data)) => Ok(data),
        _ => Err(Malformed("no son datos de autenticación")),
    }
}

/// Escribe un entero con longitud delante (para quien arma mensajes a mano).
pub fn lenenc(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    put_lenenc(&mut out, v);
    out
}
