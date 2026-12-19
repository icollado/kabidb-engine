//! Paquetes: cada mensaje viaja en uno o más paquetes de tres bytes de longitud, uno de
//! secuencia y hasta 16 MiB − 1 de contenido. Un mensaje que llena un paquete sigue en
//! el siguiente, y termina con uno más corto (vacío si hace falta).

/// Contenido máximo de un paquete.
pub const MAX_PAYLOAD: usize = 0xFF_FFFF;

/// Escribe `message` como paquetes a partir de la secuencia `seq`, que avanza.
pub fn write_message(message: &[u8], seq: &mut u8, out: &mut Vec<u8>) {
    let mut rest = message;
    loop {
        let n = rest.len().min(MAX_PAYLOAD);
        out.extend_from_slice(&(n as u32).to_le_bytes()[..3]);
        out.push(*seq);
        *seq = seq.wrapping_add(1);
        out.extend_from_slice(&rest[..n]);
        rest = &rest[n..];
        if n < MAX_PAYLOAD {
            return;
        }
    }
}

/// Por qué no se puede seguir leyendo de una conexión.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// El paquete no lleva la secuencia que toca (`ER_NET_PACKETS_OUT_OF_ORDER`, 1156).
    Sequence {
        /// La que tocaba.
        expected: u8,
        /// La que llegó.
        got: u8,
    },
    /// El mensaje pasa del máximo (`ER_NET_PACKET_TOO_LARGE`, 1153).
    TooLarge,
}

/// Reúne los bytes que llegan en mensajes completos.
#[derive(Debug)]
pub struct Framer {
    buf: Vec<u8>,
    /// Paquetes ya leídos de un mensaje que sigue.
    message: Vec<u8>,
    limit: usize,
}

impl Framer {
    /// Lector que no admite mensajes de más de `limit` bytes.
    pub fn new(limit: usize) -> Self {
        Framer {
            buf: Vec::new(),
            message: Vec::new(),
            limit,
        }
    }

    /// Cambia el máximo (tras autenticarse el cliente se admite más).
    pub fn set_limit(&mut self, limit: usize) {
        self.limit = limit;
    }

    /// Añade bytes recibidos.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Saca los bytes recibidos que aún no se han leído como paquetes. Tras un
    /// `SSLRequest` son del saludo TLS: no son del protocolo y no se interpretan.
    pub fn take_buffered(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    /// Bytes recibidos que aún no forman un mensaje.
    pub fn pending(&self) -> usize {
        self.buf.len() + self.message.len()
    }

    /// El siguiente mensaje, sin sacarlo, si ya está entero en un solo paquete con la
    /// secuencia `seq`. No consume ni comprueba nada: los errores los da [`Framer::next`]
    /// cuando se lea de verdad.
    pub fn peek(&self, seq: u8) -> Option<&[u8]> {
        if !self.message.is_empty() || self.buf.len() < 4 {
            return None;
        }
        let n = usize::from(self.buf[0])
            | usize::from(self.buf[1]) << 8
            | usize::from(self.buf[2]) << 16;
        if self.buf[3] != seq || n >= MAX_PAYLOAD || n > self.limit {
            return None;
        }
        self.buf.get(4..4 + n)
    }

    /// El siguiente mensaje completo, si lo hay. Comprueba y avanza la secuencia. El
    /// tamaño se comprueba con la cabecera, antes de esperar el contenido.
    pub fn next(&mut self, seq: &mut u8) -> Result<Option<Vec<u8>>, FrameError> {
        loop {
            if self.buf.len() < 4 {
                return Ok(None);
            }
            let n = usize::from(self.buf[0])
                | usize::from(self.buf[1]) << 8
                | usize::from(self.buf[2]) << 16;
            if self.buf[3] != *seq {
                return Err(FrameError::Sequence {
                    expected: *seq,
                    got: self.buf[3],
                });
            }
            if self.message.len() + n > self.limit {
                return Err(FrameError::TooLarge);
            }
            if self.buf.len() < 4 + n {
                return Ok(None);
            }
            self.message.extend_from_slice(&self.buf[4..4 + n]);
            self.buf.drain(..4 + n);
            *seq = seq.wrapping_add(1);
            if n < MAX_PAYLOAD {
                return Ok(Some(std::mem::take(&mut self.message)));
            }
        }
    }
}
