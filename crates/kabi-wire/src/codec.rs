//! Enteros y cadenas del protocolo: de ancho fijo, con longitud delante (*lenenc*),
//! terminadas en cero o hasta el final del mensaje. Todo en little-endian.

use std::fmt;

/// El mensaje no tiene la forma que debería.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mensaje mal formado: {}", self.0)
    }
}

impl std::error::Error for Malformed {}

/// Resultado de leer.
pub type Res<T> = Result<T, Malformed>;

/// Lector de un mensaje. Nunca lee más allá de su final.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Lector sobre `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }

    /// Bytes que quedan.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// `true` si no queda nada.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Los `n` bytes siguientes.
    pub fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        if self.buf.len() < n {
            return Err(Malformed("faltan bytes"));
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }

    /// Entero de `n` bytes (de 1 a 8).
    pub fn uint(&mut self, n: usize) -> Res<u64> {
        let mut v = [0u8; 8];
        v[..n].copy_from_slice(self.take(n)?);
        Ok(u64::from_le_bytes(v))
    }

    /// Entero de 1 byte.
    pub fn u8(&mut self) -> Res<u8> {
        Ok(self.uint(1)? as u8)
    }

    /// Entero de 2 bytes.
    pub fn u16(&mut self) -> Res<u16> {
        Ok(self.uint(2)? as u16)
    }

    /// Entero de 4 bytes.
    pub fn u32(&mut self) -> Res<u32> {
        Ok(self.uint(4)? as u32)
    }

    /// Entero con longitud delante. `0xFB` (el `NULL` de una fila) y `0xFF` no lo son.
    pub fn lenenc(&mut self) -> Res<u64> {
        match self.u8()? {
            n @ 0..=0xFA => Ok(u64::from(n)),
            0xFC => self.uint(2),
            0xFD => self.uint(3),
            0xFE => self.uint(8),
            _ => Err(Malformed("entero con longitud no válido")),
        }
    }

    /// Bytes con su longitud delante.
    pub fn lenenc_bytes(&mut self) -> Res<&'a [u8]> {
        let n = self.lenenc()?;
        let n = usize::try_from(n).map_err(|_| Malformed("longitud demasiado grande"))?;
        self.take(n)
    }

    /// Bytes hasta un cero, que se consume.
    pub fn nul_bytes(&mut self) -> Res<&'a [u8]> {
        let n = self
            .buf
            .iter()
            .position(|b| *b == 0)
            .ok_or(Malformed("falta el cero final"))?;
        let s = self.take(n)?;
        self.take(1)?;
        Ok(s)
    }

    /// Todo lo que queda.
    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.buf)
    }
}

/// Texto UTF-8 de unos bytes.
pub fn text(bytes: &[u8]) -> Res<String> {
    String::from_utf8(bytes.to_vec()).map_err(|_| Malformed("texto que no es UTF-8"))
}

/// Escribe un entero de `n` bytes.
pub fn put_uint(out: &mut Vec<u8>, v: u64, n: usize) {
    out.extend_from_slice(&v.to_le_bytes()[..n]);
}

/// Escribe un entero con longitud delante.
pub fn put_lenenc(out: &mut Vec<u8>, v: u64) {
    match v {
        0..=0xFA => out.push(v as u8),
        0xFB..=0xFFFF => {
            out.push(0xFC);
            put_uint(out, v, 2);
        }
        0x1_0000..=0xFF_FFFF => {
            out.push(0xFD);
            put_uint(out, v, 3);
        }
        _ => {
            out.push(0xFE);
            put_uint(out, v, 8);
        }
    }
}

/// Escribe unos bytes con su longitud delante.
pub fn put_lenenc_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_lenenc(out, b.len() as u64);
    out.extend_from_slice(b);
}

/// Escribe unos bytes terminados en cero. No pueden llevar ceros dentro.
pub fn put_nul(out: &mut Vec<u8>, b: &[u8]) {
    debug_assert!(
        !b.contains(&0),
        "un cero dentro de una cadena terminada en cero"
    );
    out.extend_from_slice(b);
    out.push(0);
}
