//! Definición de una columna de un resultado (`ColumnDefinition41`).

use crate::codec::{Malformed, Reader, Res, put_lenenc_bytes, put_uint, text};

/// Tipos del protocolo (`MYSQL_TYPE_*`).
pub mod ty {
    pub const DECIMAL: u8 = 0;
    pub const TINY: u8 = 1;
    pub const SHORT: u8 = 2;
    pub const LONG: u8 = 3;
    pub const FLOAT: u8 = 4;
    pub const DOUBLE: u8 = 5;
    pub const NULL: u8 = 6;
    pub const TIMESTAMP: u8 = 7;
    pub const LONGLONG: u8 = 8;
    pub const INT24: u8 = 9;
    pub const DATE: u8 = 10;
    pub const TIME: u8 = 11;
    pub const DATETIME: u8 = 12;
    pub const YEAR: u8 = 13;
    pub const VARCHAR: u8 = 15;
    pub const BIT: u8 = 16;
    pub const JSON: u8 = 245;
    pub const NEWDECIMAL: u8 = 246;
    pub const ENUM: u8 = 247;
    pub const SET: u8 = 248;
    pub const TINY_BLOB: u8 = 249;
    pub const MEDIUM_BLOB: u8 = 250;
    pub const LONG_BLOB: u8 = 251;
    pub const BLOB: u8 = 252;
    pub const VAR_STRING: u8 = 253;
    pub const STRING: u8 = 254;
    pub const GEOMETRY: u8 = 255;
}

/// Marcas de una columna.
pub mod flag {
    pub const NOT_NULL: u16 = 1;
    pub const PRI_KEY: u16 = 1 << 1;
    pub const UNIQUE_KEY: u16 = 1 << 2;
    pub const MULTIPLE_KEY: u16 = 1 << 3;
    pub const BLOB: u16 = 1 << 4;
    pub const UNSIGNED: u16 = 1 << 5;
    pub const BINARY: u16 = 1 << 7;
    pub const AUTO_INCREMENT: u16 = 1 << 9;
}

/// Colación `binary`: la de las columnas que no son texto.
pub const CHARSET_BINARY: u16 = 63;
/// `utf8mb4_0900_ai_ci`.
pub const CHARSET_UTF8MB4: u16 = 255;

/// Columna de un resultado.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Column {
    /// Esquema.
    pub schema: String,
    /// Tabla o alias.
    pub table: String,
    /// Tabla real.
    pub org_table: String,
    /// Nombre o alias.
    pub name: String,
    /// Nombre real.
    pub org_name: String,
    /// Colación.
    pub charset: u16,
    /// Anchura máxima.
    pub length: u32,
    /// Tipo ([`ty`]).
    pub ty: u8,
    /// Marcas ([`flag`]).
    pub flags: u16,
    /// Decimales; en una fecha u hora, los de sus segundos.
    pub decimals: u8,
}

impl Column {
    /// Escribe la definición.
    pub fn encode(&self, out: &mut Vec<u8>) {
        put_lenenc_bytes(out, b"def");
        for s in [
            &self.schema,
            &self.table,
            &self.org_table,
            &self.name,
            &self.org_name,
        ] {
            put_lenenc_bytes(out, s.as_bytes());
        }
        out.push(0x0C);
        put_uint(out, u64::from(self.charset), 2);
        put_uint(out, u64::from(self.length), 4);
        out.push(self.ty);
        put_uint(out, u64::from(self.flags), 2);
        out.push(self.decimals);
        out.extend_from_slice(&[0, 0]);
    }

    /// Lee la definición.
    pub fn decode(payload: &[u8]) -> Res<Self> {
        let mut r = Reader::new(payload);
        if r.lenenc_bytes()? != b"def" {
            return Err(Malformed("catálogo desconocido"));
        }
        let mut names = [(); 5].map(|()| String::new());
        for n in &mut names {
            *n = text(r.lenenc_bytes()?)?;
        }
        let [schema, table, org_table, name, org_name] = names;
        if r.lenenc()? != 0x0C {
            return Err(Malformed("longitud de los campos fijos"));
        }
        let charset = r.u16()?;
        let length = r.u32()?;
        let ty = r.u8()?;
        let flags = r.u16()?;
        let decimals = r.u8()?;
        r.take(2)?;
        Ok(Column {
            schema,
            table,
            org_table,
            name,
            org_name,
            charset,
            length,
            ty,
            flags,
            decimals,
        })
    }
}
