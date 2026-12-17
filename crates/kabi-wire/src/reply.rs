//! Respuestas genéricas del servidor: `OK`, `ERR` y `EOF`.

use crate::caps::{self, Caps, status};
use crate::codec::{Malformed, Reader, Res, put_lenenc, put_lenenc_bytes, put_uint, text};

/// `OK_Packet`. Con `CLIENT_DEPRECATE_EOF` también cierra un resultado, con cabecera
/// `0xFE`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ok {
    /// Cierra un resultado (cabecera `0xFE` en vez de `0x00`).
    pub eof: bool,
    /// Filas afectadas.
    pub affected: u64,
    /// Último valor `AUTO_INCREMENT` generado.
    pub last_insert_id: u64,
    /// Estado del servidor.
    pub status: u16,
    /// Avisos.
    pub warnings: u16,
    /// Texto para la persona.
    pub info: String,
    /// Cambios de estado de la sesión (`CLIENT_SESSION_TRACK`): tipo y datos.
    pub session: Vec<(u8, Vec<u8>)>,
}

/// `ERR_Packet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Código de MySQL.
    pub code: u16,
    /// `SQLSTATE`.
    pub state: [u8; 5],
    /// Mensaje.
    pub message: String,
}

/// `EOF_Packet`: fin de las columnas o de las filas para un cliente sin
/// `CLIENT_DEPRECATE_EOF`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Eof {
    /// Avisos.
    pub warnings: u16,
    /// Estado del servidor.
    pub status: u16,
}

/// Una respuesta genérica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Ok(Ok),
    Error(Error),
    Eof(Eof),
}

impl Ok {
    /// Escribe el mensaje.
    pub fn encode(&self, caps: Caps, out: &mut Vec<u8>) {
        out.push(if self.eof { 0xFE } else { 0x00 });
        put_lenenc(out, self.affected);
        put_lenenc(out, self.last_insert_id);
        put_uint(out, u64::from(self.status), 2);
        put_uint(out, u64::from(self.warnings), 2);
        if !caps.has(caps::SESSION_TRACK) {
            out.extend_from_slice(self.info.as_bytes());
            return;
        }
        let changed = self.status & status::SESSION_STATE_CHANGED != 0;
        if changed || !self.info.is_empty() {
            put_lenenc_bytes(out, self.info.as_bytes());
        }
        if changed {
            let mut all = Vec::new();
            for (kind, data) in &self.session {
                all.push(*kind);
                put_lenenc_bytes(&mut all, data);
            }
            put_lenenc_bytes(out, &all);
        }
    }

    fn decode(payload: &[u8], caps: Caps) -> Res<Self> {
        let mut r = Reader::new(payload);
        let eof = r.u8()? == 0xFE;
        let affected = r.lenenc()?;
        let last_insert_id = r.lenenc()?;
        let status = r.u16()?;
        let warnings = r.u16()?;
        let mut ok = Ok {
            eof,
            affected,
            last_insert_id,
            status,
            warnings,
            ..Ok::default()
        };
        if !caps.has(caps::SESSION_TRACK) {
            ok.info = text(r.rest())?;
            return Result::Ok(ok);
        }
        let changed = status & status::SESSION_STATE_CHANGED != 0;
        if !r.is_empty() {
            ok.info = text(r.lenenc_bytes()?)?;
        }
        if changed {
            let mut all = Reader::new(r.lenenc_bytes()?);
            while !all.is_empty() {
                let kind = all.u8()?;
                ok.session.push((kind, all.lenenc_bytes()?.to_vec()));
            }
        }
        Result::Ok(ok)
    }
}

impl Error {
    /// Error con el `SQLSTATE` de su código.
    pub fn new(code: u16, message: impl Into<String>) -> Self {
        let mut state = [0u8; 5];
        state.copy_from_slice(sqlstate(code).as_bytes());
        Error {
            code,
            state,
            message: message.into(),
        }
    }

    /// Escribe el mensaje.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(0xFF);
        put_uint(out, u64::from(self.code), 2);
        out.push(b'#');
        out.extend_from_slice(&self.state);
        out.extend_from_slice(self.message.as_bytes());
    }

    fn decode(payload: &[u8]) -> Res<Self> {
        let mut r = Reader::new(payload);
        r.u8()?;
        let code = r.u16()?;
        if r.u8()? != b'#' {
            return Err(Malformed("falta el SQLSTATE"));
        }
        let mut state = [0u8; 5];
        state.copy_from_slice(r.take(5)?);
        Result::Ok(Error {
            code,
            state,
            message: text(r.rest())?,
        })
    }
}

impl Eof {
    /// Escribe el mensaje.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(0xFE);
        put_uint(out, u64::from(self.warnings), 2);
        put_uint(out, u64::from(self.status), 2);
    }
}

impl Reply {
    /// Lee una respuesta genérica. `0xFE` es un `EOF` o, con `CLIENT_DEPRECATE_EOF`, un
    /// `OK` que cierra un resultado; solo lo es en un mensaje de menos de 9 bytes (más
    /// largo sería una fila que empieza por un entero de 8 bytes).
    pub fn decode(payload: &[u8], caps: Caps) -> Res<Self> {
        match payload.first() {
            Some(0xFF) => Result::Ok(Reply::Error(Error::decode(payload)?)),
            Some(0x00) => Result::Ok(Reply::Ok(Ok::decode(payload, caps)?)),
            Some(0xFE) if caps.has(caps::DEPRECATE_EOF) => {
                Result::Ok(Reply::Ok(Ok::decode(payload, caps)?))
            }
            Some(0xFE) if payload.len() < 9 => {
                let mut r = Reader::new(&payload[1..]);
                let warnings = r.u16()?;
                let status = r.u16()?;
                Result::Ok(Reply::Eof(Eof { warnings, status }))
            }
            _ => Err(Malformed("no es una respuesta genérica")),
        }
    }
}

/// `SQLSTATE` de un código de error de MySQL. Los que no están en la tabla son
/// `HY000` (error general), como en MySQL.
pub fn sqlstate(code: u16) -> &'static str {
    match code {
        1040 => "08004",
        1047 | 1053 | 1153 | 1156 | 1158 | 1159 | 1160 | 1161 => "08S01",
        1045 | 1698 => "28000",
        1046 => "3D000",
        1048 | 1052 | 1062 | 1169 | 1216 | 1217 | 1451 | 1452 | 1557 => "23000",
        1050 => "42S01",
        1051 | 1109 | 1146 => "42S02",
        1054 => "42S22",
        1060 => "42S21",
        1061 => "42000",
        1091 => "42000",
        1136 => "21S01",
        1213 => "40001",
        1222 | 1241 | 1242 => "21000",
        1264 | 1690 => "22003",
        1292 => "22007",
        1365 => "22012",
        1406 => "22001",
        1044 | 1049 | 1055 | 1059 | 1063 | 1064 | 1065 | 1066 | 1067 | 1068 | 1069 | 1070
        | 1071 | 1072 | 1073 | 1074 | 1075 | 1101 | 1103 | 1106 | 1107 | 1110 | 1112 | 1113
        | 1115 | 1118 | 1120 | 1121 | 1131 | 1132 | 1133 | 1139 | 1140 | 1141 | 1142 | 1143
        | 1144 | 1145 | 1147 | 1148 | 1149 | 1162 | 1163 | 1164 | 1166 | 1167 | 1170 | 1171
        | 1172 | 1173 | 1176 | 1177 | 1203 | 1211 | 1226 | 1227 | 1230 | 1231 | 1232 | 1234
        | 1235 | 1239 | 1248 | 1250 | 1252 | 1280 | 1281 | 1286 | 1304 | 1305 | 1327 | 1337
        | 1370 | 1397 | 1403 | 1407 | 1410 | 1413 | 1415 | 1425 | 1426 | 1427 | 1461 | 1470 => {
            "42000"
        }
        _ => "HY000",
    }
}
