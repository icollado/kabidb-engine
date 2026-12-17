//! Órdenes del cliente (`COM_*`) y la respuesta a `COM_STMT_PREPARE`.

use crate::caps::{self, Caps};
use crate::codec::{Malformed, Reader, Res, put_lenenc, put_lenenc_bytes, put_nul, put_uint, text};
use crate::value::{get_binary, param_type, put_binary};
use kabi_types::Value;

/// Códigos de las órdenes.
pub mod com {
    pub const QUIT: u8 = 0x01;
    pub const INIT_DB: u8 = 0x02;
    pub const QUERY: u8 = 0x03;
    pub const PING: u8 = 0x0E;
    pub const CHANGE_USER: u8 = 0x11;
    pub const STMT_PREPARE: u8 = 0x16;
    pub const STMT_EXECUTE: u8 = 0x17;
    pub const STMT_CLOSE: u8 = 0x19;
    pub const STMT_RESET: u8 = 0x1A;
    pub const SET_OPTION: u8 = 0x1B;
    pub const RESET_CONNECTION: u8 = 0x1F;
}

/// Parámetros que caben en una orden: los de una sentencia preparada de MySQL.
pub const MAX_PARAMS: usize = 65_535;

/// Tipo de un parámetro binario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParamType {
    /// Tipo del protocolo.
    pub ty: u8,
    /// Sin signo.
    pub unsigned: bool,
}

/// Orden del cliente.
#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    /// Cierra la conexión.
    Quit,
    /// `USE esquema`.
    InitDb(String),
    /// Una sentencia en texto, con sus atributos de consulta (nombre y valor).
    Query {
        sql: String,
        attrs: Vec<(String, Value)>,
    },
    Ping,
    /// Prepara una sentencia.
    StmtPrepare(String),
    /// Ejecuta una sentencia preparada. El resto se lee con [`Execute::decode`], que
    /// necesita saber cuántos parámetros tiene la sentencia.
    StmtExecute {
        id: u32,
        body: Vec<u8>,
    },
    StmtClose(u32),
    StmtReset(u32),
    /// Activa (0) o desactiva (1) varias sentencias por orden.
    SetOption(u16),
    /// Devuelve la sesión a su estado inicial sin volver a autenticarse.
    ResetConnection,
    /// Cambia de usuario: hay que volver a autenticarse.
    ChangeUser(ChangeUser),
    /// Una orden que este servidor no atiende: se responde con un error.
    Unsupported(u8),
}

/// `COM_CHANGE_USER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeUser {
    pub user: String,
    pub auth: Vec<u8>,
    pub database: String,
    pub plugin: Option<String>,
}

/// Tipos de unos parámetros y, de cada uno, su nombre y su valor.
type Params = (Vec<ParamType>, Vec<(String, Value)>);

/// Lee los parámetros binarios: mapa de `NULL`, tipos (si vienen) y valores. `names`
/// dice si cada tipo lleva detrás un nombre.
fn params(
    r: &mut Reader<'_>,
    count: usize,
    names: bool,
    known: Option<&[ParamType]>,
) -> Res<Params> {
    if count > MAX_PARAMS {
        return Err(Malformed("demasiados parámetros"));
    }
    let nulls = r.take(count.div_ceil(8))?;
    let bind = r.u8()?;
    let mut labels = vec![String::new(); count];
    let types: Vec<ParamType> = if bind == 1 {
        let mut types = Vec::with_capacity(count);
        for label in &mut labels {
            let ty = r.u8()?;
            let unsigned = r.u8()? & 0x80 != 0;
            types.push(ParamType { ty, unsigned });
            if names {
                *label = text(r.lenenc_bytes()?)?;
            }
        }
        types
    } else {
        // Sin tipos nuevos valen los de la ejecución anterior.
        match known {
            Some(k) if bind == 0 && k.len() == count => k.to_vec(),
            _ => return Err(Malformed("faltan los tipos de los parámetros")),
        }
    };
    let mut values = Vec::with_capacity(count);
    for (i, (t, label)) in types.iter().zip(labels).enumerate() {
        let v = if nulls[i / 8] & (1 << (i % 8)) != 0 {
            Value::Null
        } else {
            get_binary(r, t.ty, t.unsigned)?
        };
        values.push((label, v));
    }
    Ok((types, values))
}

fn put_params(out: &mut Vec<u8>, values: &[Value], names: bool) -> Res<()> {
    let at = out.len();
    out.resize(at + values.len().div_ceil(8), 0);
    out.push(1);
    for (i, v) in values.iter().enumerate() {
        let (ty, unsigned) = param_type(v);
        out.push(ty);
        out.push(if unsigned { 0x80 } else { 0 });
        if names {
            put_lenenc_bytes(out, b"");
        }
        if *v == Value::Null {
            out[at + i / 8] |= 1 << (i % 8);
        }
    }
    for v in values {
        if *v != Value::Null {
            put_binary(out, v, param_type(v).0)?;
        }
    }
    Ok(())
}

impl Command {
    /// Lee una orden.
    pub fn decode(payload: &[u8], caps: Caps) -> Res<Self> {
        let mut r = Reader::new(payload);
        let code = r.u8()?;
        let done = |r: &Reader<'_>, c: Command| match r.is_empty() {
            true => Ok(c),
            false => Err(Malformed("sobran bytes en la orden")),
        };
        match code {
            com::QUIT => done(&r, Command::Quit),
            com::PING => done(&r, Command::Ping),
            com::RESET_CONNECTION => done(&r, Command::ResetConnection),
            com::INIT_DB => Ok(Command::InitDb(text(r.rest())?)),
            com::QUERY => {
                let mut attrs = Vec::new();
                if caps.has(caps::QUERY_ATTRIBUTES) {
                    let count = r.lenenc()?;
                    let sets = r.lenenc()?;
                    if sets != 1 {
                        return Err(Malformed("número de juegos de parámetros"));
                    }
                    if count > 0 {
                        let count = usize::try_from(count).unwrap_or(usize::MAX);
                        attrs = params(&mut r, count, true, None)?.1;
                    }
                }
                Ok(Command::Query {
                    sql: text(r.rest())?,
                    attrs,
                })
            }
            com::STMT_PREPARE => Ok(Command::StmtPrepare(text(r.rest())?)),
            com::STMT_EXECUTE => Ok(Command::StmtExecute {
                id: r.u32()?,
                body: r.rest().to_vec(),
            }),
            com::STMT_CLOSE => {
                let id = r.u32()?;
                done(&r, Command::StmtClose(id))
            }
            com::STMT_RESET => {
                let id = r.u32()?;
                done(&r, Command::StmtReset(id))
            }
            com::SET_OPTION => {
                let option = r.u16()?;
                done(&r, Command::SetOption(option))
            }
            com::CHANGE_USER => {
                let user = text(r.nul_bytes()?)?;
                let n = usize::from(r.u8()?);
                let auth = r.take(n)?.to_vec();
                let database = text(r.nul_bytes()?)?;
                let mut plugin = None;
                if !r.is_empty() {
                    r.u16()?;
                    if caps.has(caps::PLUGIN_AUTH) {
                        plugin = Some(text(r.nul_bytes()?)?);
                    }
                }
                // Los atributos de conexión que queden no se usan.
                Ok(Command::ChangeUser(ChangeUser {
                    user,
                    auth,
                    database,
                    plugin,
                }))
            }
            other => Ok(Command::Unsupported(other)),
        }
    }

    /// Escribe una orden (lo hace el cliente). Los atributos de consulta no se envían.
    pub fn encode(&self, caps: Caps, out: &mut Vec<u8>) {
        match self {
            Command::Quit => out.push(com::QUIT),
            Command::Ping => out.push(com::PING),
            Command::ResetConnection => out.push(com::RESET_CONNECTION),
            Command::InitDb(schema) => {
                out.push(com::INIT_DB);
                out.extend_from_slice(schema.as_bytes());
            }
            Command::Query { sql, .. } => {
                out.push(com::QUERY);
                if caps.has(caps::QUERY_ATTRIBUTES) {
                    put_lenenc(out, 0);
                    put_lenenc(out, 1);
                }
                out.extend_from_slice(sql.as_bytes());
            }
            Command::StmtPrepare(sql) => {
                out.push(com::STMT_PREPARE);
                out.extend_from_slice(sql.as_bytes());
            }
            Command::StmtExecute { id, body } => {
                out.push(com::STMT_EXECUTE);
                put_uint(out, u64::from(*id), 4);
                out.extend_from_slice(body);
            }
            Command::StmtClose(id) => {
                out.push(com::STMT_CLOSE);
                put_uint(out, u64::from(*id), 4);
            }
            Command::StmtReset(id) => {
                out.push(com::STMT_RESET);
                put_uint(out, u64::from(*id), 4);
            }
            Command::SetOption(option) => {
                out.push(com::SET_OPTION);
                put_uint(out, u64::from(*option), 2);
            }
            Command::ChangeUser(c) => {
                out.push(com::CHANGE_USER);
                put_nul(out, c.user.as_bytes());
                out.push(c.auth.len() as u8);
                out.extend_from_slice(&c.auth);
                put_nul(out, c.database.as_bytes());
                put_uint(out, 255, 2);
                if caps.has(caps::PLUGIN_AUTH) {
                    put_nul(out, c.plugin.as_deref().unwrap_or("").as_bytes());
                }
            }
            Command::Unsupported(code) => out.push(*code),
        }
    }
}

/// Lo que sigue al identificador en un `COM_STMT_EXECUTE`.
#[derive(Debug, Clone, PartialEq)]
pub struct Execute {
    /// Marcas del cursor (0: sin cursor).
    pub flags: u8,
    /// Tipos de los parámetros, para la siguiente ejecución que no los repita.
    pub types: Vec<ParamType>,
    /// Valores de los marcadores `?`, en orden.
    pub values: Vec<Value>,
}

/// El cliente dice cuántos parámetros envía (`PARAMETER_COUNT_AVAILABLE`).
const PARAMETER_COUNT_AVAILABLE: u8 = 0x08;

impl Execute {
    /// Lee el cuerpo de la orden. `params` son los marcadores de la sentencia y
    /// `known`, los tipos de la ejecución anterior.
    pub fn decode(
        body: &[u8],
        caps: Caps,
        wanted: usize,
        known: Option<&[ParamType]>,
    ) -> Res<Self> {
        let mut r = Reader::new(body);
        let flags = r.u8()?;
        if r.u32()? != 1 {
            return Err(Malformed("número de iteraciones"));
        }
        let attrs = caps.has(caps::QUERY_ATTRIBUTES);
        let mut count = wanted;
        if attrs && (wanted > 0 || flags & PARAMETER_COUNT_AVAILABLE != 0) {
            count = usize::try_from(r.lenenc()?).unwrap_or(usize::MAX);
        }
        if count < wanted {
            return Err(Malformed("faltan parámetros"));
        }
        let (types, mut values) = match count {
            0 => (Vec::new(), Vec::new()),
            _ => params(&mut r, count, attrs, known)?,
        };
        if !r.is_empty() {
            return Err(Malformed("sobran bytes en la orden"));
        }
        // Los que pasan de los marcadores son atributos de consulta.
        values.truncate(wanted);
        Ok(Execute {
            flags,
            types,
            values: values.into_iter().map(|(_, v)| v).collect(),
        })
    }

    /// Escribe el cuerpo de la orden con estos valores (lo hace el cliente).
    pub fn encode(values: &[Value], caps: Caps) -> Res<Vec<u8>> {
        let mut out = vec![0u8];
        put_uint(&mut out, 1, 4);
        let attrs = caps.has(caps::QUERY_ATTRIBUTES);
        if values.is_empty() {
            return Ok(out);
        }
        if attrs {
            put_lenenc(&mut out, values.len() as u64);
        }
        put_params(&mut out, values, attrs)?;
        Ok(out)
    }
}

/// `COM_STMT_PREPARE_OK`: lo primero de la respuesta a `COM_STMT_PREPARE`. Después
/// van las definiciones de los parámetros y de las columnas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrepareOk {
    /// Identificador de la sentencia en la conexión.
    pub id: u32,
    /// Columnas del resultado.
    pub columns: u16,
    /// Marcadores `?`.
    pub params: u16,
    /// Avisos.
    pub warnings: u16,
}

impl PrepareOk {
    /// Escribe el mensaje.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(0);
        put_uint(out, u64::from(self.id), 4);
        put_uint(out, u64::from(self.columns), 2);
        put_uint(out, u64::from(self.params), 2);
        out.push(0);
        put_uint(out, u64::from(self.warnings), 2);
    }

    /// Lee el mensaje.
    pub fn decode(payload: &[u8]) -> Res<Self> {
        let mut r = Reader::new(payload);
        if r.u8()? != 0 {
            return Err(Malformed("no es la respuesta a preparar"));
        }
        let id = r.u32()?;
        let columns = r.u16()?;
        let params = r.u16()?;
        r.u8()?;
        let warnings = if r.is_empty() { 0 } else { r.u16()? };
        Ok(PrepareOk {
            id,
            columns,
            params,
            warnings,
        })
    }
}
