//! El protocolo, sobre cualquier transporte.

use crate::error::{Error, Refusal};
use crate::options::{Options, Tls};
use kabi_types::temporal::{parse_date, parse_datetime, parse_time};
use kabi_types::{Decimal, Value};
use kabi_wire::auth::{FAST_OK, FULL_NEEDED, PLUGIN, scramble};
use kabi_wire::caps::{self, Caps, status};
use kabi_wire::codec::Reader;
use kabi_wire::column::{Column, flag, ty};
use kabi_wire::command::{Command, Execute, PrepareOk};
use kabi_wire::handshake::{AuthSwitch, Handshake, Hello, Response};
use kabi_wire::packet::{FrameError, Framer, MAX_PAYLOAD, write_message};
use kabi_wire::reply::{Ok as OkPacket, Reply};
use kabi_wire::value::{decode_binary_row, decode_text_row};
use std::io;
use zeroize::Zeroizing;

/// Columnas que puede tener un resultado.
pub const MAX_COLUMNS: u64 = 4096;
/// Lo que puede ocupar un mensaje antes de autenticarse.
const MAX_HANDSHAKE: usize = 64 << 10;
/// Capacidades sin las que el driver no habla con un servidor.
const NEEDED: u32 = caps::PROTOCOL_41
    | caps::PLUGIN_AUTH
    | caps::SECURE_CONNECTION
    | caps::PLUGIN_AUTH_LENENC_CLIENT_DATA
    | caps::DEPRECATE_EOF;

/// Por dónde viajan los bytes: un socket con o sin TLS, o una simulación.
pub trait Transport {
    /// Lee bytes; 0 es que el otro lado cerró.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    /// Escribe todo.
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()>;
    /// Negocia TLS y comprueba quién es el servidor. Se llama justo después de enviar
    /// el `SSLRequest`; si devuelve `Ok`, todo lo que sigue va cifrado.
    fn start_tls(&mut self) -> Result<(), Error>;
    /// `true` si el canal está cifrado y el servidor verificado.
    fn secure(&self) -> bool;
}

/// Resultado de una sentencia.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Outcome {
    /// Columnas; vacío si la sentencia no devuelve filas.
    pub columns: Vec<Column>,
    /// Filas, con cada valor en su tipo.
    pub rows: Vec<Vec<Value>>,
    /// Filas afectadas.
    pub affected: u64,
    /// Último `AUTO_INCREMENT` generado.
    pub last_insert_id: u64,
    /// Avisos.
    pub warnings: u16,
    /// Texto del servidor para la persona.
    pub info: String,
    /// Había más filas que las pedidas: `rows` solo tiene las primeras.
    pub truncated: bool,
}

/// Una sentencia preparada. Vale mientras viva su conexión y no se llame a
/// [`Client::reset`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statement {
    id: u32,
    params: u16,
}

impl Statement {
    /// Marcadores `?` que hay que dar al ejecutarla.
    pub fn params(&self) -> u16 {
        self.params
    }
}

/// Una conexión con un servidor.
#[derive(Debug)]
pub struct Client<T> {
    io: T,
    framer: Framer,
    seq: u8,
    caps: Caps,
    broken: bool,
    max_result: usize,
    version: String,
    connection_id: u32,
    status: u16,
}

fn proto(m: impl ToString) -> Error {
    Error::Protocol(m.to_string())
}

fn malformed(e: kabi_wire::Malformed) -> Error {
    Error::Protocol(e.0.to_string())
}

fn server_error(e: kabi_wire::reply::Error) -> Error {
    Error::Server {
        code: e.code,
        state: String::from_utf8_lossy(&e.state).into_owned(),
        message: e.message,
    }
}

/// El valor de una columna que llegó como texto, en su tipo. Si el texto no se entiende
/// como ese tipo (una fecha cero, por ejemplo) se entrega tal cual: nunca se pierde.
fn typed(c: &Column, bytes: Vec<u8>) -> Value {
    let parsed = std::str::from_utf8(&bytes).ok().and_then(|s| match c.ty {
        ty::TINY | ty::SHORT | ty::LONG | ty::INT24 | ty::LONGLONG | ty::YEAR => {
            if c.flags & flag::UNSIGNED != 0 {
                s.parse().ok().map(Value::UInt)
            } else {
                s.parse().ok().map(Value::Int)
            }
        }
        ty::FLOAT | ty::DOUBLE => s
            .parse::<f64>()
            .ok()
            .filter(|x| x.is_finite())
            .map(Value::Double),
        ty::DECIMAL | ty::NEWDECIMAL => Decimal::parse(s).map(Value::Decimal),
        ty::DATE => parse_date(s).map(Value::Date),
        ty::DATETIME | ty::TIMESTAMP => parse_datetime(s, 6).map(Value::DateTime),
        ty::TIME => parse_time(s, 6).map(Value::Time),
        _ => None,
    });
    parsed.unwrap_or(Value::Bytes(bytes))
}

impl<T: Transport> Client<T> {
    /// Abre la sesión sobre un transporte ya conectado: lee el saludo, pasa a TLS si
    /// las opciones lo exigen y se autentica.
    pub fn start(io: T, options: &Options) -> Result<Self, Error> {
        options.check()?;
        let mut c = Client::raw(io, options.max_result);
        c.login(options)?;
        Ok(c)
    }

    pub(crate) fn raw(io: T, max_result: usize) -> Self {
        Client {
            io,
            framer: Framer::new(MAX_HANDSHAKE),
            seq: 0,
            caps: Caps(0),
            broken: false,
            max_result,
            version: String::new(),
            connection_id: 0,
            status: 0,
        }
    }

    /// Versión que dijo el servidor.
    pub fn server_version(&self) -> &str {
        &self.version
    }

    /// Identificador de la conexión en el servidor.
    pub fn connection_id(&self) -> u32 {
        self.connection_id
    }

    /// `true` si el canal está cifrado y el servidor verificado.
    pub fn is_secure(&self) -> bool {
        self.io.secure()
    }

    /// `true` si hay una transacción abierta, según la última respuesta.
    pub fn in_transaction(&self) -> bool {
        self.status & status::IN_TRANS != 0
    }

    /// `true` si cada sentencia se confirma sola, según la última respuesta. Antes de
    /// la primera es lo que el servidor dijo al entrar.
    pub fn autocommit(&self) -> bool {
        self.status & status::AUTOCOMMIT != 0
    }

    /// `true` si un error dejó la conexión inservible.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// El transporte.
    pub fn transport(&mut self) -> &mut T {
        &mut self.io
    }

    fn write(&mut self, message: &[u8]) -> Result<(), Error> {
        // El mensaje puede llevar la contraseña: la copia se borra al salir.
        let mut wire = Zeroizing::new(Vec::with_capacity(message.len() + 4));
        write_message(message, &mut self.seq, &mut wire);
        self.io
            .write_all(&wire)
            .map_err(|e| Error::Io(e.to_string()))
    }

    /// El siguiente mensaje del servidor.
    fn read(&mut self) -> Result<Vec<u8>, Error> {
        loop {
            match self.framer.next(&mut self.seq) {
                Ok(Some(m)) => return Ok(m),
                Ok(None) => {}
                Err(FrameError::TooLarge) => return Err(Error::TooLarge),
                Err(FrameError::Sequence { .. }) => {
                    return Err(proto("mensaje fuera de secuencia"));
                }
            }
            let mut buf = [0u8; 16 << 10];
            match self.io.read(&mut buf) {
                Ok(0) => return Err(Error::Io("el servidor cerró la conexión".to_string())),
                Ok(n) => self.framer.feed(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Error::Io(e.to_string())),
            }
        }
    }

    /// Lee el saludo del servidor y comprueba que se puede hablar con él. No envía
    /// nada.
    pub(crate) fn greet(&mut self, want_tls: bool) -> Result<Handshake, Error> {
        let first = self.read()?;
        if first.first() == Some(&0xFF) {
            // Un servidor lleno responde con un error en vez de saludar.
            return match Reply::decode(&first, Caps(caps::PROTOCOL_41)).map_err(malformed)? {
                Reply::Error(e) => Err(server_error(e)),
                _ => Err(proto("saludo inesperado")),
            };
        }
        let hello = Handshake::decode(&first).map_err(malformed)?;
        if !hello.caps.has(NEEDED) {
            return Err(proto("al servidor le faltan capacidades del protocolo"));
        }
        if want_tls && !hello.caps.has(caps::SSL) {
            return Err(Error::Refused(Refusal::NoTls));
        }
        self.version.clone_from(&hello.version);
        self.connection_id = hello.connection_id;
        Ok(hello)
    }

    /// Envía el `SSLRequest` y pasa a TLS.
    pub(crate) fn secure(&mut self, hello: Hello) -> Result<(), Error> {
        let mut m = Vec::new();
        hello.encode_ssl_request(&mut m);
        self.write(&m)?;
        self.io.start_tls()?;
        if !self.io.secure() {
            return Err(Error::Tls("el canal no quedó cifrado".to_string()));
        }
        Ok(())
    }

    fn login(&mut self, o: &Options) -> Result<(), Error> {
        let want_tls = matches!(o.tls, Tls::Verify(_));
        let server = self.greet(want_tls)?;
        if server.plugin != PLUGIN {
            return Err(Error::Refused(Refusal::AuthMethod(server.plugin)));
        }
        let mut bits = NEEDED | caps::TRANSACTIONS;
        if server.caps.has(caps::CONNECT_ATTRS) {
            bits |= caps::CONNECT_ATTRS;
        }
        if o.database.is_some() {
            bits |= caps::CONNECT_WITH_DB;
        }
        if want_tls {
            bits |= caps::SSL;
        }
        self.caps = Caps(bits);
        let hello = Hello {
            caps: self.caps,
            max_packet: o.max_result.min(1 << 30) as u32,
            charset: 255,
        };
        if want_tls {
            self.secure(hello)?;
        }
        let response = Response {
            hello,
            user: o.user.clone(),
            auth: scramble(o.password.bytes(), &server.nonce),
            database: o.database.clone(),
            plugin: Some(PLUGIN.to_string()),
            attrs: vec![
                ("_client_name".to_string(), "kabi-client".to_string()),
                (
                    "_client_version".to_string(),
                    env!("CARGO_PKG_VERSION").to_string(),
                ),
                ("program_name".to_string(), o.program.clone()),
            ],
            zstd_level: None,
        };
        let mut m = Vec::new();
        response.encode(&mut m);
        self.write(&m)?;
        // El servidor dice como mucho una vez cómo va la autenticación.
        let mut told = false;
        loop {
            let m = self.read()?;
            match m.first() {
                Some(0x00) => {
                    self.done(&m)?;
                    break;
                }
                Some(0xFF) => return Err(self.failure(&m)),
                Some(0xFE) => {
                    let switch = AuthSwitch::decode(&m).map_err(malformed)?;
                    return Err(Error::Refused(Refusal::AuthMethod(switch.plugin)));
                }
                Some(0x01) if !told => {
                    told = true;
                    match m[1..] {
                        [FAST_OK] => {}
                        [FULL_NEEDED] => {
                            if !self.io.secure() {
                                return Err(Error::Refused(Refusal::PasswordWithoutTls));
                            }
                            let mut pw = Zeroizing::new(o.password.bytes().to_vec());
                            pw.push(0);
                            self.write(&pw)?;
                        }
                        _ => return Err(proto("datos de autenticación inesperados")),
                    }
                }
                _ => return Err(proto("respuesta inesperada al autenticarse")),
            }
        }
        self.framer.set_limit(self.max_result);
        Ok(())
    }

    /// Lee un `OK` y guarda el estado del servidor.
    fn done(&mut self, m: &[u8]) -> Result<OkPacket, Error> {
        match Reply::decode(m, self.caps).map_err(malformed)? {
            Reply::Ok(ok) => {
                self.status = ok.status;
                if ok.status & status::MORE_RESULTS_EXISTS != 0 {
                    return Err(proto("el servidor anuncia más resultados de los pedidos"));
                }
                Ok(ok)
            }
            _ => Err(proto("se esperaba un OK")),
        }
    }

    /// El error que envió el servidor (`m` empieza por `0xFF`).
    fn failure(&mut self, m: &[u8]) -> Error {
        match Reply::decode(m, self.caps) {
            Ok(Reply::Error(e)) => server_error(e),
            Ok(_) => proto("se esperaba un error"),
            Err(e) => malformed(e),
        }
    }

    /// Ejecuta una operación. Si falla por algo que no sea un rechazo del servidor, la
    /// conexión queda rota: no se sabe qué bytes quedan por llegar.
    fn run<R>(&mut self, f: impl FnOnce(&mut Self) -> Result<R, Error>) -> Result<R, Error> {
        if self.broken {
            return Err(Error::Closed);
        }
        let r = f(self);
        if let Err(e) = &r {
            self.broken = !matches!(e, Error::Server { .. } | Error::Usage(_));
        }
        r
    }

    /// Envía una orden: empieza una conversación nueva.
    fn command(&mut self, c: &Command) -> Result<(), Error> {
        if self.framer.pending() != 0 {
            return Err(proto("el servidor envió datos que nadie pidió"));
        }
        let mut m = Vec::new();
        c.encode(self.caps, &mut m);
        self.seq = 0;
        self.write(&m)
    }

    /// Una orden cuya respuesta es un `OK` o un error.
    fn simple(&mut self, c: &Command) -> Result<OkPacket, Error> {
        self.command(c)?;
        let m = self.read()?;
        match m.first() {
            Some(0x00) => self.done(&m),
            Some(0xFF) => Err(self.failure(&m)),
            _ => Err(proto("respuesta inesperada")),
        }
    }

    /// Apunta `n` bytes más del resultado en curso.
    fn charge(&self, used: &mut usize, n: usize) -> Result<(), Error> {
        *used = used.saturating_add(n);
        if *used > self.max_result {
            return Err(Error::TooLarge);
        }
        Ok(())
    }

    /// Lee la respuesta a una sentencia. Guarda como mucho `max_rows` filas; las demás
    /// se leen y se tiran, para dejar la conexión lista.
    fn result(&mut self, binary: bool, max_rows: usize) -> Result<Outcome, Error> {
        let first = self.read()?;
        match first.first() {
            Some(0x00) => {
                let ok = self.done(&first)?;
                return Ok(Outcome {
                    affected: ok.affected,
                    last_insert_id: ok.last_insert_id,
                    warnings: ok.warnings,
                    info: ok.info,
                    ..Outcome::default()
                });
            }
            Some(0xFF) => return Err(self.failure(&first)),
            Some(0xFB) => return Err(Error::Refused(Refusal::LocalFile)),
            _ => {}
        }
        let mut r = Reader::new(&first);
        let n = r.lenenc().map_err(malformed)?;
        if !r.is_empty() || n == 0 || n > MAX_COLUMNS {
            return Err(proto("número de columnas inesperado"));
        }
        let n = n as usize;
        let mut used = 0;
        let mut out = Outcome::default();
        for _ in 0..n {
            let m = self.read()?;
            self.charge(&mut used, m.len() + size_of::<Column>())?;
            out.columns.push(Column::decode(&m).map_err(malformed)?);
        }
        let types: Vec<(u8, bool)> = out
            .columns
            .iter()
            .map(|c| (c.ty, c.flags & flag::UNSIGNED != 0))
            .collect();
        let row_cost = size_of::<Vec<Value>>() + n * size_of::<Value>();
        loop {
            let m = self.read()?;
            match m.first() {
                Some(0xFF) => return Err(self.failure(&m)),
                // Una fila que empieza por `0xFE` lleva un valor de 16 MiB o más: solo
                // un mensaje más corto es el final.
                Some(0xFE) if m.len() < MAX_PAYLOAD => {
                    let ok = self.done(&m)?;
                    out.warnings = ok.warnings;
                    out.info = ok.info;
                    return Ok(out);
                }
                Some(_) => {}
                None => return Err(proto("fila vacía")),
            }
            if out.rows.len() >= max_rows {
                out.truncated = true;
                continue;
            }
            self.charge(&mut used, m.len() + row_cost)?;
            let row = if binary {
                decode_binary_row(&m, &types).map_err(malformed)?
            } else {
                decode_text_row(&m, n)
                    .map_err(malformed)?
                    .into_iter()
                    .zip(&out.columns)
                    .map(|(v, c)| v.map_or(Value::Null, |bytes| typed(c, bytes)))
                    .collect()
            };
            out.rows.push(row);
        }
    }

    /// Ejecuta una sentencia y devuelve todo su resultado.
    pub fn query(&mut self, sql: &str) -> Result<Outcome, Error> {
        self.query_limit(sql, usize::MAX)
    }

    /// Ejecuta una sentencia y devuelve como mucho `max_rows` filas. Si había más,
    /// [`Outcome::truncated`] lo dice. Las filas de más se leen de la red y se tiran:
    /// para no traerlas, la sentencia tiene que llevar su `LIMIT`.
    pub fn query_limit(&mut self, sql: &str, max_rows: usize) -> Result<Outcome, Error> {
        self.run(|c| {
            c.command(&Command::Query {
                sql: sql.to_string(),
                attrs: Vec::new(),
            })?;
            c.result(false, max_rows)
        })
    }

    /// Prepara una sentencia con marcadores `?`.
    pub fn prepare(&mut self, sql: &str) -> Result<Statement, Error> {
        self.run(|c| {
            c.command(&Command::StmtPrepare(sql.to_string()))?;
            let m = c.read()?;
            if m.first() == Some(&0xFF) {
                return Err(c.failure(&m));
            }
            let ok = PrepareOk::decode(&m).map_err(malformed)?;
            // Definiciones de los parámetros y de las columnas: se comprueban y se
            // tiran. Las columnas llegan con cada resultado.
            for _ in 0..u32::from(ok.params) + u32::from(ok.columns) {
                let m = c.read()?;
                Column::decode(&m).map_err(malformed)?;
            }
            Ok(Statement {
                id: ok.id,
                params: ok.params,
            })
        })
    }

    /// Ejecuta una sentencia preparada con un valor por marcador.
    pub fn execute(&mut self, s: &Statement, values: &[Value]) -> Result<Outcome, Error> {
        self.execute_limit(s, values, usize::MAX)
    }

    /// Como [`Client::execute`], con como mucho `max_rows` filas.
    pub fn execute_limit(
        &mut self,
        s: &Statement,
        values: &[Value],
        max_rows: usize,
    ) -> Result<Outcome, Error> {
        self.run(|c| {
            if values.len() != usize::from(s.params) {
                return Err(Error::Usage(format!(
                    "la sentencia tiene {} marcadores y se dieron {} valores",
                    s.params,
                    values.len()
                )));
            }
            if values
                .iter()
                .any(|v| matches!(v, Value::Double(x) if !x.is_finite()))
            {
                return Err(Error::Usage(
                    "un número no puede ser NaN ni infinito".to_string(),
                ));
            }
            let body =
                Execute::encode(values, c.caps).map_err(|e| Error::Usage(e.0.to_string()))?;
            c.command(&Command::StmtExecute { id: s.id, body })?;
            c.result(true, max_rows)
        })
    }

    /// Suelta una sentencia preparada. El servidor no responde.
    pub fn close(&mut self, s: Statement) -> Result<(), Error> {
        self.run(|c| c.command(&Command::StmtClose(s.id)))
    }

    /// Comprueba que el servidor sigue ahí.
    pub fn ping(&mut self) -> Result<(), Error> {
        self.run(|c| c.simple(&Command::Ping).map(|_| ()))
    }

    /// Cambia de esquema.
    pub fn use_database(&mut self, schema: &str) -> Result<(), Error> {
        self.run(|c| c.simple(&Command::InitDb(schema.to_string())).map(|_| ()))
    }

    /// Devuelve la sesión a su estado inicial: deshace la transacción abierta y suelta
    /// las sentencias preparadas y las variables.
    pub fn reset(&mut self) -> Result<(), Error> {
        self.run(|c| c.simple(&Command::ResetConnection).map(|_| ()))
    }

    /// Se despide del servidor y suelta la conexión.
    pub fn quit(mut self) {
        if !self.broken {
            let _ = self.command(&Command::Quit);
        }
    }
}
