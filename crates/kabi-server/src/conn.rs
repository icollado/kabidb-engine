//! La conexión de un cliente. Ver "Diseño del hito 7c".
//!
//! Entran bytes ([`Connection::receive`]) y salen bytes ([`Connection::take_output`]).
//! La conexión no hace E/S ni conoce TLS: ante un `SSLRequest` pide al transporte que
//! pase a TLS ([`Step::StartTls`]) y sigue cuando este le dice que el canal es seguro
//! ([`Connection::tls_started`]).
//!
//! **Antes de autenticarse no se ejecuta nada.** Solo el estado `Ready` llega al motor
//! con una sesión, y esa sesión solo sale de [`Engine::authenticate`] o de
//! [`Engine::fast_authenticate`]. Hasta entonces un mensaje no pasa de
//! [`MAX_HANDSHAKE`] bytes.

use kabi_env::Disk;
use kabi_sql::expr::Ty;
use kabi_sql::{Engine, ExecError, Failure, MAX_STATEMENT, Outcome, ResultColumn, Session};
use kabi_txn::TxnId;
use kabi_types::{Collation, Value};
use kabi_wire::auth::{FAST_OK, FULL_NEEDED, PLUGIN};
use kabi_wire::caps::{self, Caps, status};
use kabi_wire::column::{CHARSET_BINARY, Column, flag, ty};
use kabi_wire::command::{Command, Execute, ParamType, PrepareOk};
use kabi_wire::handshake::{AuthSwitch, Handshake, Hello, NONCE, Response, encode_more_data};
use kabi_wire::packet::{FrameError, Framer, write_message};
use kabi_wire::reply::{Eof, Error, Ok as OkPacket};
use kabi_wire::value::{binary_row, text_row};
use std::collections::HashMap;

/// Tamaño máximo de un mensaje antes de autenticarse.
pub const MAX_HANDSHAKE: usize = 64 << 10;
/// Tamaño máximo de un mensaje de un cliente autenticado: una sentencia y algo más.
pub const MAX_MESSAGE: usize = MAX_STATEMENT + (1 << 10);
/// Versión que se anuncia: la de MySQL con la que es compatible.
pub const VERSION: &str = "8.4.0-kabidb";

/// Capacidades del servidor, sin `CLIENT_SSL`.
const SERVER_CAPS: u32 = caps::LONG_PASSWORD
    | caps::LONG_FLAG
    | caps::CONNECT_WITH_DB
    | caps::PROTOCOL_41
    | caps::TRANSACTIONS
    | caps::SECURE_CONNECTION
    | caps::PLUGIN_AUTH
    | caps::CONNECT_ATTRS
    | caps::PLUGIN_AUTH_LENENC_CLIENT_DATA
    | caps::DEPRECATE_EOF
    | caps::QUERY_ATTRIBUTES;

/// Qué tiene que hacer quien usa la conexión después de darle bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Enviar lo que haya en la salida y seguir leyendo.
    Continue,
    /// Enviar la salida, negociar TLS y llamar a [`Connection::tls_started`].
    StartTls,
    /// La orden espera a esa transacción: llamar a [`Connection::resume`] cuando
    /// termine.
    Wait(TxnId),
    /// Enviar la salida y cerrar.
    Close,
}

/// Lo que el cliente dijo de sí mismo, a la espera de autenticarse.
#[derive(Debug)]
struct Login {
    user: String,
    database: Option<String>,
}

#[derive(Debug)]
enum State {
    /// Enviado el saludo: se espera la respuesta o un `SSLRequest`.
    Hello,
    /// Pedido el paso a TLS.
    Tls,
    /// Pedido otro método: se espera la respuesta al reto.
    Switch(Login),
    /// Pedida la contraseña.
    Full(Login),
    /// Autenticado.
    Ready,
    Closed,
}

/// Sentencia preparada de la conexión.
#[derive(Debug)]
struct Stmt {
    params: usize,
    /// Tipos de los parámetros de la última ejecución.
    types: Option<Vec<ParamType>>,
}

/// Conexión de un cliente.
#[derive(Debug)]
pub struct Connection {
    host: String,
    nonce: [u8; NONCE],
    /// El transporte puede pasar a TLS.
    tls: bool,
    /// El canal ya es seguro.
    secure: bool,
    framer: Framer,
    seq: u8,
    out: Vec<u8>,
    caps: Caps,
    state: State,
    session: Option<Session>,
    stmts: HashMap<u32, Stmt>,
    /// Orden que espera a otra transacción.
    pending: Option<Command>,
}

/// Definición de la columna de un resultado.
fn column(c: &ResultColumn) -> Column {
    let text = |collation: Collation| {
        let binary = collation == Collation::Binary;
        (
            ty::VAR_STRING,
            collation.id(),
            if binary { 65_535 } else { 65_535 * 4 },
            if binary { flag::BINARY } else { 0 },
            if binary { 0 } else { 31 },
        )
    };
    let (kind, charset, length, flags, decimals) = match c.ty {
        Ty::Null => (ty::NULL, CHARSET_BINARY, 0, flag::BINARY, 0),
        Ty::Int => (ty::LONGLONG, CHARSET_BINARY, 20, flag::BINARY, 0),
        Ty::UInt => (
            ty::LONGLONG,
            CHARSET_BINARY,
            20,
            flag::BINARY | flag::UNSIGNED,
            0,
        ),
        Ty::Decimal(scale) => (ty::NEWDECIMAL, CHARSET_BINARY, 67, flag::BINARY, scale),
        Ty::Double => (ty::DOUBLE, CHARSET_BINARY, 22, flag::BINARY, 31),
        Ty::Hex => text(Collation::Binary),
        Ty::Str(collation, _) => text(collation),
        Ty::Date => (ty::DATE, CHARSET_BINARY, 10, flag::BINARY, 0),
        Ty::DateTime(fsp) => (
            ty::DATETIME,
            CHARSET_BINARY,
            19 + u32::from(fsp) + 1,
            flag::BINARY,
            fsp,
        ),
        Ty::Time(fsp) => (
            ty::TIME,
            CHARSET_BINARY,
            10 + u32::from(fsp) + 1,
            flag::BINARY,
            fsp,
        ),
    };
    Column {
        name: c.name.clone(),
        org_name: c.name.clone(),
        charset,
        length,
        ty: kind,
        flags,
        decimals,
        ..Column::default()
    }
}

impl Connection {
    /// Conexión nueva de un cliente que llega desde `host`. `nonce` es el reto: 20
    /// bytes aleatorios de la fuente criptográfica, sin ceros. `tls` dice si el
    /// transporte puede pasar a TLS. Deja el saludo en la salida.
    pub fn new(id: u32, nonce: [u8; NONCE], host: &str, tls: bool) -> Self {
        let mut c = Connection {
            host: host.to_string(),
            nonce,
            tls,
            secure: false,
            framer: Framer::new(MAX_HANDSHAKE),
            seq: 0,
            out: Vec::new(),
            caps: Caps(SERVER_CAPS | if tls { caps::SSL } else { 0 }),
            state: State::Hello,
            session: None,
            stmts: HashMap::new(),
            pending: None,
        };
        let hello = Handshake {
            version: VERSION.to_string(),
            connection_id: id,
            nonce,
            caps: c.caps,
            charset: Collation::Utf8mb4AiCi.id() as u8,
            status: status::AUTOCOMMIT,
            plugin: PLUGIN.to_string(),
        };
        let mut m = Vec::new();
        hello.encode(&mut m);
        c.send(&m);
        c
    }

    /// Bytes para el cliente. Vacía la salida.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// `true` si el cliente ya se autenticó.
    pub fn authenticated(&self) -> bool {
        matches!(self.state, State::Ready)
    }

    /// La sesión del cliente, si ya se autenticó.
    pub fn session(&self) -> Option<&Session> {
        self.session.as_ref()
    }

    /// Cierra la conexión: deshace la transacción de su sesión.
    pub fn close<D: Disk>(mut self, engine: &mut Engine<D>) {
        if let Some(s) = self.session.take() {
            engine.close(s);
        }
    }

    fn send(&mut self, message: &[u8]) {
        write_message(message, &mut self.seq, &mut self.out);
    }

    fn send_error(&mut self, code: u16, message: impl Into<String>) {
        let mut m = Vec::new();
        Error::new(code, message).encode(&mut m);
        self.send(&m);
    }

    fn send_failure(&mut self, e: &ExecError) {
        self.send_error(e.code, e.message.clone());
    }

    /// Error y cierre.
    fn fatal(&mut self, code: u16, message: impl Into<String>) -> Step {
        self.send_error(code, message);
        self.state = State::Closed;
        Step::Close
    }

    fn status(&self) -> u16 {
        let Some(s) = &self.session else {
            return status::AUTOCOMMIT;
        };
        let mut bits = 0;
        if s.autocommit() {
            bits |= status::AUTOCOMMIT;
        }
        if s.txn().is_some() {
            bits |= status::IN_TRANS;
        }
        bits
    }

    fn warnings(&self) -> u16 {
        self.session
            .as_ref()
            .map_or(0, |s| s.warnings().len().min(usize::from(u16::MAX)) as u16)
    }

    fn send_ok(&mut self, affected: u64, last_insert_id: u64, eof: bool) {
        let ok = OkPacket {
            eof,
            affected,
            last_insert_id,
            status: self.status(),
            warnings: self.warnings(),
            ..OkPacket::default()
        };
        let mut m = Vec::new();
        ok.encode(self.caps, &mut m);
        self.send(&m);
    }

    /// Fin de las columnas o de las filas: un `EOF`, o un `OK` con cabecera `0xFE` para
    /// quien negoció `CLIENT_DEPRECATE_EOF`.
    fn send_end(&mut self, after_rows: bool) {
        if self.caps.has(caps::DEPRECATE_EOF) {
            if after_rows {
                self.send_ok(0, 0, true);
            }
            return;
        }
        let eof = Eof {
            warnings: self.warnings(),
            status: self.status(),
        };
        let mut m = Vec::new();
        eof.encode(&mut m);
        self.send(&m);
    }

    /// Bytes que llegaron detrás del `SSLRequest`. Son del saludo TLS: el transporte se
    /// los da a TLS. La conexión nunca los lee como protocolo, así que nadie puede colar
    /// órdenes en claro antes del cifrado.
    pub fn take_tls_bytes(&mut self) -> Vec<u8> {
        match self.state {
            State::Tls => self.framer.take_buffered(),
            _ => Vec::new(),
        }
    }

    /// El transporte terminó de negociar TLS: el canal es seguro. Lo que hubiera
    /// llegado en claro y no se haya recogido se descarta.
    pub fn tls_started(&mut self) {
        if matches!(self.state, State::Tls) {
            self.framer.take_buffered();
            self.secure = true;
            self.state = State::Hello;
        }
    }

    /// La orden que esperaba a otra transacción deja de esperar: responde con el error
    /// 1205 (`ER_LOCK_WAIT_TIMEOUT`) y sigue con lo que haya llegado después. La
    /// sentencia ya se había deshecho al empezar a esperar.
    pub fn cancel_wait<D: Disk>(&mut self, engine: &mut Engine<D>) -> Step {
        if self.pending.take().is_some() {
            self.send_error(1205, "se agotó la espera de un bloqueo");
        }
        self.pump(engine)
    }

    /// Bytes recibidos del cliente.
    pub fn receive<D: Disk>(&mut self, engine: &mut Engine<D>, bytes: &[u8]) -> Step {
        if matches!(self.state, State::Closed) {
            return Step::Close;
        }
        self.framer.feed(bytes);
        self.pump(engine)
    }

    /// Vuelve a intentar la orden que esperaba a otra transacción y sigue con lo que
    /// haya llegado después.
    pub fn resume<D: Disk>(&mut self, engine: &mut Engine<D>) -> Step {
        if let Some(c) = self.pending.take() {
            match self.command(engine, c) {
                Step::Continue => {}
                step => return step,
            }
        }
        self.pump(engine)
    }

    fn pump<D: Disk>(&mut self, engine: &mut Engine<D>) -> Step {
        loop {
            if self.pending.is_some() {
                // Las órdenes van en orden: la siguiente espera a esta.
                return Step::Continue;
            }
            match self.state {
                State::Closed => return Step::Close,
                // Hasta que el canal sea seguro no se lee nada más.
                State::Tls => return Step::Continue,
                // Cada orden empieza una secuencia.
                State::Ready => self.seq = 0,
                _ => {}
            }
            let message = match self.framer.next(&mut self.seq) {
                Ok(Some(m)) => m,
                Ok(None) => return Step::Continue,
                // `ER_NET_PACKETS_OUT_OF_ORDER`.
                Err(FrameError::Sequence { .. }) => {
                    return self.fatal(1156, "paquetes fuera de orden");
                }
                // `ER_NET_PACKET_TOO_LARGE`.
                Err(FrameError::TooLarge) => return self.fatal(1153, "mensaje demasiado grande"),
            };
            let step = match std::mem::replace(&mut self.state, State::Closed) {
                State::Hello => self.hello(engine, &message),
                State::Switch(login) => self.answer(engine, login, &message),
                State::Full(login) => self.password(engine, login, &message),
                State::Ready => {
                    self.state = State::Ready;
                    match Command::decode(&message, self.caps) {
                        Ok(c) => self.command(engine, c),
                        // `ER_MALFORMED_PACKET`: la conexión sigue.
                        Err(e) => {
                            self.send_error(1835, e.to_string());
                            Step::Continue
                        }
                    }
                }
                State::Tls | State::Closed => unreachable!("no se lee en estos estados"),
            };
            match step {
                Step::Continue => {}
                step => return step,
            }
        }
    }

    /// `ER_HANDSHAKE_ERROR`.
    fn bad_handshake(&mut self) -> Step {
        self.fatal(1043, "saludo mal formado")
    }

    /// El primer mensaje del cliente: un `SSLRequest` o su respuesta al saludo.
    fn hello<D: Disk>(&mut self, engine: &mut Engine<D>, message: &[u8]) -> Step {
        match Hello::decode_ssl_request(message) {
            Ok(Some(_)) if self.tls && !self.secure => {
                self.state = State::Tls;
                return Step::StartTls;
            }
            // Pide TLS donde no lo hay, o por segunda vez.
            Ok(Some(_)) => return self.bad_handshake(),
            Ok(None) => {}
            Err(_) => return self.bad_handshake(),
        }
        let Ok(r) = Response::decode(message) else {
            return self.bad_handshake();
        };
        // Sin `CLIENT_PLUGIN_AUTH` el cliente no sabe cambiar de método, y un cliente
        // que dijo querer TLS no puede seguir en claro.
        let wanted = r.hello.caps;
        if !wanted.has(caps::PLUGIN_AUTH) || (wanted.has(caps::SSL) && !self.secure) {
            return self.bad_handshake();
        }
        self.caps = Caps(self.caps.0 & wanted.0);
        let login = Login {
            user: r.user,
            database: r.database.filter(|d| !d.is_empty()),
        };
        if r.plugin.as_deref() != Some(PLUGIN) {
            // Otro método (`mysql_native_password`): se le pide este, con el mismo reto.
            let mut data = self.nonce.to_vec();
            data.push(0);
            let switch = AuthSwitch {
                plugin: PLUGIN.to_string(),
                data,
            };
            let mut m = Vec::new();
            switch.encode(&mut m);
            self.send(&m);
            self.state = State::Switch(login);
            return Step::Continue;
        }
        self.answer(engine, login, &r.auth)
    }

    /// La respuesta del cliente al reto.
    fn answer<D: Disk>(&mut self, engine: &mut Engine<D>, login: Login, scramble: &[u8]) -> Step {
        if scramble.is_empty() {
            // Sin contraseña: no hay nada que proteger con un canal seguro.
            let r = engine.authenticate(&login.user, &self.host, "");
            return self.entered(engine, login, r);
        }
        match engine.fast_authenticate(&login.user, &self.host, &self.nonce, scramble) {
            Ok(Some(s)) => {
                let mut m = Vec::new();
                encode_more_data(&[FAST_OK], &mut m);
                self.send(&m);
                self.entered(engine, login, Ok(s))
            }
            Ok(None) => {
                let mut m = Vec::new();
                encode_more_data(&[FULL_NEEDED], &mut m);
                self.send(&m);
                self.state = State::Full(login);
                Step::Continue
            }
            Err(e) => self.entered(engine, login, Err(e)),
        }
    }

    /// La contraseña, que solo se acepta por un canal seguro.
    fn password<D: Disk>(&mut self, engine: &mut Engine<D>, login: Login, message: &[u8]) -> Step {
        if !self.secure {
            // `ER_SECURE_TRANSPORT_REQUIRED`. No se ofrece la clave RSA de MySQL: el
            // resto de la sesión iría en claro.
            return self.fatal(
                3159,
                "la contraseña solo se acepta por una conexión con TLS",
            );
        }
        let password = match message.split_last() {
            Some((0, rest)) => rest,
            _ => message,
        };
        let r = match std::str::from_utf8(password) {
            Ok(p) => engine.authenticate(&login.user, &self.host, p),
            Err(_) => engine.authenticate(&login.user, &self.host, "\u{0}"),
        };
        self.entered(engine, login, r)
    }

    /// Resultado de la autenticación: la sesión, o el error y el cierre.
    fn entered<D: Disk>(
        &mut self,
        engine: &mut Engine<D>,
        login: Login,
        r: Result<Session, Failure>,
    ) -> Step {
        let mut s = match r {
            Ok(s) => s,
            Err(Failure::Error(e)) => return self.fatal(e.code, e.message),
            Err(Failure::Wait(_)) => return self.fatal(1040, "el servidor está ocupado"),
        };
        if let Some(db) = &login.database {
            let quoted = db.replace('`', "``");
            if let Err(e) = engine.execute(&mut s, &format!("USE `{quoted}`"), &[]) {
                engine.close(s);
                return match e {
                    Failure::Error(e) => self.fatal(e.code, e.message),
                    Failure::Wait(_) => self.fatal(1040, "el servidor está ocupado"),
                };
            }
        }
        self.session = Some(s);
        self.state = State::Ready;
        self.framer.set_limit(MAX_MESSAGE);
        self.send_ok(0, 0, false);
        Step::Continue
    }

    /// Envía un resultado: las columnas y las filas, en texto o en binario.
    fn send_rows(&mut self, columns: &[ResultColumn], rows: &[Vec<Value>], binary: bool) {
        let defs: Vec<Column> = columns.iter().map(column).collect();
        let types: Vec<u8> = defs.iter().map(|d| d.ty).collect();
        let decimals: Vec<u8> = defs.iter().map(|d| d.decimals).collect();
        // Primero todas las filas: si alguna no se puede escribir, no se envía nada.
        let mut encoded = Vec::with_capacity(rows.len());
        for row in rows {
            encoded.push(match binary {
                false => text_row(row, &decimals),
                true => match binary_row(row, &types) {
                    Ok(r) => r,
                    Err(e) => return self.send_error(1105, e.to_string()),
                },
            });
        }
        let mut m = Vec::new();
        kabi_wire::codec::put_lenenc(&mut m, defs.len() as u64);
        self.send(&m);
        for d in &defs {
            let mut m = Vec::new();
            d.encode(&mut m);
            self.send(&m);
        }
        self.send_end(false);
        for r in &encoded {
            self.send(r);
        }
        self.send_end(true);
    }

    /// Envía el resultado de una sentencia. `Some` si hay que esperar.
    fn reply(&mut self, r: Result<Outcome, Failure>, binary: bool) -> Option<TxnId> {
        match r {
            Ok(Outcome::Rows { columns, rows }) => self.send_rows(&columns, &rows, binary),
            Ok(Outcome::Done { affected }) => {
                let id = self.session.as_ref().map_or(0, Session::last_insert_id);
                self.send_ok(affected, id, false);
            }
            Err(Failure::Error(e)) => self.send_failure(&e),
            Err(Failure::Wait(t)) => return Some(t),
        }
        None
    }

    fn command<D: Disk>(&mut self, engine: &mut Engine<D>, c: Command) -> Step {
        let Some(mut s) = self.session.take() else {
            unreachable!("solo se ejecuta con una sesión");
        };
        let mut wait = None;
        let mut step = Step::Continue;
        match &c {
            Command::Quit => {
                self.state = State::Closed;
                step = Step::Close;
            }
            Command::Ping => {
                self.session = Some(s);
                self.send_ok(0, 0, false);
                return Step::Continue;
            }
            Command::Query { sql, .. } => {
                let r = engine.execute(&mut s, sql, &[]);
                self.session = Some(s);
                wait = self.reply(r, false);
                return self.finish(c, wait);
            }
            Command::InitDb(db) => {
                let quoted = db.replace('`', "``");
                let r = engine.execute(&mut s, &format!("USE `{quoted}`"), &[]);
                self.session = Some(s);
                wait = self.reply(r, false);
                return self.finish(c, wait);
            }
            Command::StmtPrepare(sql) => match engine.prepare(&mut s, sql) {
                Ok((id, params)) => {
                    self.stmts.insert(
                        id,
                        Stmt {
                            params: params as usize,
                            types: None,
                        },
                    );
                    self.session = Some(s);
                    // Las columnas se conocen al ejecutar: van con cada resultado.
                    let ok = PrepareOk {
                        id,
                        columns: 0,
                        params: params.min(u32::from(u16::MAX)) as u16,
                        warnings: self.warnings(),
                    };
                    let mut m = Vec::new();
                    ok.encode(&mut m);
                    self.send(&m);
                    if params > 0 {
                        let placeholder = Column {
                            name: "?".to_string(),
                            charset: CHARSET_BINARY,
                            ty: ty::VAR_STRING,
                            ..Column::default()
                        };
                        for _ in 0..params {
                            let mut m = Vec::new();
                            placeholder.encode(&mut m);
                            self.send(&m);
                        }
                        self.send_end(false);
                    }
                    return Step::Continue;
                }
                Err(Failure::Error(e)) => {
                    self.session = Some(s);
                    self.send_failure(&e);
                    return Step::Continue;
                }
                Err(Failure::Wait(t)) => wait = Some(t),
            },
            Command::StmtExecute { id, body } => {
                let Some(stmt) = self.stmts.get_mut(id) else {
                    self.session = Some(s);
                    // `ER_UNKNOWN_STMT_HANDLER`.
                    self.send_error(1243, format!("no hay una sentencia preparada {id}"));
                    return Step::Continue;
                };
                let e = match Execute::decode(body, self.caps, stmt.params, stmt.types.as_deref()) {
                    Ok(e) if e.flags & 0x07 == 0 => e,
                    Ok(_) => {
                        self.session = Some(s);
                        self.send_error(1235, "los cursores aún no se admiten");
                        return Step::Continue;
                    }
                    Err(e) => {
                        self.session = Some(s);
                        self.send_error(1835, e.to_string());
                        return Step::Continue;
                    }
                };
                stmt.types = Some(e.types);
                let r = engine.execute_prepared(&mut s, *id, &e.values);
                self.session = Some(s);
                wait = self.reply(r, true);
                return self.finish(c, wait);
            }
            Command::StmtClose(id) => {
                // Sin respuesta.
                self.stmts.remove(id);
                engine.close_prepared(&mut s, *id);
            }
            Command::StmtReset(id) => {
                let known = self.stmts.contains_key(id);
                self.session = Some(s);
                match known {
                    true => self.send_ok(0, 0, false),
                    false => self.send_error(1243, format!("no hay una sentencia preparada {id}")),
                }
                return Step::Continue;
            }
            Command::ResetConnection => {
                let r = engine.reset_session(&mut s);
                self.stmts.clear();
                self.session = Some(s);
                match r {
                    Ok(()) => self.send_ok(0, 0, false),
                    Err(Failure::Error(e)) => self.send_failure(&e),
                    Err(Failure::Wait(_)) => self.send_error(1205, "espera agotada"),
                }
                return Step::Continue;
            }
            // Varias sentencias por orden: no se ofrecen, así que solo se pueden apagar.
            Command::SetOption(1) => {
                self.session = Some(s);
                self.send_end(true);
                return Step::Continue;
            }
            Command::SetOption(_) => {
                self.session = Some(s);
                self.send_error(1235, "varias sentencias por orden aún no se admiten");
                return Step::Continue;
            }
            Command::ChangeUser(_) => {
                self.session = Some(s);
                self.send_error(1235, "COM_CHANGE_USER aún no se admite");
                return Step::Continue;
            }
            Command::Unsupported(code) => {
                self.session = Some(s);
                // `ER_UNKNOWN_COM_ERROR`.
                self.send_error(1047, format!("orden desconocida: {code:#04x}"));
                return Step::Continue;
            }
        }
        if matches!(self.state, State::Closed) {
            engine.close(s);
        } else {
            self.session = Some(s);
        }
        match wait {
            Some(t) => {
                self.pending = Some(c);
                Step::Wait(t)
            }
            None => step,
        }
    }

    /// Tras una sentencia: si tiene que esperar, se guarda para repetirla.
    fn finish(&mut self, c: Command, wait: Option<TxnId>) -> Step {
        match wait {
            Some(t) => {
                self.pending = Some(c);
                Step::Wait(t)
            }
            None => Step::Continue,
        }
    }
}
