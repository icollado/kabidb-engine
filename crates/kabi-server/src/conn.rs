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
use kabi_sql::ast::{Show, Statement};
use kabi_sql::expr::Ty;
use kabi_sql::{
    Door, Engine, ExecError, Failure, INTERRUPTED, MAX_STATEMENT, Outcome, Process, ResultColumn,
    Session, Unwatched, Watch,
};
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
/// Tamaño máximo de una orden que se mira, mientras el motor está ocupado, por si es de
/// las que se atienden entonces ([`Connection::peek`]).
pub const PEEK: usize = 128;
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
    /// La orden es un `KILL` y espera su respuesta: buscar esa conexión, cortarla si
    /// [`Engine::may_kill`] lo permite y llamar a [`Connection::killed`].
    Kill {
        /// Identificador de la conexión que se quiere cortar.
        id: u64,
        /// Solo su sentencia en curso; si no, la conexión entera.
        query: bool,
    },
    /// Enviar la salida y cerrar.
    Close,
}

/// Qué pasó con un `KILL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Hecho (o no había nada que cortar).
    Done,
    /// No hay una conexión con ese identificador que pueda cortar
    /// (`ER_NO_SUCH_THREAD`, 1094). Una que no existe y una de otra cuenta se dicen
    /// igual: no se revela qué conexiones hay.
    Unknown,
    /// Se cortó a sí misma: su propia sentencia es la interrumpida (1317).
    Own,
}

/// Por qué deja de esperar un bloqueo una orden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cancel {
    /// Se agotó la espera (`ER_LOCK_WAIT_TIMEOUT`, 1205).
    Timeout,
    /// Alguien la cortó con `KILL` (`ER_QUERY_INTERRUPTED`, 1317).
    Killed,
}

/// Una orden aún sin leer, vista con el motor ocupado ([`Connection::peek`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peek {
    /// `KILL` a esa conexión; `query` si es solo a su sentencia.
    Kill { id: u64, query: bool },
    /// `SHOW [FULL] PROCESSLIST`.
    Processlist { full: bool },
    /// Un `SET` de una sesión sin transacción abierta: lo que un cliente envía nada
    /// más conectar.
    Set,
    /// `COM_PING`.
    Ping,
    /// Cualquier otra, o ninguna: espera su turno.
    Other,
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

/// Lo que le falta a una sentencia que aún no tiene respuesta.
#[derive(Debug, Clone, Copy)]
enum Rest {
    /// Esperar a esa transacción y repetirla.
    Wait(TxnId),
    /// Cortar esa conexión.
    Kill { id: u64, query: bool },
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
    id: u32,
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
    /// `KILL` enviado que espera su respuesta: la conexión que quiere cortar.
    asking: Option<u64>,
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
    let mut def = Column {
        name: c.name.clone(),
        org_name: c.name.clone(),
        charset,
        length,
        ty: kind,
        flags,
        decimals,
        ..Column::default()
    };
    // Si sale tal cual de una tabla, dice de cuál: con eso un cliente sabe qué fila y
    // qué columna cambiar. `NOT NULL` no se dice: un `JOIN` externo la puede dejar a
    // `NULL`.
    if let Some(o) = &c.origin {
        def.schema = o.schema.clone();
        def.table = o.alias.clone();
        def.org_table = o.table.clone();
        def.org_name = o.column.clone();
        for (on, bit) in [
            (o.primary, flag::PRI_KEY),
            (o.unique, flag::UNIQUE_KEY),
            (o.auto_increment, flag::AUTO_INCREMENT),
        ] {
            if on {
                def.flags |= bit;
            }
        }
    }
    def
}

impl Connection {
    /// Conexión nueva de un cliente que llega desde `host`. `nonce` es el reto: 20
    /// bytes aleatorios de la fuente criptográfica, sin ceros. `tls` dice si el
    /// transporte puede pasar a TLS. Deja el saludo en la salida.
    pub fn new(id: u32, nonce: [u8; NONCE], host: &str, tls: bool) -> Self {
        let mut c = Connection {
            id,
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
            asking: None,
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

    /// Identificador de la conexión: el del saludo y el de `CONNECTION_ID()`.
    pub fn id(&self) -> u32 {
        self.id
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
    pub fn cancel_wait<D: Disk>(
        &mut self,
        engine: &mut Engine<D>,
        why: Cancel,
        watch: &mut dyn Watch,
    ) -> Step {
        if self.pending.take().is_some() {
            match why {
                Cancel::Timeout => self.send_error(1205, "se agotó la espera de un bloqueo"),
                Cancel::Killed => {
                    self.send_error(INTERRUPTED, "se interrumpió la ejecución de la sentencia");
                }
            }
        }
        self.pump(engine, watch)
    }

    /// `true` si su orden en curso espera a otra transacción.
    pub fn waiting(&self) -> bool {
        self.pending.is_some()
    }

    /// La respuesta al `KILL` que esperaba ([`Step::Kill`]); después sigue con lo que
    /// haya llegado.
    pub fn killed<D: Disk>(
        &mut self,
        engine: &mut Engine<D>,
        verdict: Verdict,
        watch: &mut dyn Watch,
    ) -> Step {
        if let Some(id) = self.asking.take() {
            match verdict {
                Verdict::Done => self.send_ok(0, 0, false),
                Verdict::Unknown => self.send_error(
                    1094,
                    format!(
                        "no hay una conexión {id} que puedas cortar: las de otra cuenta \
                         necesitan el permiso CREATE USER en *.*"
                    ),
                ),
                Verdict::Own => {
                    self.send_error(INTERRUPTED, "se interrumpió la ejecución de la sentencia");
                }
            }
        }
        self.pump(engine, watch)
    }

    /// Bytes recibidos del cliente.
    pub fn receive<D: Disk>(&mut self, engine: &mut Engine<D>, bytes: &[u8]) -> Step {
        self.receive_watched(engine, bytes, &mut Unwatched)
    }

    /// Como [`Connection::receive`], con quien vigila las sentencias que se ejecuten.
    pub fn receive_watched<D: Disk>(
        &mut self,
        engine: &mut Engine<D>,
        bytes: &[u8],
        watch: &mut dyn Watch,
    ) -> Step {
        if matches!(self.state, State::Closed) {
            return Step::Close;
        }
        self.framer.feed(bytes);
        self.pump(engine, watch)
    }

    /// Guarda bytes recibidos sin ejecutar nada: los leerá la siguiente llamada a
    /// [`Connection::receive`]. Solo para una conexión ya autenticada, mientras el motor
    /// está ocupado con la sentencia de otra.
    pub fn feed(&mut self, bytes: &[u8]) {
        if matches!(self.state, State::Ready) {
            self.framer.feed(bytes);
        }
    }

    /// La siguiente orden de esta conexión, aún sin leer, si es de las que se atienden
    /// con el motor ocupado. No consume ni ejecuta nada.
    pub fn peek(&self) -> Peek {
        if !matches!(self.state, State::Ready) || self.pending.is_some() || self.asking.is_some() {
            return Peek::Other;
        }
        let Some(message) = self.framer.peek(0) else {
            return Peek::Other;
        };
        // Todas son cortas: lo demás ni se decodifica ni se analiza.
        if message.len() > PEEK {
            return Peek::Other;
        }
        let sql = match Command::decode(message, self.caps) {
            Ok(Command::Ping) => return Peek::Ping,
            Ok(Command::Query { sql, .. }) => sql,
            _ => return Peek::Other,
        };
        let idle = self.session.as_ref().is_some_and(|s| s.txn().is_none());
        match kabi_sql::parse(&sql).map(|p| p.statement) {
            Ok(Statement::Kill { query, id }) => Peek::Kill { id, query },
            Ok(Statement::Show(Show::Processlist { full })) => Peek::Processlist { full },
            // Con una transacción abierta, `SET autocommit = 1` la confirmaría.
            Ok(Statement::Set(_)) if idle => Peek::Set,
            _ => Peek::Other,
        }
    }

    /// Si la siguiente orden, aún sin leer, es un `KILL`: a qué conexión y si es solo
    /// a su sentencia.
    pub fn peek_kill(&self) -> Option<(u64, bool)> {
        match self.peek() {
            Peek::Kill { id, query } => Some((id, query)),
            _ => None,
        }
    }

    /// Si la siguiente orden es de las que se responden con el motor ocupado en la
    /// sentencia de otro (`SHOW PROCESSLIST`, un `SET` de sesión o un ping), la
    /// responde por su puerta y dice `true`. `others` son las demás conexiones.
    /// Cualquier otra orden se queda sin leer.
    pub fn glance(&mut self, door: &mut dyn Door, others: Vec<Process>) -> bool {
        let peek = self.peek();
        if matches!(peek, Peek::Other | Peek::Kill { .. }) {
            return false;
        }
        self.seq = 0;
        let Ok(message) = self.next_message() else {
            return false;
        };
        let Some(mut s) = self.session.take() else {
            return false;
        };
        let r = match (peek, Command::decode(&message, self.caps)) {
            (Peek::Processlist { full }, _) => door.processlist(&mut s, full, others),
            (Peek::Set, Ok(Command::Query { sql, .. })) => door.set(&mut s, &sql),
            _ => Ok(Outcome::Done { affected: 0 }),
        };
        self.session = Some(s);
        match r {
            // Por la puerta no se espera a nadie.
            Err(Failure::Wait(_)) => self.send_error(1040, "el servidor está ocupado"),
            r => {
                self.reply(r, false);
            }
        }
        true
    }

    /// Vuelve a intentar la orden que esperaba a otra transacción y sigue con lo que
    /// haya llegado después.
    pub fn resume<D: Disk>(&mut self, engine: &mut Engine<D>) -> Step {
        self.resume_watched(engine, &mut Unwatched)
    }

    /// Como [`Connection::resume`], con quien vigila las sentencias.
    pub fn resume_watched<D: Disk>(
        &mut self,
        engine: &mut Engine<D>,
        watch: &mut dyn Watch,
    ) -> Step {
        if let Some(c) = self.pending.take() {
            match self.command(engine, c, watch) {
                Step::Continue => {}
                step => return step,
            }
        }
        self.pump(engine, watch)
    }

    /// El siguiente mensaje completo, o el paso con el que acaba la lectura.
    fn next_message(&mut self) -> Result<Vec<u8>, Step> {
        match self.framer.next(&mut self.seq) {
            Ok(Some(m)) => Ok(m),
            Ok(None) => Err(Step::Continue),
            // `ER_NET_PACKETS_OUT_OF_ORDER`.
            Err(FrameError::Sequence { .. }) => Err(self.fatal(1156, "paquetes fuera de orden")),
            // `ER_NET_PACKET_TOO_LARGE`.
            Err(FrameError::TooLarge) => Err(self.fatal(1153, "mensaje demasiado grande")),
        }
    }

    /// Un mensaje del saludo: lo único que pide al motor es su puerta.
    fn greet(&mut self, door: &mut dyn Door, message: &[u8]) -> Step {
        match std::mem::replace(&mut self.state, State::Closed) {
            State::Hello => self.hello(door, message),
            State::Switch(login) => self.answer(door, login, message),
            State::Full(login) => self.password(door, login, message),
            State::Tls | State::Ready | State::Closed => unreachable!("no es del saludo"),
        }
    }

    /// Bytes de un cliente que aún no se ha autenticado, cuando el motor está ocupado
    /// con la sentencia de otro y solo ofrece su puerta (ver "Diseño del hito 14").
    /// Atiende el saludo y nada más: en cuanto la conexión queda autenticada **deja de
    /// leer**, y lo que el cliente haya enviado detrás espera a
    /// [`Connection::receive`].
    pub fn login(&mut self, door: &mut dyn Door, bytes: &[u8]) -> Step {
        if matches!(self.state, State::Closed) {
            return Step::Close;
        }
        self.framer.feed(bytes);
        loop {
            match self.state {
                State::Closed => return Step::Close,
                State::Tls | State::Ready => return Step::Continue,
                State::Hello | State::Switch(_) | State::Full(_) => {}
            }
            let message = match self.next_message() {
                Ok(m) => m,
                Err(step) => return step,
            };
            match self.greet(door, &message) {
                Step::Continue => {}
                step => return step,
            }
        }
    }

    /// El texto de la sentencia que espera a otra transacción, si es una consulta de
    /// texto.
    pub fn waiting_text(&self) -> Option<&str> {
        match &self.pending {
            Some(Command::Query { sql, .. }) => Some(sql),
            _ => None,
        }
    }

    /// Host desde el que llegó el cliente.
    pub fn host(&self) -> &str {
        &self.host
    }

    fn pump<D: Disk>(&mut self, engine: &mut Engine<D>, watch: &mut dyn Watch) -> Step {
        loop {
            if self.pending.is_some() || self.asking.is_some() {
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
            let message = match self.next_message() {
                Ok(m) => m,
                Err(step) => return step,
            };
            let step = match self.state {
                State::Ready => match Command::decode(&message, self.caps) {
                    Ok(c) => self.command(engine, c, watch),
                    // `ER_MALFORMED_PACKET`: la conexión sigue.
                    Err(e) => {
                        self.send_error(1835, e.to_string());
                        Step::Continue
                    }
                },
                _ => self.greet(engine, &message),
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
    fn hello(&mut self, door: &mut dyn Door, message: &[u8]) -> Step {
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
        self.answer(door, login, &r.auth)
    }

    /// La respuesta del cliente al reto.
    fn answer(&mut self, door: &mut dyn Door, login: Login, scramble: &[u8]) -> Step {
        if scramble.is_empty() {
            // Sin contraseña: no hay nada que proteger con un canal seguro.
            let r = door.authenticate(&login.user, &self.host, "");
            return self.entered(door, login, r);
        }
        match door.fast_authenticate(&login.user, &self.host, &self.nonce, scramble) {
            Ok(Some(s)) => {
                let mut m = Vec::new();
                encode_more_data(&[FAST_OK], &mut m);
                self.send(&m);
                self.entered(door, login, Ok(s))
            }
            Ok(None) => {
                let mut m = Vec::new();
                encode_more_data(&[FULL_NEEDED], &mut m);
                self.send(&m);
                self.state = State::Full(login);
                Step::Continue
            }
            Err(e) => self.entered(door, login, Err(e)),
        }
    }

    /// La contraseña, que solo se acepta por un canal seguro.
    fn password(&mut self, door: &mut dyn Door, login: Login, message: &[u8]) -> Step {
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
            Ok(p) => door.authenticate(&login.user, &self.host, p),
            Err(_) => door.authenticate(&login.user, &self.host, "\u{0}"),
        };
        self.entered(door, login, r)
    }

    /// Resultado de la autenticación: la sesión, o el error y el cierre.
    fn entered(&mut self, door: &mut dyn Door, login: Login, r: Result<Session, Failure>) -> Step {
        let mut s = match r {
            Ok(s) => s,
            Err(Failure::Error(e)) => return self.fatal(e.code, e.message),
            Err(Failure::Wait(_)) => return self.fatal(1040, "el servidor está ocupado"),
        };
        if let Some(db) = &login.database {
            // La sesión aún no tiene transacción: si no puede usar ese esquema, basta
            // con soltarla.
            if let Err(e) = door.choose(&mut s, db) {
                return match e {
                    Failure::Error(e) => self.fatal(e.code, e.message),
                    Failure::Wait(_) => self.fatal(1040, "el servidor está ocupado"),
                };
            }
        }
        s.set_id(u64::from(self.id));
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

    /// Envía el resultado de una sentencia. Devuelve lo que falta para acabarla.
    fn reply(&mut self, r: Result<Outcome, Failure>, binary: bool) -> Option<Rest> {
        match r {
            Ok(Outcome::Rows { columns, rows }) => self.send_rows(&columns, &rows, binary),
            Ok(Outcome::Done { affected }) => {
                let id = self.session.as_ref().map_or(0, Session::last_insert_id);
                self.send_ok(affected, id, false);
            }
            Ok(Outcome::Kill { query, id }) => return Some(Rest::Kill { id, query }),
            Err(Failure::Error(e)) => self.send_failure(&e),
            Err(Failure::Wait(t)) => return Some(Rest::Wait(t)),
        }
        None
    }

    fn command<D: Disk>(
        &mut self,
        engine: &mut Engine<D>,
        c: Command,
        watch: &mut dyn Watch,
    ) -> Step {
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
                let r = engine.execute_watched(&mut s, sql, &[], watch);
                self.session = Some(s);
                let rest = self.reply(r, false);
                return self.finish(c, rest);
            }
            Command::InitDb(db) => {
                let quoted = db.replace('`', "``");
                let r = engine.execute(&mut s, &format!("USE `{quoted}`"), &[]);
                self.session = Some(s);
                let rest = self.reply(r, false);
                return self.finish(c, rest);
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
                let r = engine.execute_prepared_watched(&mut s, *id, &e.values, watch);
                self.session = Some(s);
                let rest = self.reply(r, true);
                return self.finish(c, rest);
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

    /// Tras una sentencia: si tiene que esperar, se guarda para repetirla; si es un
    /// `KILL`, su respuesta queda pendiente de quien tiene las conexiones.
    fn finish(&mut self, c: Command, rest: Option<Rest>) -> Step {
        match rest {
            Some(Rest::Wait(t)) => {
                self.pending = Some(c);
                Step::Wait(t)
            }
            Some(Rest::Kill { id, query }) => {
                self.asking = Some(id);
                Step::Kill { id, query }
            }
            None => Step::Continue,
        }
    }
}
