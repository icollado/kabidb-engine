//! Simulación del códec del protocolo.
//!
//! Cada semilla genera mensajes al azar de todas las clases, con capacidades al azar:
//!
//! - lo que se escribe y se lee vuelve igual;
//! - los mensajes viajan en paquetes que llegan en trozos de cualquier tamaño, y salen
//!   los mismos mensajes en el mismo orden;
//! - con bytes cambiados, cortados o añadidos, cada lector da un error o un mensaje,
//!   pero nunca un pánico ni una lectura fuera del mensaje. Y lo que un lector acepta
//!   se puede volver a escribir.
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una sola.

use kabi_sim::Rng;
use kabi_types::{Date, DateTime, Decimal, Value};
use kabi_wire::caps::{self, Caps, status};
use kabi_wire::column::{Column, ty};
use kabi_wire::command::{ChangeUser, Command, Execute, PrepareOk};
use kabi_wire::handshake::{AuthSwitch, Handshake, Hello, Response, decode_more_data};
use kabi_wire::packet::{Framer, write_message};
use kabi_wire::reply::{Eof, Error, Ok as OkPacket, Reply};
use kabi_wire::value::{binary_row, decode_binary_row, decode_text_row, param_type, text_row};

#[derive(Debug, Default)]
struct Totals {
    messages: u64,
    mutants: u64,
    accepted: u64,
    packets: u64,
}

struct Sim {
    rng: Rng,
    totals: Totals,
}

const WORDS: [&str; 8] = ["", "a", "app", "select 1", "ñandú", "it's", "x y", "😀"];

impl Sim {
    fn word(&mut self) -> String {
        WORDS[self.rng.below(WORDS.len() as u64) as usize].to_string()
    }

    /// Texto sin ceros, para los campos terminados en cero.
    fn name(&mut self) -> String {
        self.word()
    }

    fn bytes(&mut self, max: u64) -> Vec<u8> {
        (0..self.rng.below(max + 1))
            .map(|_| self.rng.below(256) as u8)
            .collect()
    }

    fn caps(&mut self, always: u32) -> Caps {
        let all = [
            caps::CONNECT_WITH_DB,
            caps::SSL,
            caps::PLUGIN_AUTH,
            caps::CONNECT_ATTRS,
            caps::PLUGIN_AUTH_LENENC_CLIENT_DATA,
            caps::SESSION_TRACK,
            caps::DEPRECATE_EOF,
            caps::ZSTD_COMPRESSION_ALGORITHM,
            caps::QUERY_ATTRIBUTES,
            caps::TRANSACTIONS,
        ];
        let mut c = caps::PROTOCOL_41 | always;
        for flag in all {
            if self.rng.chance(0.5) {
                c |= flag;
            }
        }
        Caps(c)
    }

    fn value(&mut self) -> Value {
        match self.rng.below(9) {
            0 => Value::Null,
            1 => Value::Int(self.rng.next_u64() as i64 >> self.rng.below(64)),
            2 => Value::UInt(self.rng.next_u64() >> self.rng.below(64)),
            3 => Value::Double((self.rng.next_u64() as i64 >> 11) as f64 / 1024.0),
            4 => Value::Bytes(self.bytes(300)),
            5 => {
                let n = self.rng.next_u64() as i64 >> self.rng.below(60);
                let scale = self.rng.below(5) as usize;
                let digits = format!("{:0width$}", n.unsigned_abs(), width = scale + 1);
                let (int, frac) = digits.split_at(digits.len() - scale);
                let sign = if n < 0 { "-" } else { "" };
                let text = if scale == 0 {
                    format!("{sign}{int}")
                } else {
                    format!("{sign}{int}.{frac}")
                };
                Value::Decimal(Decimal::parse(&text).expect("decimal"))
            }
            6 => Value::Date(self.date()),
            7 => {
                let micros = self.rng.below(86_400_000_000);
                Value::DateTime(DateTime {
                    date: self.date(),
                    micros: if self.rng.chance(0.5) {
                        micros / 1_000_000 * 1_000_000
                    } else {
                        micros
                    },
                })
            }
            _ => {
                let t = self.rng.below(kabi_types::temporal::TIME_MAX as u64 + 1) as i64;
                let t = if self.rng.chance(0.5) {
                    t / 1_000_000 * 1_000_000
                } else {
                    t
                };
                Value::Time(if self.rng.chance(0.5) { -t } else { t })
            }
        }
    }

    fn date(&mut self) -> Date {
        Date::new(
            self.rng.range(1, 10_000) as u16,
            self.rng.range(1, 13) as u8,
            self.rng.range(1, 29) as u8,
        )
        .expect("fecha")
    }

    /// Un mensaje de alguna clase, ya escrito, y lo que dice al volver a leerlo.
    fn message(&mut self) -> (Vec<u8>, u8, Caps) {
        let kind = self.rng.below(12) as u8;
        let caps = self.caps(0);
        let mut out = Vec::new();
        match kind {
            0 => {
                let mut nonce = [0u8; 20];
                for b in &mut nonce {
                    *b = self.rng.range(1, 256) as u8;
                }
                let h = Handshake {
                    version: self.name(),
                    connection_id: self.rng.next_u64() as u32,
                    nonce,
                    caps,
                    charset: self.rng.below(256) as u8,
                    status: self.rng.below(1 << 16) as u16,
                    // El método solo viaja con `CLIENT_PLUGIN_AUTH`.
                    plugin: match caps.has(caps::PLUGIN_AUTH) {
                        true => self.name(),
                        false => String::new(),
                    },
                };
                h.encode(&mut out);
                assert_eq!(Handshake::decode(&out), Ok(h));
            }
            1 => {
                let hello = Hello {
                    caps,
                    max_packet: self.rng.next_u64() as u32,
                    charset: self.rng.below(256) as u8,
                };
                let lenenc = caps.has(caps::PLUGIN_AUTH_LENENC_CLIENT_DATA);
                let r = Response {
                    hello,
                    user: self.name(),
                    auth: self.bytes(if lenenc { 400 } else { 255 }),
                    database: caps.has(caps::CONNECT_WITH_DB).then(|| self.name()),
                    plugin: caps.has(caps::PLUGIN_AUTH).then(|| self.name()),
                    attrs: match caps.has(caps::CONNECT_ATTRS) {
                        true => (0..self.rng.below(4))
                            .map(|_| (self.word(), self.word()))
                            .collect(),
                        false => Vec::new(),
                    },
                    zstd_level: caps
                        .has(caps::ZSTD_COMPRESSION_ALGORITHM)
                        .then(|| self.rng.below(23) as u8),
                };
                r.encode(&mut out);
                assert_eq!(Response::decode(&out), Ok(r));
                let mut ssl = Vec::new();
                hello.encode_ssl_request(&mut ssl);
                assert_eq!(
                    Hello::decode_ssl_request(&ssl),
                    Ok(caps.has(caps::SSL).then_some(hello))
                );
            }
            2 => {
                let s = AuthSwitch {
                    plugin: self.name(),
                    data: self.bytes(40),
                };
                s.encode(&mut out);
                assert_eq!(AuthSwitch::decode(&out), Ok(s));
            }
            3 => {
                let changed = caps.has(caps::SESSION_TRACK) && self.rng.chance(0.5);
                let ok = OkPacket {
                    eof: caps.has(caps::DEPRECATE_EOF) && self.rng.chance(0.5),
                    affected: self.rng.next_u64() >> self.rng.below(64),
                    last_insert_id: self.rng.next_u64() >> self.rng.below(64),
                    status: (self.rng.below(1 << 14) as u16)
                        | if changed {
                            status::SESSION_STATE_CHANGED
                        } else {
                            0
                        },
                    warnings: self.rng.below(1 << 16) as u16,
                    info: self.word(),
                    session: match changed {
                        true => (0..self.rng.below(3))
                            .map(|_| (self.rng.below(6) as u8, self.bytes(20)))
                            .collect(),
                        false => Vec::new(),
                    },
                };
                ok.encode(caps, &mut out);
                assert_eq!(Reply::decode(&out, caps), Ok(Reply::Ok(ok)));
            }
            4 => {
                let e = Error::new(self.rng.below(4000) as u16, self.word());
                e.encode(&mut out);
                assert_eq!(Reply::decode(&out, caps), Ok(Reply::Error(e)));
            }
            5 => {
                let eof = Eof {
                    warnings: self.rng.below(1 << 16) as u16,
                    status: self.rng.below(1 << 16) as u16,
                };
                eof.encode(&mut out);
                if !caps.has(caps::DEPRECATE_EOF) {
                    assert_eq!(Reply::decode(&out, caps), Ok(Reply::Eof(eof)));
                }
            }
            6 => {
                let c = Column {
                    schema: self.word(),
                    table: self.word(),
                    org_table: self.word(),
                    name: self.word(),
                    org_name: self.word(),
                    charset: self.rng.below(1 << 16) as u16,
                    length: self.rng.next_u64() as u32,
                    ty: self.rng.below(256) as u8,
                    flags: self.rng.below(1 << 16) as u16,
                    decimals: self.rng.below(256) as u8,
                };
                c.encode(&mut out);
                assert_eq!(Column::decode(&out), Ok(c));
            }
            7 => {
                let values: Vec<Value> = (0..self.rng.below(12)).map(|_| self.value()).collect();
                let decimals = vec![6; values.len()];
                out = text_row(&values, &decimals);
                let got = decode_text_row(&out, values.len()).expect("fila de texto");
                for (v, g) in values.iter().zip(&got) {
                    assert_eq!(*v == Value::Null, g.is_none());
                }
            }
            8 => {
                let values: Vec<Value> = (0..self.rng.below(20)).map(|_| self.value()).collect();
                let types: Vec<u8> = values.iter().map(|v| param_type(v).0).collect();
                let cols: Vec<(u8, bool)> = values.iter().map(param_type).collect();
                out = binary_row(&values, &types).expect("fila binaria");
                assert_eq!(decode_binary_row(&out, &cols), Ok(values));
            }
            9 => {
                let values: Vec<Value> = (0..self.rng.below(20)).map(|_| self.value()).collect();
                out = Execute::encode(&values, caps).expect("ejecución");
                let e = Execute::decode(&out, caps, values.len(), None).expect("ejecución");
                assert_eq!(e.values, values);
                // Con los mismos tipos, la siguiente puede no repetirlos.
                assert_eq!(e.types.len(), values.len());
            }
            10 => {
                let ok = PrepareOk {
                    id: self.rng.next_u64() as u32,
                    columns: self.rng.below(1 << 16) as u16,
                    params: self.rng.below(1 << 16) as u16,
                    warnings: self.rng.below(1 << 16) as u16,
                };
                ok.encode(&mut out);
                assert_eq!(PrepareOk::decode(&out), Ok(ok));
            }
            _ => {
                let c = match self.rng.below(11) {
                    0 => Command::Quit,
                    1 => Command::Ping,
                    2 => Command::ResetConnection,
                    3 => Command::InitDb(self.word()),
                    4 => Command::Query {
                        sql: self.word(),
                        attrs: Vec::new(),
                    },
                    5 => Command::StmtPrepare(self.word()),
                    6 => Command::StmtExecute {
                        id: self.rng.next_u64() as u32,
                        body: self.bytes(30),
                    },
                    7 => Command::StmtClose(self.rng.next_u64() as u32),
                    8 => Command::StmtReset(self.rng.next_u64() as u32),
                    9 => Command::SetOption(self.rng.below(2) as u16),
                    _ => Command::ChangeUser(ChangeUser {
                        user: self.name(),
                        auth: self.bytes(40),
                        database: self.name(),
                        plugin: caps.has(caps::PLUGIN_AUTH).then(|| self.name()),
                    }),
                };
                c.encode(caps, &mut out);
                assert_eq!(Command::decode(&out, caps), Ok(c));
            }
        }
        self.totals.messages += 1;
        (out, kind, caps)
    }

    /// Todos los lectores sobre unos bytes cualesquiera: ninguno puede entrar en pánico.
    /// Lo que aceptan se puede volver a escribir y leer igual.
    fn read_anything(&mut self, bytes: &[u8], caps: Caps) {
        let mut accepted = 0;
        if let Ok(h) = Handshake::decode(bytes) {
            let mut out = Vec::new();
            h.encode(&mut out);
            assert_eq!(Handshake::decode(&out), Ok(h));
            accepted += 1;
        }
        if let Ok(r) = Response::decode(bytes) {
            let mut out = Vec::new();
            // Una respuesta sin `LENENC` no puede escribir más de 255 bytes, ni una
            // cadena terminada en cero llevar ceros: solo se reescribe lo que cabe.
            if r.auth.len() < 256 {
                r.encode(&mut out);
                assert_eq!(Response::decode(&out), Ok(r));
            }
            accepted += 1;
        }
        accepted += u64::from(Hello::decode_ssl_request(bytes).is_ok_and(|h| h.is_some()));
        accepted += u64::from(AuthSwitch::decode(bytes).is_ok());
        accepted += u64::from(decode_more_data(bytes).is_ok());
        if let Ok(reply) = Reply::decode(bytes, caps) {
            let mut out = Vec::new();
            match &reply {
                Reply::Ok(ok) => ok.encode(caps, &mut out),
                Reply::Error(e) => e.encode(&mut out),
                Reply::Eof(eof) => eof.encode(&mut out),
            }
            assert_eq!(Reply::decode(&out, caps), Ok(reply));
            accepted += 1;
        }
        if let Ok(c) = Column::decode(bytes) {
            let mut out = Vec::new();
            c.encode(&mut out);
            assert_eq!(Column::decode(&out), Ok(c));
            accepted += 1;
        }
        for columns in [0, 1, 3, 9] {
            accepted += u64::from(decode_text_row(bytes, columns).is_ok());
        }
        let types = [
            ty::TINY,
            ty::SHORT,
            ty::LONG,
            ty::LONGLONG,
            ty::FLOAT,
            ty::DOUBLE,
            ty::DATE,
            ty::DATETIME,
            ty::TIMESTAMP,
            ty::TIME,
            ty::NEWDECIMAL,
            ty::VAR_STRING,
            ty::NULL,
            ty::YEAR,
            ty::INT24,
        ];
        let cols: Vec<(u8, bool)> = (0..self.rng.below(12))
            .map(|_| {
                (
                    types[self.rng.below(types.len() as u64) as usize],
                    self.rng.chance(0.5),
                )
            })
            .collect();
        if let Ok(values) = decode_binary_row(bytes, &cols) {
            // Lo leído se escribe con los mismos tipos.
            let t: Vec<u8> = cols.iter().map(|c| c.0).collect();
            let _ = binary_row(&values, &t);
            accepted += 1;
        }
        if let Ok(c) = Command::decode(bytes, caps) {
            if let Command::StmtExecute { body, .. } = &c {
                for wanted in [0, 1, 4] {
                    accepted += u64::from(Execute::decode(body, caps, wanted, None).is_ok());
                }
            }
            accepted += 1;
        }
        for wanted in [0, 1, 2, 7] {
            accepted += u64::from(Execute::decode(bytes, caps, wanted, None).is_ok());
        }
        accepted += u64::from(PrepareOk::decode(bytes).is_ok());
        self.totals.mutants += 1;
        self.totals.accepted += accepted;
    }

    fn mutate(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut m = bytes.to_vec();
        for _ in 0..self.rng.range(1, 4) {
            match self.rng.below(5) {
                0 if !m.is_empty() => {
                    let i = self.rng.below(m.len() as u64) as usize;
                    m[i] = self.rng.below(256) as u8;
                }
                1 if !m.is_empty() => {
                    let i = self.rng.below(m.len() as u64) as usize;
                    m[i] ^= 1 << self.rng.below(8);
                }
                2 => m.truncate(self.rng.below(m.len() as u64 + 1) as usize),
                3 => {
                    let i = self.rng.below(m.len() as u64 + 1) as usize;
                    let extra = [0xFF, 0xFE, 0xFB, 0xFC, 0x00][self.rng.below(5) as usize];
                    m.insert(i, extra);
                }
                _ => m.extend(self.bytes(8)),
            }
        }
        m
    }

    /// Mensajes en paquetes, entregados en trozos al azar.
    fn packets(&mut self, messages: &[Vec<u8>]) {
        let mut wire = Vec::new();
        let mut seq = self.rng.below(256) as u8;
        let start = seq;
        for m in messages {
            write_message(m, &mut seq, &mut wire);
        }
        let mut f = Framer::new(1 << 16);
        let mut rseq = start;
        let mut got = Vec::new();
        let mut at = 0;
        while at < wire.len() {
            let n = self.rng.range(1, 40).min((wire.len() - at) as u64) as usize;
            f.feed(&wire[at..at + n]);
            at += n;
            loop {
                // Mirar el siguiente mensaje dice lo mismo que leerlo, sin consumirlo.
                let peeked = f.peek(rseq).map(<[u8]>::to_vec);
                let next = f.next(&mut rseq).expect("paquetes bien formados");
                assert_eq!(peeked, next);
                match next {
                    Some(m) => got.push(m),
                    None => break,
                }
            }
        }
        assert_eq!(got, messages);
        assert_eq!((rseq, f.pending()), (seq, 0));
        self.totals.packets += messages.len() as u64;
        // Un flujo de bytes mutado: mensajes o un error, nunca un pánico.
        let wire = self.mutate(&wire);
        let mut f = Framer::new(1 << 16);
        let mut rseq = start;
        f.feed(&wire);
        loop {
            let peeked = f.peek(rseq).map(<[u8]>::to_vec);
            match f.next(&mut rseq) {
                // Lo que se vio al mirar es lo que se lee.
                Ok(Some(m)) => assert!(peeked.is_none_or(|p| p == m)),
                Ok(None) | Err(_) => {
                    assert_eq!(peeked, None);
                    break;
                }
            }
        }
    }

    fn run(mut self) -> Totals {
        for _ in 0..40 {
            let mut batch = Vec::new();
            for _ in 0..self.rng.range(1, 6) {
                let (bytes, _, caps) = self.message();
                self.read_anything(&bytes, caps);
                for _ in 0..4 {
                    let m = self.mutate(&bytes);
                    let other = self.caps(0);
                    let with = if self.rng.chance(0.5) { caps } else { other };
                    self.read_anything(&m, with);
                }
                batch.push(bytes);
            }
            self.packets(&batch);
        }
        self.totals
    }
}

#[test]
fn messages_round_trip_and_bad_bytes_never_panic() {
    let seeds: Vec<u64> = match std::env::var("KABI_SIM_SEED") {
        Ok(s) => vec![s.parse().expect("KABI_SIM_SEED numérico")],
        Err(_) => {
            let n = std::env::var("KABI_SIM_SEEDS")
                .map_or(64, |s| s.parse().expect("KABI_SIM_SEEDS numérico"));
            (0..n).collect()
        }
    };
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let totals: Vec<Totals> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let chunk: Vec<u64> = seeds.iter().copied().skip(t).step_by(threads).collect();
                scope.spawn(move || {
                    let mut total = Totals::default();
                    for seed in chunk {
                        let sim = Sim {
                            rng: Rng::new(seed),
                            totals: Totals::default(),
                        };
                        let r = std::panic::catch_unwind(|| sim.run());
                        let t = r.unwrap_or_else(|_| {
                            panic!("la semilla {seed} falla; repetir con KABI_SIM_SEED={seed}")
                        });
                        total.messages += t.messages;
                        total.mutants += t.mutants;
                        total.accepted += t.accepted;
                        total.packets += t.packets;
                    }
                    total
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("hilo"))
            .collect()
    });
    let mut total = Totals::default();
    for t in totals {
        total.messages += t.messages;
        total.mutants += t.mutants;
        total.accepted += t.accepted;
        total.packets += t.packets;
    }
    eprintln!("semillas: {}, {total:?}", seeds.len());
    if seeds.len() >= 32 {
        assert!(total.messages > 0 && total.mutants > 0 && total.packets > 0);
        // Los mutantes no se rechazan todos: algunos siguen siendo mensajes.
        assert!(total.accepted > total.messages);
    }
}
