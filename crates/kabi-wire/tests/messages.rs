//! Mensajes del protocolo, byte a byte, con los ejemplos de la documentación de MySQL.

use kabi_types::{Date, DateTime, Decimal, Value};
use kabi_wire::caps::{self, Caps, status};
use kabi_wire::codec::{Reader, put_lenenc};
use kabi_wire::column::{CHARSET_UTF8MB4, Column, flag, ty};
use kabi_wire::command::{ChangeUser, Command, Execute, ParamType, PrepareOk};
use kabi_wire::handshake::{
    AuthSwitch, Handshake, Hello, Response, decode_more_data, encode_more_data,
};
use kabi_wire::packet::{FrameError, Framer, MAX_PAYLOAD, write_message};
use kabi_wire::reply::{Eof, Error, Ok as OkPacket, Reply, sqlstate};
use kabi_wire::value::{
    binary_row, decode_binary_row, decode_text_row, get_binary, put_binary, text_row,
};

fn lenenc(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    put_lenenc(&mut out, v);
    out
}

#[test]
fn length_encoded_integers() {
    assert_eq!(lenenc(0), [0]);
    assert_eq!(lenenc(250), [0xFA]);
    assert_eq!(lenenc(251), [0xFC, 0xFB, 0x00]);
    assert_eq!(lenenc(0xFFFF), [0xFC, 0xFF, 0xFF]);
    assert_eq!(lenenc(0x1_0000), [0xFD, 0x00, 0x00, 0x01]);
    assert_eq!(lenenc(0xFF_FFFF), [0xFD, 0xFF, 0xFF, 0xFF]);
    assert_eq!(lenenc(0x100_0000), [0xFE, 0, 0, 0, 1, 0, 0, 0, 0]);
    for v in [
        0,
        250,
        251,
        0xFFFF,
        0x1_0000,
        0xFF_FFFF,
        0x100_0000,
        u64::MAX,
    ] {
        let bytes = lenenc(v);
        let mut r = Reader::new(&bytes);
        assert_eq!(r.lenenc(), Ok(v));
        assert!(r.is_empty());
    }
    // 0xFB es el NULL de una fila y 0xFF, un error: no son enteros.
    assert!(Reader::new(&[0xFB]).lenenc().is_err());
    assert!(Reader::new(&[0xFF]).lenenc().is_err());
    // Nunca lee más allá del final.
    assert!(Reader::new(&[0xFC, 1]).lenenc().is_err());
    assert!(Reader::new(&[5, 1, 2]).lenenc_bytes().is_err());
    assert!(
        Reader::new(&[0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
            .lenenc_bytes()
            .is_err()
    );
    assert!(Reader::new(b"sin cero").nul_bytes().is_err());
    let mut r = Reader::new(b"ab\0c");
    assert_eq!(r.nul_bytes(), Ok(&b"ab"[..]));
    assert_eq!(r.rest(), b"c");
}

#[test]
fn packets_split_and_join() {
    let mut out = Vec::new();
    let mut seq = 0;
    write_message(b"hola", &mut seq, &mut out);
    assert_eq!(out, [4, 0, 0, 0, b'h', b'o', b'l', b'a']);
    assert_eq!(seq, 1);
    // Byte a byte llega igual.
    let mut f = Framer::new(1 << 20);
    let mut rseq = 0;
    for b in &out[..out.len() - 1] {
        f.feed(&[*b]);
        assert_eq!(f.next(&mut rseq), Ok(None));
    }
    f.feed(&out[out.len() - 1..]);
    assert_eq!(f.next(&mut rseq), Ok(Some(b"hola".to_vec())));
    assert_eq!((rseq, f.pending()), (1, 0));
    // Un mensaje vacío es un paquete vacío.
    let mut out = Vec::new();
    write_message(b"", &mut seq, &mut out);
    assert_eq!(out, [0, 0, 0, 1]);
    // Uno que llena un paquete exacto termina con otro vacío; uno mayor sigue.
    for extra in [0usize, 1, 5] {
        let message = vec![7u8; MAX_PAYLOAD + extra];
        let mut out = Vec::new();
        let mut seq = 254;
        write_message(&message, &mut seq, &mut out);
        assert_eq!(out.len(), message.len() + 8);
        assert_eq!(&out[..4], [0xFF, 0xFF, 0xFF, 254]);
        assert_eq!(out[4 + MAX_PAYLOAD + 3], 255);
        // La secuencia da la vuelta.
        assert_eq!(seq, 0);
        let mut f = Framer::new(MAX_PAYLOAD + 5);
        let mut rseq = 254;
        f.feed(&out);
        assert_eq!(f.next(&mut rseq).unwrap().unwrap().len(), message.len());
        assert_eq!(rseq, 0);
    }
    // Dos mensajes seguidos.
    let mut out = Vec::new();
    let mut seq = 0;
    write_message(b"a", &mut seq, &mut out);
    write_message(b"bc", &mut seq, &mut out);
    let mut f = Framer::new(10);
    let mut rseq = 0;
    f.feed(&out);
    assert_eq!(f.next(&mut rseq), Ok(Some(b"a".to_vec())));
    assert_eq!(f.next(&mut rseq), Ok(Some(b"bc".to_vec())));
    assert_eq!(f.next(&mut rseq), Ok(None));
}

#[test]
fn bad_packets_are_refused_early() {
    // La secuencia tiene que ser la que toca.
    let mut f = Framer::new(100);
    f.feed(&[1, 0, 0, 3, b'x']);
    assert_eq!(
        f.next(&mut 0),
        Err(FrameError::Sequence {
            expected: 0,
            got: 3
        })
    );
    // El tamaño se comprueba con la cabecera, sin esperar el contenido.
    let mut f = Framer::new(100);
    f.feed(&[101, 0, 0, 0]);
    assert_eq!(f.next(&mut 0), Err(FrameError::TooLarge));
    let mut f = Framer::new(100);
    f.feed(&[100, 0, 0, 0]);
    assert_eq!(f.next(&mut 0), Ok(None));
    // También el de un mensaje en varios paquetes.
    let mut f = Framer::new(MAX_PAYLOAD + 10);
    let mut seq = 0;
    f.feed(&[0xFF, 0xFF, 0xFF, 0]);
    f.feed(&vec![0u8; MAX_PAYLOAD]);
    f.feed(&[11, 0, 0, 1]);
    assert_eq!(f.next(&mut seq), Err(FrameError::TooLarge));
    f.set_limit(MAX_PAYLOAD + 11);
    f.feed(&[0u8; 11]);
    assert_eq!(f.next(&mut seq).unwrap().unwrap().len(), MAX_PAYLOAD + 11);
}

fn handshake() -> Handshake {
    let mut nonce = [0u8; 20];
    for (i, b) in nonce.iter_mut().enumerate() {
        *b = b'a' + i as u8;
    }
    Handshake {
        version: "8.4.0-kabidb".to_string(),
        connection_id: 0x0102_0304,
        nonce,
        caps: Caps(caps::PROTOCOL_41 | caps::PLUGIN_AUTH | caps::SSL | caps::DEPRECATE_EOF),
        charset: 255,
        status: status::AUTOCOMMIT,
        plugin: "caching_sha2_password".to_string(),
    }
}

#[test]
fn server_handshake() {
    let h = handshake();
    let mut out = Vec::new();
    h.encode(&mut out);
    let mut want = vec![10];
    want.extend_from_slice(b"8.4.0-kabidb\0");
    want.extend_from_slice(&[4, 3, 2, 1]);
    want.extend_from_slice(b"abcdefgh\0");
    // Capacidades bajas, colación, estado y capacidades altas.
    want.extend_from_slice(&[0x00, 0x0A, 255, 2, 0, 0x08, 0x01]);
    // Longitud del reto con su cero, y diez ceros.
    want.push(21);
    want.extend_from_slice(&[0; 10]);
    want.extend_from_slice(b"ijklmnopqrst\0");
    want.extend_from_slice(b"caching_sha2_password\0");
    assert_eq!(out, want);
    assert_eq!(Handshake::decode(&out), Ok(h));
    assert!(Handshake::decode(&out[..out.len() - 1]).is_err());
    let mut other = out.clone();
    other[0] = 9;
    assert!(Handshake::decode(&other).is_err());
}

#[test]
fn client_response() {
    let hello = Hello {
        caps: Caps(
            caps::PROTOCOL_41
                | caps::SSL
                | caps::PLUGIN_AUTH
                | caps::CONNECT_WITH_DB
                | caps::CONNECT_ATTRS
                | caps::PLUGIN_AUTH_LENENC_CLIENT_DATA,
        ),
        max_packet: 1 << 24,
        charset: 255,
    };
    // SSLRequest: los 32 primeros bytes de la respuesta, y nada más.
    let mut ssl = Vec::new();
    hello.encode_ssl_request(&mut ssl);
    assert_eq!(ssl.len(), 32);
    assert_eq!(Hello::decode_ssl_request(&ssl), Ok(Some(hello)));
    let r = Response {
        hello,
        user: "ana".to_string(),
        auth: vec![1, 2, 3],
        database: Some("app".to_string()),
        plugin: Some("caching_sha2_password".to_string()),
        attrs: vec![("_client_name".to_string(), "kabi".to_string())],
        zstd_level: None,
    };
    let mut out = Vec::new();
    r.encode(&mut out);
    assert_eq!(&out[..32], &ssl[..]);
    assert_eq!(&out[32..36], b"ana\0");
    assert_eq!(&out[36..40], [3, 1, 2, 3]);
    assert_eq!(&out[40..44], b"app\0");
    assert_eq!(Response::decode(&out), Ok(r.clone()));
    // La respuesta completa no es un SSLRequest, y sin CLIENT_SSL tampoco.
    assert_eq!(Hello::decode_ssl_request(&out), Ok(None));
    let plain = Hello {
        caps: Caps(caps::PROTOCOL_41),
        ..hello
    };
    let mut bytes = Vec::new();
    plain.encode_ssl_request(&mut bytes);
    assert_eq!(Hello::decode_ssl_request(&bytes), Ok(None));
    // Sin las capacidades, los campos no van; la respuesta con un byte de longitud.
    let small = Response {
        hello: plain,
        database: None,
        plugin: None,
        attrs: Vec::new(),
        ..r.clone()
    };
    let mut out = Vec::new();
    small.encode(&mut out);
    assert_eq!(out.len(), 32 + 4 + 4);
    assert_eq!(Response::decode(&out), Ok(small));
    // Un cliente anterior al protocolo 4.1 no se atiende.
    let mut old = Vec::new();
    Hello {
        caps: Caps(caps::SSL),
        ..hello
    }
    .encode_ssl_request(&mut old);
    assert!(Hello::decode_ssl_request(&old).is_err());
    // Atributos cortados o un usuario que no es UTF-8.
    let mut cut = Vec::new();
    r.encode(&mut cut);
    cut.truncate(cut.len() - 2);
    assert!(Response::decode(&cut).is_err());
    let mut bad = Vec::new();
    r.encode(&mut bad);
    bad[32] = 0xFF;
    assert!(Response::decode(&bad).is_err());
}

#[test]
fn authentication_messages() {
    let s = AuthSwitch {
        plugin: "caching_sha2_password".to_string(),
        data: b"abcdefghijklmnopqrst\0".to_vec(),
    };
    let mut out = Vec::new();
    s.encode(&mut out);
    assert_eq!(out[0], 0xFE);
    assert_eq!(AuthSwitch::decode(&out), Ok(s));
    assert!(AuthSwitch::decode(&[0x01, 0]).is_err());
    let mut out = Vec::new();
    encode_more_data(&[4], &mut out);
    assert_eq!(out, [1, 4]);
    assert_eq!(decode_more_data(&out), Ok(&[4u8][..]));
    assert!(decode_more_data(&[0, 4]).is_err());
    assert!(decode_more_data(&[]).is_err());
}

#[test]
fn generic_replies() {
    let all = Caps(caps::PROTOCOL_41 | caps::DEPRECATE_EOF | caps::SESSION_TRACK);
    let old = Caps(caps::PROTOCOL_41);
    // El ejemplo de la documentación: OK con autocommit.
    let ok = OkPacket {
        status: status::AUTOCOMMIT,
        ..OkPacket::default()
    };
    let mut out = Vec::new();
    ok.encode(old, &mut out);
    assert_eq!(out, [0, 0, 0, 2, 0, 0, 0]);
    assert_eq!(Reply::decode(&out, old), Ok(Reply::Ok(ok.clone())));
    let mut out = Vec::new();
    ok.encode(all, &mut out);
    assert_eq!(out, [0, 0, 0, 2, 0, 0, 0]);
    // Con texto: hasta el final, o con su longitud si se sigue el estado de la sesión.
    let ok = OkPacket {
        affected: 300,
        last_insert_id: 7,
        status: status::AUTOCOMMIT | status::IN_TRANS,
        warnings: 2,
        info: "hecho".to_string(),
        ..OkPacket::default()
    };
    let mut out = Vec::new();
    ok.encode(old, &mut out);
    assert_eq!(
        out,
        [
            0, 0xFC, 0x2C, 0x01, 7, 3, 0, 2, 0, b'h', b'e', b'c', b'h', b'o'
        ]
    );
    assert_eq!(Reply::decode(&out, old), Ok(Reply::Ok(ok.clone())));
    let mut out = Vec::new();
    ok.encode(all, &mut out);
    assert_eq!(&out[9..], [5, b'h', b'e', b'c', b'h', b'o']);
    assert_eq!(Reply::decode(&out, all), Ok(Reply::Ok(ok)));
    // Cambios de estado de la sesión.
    let ok = OkPacket {
        eof: true,
        status: status::SESSION_STATE_CHANGED,
        session: vec![(1, b"\x03app".to_vec())],
        ..OkPacket::default()
    };
    let mut out = Vec::new();
    ok.encode(all, &mut out);
    assert_eq!(
        out,
        [0xFE, 0, 0, 0, 0x40, 0, 0, 0, 6, 1, 4, 3, b'a', b'p', b'p']
    );
    assert_eq!(Reply::decode(&out, all), Ok(Reply::Ok(ok)));
    // ERR: el ejemplo de la documentación.
    let e = Error::new(1096, "No tables used");
    let mut out = Vec::new();
    e.encode(&mut out);
    let mut want = vec![0xFF, 0x48, 0x04];
    want.extend_from_slice(b"#HY000No tables used");
    assert_eq!(out, want);
    assert_eq!(Reply::decode(&out, old), Ok(Reply::Error(e)));
    assert!(Reply::decode(&out[..5], old).is_err());
    // EOF: solo para quien no negoció CLIENT_DEPRECATE_EOF, y solo si es corto.
    let eof = Eof {
        warnings: 0,
        status: status::AUTOCOMMIT,
    };
    let mut out = Vec::new();
    eof.encode(&mut out);
    assert_eq!(out, [0xFE, 0, 0, 2, 0]);
    assert_eq!(Reply::decode(&out, old), Ok(Reply::Eof(eof)));
    // Con CLIENT_DEPRECATE_EOF, 0xFE es un OK entero: un EOF se queda corto.
    assert!(Reply::decode(&out, all).is_err());
    assert!(Reply::decode(&[0xFE, 0, 0, 0, 0, 0, 0, 0, 0], old).is_err());
    assert!(Reply::decode(&[0x05], old).is_err());
    assert!(Reply::decode(&[], old).is_err());
}

#[test]
fn error_states() {
    for (code, state) in [
        (1045, "28000"),
        (1046, "3D000"),
        (1062, "23000"),
        (1064, "42000"),
        (1146, "42S02"),
        (1054, "42S22"),
        (1050, "42S01"),
        (1213, "40001"),
        (1452, "23000"),
        (1235, "42000"),
        (1153, "08S01"),
        (1156, "08S01"),
        (1136, "21S01"),
        (1242, "21000"),
        (1264, "22003"),
        (1292, "22007"),
        (1365, "22012"),
        (1406, "22001"),
        (1040, "08004"),
        (1105, "HY000"),
        (1205, "HY000"),
        (9999, "HY000"),
    ] {
        assert_eq!(sqlstate(code), state, "{code}");
        assert_eq!(&Error::new(code, "x").state, state.as_bytes());
    }
}

#[test]
fn column_definitions() {
    let c = Column {
        schema: "app".to_string(),
        table: "p".to_string(),
        org_table: "people".to_string(),
        name: "n".to_string(),
        org_name: "name".to_string(),
        charset: CHARSET_UTF8MB4,
        length: 80,
        ty: ty::VAR_STRING,
        flags: flag::NOT_NULL | flag::UNIQUE_KEY,
        decimals: 0,
    };
    let mut out = Vec::new();
    c.encode(&mut out);
    let mut want = Vec::new();
    for s in ["def", "app", "p", "people", "n", "name"] {
        want.push(s.len() as u8);
        want.extend_from_slice(s.as_bytes());
    }
    want.extend_from_slice(&[0x0C, 255, 0, 80, 0, 0, 0, 253, 5, 0, 0, 0, 0]);
    assert_eq!(out, want);
    assert_eq!(Column::decode(&out), Ok(c));
    assert!(Column::decode(&out[..out.len() - 1]).is_err());
    let mut other = out.clone();
    other[1] = b'x';
    assert!(Column::decode(&other).is_err());
}

fn date(y: u16, m: u8, d: u8) -> Date {
    Date::new(y, m, d).unwrap()
}

#[test]
fn text_rows() {
    let dt = DateTime {
        date: date(2010, 10, 17),
        micros: (19 * 3600 + 27 * 60 + 30) * 1_000_000 + 1,
    };
    let values = [
        Value::Null,
        Value::Int(-5),
        Value::UInt(u64::MAX),
        Value::Bytes(b"a\0b".to_vec()),
        Value::Decimal(Decimal::parse("10.50").unwrap()),
        Value::Double(10.2),
        Value::Date(date(2010, 10, 17)),
        Value::DateTime(dt),
        Value::DateTime(dt),
        Value::Time(-(3600 + 61) * 1_000_000),
    ];
    let row = text_row(&values, &[0, 0, 0, 0, 0, 0, 0, 0, 6, 0]);
    let got: Vec<Option<String>> = decode_text_row(&row, values.len())
        .unwrap()
        .into_iter()
        .map(|v| v.map(|b| String::from_utf8_lossy(&b).into_owned()))
        .collect();
    let want = [
        None,
        Some("-5"),
        Some("18446744073709551615"),
        Some("a\0b"),
        Some("10.50"),
        Some("10.2"),
        Some("2010-10-17"),
        Some("2010-10-17 19:27:30"),
        Some("2010-10-17 19:27:30.000001"),
        Some("-01:01:01"),
    ];
    assert_eq!(got, want.map(|w| w.map(str::to_string)));
    assert_eq!(row[0], 0xFB);
    assert!(decode_text_row(&row, values.len() - 1).is_err());
    assert!(decode_text_row(&row, values.len() + 1).is_err());
}

#[test]
fn binary_values() {
    let one = |v: &Value, t: u8| {
        let mut out = Vec::new();
        put_binary(&mut out, v, t).map(|()| out)
    };
    // Los ejemplos de la documentación.
    assert_eq!(
        one(&Value::Double(10.2), ty::DOUBLE).unwrap(),
        [0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x24, 0x40]
    );
    assert_eq!(
        one(&Value::Double(10.2), ty::FLOAT).unwrap(),
        [0x33, 0x33, 0x23, 0x41]
    );
    assert_eq!(
        one(&Value::Int(1), ty::LONGLONG).unwrap(),
        [1, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(one(&Value::Int(-1), ty::LONG).unwrap(), [0xFF; 4]);
    assert_eq!(one(&Value::Int(-1), ty::TINY).unwrap(), [0xFF]);
    assert_eq!(one(&Value::UInt(255), ty::TINY).unwrap(), [0xFF]);
    assert_eq!(one(&Value::Int(2010), ty::YEAR).unwrap(), [0xDA, 0x07]);
    assert_eq!(
        one(&Value::Date(date(2010, 10, 17)), ty::DATE).unwrap(),
        [4, 0xDA, 0x07, 0x0A, 0x11]
    );
    let dt = DateTime {
        date: date(2010, 10, 17),
        micros: (19 * 3600 + 27 * 60 + 30) * 1_000_000 + 1,
    };
    assert_eq!(
        one(&Value::DateTime(dt), ty::DATETIME).unwrap(),
        [11, 0xDA, 0x07, 0x0A, 0x11, 0x13, 0x1B, 0x1E, 1, 0, 0, 0]
    );
    let whole = DateTime {
        micros: dt.micros - 1,
        ..dt
    };
    assert_eq!(
        one(&Value::DateTime(whole), ty::DATETIME).unwrap(),
        [7, 0xDA, 0x07, 0x0A, 0x11, 0x13, 0x1B, 0x1E]
    );
    let time = -(((24 + 19) * 3600 + 27 * 60 + 30) * 1_000_000 + 1);
    assert_eq!(
        one(&Value::Time(time), ty::TIME).unwrap(),
        [12, 1, 1, 0, 0, 0, 0x13, 0x1B, 0x1E, 1, 0, 0, 0]
    );
    assert_eq!(
        one(&Value::Bytes(b"foo".to_vec()), ty::VAR_STRING).unwrap(),
        [3, b'f', b'o', b'o']
    );
    assert_eq!(
        one(
            &Value::Decimal(Decimal::parse("-1.5").unwrap()),
            ty::NEWDECIMAL
        )
        .unwrap(),
        [4, b'-', b'1', b'.', b'5']
    );
    // Un valor que no cabe en el tipo, o que no es de ese tipo.
    assert!(one(&Value::Int(256), ty::TINY).is_err());
    assert!(one(&Value::Int(-129), ty::TINY).is_err());
    assert!(one(&Value::UInt(1 << 32), ty::LONG).is_err());
    assert!(one(&Value::Bytes(b"x".to_vec()), ty::LONGLONG).is_err());
    assert!(one(&Value::Int(1), ty::DOUBLE).is_err());
    assert!(one(&Value::Int(1), ty::DATE).is_err());
    // Lectura: con y sin signo, y lo que no es válido.
    let get = |bytes: &[u8], t: u8, unsigned: bool| {
        let mut r = Reader::new(bytes);
        let v = get_binary(&mut r, t, unsigned);
        v.map(|v| (v, r.len()))
    };
    assert_eq!(get(&[0xFF], ty::TINY, false), Ok((Value::Int(-1), 0)));
    assert_eq!(get(&[0xFF], ty::TINY, true), Ok((Value::UInt(255), 0)));
    assert_eq!(
        get(&[0xFE, 0xFF, 9], ty::SHORT, false),
        Ok((Value::Int(-2), 1))
    );
    assert_eq!(
        get(&[0xFF; 8], ty::LONGLONG, true),
        Ok((Value::UInt(u64::MAX), 0))
    );
    assert_eq!(
        get(&[0xFF; 8], ty::LONGLONG, false),
        Ok((Value::Int(-1), 0))
    );
    assert_eq!(get(&[0], ty::DATE, false), Ok((Value::Date(Date::ZERO), 0)));
    assert_eq!(get(&[0], ty::TIME, false), Ok((Value::Time(0), 0)));
    assert_eq!(
        get(&[4, 0xDA, 0x07, 0x0A, 0x11], ty::DATETIME, false),
        Ok((
            Value::DateTime(DateTime {
                date: date(2010, 10, 17),
                micros: 0
            }),
            0
        ))
    );
    for bad in [
        &[4u8, 0xDA, 0x07, 0x02, 0x1E][..],     // 30 de febrero
        &[5, 0xDA, 0x07, 0x0A, 0x11, 0],        // longitud que no existe
        &[7, 0xDA, 0x07, 0x0A, 0x11, 24, 0, 0], // hora 24
        &[7, 0xDA, 0x07, 0x0A, 0x11, 1, 60, 0], // minuto 60
        &[11, 0xDA, 0x07, 0x0A, 0x11, 1, 1, 1, 0x40, 0x42, 0x0F, 0], // un millón de µs
        &[4, 0xDA],                             // cortado
    ] {
        assert!(get(bad, ty::DATETIME, false).is_err(), "{bad:?}");
    }
    // Una hora de más de 838:59:59 no existe en MySQL, tampoco con el máximo de días.
    assert!(get(&[8, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0], ty::TIME, false).is_err());
    assert!(get(&[8, 0, 35, 0, 0, 0, 0, 0, 0], ty::TIME, false).is_err());
    assert!(get(&[8, 0, 34, 0, 0, 0, 22, 59, 59], ty::TIME, false).is_ok());
    assert!(get(&[8, 0, 34, 0, 0, 0, 23, 0, 0], ty::TIME, false).is_err());
    assert!(get(&[9, 0, 0, 0, 0, 0, 0, 0, 0, 0], ty::TIME, false).is_err());
    // Infinito y NaN no son valores.
    assert!(get(&f64::INFINITY.to_le_bytes(), ty::DOUBLE, false).is_err());
    assert!(get(&f32::NAN.to_le_bytes(), ty::FLOAT, false).is_err());
    assert!(get(&[2, b'x', b'y'], ty::NEWDECIMAL, false).is_err());
    assert_eq!(
        get(&[2, b'x', b'y'], ty::BLOB, false),
        Ok((Value::Bytes(b"xy".to_vec()), 0))
    );
}

#[test]
fn binary_rows() {
    // El mapa de NULL empieza en el bit 2: con 7 columnas ya ocupa dos bytes.
    let values: Vec<Value> = (0..7)
        .map(|i| {
            if i % 3 == 0 {
                Value::Null
            } else {
                Value::Int(i)
            }
        })
        .collect();
    let types = [ty::LONGLONG; 7];
    let row = binary_row(&values, &types).unwrap();
    assert_eq!(row.len(), 1 + 2 + 4 * 8);
    // NULL en 0, 3 y 6: bits 2, 5 y 8.
    assert_eq!(&row[..3], [0, 0b0010_0100, 0b0000_0001]);
    let cols = [(ty::LONGLONG, false); 7];
    assert_eq!(decode_binary_row(&row, &cols), Ok(values));
    assert!(decode_binary_row(&row[..row.len() - 1], &cols).is_err());
    assert!(decode_binary_row(&row, &cols[..6]).is_err());
    let mut other = row.clone();
    other[0] = 1;
    assert!(decode_binary_row(&other, &cols).is_err());
    // Seis columnas caben en un byte.
    assert_eq!(
        binary_row(&vec![Value::Null; 6], &[ty::LONG; 6]).unwrap(),
        [0, 0b1111_1100]
    );
    assert!(binary_row(&[Value::Int(1 << 40)], &[ty::LONG]).is_err());
}

#[test]
fn commands() {
    let plain = Caps(caps::PROTOCOL_41 | caps::PLUGIN_AUTH);
    let attrs = Caps(plain.0 | caps::QUERY_ATTRIBUTES);
    let round = |c: Command, caps: Caps| {
        let mut out = Vec::new();
        c.encode(caps, &mut out);
        assert_eq!(Command::decode(&out, caps), Ok(c), "{out:?}");
        out
    };
    assert_eq!(round(Command::Quit, plain), [1]);
    assert_eq!(round(Command::Ping, plain), [0x0E]);
    assert_eq!(round(Command::ResetConnection, plain), [0x1F]);
    assert_eq!(
        round(Command::InitDb("app".into()), plain),
        [2, b'a', b'p', b'p']
    );
    let q = Command::Query {
        sql: "select 1".into(),
        attrs: Vec::new(),
    };
    assert_eq!(round(q.clone(), plain)[..3], [3, b's', b'e']);
    // Con atributos de consulta: cuántos (0) y cuántos juegos (1) delante del texto.
    assert_eq!(round(q, attrs)[..4], [3, 0, 1, b's']);
    assert_eq!(
        round(Command::StmtPrepare("select ?".into()), plain)[0],
        0x16
    );
    assert_eq!(round(Command::StmtClose(7), plain), [0x19, 7, 0, 0, 0]);
    assert_eq!(round(Command::StmtReset(7), plain), [0x1A, 7, 0, 0, 0]);
    assert_eq!(round(Command::SetOption(1), plain), [0x1B, 1, 0]);
    round(
        Command::ChangeUser(ChangeUser {
            user: "ana".into(),
            auth: vec![9; 32],
            database: "app".into(),
            plugin: Some("caching_sha2_password".into()),
        }),
        plain,
    );
    // Un atributo de consulta con nombre.
    let mut bytes = vec![3, 1, 1, 0, 1, ty::VAR_STRING, 0, 1, b'k', 1, b'v'];
    bytes.extend_from_slice(b"select 1");
    assert_eq!(
        Command::decode(&bytes, attrs),
        Ok(Command::Query {
            sql: "select 1".into(),
            attrs: vec![("k".into(), Value::Bytes(b"v".to_vec()))],
        })
    );
    // Los tipos son obligatorios en una consulta, y el número de juegos es 1.
    bytes[4] = 0;
    assert!(Command::decode(&bytes, attrs).is_err());
    bytes[4] = 1;
    bytes[2] = 2;
    assert!(Command::decode(&bytes, attrs).is_err());
    // Órdenes que no se atienden, y lo mal formado.
    assert_eq!(
        Command::decode(&[0x04, b't'], plain),
        Ok(Command::Unsupported(4))
    );
    assert_eq!(
        Command::decode(&[0x1C], plain),
        Ok(Command::Unsupported(0x1C))
    );
    assert!(Command::decode(&[], plain).is_err());
    assert!(Command::decode(&[1, 0], plain).is_err());
    assert!(Command::decode(&[0x0E, 0], plain).is_err());
    assert!(Command::decode(&[0x19, 1, 0, 0], plain).is_err());
    assert!(Command::decode(&[0x19, 1, 0, 0, 0, 0], plain).is_err());
    assert!(Command::decode(&[3, 0xFF, 0xFE], plain).is_err());
    // Un número de parámetros enorme no reserva memoria: faltan sus bytes.
    assert!(
        Command::decode(
            &[3, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 1],
            attrs
        )
        .is_err()
    );
    assert!(Command::decode(&[3, 0xFD, 0xFF, 0xFF, 0xFF, 1], attrs).is_err());
}

#[test]
fn statement_execution() {
    let plain = Caps(caps::PROTOCOL_41);
    let attrs = Caps(caps::PROTOCOL_41 | caps::QUERY_ATTRIBUTES);
    // El ejemplo de la documentación: sentencia 1 con el parámetro 'foo'.
    let bytes = [
        0x17, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0x0F, 0, 3, b'f', b'o', b'o',
    ];
    let Ok(Command::StmtExecute { id, body }) = Command::decode(&bytes, plain) else {
        panic!("no es una ejecución");
    };
    assert_eq!(id, 1);
    let e = Execute::decode(&body, plain, 1, None).unwrap();
    assert_eq!(e.values, [Value::Bytes(b"foo".to_vec())]);
    assert_eq!(
        e.types,
        [ParamType {
            ty: ty::VARCHAR,
            unsigned: false
        }]
    );
    // Ida y vuelta con varios valores, con y sin atributos.
    let values = vec![
        Value::Int(-3),
        Value::Null,
        Value::UInt(u64::MAX),
        Value::Bytes(b"x".to_vec()),
        Value::Double(1.5),
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Date(date(2024, 2, 29)),
    ];
    for caps in [plain, attrs] {
        let body = Execute::encode(&values, caps).unwrap();
        let e = Execute::decode(&body, caps, values.len(), None).unwrap();
        assert_eq!(e.values, values);
        assert_eq!(
            e.types[2],
            ParamType {
                ty: ty::LONGLONG,
                unsigned: true
            }
        );
        // Sin parámetros no hay nada más que las marcas y la iteración.
        assert_eq!(Execute::encode(&[], caps).unwrap(), [0, 1, 0, 0, 0]);
        assert_eq!(
            Execute::decode(&[0, 1, 0, 0, 0], caps, 0, None)
                .unwrap()
                .values,
            []
        );
        // Faltan o sobran bytes, u otra cuenta de parámetros.
        assert!(Execute::decode(&body[..body.len() - 1], caps, values.len(), None).is_err());
        let mut more = body.clone();
        more.push(0);
        assert!(Execute::decode(&more, caps, values.len(), None).is_err());
        assert!(Execute::decode(&body, caps, values.len() + 1, None).is_err());
        assert!(Execute::decode(&[0, 2, 0, 0, 0], caps, 0, None).is_err());
    }
    // Sin atributos, menos marcadores de los enviados deja bytes de sobra.
    let body = Execute::encode(&values, plain).unwrap();
    assert!(Execute::decode(&body, plain, values.len() - 1, None).is_err());
    // Con atributos, los que pasan de los marcadores son atributos: se leen y se dejan.
    let body = Execute::encode(&values, attrs).unwrap();
    let e = Execute::decode(&body, attrs, 2, None).unwrap();
    assert_eq!(e.values, values[..2]);
    assert_eq!(e.types.len(), values.len());
    // Sin tipos nuevos valen los de la ejecución anterior; si no los hay, es un error.
    let known = [ParamType {
        ty: ty::LONG,
        unsigned: false,
    }];
    let again = [0, 1, 0, 0, 0, 0, 0, 5, 0, 0, 0];
    assert_eq!(
        Execute::decode(&again, plain, 1, Some(&known))
            .unwrap()
            .values,
        [Value::Int(5)]
    );
    assert!(Execute::decode(&again, plain, 1, None).is_err());
    assert!(Execute::decode(&again, plain, 1, Some(&[])).is_err());
    let two = [
        known[0],
        ParamType {
            ty: ty::TINY,
            unsigned: false,
        },
    ];
    assert!(Execute::decode(&again, plain, 1, Some(&two)).is_err());
    // Como mucho 65.535 parámetros, aunque el mensaje traiga todos sus bytes.
    let all_null = |n: usize| {
        let mut body = vec![0, 1, 0, 0, 0];
        body.extend(vec![0xFF; n.div_ceil(8)]);
        body.push(1);
        body.extend([ty::NULL, 0].repeat(n));
        body
    };
    assert_eq!(
        Execute::decode(&all_null(65_535), plain, 65_535, None)
            .unwrap()
            .values
            .len(),
        65_535
    );
    assert!(Execute::decode(&all_null(65_536), plain, 65_536, None).is_err());
    // La respuesta a preparar: el ejemplo de la documentación.
    let ok = PrepareOk {
        id: 1,
        columns: 1,
        params: 2,
        warnings: 0,
    };
    let mut out = Vec::new();
    ok.encode(&mut out);
    assert_eq!(out, [0, 1, 0, 0, 0, 1, 0, 2, 0, 0, 0, 0]);
    assert_eq!(PrepareOk::decode(&out), Ok(ok));
    assert_eq!(PrepareOk::decode(&out[..10]), Ok(ok));
    assert!(PrepareOk::decode(&out[..9]).is_err());
}

/// Hito 12: mirar el siguiente mensaje sin sacarlo.
#[test]
fn peeking_does_not_consume() {
    let mut out = Vec::new();
    let mut seq = 0;
    write_message(b"abc", &mut seq, &mut out);
    let mut second = Vec::new();
    write_message(b"de", &mut 0, &mut second);
    let mut f = Framer::new(10);
    assert_eq!(f.peek(0), None);
    // Hasta que no está entero no hay nada que mirar.
    for cut in 0..out.len() {
        f.feed(&out[cut..=cut]);
        let whole = cut + 1 == out.len();
        assert_eq!(f.peek(0).is_some(), whole, "{cut}");
    }
    f.feed(&second);
    assert_eq!(f.peek(0), Some(&b"abc"[..]));
    assert_eq!(f.peek(0), Some(&b"abc"[..]));
    // Con otra secuencia no es el mensaje que se espera.
    assert_eq!(f.peek(1), None);
    assert_eq!(f.pending(), out.len() + second.len());
    assert_eq!(f.next(&mut 0), Ok(Some(b"abc".to_vec())));
    assert_eq!(f.peek(0), Some(&b"de"[..]));
    assert_eq!(f.next(&mut 0), Ok(Some(b"de".to_vec())));
    assert_eq!(f.peek(0), None);
    // Un mensaje vacío también es un mensaje.
    f.feed(&[0, 0, 0, 0]);
    assert_eq!(f.peek(0), Some(&b""[..]));
    // Uno que pasa del máximo no se enseña: el error lo da `next`. Justo en el
    // máximo, sí.
    let mut f = Framer::new(2);
    f.feed(&[3, 0, 0, 0, 1, 2, 3]);
    assert_eq!(f.peek(0), None);
    assert_eq!(f.next(&mut 0), Err(FrameError::TooLarge));
    let mut f = Framer::new(3);
    f.feed(&[3, 0, 0, 0, 1, 2, 3]);
    assert_eq!(f.peek(0), Some(&[1u8, 2, 3][..]));
    // Uno que sigue en otro paquete tampoco: ni su primer trozo ni el resto.
    let mut f = Framer::new(MAX_PAYLOAD + 10);
    f.feed(&[0xFF, 0xFF, 0xFF, 0]);
    f.feed(&vec![7u8; MAX_PAYLOAD]);
    assert_eq!(f.peek(0), None);
    // Leído ya el primer trozo, el que llega detrás es su final: no es un mensaje.
    let mut seq = 0;
    assert_eq!(f.next(&mut seq), Ok(None));
    assert_eq!(seq, 1);
    f.feed(&[1, 0, 0, 1, 9]);
    assert_eq!(f.peek(0), None);
    assert_eq!(f.peek(1), None);
    assert_eq!(f.next(&mut seq).unwrap().unwrap().len(), MAX_PAYLOAD + 1);
    assert_eq!(f.peek(seq), None);
}
