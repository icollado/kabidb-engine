//! Expresiones: resultados de referencia de MySQL 8.4, errores y límites.

use kabi_sql::expr::{
    BindError, Ctx, EvalError, Expr, Func, ParseError, Warning, bind, decode, encode, parse,
};
use kabi_types::{Collation, ColumnType, Date, DateTime, Decimal, Value};

fn schema() -> Vec<(&'static str, ColumnType)> {
    vec![
        ("a", ColumnType::Int { unsigned: false }),
        (
            "s",
            ColumnType::VarChar {
                len: 20,
                collation: Collation::Utf8mb4AiCi,
            },
        ),
        (
            "b",
            ColumnType::VarChar {
                len: 20,
                collation: Collation::Utf8mb4Bin,
            },
        ),
        ("ts", ColumnType::Timestamp { fsp: 0 }),
        ("u", ColumnType::BigInt { unsigned: true }),
        ("bin", ColumnType::VarBinary { len: 20 }),
    ]
}

fn row() -> Vec<Value> {
    vec![
        Value::Int(7),
        Value::Bytes(b"a".to_vec()),
        Value::Bytes(b"A".to_vec()),
        Value::Timestamp(86_400_000_000),
        Value::UInt(0),
        Value::Bytes(vec![0x0F]),
    ]
}

fn run(text: &str, strict: bool) -> (Result<Value, EvalError>, Vec<Warning>) {
    let e = parse(text).unwrap_or_else(|err| panic!("{text}: {err}"));
    let t = bind(&e, &schema()[..]).unwrap_or_else(|err| panic!("{text}: {err}"));
    let mut cx = Ctx::new(strict);
    let r = t.eval(&row(), &mut cx);
    (r, cx.warnings().to_vec())
}

fn ev(text: &str) -> Value {
    run(text, false).0.unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn i(n: i64) -> Value {
    Value::Int(n)
}

fn dec(x: &str) -> Value {
    Value::Decimal(Decimal::parse(x).unwrap())
}

fn shows(text: &str, expected: &str) {
    let v = ev(text);
    let got = match &v {
        Value::Null => "NULL".to_string(),
        Value::Int(n) => n.to_string(),
        Value::UInt(n) => n.to_string(),
        Value::Decimal(d) => d.to_string(),
        Value::Double(x) => format!("{x}"),
        Value::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        Value::Date(d) => d.to_string(),
        other => format!("{other:?}"),
    };
    assert_eq!(got, expected, "{text}");
}

#[test]
fn precedence_matches_mysql() {
    shows("1 + 2 * 3", "7");
    shows("2 ^ 3 * 2", "2");
    shows("NOT 1 = 2", "1");
    shows("!1 = 2", "0");
    shows("1 || 0 && 0", "1");
    shows("1 = 1 = 1", "1");
    shows("1 + 2 BETWEEN 3 AND 4", "1");
    shows("1 IN (1) = 1", "1");
    shows("- 2 * 3", "-6");
    shows("10 - 3 - 2", "5");
    shows("2 << 1 + 1", "8");
    shows("6 & 3 | 8", "10");
    shows("1 XOR 1 OR 1", "1");
    shows("5 MOD 3 * 2", "4");
    shows("a + 1", "8");
}

#[test]
fn three_valued_logic() {
    shows("NULL AND 0", "0");
    shows("NULL AND 1", "NULL");
    shows("NULL OR 1", "1");
    shows("NULL OR 0", "NULL");
    shows("NULL XOR 1", "NULL");
    shows("NOT NULL", "NULL");
    shows("NULL <=> NULL", "1");
    shows("1 <=> NULL", "0");
    shows("NULL = NULL", "NULL");
    shows("1 IN (2, NULL)", "NULL");
    shows("1 IN (1, NULL)", "1");
    shows("1 NOT IN (2, NULL)", "NULL");
    shows("1 NOT IN (2, 3)", "1");
    shows("NULL IS NULL", "1");
    shows("NULL IS UNKNOWN", "1");
    shows("0 IS FALSE", "1");
    shows("2 IS TRUE", "1");
    shows("NULL IS NOT TRUE", "1");
    shows("2 BETWEEN NULL AND 1", "0");
    shows("2 BETWEEN 1 AND NULL", "NULL");
}

#[test]
fn strings_and_collations() {
    shows("'a' = 'A'", "1");
    shows("'a' = 'á'", "1");
    shows("'a' COLLATE utf8mb4_bin = 'A'", "0");
    shows("'a' = 'a '", "0");
    shows("'b' > 'A'", "1");
    // Columna ai_ci contra columna _bin: gana _bin.
    shows("s = b", "0");
    shows("s = 'A'", "1");
    shows("b = 'a'", "0");
    shows("'abc' LIKE 'a%'", "1");
    shows("'ABC' LIKE 'a_c'", "1");
    shows("'a%c' LIKE 'a\\%c'", "1");
    shows("'abc' LIKE 'a\\%c'", "0");
    shows("'a_c' LIKE 'a|_c' ESCAPE '|'", "1");
    shows("'abc' NOT LIKE '%d%'", "1");
    shows("'ß' LIKE 'ss'", "0");
    shows("'aXbXc' LIKE '%X%X%'", "1");
    shows("CONCAT('a', 1, 2.5)", "a12.5");
    shows("CONCAT('a', NULL)", "NULL");
    shows("CONCAT_WS(',', 'a', NULL, 'b')", "a,b");
    shows("LENGTH('ñ')", "2");
    shows("CHAR_LENGTH('ñ')", "1");
    shows("UPPER('ñandú')", "ÑANDÚ");
    shows("LOWER('ABC')", "abc");
    shows("SUBSTRING('hello', 2, 3)", "ell");
    shows("SUBSTRING('hello', -3)", "llo");
    shows("SUBSTRING('hello' FROM 2)", "ello");
    shows("SUBSTRING('hello' FROM 2 FOR 2)", "el");
    shows("SUBSTRING('hello', 0)", "");
    shows("SUBSTRING('hello', 9)", "");
    shows("LEFT('hello', 2)", "he");
    shows("RIGHT('hello', 2)", "lo");
    shows("TRIM('  a  ')", "a");
    shows("TRIM(LEADING 'x' FROM 'xxaxx')", "axx");
    shows("TRIM(TRAILING FROM '  a  ')", "  a");
    shows("TRIM(BOTH 'ab' FROM 'ababcab')", "c");
    shows("LTRIM('  a ')", "a ");
    shows("RTRIM(' a  ')", " a");
    shows("REPLACE('aaa', 'a', 'bb')", "bbbbbb");
    shows("REPLACE('abc', '', 'x')", "abc");
    shows("'x' 'y'", "xy");
    shows("'it''s'", "it's");
}

#[test]
fn numbers() {
    assert_eq!(ev("1/3"), dec("0.3333"));
    assert_eq!(ev("1.00/3"), dec("0.333333"));
    shows("5 DIV 2", "2");
    shows("-5 DIV 2", "-2");
    shows("5.5 DIV 2", "2");
    shows("5 % -3", "2");
    shows("-5 % 3", "-2");
    shows("5.5 % 2", "1.5");
    shows("0.1 + 0.2 = 0.3", "1");
    shows("0.1e0 + 0.2e0 = 0.3e0", "0");
    shows("'10' + 5", "15");
    shows("-9223372036854775808", "-9223372036854775808");
    assert_eq!(ev("18446744073709551615 + 0"), Value::UInt(u64::MAX));
    assert_eq!(ev("-18446744073709551615"), dec("-18446744073709551615"));
    shows("2.50 * 2", "5.00");
    shows("1 = 1.0", "1");
    shows("18446744073709551615 > -1", "1");
    shows("X'41' = 65", "1");
    shows("X'41' + 0", "65");
    shows("CONCAT(X'41', 'b')", "Ab");
    shows("TRUE + TRUE", "2");
    shows("ABS(-5)", "5");
    shows("CEILING(1.2)", "2");
    shows("CEIL(-1.2)", "-1");
    shows("FLOOR(-1.2)", "-2");
    shows("ROUND(2.5)", "3");
    shows("ROUND(-2.5)", "-3");
    shows("ROUND(2.5e0)", "2");
    shows("ROUND(1.2345, 2)", "1.23");
    shows("ROUND(1.5, 3)", "1.5");
    shows("ROUND(155, -1)", "160");
    shows("ROUND(-155, -1)", "-160");
    shows("ROUND(155.5, -1)", "160");
    shows("TRUNCATE(1.999, 1)", "1.9");
    shows("TRUNCATE(-1.999, 0)", "-1");
    shows("TRUNCATE(159, -1)", "150");
    shows("SIGN(-3)", "-1");
    shows("SIGN(0.0)", "0");
    shows("GREATEST(1, 2.5, 3)", "3.0");
    shows("LEAST('b', 'a')", "a");
    shows("GREATEST(1, NULL)", "NULL");
    shows("GREATEST('10', 9)", "9");
    shows("COALESCE(NULL, 2)", "2");
    shows("COALESCE(NULL, NULL)", "NULL");
    shows("IFNULL(NULL, 'a')", "a");
    shows("NULLIF(1, 1)", "NULL");
    shows("NULLIF(1, 2)", "1");
    shows("IF(0, 1, 2)", "2");
    shows("IF(NULL, 1, 2)", "2");
    shows("5 | 2", "7");
    shows("1 << 64", "0");
    assert_eq!(ev("~0"), Value::UInt(u64::MAX));
    assert_eq!(ev("-1 & 255"), Value::UInt(255));
    assert_eq!(ev("X'0F' | X'F0'"), Value::Bytes(vec![0xFF]));
    assert_eq!(ev("X'0F00' >> 4"), Value::Bytes(vec![0x00, 0xF0]));
    assert_eq!(ev("~X'0F'"), Value::Bytes(vec![0xF0]));
    assert_eq!(ev("bin & X'FF'"), Value::Bytes(vec![0x0F]));
}

#[test]
fn overflow_and_division_by_zero() {
    let over = |t: &str| {
        let (r, _) = run(t, false);
        assert!(matches!(r, Err(EvalError::Overflow(_))), "{t}: {r:?}");
        assert_eq!(r.unwrap_err().code(), 1690);
    };
    over("9223372036854775807 + 1");
    over("u - 1");
    over("CAST(0 AS UNSIGNED) - 1");
    over("- -9223372036854775808");
    over("ABS(-9223372036854775808)");
    over("9223372036854775807 * 2");
    over("1e308 * 10");
    over("ROUND(9223372036854775807, -1)");
    over("99999999999999999999999999999999999999999999999999999999999999999 + 1");

    let (r, w) = run("1/0", false);
    assert_eq!(r, Ok(Value::Null));
    assert_eq!(w, vec![Warning::DivisionByZero]);
    for t in ["1/0", "1 DIV 0", "1 % 0", "1.5 % 0", "1e0 / 0"] {
        let (r, _) = run(t, true);
        assert_eq!(r, Err(EvalError::Strict(Warning::DivisionByZero)), "{t}");
        assert_eq!(r.unwrap_err().code(), 1365);
    }
    // Lo que no se evalúa no avisa.
    assert_eq!(run("0 AND 1/0", true).0, Ok(i(0)));
}

#[test]
fn conversions_and_strict_mode() {
    let (r, w) = run("'abc' + 1", false);
    assert_eq!(r, Ok(Value::Double(1.0)));
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].code(), 1292);
    assert!(run("'abc' + 1", true).0.is_err());
    assert_eq!(run("' 12 ' + 0", true).0, Ok(Value::Double(12.0)));
    shows("CAST('12abc' AS SIGNED)", "12");
    assert_eq!(ev("CAST(-1 AS UNSIGNED)"), Value::UInt(u64::MAX));
    assert_eq!(ev("CAST(18446744073709551615 AS SIGNED)"), i(-1));
    shows("CAST(1.5 AS DECIMAL(2,1))", "1.5");
    let (r, w) = run("CAST(123.45 AS DECIMAL(4,2))", false);
    assert_eq!(r, Ok(dec("99.99")));
    assert_eq!(w, vec![Warning::OutOfRange]);
    let (r, w) = run("CAST('2024-02-30' AS DATE)", false);
    assert_eq!(r, Ok(Value::Null));
    assert_eq!(w.len(), 1);
    assert_eq!(
        ev("CAST(20240102 AS DATE)"),
        Value::Date(Date::new(2024, 1, 2).unwrap())
    );
    shows("CAST(1e20 AS CHAR)", "1e20");
    shows("CAST(0.5e0 AS CHAR)", "0.5");
    shows("CAST(123 AS CHAR(2))", "12");
    assert_eq!(
        ev("CAST('ab' AS BINARY(4))"),
        Value::Bytes(b"ab\0\0".to_vec())
    );
    shows("CAST(2.5e0 AS SIGNED)", "2");
    shows("CAST(2.5 AS SIGNED)", "3");
    shows("CAST(DATE '2024-01-02' AS SIGNED)", "20240102");
    shows("DATE '2024-01-02' + 0", "20240102");
}

#[test]
fn temporal_values() {
    shows("'2024-01-02' = DATE '2024-01-02'", "1");
    shows("DATE '2024-01-02' < '2024-01-02 00:00:01'", "1");
    shows("TIMESTAMP '2024-01-02 10:00:00' > DATE '2024-01-02'", "1");
    shows("TIME '10:00:00' < '9:00:00'", "0");
    shows("YEAR('2024-03-05')", "2024");
    shows("MONTH(DATE '2024-03-05')", "3");
    shows("DAY(TIMESTAMP '2024-03-05 01:02:03')", "5");
    shows("HOUR('10:20:30')", "10");
    shows("HOUR(TIME '100:00:00')", "100");
    shows("MINUTE(TIMESTAMP '2024-03-05 01:02:03')", "2");
    shows("SECOND('2024-03-05 01:02:03')", "3");
    shows("DATE('2024-03-05 10:00:00')", "2024-03-05");
    // TIMESTAMP se ve como DATETIME en UTC: 86 400 s después de 1970.
    assert_eq!(
        ev("ts"),
        Value::DateTime(DateTime {
            date: Date::new(1970, 1, 2).unwrap(),
            micros: 0,
        })
    );
    shows("ts = '1970-01-02'", "1");
    shows("CASE 1 WHEN 1 THEN 'a' ELSE 'b' END", "a");
    shows("CASE WHEN NULL THEN 1 ELSE 2 END", "2");
    shows("CASE NULL WHEN NULL THEN 1 END", "NULL");
    shows("CASE 'A' WHEN 'a' THEN 1 ELSE 2 END", "1");
    shows("CASE 2 WHEN 1 THEN 1.5 WHEN 2 THEN 2 END", "2.0");
}

#[test]
fn bind_errors() {
    let err = |t: &str| bind(&parse(t).unwrap(), &schema()[..]).unwrap_err();
    assert_eq!(err("nope + 1"), BindError::UnknownColumn("nope".into()));
    assert_eq!(err("nope + 1").code(), 1054);
    assert_eq!(
        err("'a' COLLATE utf8mb4_bin = 'a' COLLATE utf8mb4_0900_ai_ci").code(),
        1267
    );
    assert_eq!(err("X'41' COLLATE utf8mb4_bin").code(), 1253);
    assert_eq!(err("'a' COLLATE binary").code(), 1253);
    assert_eq!(err("'a' LIKE 'b' ESCAPE 'xy'").code(), 1210);
    assert_eq!(err("'a' LIKE 'b' ESCAPE s").code(), 1210);
    assert_eq!(err("NOW(7)").code(), 1426);
    // Las columnas no distinguen mayúsculas.
    assert!(bind(&parse("A + `S`").unwrap(), &schema()[..]).is_ok());
}

#[test]
fn nondeterministic_functions_are_flagged() {
    let e = parse("NOW() + RAND() + CURRENT_DATE + a").unwrap();
    assert_eq!(
        e.nondeterministic(),
        vec![Func::Now, Func::Rand, Func::CurDate]
    );
    assert!(
        parse("ABS(a) + LENGTH(s)")
            .unwrap()
            .nondeterministic()
            .is_empty()
    );
    let (r, _) = run("UUID()", false);
    assert_eq!(r, Err(EvalError::Nondeterministic(Func::Uuid)));
    assert_eq!(
        parse("a + s + A + b").unwrap().columns(),
        vec!["a".to_string(), "s".into(), "b".into()]
    );
}

#[test]
fn parse_errors() {
    let code = |t: &str| parse(t).unwrap_err().code();
    assert_eq!(code("1 +"), 1064);
    assert_eq!(code(""), 1064);
    assert_eq!(code("1 2"), 1064);
    assert_eq!(code("(1, 2)"), 1064);
    assert_eq!(code("1 NOT 2"), 1064);
    assert_eq!(code("a IN ()"), 1064);
    assert_eq!(code("CASE END"), 1064);
    assert_eq!(code("/*! 1 */ 1"), 1064);
    assert_eq!(code("'abc"), 1064);
    assert_eq!(code("`abc"), 1064);
    assert_eq!(code("1abc"), 1064);
    assert_eq!(code("and"), 1064);
    assert_eq!(code("FOO(1)"), 1305);
    assert_eq!(code("ABS(1, 2)"), 1582);
    assert_eq!(code("CONCAT()"), 1582);
    assert_eq!(code("DATE '2024-02-30'"), 1525);
    assert_eq!(code("TIME '839:00:00'"), 1525);
    assert_eq!(code("1e400"), 1525);
    assert_eq!(code("X'ABC'"), 1525);
    assert_eq!(code("`a `"), 1166);
    assert_eq!(code("``"), 1166);
    assert_eq!(code(&format!("`{}`", "x".repeat(65))), 1166);
    assert_eq!(code("CAST(1 AS DECIMAL(66))"), 1426);
    assert_eq!(code("CAST(1 AS DECIMAL(5,6))"), 1426);
    assert_eq!(code("CAST(1 AS DATETIME(7))"), 1426);
    // Comentarios y espacios.
    assert_eq!(
        parse("1 -- nada\n + 2 # fin").unwrap(),
        parse("1 + 2").unwrap()
    );
    assert_eq!(parse("1 /* c */ + 2").unwrap(), parse("1+2").unwrap());
    assert_eq!(parse("1--2").unwrap(), parse("1 - (-2)").unwrap());
}

/// Ejecuta `f` en un hilo con la pila que piden las expresiones.
fn on_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(kabi_sql::expr::STACK_SIZE)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn limits() {
    on_stack(limits_body);
}

/// Árboles a la profundidad máxima: todas las fases caben en la pila prevista.
#[test]
fn deepest_trees_fit_the_stack() {
    on_stack(|| {
        let n = 250;
        let shapes = [
            format!("{}a{}", "(".repeat(n), ")".repeat(n)),
            format!("{}a{}", "ABS(".repeat(n - 1), ")".repeat(n - 1)),
            format!("{}a", "-".repeat(n - 1)),
            format!("{}1", "NOT ".repeat(n - 1)),
            format!("a{}", " AND 1".repeat(n - 1)),
            format!("{}a{}", "COALESCE(NULL, ".repeat(n - 1), ")".repeat(n - 1)),
            format!("{}s{}", "CONCAT('a', ".repeat(n - 1), ")".repeat(n - 1)),
            format!(
                "{}1{}",
                "CASE WHEN 1 THEN ".repeat(n / 2 - 1),
                " END".repeat(n / 2 - 1)
            ),
        ];
        for t in shapes {
            let e = parse(&t).unwrap_or_else(|err| panic!("{}: {err}", &t[..40]));
            assert!(e.depth() <= kabi_sql::expr::MAX_DEPTH);
            let typed = bind(&e, &schema()[..]).unwrap();
            let mut cx = Ctx::new(false);
            let _ = typed.eval(&row(), &mut cx);
            assert_eq!(parse(&e.to_string()).unwrap(), e);
            assert_eq!(decode(&encode(&e)).unwrap(), e);
        }
    });
}

fn limits_body() {
    assert_eq!(
        parse(&"1".repeat(64 * 1024 + 1)).unwrap_err().code(),
        1064,
        "texto demasiado largo"
    );
    let deep = |t: String| {
        matches!(
            parse(&t),
            Err(ParseError {
                kind: kabi_sql::expr::ParseErrorKind::TooDeep,
                ..
            })
        )
    };
    assert!(deep(format!("{}1{}", "(".repeat(600), ")".repeat(600))));
    assert!(deep(format!("1{}", "+1".repeat(300))));
    assert!(deep(format!("{}1", "-".repeat(300))));
    assert!(deep(format!("{}1", "NOT ".repeat(300))));
    assert!(deep(format!("{}1{}", "ABS(".repeat(300), ")".repeat(300))));
    // Lo que cabe se acepta: 200 niveles.
    assert!(parse(&format!("{}1{}", "(".repeat(200), ")".repeat(200))).is_ok());
    assert!(parse(&format!("1{}", "+1".repeat(200))).is_ok());
    // Un texto de 64 KiB que no anida no es problema.
    let wide = format!("1 IN ({})", vec!["1"; 20_000].join(","));
    assert!(parse(&wide).is_ok());
    // Un resultado mayor que MAX_STRING es NULL con aviso, sin reservarlo.
    let e = parse("REPLACE(s, 'a', 'aaaa')").unwrap();
    let t = bind(&e, &schema()[..]).unwrap();
    let mut r = row();
    r[1] = Value::Bytes(vec![b'a'; 17 * 1024 * 1024]);
    let mut cx = Ctx::new(false);
    assert_eq!(t.eval(&r, &mut cx), Ok(Value::Null));
    assert_eq!(cx.warnings(), &[Warning::TooLong]);
}

#[test]
fn normalized_text() {
    let e = parse("a+b*2 > 1 and s like 'x%' or not u is null").unwrap();
    assert_eq!(
        e.to_string(),
        "((((`a` + (`b` * 2)) > 1) AND (`s` LIKE 'x%')) OR (NOT (`u` IS NULL)))"
    );
    let cases = [
        "CASE WHEN a THEN 'x''y' ELSE NULL END",
        "TRIM(LEADING 'x' FROM s)",
        "TRIM(s)",
        "SUBSTRING(s FROM 2 FOR 3)",
        "CAST(a AS DECIMAL(10,2)) + CONVERT(s, CHAR(3))",
        "s COLLATE utf8mb4_bin = 'a\\\\b\\0'",
        "1. + 1.50 + 1e3 + 0x1F + b'101' + 18446744073709551615 + 99999999999999999999",
        "DATE '2024-01-02' < TIMESTAMP '2024-01-02 10:00:00.250' + TIME '-10:00:00.5'",
        "a NOT BETWEEN 1 AND 2 AND a NOT IN (1, 2) AND s NOT LIKE 'a' ESCAPE '!'",
        "CEIL(a) + DAY(ts) + MOD(a, 2) + a DIV 2 + `we``ird`",
        "CURRENT_TIMESTAMP + CURRENT_USER",
    ];
    for c in cases {
        let e = parse(c).unwrap();
        let text = e.to_string();
        let again = parse(&text).unwrap_or_else(|err| panic!("{c} → {text}: {err}"));
        assert_eq!(again, e, "{c} → {text}");
        assert_eq!(again.to_string(), text);
        assert_eq!(decode(&encode(&e)).unwrap(), e, "{c}");
    }
    assert_eq!(parse("CEIL(1)").unwrap().to_string(), "CEILING(1)");
    assert_eq!(parse("now()").unwrap().to_string(), "NOW()");
}

#[test]
fn serialized_form_is_validated() {
    let e = parse("CASE WHEN a > 1.5 THEN CONCAT(s, 'x') ELSE TRIM(LEADING FROM b) END IN (1, 2)")
        .unwrap();
    let bytes = encode(&e);
    assert_eq!(decode(&bytes).unwrap(), e);
    // Cada prefijo es inválido; cada byte cambiado da un error o un árbol, nunca un pánico.
    for n in 0..bytes.len() {
        assert!(decode(&bytes[..n]).is_err(), "prefijo de {n} bytes");
    }
    for i in 0..bytes.len() {
        for x in [0u8, 1, 0x7F, 0xFF] {
            let mut b = bytes.clone();
            b[i] ^= x.max(1);
            let _ = decode(&b);
        }
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(decode(&extra).is_err());
    let mut v = bytes.clone();
    v[0] = 2;
    assert!(decode(&v).is_err());
    // Una longitud enorme no reserva memoria.
    let mut huge = vec![1, 9, 12];
    huge.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode(&huge).is_err());
    // Anidamiento por encima del límite.
    let mut deep = vec![1];
    for _ in 0..300 {
        deep.extend_from_slice(&[2, 0]);
    }
    deep.extend_from_slice(&[0, 3]);
    deep.extend_from_slice(&1i64.to_le_bytes());
    assert!(decode(&deep).is_err());
    // Un Expr no válido como nombre de columna no pasa.
    let mut bad = vec![1, 1];
    bad.extend_from_slice(&2u32.to_le_bytes());
    bad.extend_from_slice(b"a ");
    assert!(decode(&bad).is_err());
    let _: Option<Expr> = None;
}

/// Casos que las pruebas de mutación encontraron sin cubrir.
#[test]
fn mutation_gaps() {
    use kabi_sql::expr::Ty;
    let ty = |text: &str| bind(&parse(text).unwrap(), &schema()[..]).unwrap().ty();
    // 65 dígitos caben en DECIMAL; 66 pasan a DOUBLE.
    let digits = |n: usize| "9".repeat(n);
    assert!(matches!(ty(&digits(65)), Ty::Decimal(0)), "65 dígitos");
    assert_eq!(ty(&digits(66)), Ty::Double, "66 dígitos");
    // Entero contra decimal se compara en DECIMAL, no en DOUBLE (2^53 + 1 ≠ 2^53).
    shows("9007199254740993 = 9007199254740992.0", "0");
    shows("9007199254740993 > 9007199254740992.0", "1");
    // A igual coercibilidad, binary gana a utf8mb4_bin.
    assert!(
        matches!(ty("CONCAT(b, bin)"), Ty::Str(Collation::Binary, _)),
        "{:?}",
        ty("CONCAT(b, bin)")
    );
    // REPLACE que pasaría de 64 MiB da NULL y aviso.
    let text = format!(
        "REPLACE(REPLACE('{}', 'a', 'bbbbbbbbbb'), 'b', '{}')",
        "a".repeat(10_000),
        "c".repeat(1_000)
    );
    let (r, w) = run(&text, false);
    assert_eq!(r, Ok(Value::Null));
    assert_eq!(w, vec![Warning::TooLong]);
}
