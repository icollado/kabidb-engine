//! Análisis léxico de las expresiones (las reglas de MySQL 8.4 con el `sql_mode` por
//! defecto: `\` escapa en las cadenas y `"` delimita cadenas, no nombres).

use super::Lit;
use super::parse::{ParseError, ParseErrorKind};
use kabi_types::Decimal;

/// Pieza del texto.
#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    /// Literal numérico, de cadena o hexadecimal.
    Lit(Lit),
    /// Palabra sin comillas (nombre, palabra clave o función).
    Word(String),
    /// Nombre entre comillas invertidas.
    Quoted(String),
    /// Operador o puntuación.
    Op(&'static str),
    /// Fin del texto.
    End,
}

/// Versión de MySQL que se emula en los comentarios con versión (8.4.0).
pub const VERSION: u32 = 80400;

const OPS: [&str; 22] = [
    "<=>", "<>", "!=", "<=", ">=", "<<", ">>", "&&", "||", "=", "<", ">", "+", "-", "*", "/", "%",
    "^", "&", "|", "~", "!",
];

fn err(pos: usize, kind: ParseErrorKind) -> ParseError {
    ParseError { pos, kind }
}

fn word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$' || (!c.is_ascii() && !c.is_whitespace())
}

/// Piezas con su posición en bytes.
pub(crate) type Toks = Vec<(Tok, usize)>;

/// Divide `s` en piezas, cada una con su posición en bytes.
///
/// Con `statements`, admite además la puntuación de las sentencias (`.`, `;`, `?`, `@`,
/// `:=`), ejecuta los comentarios con versión (`/*!80000 ... */`, si la versión no pasa
/// de [`VERSION`]) e ignora las pistas (`/*+ ... */`), que cuenta en el segundo
/// resultado.
pub(crate) fn lex(s: &str, statements: bool) -> Result<(Toks, usize), ParseError> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut hints = 0;
    // Dentro de un comentario con versión que se ejecuta.
    let mut versioned = false;
    while i < b.len() {
        let c = b[i];
        let start = i;
        // Espacios y comentarios.
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'#'
            || (c == b'-'
                && b.get(i + 1) == Some(&b'-')
                && matches!(b.get(i + 2), None | Some(b' ' | b'\t' | b'\n' | b'\r')))
        {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            if statements && b.get(i + 2) == Some(&b'!') && !versioned {
                // `/*!NNNNN código */`: el código vale si la versión es la nuestra o
                // anterior; sin número, siempre.
                let mut j = i + 3;
                while j < b.len() && j < i + 9 && b[j].is_ascii_digit() {
                    j += 1;
                }
                let digits = &s[i + 3..j];
                let ours = match digits.len() {
                    0 => true,
                    5 | 6 => digits.parse::<u32>().is_ok_and(|v| v <= VERSION),
                    _ => {
                        return Err(err(
                            i,
                            ParseErrorKind::Syntax("comentario con versión".into()),
                        ));
                    }
                };
                if ours {
                    versioned = true;
                    i = j;
                    continue;
                }
            } else if statements && b.get(i + 2) == Some(&b'+') {
                hints += 1;
            } else if matches!(b.get(i + 2), Some(b'!' | b'+')) {
                // `/*!` y `/*+` tienen significado en MySQL (código condicional y
                // pistas): en una expresión del catálogo se rechazan en vez de
                // ignorarlos.
                return Err(err(
                    i,
                    ParseErrorKind::Syntax("comentario ejecutable".into()),
                ));
            }
            match s[i + 2..].find("*/") {
                Some(n) => i += 2 + n + 2,
                None => {
                    return Err(err(
                        i,
                        ParseErrorKind::Syntax("comentario sin cerrar".into()),
                    ));
                }
            }
            continue;
        }
        if versioned && c == b'*' && b.get(i + 1) == Some(&b'/') {
            versioned = false;
            i += 2;
            continue;
        }
        // Cadenas.
        if c == b'\'' || c == b'"' {
            let (text, next) = string(s, i, c)?;
            i = next;
            // Cadenas seguidas se concatenan ('a' 'b' = 'ab').
            if let Some((Tok::Lit(Lit::Str(prev)), _)) = out.last_mut() {
                prev.push_str(&text);
            } else {
                out.push((Tok::Lit(Lit::Str(text)), start));
            }
            continue;
        }
        // Hexadecimales y binarios: X'..', 0x.., B'..', 0b...
        if (c == b'x' || c == b'X') && b.get(i + 1) == Some(&b'\'') {
            let end = s[i + 2..].find('\'').ok_or_else(|| {
                err(
                    i,
                    ParseErrorKind::BadLiteral("hexadecimal sin cerrar".into()),
                )
            })?;
            let digits = &s[i + 2..i + 2 + end];
            if digits.len() % 2 != 0 {
                return Err(err(i, ParseErrorKind::BadLiteral(format!("X'{digits}'"))));
            }
            out.push((Tok::Lit(Lit::Hex(hex(digits, i)?)), start));
            i += 2 + end + 1;
            continue;
        }
        if (c == b'b' || c == b'B') && b.get(i + 1) == Some(&b'\'') {
            let end = s[i + 2..]
                .find('\'')
                .ok_or_else(|| err(i, ParseErrorKind::BadLiteral("binario sin cerrar".into())))?;
            out.push((Tok::Lit(Lit::Hex(bits(&s[i + 2..i + 2 + end], i)?)), start));
            i += 2 + end + 1;
            continue;
        }
        if c == b'0' && matches!(b.get(i + 1), Some(b'x' | b'b')) {
            let hexa = b[i + 1] == b'x';
            let mut j = i + 2;
            while j < b.len()
                && (b[j].is_ascii_hexdigit() || b[j] == b'_' || b[j].is_ascii_alphanumeric())
            {
                j += 1;
            }
            let digits = &s[i + 2..j];
            let valid = !digits.is_empty()
                && if hexa {
                    digits.bytes().all(|d| d.is_ascii_hexdigit())
                } else {
                    digits.bytes().all(|d| d == b'0' || d == b'1')
                };
            if valid {
                let bytes = if hexa {
                    let padded = if digits.len() % 2 == 1 {
                        format!("0{digits}")
                    } else {
                        digits.to_string()
                    };
                    hex(&padded, i)?
                } else {
                    bits(digits, i)?
                };
                out.push((Tok::Lit(Lit::Hex(bytes)), start));
                i = j;
                continue;
            }
            // `0xg` y parecidos no son literales: MySQL los lee como nombres, aquí se
            // rechazan como cualquier palabra que empieza por dígito.
            return Err(err(i, ParseErrorKind::Syntax(format!("'{}'", &s[i..j]))));
        }
        // Números. Tras un nombre, un punto separa (`t.1`), no empieza un número.
        let after_name =
            statements && matches!(out.last(), Some((Tok::Word(_) | Tok::Quoted(_), _)));
        if c.is_ascii_digit()
            || (c == b'.' && !after_name && b.get(i + 1).is_some_and(u8::is_ascii_digit))
        {
            let (lit, next) = number(s, i)?;
            if s[next..].chars().next().is_some_and(word_char) {
                return Err(err(
                    i,
                    ParseErrorKind::Syntax("número seguido de letras".into()),
                ));
            }
            out.push((Tok::Lit(lit), start));
            i = next;
            continue;
        }
        // Nombres entre comillas invertidas.
        if c == b'`' {
            let mut name = String::new();
            let mut j = i + 1;
            loop {
                let Some(rest) = s.get(j..) else {
                    return Err(err(i, ParseErrorKind::Syntax("nombre sin cerrar".into())));
                };
                match rest.find('`') {
                    None => return Err(err(i, ParseErrorKind::Syntax("nombre sin cerrar".into()))),
                    Some(n) => {
                        name.push_str(&rest[..n]);
                        j += n + 1;
                        if b.get(j) == Some(&b'`') {
                            name.push('`');
                            j += 1;
                        } else {
                            break;
                        }
                    }
                }
            }
            check_name(&name, i)?;
            out.push((Tok::Quoted(name), start));
            i = j;
            continue;
        }
        // Palabras.
        let ch = s[i..].chars().next().expect("no vacío");
        if word_char(ch) {
            let mut j = i;
            while let Some(ch) = s[j..].chars().next() {
                if !word_char(ch) {
                    break;
                }
                j += ch.len_utf8();
            }
            let w = &s[i..j];
            check_name(w, i)?;
            out.push((Tok::Word(w.to_string()), start));
            i = j;
            continue;
        }
        // Operadores y puntuación.
        if let Some(op) = OPS.iter().find(|op| s[i..].starts_with(*op)) {
            out.push((Tok::Op(op), start));
            i += op.len();
            continue;
        }
        let p = match c {
            b'(' => "(",
            b')' => ")",
            b',' => ",",
            b':' if statements && b.get(i + 1) == Some(&b'=') => ":=",
            b'.' if statements => ".",
            b';' if statements => ";",
            b'?' if statements => "?",
            b'@' if statements => "@",
            _ => {
                return Err(err(
                    i,
                    ParseErrorKind::Syntax(format!("carácter inesperado {ch:?}")),
                ));
            }
        };
        out.push((Tok::Op(p), start));
        i += p.len();
    }
    if versioned {
        return Err(err(
            s.len(),
            ParseErrorKind::Syntax("comentario sin cerrar".into()),
        ));
    }
    out.push((Tok::End, s.len()));
    Ok((out, hints))
}

/// Un nombre de columna de MySQL: de 1 a 64 caracteres, sin `NUL` y sin espacio final
/// (`ER_WRONG_COLUMN_NAME`).
pub fn valid_name(name: &str) -> bool {
    let n = name.chars().count();
    (1..=64).contains(&n) && !name.contains('\0') && !name.ends_with(' ')
}

fn check_name(name: &str, pos: usize) -> Result<(), ParseError> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(err(
            pos,
            ParseErrorKind::BadIdentifier(name.chars().take(80).collect()),
        ))
    }
}

fn string(s: &str, start: usize, quote: u8) -> Result<(String, usize), ParseError> {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = start + 1;
    loop {
        let Some(&c) = b.get(i) else {
            return Err(err(
                start,
                ParseErrorKind::Syntax("cadena sin cerrar".into()),
            ));
        };
        if c == quote {
            if b.get(i + 1) == Some(&quote) {
                out.push(quote as char);
                i += 2;
                continue;
            }
            return Ok((out, i + 1));
        }
        if c == b'\\' {
            let Some(next) = s[i + 1..].chars().next() else {
                return Err(err(
                    start,
                    ParseErrorKind::Syntax("cadena sin cerrar".into()),
                ));
            };
            // Las secuencias de MySQL; `\%` y `\_` conservan la barra (son para LIKE), y
            // cualquier otra es el propio carácter.
            match next {
                '0' => out.push('\0'),
                'b' => out.push('\u{8}'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'Z' => out.push('\u{1A}'),
                '%' | '_' => {
                    out.push('\\');
                    out.push(next);
                }
                other => out.push(other),
            }
            i += 1 + next.len_utf8();
            continue;
        }
        let ch = s[i..].chars().next().expect("no vacío");
        out.push(ch);
        i += ch.len_utf8();
    }
}

fn hex(digits: &str, pos: usize) -> Result<Vec<u8>, ParseError> {
    if !digits.bytes().all(|d| d.is_ascii_hexdigit()) {
        return Err(err(pos, ParseErrorKind::BadLiteral(format!("X'{digits}'"))));
    }
    Ok(digits
        .as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).expect("ascii"), 16).expect("hex"))
        .collect())
}

fn bits(digits: &str, pos: usize) -> Result<Vec<u8>, ParseError> {
    if !digits.bytes().all(|d| d == b'0' || d == b'1') {
        return Err(err(pos, ParseErrorKind::BadLiteral(format!("b'{digits}'"))));
    }
    let n = digits.len().div_ceil(8);
    let mut out = vec![0u8; n];
    for (k, d) in digits.bytes().rev().enumerate() {
        if d == b'1' {
            out[n - 1 - k / 8] |= 1 << (k % 8);
        }
    }
    Ok(out)
}

/// Lee un número: entero (`BIGINT`, `BIGINT UNSIGNED` o `DECIMAL` según el tamaño),
/// con punto (`DECIMAL`) o con exponente (`DOUBLE`). Un decimal de más de 65 dígitos o
/// 30 decimales se lee como `DOUBLE`, como en MySQL.
fn number(s: &str, start: usize) -> Result<(Lit, usize), ParseError> {
    let b = s.as_bytes();
    let mut i = start;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let mut point = false;
    if b.get(i) == Some(&b'.') {
        point = true;
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    let mut exp = false;
    if matches!(b.get(i), Some(b'e' | b'E')) {
        let mut j = i + 1;
        if matches!(b.get(j), Some(b'+' | b'-')) {
            j += 1;
        }
        if b.get(j).is_some_and(u8::is_ascii_digit) {
            exp = true;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            i = j;
        }
    }
    let text = &s[start..i];
    let bad = || {
        err(
            start,
            ParseErrorKind::BadLiteral(text.chars().take(80).collect()),
        )
    };
    let double = |t: &str| -> Result<Lit, ParseError> {
        let x: f64 = t.parse().map_err(|_| bad())?;
        // `ER_ILLEGAL_VALUE_FOR_TYPE`: MySQL rechaza los literales que no caben.
        if x.is_finite() {
            Ok(Lit::Double(x))
        } else {
            Err(bad())
        }
    };
    if exp {
        return Ok((double(text)?, i));
    }
    if !point {
        let digits = text.trim_start_matches('0');
        if digits.len() <= 20 {
            if let Ok(n) = digits
                .parse::<u64>()
                .or_else(|e| if digits.is_empty() { Ok(0) } else { Err(e) })
            {
                return Ok((
                    if n <= i64::MAX as u64 {
                        Lit::Int(n as i64)
                    } else {
                        Lit::UInt(n)
                    },
                    i,
                ));
            }
        }
    }
    let (int, frac) = text.split_once('.').unwrap_or((text, ""));
    let int = int.trim_start_matches('0');
    if int.len() + frac.len() > 65 || frac.len() > 30 {
        return Ok((double(text)?, i));
    }
    let d = Decimal::parse(text).ok_or_else(bad)?;
    Ok((Lit::Decimal(d), i))
}
