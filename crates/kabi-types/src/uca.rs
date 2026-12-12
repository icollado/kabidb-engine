//! Collation `utf8mb4_0900_ai_ci`: el algoritmo de ordenación de Unicode (UCA) con la
//! tabla DUCET 9.0.0, solo en el nivel primario (sin distinguir acentos ni mayúsculas),
//! como la collation por defecto de MySQL 8.
//!
//! - Cada carácter (o contracción, como la `ch` de algunas tablas) tiene cero o más
//!   pesos primarios. Los ignorables (controles, marcas combinantes) no tienen ninguno.
//! - Los pesos variables (espacios, puntuación) cuentan (*non-ignorable*), y no se
//!   rellena con espacios (*NO PAD*): `'a '` y `'a'` son distintas.
//! - Los caracteres sin entrada reciben pesos implícitos (UCA §10.1.3): ideogramas Han,
//!   tangut y el resto, cada grupo con su base. Las sílabas Hangul se descomponen en sus
//!   jamo.
//! - No se normaliza a NFD (MySQL tampoco): la DUCET ya trae los caracteres precompuestos.
//!
//! La clave de orden son los pesos primarios en big-endian (2 bytes cada uno); dos
//! cadenas son iguales en la collation si y solo si sus claves son iguales. La tabla
//! sale de `tools/gen_uca.py`.

use std::collections::HashMap;
use std::sync::OnceLock;

static TABLE: &[u8] = include_bytes!("uca_0900.bin");

/// Contracción: secuencia de puntos de código y sus pesos.
type Contraction = (Vec<u32>, Vec<u16>);

struct Uca {
    /// Punto de código → (inicio, número) de sus pesos en `weights`.
    singles: HashMap<u32, (u32, u8)>,
    /// Primer punto → contracciones que empiezan por él, la más larga primero.
    contractions: HashMap<u32, Vec<Contraction>>,
    weights: Vec<u16>,
}

fn table() -> &'static Uca {
    static UCA: OnceLock<Uca> = OnceLock::new();
    UCA.get_or_init(|| {
        let b = TABLE;
        assert_eq!(&b[..4], b"UCA9", "tabla UCA inválida");
        let mut at = 4;
        let u32_at = |at: &mut usize| {
            let v = u32::from_le_bytes(b[*at..*at + 4].try_into().expect("4"));
            *at += 4;
            v
        };
        let cp_at = |at: &mut usize| {
            let v = u32::from(b[*at]) | u32::from(b[*at + 1]) << 8 | u32::from(b[*at + 2]) << 16;
            *at += 3;
            v
        };
        let mut weights = Vec::new();
        let mut take_weights = |at: &mut usize| {
            let k = b[*at];
            *at += 1;
            let start = weights.len() as u32;
            for _ in 0..k {
                weights.push(u16::from_le_bytes([b[*at], b[*at + 1]]));
                *at += 2;
            }
            (start, k)
        };
        let n = u32_at(&mut at);
        let mut singles = HashMap::with_capacity(n as usize);
        for _ in 0..n {
            let cp = cp_at(&mut at);
            singles.insert(cp, take_weights(&mut at));
        }
        let m = u32_at(&mut at);
        let mut contractions: HashMap<u32, Vec<Contraction>> = HashMap::new();
        let mut pending = Vec::new();
        for _ in 0..m {
            let l = b[at];
            at += 1;
            let cps: Vec<u32> = (0..l).map(|_| cp_at(&mut at)).collect();
            let (start, k) = take_weights(&mut at);
            pending.push((cps, start, k));
        }
        assert_eq!(at, b.len(), "tabla UCA con bytes de sobra");
        for (cps, start, k) in pending {
            let w = weights[start as usize..start as usize + k as usize].to_vec();
            contractions.entry(cps[0]).or_default().push((cps, w));
        }
        for list in contractions.values_mut() {
            list.sort_by_key(|(cps, _)| std::cmp::Reverse(cps.len()));
        }
        Uca {
            singles,
            contractions,
            weights,
        }
    })
}

fn core_han(cp: u32) -> bool {
    matches!(cp, 0x4E00..=0x9FD5)
        || matches!(
            cp,
            0xFA0E | 0xFA0F | 0xFA11 | 0xFA13 | 0xFA14 | 0xFA1F | 0xFA21 | 0xFA23 | 0xFA24 | 0xFA27
                ..=0xFA29
        )
}

fn other_han(cp: u32) -> bool {
    matches!(
        cp,
        0x3400..=0x4DB5
            | 0x20000..=0x2A6D6
            | 0x2A700..=0x2B734
            | 0x2B740..=0x2B81D
            | 0x2B820..=0x2CEA1
    )
}

/// Pesos implícitos de un carácter sin entrada en la tabla.
fn implicit(cp: u32) -> [u16; 2] {
    if (0x17000..=0x18AFF).contains(&cp) {
        return [0xFB00, ((cp - 0x17000) | 0x8000) as u16];
    }
    let base = if core_han(cp) {
        0xFB40
    } else if other_han(cp) {
        0xFB80
    } else {
        0xFBC0
    };
    [(base + (cp >> 15)) as u16, ((cp & 0x7FFF) | 0x8000) as u16]
}

fn push_char(t: &Uca, cp: u32, out: &mut Vec<u8>) {
    if let Some(&(start, k)) = t.singles.get(&cp) {
        for &w in &t.weights[start as usize..start as usize + usize::from(k)] {
            out.extend_from_slice(&w.to_be_bytes());
        }
        return;
    }
    if (0xAC00..=0xD7A3).contains(&cp) {
        // Sílaba Hangul: sus jamo L, V y (si hay) T.
        let s = cp - 0xAC00;
        let l = 0x1100 + s / 588;
        let v = 0x1161 + s % 588 / 28;
        let tt = 0x11A7 + s % 28;
        push_char(t, l, out);
        push_char(t, v, out);
        if tt != 0x11A7 {
            push_char(t, tt, out);
        }
        return;
    }
    for w in implicit(cp) {
        out.extend_from_slice(&w.to_be_bytes());
    }
}

/// Añade a `out` la clave de orden primaria de `s`.
pub fn sort_key(s: &str, out: &mut Vec<u8>) {
    let t = table();
    let cps: Vec<u32> = s.chars().map(u32::from).collect();
    let mut i = 0;
    while i < cps.len() {
        let cp = cps[i];
        if let Some(list) = t.contractions.get(&cp) {
            if let Some((seq, w)) = list.iter().find(|(seq, _)| cps[i..].starts_with(seq)) {
                for &w in w {
                    out.extend_from_slice(&w.to_be_bytes());
                }
                i += seq.len();
                continue;
            }
        }
        push_char(t, cp, out);
        i += 1;
    }
}

/// `true` si `a` y `b` son iguales en `utf8mb4_0900_ai_ci`.
pub fn equal(a: &str, b: &str) -> bool {
    let (mut ka, mut kb) = (Vec::new(), Vec::new());
    sort_key(a, &mut ka);
    sort_key(b, &mut kb);
    ka == kb
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(s: &str) -> Vec<u8> {
        let mut k = Vec::new();
        sort_key(s, &mut k);
        k
    }

    #[test]
    fn primary_level_equalities() {
        assert!(equal("a", "A"));
        assert!(equal("a", "á"));
        assert!(equal("Ángel", "angel"));
        assert!(equal("ß", "ss"));
        assert!(equal("Æ", "ae"));
        assert!(equal("ﬁ", "fi"));
        assert!(equal("e\u{301}", "é"), "marca combinante ignorable");
        assert!(equal("a\u{0}b", "ab"), "control ignorable");
        assert!(!equal("a ", "a"), "NO PAD");
        // En la DUCET la ñ es n con tilde (diferencia secundaria): como en MySQL,
        // 'ñ' = 'n' en utf8mb4_0900_ai_ci (la española es utf8mb4_es_0900_ai_ci).
        assert!(equal("n", "ñ"));
        assert!(
            equal("한", "\u{1112}\u{1161}\u{11AB}"),
            "Hangul por sus jamo"
        );
    }

    #[test]
    fn contractions() {
        // Cirílico: и + breve combinante es una contracción con el peso primario de й,
        // distinto del de и (sin la contracción, el breve no pesaría y daría и).
        assert!(equal("\u{439}", "\u{438}\u{306}"));
        assert!(!equal("\u{438}", "\u{439}"));
        assert!(!equal("\u{438}\u{306}", "\u{438}"));
    }

    #[test]
    fn ordering() {
        let words = [
            "", " ", "-", "0", "9", "a", "Ab", "abc", "b", "z", "ω", "я", "一", "丁",
        ];
        for w in words.windows(2) {
            assert!(key(w[0]) < key(w[1]), "{:?} < {:?}", w[0], w[1]);
        }
        // Implícitos: Han básico antes que la extensión A, y esta antes que lo no
        // asignado.
        assert!(key("\u{9FA5}") < key("\u{3400}"));
        assert!(key("\u{3400}") < key("\u{E0000}"));
    }
}
