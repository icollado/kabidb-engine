//! Los mensajes de Raft, en bytes, para enviarlos entre nodos.
//!
//! `versión u8 | tipo u8 | campos`, con los enteros en little-endian y cada bloque de
//! bytes precedido de su longitud en un `u32`. Lo que llega de la red no es de fiar:
//! [`decode`] no reserva memoria por lo que diga una longitud o una cuenta sin tener
//! esos bytes delante, no admite nada que sobre al final y rechaza los miembros que
//! [`Membership::decode`] rechaza. Quién envía el mensaje no va dentro: lo dice la
//! conexión autenticada por la que llega.

use crate::{Entry, EntryKind, Membership, Message, Snapshot};

/// Versión del formato. Un nodo no entiende otra.
pub const VERSION: u8 = 1;
/// Tamaño máximo de un mensaje codificado. Quien lo lee de la red no acepta una
/// longitud mayor.
pub const MAX_MESSAGE: usize = 64 << 20;

const PRE_VOTE: u8 = 1;
const PRE_VOTE_RESP: u8 = 2;
const VOTE: u8 = 3;
const VOTE_RESP: u8 = 4;
const APPEND: u8 = 5;
const APPEND_RESP: u8 = 6;
const SNAPSHOT: u8 = 7;
const TIMEOUT_NOW: u8 = 8;

const KIND_NORMAL: u8 = 0;
const KIND_CONFIG: u8 = 1;

fn put_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("bloque de menos de 4 GiB");
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn put_u64s(buf: &mut Vec<u8>, values: &[u64]) {
    for v in values {
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

/// Codifica un mensaje.
pub fn encode(msg: &Message) -> Vec<u8> {
    let mut buf = vec![VERSION];
    match msg {
        Message::PreVote {
            term,
            last_index,
            last_term,
        } => {
            buf.push(PRE_VOTE);
            put_u64s(&mut buf, &[*term, *last_index, *last_term]);
        }
        Message::PreVoteResp { term, granted } => {
            buf.push(PRE_VOTE_RESP);
            put_u64s(&mut buf, &[*term]);
            buf.push(u8::from(*granted));
        }
        Message::Vote {
            term,
            last_index,
            last_term,
            force,
        } => {
            buf.push(VOTE);
            put_u64s(&mut buf, &[*term, *last_index, *last_term]);
            buf.push(u8::from(*force));
        }
        Message::VoteResp { term, granted } => {
            buf.push(VOTE_RESP);
            put_u64s(&mut buf, &[*term]);
            buf.push(u8::from(*granted));
        }
        Message::Append {
            term,
            seq,
            prev_index,
            prev_term,
            entries,
            commit,
        } => {
            buf.push(APPEND);
            put_u64s(&mut buf, &[*term, *seq, *prev_index, *prev_term, *commit]);
            let count = u32::try_from(entries.len()).expect("menos de 2^32 entradas");
            buf.extend_from_slice(&count.to_le_bytes());
            for entry in entries {
                put_u64s(&mut buf, &[entry.term]);
                buf.push(match entry.kind {
                    EntryKind::Normal => KIND_NORMAL,
                    EntryKind::Config => KIND_CONFIG,
                });
                put_bytes(&mut buf, &entry.data);
            }
        }
        Message::AppendResp {
            term,
            seq,
            success,
            index,
        } => {
            buf.push(APPEND_RESP);
            put_u64s(&mut buf, &[*term, *seq, *index]);
            buf.push(u8::from(*success));
        }
        Message::Snapshot {
            term,
            seq,
            snapshot,
        } => {
            buf.push(SNAPSHOT);
            put_u64s(&mut buf, &[*term, *seq, snapshot.index, snapshot.term]);
            put_bytes(&mut buf, &snapshot.members.encode());
            put_bytes(&mut buf, &snapshot.data);
        }
        Message::TimeoutNow { term } => {
            buf.push(TIMEOUT_NOW);
            put_u64s(&mut buf, &[*term]);
        }
    }
    buf
}

/// Lee de un bloque de bytes sin pasarse del final.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.rest.len() < n {
            return None;
        }
        let (head, rest) = self.rest.split_at(n);
        self.rest = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.take(4)?;
        Some(u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
    }

    fn u64(&mut self) -> Option<u64> {
        let bytes = self.take(8)?;
        Some(u64::from_le_bytes(bytes.try_into().expect("8 bytes")))
    }

    fn flag(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }
}

/// Descodifica un mensaje. `None` si no es exactamente uno de esta versión.
pub fn decode(bytes: &[u8]) -> Option<Message> {
    if bytes.len() > MAX_MESSAGE {
        return None;
    }
    let mut r = Reader { rest: bytes };
    if r.u8()? != VERSION {
        return None;
    }
    let msg = match r.u8()? {
        PRE_VOTE => Message::PreVote {
            term: r.u64()?,
            last_index: r.u64()?,
            last_term: r.u64()?,
        },
        PRE_VOTE_RESP => Message::PreVoteResp {
            term: r.u64()?,
            granted: r.flag()?,
        },
        VOTE => Message::Vote {
            term: r.u64()?,
            last_index: r.u64()?,
            last_term: r.u64()?,
            force: r.flag()?,
        },
        VOTE_RESP => Message::VoteResp {
            term: r.u64()?,
            granted: r.flag()?,
        },
        APPEND => {
            let (term, seq) = (r.u64()?, r.u64()?);
            let (prev_index, prev_term, commit) = (r.u64()?, r.u64()?, r.u64()?);
            let count = r.u32()?;
            // No se reserva memoria por lo que diga la cuenta: la lista crece con las
            // entradas que de verdad hay, y si faltan, la lectura falla.
            let mut entries = Vec::new();
            for _ in 0..count {
                let term = r.u64()?;
                let kind = match r.u8()? {
                    KIND_NORMAL => EntryKind::Normal,
                    KIND_CONFIG => EntryKind::Config,
                    _ => return None,
                };
                let data = r.bytes()?.to_vec();
                if kind == EntryKind::Config {
                    Membership::decode(&data)?;
                }
                entries.push(Entry { term, kind, data });
            }
            Message::Append {
                term,
                seq,
                prev_index,
                prev_term,
                entries,
                commit,
            }
        }
        APPEND_RESP => {
            let (term, seq, index) = (r.u64()?, r.u64()?, r.u64()?);
            let success = r.flag()?;
            Message::AppendResp {
                term,
                seq,
                success,
                index,
            }
        }
        SNAPSHOT => {
            let (term, seq) = (r.u64()?, r.u64()?);
            let (index, snap_term) = (r.u64()?, r.u64()?);
            let members = Membership::decode(r.bytes()?)?;
            let data = r.bytes()?.to_vec();
            Message::Snapshot {
                term,
                seq,
                snapshot: Snapshot {
                    index,
                    term: snap_term,
                    members,
                    data,
                },
            }
        }
        TIMEOUT_NOW => Message::TimeoutNow { term: r.u64()? },
        _ => return None,
    };
    r.rest.is_empty().then_some(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kabi_env::Rng;

    fn entry(term: u64, kind: EntryKind, data: &[u8]) -> Entry {
        Entry {
            term,
            kind,
            data: data.to_vec(),
        }
    }

    fn samples() -> Vec<Message> {
        let members = Membership {
            voters: [1, 2, 3].into(),
            learners: [9].into(),
        };
        vec![
            Message::PreVote {
                term: 1,
                last_index: 2,
                last_term: 3,
            },
            Message::PreVoteResp {
                term: 4,
                granted: true,
            },
            Message::PreVoteResp {
                term: 4,
                granted: false,
            },
            Message::Vote {
                term: 5,
                last_index: 6,
                last_term: 7,
                force: true,
            },
            Message::Vote {
                term: 5,
                last_index: 6,
                last_term: 7,
                force: false,
            },
            Message::VoteResp {
                term: u64::MAX,
                granted: true,
            },
            Message::Append {
                term: 8,
                seq: 9,
                prev_index: 10,
                prev_term: 11,
                entries: Vec::new(),
                commit: 12,
            },
            Message::Append {
                term: 8,
                seq: 9,
                prev_index: 10,
                prev_term: 11,
                entries: vec![
                    entry(8, EntryKind::Normal, b""),
                    entry(8, EntryKind::Normal, b"datos"),
                    entry(8, EntryKind::Config, &members.encode()),
                ],
                commit: 12,
            },
            Message::AppendResp {
                term: 13,
                seq: 14,
                success: true,
                index: 15,
            },
            Message::AppendResp {
                term: 13,
                seq: 14,
                success: false,
                index: 15,
            },
            Message::Snapshot {
                term: 16,
                seq: 17,
                snapshot: Snapshot {
                    index: 18,
                    term: 19,
                    members,
                    data: b"estado".to_vec(),
                },
            },
            Message::TimeoutNow { term: 20 },
        ]
    }

    #[test]
    fn every_message_round_trips() {
        for msg in samples() {
            let bytes = encode(&msg);
            assert_eq!(decode(&bytes), Some(msg));
        }
    }

    /// Los campos van en el orden y con el tamaño que dice el formato: otra versión del
    /// nodo tiene que leer lo mismo.
    #[test]
    fn the_format_is_fixed() {
        let vote = Message::Vote {
            term: 1,
            last_index: 2,
            last_term: 3,
            force: true,
        };
        let mut expect = vec![VERSION, 3];
        for v in [1u64, 2, 3] {
            expect.extend_from_slice(&v.to_le_bytes());
        }
        expect.push(1);
        assert_eq!(encode(&vote), expect);

        let append = Message::Append {
            term: 1,
            seq: 2,
            prev_index: 3,
            prev_term: 4,
            entries: vec![entry(6, EntryKind::Normal, b"ab")],
            commit: 5,
        };
        let mut expect = vec![VERSION, 5];
        for v in [1u64, 2, 3, 4, 5] {
            expect.extend_from_slice(&v.to_le_bytes());
        }
        expect.extend_from_slice(&1u32.to_le_bytes());
        expect.extend_from_slice(&6u64.to_le_bytes());
        expect.push(0);
        expect.extend_from_slice(&2u32.to_le_bytes());
        expect.extend_from_slice(b"ab");
        assert_eq!(encode(&append), expect);

        let types: Vec<u8> = samples().iter().map(|m| encode(m)[1]).collect();
        assert_eq!(types, [1, 2, 2, 3, 3, 4, 5, 5, 6, 6, 7, 8]);
    }

    /// Ni un byte de menos ni uno de más, ni otra versión.
    #[test]
    fn truncated_or_padded_messages_are_refused() {
        for msg in samples() {
            let bytes = encode(&msg);
            for cut in 0..bytes.len() {
                assert_eq!(decode(&bytes[..cut]), None, "{msg:?} cortado en {cut}");
            }
            let mut long = bytes.clone();
            long.push(0);
            assert_eq!(decode(&long), None, "{msg:?} con un byte de más");
            let mut other = bytes.clone();
            other[0] = VERSION + 1;
            assert_eq!(decode(&other), None);
            let mut unknown = bytes;
            unknown[1] = 0;
            assert_eq!(decode(&unknown), None);
            unknown[1] = 9;
            assert_eq!(decode(&unknown), None);
        }
    }

    #[test]
    fn nonsense_fields_are_refused() {
        // Un sí o no que no es 0 ni 1.
        let mut bytes = encode(&Message::VoteResp {
            term: 1,
            granted: true,
        });
        *bytes.last_mut().unwrap() = 2;
        assert_eq!(decode(&bytes), None);

        // Un tipo de entrada que no existe.
        let append = |entries| Message::Append {
            term: 1,
            seq: 0,
            prev_index: 0,
            prev_term: 0,
            entries,
            commit: 0,
        };
        let mut bytes = encode(&append(vec![entry(1, EntryKind::Normal, b"")]));
        let kind = bytes.len() - 5;
        bytes[kind] = 2;
        assert_eq!(decode(&bytes), None);

        // Tampoco si su contenido valdría como configuración.
        let members = Membership::of(&[1, 2, 3]).encode();
        let mut bytes = encode(&append(vec![entry(1, EntryKind::Config, &members)]));
        assert!(decode(&bytes).is_some());
        let kind = bytes.len() - members.len() - 5;
        assert_eq!(bytes[kind], KIND_CONFIG);
        bytes[kind] = 2;
        assert_eq!(decode(&bytes), None);

        // Una entrada de configuración que no lo es.
        let bytes = encode(&append(vec![entry(1, EntryKind::Config, b"basura")]));
        assert_eq!(decode(&bytes), None);

        // Una instantánea con miembros que no lo son.
        let mut bytes = vec![VERSION, SNAPSHOT];
        put_u64s(&mut bytes, &[1, 2, 3, 4]);
        put_bytes(&mut bytes, b"basura");
        put_bytes(&mut bytes, b"");
        assert_eq!(decode(&bytes), None);
    }

    /// Una cuenta de entradas que miente se rechaza: faltan las entradas.
    #[test]
    fn a_lying_count_is_refused() {
        /// Término, tipo y longitud de una entrada vacía.
        const EMPTY: usize = 8 + 1 + 4;
        let mut bytes = vec![VERSION, APPEND];
        put_u64s(&mut bytes, &[1, 2, 3, 4, 5]);
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&[0; EMPTY]);
        assert_eq!(decode(&bytes), None);

        // Justo las que hay, sí; una más, no.
        let mut exact = vec![VERSION, APPEND];
        put_u64s(&mut exact, &[1, 2, 3, 4, 5]);
        exact.extend_from_slice(&2u32.to_le_bytes());
        exact.extend_from_slice(&[0; 2 * EMPTY]);
        assert!(decode(&exact).is_some());
        let mut over = vec![VERSION, APPEND];
        put_u64s(&mut over, &[1, 2, 3, 4, 5]);
        over.extend_from_slice(&3u32.to_le_bytes());
        over.extend_from_slice(&[0; 2 * EMPTY]);
        assert_eq!(decode(&over), None);

        // Una longitud de bloque que se pasa del final.
        let mut bytes = vec![VERSION, SNAPSHOT];
        put_u64s(&mut bytes, &[1, 2, 3, 4]);
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(decode(&bytes), None);
    }

    #[test]
    fn an_oversized_message_is_refused() {
        let mut bytes = encode(&Message::Append {
            term: 1,
            seq: 0,
            prev_index: 0,
            prev_term: 0,
            entries: vec![entry(1, EntryKind::Normal, &vec![0; MAX_MESSAGE - 59])],
            commit: 0,
        });
        assert_eq!(bytes.len(), MAX_MESSAGE);
        assert!(decode(&bytes).is_some());
        // Con el mismo contenido y unos bytes más de datos, ya no cabe.
        let extra = MAX_MESSAGE + 1 - bytes.len();
        let len_at = bytes.len() - (MAX_MESSAGE - 59) - 4;
        let len = (MAX_MESSAGE - 59 + extra) as u32;
        bytes[len_at..len_at + 4].copy_from_slice(&len.to_le_bytes());
        bytes.extend(std::iter::repeat_n(0, extra));
        assert_eq!(bytes.len(), MAX_MESSAGE + 1);
        assert_eq!(decode(&bytes), None);
    }

    /// Bytes al azar y mensajes válidos con un byte cambiado: nunca un pánico, y lo que
    /// se acepta se vuelve a codificar y a leer igual.
    #[test]
    fn garbage_never_panics() {
        let mut rng = Rng::new(7);
        let samples = samples();
        for _ in 0..20_000 {
            let mut bytes = if rng.chance(0.5) {
                let pick = rng.below(samples.len() as u64) as usize;
                encode(&samples[pick])
            } else {
                let len = rng.below(80) as usize;
                let mut b: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
                if len >= 2 && rng.chance(0.8) {
                    b[0] = VERSION;
                    b[1] = rng.range(1, 9) as u8;
                }
                b
            };
            if !bytes.is_empty() && rng.chance(0.7) {
                let at = rng.below(bytes.len() as u64) as usize;
                bytes[at] = rng.next_u64() as u8;
            }
            if let Some(msg) = decode(&bytes) {
                assert_eq!(decode(&encode(&msg)), Some(msg));
            }
        }
    }
}
