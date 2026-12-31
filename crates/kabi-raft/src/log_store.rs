//! Almacén duradero del estado de Raft: un log de solo-añadir con registros verificados,
//! que alterna entre dos ficheros para poder compactarse.
//!
//! Formato de cada registro: `longitud u32 LE | crc32c u32 LE | contenido`. Al abrir, se
//! leen registros hasta el primero incompleto o con checksum inválido (una escritura
//! rota por una caída) y el fichero se recorta ahí.
//!
//! **Generaciones.** Cada fichero empieza con el número de su generación. Compactar
//! (una [`PersistOp::Snapshot`]) es escribir en el otro fichero la generación siguiente
//! entera —término y voto, instantánea, las entradas que quedan y un sello—,
//! sincronizarla, y solo entonces dar por vacío el anterior. Un fichero sin sello no
//! vale: si el nodo cae a medias, manda la generación anterior, que sigue entera. Al
//! abrir se elige la generación sellada más alta. Es el esquema de las dos copias del
//! fichero de control de Oracle: nunca hay un momento sin una copia válida.

use crate::{Entry, EntryKind, Index, Membership, PersistOp, Snapshot, Term};
use kabi_env::{Disk, NodeId};
use kabi_storage::crc::crc32c;
use std::io;

const HEADER: usize = 8;
const TAG_HARD_STATE: u8 = 1;
const TAG_TRUNCATE: u8 = 2;
const TAG_APPEND: u8 = 3;
const TAG_SNAPSHOT: u8 = 4;
const TAG_GENERATION: u8 = 5;
const TAG_SEAL: u8 = 6;

/// Estado recuperado de disco al arrancar.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Recovered {
    /// Último término persistido.
    pub term: Term,
    /// Voto emitido en ese término.
    pub vote: Option<NodeId>,
    /// Última instantánea: el log empieza después de su índice.
    pub snapshot: Option<Snapshot>,
    /// Entradas del log, desde la siguiente a la instantánea (o desde la 1).
    pub entries: Vec<Entry>,
}

impl Recovered {
    fn base(&self) -> Index {
        self.snapshot.as_ref().map_or(0, |s| s.index)
    }

    /// Aplica un cambio; `false` si no tiene sentido tras lo que ya hay.
    fn apply(&mut self, op: PersistOp) -> bool {
        match op {
            PersistOp::HardState { term, vote } => {
                self.term = term;
                self.vote = vote;
            }
            PersistOp::Truncate { from } => {
                let Some(keep) = from.checked_sub(self.base() + 1) else {
                    return false;
                };
                self.entries.truncate(keep as usize);
            }
            PersistOp::Append { index, entry } => {
                if index != self.base() + self.entries.len() as Index + 1 {
                    return false;
                }
                self.entries.push(entry);
            }
            PersistOp::Snapshot(s) => {
                // Las entradas posteriores a la instantánea siguen; las demás sobran.
                let drop = s.index.saturating_sub(self.base()) as usize;
                self.entries.drain(..drop.min(self.entries.len()));
                self.snapshot = Some(s);
            }
        }
        true
    }
}

/// Log duradero sobre dos [`Disk`].
#[derive(Debug)]
pub struct LogStore<D> {
    disks: [D; 2],
    /// Fichero de la generación vigente.
    active: usize,
    generation: u64,
    end: u64,
    /// Lo que hay escrito: es lo que pasa a la generación siguiente al compactar.
    state: Recovered,
}

/// Lo que se lee de un fichero: su generación, su estado y dónde acaba lo válido.
struct Image {
    generation: u64,
    state: Recovered,
    end: usize,
}

/// Lee un fichero; `None` si no es una generación entera (vacío, o sin sello).
fn read<D: Disk>(disk: &D) -> io::Result<Option<Image>> {
    let mut bytes = vec![0; disk.len() as usize];
    disk.read_at(0, &mut bytes)?;
    let Some((first, mut pos)) = next_record(&bytes, 0) else {
        return Ok(None);
    };
    let Some(Record::Generation(generation)) = decode(first) else {
        return Ok(None);
    };
    let mut state = Recovered::default();
    let mut sealed = false;
    while let Some((payload, next)) = next_record(&bytes, pos) {
        let ok = match decode(payload) {
            Some(Record::Seal) => {
                sealed = true;
                true
            }
            Some(Record::Op(op)) => state.apply(op),
            Some(Record::Generation(_)) | None => false,
        };
        if !ok {
            break;
        }
        pos = next;
    }
    Ok(sealed.then_some(Image {
        generation,
        state,
        end: pos,
    }))
}

impl<D: Disk> LogStore<D> {
    /// Abre el almacén y recupera su estado: la generación sellada más alta de los dos
    /// ficheros. Recorta la cola rota si la hay.
    pub fn open(a: D, b: D) -> io::Result<(Self, Recovered)> {
        let mut disks = [a, b];
        let images = [read(&disks[0])?, read(&disks[1])?];
        let newest = |i: &Option<Image>| i.as_ref().map(|i| i.generation);
        let active = usize::from(newest(&images[1]) > newest(&images[0]));
        let [first, second] = images;
        let image = if active == 0 { first } else { second };
        let (generation, state, end) = match image {
            Some(i) => (i.generation, i.state, i.end as u64),
            None => (0, Recovered::default(), 0),
        };
        if end != disks[active].len() {
            disks[active].set_len(end)?;
            disks[active].sync()?;
        }
        let recovered = state.clone();
        let store = Self {
            disks,
            active,
            generation,
            end,
            state,
        };
        Ok((store, recovered))
    }

    /// Escribe los cambios (todavía no duraderos). Una instantánea estrena generación
    /// en el otro fichero, y esa sí queda sincronizada antes de volver.
    pub fn write(&mut self, ops: &[PersistOp]) -> io::Result<()> {
        let mut buf = Vec::new();
        if self.end == 0 && !ops.is_empty() {
            // La primera escritura de un almacén nuevo estrena la generación 1.
            self.generation = 1;
            encode(&Record::Generation(1), &mut buf);
            encode(&Record::Seal, &mut buf);
        }
        for op in ops {
            if !self.state.apply(op.clone()) {
                return Err(io::Error::other("cambio fuera de orden en el log de Raft"));
            }
            if matches!(op, PersistOp::Snapshot(_)) {
                // Lo anterior a la instantánea ya no hace falta escribirlo.
                buf.clear();
                self.switch()?;
            } else {
                encode(&Record::Op(op.clone()), &mut buf);
            }
        }
        if !buf.is_empty() {
            self.disks[self.active].write_at(self.end, &buf)?;
            self.end += buf.len() as u64;
        }
        Ok(())
    }

    /// Escribe la generación siguiente, entera, en el otro fichero y la hace vigente.
    fn switch(&mut self) -> io::Result<()> {
        let mut buf = Vec::new();
        let generation = self.generation + 1;
        encode(&Record::Generation(generation), &mut buf);
        let state = &self.state;
        encode(
            &Record::Op(PersistOp::HardState {
                term: state.term,
                vote: state.vote,
            }),
            &mut buf,
        );
        let snapshot = state.snapshot.clone().expect("recién aplicada");
        let base = snapshot.index;
        encode(&Record::Op(PersistOp::Snapshot(snapshot)), &mut buf);
        for (i, entry) in state.entries.iter().enumerate() {
            let index = base + 1 + i as Index;
            let entry = entry.clone();
            encode(&Record::Op(PersistOp::Append { index, entry }), &mut buf);
        }
        encode(&Record::Seal, &mut buf);
        let other = 1 - self.active;
        self.disks[other].set_len(0)?;
        self.disks[other].write_at(0, &buf)?;
        self.disks[other].sync()?;
        // Desde aquí manda la nueva; la anterior se vacía sin prisa.
        self.disks[self.active].set_len(0)?;
        self.active = other;
        self.generation = generation;
        self.end = buf.len() as u64;
        Ok(())
    }

    /// Hace duradero todo lo escrito. Si falla, el nodo debe detenerse.
    pub fn sync(&mut self) -> io::Result<()> {
        self.disks[self.active].sync()
    }

    /// Generación vigente: sube con cada compactación.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Bytes del fichero vigente.
    pub fn len(&self) -> u64 {
        self.end
    }

    /// `true` si aún no se ha escrito nada.
    pub fn is_empty(&self) -> bool {
        self.end == 0
    }

    /// Acceso al fichero vigente (para inyectar fallos en simulación).
    pub fn disk_mut(&mut self) -> &mut D {
        &mut self.disks[self.active]
    }

    /// Devuelve los dos ficheros, por ejemplo para simular una caída y reabrirlos.
    pub fn into_disks(self) -> [D; 2] {
        self.disks
    }
}

fn next_record(bytes: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let header = bytes.get(pos..pos.checked_add(HEADER)?)?;
    let len = u32::from_le_bytes(header[0..4].try_into().ok()?) as usize;
    let crc = u32::from_le_bytes(header[4..8].try_into().ok()?);
    let start = pos + HEADER;
    let end = start.checked_add(len)?;
    let payload = bytes.get(start..end)?;
    (crc32c(payload) == crc).then_some((payload, end))
}

/// Lo que puede llevar un registro.
enum Record {
    Generation(u64),
    Seal,
    Op(PersistOp),
}

fn put_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn put_bytes(buf: &mut Vec<u8>, v: &[u8]) {
    buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
    buf.extend_from_slice(v);
}

/// Lector de un registro: nunca pasa de su final.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = u32::from_le_bytes(self.take(4)?.try_into().ok()?);
        self.take(n as usize)
    }
}

fn encode(record: &Record, buf: &mut Vec<u8>) {
    let start = buf.len();
    buf.extend_from_slice(&[0; HEADER]);
    match record {
        Record::Generation(n) => {
            buf.push(TAG_GENERATION);
            put_u64(buf, *n);
        }
        Record::Seal => buf.push(TAG_SEAL),
        Record::Op(PersistOp::HardState { term, vote }) => {
            buf.push(TAG_HARD_STATE);
            put_u64(buf, *term);
            put_u64(buf, vote.unwrap_or(0));
        }
        Record::Op(PersistOp::Truncate { from }) => {
            buf.push(TAG_TRUNCATE);
            put_u64(buf, *from);
        }
        Record::Op(PersistOp::Append { index, entry }) => {
            buf.push(TAG_APPEND);
            put_u64(buf, *index);
            put_u64(buf, entry.term);
            buf.push(match entry.kind {
                EntryKind::Normal => 0,
                EntryKind::Config => 1,
            });
            buf.extend_from_slice(&entry.data);
        }
        Record::Op(PersistOp::Snapshot(s)) => {
            buf.push(TAG_SNAPSHOT);
            put_u64(buf, s.index);
            put_u64(buf, s.term);
            put_bytes(buf, &s.members.encode());
            put_bytes(buf, &s.data);
        }
    }
    let payload_len = (buf.len() - start - HEADER) as u32;
    let crc = crc32c(&buf[start + HEADER..]);
    buf[start..start + 4].copy_from_slice(&payload_len.to_le_bytes());
    buf[start + 4..start + 8].copy_from_slice(&crc.to_le_bytes());
}

/// Lee un registro; `None` si no tiene sentido (se trata como el final de lo válido).
fn decode(payload: &[u8]) -> Option<Record> {
    let mut r = Reader(payload);
    let record = match r.u8()? {
        TAG_GENERATION => Record::Generation(r.u64()?),
        TAG_SEAL => Record::Seal,
        TAG_HARD_STATE => {
            let term = r.u64()?;
            let vote = r.u64()?;
            Record::Op(PersistOp::HardState {
                term,
                vote: (vote != 0).then_some(vote),
            })
        }
        TAG_TRUNCATE => Record::Op(PersistOp::Truncate { from: r.u64()? }),
        TAG_APPEND => {
            let index = r.u64()?;
            let term = r.u64()?;
            let kind = match r.u8()? {
                0 => EntryKind::Normal,
                1 => EntryKind::Config,
                _ => return None,
            };
            let data = std::mem::take(&mut r.0).to_vec();
            // Una configuración que no se puede leer no es una entrada válida.
            if kind == EntryKind::Config {
                Membership::decode(&data)?;
            }
            Record::Op(PersistOp::Append {
                index,
                entry: Entry { term, kind, data },
            })
        }
        TAG_SNAPSHOT => {
            let index = r.u64()?;
            let term = r.u64()?;
            let members = Membership::decode(r.bytes()?)?;
            let data = r.bytes()?.to_vec();
            Record::Op(PersistOp::Snapshot(Snapshot {
                index,
                term,
                members,
                data,
            }))
        }
        _ => return None,
    };
    r.0.is_empty().then_some(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kabi_env::Rng;
    use kabi_sim::SimDisk;

    fn entry(term: Term, data: &[u8]) -> Entry {
        Entry {
            term,
            kind: EntryKind::Normal,
            data: data.to_vec(),
        }
    }

    fn append(index: Index, term: Term, data: &[u8]) -> PersistOp {
        PersistOp::Append {
            index,
            entry: entry(term, data),
        }
    }

    fn fresh() -> LogStore<SimDisk> {
        LogStore::open(SimDisk::new(), SimDisk::new()).unwrap().0
    }

    fn reopen(store: LogStore<SimDisk>) -> (LogStore<SimDisk>, Recovered) {
        let [a, b] = store.into_disks();
        LogStore::open(a, b).unwrap()
    }

    fn snapshot(index: Index, term: Term, data: &[u8]) -> Snapshot {
        Snapshot {
            index,
            term,
            members: Membership::of(&[1, 2, 3]),
            data: data.to_vec(),
        }
    }

    #[test]
    fn round_trip() {
        let (mut store, rec) = LogStore::open(SimDisk::new(), SimDisk::new()).unwrap();
        assert_eq!(rec, Recovered::default());
        let config = Entry {
            term: 3,
            kind: EntryKind::Config,
            data: Membership {
                voters: [1, 2].into(),
                learners: [9].into(),
            }
            .encode(),
        };
        store
            .write(&[
                PersistOp::HardState {
                    term: 3,
                    vote: Some(2),
                },
                append(1, 1, b"a"),
                append(2, 2, b"b"),
                PersistOp::Truncate { from: 2 },
                append(2, 3, b"c"),
                PersistOp::Append {
                    index: 3,
                    entry: config.clone(),
                },
            ])
            .unwrap();
        store.sync().unwrap();
        let (_, rec) = reopen(store);
        assert_eq!(rec.term, 3);
        assert_eq!(rec.vote, Some(2));
        assert_eq!(rec.snapshot, None);
        assert_eq!(rec.entries, vec![entry(1, b"a"), entry(3, b"c"), config]);
    }

    #[test]
    fn torn_tail_is_discarded_and_log_stays_usable() {
        for seed in 0..300 {
            let mut rng = Rng::new(seed);
            let mut store = fresh();
            store.write(&[append(1, 1, b"duradera")]).unwrap();
            store.sync().unwrap();
            store
                .write(&[append(2, 1, b"sin sync 1"), append(3, 1, b"sin sync 2")])
                .unwrap();
            let [mut a, mut b] = store.into_disks();
            a.crash(&mut rng);
            b.crash(&mut rng);

            let (mut store, rec) = LogStore::open(a, b).unwrap();
            assert_eq!(rec.entries[0], entry(1, b"duradera"), "semilla {seed}");
            assert!(rec.entries.len() <= 3);
            // Tras recuperar, se puede seguir añadiendo y reabrir.
            let next = rec.entries.len() as u64 + 1;
            store.write(&[append(next, 2, b"nueva")]).unwrap();
            store.sync().unwrap();
            let (_, rec2) = reopen(store);
            assert_eq!(rec2.entries.len() as u64, next, "semilla {seed}");
        }
    }

    #[test]
    fn a_snapshot_starts_a_generation_and_the_file_shrinks() {
        let mut store = fresh();
        let big = vec![7u8; 1000];
        let ops: Vec<PersistOp> = (1..=10).map(|i| append(i, 1, &big)).collect();
        store.write(&ops).unwrap();
        store
            .write(&[PersistOp::HardState {
                term: 4,
                vote: Some(3),
            }])
            .unwrap();
        store.sync().unwrap();
        assert_eq!(store.generation(), 1);
        let before = store.len();
        // La instantánea sustituye a las ocho primeras; las dos últimas siguen.
        store
            .write(&[PersistOp::Snapshot(snapshot(8, 1, b"estado"))])
            .unwrap();
        assert_eq!(store.generation(), 2);
        assert!(store.len() < before / 3, "{} de {before}", store.len());
        store.write(&[append(11, 4, b"otra")]).unwrap();
        store.sync().unwrap();
        let (mut store, rec) = reopen(store);
        assert_eq!((rec.term, rec.vote), (4, Some(3)));
        assert_eq!(rec.snapshot, Some(snapshot(8, 1, b"estado")));
        assert_eq!(
            rec.entries,
            vec![entry(1, &big), entry(1, &big), entry(4, b"otra")]
        );
        // Una instantánea recibida del líder sustituye a todo el log.
        store
            .write(&[
                PersistOp::Snapshot(snapshot(20, 5, b"del lider")),
                PersistOp::Truncate { from: 21 },
                append(21, 5, b"sigue"),
            ])
            .unwrap();
        store.sync().unwrap();
        assert_eq!(store.generation(), 3);
        let (mut store, rec) = reopen(store);
        assert_eq!(rec.snapshot, Some(snapshot(20, 5, b"del lider")));
        assert_eq!(rec.entries, vec![entry(5, b"sigue")]);
        // Lo escrito en la misma tanda antes de la instantánea va dentro de la
        // generación nueva, no detrás: lo siguiente se sigue leyendo.
        store
            .write(&[
                append(22, 5, b"antes"),
                PersistOp::Snapshot(snapshot(21, 5, b"otra")),
            ])
            .unwrap();
        store.write(&[append(23, 5, b"despues")]).unwrap();
        store.sync().unwrap();
        let (mut store, rec) = reopen(store);
        assert_eq!(rec.entries, vec![entry(5, b"antes"), entry(5, b"despues")]);
        // Lo que no enlaza con lo que hay se rechaza: no se escribe a ciegas.
        assert!(store.write(&[append(30, 5, b"hueco")]).is_err());
        assert!(store.write(&[PersistOp::Truncate { from: 21 }]).is_err());
    }

    /// Caiga cuando caiga, al abrir hay una generación entera: la de antes de compactar
    /// o la de después, nunca media.
    #[test]
    fn a_crash_while_compacting_keeps_one_whole_generation() {
        for seed in 0..500 {
            let mut rng = Rng::new(seed);
            let mut store = fresh();
            let ops: Vec<PersistOp> = (1..=6).map(|i| append(i, 1, b"vieja")).collect();
            store.write(&ops).unwrap();
            store.sync().unwrap();
            // A veces el `fsync` de la generación nueva falla; a veces cae después.
            let fail = rng.chance(0.3);
            if fail {
                let [a, mut b] = store.into_disks();
                b.fail_next_sync();
                store = LogStore::open(a, b).unwrap().0;
            }
            let wrote = store.write(&[
                PersistOp::Snapshot(snapshot(4, 1, b"s")),
                append(7, 1, b"n"),
            ]);
            assert_eq!(wrote.is_err(), fail, "semilla {seed}");
            let [mut a, mut b] = store.into_disks();
            a.crash(&mut rng);
            b.crash(&mut rng);
            let (_, rec) = LogStore::open(a, b).unwrap();
            match &rec.snapshot {
                // La generación vieja: las seis entradas, enteras.
                None => assert_eq!(rec.entries.len(), 6, "semilla {seed}"),
                // La nueva: la instantánea, las dos que quedaban y quizá la séptima.
                // (también si el `fsync` falló pero lo escrito llegó entero al disco).
                Some(s) => {
                    assert_eq!(*s, snapshot(4, 1, b"s"));
                    assert!(matches!(rec.entries.len(), 2 | 3), "semilla {seed}");
                    assert_eq!(rec.entries[0], entry(1, b"vieja"));
                }
            }
        }
    }

    #[test]
    fn records_that_make_no_sense_end_the_log() {
        let mut store = fresh();
        store.write(&[append(1, 1, b"a")]).unwrap();
        store.sync().unwrap();
        let end = store.len();
        let [mut a, b] = store.into_disks();
        // Un registro con el CRC bien y una etiqueta que no existe.
        let mut junk = Vec::new();
        junk.extend_from_slice(&1u32.to_le_bytes());
        junk.extend_from_slice(&crc32c(&[99]).to_le_bytes());
        junk.push(99);
        // Y otro válido detrás, que ya no se lee.
        encode(&Record::Op(append(2, 1, b"b")), &mut junk);
        a.write_at(end, &junk).unwrap();
        a.sync().unwrap();
        let (store, rec) = LogStore::open(a, b).unwrap();
        assert_eq!(rec.entries, vec![entry(1, b"a")]);
        assert_eq!(store.len(), end);
        // Lo mismo con una configuración que no se puede leer, o con bytes de más: el
        // log acaba ahí, y lo de detrás no se lee.
        let raw = |payload: &[u8]| {
            let mut out = Vec::new();
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&crc32c(payload).to_le_bytes());
            out.extend_from_slice(payload);
            out
        };
        let mut bad_config = vec![TAG_APPEND];
        bad_config.extend_from_slice(&2u64.to_le_bytes());
        bad_config.extend_from_slice(&1u64.to_le_bytes());
        bad_config.extend_from_slice(&[1, 0xff, 0xff]);
        let mut long_state = vec![TAG_HARD_STATE];
        long_state.extend_from_slice(&[0; 17]);
        for junk in [bad_config, long_state] {
            let [mut a, b] = store_with_one();
            let mut bytes = raw(&junk);
            encode(&Record::Op(append(2, 1, b"b")), &mut bytes);
            a.write_at(end, &bytes).unwrap();
            a.sync().unwrap();
            let (store, rec) = LogStore::open(a, b).unwrap();
            assert_eq!(rec.entries, vec![entry(1, b"a")]);
            assert_eq!((rec.term, store.len()), (0, end));
        }
    }

    fn store_with_one() -> [SimDisk; 2] {
        let mut store = fresh();
        store.write(&[append(1, 1, b"a")]).unwrap();
        store.sync().unwrap();
        store.into_disks()
    }
}
