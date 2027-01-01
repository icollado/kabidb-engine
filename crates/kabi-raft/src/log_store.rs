//! Almacén duradero del estado de Raft: un log de solo-añadir con registros verificados,
//! que alterna entre dos ficheros para poder compactarse.
//!
//! Formato de cada registro: `longitud u32 LE | crc32c u32 LE | contenido`. Al abrir, se
//! leen registros hasta el primero incompleto o con checksum inválido (una escritura
//! rota por una caída) y el fichero se recorta ahí. El CRC de todo registro que no sea
//! el primero cubre también el número de la generación: si una caída deja la cabecera
//! de una generación nueva seguida de registros de la que había antes en ese fichero,
//! esos registros no cuadran y la generación no vale.
//!
//! **Generaciones.** Cada fichero empieza con el número de su generación. Compactar
//! (una [`PersistOp::Snapshot`]) es escribir en el otro fichero la generación siguiente
//! entera —término y voto, instantánea, las entradas que quedan y un sello—,
//! sincronizarla, y solo entonces dar por vacío el anterior. Un fichero sin sello no
//! vale: si el nodo cae a medias, manda la generación anterior, que sigue entera. Al
//! abrir se elige la generación sellada más alta. Es el esquema de las dos copias del
//! fichero de control de Oracle: nunca hay un momento sin una copia válida.
//!
//! **Cifrado.** Con [`LogStore::open_with`] y una clave maestra, cada generación
//! estrena clave: va envuelta con la maestra en el primer registro del fichero, que es
//! el único en claro. Los demás son `bytes aleatorios (24) | contenido cifrado |
//! etiqueta (16)`, con AES-256-GCM y una clave por registro ([`kabi_storage::Sealer`]).
//! La autenticación cubre la generación y el offset del registro: uno válido no se
//! puede mover ni traer de otra generación. El CRC cubre lo cifrado: si no cuadra, el
//! registro quedó a medias en una caída y marca el final; si cuadra y la autenticación
//! no, el log se manipuló y no se abre. Un log cifrado no se abre sin clave, ni uno en
//! claro con ella. Al compactar, la generación anterior se vacía y su clave con ella.

use crate::{Entry, EntryKind, Index, Membership, PersistOp, Snapshot, Term};
use kabi_env::{Disk, NodeId};
use kabi_storage::crc::{crc32c, crc32c_parts};
use kabi_storage::crypt::{NONCE_LEN, TAG_LEN};
use kabi_storage::{Encryption, Entropy, MasterKey, Sealer};
use std::io;
use std::sync::Arc;

const HEADER: usize = 8;
const TAG_HARD_STATE: u8 = 1;
const TAG_TRUNCATE: u8 = 2;
const TAG_APPEND: u8 = 3;
const TAG_SNAPSHOT: u8 = 4;
const TAG_GENERATION: u8 = 5;
const TAG_SEAL: u8 = 6;
/// Dominio de las claves derivadas para este log.
const LABEL: &[u8] = b"kabidb/raft/v1";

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
    /// Con qué se estrena la clave de cada generación; `None` sin cifrar.
    keys: Option<(Arc<dyn MasterKey>, Entropy)>,
    /// La clave de la generación vigente.
    sealer: Option<Sealer>,
}

/// Lo que se lee de un fichero: su generación, su estado, dónde acaba lo válido y su
/// clave.
struct Image {
    generation: u64,
    state: Recovered,
    end: usize,
    sealer: Option<Sealer>,
}

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("log de Raft: {why}"))
}

/// Lo que se autentica con cada registro: su generación y dónde está.
fn aad(generation: u64, at: u64) -> [u8; 16] {
    let mut aad = [0; 16];
    aad[..8].copy_from_slice(&generation.to_le_bytes());
    aad[8..].copy_from_slice(&at.to_le_bytes());
    aad
}

/// Descifra el contenido de un registro. `None` si no es lo que se cifró ahí.
fn unseal(sealer: &Sealer, generation: u64, at: u64, payload: &[u8]) -> Option<Vec<u8>> {
    let body = payload.len().checked_sub(NONCE_LEN + TAG_LEN)?;
    let nonce = payload[..NONCE_LEN].try_into().ok()?;
    let mut data = payload[NONCE_LEN..NONCE_LEN + body].to_vec();
    let tag = &payload[NONCE_LEN + body..];
    sealer
        .unseal(LABEL, &nonce, &aad(generation, at), tag, &mut data)
        .then_some(data)
}

/// Lee un fichero; `None` si no es una generación entera (vacío, o sin sello). Es un
/// error que esté cifrado y no haya clave, o al revés, que la clave maestra no abra la
/// suya, o que un registro entero no sea el que se cifró en ese sitio.
fn read<D: Disk>(
    disk: &D,
    keys: Option<&mut (Arc<dyn MasterKey>, Entropy)>,
) -> io::Result<Option<Image>> {
    let mut bytes = vec![0; disk.len() as usize];
    disk.read_at(0, &mut bytes)?;
    let Some((first, mut pos)) = next_record(&bytes, 0, None) else {
        return Ok(None);
    };
    let Some(Record::Generation(generation, wrapped)) = decode(first) else {
        return Ok(None);
    };
    let sealer = match (keys, wrapped.is_empty()) {
        (None, true) => None,
        (None, false) => return Err(invalid("está cifrado y no se dio la clave maestra")),
        (Some(_), true) => return Err(invalid("no está cifrado y debería estarlo")),
        (Some((master, entropy)), false) => {
            let sealer = Sealer::open(master.as_ref(), &wrapped, entropy.fork())
                .map_err(|e| invalid(&format!("su clave no se abre: {e}")))?;
            Some(sealer)
        }
    };
    let mut state = Recovered::default();
    let mut sealed = false;
    while let Some((payload, next)) = next_record(&bytes, pos, Some(generation)) {
        let plain;
        let payload = match &sealer {
            None => payload,
            Some(sealer) => {
                // El registro está entero (su CRC cuadra): si no se abre, no es una
                // caída, es una manipulación.
                plain = unseal(sealer, generation, pos as u64, payload)
                    .ok_or_else(|| invalid("un registro se ha manipulado"))?;
                &plain
            }
        };
        let ok = match decode(payload) {
            Some(Record::Seal) => {
                sealed = true;
                true
            }
            Some(Record::Op(op)) => state.apply(op),
            Some(Record::Generation(..)) | None => false,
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
        sealer,
    }))
}

impl<D: Disk> LogStore<D> {
    /// Abre el almacén sin cifrar y recupera su estado.
    pub fn open(a: D, b: D) -> io::Result<(Self, Recovered)> {
        Self::open_with(a, b, Encryption::Off)
    }

    /// Abre el almacén y recupera su estado: la generación sellada más alta de los dos
    /// ficheros. Recorta la cola rota si la hay. Con `encryption`, lo que se escriba va
    /// cifrado y lo que hay tiene que estarlo.
    pub fn open_with(a: D, b: D, encryption: Encryption) -> io::Result<(Self, Recovered)> {
        let mut keys = match encryption {
            Encryption::Off => None,
            Encryption::On { master, entropy } => Some((master, entropy)),
        };
        let mut disks = [a, b];
        let images = [
            read(&disks[0], keys.as_mut())?,
            read(&disks[1], keys.as_mut())?,
        ];
        let newest = |i: &Option<Image>| i.as_ref().map(|i| i.generation);
        let active = usize::from(newest(&images[1]) > newest(&images[0]));
        let [first, second] = images;
        let image = if active == 0 { first } else { second };
        let (generation, state, end, sealer) = match image {
            Some(i) => (i.generation, i.state, i.end as u64, i.sealer),
            None => (0, Recovered::default(), 0, None),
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
            keys,
            sealer,
        };
        Ok((store, recovered))
    }

    /// Escribe los cambios (todavía no duraderos). Una instantánea estrena generación
    /// en el otro fichero, y esa sí queda sincronizada antes de volver.
    pub fn write(&mut self, ops: &[PersistOp]) -> io::Result<()> {
        let mut buf = Vec::new();
        if self.end == 0 && !ops.is_empty() {
            // La primera escritura de un almacén nuevo estrena la generación 1.
            let (sealer, wrapped) = self.new_key()?;
            self.generation = 1;
            self.sealer = sealer;
            encode(&Record::Generation(1, wrapped), &mut buf, 0, 1, None);
            encode(&Record::Seal, &mut buf, 0, 1, self.sealer.as_mut());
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
                let (base, generation) = (self.end, self.generation);
                let record = Record::Op(op.clone());
                encode(&record, &mut buf, base, generation, self.sealer.as_mut());
            }
        }
        if !buf.is_empty() {
            self.disks[self.active].write_at(self.end, &buf)?;
            self.end += buf.len() as u64;
        }
        Ok(())
    }

    /// La clave de una generación nueva y su envoltura; nada si no se cifra.
    fn new_key(&mut self) -> io::Result<(Option<Sealer>, Vec<u8>)> {
        let Some((master, entropy)) = &mut self.keys else {
            return Ok((None, Vec::new()));
        };
        let (sealer, wrapped) = Sealer::create(master.as_ref(), entropy.fork())
            .map_err(|e| io::Error::other(format!("log de Raft: no hay clave nueva: {e}")))?;
        Ok((Some(sealer), wrapped))
    }

    /// Escribe la generación siguiente, entera y con su clave, en el otro fichero y la
    /// hace vigente.
    fn switch(&mut self) -> io::Result<()> {
        let mut buf = Vec::new();
        let generation = self.generation + 1;
        let (mut sealer, wrapped) = self.new_key()?;
        encode(
            &Record::Generation(generation, wrapped),
            &mut buf,
            0,
            generation,
            None,
        );
        let state = &self.state;
        let mut put = |record: Record, buf: &mut Vec<u8>| {
            encode(&record, buf, 0, generation, sealer.as_mut());
        };
        let hard = PersistOp::HardState {
            term: state.term,
            vote: state.vote,
        };
        put(Record::Op(hard), &mut buf);
        let snapshot = state.snapshot.clone().expect("recién aplicada");
        let base = snapshot.index;
        put(Record::Op(PersistOp::Snapshot(snapshot)), &mut buf);
        for (i, entry) in state.entries.iter().enumerate() {
            let index = base + 1 + i as Index;
            let entry = entry.clone();
            put(Record::Op(PersistOp::Append { index, entry }), &mut buf);
        }
        put(Record::Seal, &mut buf);
        let other = 1 - self.active;
        self.disks[other].set_len(0)?;
        self.disks[other].write_at(0, &buf)?;
        self.disks[other].sync()?;
        // Desde aquí manda la nueva; la anterior se vacía sin prisa.
        self.disks[self.active].set_len(0)?;
        self.active = other;
        self.generation = generation;
        self.sealer = sealer;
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

    /// `true` si lo que se escribe va cifrado.
    pub fn encrypted(&self) -> bool {
        self.keys.is_some()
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

/// CRC de un registro de la generación `generation`; el primero del fichero, que es el
/// que la nombra, no la lleva.
fn checksum(generation: Option<u64>, payload: &[u8]) -> u32 {
    match generation {
        None => crc32c(payload),
        Some(g) => crc32c_parts(&[&g.to_le_bytes(), payload]),
    }
}

fn next_record(bytes: &[u8], pos: usize, generation: Option<u64>) -> Option<(&[u8], usize)> {
    let header = bytes.get(pos..pos.checked_add(HEADER)?)?;
    let len = u32::from_le_bytes(header[0..4].try_into().ok()?) as usize;
    let crc = u32::from_le_bytes(header[4..8].try_into().ok()?);
    let start = pos + HEADER;
    let end = start.checked_add(len)?;
    let payload = bytes.get(start..end)?;
    (checksum(generation, payload) == crc).then_some((payload, end))
}

/// Lo que puede llevar un registro.
enum Record {
    /// Número de la generación y su clave envuelta (vacía sin cifrar).
    Generation(u64, Vec<u8>),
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

/// Añade un registro a `buf`, que se escribirá en el offset `base` de un fichero de la
/// generación `generation`. Con `sealer`, cifrado.
fn encode(
    record: &Record,
    out: &mut Vec<u8>,
    base: u64,
    generation: u64,
    sealer: Option<&mut Sealer>,
) {
    let mut payload = Vec::new();
    let buf = &mut payload;
    match record {
        Record::Generation(n, wrapped) => {
            buf.push(TAG_GENERATION);
            put_u64(buf, *n);
            if !wrapped.is_empty() {
                put_bytes(buf, wrapped);
            }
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
    if let Some(sealer) = sealer {
        let at = base + out.len() as u64;
        let (nonce, tag) = sealer.seal(LABEL, &aad(generation, at), &mut payload);
        let mut sealed = Vec::with_capacity(NONCE_LEN + payload.len() + TAG_LEN);
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&payload);
        sealed.extend_from_slice(&tag);
        payload = sealed;
    }
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    let first = matches!(record, Record::Generation(..));
    let crc = checksum((!first).then_some(generation), &payload);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&payload);
}

/// Lee un registro; `None` si no tiene sentido (se trata como el final de lo válido).
fn decode(payload: &[u8]) -> Option<Record> {
    let mut r = Reader(payload);
    let record = match r.u8()? {
        TAG_GENERATION => {
            let generation = r.u64()?;
            let wrapped = match r.0.is_empty() {
                true => Vec::new(),
                false => r.bytes()?.to_vec(),
            };
            Record::Generation(generation, wrapped)
        }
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
        junk.extend_from_slice(&checksum(Some(1), &[99]).to_le_bytes());
        junk.push(99);
        // Y otro válido detrás, que ya no se lee.
        encode(&Record::Op(append(2, 1, b"b")), &mut junk, 0, 1, None);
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
            out.extend_from_slice(&checksum(Some(1), payload).to_le_bytes());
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
            encode(&Record::Op(append(2, 1, b"b")), &mut bytes, 0, 1, None);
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

    fn bytes_of(disk: &SimDisk) -> Vec<u8> {
        let mut bytes = vec![0; disk.len() as usize];
        disk.read_at(0, &mut bytes).unwrap();
        bytes
    }

    /// Dónde empieza cada registro de un fichero y dónde acaba su contenido.
    fn records(bytes: &[u8]) -> Vec<(usize, usize)> {
        let (mut all, mut pos) = (Vec::new(), 0);
        while pos + HEADER <= bytes.len() {
            let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            all.push((pos, pos + HEADER + len));
            pos += HEADER + len;
        }
        assert_eq!(pos, bytes.len());
        all
    }

    /// Una caída a media compactación puede dejar la cabecera de la generación nueva y,
    /// detrás, los registros de la que había antes en ese fichero, con su sello. Eso no
    /// es la generación nueva.
    #[test]
    fn old_records_under_a_new_header_are_not_a_generation() {
        // El fichero A tiene la generación 1, entera y sellada.
        let mut store = fresh();
        store.write(&[append(1, 1, b"vieja")]).unwrap();
        store.sync().unwrap();
        let [mut a, b] = store.into_disks();
        // Encima, solo la cabecera de una generación posterior: mismo tamaño.
        let mut header = Vec::new();
        encode(&Record::Generation(3, Vec::new()), &mut header, 0, 3, None);
        assert_eq!(header.len(), records(&bytes_of(&a))[0].1);
        a.write_at(0, &header).unwrap();
        a.sync().unwrap();
        let (store, rec) = LogStore::open(a, b).unwrap();
        assert_eq!(rec, Recovered::default());
        assert_eq!(store.generation(), 0);
    }

    fn master(id: u8) -> Arc<dyn MasterKey> {
        Arc::new(kabi_storage::LocalMasterKey::new("m", [id; 32]))
    }

    fn on(key: u8, seed: u64) -> Encryption {
        Encryption::On {
            master: master(key),
            entropy: Entropy::seeded(Rng::new(seed)),
        }
    }

    const SECRET: &[u8] = b"esto-no-se-debe-ver-en-el-disco";

    /// Un almacén cifrado con una compactación: generación 2 en el fichero B.
    fn sealed_store() -> LogStore<SimDisk> {
        let (mut store, rec) =
            LogStore::open_with(SimDisk::new(), SimDisk::new(), on(1, 1)).unwrap();
        assert_eq!(rec, Recovered::default());
        assert!(store.encrypted() && !fresh().encrypted());
        let hard = PersistOp::HardState {
            term: 2,
            vote: Some(3),
        };
        store
            .write(&[hard, append(1, 1, SECRET), append(2, 1, SECRET)])
            .unwrap();
        store.sync().unwrap();
        store
    }

    #[test]
    fn an_encrypted_log_round_trips_and_shows_nothing() {
        let shows = |disk: &SimDisk| bytes_of(disk).windows(SECRET.len()).any(|w| w == SECRET);
        // En claro sí se ve: la comprobación mira donde debe.
        let mut plain = fresh();
        plain.write(&[append(1, 1, SECRET)]).unwrap();
        let [a, _] = plain.into_disks();
        assert!(shows(&a));

        let mut store = sealed_store();
        let [a, b] = store.into_disks();
        assert!(!shows(&a) && !shows(&b));
        let (reopened, rec) = LogStore::open_with(a, b, on(1, 2)).unwrap();
        assert_eq!((rec.term, rec.vote), (2, Some(3)));
        assert_eq!(rec.entries, vec![entry(1, SECRET), entry(1, SECRET)]);
        store = reopened;

        // Al compactar, la instantánea y lo que queda tampoco se ven, y la generación
        // nueva tiene otra clave.
        let key_of = |disk: &SimDisk| {
            let bytes = bytes_of(disk);
            let (start, end) = records(&bytes)[0];
            bytes[start + HEADER..end].to_vec()
        };
        let first = key_of(&store.disks[0]);
        store
            .write(&[
                PersistOp::Snapshot(snapshot(1, 1, SECRET)),
                append(3, 2, SECRET),
            ])
            .unwrap();
        store.sync().unwrap();
        assert_eq!(store.generation(), 2);
        let second = key_of(&store.disks[1]);
        assert_ne!(first[9..], second[9..]);
        let [a, b] = store.into_disks();
        assert!(!shows(&a) && !shows(&b));
        assert_eq!(a.len(), 0);
        let (_, rec) = LogStore::open_with(a, b, on(1, 3)).unwrap();
        assert_eq!(rec.snapshot, Some(snapshot(1, 1, SECRET)));
        assert_eq!(rec.entries, vec![entry(1, SECRET), entry(2, SECRET)]);
        assert_eq!((rec.term, rec.vote), (2, Some(3)));
    }

    fn refused(a: SimDisk, b: SimDisk, encryption: Encryption) -> String {
        let err = LogStore::open_with(a, b, encryption).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        err.to_string()
    }

    #[test]
    fn the_wrong_key_or_none_does_not_open_it() {
        let [a, b] = sealed_store().into_disks();
        let why = refused(a.clone(), b.clone(), on(2, 9));
        assert!(why.contains("su clave no se abre"), "{why}");
        let why = refused(a.clone(), b.clone(), Encryption::Off);
        assert!(why.contains("está cifrado"), "{why}");
        // Y uno en claro no se acepta cuando debería estar cifrado.
        let mut plain = fresh();
        plain.write(&[append(1, 1, b"a")]).unwrap();
        plain.sync().unwrap();
        let [pa, pb] = plain.into_disks();
        let why = refused(pa, pb, on(1, 9));
        assert!(why.contains("no está cifrado"), "{why}");
        assert!(LogStore::open_with(a, b, on(1, 9)).is_ok());
    }

    /// Cambia un registro en disco y recalcula su CRC, como haría quien lo manipula.
    fn rewrite(disk: &mut SimDisk, at: usize, payload: &[u8], generation: u64) {
        let mut out = Vec::new();
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&checksum(Some(generation), payload).to_le_bytes());
        out.extend_from_slice(payload);
        disk.write_at(at as u64, &out).unwrap();
        disk.sync().unwrap();
    }

    #[test]
    fn a_tampered_record_is_not_opened() {
        let [a, b] = sealed_store().into_disks();
        let bytes = bytes_of(&a);
        let all = records(&bytes);
        // Cabecera, sello, término y voto, y las dos entradas.
        assert_eq!(all.len(), 5);
        let payload = |n: usize| bytes[all[n].0 + HEADER..all[n].1].to_vec();

        // Un bit cambiado en cada parte del registro: bytes aleatorios, contenido y
        // etiqueta.
        let len = payload(3).len();
        for at in [0, NONCE_LEN, len - 1] {
            let mut changed = payload(3);
            changed[at] ^= 1;
            let mut a = a.clone();
            rewrite(&mut a, all[3].0, &changed, 1);
            let why = refused(a, b.clone(), on(1, 9));
            assert!(why.contains("manipulado"), "{why}");
        }
        // Las dos entradas, que ocupan lo mismo, cambiadas de sitio.
        assert_eq!(payload(3).len(), payload(4).len());
        let mut swapped = a.clone();
        rewrite(&mut swapped, all[3].0, &payload(4), 1);
        rewrite(&mut swapped, all[4].0, &payload(3), 1);
        assert!(refused(swapped, b.clone(), on(1, 9)).contains("manipulado"));
        // Un registro más corto de lo que puede ser uno cifrado.
        let mut short = a.clone();
        rewrite(&mut short, all[4].0, &[0; NONCE_LEN + TAG_LEN - 1], 1);
        assert!(refused(short, b.clone(), on(1, 9)).contains("manipulado"));
        // O más corto que sus bytes aleatorios: tampoco, y sin pánico.
        let mut tiny = a.clone();
        rewrite(&mut tiny, all[4].0, &[0; 5], 1);
        assert!(refused(tiny, b.clone(), on(1, 9)).contains("manipulado"));
        // El registro vacío más corto posible sí es un registro, pero no uno cifrado
        // con esta clave.
        let mut empty = a.clone();
        rewrite(&mut empty, all[4].0, &[0; NONCE_LEN + TAG_LEN], 1);
        assert!(refused(empty, b.clone(), on(1, 9)).contains("manipulado"));

        // Sin recalcular el CRC es una escritura rota: el log acaba ahí, como tras una
        // caída.
        let mut torn = a.clone();
        let mut last = payload(4);
        last[NONCE_LEN] ^= 1;
        torn.write_at((all[4].0 + HEADER) as u64, &last).unwrap();
        torn.sync().unwrap();
        let (_, rec) = LogStore::open_with(torn, b, on(1, 9)).unwrap();
        assert_eq!(rec.entries, vec![entry(1, SECRET)]);
    }

    /// Un registro de otra generación, aunque sea de la misma clave maestra, no vale
    /// en esta.
    #[test]
    fn a_record_is_bound_to_its_generation_and_place() {
        let mut sealer = Sealer::create(master(1).as_ref(), Entropy::seeded(Rng::new(5)))
            .unwrap()
            .0;
        let mut at_zero = Vec::new();
        encode(&Record::Seal, &mut at_zero, 0, 1, Some(&mut sealer));
        let payload = &at_zero[HEADER..];
        assert!(unseal(&sealer, 1, 0, payload).is_some());
        assert!(unseal(&sealer, 2, 0, payload).is_none());
        assert!(unseal(&sealer, 1, 1, payload).is_none());
        // El offset es el del fichero: la base más lo que ya hay en el lote.
        let mut later = vec![0; 7];
        encode(&Record::Seal, &mut later, 100, 1, Some(&mut sealer));
        let payload = &later[7 + HEADER..];
        assert!(unseal(&sealer, 1, 107, payload).is_some());
        assert!(unseal(&sealer, 1, 100, payload).is_none());
        assert_eq!(aad(1, 2), [1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
    }

    /// Una caída nunca se confunde con una manipulación: el log cifrado se vuelve a
    /// abrir, con una generación entera, y ningún nonce se repite.
    #[test]
    fn a_crash_of_an_encrypted_log_is_not_tampering() {
        for seed in 0..500 {
            let mut rng = Rng::new(seed);
            let audit = kabi_storage::crypt::NonceAudit::default();
            let enc = |rng: &mut Rng| Encryption::On {
                master: master(1),
                entropy: Entropy::audited(rng.fork(), audit.clone()),
            };
            let (mut store, _) =
                LogStore::open_with(SimDisk::new(), SimDisk::new(), enc(&mut rng)).unwrap();
            let mut next = 1;
            for round in 0..4 {
                let count = rng.range(1, 4);
                let ops: Vec<PersistOp> = (0..count).map(|i| append(next + i, 1, b"x")).collect();
                store.write(&ops).unwrap();
                next += count;
                if rng.chance(0.7) {
                    store.sync().unwrap();
                }
                if round > 0 && rng.chance(0.5) {
                    let base = store.state.base();
                    let upto = rng.range(base + 1, next);
                    let _ = store.write(&[PersistOp::Snapshot(snapshot(upto, 1, b"s"))]);
                }
                let [mut a, mut b] = store.into_disks();
                if rng.chance(0.5) {
                    a.crash_reordered(&mut rng, 64);
                    b.crash_reordered(&mut rng, 64);
                } else {
                    a.crash(&mut rng);
                    b.crash(&mut rng);
                }
                let (reopened, rec) = LogStore::open_with(a, b, enc(&mut rng))
                    .unwrap_or_else(|e| panic!("semilla {seed}: {e}"));
                store = reopened;
                next = rec.base() + rec.entries.len() as Index + 1;
            }
        }
    }
}
