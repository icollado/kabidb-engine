//! Replicación Raft.
//!
//! Un grupo Raft (elección de líder, replicación del log y commit), escrito como máquina
//! de estados sin E/S. El anfitrión le pasa ticks, mensajes y propuestas, y recoge un
//! [`Ready`] con lo que hay que hacer, en este orden:
//!
//! 1. escribir [`Ready::persist`] en el [`LogStore`] y sincronizarlo;
//! 2. solo después, enviar [`Ready::messages`];
//! 3. si hay [`Ready::install`], sustituir el estado de la máquina de estados por el de
//!    esa instantánea;
//! 4. aplicar [`Ready::committed`] a la máquina de estados.
//!
//! Ese orden es lo que garantiza que nada confirmado se pierda en una caída. Si el
//! `sync` falla, el anfitrión debe detener el nodo y recuperarlo desde disco.
//!
//! Además del Raft del artículo, lleva lo que hace falta para ponerlo detrás de un
//! servidor (ver "Diseño del hito 21"):
//!
//! - **Pre-Vote, CheckQuorum y líder pegajoso** (tesis de Ongaro, §9.6): un nodo aislado
//!   no sube su término, un líder sin mayoría dimite y quien oye a su líder no atiende
//!   peticiones de voto.
//! - **Instantáneas** (§7): [`Raft::compact`] olvida el log hasta lo ya aplicado, y a un
//!   seguidor que necesita lo olvidado se le envía la instantánea.
//! - **Cambios de miembros de uno en uno** (tesis, §4), con réplicas que no votan: la
//!   configuración va en el log y vale desde que se escribe.
//!
//! - **Lecturas linealizables sin escribir** (ReadIndex, §6.4) con [`Raft::read`], y
//!   **ceder el liderazgo** con [`Raft::transfer`] (ver "Diseño del hito 22").
//!
//! Los mensajes viajan entre nodos con el formato de [`codec`].
//!
//! Pendiente: multi-Raft.

pub mod codec;
mod log_store;

pub use log_store::{LogStore, Recovered};

use kabi_env::{NodeId, Rng};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Término de Raft.
pub type Term = u64;
/// Posición en el log, empezando en 1.
pub type Index = u64;

/// Miembros de un grupo: los que votan y los que solo reciben el log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Membership {
    /// Nodos con voto: una mayoría de ellos confirma una entrada y elige al líder.
    pub voters: BTreeSet<NodeId>,
    /// Réplicas que aún no votan (*learners*): reciben el log sin contar para la mayoría.
    pub learners: BTreeSet<NodeId>,
}

impl Membership {
    /// Grupo con esos nodos, todos con voto.
    pub fn of(voters: &[NodeId]) -> Self {
        Self {
            voters: voters.iter().copied().collect(),
            learners: BTreeSet::new(),
        }
    }

    /// `true` si el nodo es del grupo, vote o no.
    pub fn contains(&self, id: NodeId) -> bool {
        self.voters.contains(&id) || self.learners.contains(&id)
    }

    /// Votos que hacen mayoría.
    pub fn quorum(&self) -> usize {
        self.voters.len() / 2 + 1
    }

    /// `true` si los nodos de `acks` que votan son mayoría.
    fn has_quorum(&self, acks: &BTreeSet<NodeId>) -> bool {
        self.voters.intersection(acks).count() >= self.quorum()
    }

    /// Forma serializada: la que lleva una entrada de configuración.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 8 * (self.voters.len() + self.learners.len()));
        for set in [&self.voters, &self.learners] {
            out.extend_from_slice(&(set.len() as u32).to_le_bytes());
            for id in set {
                out.extend_from_slice(&id.to_le_bytes());
            }
        }
        out
    }

    /// Lee la forma serializada; `None` si no lo es.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut at = 0;
        let mut sets = [BTreeSet::new(), BTreeSet::new()];
        for set in &mut sets {
            let n = u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize;
            at += 4;
            for _ in 0..n {
                let id = u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?);
                at += 8;
                // El 0 no es un nodo, y cada uno va una sola vez.
                if id == 0 || !set.insert(id) {
                    return None;
                }
            }
        }
        let [voters, learners] = sets;
        if at != bytes.len() || !voters.is_disjoint(&learners) {
            return None;
        }
        Some(Self { voters, learners })
    }
}

/// Qué lleva una entrada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// Contenido del anfitrión, opaco. El líder añade una vacía al ser elegido.
    Normal,
    /// Los miembros del grupo desde esta entrada ([`Membership::encode`]).
    Config,
}

/// Entrada del log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Término en el que el líder creó la entrada.
    pub term: Term,
    /// Qué lleva.
    pub kind: EntryKind,
    /// Contenido.
    pub data: Vec<u8>,
}

/// Estado del grupo hasta una entrada: sustituye al log hasta ahí.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Última entrada que incluye.
    pub index: Index,
    /// Término de esa entrada.
    pub term: Term,
    /// Miembros del grupo en ese punto.
    pub members: Membership,
    /// Estado de la máquina de estados, opaco para Raft.
    pub data: Vec<u8>,
}

/// Mensajes entre nodos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// «¿Me votarías en el término `term`?»: no cambia el término de nadie.
    PreVote {
        term: Term,
        last_index: Index,
        last_term: Term,
    },
    /// Respuesta a `PreVote`: con `granted`, `term` es el que se preguntó; si no, el de
    /// quien responde.
    PreVoteResp { term: Term, granted: bool },
    /// Petición de voto de un candidato. Con `force`, el líder le ha cedido el puesto
    /// y se atiende aunque se siga oyendo a ese líder.
    Vote {
        term: Term,
        last_index: Index,
        last_term: Term,
        force: bool,
    },
    /// Respuesta a una petición de voto.
    VoteResp { term: Term, granted: bool },
    /// Entradas (o latido, si va vacío) del líder. `seq` numera las rondas del líder
    /// y vuelve en la respuesta: así sabe que se le oyó después de cierto momento.
    Append {
        term: Term,
        seq: u64,
        prev_index: Index,
        prev_term: Term,
        entries: Vec<Entry>,
        commit: Index,
    },
    /// Respuesta a `Append` y a `Snapshot`. Si `success`, `index` es la última entrada
    /// que coincide con el líder; si no, una pista de dónde reintentar.
    AppendResp {
        term: Term,
        seq: u64,
        success: bool,
        index: Index,
    },
    /// Instantánea del líder para un seguidor al que ya no puede enviar entradas.
    Snapshot {
        term: Term,
        seq: u64,
        snapshot: Snapshot,
    },
    /// El líder cede el puesto: quien lo recibe convoca elecciones ya, sin preguntar.
    TimeoutNow { term: Term },
}

impl Message {
    /// Término del remitente (en `PreVote`, el que pregunta).
    pub fn term(&self) -> Term {
        match self {
            Self::PreVote { term, .. }
            | Self::PreVoteResp { term, .. }
            | Self::Vote { term, .. }
            | Self::VoteResp { term, .. }
            | Self::Append { term, .. }
            | Self::AppendResp { term, .. }
            | Self::Snapshot { term, .. }
            | Self::TimeoutNow { term } => *term,
        }
    }
}

/// Cambio que hay que hacer duradero antes de enviar mensajes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistOp {
    /// Término actual y voto emitido en él.
    HardState { term: Term, vote: Option<NodeId> },
    /// Borra las entradas desde `from` (inclusive) en adelante.
    Truncate { from: Index },
    /// Añade una entrada al final del log.
    Append { index: Index, entry: Entry },
    /// La instantánea sustituye al log hasta su índice; las entradas posteriores siguen.
    Snapshot(Snapshot),
}

/// Trabajo pendiente para el anfitrión, en el orden en que debe hacerse.
#[derive(Debug, Default)]
pub struct Ready {
    /// Cambios que hay que escribir y sincronizar primero.
    pub persist: Vec<PersistOp>,
    /// Mensajes que se envían después de sincronizar.
    pub messages: Vec<(NodeId, Message)>,
    /// Instantánea recibida del líder: el estado de la máquina de estados pasa a ser el
    /// suyo, antes de aplicar `committed`.
    pub install: Option<Snapshot>,
    /// Entradas confirmadas, en orden, listas para aplicar.
    pub committed: Vec<(Index, Entry)>,
    /// Lecturas que ya tienen respuesta.
    pub reads: Vec<ReadState>,
}

/// Respuesta a [`Raft::read`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadState {
    /// Lo que el anfitrión dio al pedirla.
    pub ctx: u64,
    /// La lectura es linealizable en cuanto el anfitrión ha aplicado hasta esta
    /// entrada. `None`: el nodo dejó de ser líder antes de saberlo; hay que repetirla.
    pub index: Option<Index>,
}

impl Ready {
    /// `true` si no hay nada que hacer.
    pub fn is_empty(&self) -> bool {
        self.persist.is_empty()
            && self.messages.is_empty()
            && self.install.is_none()
            && self.committed.is_empty()
            && self.reads.is_empty()
    }
}

/// Papel del nodo en el grupo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    /// Pregunta si ganaría una elección, sin haber subido su término.
    PreCandidate,
    Candidate,
    Leader,
}

/// Parámetros de tiempo, en ticks del anfitrión.
#[derive(Debug, Clone)]
pub struct Config {
    /// Mínimo de ticks sin noticias del líder antes de convocar elecciones. Es también
    /// el plazo en que un líder tiene que oír a una mayoría, y durante el que quien oye
    /// a su líder no atiende peticiones de voto.
    pub election_min: u64,
    /// Máximo; el valor real se sortea en cada reinicio del temporizador.
    pub election_max: u64,
    /// Ticks entre latidos del líder.
    pub heartbeat: u64,
    /// Máximo de entradas por mensaje `Append`.
    pub max_batch: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            election_min: 10,
            election_max: 20,
            heartbeat: 3,
            max_batch: 64,
        }
    }
}

/// La propuesta se ha hecho a un nodo que no es el líder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotLeader {
    /// Líder conocido, si lo hay.
    pub leader: Option<NodeId>,
}

/// Cambio de los miembros del grupo, de uno en uno.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfChange {
    /// Un nodo nuevo entra sin voto.
    AddLearner(NodeId),
    /// Una réplica sin voto pasa a votar.
    Promote(NodeId),
    /// Un miembro, vote o no, deja el grupo.
    Remove(NodeId),
}

/// Por qué no se admite una lectura.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    /// Este nodo no es el líder.
    NotLeader(NotLeader),
    /// El líder aún no ha confirmado nada en su término, así que no sabe hasta dónde
    /// está confirmado: hay que esperar.
    NotReady,
}

/// Por qué no se cede el liderazgo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferError {
    /// Este nodo no es el líder.
    NotLeader(NotLeader),
    /// Ya se está cediendo.
    Busy,
    /// El destino es este nodo o no vota.
    Invalid,
}

/// Una lectura que espera a que una mayoría confirme al líder.
#[derive(Debug)]
struct PendingRead {
    seq: u64,
    ctx: u64,
    index: Index,
}

/// Por qué no se admite un cambio de miembros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfError {
    /// Este nodo no es el líder.
    NotLeader(NotLeader),
    /// Hay otro cambio sin confirmar, o el líder aún no ha confirmado nada en su
    /// término: hay que esperar.
    Busy,
    /// El cambio no tiene sentido con los miembros de ahora: añadir a quien ya está,
    /// dar el voto a quien no es una réplica sin voto, o quitar al último que vota.
    Invalid,
}

/// El log en memoria: lo que hay después de la última instantánea.
#[derive(Debug)]
struct Log {
    /// Última entrada que la instantánea incluye (0 si no hay), y su término.
    base: Index,
    base_term: Term,
    /// `entries[i]` es la entrada `base + 1 + i`.
    entries: Vec<Entry>,
}

impl Log {
    fn last_index(&self) -> Index {
        self.base + self.entries.len() as Index
    }

    fn last_term(&self) -> Term {
        self.entries.last().map_or(self.base_term, |e| e.term)
    }

    fn get(&self, index: Index) -> Option<&Entry> {
        let at = index.checked_sub(self.base + 1)?;
        self.entries.get(usize::try_from(at).ok()?)
    }

    /// Término de la entrada `index`; el de la base lo sabe por la instantánea.
    fn term_at(&self, index: Index) -> Option<Term> {
        if index == self.base {
            return Some(self.base_term);
        }
        self.get(index).map(|e| e.term)
    }

    /// Entradas desde `from`, como mucho `max`.
    fn slice(&self, from: Index, max: usize) -> &[Entry] {
        let start = (from - self.base - 1) as usize;
        let end = (start + max).min(self.entries.len());
        &self.entries[start..end]
    }

    /// Borra las entradas desde `from`.
    fn truncate(&mut self, from: Index) {
        self.entries.truncate((from - self.base - 1) as usize);
    }
}

/// Un miembro de un grupo Raft.
#[derive(Debug)]
pub struct Raft {
    id: NodeId,
    config: Config,
    /// Miembros con los que nace el grupo, mientras el log no diga otra cosa.
    boot: Membership,
    // Estado persistente.
    term: Term,
    vote: Option<NodeId>,
    log: Log,
    /// La última instantánea, para enviarla a quien la necesite.
    snapshot: Option<Snapshot>,
    // Estado volátil.
    /// Miembros vigentes y la entrada que los fijó (0: los del nacimiento o los de la
    /// instantánea).
    members: Membership,
    members_index: Index,
    commit: Index,
    applied: Index,
    role: Role,
    leader: Option<NodeId>,
    votes: BTreeSet<NodeId>,
    next: BTreeMap<NodeId, Index>,
    matched: BTreeMap<NodeId, Index>,
    /// Miembros que han respondido al líder desde la última comprobación de mayoría, y
    /// ticks desde ella.
    active: BTreeSet<NodeId>,
    since_check: u64,
    /// Ronda del líder, la última que cada miembro ha respondido y las lecturas que
    /// esperan a que una mayoría responda a la suya.
    seq: u64,
    acked: BTreeMap<NodeId, u64>,
    reads: VecDeque<PendingRead>,
    /// A quién se cede el liderazgo y desde hace cuántos ticks.
    transferee: Option<NodeId>,
    transfer_elapsed: u64,
    elapsed: u64,
    timeout: u64,
    rng: Rng,
    ready: Ready,
}

impl Raft {
    /// Crea el nodo `id` a partir de su estado en disco. `boot` son los miembros con los
    /// que nace el grupo; un nodo que se añadirá después nace sin ninguno
    /// ([`Membership::default`]) y se entera de los suyos por el log.
    pub fn new(
        id: NodeId,
        boot: Membership,
        config: Config,
        recovered: Recovered,
        rng: Rng,
    ) -> Self {
        assert!(id != 0, "el NodeId 0 está reservado");
        let (base, base_term) = recovered
            .snapshot
            .as_ref()
            .map_or((0, 0), |s| (s.index, s.term));
        let mut raft = Self {
            id,
            config,
            boot,
            term: recovered.term,
            vote: recovered.vote,
            log: Log {
                base,
                base_term,
                entries: recovered.entries,
            },
            snapshot: recovered.snapshot,
            members: Membership::default(),
            members_index: 0,
            commit: base,
            applied: base,
            role: Role::Follower,
            leader: None,
            votes: BTreeSet::new(),
            next: BTreeMap::new(),
            matched: BTreeMap::new(),
            active: BTreeSet::new(),
            since_check: 0,
            seq: 0,
            acked: BTreeMap::new(),
            reads: VecDeque::new(),
            transferee: None,
            transfer_elapsed: 0,
            elapsed: 0,
            timeout: 0,
            rng,
            ready: Ready::default(),
        };
        raft.refresh_members();
        raft.reset_timer();
        raft
    }

    /// Identificador de este nodo.
    pub fn id(&self) -> NodeId {
        self.id
    }

    /// Papel actual.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Término actual.
    pub fn term(&self) -> Term {
        self.term
    }

    /// Líder conocido en el término actual.
    pub fn leader(&self) -> Option<NodeId> {
        self.leader
    }

    /// Miembros vigentes del grupo.
    pub fn members(&self) -> &Membership {
        &self.members
    }

    /// Última entrada que este nodo sabe confirmada.
    pub fn commit_index(&self) -> Index {
        self.commit
    }

    /// Última entrada entregada al anfitrión para aplicar.
    pub fn applied_index(&self) -> Index {
        self.applied
    }

    /// Última entrada del log.
    pub fn last_index(&self) -> Index {
        self.log.last_index()
    }

    /// Última entrada que la instantánea incluye: el log empieza después.
    pub fn snapshot_index(&self) -> Index {
        self.log.base
    }

    /// Entrada `index` del log, si sigue en él.
    pub fn entry(&self, index: Index) -> Option<&Entry> {
        self.log.get(index)
    }

    /// Avanza el reloj lógico un tick.
    pub fn tick(&mut self) {
        self.elapsed += 1;
        if self.role == Role::Leader {
            self.since_check += 1;
            if self.since_check >= self.config.election_min {
                // CheckQuorum: sin noticias de una mayoría, ya no es el líder de nadie.
                let mut acks = std::mem::take(&mut self.active);
                acks.insert(self.id);
                self.since_check = 0;
                if !self.members.has_quorum(&acks) {
                    self.become_follower(self.term, None);
                    return;
                }
            }
            if self.transferee.is_some() {
                // Una cesión que no cuaja en un plazo de elección se abandona.
                self.transfer_elapsed += 1;
                if self.transfer_elapsed >= self.config.election_min {
                    self.transferee = None;
                }
            }
            if self.elapsed >= self.config.heartbeat {
                self.elapsed = 0;
                self.broadcast_append();
            }
        } else if self.elapsed >= self.timeout {
            if self.members.voters.contains(&self.id) {
                self.pre_campaign();
            } else {
                // Quien no vota no convoca elecciones.
                self.reset_timer();
            }
        }
    }

    /// Propone una entrada nueva. Solo el líder acepta propuestas.
    pub fn propose(&mut self, data: Vec<u8>) -> Result<Index, NotLeader> {
        if self.role != Role::Leader {
            return Err(NotLeader {
                leader: self.leader,
            });
        }
        if self.transferee.is_some() {
            // Mientras cede el puesto no admite nada: el destino no acabaría de
            // ponerse al día.
            return Err(NotLeader { leader: None });
        }
        let index = self.append_local(EntryKind::Normal, data);
        self.broadcast_append();
        self.maybe_commit();
        Ok(index)
    }

    /// Propone un cambio de miembros. Vale desde que se escribe en el log, y hasta que
    /// se confirma no se admite otro.
    pub fn propose_conf(&mut self, change: ConfChange) -> Result<Index, ConfError> {
        if self.role != Role::Leader {
            return Err(ConfError::NotLeader(NotLeader {
                leader: self.leader,
            }));
        }
        // Un cambio cada vez, y solo con una entrada del término propio ya confirmada:
        // sin eso, dos líderes seguidos podrían partir de configuraciones distintas.
        if self.members_index > self.commit
            || self.log.term_at(self.commit) != Some(self.term)
            || self.transferee.is_some()
        {
            return Err(ConfError::Busy);
        }
        let mut next = self.members.clone();
        let valid = match change {
            ConfChange::AddLearner(id) => id != 0 && !next.contains(id) && next.learners.insert(id),
            ConfChange::Promote(id) => next.learners.remove(&id) && next.voters.insert(id),
            ConfChange::Remove(id) => {
                next.learners.remove(&id) || (next.voters.len() > 1 && next.voters.remove(&id))
            }
        };
        if !valid {
            return Err(ConfError::Invalid);
        }
        let index = self.append_local(EntryKind::Config, next.encode());
        self.broadcast_append();
        self.maybe_commit();
        Ok(index)
    }

    /// Pide una lectura linealizable (ReadIndex, Raft §6.4): no escribe nada en el log.
    /// La respuesta llega en [`Ready::reads`] con el `ctx` dado, cuando una mayoría ha
    /// confirmado que este nodo seguía siendo el líder después de pedirla.
    pub fn read(&mut self, ctx: u64) -> Result<(), ReadError> {
        if self.role != Role::Leader {
            return Err(ReadError::NotLeader(NotLeader {
                leader: self.leader,
            }));
        }
        // Hasta confirmar algo de su término, un líder nuevo puede no saber todo lo
        // que confirmó el anterior.
        if self.log.term_at(self.commit) != Some(self.term) {
            return Err(ReadError::NotReady);
        }
        self.seq += 1;
        self.reads.push_back(PendingRead {
            seq: self.seq,
            ctx,
            index: self.commit,
        });
        self.broadcast_append();
        self.advance_reads();
        Ok(())
    }

    /// Cede el liderazgo a `to`, que tiene que votar. Mientras dura no se admiten
    /// propuestas; si en un plazo de elección no ha cuajado, se abandona.
    pub fn transfer(&mut self, to: NodeId) -> Result<(), TransferError> {
        if self.role != Role::Leader {
            return Err(TransferError::NotLeader(NotLeader {
                leader: self.leader,
            }));
        }
        if self.transferee.is_some() {
            return Err(TransferError::Busy);
        }
        if to == self.id || !self.members.voters.contains(&to) {
            return Err(TransferError::Invalid);
        }
        self.transferee = Some(to);
        self.transfer_elapsed = 0;
        if !self.hand_over(to) {
            self.send_append(to);
        }
        Ok(())
    }

    /// Sustituye el log hasta `index` por la instantánea `data` del estado del
    /// anfitrión en ese punto. `false` si `index` no está aplicado o ya se olvidó.
    pub fn compact(&mut self, index: Index, data: Vec<u8>) -> bool {
        if index > self.applied || index <= self.log.base {
            return false;
        }
        let term = self.log.term_at(index).expect("aplicada y en el log");
        let snapshot = Snapshot {
            index,
            term,
            members: self.members_at(index),
            data,
        };
        let keep = self.log.entries.split_off((index - self.log.base) as usize);
        self.log = Log {
            base: index,
            base_term: term,
            entries: keep,
        };
        self.ready
            .persist
            .push(PersistOp::Snapshot(snapshot.clone()));
        self.snapshot = Some(snapshot);
        true
    }

    /// Procesa un mensaje de `from`.
    pub fn step(&mut self, from: NodeId, msg: Message) {
        match &msg {
            // Preguntar no cambia el término de nadie.
            Message::PreVote { .. } => {}
            Message::PreVoteResp { term, granted } => {
                if !granted && *term > self.term {
                    self.become_follower(*term, None);
                }
            }
            // Líder pegajoso: quien oye a su líder no atiende a un candidato, ni
            // siquiera de un término mayor.
            Message::Vote { force: false, .. } if self.in_lease() => return,
            _ => {
                if msg.term() > self.term {
                    self.become_follower(msg.term(), None);
                }
            }
        }
        match msg {
            Message::PreVote {
                term,
                last_index,
                last_term,
            } => {
                let granted =
                    term > self.term && !self.in_lease() && self.up_to_date(last_index, last_term);
                let term = if granted { term } else { self.term };
                self.send(from, Message::PreVoteResp { term, granted });
            }
            Message::PreVoteResp { term, granted } => {
                if self.role == Role::PreCandidate && granted && term == self.term + 1 {
                    self.votes.insert(from);
                    if self.members.has_quorum(&self.votes) {
                        self.campaign(false);
                    }
                }
            }
            Message::Vote {
                term,
                last_index,
                last_term,
                ..
            } => self.on_vote(from, term, last_index, last_term),
            Message::VoteResp { term, granted } => {
                if self.role == Role::Candidate && term == self.term && granted {
                    self.votes.insert(from);
                    if self.members.has_quorum(&self.votes) {
                        self.become_leader();
                    }
                }
            }
            Message::Append {
                term,
                seq,
                prev_index,
                prev_term,
                entries,
                commit,
            } => self.on_append(from, (term, seq), prev_index, prev_term, entries, commit),
            Message::AppendResp {
                term,
                seq,
                success,
                index,
            } => self.on_append_resp(from, (term, seq), success, index),
            Message::Snapshot {
                term,
                seq,
                snapshot,
            } => self.on_snapshot(from, (term, seq), snapshot),
            Message::TimeoutNow { term } => {
                // Solo el líder de este término lo envía. Se salta la pregunta previa,
                // y su petición de voto, el plazo de quien aún oye al líder.
                let votes = self.members.voters.contains(&self.id);
                if term == self.term && self.role != Role::Leader && votes {
                    self.campaign(true);
                }
            }
        }
    }

    /// Recoge el trabajo pendiente.
    pub fn take_ready(&mut self) -> Ready {
        std::mem::take(&mut self.ready)
    }

    /// `true` si este nodo tiene un líder del que fiarse: lo es él, o lo ha oído hace
    /// menos de un plazo de elección.
    fn in_lease(&self) -> bool {
        match self.role {
            Role::Leader => true,
            _ => self.leader.is_some() && self.elapsed < self.config.election_min,
        }
    }

    /// `true` si un log que acaba en esa entrada está al menos tan al día como este.
    fn up_to_date(&self, last_index: Index, last_term: Term) -> bool {
        last_term > self.log.last_term()
            || (last_term == self.log.last_term() && last_index >= self.log.last_index())
    }

    /// Los demás miembros del grupo, voten o no.
    fn peers(&self) -> Vec<NodeId> {
        let all = self.members.voters.iter().chain(&self.members.learners);
        all.copied().filter(|&m| m != self.id).collect()
    }

    /// Miembros vigentes en la entrada `index` (que sigue en el log, o es su base).
    fn members_at(&self, index: Index) -> Membership {
        let upto = (index - self.log.base) as usize;
        let last = self.log.entries[..upto]
            .iter()
            .rev()
            .find(|e| e.kind == EntryKind::Config);
        match (last, &self.snapshot) {
            (Some(e), _) => Membership::decode(&e.data).expect("configuración válida"),
            (None, Some(s)) => s.members.clone(),
            (None, None) => self.boot.clone(),
        }
    }

    /// Recalcula los miembros vigentes: los de la última entrada de configuración del
    /// log, esté confirmada o no; si no hay, los de la instantánea o los del nacimiento.
    fn refresh_members(&mut self) {
        let last = self
            .log
            .entries
            .iter()
            .rposition(|e| e.kind == EntryKind::Config);
        self.members_index = last.map_or(0, |i| self.log.base + 1 + i as Index);
        self.members = self.members_at(self.log.last_index());
        self.sync_progress();
    }

    /// El líder sigue a los miembros de ahora: a los nuevos desde el final de su log.
    fn sync_progress(&mut self) {
        if self.role != Role::Leader {
            return;
        }
        let peers = self.peers();
        let next = self.log.last_index() + 1;
        self.next.retain(|id, _| peers.contains(id));
        self.matched.retain(|id, _| peers.contains(id));
        self.acked.retain(|id, _| peers.contains(id));
        for p in peers {
            self.next.entry(p).or_insert(next);
            self.matched.entry(p).or_insert(0);
        }
    }

    fn reset_timer(&mut self) {
        self.elapsed = 0;
        self.timeout = self
            .rng
            .range(self.config.election_min, self.config.election_max + 1);
    }

    fn persist_hard_state(&mut self) {
        self.ready.persist.push(PersistOp::HardState {
            term: self.term,
            vote: self.vote,
        });
    }

    fn send(&mut self, to: NodeId, msg: Message) {
        self.ready.messages.push((to, msg));
    }

    fn become_follower(&mut self, term: Term, leader: Option<NodeId>) {
        if term > self.term {
            self.term = term;
            self.vote = None;
            self.persist_hard_state();
        }
        self.role = Role::Follower;
        self.leader = leader;
        self.votes.clear();
        self.transferee = None;
        // Las lecturas sin respuesta ya no la tendrán de este nodo.
        for read in std::mem::take(&mut self.reads) {
            let ctx = read.ctx;
            self.ready.reads.push(ReadState { ctx, index: None });
        }
    }

    /// Pregunta si ganaría una elección, sin subir el término.
    fn pre_campaign(&mut self) {
        self.role = Role::PreCandidate;
        self.leader = None;
        self.votes.clear();
        self.votes.insert(self.id);
        self.reset_timer();
        if self.members.has_quorum(&self.votes) {
            self.campaign(false);
            return;
        }
        let msg = Message::PreVote {
            term: self.term + 1,
            last_index: self.log.last_index(),
            last_term: self.log.last_term(),
        };
        for to in self.voting_peers() {
            self.send(to, msg.clone());
        }
    }

    fn voting_peers(&self) -> Vec<NodeId> {
        let voters = self.members.voters.iter().copied();
        voters.filter(|&v| v != self.id).collect()
    }

    fn campaign(&mut self, force: bool) {
        self.term += 1;
        self.role = Role::Candidate;
        self.vote = Some(self.id);
        self.leader = None;
        self.votes.clear();
        self.votes.insert(self.id);
        self.persist_hard_state();
        self.reset_timer();
        if self.members.has_quorum(&self.votes) {
            self.become_leader();
            return;
        }
        let msg = Message::Vote {
            term: self.term,
            last_index: self.log.last_index(),
            last_term: self.log.last_term(),
            force,
        };
        for to in self.voting_peers() {
            self.send(to, msg.clone());
        }
    }

    fn become_leader(&mut self) {
        self.role = Role::Leader;
        self.leader = Some(self.id);
        self.elapsed = 0;
        self.since_check = 0;
        self.active.clear();
        self.next.clear();
        self.matched.clear();
        self.acked.clear();
        self.sync_progress();
        // Una entrada del término nuevo permite confirmar las de términos anteriores.
        self.append_local(EntryKind::Normal, Vec::new());
        self.broadcast_append();
        self.maybe_commit();
    }

    fn append_local(&mut self, kind: EntryKind, data: Vec<u8>) -> Index {
        let entry = Entry {
            term: self.term,
            kind,
            data,
        };
        self.log.entries.push(entry.clone());
        let index = self.log.last_index();
        self.ready.persist.push(PersistOp::Append { index, entry });
        if kind == EntryKind::Config {
            self.refresh_members();
        }
        index
    }

    fn broadcast_append(&mut self) {
        for to in self.peers() {
            self.send_append(to);
        }
    }

    fn send_append(&mut self, to: NodeId) {
        let next = self.next[&to];
        if next <= self.log.base {
            // Lo que le falta ya no está en el log: va la instantánea.
            let snapshot = self
                .snapshot
                .clone()
                .expect("un log con base tiene instantánea");
            let (term, seq) = (self.term, self.seq);
            let msg = Message::Snapshot {
                term,
                seq,
                snapshot,
            };
            self.send(to, msg);
            return;
        }
        let prev_index = next - 1;
        let msg = Message::Append {
            term: self.term,
            seq: self.seq,
            prev_index,
            prev_term: self.log.term_at(prev_index).expect("desde la base"),
            entries: self.log.slice(next, self.config.max_batch).to_vec(),
            commit: self.commit,
        };
        self.send(to, msg);
    }

    fn on_vote(&mut self, from: NodeId, term: Term, last_index: Index, last_term: Term) {
        let granted = term == self.term
            && self.vote.is_none_or(|v| v == from)
            && self.up_to_date(last_index, last_term);
        if granted {
            self.vote = Some(from);
            self.persist_hard_state();
            self.reset_timer();
        }
        self.send(
            from,
            Message::VoteResp {
                term: self.term,
                granted,
            },
        );
    }

    /// Lo que hace un nodo al oír a un líder de su término: seguirlo.
    fn follow(&mut self, from: NodeId, term: Term) {
        assert!(
            self.role != Role::Leader,
            "dos líderes en el término {term}: {} y {from}",
            self.id
        );
        self.role = Role::Follower;
        self.leader = Some(from);
        self.reset_timer();
    }

    fn reject(&mut self, to: NodeId, seq: u64, index: Index) {
        let term = self.term;
        self.send(
            to,
            Message::AppendResp {
                term,
                seq,
                success: false,
                index,
            },
        );
    }

    /// Si `to` ya tiene todo el log, le dice que convoque elecciones.
    fn hand_over(&mut self, to: NodeId) -> bool {
        let ready = self.matched.get(&to) == Some(&self.log.last_index());
        if ready {
            let term = self.term;
            self.send(to, Message::TimeoutNow { term });
        }
        ready
    }

    /// Responde las lecturas cuya ronda ya ha oído una mayoría, en orden.
    fn advance_reads(&mut self) {
        while let Some(read) = self.reads.front() {
            let mut acks: BTreeSet<NodeId> = self
                .acked
                .iter()
                .filter(|&(_, &seq)| seq >= read.seq)
                .map(|(&id, _)| id)
                .collect();
            acks.insert(self.id);
            if !self.members.has_quorum(&acks) {
                break;
            }
            let state = ReadState {
                ctx: read.ctx,
                index: Some(read.index),
            };
            self.ready.reads.push(state);
            self.reads.pop_front();
        }
    }

    fn on_append(
        &mut self,
        from: NodeId,
        (term, seq): (Term, u64),
        mut prev_index: Index,
        mut prev_term: Term,
        mut entries: Vec<Entry>,
        commit: Index,
    ) {
        if term < self.term {
            self.reject(from, seq, self.log.last_index());
            return;
        }
        self.follow(from, term);

        // Lo anterior a la instantánea ya está confirmado y es igual en todos.
        let last_new = prev_index + entries.len() as Index;
        if prev_index < self.log.base {
            let skip = (self.log.base - prev_index) as usize;
            if entries.len() >= skip {
                entries.drain(..skip);
                prev_index = self.log.base;
                prev_term = self.log.base_term;
            } else {
                entries.clear();
                prev_index = last_new;
                prev_term = 0;
            }
        }
        if prev_index >= self.log.base && self.log.term_at(prev_index) != Some(prev_term) {
            let hint = self.log.last_index().min(prev_index.saturating_sub(1));
            self.reject(from, seq, hint);
            return;
        }

        let mut config = false;
        for (k, entry) in entries.into_iter().enumerate() {
            let index = prev_index + 1 + k as Index;
            match self.log.term_at(index) {
                Some(t) if t == entry.term => continue,
                Some(_) => {
                    assert!(
                        index > self.commit,
                        "nodo {}: se intenta borrar la entrada confirmada {index}",
                        self.id
                    );
                    self.log.truncate(index);
                    self.ready.persist.push(PersistOp::Truncate { from: index });
                    // Entre lo borrado podía haber un cambio de miembros.
                    config = true;
                }
                None => {}
            }
            config |= entry.kind == EntryKind::Config;
            self.log.entries.push(entry.clone());
            self.ready.persist.push(PersistOp::Append { index, entry });
        }
        if config {
            self.refresh_members();
        }

        let commit = commit.min(last_new);
        if commit > self.commit {
            self.commit = commit;
            self.apply();
        }
        self.send(
            from,
            Message::AppendResp {
                term,
                seq,
                success: true,
                index: last_new,
            },
        );
    }

    fn on_snapshot(&mut self, from: NodeId, (term, seq): (Term, u64), snapshot: Snapshot) {
        if term < self.term {
            self.reject(from, seq, self.log.last_index());
            return;
        }
        self.follow(from, term);
        let index = snapshot.index;
        if index > self.commit && self.log.term_at(index) == Some(snapshot.term) {
            // El log ya tiene la última entrada de la instantánea, así que tiene todo lo
            // que ella incluye: no hace falta, y basta con darlo por confirmado. Lo que
            // hay detrás enlaza con ella y se conserva: puede estar confirmado, y
            // tirarlo lo dejaría en menos nodos de los que lo confirmaron (Raft §7).
            self.commit = index;
            self.apply();
        } else if index > self.commit {
            // El log diverge de lo confirmado o no llega: la instantánea lo sustituye.
            self.log = Log {
                base: index,
                base_term: snapshot.term,
                entries: Vec::new(),
            };
            self.commit = index;
            self.applied = index;
            self.ready
                .persist
                .push(PersistOp::Snapshot(snapshot.clone()));
            self.ready
                .persist
                .push(PersistOp::Truncate { from: index + 1 });
            // Lo que quedara por aplicar va dentro de la instantánea.
            self.ready.committed.clear();
            self.ready.install = Some(snapshot.clone());
            self.snapshot = Some(snapshot);
            self.refresh_members();
        }
        let index = index.max(self.commit);
        self.send(
            from,
            Message::AppendResp {
                term,
                seq,
                success: true,
                index,
            },
        );
    }

    fn on_append_resp(
        &mut self,
        from: NodeId,
        (term, seq): (Term, u64),
        success: bool,
        index: Index,
    ) {
        if self.role != Role::Leader || term != self.term {
            return;
        }
        let (Some(&matched), Some(&next)) = (self.matched.get(&from), self.next.get(&from)) else {
            return;
        };
        self.active.insert(from);
        if self.acked.get(&from).is_none_or(|a| *a < seq) {
            self.acked.insert(from, seq);
        }
        self.advance_reads();
        if success {
            if index > matched {
                self.matched.insert(from, index);
            }
            if index + 1 > next {
                self.next.insert(from, index + 1);
            }
            self.maybe_commit();
            if self.role == Role::Leader && self.transferee == Some(from) {
                self.hand_over(from);
            }
            if self.role == Role::Leader
                && self
                    .next
                    .get(&from)
                    .is_some_and(|n| *n <= self.log.last_index())
            {
                self.send_append(from);
            }
        } else {
            let retry = (index + 1).min(next.saturating_sub(1)).max(matched + 1);
            self.next.insert(from, retry);
            self.send_append(from);
        }
    }

    fn maybe_commit(&mut self) {
        if self.role != Role::Leader {
            return;
        }
        let mut n = self.log.last_index();
        // Solo se confirman por recuento entradas del término actual (Raft §5.4.2).
        while n > self.commit && self.log.term_at(n) == Some(self.term) {
            let mut acks: BTreeSet<NodeId> = self
                .matched
                .iter()
                .filter(|&(_, &m)| m >= n)
                .map(|(&id, _)| id)
                .collect();
            acks.insert(self.id);
            if self.members.has_quorum(&acks) {
                self.commit = n;
                break;
            }
            n -= 1;
        }
        self.apply();
        // Un líder que se ha retirado a sí mismo dimite cuando el cambio se confirma;
        // antes avisa a los demás de hasta dónde está confirmado.
        if self.members_index <= self.commit && !self.members.contains(self.id) {
            self.broadcast_append();
            self.become_follower(self.term, None);
        }
    }

    fn apply(&mut self) {
        while self.applied < self.commit {
            self.applied += 1;
            let entry = self.log.get(self.applied).expect("confirmada").clone();
            self.ready.committed.push((self.applied, entry));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: NodeId, members: &[NodeId]) -> Raft {
        Raft::new(
            id,
            Membership::of(members),
            Config::default(),
            Recovered::default(),
            Rng::new(id),
        )
    }

    /// Un grupo con entrega inmediata y sin fallos, salvo los nodos que se aíslan.
    #[derive(Default)]
    struct Net {
        nodes: BTreeMap<NodeId, Raft>,
        /// Nodos aislados: ni reciben ni se les oye.
        cut: BTreeSet<NodeId>,
        applied: BTreeMap<NodeId, Vec<Index>>,
        installs: BTreeMap<NodeId, Vec<Index>>,
        reads: BTreeMap<NodeId, Vec<ReadState>>,
    }

    impl Net {
        fn new(members: &[NodeId]) -> Net {
            let mut net = Net::default();
            for &id in members {
                net.nodes.insert(id, node(id, members));
            }
            net
        }

        /// Un nodo que nace fuera del grupo.
        fn spare(&mut self, id: NodeId) {
            self.nodes.insert(id, node(id, &[]));
        }

        fn deliver(&mut self) {
            loop {
                let mut inbox = Vec::new();
                for (&from, n) in &mut self.nodes {
                    let ready = n.take_ready();
                    if let Some(s) = &ready.install {
                        self.installs.entry(from).or_default().push(s.index);
                    }
                    let applied = self.applied.entry(from).or_default();
                    applied.extend(ready.committed.iter().map(|(i, _)| *i));
                    self.reads.entry(from).or_default().extend(ready.reads);
                    for (to, m) in ready.messages {
                        if !self.cut.contains(&from) && !self.cut.contains(&to) {
                            inbox.push((from, to, m));
                        }
                    }
                }
                if inbox.is_empty() {
                    return;
                }
                for (from, to, msg) in inbox {
                    if let Some(n) = self.nodes.get_mut(&to) {
                        n.step(from, msg);
                    }
                }
            }
        }

        fn ticks(&mut self, n: u64) {
            for _ in 0..n {
                for node in self.nodes.values_mut() {
                    node.tick();
                }
                self.deliver();
            }
        }

        /// El líder entre los nodos que no están aislados.
        fn leader(&self) -> NodeId {
            let leaders: Vec<NodeId> = self
                .nodes
                .values()
                .filter(|n| n.role() == Role::Leader && !self.cut.contains(&n.id()))
                .map(Raft::id)
                .collect();
            assert_eq!(leaders.len(), 1, "líderes: {leaders:?}");
            leaders[0]
        }

        fn at(&mut self, id: NodeId) -> &mut Raft {
            self.nodes.get_mut(&id).expect("nodo")
        }

        fn propose(&mut self, data: &[u8]) -> Index {
            let leader = self.leader();
            let index = self.at(leader).propose(data.to_vec()).expect("es el líder");
            self.deliver();
            index
        }

        fn conf(&mut self, change: ConfChange) -> Index {
            let leader = self.leader();
            let index = self.at(leader).propose_conf(change).expect("se admite");
            self.deliver();
            index
        }
    }

    #[test]
    fn single_node_elects_itself_and_commits() {
        let mut raft = node(1, &[1]);
        for _ in 0..20 {
            raft.tick();
        }
        assert_eq!(raft.role(), Role::Leader);
        let index = raft.propose(b"x".to_vec()).unwrap();
        assert_eq!(raft.commit_index(), index);
        let ready = raft.take_ready();
        assert_eq!(ready.committed.last().unwrap().1.data, b"x");
    }

    #[test]
    fn follower_rejects_proposals() {
        let mut raft = node(1, &[1, 2, 3]);
        assert_eq!(raft.propose(b"x".to_vec()), Err(NotLeader { leader: None }));
        assert_eq!(
            raft.propose_conf(ConfChange::AddLearner(9)),
            Err(ConfError::NotLeader(NotLeader { leader: None }))
        );
    }

    #[test]
    fn three_nodes_elect_a_leader_and_replicate() {
        let mut net = Net::new(&[1, 2, 3]);
        net.ticks(50);
        let leader = net.leader();
        let index = net.propose(b"v");
        net.ticks(5);
        for n in net.nodes.values() {
            assert_eq!(n.commit_index(), index);
            assert_eq!(n.entry(index).unwrap().data, b"v");
            assert_eq!(n.leader(), Some(leader));
        }
    }

    /// Un nodo aislado pregunta y no le contestan: su término no sube, y al volver no
    /// tumba al líder.
    #[test]
    fn an_isolated_node_does_not_raise_its_term() {
        let mut net = Net::new(&[1, 2, 3]);
        net.ticks(50);
        let leader = net.leader();
        let term = net.at(leader).term();
        let lonely = if leader == 1 { 2 } else { 1 };
        net.cut.insert(lonely);
        net.ticks(300);
        assert_eq!(net.at(lonely).term(), term);
        assert_ne!(net.at(lonely).role(), Role::Leader);
        net.cut.clear();
        net.ticks(50);
        assert_eq!(net.leader(), leader);
        assert_eq!(net.at(leader).term(), term);
        assert_eq!(net.at(lonely).leader(), Some(leader));
    }

    /// Un líder que no oye a una mayoría dimite; los demás eligen a otro, y él lo sigue
    /// al volver.
    #[test]
    fn a_leader_without_a_quorum_steps_down() {
        let mut net = Net::new(&[1, 2, 3]);
        net.ticks(50);
        let old = net.leader();
        net.cut.insert(old);
        net.ticks(Config::default().election_min - 1);
        assert_eq!(net.at(old).role(), Role::Leader);
        net.ticks(Config::default().election_min + 1);
        assert_ne!(net.at(old).role(), Role::Leader);
        assert_eq!(net.at(old).leader(), None);
        assert!(net.at(old).propose(b"x".to_vec()).is_err());
        net.ticks(100);
        let new = net.leader();
        assert_ne!(new, old);
        net.cut.clear();
        net.ticks(20);
        assert_eq!(net.at(old).leader(), Some(new));
    }

    /// Quien oye a su líder no atiende a un candidato, ni de un término mayor; quien
    /// lleva un plazo sin oírlo, sí.
    #[test]
    fn a_node_that_hears_its_leader_ignores_candidates() {
        let mut net = Net::new(&[1, 2, 3]);
        net.ticks(50);
        let leader = net.leader();
        let follower = if leader == 1 { 2 } else { 1 };
        let other = 6 - leader - follower;
        let term = net.at(leader).term();
        let vote = |term| Message::Vote {
            force: false,
            term,
            last_index: 100,
            last_term: term,
        };
        let pre = |term| Message::PreVote {
            term,
            last_index: 100,
            last_term: term,
        };
        for id in [leader, follower] {
            let n = net.at(id);
            n.step(other, vote(term + 5));
            assert_eq!(n.term(), term);
            assert!(n.take_ready().is_empty());
            // A la pregunta contesta que no, sin cambiar nada.
            n.step(other, pre(term + 5));
            assert_eq!(n.term(), term);
            let ready = n.take_ready();
            assert!(ready.persist.is_empty());
            let no = Message::PreVoteResp {
                term,
                granted: false,
            };
            assert_eq!(ready.messages, vec![(other, no)]);
        }
        // Sin latidos durante un plazo de elección, el seguidor ya atiende.
        let n = net.at(follower);
        for _ in 0..Config::default().election_min {
            n.elapsed += 1;
        }
        n.step(other, pre(term + 1));
        let yes = Message::PreVoteResp {
            term: term + 1,
            granted: true,
        };
        assert_eq!(n.take_ready().messages, vec![(other, yes)]);
        assert_eq!(n.term(), term);
        // Con el log atrasado, ni así.
        n.step(
            other,
            Message::PreVote {
                term: term + 1,
                last_index: 0,
                last_term: 0,
            },
        );
        let no = Message::PreVoteResp {
            term,
            granted: false,
        };
        assert_eq!(n.take_ready().messages, vec![(other, no)]);
        // Una pregunta para un término que no es mayor tampoco se concede.
        n.step(other, pre(term));
        let no = Message::PreVoteResp {
            term,
            granted: false,
        };
        assert_eq!(n.take_ready().messages, vec![(other, no)]);
        n.step(other, vote(term + 5));
        assert_eq!(n.term(), term + 5);
    }

    /// Una respuesta negativa con un término mayor pone al día a quien preguntaba.
    #[test]
    fn a_refused_pre_vote_with_a_higher_term_updates_the_node() {
        let mut raft = node(1, &[1, 2, 3]);
        for _ in 0..30 {
            raft.tick();
        }
        assert_eq!(raft.role(), Role::PreCandidate);
        assert_eq!(raft.term(), 0);
        raft.step(
            2,
            Message::PreVoteResp {
                term: 7,
                granted: false,
            },
        );
        assert_eq!((raft.role(), raft.term()), (Role::Follower, 7));
        // Una concesión para otro término no cuenta.
        for _ in 0..30 {
            raft.tick();
        }
        assert_eq!(raft.role(), Role::PreCandidate);
        let granted = |term| Message::PreVoteResp {
            term,
            granted: true,
        };
        raft.step(2, granted(7));
        assert_eq!(raft.role(), Role::PreCandidate);
        raft.step(2, granted(8));
        assert_eq!((raft.role(), raft.term()), (Role::Candidate, 8));
    }

    #[test]
    fn membership_changes_go_one_at_a_time() {
        let mut net = Net::new(&[1, 2, 3]);
        net.spare(4);
        net.spare(5);
        net.ticks(50);
        let leader = net.leader();
        // Lo que no tiene sentido con los miembros de ahora.
        for bad in [
            ConfChange::AddLearner(1),
            ConfChange::AddLearner(0),
            ConfChange::Promote(1),
            ConfChange::Promote(4),
            ConfChange::Remove(4),
        ] {
            assert_eq!(
                net.at(leader).propose_conf(bad),
                Err(ConfError::Invalid),
                "{bad:?}"
            );
        }
        // Mientras un cambio no se confirma, no se admite otro.
        net.cut.insert(leader);
        let first = net
            .at(leader)
            .propose_conf(ConfChange::AddLearner(4))
            .unwrap();
        assert!(net.at(leader).members().learners.contains(&4));
        assert_eq!(
            net.at(leader).propose_conf(ConfChange::AddLearner(5)),
            Err(ConfError::Busy)
        );
        net.cut.clear();
        net.ticks(10);
        assert_eq!(net.at(leader).commit_index(), first);
        // La réplica nueva recibe el log sin votar ni contar para la mayoría.
        let learner = net.at(4);
        assert_eq!(learner.commit_index(), first);
        assert_eq!(learner.members().voters, [1, 2, 3].into());
        assert_eq!(learner.members().learners, [4].into());
        assert_eq!(net.at(leader).members().quorum(), 2);
        // Con el voto, la mayoría pasa a ser de tres.
        net.conf(ConfChange::Promote(4));
        net.ticks(5);
        for n in net.nodes.values().filter(|n| n.id() != 5) {
            assert_eq!(n.members().voters, [1, 2, 3, 4].into(), "nodo {}", n.id());
            assert!(n.members().learners.is_empty());
        }
        assert_eq!(net.at(leader).members().quorum(), 3);
        // Con un cambio ya confirmado en el log, el que cuenta es el último.
        net.cut.insert(leader);
        net.at(leader)
            .propose_conf(ConfChange::AddLearner(5))
            .unwrap();
        assert_eq!(
            net.at(leader).propose_conf(ConfChange::Remove(4)),
            Err(ConfError::Busy)
        );
        net.cut.clear();
        net.ticks(10);
        net.conf(ConfChange::Remove(5));
        net.ticks(5);
        assert!(!net.at(leader).members().contains(5));
        // Un nodo retirado se queda con lo último que supo y nadie le sigue enviando.
        assert!(net.at(5).members().contains(5));
    }

    /// Un cambio de miembros que no se confirma y se pierde al truncar no deja rastro.
    #[test]
    fn a_lost_membership_change_is_undone() {
        let mut net = Net::new(&[1, 2, 3]);
        net.spare(4);
        net.ticks(50);
        let old = net.leader();
        net.cut.insert(old);
        net.at(old).propose_conf(ConfChange::AddLearner(4)).unwrap();
        assert!(net.at(old).members().contains(4));
        net.ticks(100);
        let new = net.leader();
        net.propose(b"sin el cuarto");
        net.cut.clear();
        net.ticks(20);
        assert_eq!(net.at(old).leader(), Some(new));
        assert!(!net.at(old).members().contains(4));
        let theirs = net.at(new).members().clone();
        assert_eq!(*net.at(old).members(), theirs);
    }

    /// Quien no vota no convoca elecciones: sin los que votan, no hay líder.
    #[test]
    fn a_learner_never_campaigns() {
        let mut net = Net::new(&[1, 2, 3]);
        net.spare(4);
        net.ticks(50);
        net.conf(ConfChange::AddLearner(4));
        net.ticks(5);
        let term = net.at(4).term();
        net.cut.extend([1, 2, 3]);
        net.ticks(300);
        assert_eq!(net.at(4).role(), Role::Follower);
        assert_eq!(net.at(4).term(), term);
        assert!(net.at(4).take_ready().is_empty());
    }

    /// El líder que se retira a sí mismo sigue hasta confirmarlo y entonces dimite; los
    /// demás eligen entre ellos.
    #[test]
    fn a_leader_that_removes_itself_steps_down() {
        let mut net = Net::new(&[1, 2, 3, 4]);
        net.ticks(50);
        let old = net.leader();
        let index = net.conf(ConfChange::Remove(old));
        assert_ne!(net.at(old).role(), Role::Leader);
        assert_eq!(net.at(old).commit_index(), index);
        net.ticks(100);
        let new = net.leader();
        assert_ne!(new, old);
        assert!(!net.at(new).members().contains(old));
        assert_eq!(net.at(new).members().voters.len(), 3);
        // Ya no vota, así que tampoco convoca elecciones.
        let term = net.at(old).term();
        net.ticks(100);
        assert_eq!(net.at(old).term(), term);
        // No se puede dejar al grupo sin nadie que vote.
        let mut alone = node(1, &[1]);
        for _ in 0..20 {
            alone.tick();
        }
        assert_eq!(
            alone.propose_conf(ConfChange::Remove(1)),
            Err(ConfError::Invalid)
        );
    }

    /// A un seguidor tan atrasado que lo que le falta ya no está en el log le llega la
    /// instantánea; al que sí lo tiene, entradas.
    #[test]
    fn a_follower_too_far_behind_gets_the_snapshot() {
        let mut net = Net::new(&[1, 2, 3]);
        net.ticks(50);
        let leader = net.leader();
        let behind = if leader == 1 { 2 } else { 1 };
        net.cut.insert(behind);
        let mut last = 0;
        for i in 0..10u8 {
            last = net.propose(&[i]);
        }
        // Solo se compacta lo aplicado, y una vez.
        assert!(!net.at(leader).compact(last + 1, b"futuro".to_vec()));
        assert!(net.at(leader).compact(last - 2, b"estado".to_vec()));
        assert!(!net.at(leader).compact(last - 2, b"otra vez".to_vec()));
        assert_eq!(net.at(leader).snapshot_index(), last - 2);
        assert!(net.at(leader).entry(last - 2).is_none());
        assert_eq!(net.at(leader).entry(last - 1).unwrap().data, [8]);
        assert_eq!(net.at(leader).last_index(), last);
        let ready = net.at(leader).take_ready();
        let [PersistOp::Snapshot(s)] = ready.persist.as_slice() else {
            panic!("{:?}", ready.persist)
        };
        assert_eq!((s.index, s.data.as_slice()), (last - 2, &b"estado"[..]));
        assert_eq!(s.members, Membership::of(&[1, 2, 3]));
        net.cut.clear();
        net.ticks(20);
        assert_eq!(net.installs.get(&behind), Some(&vec![last - 2]));
        let n = net.at(behind);
        assert_eq!((n.commit_index(), n.snapshot_index()), (last, last - 2));
        assert_eq!(n.entry(last).unwrap().data, [9]);
        // Tras la instantánea solo aplica lo que viene detrás.
        let applied = &net.applied[&behind];
        assert_eq!(applied[applied.len() - 2..], [last - 1, last]);
        assert!(!applied.contains(&(last - 2)));
        // El otro seguidor lo tenía todo: no instala nada.
        assert!(!net.installs.contains_key(&(6 - leader - behind)));
    }

    /// Un nodo que ya tiene en su log lo que la instantánea incluye no pierde nada: lo
    /// da por confirmado y conserva lo que hay detrás.
    #[test]
    fn a_snapshot_never_drops_entries_the_node_already_has() {
        let mut net = Net::new(&[1, 2, 3]);
        net.ticks(50);
        let leader = net.leader();
        let follower = if leader == 1 { 2 } else { 1 };
        let mut last = 0;
        for i in 0..6u8 {
            last = net.propose(&[i]);
        }
        net.ticks(5);
        let term = net.at(leader).term();
        // Como recién reiniciado: tiene las entradas, pero aún no sabe que están
        // confirmadas.
        let n = net.at(follower);
        n.commit = 0;
        n.applied = 0;
        let snapshot = Snapshot {
            index: last - 3,
            term,
            members: Membership::of(&[1, 2, 3]),
            data: b"estado".to_vec(),
        };
        n.step(
            leader,
            Message::Snapshot {
                seq: 0,
                term,
                snapshot,
            },
        );
        assert_eq!((n.commit_index(), n.last_index()), (last - 3, last));
        assert_eq!(n.snapshot_index(), 0);
        let ready = n.take_ready();
        assert!(ready.install.is_none() && ready.persist.is_empty());
        assert_eq!(ready.committed.len() as Index, last - 3);
        let ok = Message::AppendResp {
            seq: 0,
            term,
            success: true,
            index: last - 3,
        };
        assert_eq!(ready.messages, vec![(leader, ok)]);
        // Una instantánea vieja no cambia nada.
        let old = Snapshot {
            index: 1,
            term,
            members: Membership::of(&[1, 2, 3]),
            data: Vec::new(),
        };
        n.step(
            leader,
            Message::Snapshot {
                seq: 0,
                term,
                snapshot: old,
            },
        );
        assert_eq!(n.commit_index(), last - 3);
        assert!(n.take_ready().install.is_none());
    }

    /// Un líder recién elegido, que aún no ha confirmado nada en su término.
    fn fresh_leader() -> Raft {
        let mut raft = node(1, &[1, 2, 3]);
        for _ in 0..30 {
            raft.tick();
        }
        raft.step(
            2,
            Message::PreVoteResp {
                term: 1,
                granted: true,
            },
        );
        raft.step(
            2,
            Message::VoteResp {
                term: 1,
                granted: true,
            },
        );
        assert_eq!((raft.role(), raft.last_index()), (Role::Leader, 1));
        assert_eq!(raft.commit_index(), 0);
        raft.take_ready();
        raft
    }

    /// Hasta que el líder confirma una entrada de su término no admite cambios de
    /// miembros (la corrección de Ongaro de 2015), ni compacta lo que no ha aplicado.
    #[test]
    fn a_new_leader_waits_before_changing_members() {
        let mut raft = fresh_leader();
        assert_eq!(
            raft.propose_conf(ConfChange::AddLearner(4)),
            Err(ConfError::Busy)
        );
        // Lo que está en el log sin aplicar no se compacta.
        assert!(!raft.compact(1, b"sin aplicar".to_vec()));
        raft.step(
            2,
            Message::AppendResp {
                seq: 0,
                term: 1,
                success: true,
                index: 1,
            },
        );
        assert_eq!(raft.commit_index(), 1);
        assert_eq!(raft.propose_conf(ConfChange::AddLearner(4)), Ok(2));
        assert!(raft.compact(1, b"aplicada".to_vec()));
    }

    /// Un nodo sin líder atiende a un candidato en cuanto llega: no espera un plazo.
    #[test]
    fn a_node_without_a_leader_votes_at_once() {
        let mut raft = node(1, &[1, 2, 3]);
        raft.step(
            2,
            Message::Vote {
                force: false,
                term: 1,
                last_index: 0,
                last_term: 0,
            },
        );
        let yes = Message::VoteResp {
            term: 1,
            granted: true,
        };
        assert_eq!(raft.take_ready().messages, vec![(2, yes)]);
    }

    fn normal(term: Term, data: &[u8]) -> Entry {
        Entry {
            term,
            kind: EntryKind::Normal,
            data: data.to_vec(),
        }
    }

    /// Entradas que acaban justo donde acaba la instantánea del seguidor: ya las tiene.
    #[test]
    fn entries_up_to_the_snapshot_are_already_there() {
        let recovered = Recovered {
            term: 3,
            vote: None,
            snapshot: Some(Snapshot {
                index: 10,
                term: 2,
                members: Membership::of(&[1, 2, 3]),
                data: Vec::new(),
            }),
            entries: Vec::new(),
        };
        let boot = Membership::default();
        let mut raft = Raft::new(1, boot, Config::default(), recovered, Rng::new(1));
        let append = |prev_index, n: usize| Message::Append {
            seq: 0,
            term: 3,
            prev_index,
            prev_term: 1,
            entries: vec![normal(1, b"vieja"); n],
            commit: 10,
        };
        let ok = |index| Message::AppendResp {
            seq: 0,
            term: 3,
            success: true,
            index,
        };
        // Acaban en la 10, antes de ella, y después: de estas últimas, lo nuevo entra.
        raft.step(2, append(8, 2));
        assert_eq!(raft.take_ready().messages, vec![(2, ok(10))]);
        raft.step(2, append(5, 2));
        assert_eq!(raft.take_ready().messages, vec![(2, ok(7))]);
        raft.step(2, append(9, 3));
        let ready = raft.take_ready();
        assert_eq!(ready.messages, vec![(2, ok(12))]);
        assert_eq!(ready.persist.len(), 2);
        assert_eq!((raft.last_index(), raft.snapshot_index()), (12, 10));
    }

    /// Una instantánea que no enlaza con el log lo sustituye entero, también en disco,
    /// y lo que quedara por aplicar ya va dentro de ella.
    #[test]
    fn a_snapshot_that_does_not_link_replaces_the_log() {
        let mut raft = node(2, &[1, 2, 3]);
        let entries = vec![normal(1, b"a"); 6];
        raft.step(
            1,
            Message::Append {
                seq: 0,
                term: 1,
                prev_index: 0,
                prev_term: 0,
                entries,
                commit: 2,
            },
        );
        // Aún sin recoger: dos entradas confirmadas esperan a aplicarse.
        assert_eq!(raft.ready.committed.len(), 2);
        let snapshot = Snapshot {
            index: 4,
            term: 2,
            members: Membership::of(&[1, 2, 3]),
            data: b"estado".to_vec(),
        };
        raft.step(
            1,
            Message::Snapshot {
                seq: 0,
                term: 2,
                snapshot: snapshot.clone(),
            },
        );
        assert_eq!((raft.last_index(), raft.commit_index()), (4, 4));
        assert_eq!((raft.snapshot_index(), raft.applied_index()), (4, 4));
        let ready = raft.take_ready();
        assert!(ready.committed.is_empty());
        assert_eq!(ready.install, Some(snapshot.clone()));
        // En disco, tras lo que ya había: la instantánea y nada detrás.
        let (mut store, _) =
            LogStore::open(kabi_sim::SimDisk::new(), kabi_sim::SimDisk::new()).unwrap();
        store.write(&ready.persist).unwrap();
        store.sync().unwrap();
        let [a, b] = store.into_disks();
        let (_, recovered) = LogStore::open(a, b).unwrap();
        assert_eq!(recovered.snapshot, Some(snapshot));
        assert!(recovered.entries.is_empty());
        assert_eq!(recovered.term, 2);
    }

    #[test]
    fn a_node_restarts_from_its_snapshot() {
        let members = Membership {
            voters: [1, 2, 3].into(),
            learners: [4].into(),
        };
        let config = Entry {
            term: 3,
            kind: EntryKind::Config,
            data: Membership::of(&[1, 2, 3, 4]).encode(),
        };
        let recovered = Recovered {
            term: 3,
            vote: Some(2),
            snapshot: Some(Snapshot {
                index: 10,
                term: 2,
                members: members.clone(),
                data: b"estado".to_vec(),
            }),
            entries: vec![
                Entry {
                    term: 3,
                    kind: EntryKind::Normal,
                    data: b"a".to_vec(),
                },
                config,
            ],
        };
        let raft = Raft::new(
            1,
            Membership::default(),
            Config::default(),
            recovered,
            Rng::new(1),
        );
        assert_eq!((raft.snapshot_index(), raft.last_index()), (10, 12));
        assert_eq!((raft.commit_index(), raft.applied_index()), (10, 10));
        assert!(raft.entry(10).is_none());
        assert_eq!(raft.entry(11).unwrap().data, b"a");
        // Los miembros son los de la última entrada de configuración del log, no los de
        // la instantánea.
        assert_eq!(raft.members(), &Membership::of(&[1, 2, 3, 4]));
        assert_eq!(raft.members_at(11), members);
    }

    #[test]
    fn membership_round_trips_and_rejects_garbage() {
        let m = Membership {
            voters: [1, 5, 9].into(),
            learners: [2].into(),
        };
        let bytes = m.encode();
        assert_eq!(Membership::decode(&bytes), Some(m.clone()));
        assert_eq!(
            Membership::decode(&Membership::default().encode()),
            Some(Membership::default())
        );
        assert!(m.contains(2) && m.contains(9) && !m.contains(3));
        assert_eq!((m.quorum(), Membership::of(&[1, 2, 3, 4]).quorum()), (2, 3));
        // Cortado, con bytes de más, con el nodo 0, repetido o en los dos grupos.
        assert_eq!(Membership::decode(&bytes[..bytes.len() - 1]), None);
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(Membership::decode(&long), None);
        let raw = |voters: &[u64], learners: &[u64]| {
            let mut out = Vec::new();
            for set in [voters, learners] {
                out.extend_from_slice(&(set.len() as u32).to_le_bytes());
                set.iter()
                    .for_each(|id| out.extend_from_slice(&id.to_le_bytes()));
            }
            out
        };
        assert_eq!(Membership::decode(&raw(&[0], &[])), None);
        assert_eq!(Membership::decode(&raw(&[1, 1], &[])), None);
        assert_eq!(Membership::decode(&raw(&[1], &[1])), None);
        assert!(Membership::decode(&raw(&[1], &[2])).is_some());
    }

    fn answer(ctx: u64, index: Index) -> ReadState {
        let index = Some(index);
        ReadState { ctx, index }
    }

    #[test]
    fn a_single_node_reads_at_once() {
        let mut raft = node(1, &[1]);
        for _ in 0..30 {
            raft.tick();
        }
        let index = raft.propose(b"x".to_vec()).unwrap();
        raft.read(7).unwrap();
        assert_eq!(raft.take_ready().reads, vec![answer(7, index)]);
    }

    /// El líder responde cuando una mayoría le ha oído después de pedirla, con lo que
    /// tenía confirmado al pedirla. Un seguidor dice quién es el líder.
    #[test]
    fn a_read_waits_for_a_quorum() {
        let mut net = Net::new(&[1, 2, 3]);
        net.ticks(50);
        let leader = net.leader();
        let follower = if leader == 1 { 2 } else { 1 };
        let index = net.propose(b"v");
        let not_leader = ReadError::NotLeader(NotLeader {
            leader: Some(leader),
        });
        assert_eq!(net.at(follower).read(1), Err(not_leader));

        net.at(leader).read(1).unwrap();
        // Entre medias se propone algo: la lectura no lo espera.
        net.at(leader).propose(b"w".to_vec()).unwrap();
        net.at(leader).read(2).unwrap();
        let ready = net.at(leader).take_ready();
        assert!(ready.reads.is_empty());
        for (to, msg) in ready.messages {
            net.at(to).step(leader, msg);
        }
        net.deliver();
        let reads = &net.reads[&leader];
        assert_eq!(reads, &vec![answer(1, index), answer(2, index)]);
    }

    /// Solo cuenta quien responde a la ronda de la lectura o a una posterior, y hacen
    /// falta los de una mayoría.
    #[test]
    fn an_answer_to_an_older_round_does_not_confirm_a_read() {
        let mut net = Net::new(&[1, 2, 3, 4, 5]);
        net.ticks(50);
        let leader = net.leader();
        let index = net.propose(b"v");
        let term = net.at(leader).term();
        let peers: Vec<NodeId> = (1..=5).filter(|&id| id != leader).collect();
        let n = net.at(leader);
        n.read(1).unwrap();
        let seq = n.seq;
        n.take_ready();
        let resp = |seq, success| Message::AppendResp {
            term,
            seq,
            success,
            index,
        };
        n.step(peers[0], resp(seq - 1, true));
        n.step(peers[1], resp(seq - 1, true));
        assert!(n.take_ready().reads.is_empty());
        // Uno solo no es mayoría de cinco, aunque responda dos veces.
        n.step(peers[0], resp(seq, true));
        n.step(peers[0], resp(seq, true));
        assert!(n.take_ready().reads.is_empty());
        // Una respuesta vieja que llega tarde no borra la nueva.
        n.step(peers[0], resp(seq - 1, true));
        // Quien rechaza las entradas también ha oído al líder.
        n.step(peers[1], resp(seq + 1, false));
        assert_eq!(n.take_ready().reads, vec![answer(1, index)]);
        // De otro término, no vale.
        n.read(2).unwrap();
        let seq = n.seq;
        n.take_ready();
        for &p in &peers {
            n.step(
                p,
                Message::AppendResp {
                    term: term - 1,
                    seq,
                    success: true,
                    index,
                },
            );
        }
        assert!(n.take_ready().reads.is_empty());
    }

    /// Un líder aislado no responde lecturas; cuando dimite, dice que no lo sabrá.
    #[test]
    fn an_isolated_leader_does_not_answer_reads() {
        let mut net = Net::new(&[1, 2, 3]);
        net.ticks(50);
        let old = net.leader();
        net.propose(b"v");
        net.cut.insert(old);
        net.at(old).read(1).unwrap();
        net.at(old).read(2).unwrap();
        net.ticks(Config::default().election_min - 1);
        assert!(net.reads[&old].is_empty());
        net.ticks(2 * Config::default().election_min);
        assert_ne!(net.at(old).role(), Role::Leader);
        let lost = |ctx| ReadState { ctx, index: None };
        assert_eq!(net.reads[&old], vec![lost(1), lost(2)]);
        // Y no las repite.
        net.cut.clear();
        net.ticks(50);
        assert_eq!(net.reads[&old].len(), 2);
    }

    /// Hasta confirmar algo de su término, un líder no sabe hasta dónde está confirmado.
    #[test]
    fn a_new_leader_does_not_read_yet() {
        let mut raft = fresh_leader();
        assert_eq!(raft.read(1), Err(ReadError::NotReady));
        assert!(raft.take_ready().is_empty());
        raft.step(
            2,
            Message::AppendResp {
                seq: 0,
                term: 1,
                success: true,
                index: 1,
            },
        );
        assert_eq!(raft.read(1), Ok(()));
    }

    #[test]
    fn the_leader_hands_over_to_another_voter() {
        let mut net = Net::new(&[1, 2, 3]);
        net.ticks(50);
        let old = net.leader();
        let term = net.at(old).term();
        let to = if old == 1 { 2 } else { 1 };
        net.propose(b"v");
        net.at(old).transfer(to).unwrap();
        // Sin esperar a ningún plazo.
        net.deliver();
        assert_eq!(net.leader(), to);
        assert_eq!(net.at(to).term(), term + 1);
        assert_eq!(net.at(old).leader(), Some(to));
        assert_eq!(net.at(old).transferee, None);
        net.propose(b"w");
    }

    /// A quien va atrasado se le pone al día primero.
    #[test]
    fn a_handover_waits_until_the_target_has_the_whole_log() {
        let mut net = Net::new(&[1, 2, 3]);
        net.ticks(50);
        let old = net.leader();
        let to = if old == 1 { 2 } else { 1 };
        net.cut.insert(to);
        let index = net.propose(b"v");
        net.cut.clear();
        let n = net.at(old);
        n.transfer(to).unwrap();
        let ready = n.take_ready();
        assert_eq!(ready.messages.len(), 1);
        assert!(matches!(ready.messages[0], (id, Message::Append { .. }) if id == to));
        for (to, msg) in ready.messages {
            net.at(to).step(old, msg);
        }
        net.deliver();
        assert_eq!(net.leader(), to);
        assert_eq!(net.at(to).entry(index).unwrap().data, b"v");
    }

    #[test]
    fn a_handover_is_refused_or_abandoned() {
        let mut net = Net::new(&[1, 2, 3]);
        net.spare(4);
        net.ticks(50);
        let old = net.leader();
        let to = if old == 1 { 2 } else { 1 };
        net.conf(ConfChange::AddLearner(4));
        let not_leader = TransferError::NotLeader(NotLeader { leader: Some(old) });
        assert_eq!(net.at(to).transfer(old), Err(not_leader));
        assert_eq!(net.at(old).transfer(old), Err(TransferError::Invalid));
        assert_eq!(net.at(old).transfer(4), Err(TransferError::Invalid));
        assert_eq!(net.at(old).transfer(9), Err(TransferError::Invalid));
        assert!(net.at(old).take_ready().is_empty());

        // El destino no contesta: mientras se le espera no se admite nada más.
        net.cut.insert(to);
        let other = 6 - old - to;
        assert_eq!(net.at(old).transfer(to), Ok(()));
        assert_eq!(net.at(old).transfer(other), Err(TransferError::Busy));
        assert_eq!(
            net.at(old).propose(b"x".to_vec()),
            Err(NotLeader { leader: None })
        );
        assert_eq!(
            net.at(old).propose_conf(ConfChange::Promote(4)),
            Err(ConfError::Busy)
        );
        assert!(net.at(old).read(1).is_ok());
        net.ticks(Config::default().election_min - 1);
        assert!(net.at(old).propose(b"x".to_vec()).is_err());
        net.ticks(1);
        assert_eq!(net.leader(), old);
        assert!(net.at(old).propose(b"x".to_vec()).is_ok());
        // Y se puede volver a intentar, con el plazo entero.
        assert_eq!(net.at(old).transfer(to), Ok(()));
        net.ticks(Config::default().election_min - 1);
        assert_eq!(net.at(old).transfer(to), Err(TransferError::Busy));
    }

    /// La petición de voto de quien recibe el puesto se atiende aunque se oiga al líder.
    #[test]
    fn a_forced_vote_skips_the_lease() {
        let mut net = Net::new(&[1, 2, 3]);
        net.ticks(50);
        let leader = net.leader();
        let follower = if leader == 1 { 2 } else { 1 };
        let other = 6 - leader - follower;
        let term = net.at(leader).term();
        let n = net.at(follower);
        n.step(
            other,
            Message::Vote {
                term: term + 1,
                last_index: n.last_index(),
                last_term: term,
                force: true,
            },
        );
        let yes = Message::VoteResp {
            term: term + 1,
            granted: true,
        };
        assert_eq!(n.take_ready().messages, vec![(other, yes)]);
    }

    /// `TimeoutNow` solo mueve a un votante, y solo si es del término en curso.
    #[test]
    fn timeout_now_only_moves_a_voter_of_this_term() {
        let mut net = Net::new(&[1, 2, 3]);
        net.spare(4);
        net.ticks(50);
        let leader = net.leader();
        let follower = if leader == 1 { 2 } else { 1 };
        net.conf(ConfChange::AddLearner(4));
        let term = net.at(leader).term();
        for (id, term) in [(4, term), (follower, term - 1), (leader, term)] {
            let n = net.at(id);
            let role = n.role();
            n.step(leader, Message::TimeoutNow { term });
            assert_eq!(n.role(), role);
            assert!(n.take_ready().is_empty());
        }
        let n = net.at(follower);
        n.step(leader, Message::TimeoutNow { term });
        assert_eq!((n.role(), n.term()), (Role::Candidate, term + 1));
        let ready = n.take_ready();
        assert_eq!(ready.messages.len(), 2);
        for (_, msg) in ready.messages {
            assert!(matches!(msg, Message::Vote { force: true, .. }));
        }
    }

    /// Quien deja el grupo deja de contar para las lecturas.
    #[test]
    fn a_removed_member_does_not_confirm_reads() {
        let mut net = Net::new(&[1, 2, 3]);
        net.spare(4);
        net.ticks(50);
        let leader = net.leader();
        net.conf(ConfChange::AddLearner(4));
        net.ticks(5);
        assert!(net.at(leader).acked.contains_key(&4));
        net.conf(ConfChange::Remove(4));
        assert!(!net.at(leader).acked.contains_key(&4));
        // Y un líder nuevo no hereda las respuestas del anterior.
        net.cut.insert(leader);
        net.ticks(100);
        net.cut.clear();
        net.ticks(100);
        let now = net.leader();
        let n = net.at(now);
        n.acked.insert(9, u64::MAX);
        n.role = Role::Candidate;
        n.become_leader();
        assert!(n.acked.is_empty());
    }

    /// Quien rechaza unas entradas devuelve la ronda del líder igual que quien las
    /// acepta: también le ha oído.
    #[test]
    fn a_rejection_echoes_the_round() {
        let mut net = Net::new(&[1, 2, 3]);
        net.ticks(50);
        let leader = net.leader();
        let follower = if leader == 1 { 2 } else { 1 };
        let term = net.at(leader).term();
        let n = net.at(follower);
        let last = n.last_index();
        let append = |term| Message::Append {
            term,
            seq: 9,
            prev_index: last + 5,
            prev_term: term,
            entries: Vec::new(),
            commit: 0,
        };
        let no = |index| Message::AppendResp {
            term,
            seq: 9,
            success: false,
            index,
        };
        // No enlaza con su log.
        n.step(leader, append(term));
        assert_eq!(n.take_ready().messages, vec![(leader, no(last))]);
        // De un término anterior.
        n.step(leader, append(term - 1));
        assert_eq!(n.take_ready().messages, vec![(leader, no(last))]);
        n.step(
            leader,
            Message::Snapshot {
                term: term - 1,
                seq: 9,
                snapshot: Snapshot {
                    index: 1,
                    term: 1,
                    members: Membership::of(&[1, 2, 3]),
                    data: Vec::new(),
                },
            },
        );
        assert_eq!(n.take_ready().messages, vec![(leader, no(last))]);
    }

    /// Una elección corriente no fuerza el voto, y un líder que no cede el puesto no
    /// manda a nadie a convocar elecciones.
    #[test]
    fn only_a_handover_forces_votes() {
        let mut raft = node(1, &[1, 2, 3]);
        for _ in 0..30 {
            raft.tick();
        }
        raft.take_ready();
        raft.step(
            2,
            Message::PreVoteResp {
                term: 1,
                granted: true,
            },
        );
        let ready = raft.take_ready();
        assert_eq!(ready.messages.len(), 2);
        for (_, msg) in ready.messages {
            assert!(matches!(msg, Message::Vote { force: false, .. }));
        }

        let mut net = Net::new(&[1, 2, 3]);
        net.ticks(50);
        let leader = net.leader();
        let follower = if leader == 1 { 2 } else { 1 };
        let index = net.propose(b"v");
        let term = net.at(leader).term();
        let n = net.at(leader);
        n.step(
            follower,
            Message::AppendResp {
                term,
                seq: 0,
                success: true,
                index,
            },
        );
        assert!(n.take_ready().is_empty());
    }
}
