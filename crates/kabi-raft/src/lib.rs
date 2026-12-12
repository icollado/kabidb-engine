//! Replicación Raft.
//!
//! Fase 0: prototipo de un solo grupo Raft (elección de líder, replicación del log y
//! commit), escrito como máquina de estados sin E/S. El anfitrión le pasa ticks,
//! mensajes y propuestas, y recoge un [`Ready`] con lo que hay que hacer:
//!
//! 1. escribir [`Ready::persist`] en el [`LogStore`] y sincronizarlo;
//! 2. solo después, enviar [`Ready::messages`];
//! 3. aplicar [`Ready::committed`] a la máquina de estados.
//!
//! Ese orden es lo que garantiza que nada confirmado se pierda en una caída. Si el
//! `sync` falla, el anfitrión debe detener el nodo y recuperarlo desde disco.
//!
//! Pendiente para fases siguientes: Pre-Vote, CheckQuorum, lecturas con lease,
//! snapshots y compactación del log, cambios de membresía y multi-Raft.

mod crc;
mod log_store;

pub use log_store::{LogStore, Recovered};

use kabi_env::{NodeId, Rng};
use std::collections::{BTreeMap, BTreeSet};

/// Término de Raft.
pub type Term = u64;
/// Posición en el log, empezando en 1.
pub type Index = u64;

/// Entrada del log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Término en el que el líder creó la entrada.
    pub term: Term,
    /// Contenido opaco. El líder añade una entrada vacía al ser elegido.
    pub data: Vec<u8>,
}

/// Mensajes entre nodos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Petición de voto de un candidato.
    Vote {
        term: Term,
        last_index: Index,
        last_term: Term,
    },
    /// Respuesta a una petición de voto.
    VoteResp { term: Term, granted: bool },
    /// Entradas (o latido, si va vacío) del líder.
    Append {
        term: Term,
        prev_index: Index,
        prev_term: Term,
        entries: Vec<Entry>,
        commit: Index,
    },
    /// Respuesta a `Append`. Si `success`, `index` es la última entrada que coincide con
    /// el líder; si no, una pista de dónde reintentar.
    AppendResp {
        term: Term,
        success: bool,
        index: Index,
    },
}

impl Message {
    /// Término del remitente.
    pub fn term(&self) -> Term {
        match self {
            Self::Vote { term, .. }
            | Self::VoteResp { term, .. }
            | Self::Append { term, .. }
            | Self::AppendResp { term, .. } => *term,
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
}

/// Trabajo pendiente para el anfitrión, en el orden en que debe hacerse.
#[derive(Debug, Default)]
pub struct Ready {
    /// Cambios que hay que escribir y sincronizar primero.
    pub persist: Vec<PersistOp>,
    /// Mensajes que se envían después de sincronizar.
    pub messages: Vec<(NodeId, Message)>,
    /// Entradas confirmadas, en orden, listas para aplicar.
    pub committed: Vec<(Index, Entry)>,
}

impl Ready {
    /// `true` si no hay nada que hacer.
    pub fn is_empty(&self) -> bool {
        self.persist.is_empty() && self.messages.is_empty() && self.committed.is_empty()
    }
}

/// Papel del nodo en el grupo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    Candidate,
    Leader,
}

/// Parámetros de tiempo, en ticks del anfitrión.
#[derive(Debug, Clone)]
pub struct Config {
    /// Mínimo de ticks sin noticias del líder antes de convocar elecciones.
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

/// Un miembro de un grupo Raft.
#[derive(Debug)]
pub struct Raft {
    id: NodeId,
    peers: Vec<NodeId>,
    config: Config,
    // Estado persistente.
    term: Term,
    vote: Option<NodeId>,
    /// `log[0]` es un centinela con término 0, así que `log[i]` es la entrada `i`.
    log: Vec<Entry>,
    // Estado volátil.
    commit: Index,
    applied: Index,
    role: Role,
    leader: Option<NodeId>,
    votes: BTreeSet<NodeId>,
    next: BTreeMap<NodeId, Index>,
    matched: BTreeMap<NodeId, Index>,
    elapsed: u64,
    timeout: u64,
    rng: Rng,
    ready: Ready,
}

impl Raft {
    /// Crea el nodo `id` del grupo formado por `members` a partir de su estado en disco.
    pub fn new(
        id: NodeId,
        members: &[NodeId],
        config: Config,
        recovered: Recovered,
        rng: Rng,
    ) -> Self {
        assert!(id != 0, "el NodeId 0 está reservado");
        let mut log = Vec::with_capacity(recovered.entries.len() + 1);
        log.push(Entry {
            term: 0,
            data: Vec::new(),
        });
        log.extend(recovered.entries);
        let mut raft = Self {
            id,
            peers: members.iter().copied().filter(|&m| m != id).collect(),
            config,
            term: recovered.term,
            vote: recovered.vote,
            log,
            commit: 0,
            applied: 0,
            role: Role::Follower,
            leader: None,
            votes: BTreeSet::new(),
            next: BTreeMap::new(),
            matched: BTreeMap::new(),
            elapsed: 0,
            timeout: 0,
            rng,
            ready: Ready::default(),
        };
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

    /// Última entrada que este nodo sabe confirmada.
    pub fn commit_index(&self) -> Index {
        self.commit
    }

    /// Última entrada del log.
    pub fn last_index(&self) -> Index {
        (self.log.len() - 1) as Index
    }

    /// Entrada `index` del log, si existe.
    pub fn entry(&self, index: Index) -> Option<&Entry> {
        if index == 0 {
            None
        } else {
            self.log.get(index as usize)
        }
    }

    /// Avanza el reloj lógico un tick.
    pub fn tick(&mut self) {
        self.elapsed += 1;
        if self.role == Role::Leader {
            if self.elapsed >= self.config.heartbeat {
                self.elapsed = 0;
                self.broadcast_append();
            }
        } else if self.elapsed >= self.timeout {
            self.campaign();
        }
    }

    /// Propone una entrada nueva. Solo el líder acepta propuestas.
    pub fn propose(&mut self, data: Vec<u8>) -> Result<Index, NotLeader> {
        if self.role != Role::Leader {
            return Err(NotLeader {
                leader: self.leader,
            });
        }
        let index = self.append_local(data);
        self.broadcast_append();
        self.maybe_commit();
        Ok(index)
    }

    /// Procesa un mensaje de `from`.
    pub fn step(&mut self, from: NodeId, msg: Message) {
        if msg.term() > self.term {
            self.become_follower(msg.term(), None);
        }
        match msg {
            Message::Vote {
                term,
                last_index,
                last_term,
            } => self.on_vote(from, term, last_index, last_term),
            Message::VoteResp { term, granted } => {
                if self.role == Role::Candidate && term == self.term && granted {
                    self.votes.insert(from);
                    if self.votes.len() >= self.quorum() {
                        self.become_leader();
                    }
                }
            }
            Message::Append {
                term,
                prev_index,
                prev_term,
                entries,
                commit,
            } => self.on_append(from, term, prev_index, prev_term, entries, commit),
            Message::AppendResp {
                term,
                success,
                index,
            } => self.on_append_resp(from, term, success, index),
        }
    }

    /// Recoge el trabajo pendiente.
    pub fn take_ready(&mut self) -> Ready {
        std::mem::take(&mut self.ready)
    }

    fn quorum(&self) -> usize {
        // Mayoría del grupo completo (este nodo más sus pares).
        let members = self.peers.len() + 1;
        members / 2 + 1
    }

    fn last_term(&self) -> Term {
        self.log[self.log.len() - 1].term
    }

    fn term_at(&self, index: Index) -> Option<Term> {
        self.log.get(index as usize).map(|e| e.term)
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
    }

    fn campaign(&mut self) {
        self.term += 1;
        self.role = Role::Candidate;
        self.vote = Some(self.id);
        self.leader = None;
        self.votes.clear();
        self.votes.insert(self.id);
        self.persist_hard_state();
        self.reset_timer();
        if self.votes.len() >= self.quorum() {
            self.become_leader();
            return;
        }
        let msg = Message::Vote {
            term: self.term,
            last_index: self.last_index(),
            last_term: self.last_term(),
        };
        for i in 0..self.peers.len() {
            self.send(self.peers[i], msg.clone());
        }
    }

    fn become_leader(&mut self) {
        self.role = Role::Leader;
        self.leader = Some(self.id);
        self.elapsed = 0;
        let next = self.last_index() + 1;
        self.next = self.peers.iter().map(|&p| (p, next)).collect();
        self.matched = self.peers.iter().map(|&p| (p, 0)).collect();
        // Una entrada del término nuevo permite confirmar las de términos anteriores.
        self.append_local(Vec::new());
        self.broadcast_append();
        self.maybe_commit();
    }

    fn append_local(&mut self, data: Vec<u8>) -> Index {
        let entry = Entry {
            term: self.term,
            data,
        };
        self.log.push(entry.clone());
        let index = self.last_index();
        self.ready.persist.push(PersistOp::Append { index, entry });
        index
    }

    fn broadcast_append(&mut self) {
        for i in 0..self.peers.len() {
            self.send_append(self.peers[i]);
        }
    }

    fn send_append(&mut self, to: NodeId) {
        let next = self.next[&to];
        let prev_index = next - 1;
        let end = (next as usize + self.config.max_batch).min(self.log.len());
        let msg = Message::Append {
            term: self.term,
            prev_index,
            prev_term: self.log[prev_index as usize].term,
            entries: self.log[next as usize..end].to_vec(),
            commit: self.commit,
        };
        self.send(to, msg);
    }

    fn on_vote(&mut self, from: NodeId, term: Term, last_index: Index, last_term: Term) {
        let up_to_date = last_term > self.last_term()
            || (last_term == self.last_term() && last_index >= self.last_index());
        let granted = term == self.term && self.vote.is_none_or(|v| v == from) && up_to_date;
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

    fn on_append(
        &mut self,
        from: NodeId,
        term: Term,
        prev_index: Index,
        prev_term: Term,
        entries: Vec<Entry>,
        commit: Index,
    ) {
        if term < self.term {
            let msg = Message::AppendResp {
                term: self.term,
                success: false,
                index: self.last_index(),
            };
            self.send(from, msg);
            return;
        }
        assert!(
            self.role != Role::Leader,
            "dos líderes en el término {term}: {} y {from}",
            self.id
        );
        self.role = Role::Follower;
        self.leader = Some(from);
        self.reset_timer();

        if self.term_at(prev_index) != Some(prev_term) {
            let hint = self.last_index().min(prev_index.saturating_sub(1));
            self.send(
                from,
                Message::AppendResp {
                    term,
                    success: false,
                    index: hint,
                },
            );
            return;
        }

        let count = entries.len() as Index;
        for (k, entry) in entries.into_iter().enumerate() {
            let index = prev_index + 1 + k as Index;
            match self.term_at(index) {
                Some(t) if t == entry.term => continue,
                Some(_) => {
                    assert!(
                        index > self.commit,
                        "nodo {}: se intenta borrar la entrada confirmada {index}",
                        self.id
                    );
                    self.log.truncate(index as usize);
                    self.ready.persist.push(PersistOp::Truncate { from: index });
                }
                None => {}
            }
            self.log.push(entry.clone());
            self.ready.persist.push(PersistOp::Append { index, entry });
        }

        let last_new = prev_index + count;
        let commit = commit.min(last_new);
        if commit > self.commit {
            self.commit = commit;
            self.apply();
        }
        self.send(
            from,
            Message::AppendResp {
                term,
                success: true,
                index: last_new,
            },
        );
    }

    fn on_append_resp(&mut self, from: NodeId, term: Term, success: bool, index: Index) {
        if self.role != Role::Leader || term != self.term {
            return;
        }
        let (Some(&matched), Some(&next)) = (self.matched.get(&from), self.next.get(&from)) else {
            return;
        };
        if success {
            if index > matched {
                self.matched.insert(from, index);
            }
            if index + 1 > next {
                self.next.insert(from, index + 1);
            }
            self.maybe_commit();
            if self.next[&from] <= self.last_index() {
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
        let mut n = self.last_index();
        // Solo se confirman por recuento entradas del término actual (Raft §5.4.2).
        while n > self.commit && self.log[n as usize].term == self.term {
            let acks = 1 + self.matched.values().filter(|&&m| m >= n).count();
            if acks >= self.quorum() {
                self.commit = n;
                break;
            }
            n -= 1;
        }
        self.apply();
    }

    fn apply(&mut self) {
        while self.applied < self.commit {
            self.applied += 1;
            let entry = self.log[self.applied as usize].clone();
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
            members,
            Config::default(),
            Recovered::default(),
            Rng::new(id),
        )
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
    }

    #[test]
    fn three_nodes_elect_a_leader_and_replicate() {
        let members = [1, 2, 3];
        let mut nodes: Vec<Raft> = members.iter().map(|&id| node(id, &members)).collect();
        // Entrega síncrona y sin fallos: basta para comprobar el camino feliz.
        for _ in 0..100 {
            for n in &mut nodes {
                n.tick();
            }
            loop {
                let mut inbox = Vec::new();
                for n in &mut nodes {
                    let from = n.id();
                    inbox.extend(
                        n.take_ready()
                            .messages
                            .into_iter()
                            .map(|(to, m)| (from, to, m)),
                    );
                }
                if inbox.is_empty() {
                    break;
                }
                for (from, to, msg) in inbox {
                    nodes[(to - 1) as usize].step(from, msg);
                }
            }
        }
        let leaders: Vec<_> = nodes.iter().filter(|n| n.role() == Role::Leader).collect();
        assert_eq!(leaders.len(), 1);
        let leader = leaders[0].id();
        nodes[(leader - 1) as usize].propose(b"v".to_vec()).unwrap();
        for _ in 0..10 {
            for n in &mut nodes {
                n.tick();
            }
            let mut inbox = Vec::new();
            for n in &mut nodes {
                let from = n.id();
                inbox.extend(
                    n.take_ready()
                        .messages
                        .into_iter()
                        .map(|(to, m)| (from, to, m)),
                );
            }
            for (from, to, msg) in inbox {
                nodes[(to - 1) as usize].step(from, msg);
            }
        }
        let commit = nodes[(leader - 1) as usize].commit_index();
        assert!(commit >= 2);
        for n in &nodes {
            assert_eq!(n.entry(commit).unwrap().data, b"v");
        }
    }
}
