//! Simulación determinista de un grupo Raft con fallos de red, disco y reloj.
//!
//! Cada semilla genera un clúster de 3 o 5 nodos, más dos de reserva que nacen fuera del
//! grupo, y 30 s de tiempo virtual:
//!
//! - 0–20 s, caos: caídas de nodos, caídas entre la escritura y el `fsync`, `fsync`
//!   fallidos, particiones de red, pérdidas, duplicados, retrasos largos y saltos de
//!   reloj (un nodo deja de recibir ticks durante un rato), además de relojes que van a
//!   distinta velocidad durante toda la ejecución. Además se cambian los miembros del
//!   grupo (entra una réplica sin voto, se le da el voto, se retira un miembro, también
//!   el líder) y los nodos compactan su log en momentos al azar, así que un nodo
//!   atrasado o nuevo recibe una instantánea.
//! - 20–30 s, calma: se reparan la red y los nodos, y el clúster debe recuperarse.
//!
//! Invariantes que se comprueban (si alguno falla, la prueba indica la semilla):
//!
//! - Seguridad de elección: como mucho un líder por término.
//! - Seguridad de la máquina de estados: ningún índice se confirma con dos entradas
//!   distintas, y ninguna propuesta se confirma dos veces.
//! - Aplicación en orden: cada nodo aplica las entradas sin huecos, desde el principio
//!   o desde su instantánea.
//! - Instantáneas: el estado que un nodo instala es el que el grupo confirmó hasta ese
//!   índice.
//! - Durabilidad: al final, el estado de todos los miembros del grupo es el de todo lo
//!   que llegó a confirmarse alguna vez.
//! - Vivacidad: tras la calma hay un líder y el clúster sigue confirmando propuestas.
//!
//! Uso:
//!
//! ```text
//! cargo test -p kabi-raft --test simulation                    # 64 semillas
//! KABI_SIM_SEEDS=10000 cargo test --release -p kabi-raft --test simulation
//! KABI_SIM_SEED=1234 cargo test -p kabi-raft --test simulation   # reproducir una
//! ```

use kabi_raft::{
    ConfChange, Config, Entry, EntryKind, Index, LogStore, Membership, Message, Raft, Role,
    Snapshot, Term,
};
use kabi_sim::{EventQueue, MILLIS, NetConfig, Network, NodeId, Rng, SimDisk};
use kabi_storage::crypt::NonceAudit;
use kabi_storage::{Encryption, Entropy, LocalMasterKey};
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const SECOND: u64 = 1000 * MILLIS;
const CHAOS_END: u64 = 20 * SECOND;
const PROPOSALS_END: u64 = 27 * SECOND;
const SIM_END: u64 = 30 * SECOND;

#[derive(Debug, Clone, Copy)]
enum Event {
    Tick { node: NodeId, incarnation: u64 },
    Restart(NodeId),
    Chaos,
    Propose,
    Calm,
}

/// La máquina de estados de un nodo: cuántas entradas ha aplicado y un resumen de
/// todas ellas, en orden. Dos nodos con el mismo resumen han aplicado lo mismo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Machine {
    applied: Index,
    digest: u64,
}

impl Machine {
    const EMPTY: Machine = Machine {
        applied: 0,
        digest: 0xcbf2_9ce4_8422_2325,
    };

    fn apply(&mut self, index: Index, entry: &Entry) {
        let mut mix = |v: u64| self.digest = (self.digest ^ v).wrapping_mul(0x0100_0000_01b3);
        mix(index);
        mix(entry.term);
        mix(u64::from(entry.kind == EntryKind::Config));
        entry.data.iter().for_each(|b| mix(u64::from(*b)));
        self.applied = index;
    }

    /// De una instantánea: su contenido es el resumen.
    fn restore(snapshot: &Snapshot) -> Machine {
        Machine {
            applied: snapshot.index,
            digest: u64::from_le_bytes(snapshot.data[..].try_into().expect("ocho bytes")),
        }
    }
}

enum Node {
    Up {
        raft: Box<Raft>,
        store: Box<LogStore<SimDisk>>,
        machine: Machine,
    },
    Down {
        disks: [SimDisk; 2],
    },
}

/// Contadores para comprobar que la simulación ejercita de verdad los fallos.
#[derive(Debug, Default, Clone, Copy)]
struct Stats {
    committed: u64,
    max_term: Term,
    crashes: u64,
    sync_failures: u64,
    partitions: u64,
    clock_jumps: u64,
    compactions: u64,
    installs: u64,
    conf_changes: u64,
    reads: u64,
    failed_reads: u64,
    transfers: u64,
    handovers: u64,
}

#[derive(Default)]
struct Checker {
    seed: u64,
    committed: BTreeMap<Index, Entry>,
    /// Estado de la máquina de referencia tras cada índice confirmado.
    states: BTreeMap<Index, Machine>,
    applied: BTreeMap<NodeId, Index>,
    leaders: BTreeMap<Term, NodeId>,
    values: BTreeMap<Vec<u8>, Index>,
}

impl Checker {
    fn leader(&mut self, term: Term, node: NodeId) {
        let seed = self.seed;
        let leader = *self.leaders.entry(term).or_insert(node);
        assert_eq!(
            leader, node,
            "semilla {seed}: dos líderes en el término {term}"
        );
    }

    /// Estado de referencia tras el índice `index`, que ya se confirmó.
    fn state(&self, index: Index) -> Machine {
        if index == 0 {
            return Machine::EMPTY;
        }
        *self.states.get(&index).unwrap_or_else(|| {
            panic!(
                "semilla {}: el índice {index} no se ha confirmado",
                self.seed
            )
        })
    }

    /// Un nodo sustituye su estado por el de una instantánea.
    fn installed(&mut self, node: NodeId, machine: Machine) {
        let seed = self.seed;
        assert_eq!(
            machine,
            self.state(machine.applied),
            "semilla {seed}: el nodo {node} instala un estado que el grupo no confirmó"
        );
        self.applied.insert(node, machine.applied);
    }

    fn applied(&mut self, node: NodeId, index: Index, entry: &Entry) {
        let seed = self.seed;
        let last = self.applied.entry(node).or_insert(0);
        assert_eq!(
            index,
            *last + 1,
            "semilla {seed}: el nodo {node} aplicó {index} tras {last}"
        );
        *last = index;
        match self.committed.get(&index) {
            Some(known) => assert_eq!(
                known, entry,
                "semilla {seed}: el índice {index} se confirmó con dos entradas distintas"
            ),
            None => {
                self.committed.insert(index, entry.clone());
                let mut state = self.state(index - 1);
                state.apply(index, entry);
                self.states.insert(index, state);
                if entry.kind == EntryKind::Normal
                    && !entry.data.is_empty()
                    && let Some(prev) = self.values.insert(entry.data.clone(), index)
                {
                    panic!("semilla {seed}: la misma propuesta se confirmó en {prev} y {index}");
                }
            }
        }
    }

    /// Un nodo arranca: vuelve a aplicar desde su instantánea.
    fn restarted(&mut self, node: NodeId, machine: Machine) {
        self.installed(node, machine);
    }
}

struct Sim {
    seed: u64,
    rng: Rng,
    now: u64,
    chaos: bool,
    ids: Vec<NodeId>,
    /// Los miembros con los que nace el grupo; los demás nodos nacen fuera.
    boot: Vec<NodeId>,
    config: Config,
    nodes: BTreeMap<NodeId, Node>,
    tick_period: BTreeMap<NodeId, u64>,
    incarnation: BTreeMap<NodeId, u64>,
    events: EventQueue<Event>,
    net: Network<Message>,
    checker: Checker,
    stats: Stats,
    next_value: u64,
    /// Lecturas pedidas: lo último confirmado cuando se pidió cada una.
    reads: BTreeMap<u64, Index>,
    next_read: u64,
    /// Aleatoriedad de los logs cifrados y los nonces que han usado.
    crypt_rng: Rng,
    nonces: NonceAudit,
    /// Cesiones en marcha: el término en que el destino sería líder.
    handing: BTreeMap<Term, NodeId>,
    trace: u64,
}

impl Sim {
    fn new(seed: u64) -> Self {
        let mut rng = Rng::new(seed);
        let size = if rng.chance(0.5) { 3 } else { 5 };
        let boot: Vec<NodeId> = (1..=size).collect();
        let ids: Vec<NodeId> = (1..=size + 2).collect();
        // Lotes pequeños a menudo: separan entradas antiguas y nuevas en mensajes distintos.
        let max_batch = if rng.chance(0.5) {
            rng.range(1, 4)
        } else {
            rng.range(4, 65)
        };
        let config = Config {
            election_min: 15,
            election_max: 30,
            heartbeat: 5,
            max_batch: max_batch as usize,
        };
        let mut sim = Self {
            seed,
            rng,
            now: 0,
            chaos: true,
            ids: ids.clone(),
            boot,
            config,
            nodes: BTreeMap::new(),
            tick_period: BTreeMap::new(),
            incarnation: BTreeMap::new(),
            events: EventQueue::new(),
            net: Network::new(chaos_net()),
            checker: Checker {
                seed,
                ..Checker::default()
            },
            stats: Stats::default(),
            next_value: 0,
            reads: BTreeMap::new(),
            next_read: 0,
            crypt_rng: Rng::new(seed ^ 0x6b61_6269),
            nonces: NonceAudit::default(),
            handing: BTreeMap::new(),
            trace: 0xcbf2_9ce4_8422_2325,
        };
        for &id in &ids {
            // Relojes que van hasta un 10 % más rápido o más lento.
            let period = sim.rng.range(9 * MILLIS, 11 * MILLIS + 1);
            sim.tick_period.insert(id, period);
            sim.nodes.insert(
                id,
                Node::Down {
                    disks: [SimDisk::new(), SimDisk::new()],
                },
            );
            sim.start(id);
        }
        sim.events.push(100 * MILLIS, Event::Chaos);
        sim.events.push(10 * MILLIS, Event::Propose);
        sim.events.push(CHAOS_END, Event::Calm);
        sim
    }

    fn mix(&mut self, values: &[u64]) {
        for &v in values {
            self.trace = (self.trace ^ v).wrapping_mul(0x0100_0000_01b3);
        }
    }

    fn start(&mut self, id: NodeId) {
        let Some(Node::Down { disks: [a, b] }) = self.nodes.remove(&id) else {
            panic!("start({id}) sobre un nodo que no está caído");
        };
        // La mitad de las semillas, con el log cifrado: una caída nunca puede parecer
        // una manipulación, y ningún nonce se repite.
        let encryption = match self.seed % 2 {
            0 => Encryption::Off,
            _ => Encryption::On {
                master: Arc::new(LocalMasterKey::new("nodo", [id as u8; 32])),
                entropy: Entropy::audited(self.crypt_rng.fork(), self.nonces.clone()),
            },
        };
        let (store, recovered) = LogStore::open_with(a, b, encryption)
            .unwrap_or_else(|e| panic!("semilla {}: el nodo {id} no abre su log: {e}", self.seed));
        let machine = recovered
            .snapshot
            .as_ref()
            .map_or(Machine::EMPTY, Machine::restore);
        // Un nodo de reserva nace sin miembros: se entera por el log cuando lo añaden.
        let boot = if self.boot.contains(&id) {
            Membership::of(&self.boot)
        } else {
            Membership::default()
        };
        let raft = Raft::new(id, boot, self.config.clone(), recovered, self.rng.fork());
        self.nodes.insert(
            id,
            Node::Up {
                raft: Box::new(raft),
                store: Box::new(store),
                machine,
            },
        );
        self.checker.restarted(id, machine);
        let incarnation = self.incarnation.entry(id).or_insert(0);
        *incarnation += 1;
        let incarnation = *incarnation;
        let first = self.now + self.rng.below(self.tick_period[&id]) + 1;
        self.events.push(
            first,
            Event::Tick {
                node: id,
                incarnation,
            },
        );
    }

    fn crash(&mut self, id: NodeId) {
        let Some(Node::Up { store, .. }) = self.nodes.remove(&id) else {
            return;
        };
        let mut disks = store.into_disks();
        for disk in &mut disks {
            disk.crash(&mut self.rng);
        }
        self.nodes.insert(id, Node::Down { disks });
        *self.incarnation.get_mut(&id).expect("nodo conocido") += 1;
        self.stats.crashes += 1;
        // Mitad de las veces vuelve enseguida, a mitad de una elección; si no, tarda.
        let delay = if self.rng.chance(0.5) {
            self.rng.range(MILLIS, 50 * MILLIS)
        } else {
            self.rng.range(50 * MILLIS, 2 * SECOND)
        };
        let restart = self.now + delay;
        self.events.push(restart, Event::Restart(id));
    }

    /// Ejecuta el trabajo pendiente del nodo y, de vez en cuando, compacta su log con
    /// una instantánea de lo que lleva aplicado.
    fn process(&mut self, id: NodeId) {
        self.drain(id);
        let often = self.rng.chance(0.03);
        if let Some(Node::Up { raft, machine, .. }) = self.nodes.get_mut(&id)
            && often
            && raft.compact(machine.applied, machine.digest.to_le_bytes().to_vec())
        {
            self.stats.compactions += 1;
            self.drain(id);
        }
    }

    /// Ejecuta el trabajo pendiente del nodo en el orden que exige Raft.
    fn drain(&mut self, id: NodeId) {
        let Some(Node::Up {
            raft,
            store,
            machine,
        }) = self.nodes.get_mut(&id)
        else {
            return;
        };
        let ready = raft.take_ready();
        if raft.role() == Role::Leader {
            self.checker.leader(raft.term(), id);
            self.stats.max_term = self.stats.max_term.max(raft.term());
            if self.handing.get(&raft.term()) == Some(&id) {
                self.handing.remove(&raft.term());
                self.stats.handovers += 1;
            }
        }
        if !ready.persist.is_empty() {
            // Escribir solo falla al compactar, que sincroniza la generación nueva: es
            // un `fsync` fallido como cualquier otro.
            if store.write(&ready.persist).is_err() {
                self.stats.sync_failures += 1;
                self.crash(id);
                return;
            }
            // Caída entre la escritura y el fsync: nada de este paso es visible fuera.
            if self.chaos && self.rng.chance(0.01) {
                self.crash(id);
                return;
            }
            if store.sync().is_err() {
                // Disciplina de fsync: no se reintenta; el nodo cae y se recupera.
                self.stats.sync_failures += 1;
                self.crash(id);
                return;
            }
        }
        for (to, msg) in ready.messages {
            self.net.send(self.now, id, to, msg, &mut self.rng);
        }
        if let Some(snapshot) = &ready.install {
            *machine = Machine::restore(snapshot);
            self.checker.installed(id, *machine);
            self.stats.installs += 1;
        }
        for (index, entry) in &ready.committed {
            machine.apply(*index, entry);
            self.checker.applied(id, *index, entry);
            assert_eq!(
                *machine,
                self.checker.state(*index),
                "semilla {}: el nodo {id} llega a otro estado en {index}",
                self.seed
            );
        }
        for read in &ready.reads {
            let floor = self.reads.remove(&read.ctx).expect("lectura pedida");
            let Some(index) = read.index else {
                self.stats.failed_reads += 1;
                continue;
            };
            // Linealizable: ve todo lo que estaba confirmado cuando se pidió.
            assert!(
                index >= floor,
                "semilla {}: el nodo {id} lee en {index}, y al pedirlo ya estaba confirmado {floor}",
                self.seed
            );
            self.stats.reads += 1;
        }
    }

    /// Pide una lectura a un nodo cualquiera; solo un líder la admite.
    fn read(&mut self) {
        let id = self.ids[self.rng.below(self.ids.len() as u64) as usize];
        let floor = self.checker.committed.keys().next_back().copied();
        if let Some(Node::Up { raft, .. }) = self.nodes.get_mut(&id)
            && raft.read(self.next_read).is_ok()
        {
            self.reads.insert(self.next_read, floor.unwrap_or(0));
            self.next_read += 1;
            self.process(id);
        }
    }

    /// El líder cede el puesto a otro votante.
    fn transfer(&mut self, leader: NodeId) {
        let Some(Node::Up { raft, .. }) = self.nodes.get_mut(&leader) else {
            return;
        };
        let others: Vec<NodeId> = raft.members().voters.iter().copied().collect();
        let to = others[self.rng.below(others.len() as u64) as usize];
        let term = raft.term();
        if raft.transfer(to).is_ok() {
            self.stats.transfers += 1;
            self.handing.insert(term + 1, to);
            self.process(leader);
        }
    }

    /// Cambia un miembro del grupo: entra una réplica sin voto, se le da el voto a una,
    /// o se retira un miembro (quizá el líder).
    fn reconfigure(&mut self, leader: NodeId) {
        let Some(Node::Up { raft, .. }) = self.nodes.get(&leader) else {
            return;
        };
        let members = raft.members().clone();
        let outside: Vec<NodeId> = self
            .ids
            .iter()
            .copied()
            .filter(|id| !members.contains(*id))
            .collect();
        let learners: Vec<NodeId> = members.learners.iter().copied().collect();
        // Con tres votantes no se retira a ninguno: el grupo sigue aguantando una caída.
        let mut removable = learners.clone();
        if members.voters.len() > 3 {
            removable.extend(&members.voters);
        }
        let kind = self.rng.below(3);
        let mut pick = |from: &[NodeId]| {
            (!from.is_empty()).then(|| from[self.rng.below(from.len() as u64) as usize])
        };
        let change = match kind {
            0 => pick(&outside).map(ConfChange::AddLearner),
            1 => pick(&learners).map(ConfChange::Promote),
            _ => pick(&removable).map(ConfChange::Remove),
        };
        let Some(change) = change else { return };
        if let Some(Node::Up { raft, .. }) = self.nodes.get_mut(&leader)
            && raft.propose_conf(change).is_ok()
        {
            self.stats.conf_changes += 1;
            self.process(leader);
        }
    }

    fn chaos(&mut self) {
        let up: Vec<NodeId> = self
            .ids
            .iter()
            .copied()
            .filter(|id| matches!(self.nodes[id], Node::Up { .. }))
            .collect();
        let leader = up.iter().copied().find(
            |id| matches!(&self.nodes[id], Node::Up { raft, .. } if raft.role() == Role::Leader),
        );
        match self.rng.below(100) {
            0..20 => {
                if !up.is_empty() {
                    let victim = up[self.rng.below(up.len() as u64) as usize];
                    self.crash(victim);
                }
            }
            20..35 => {
                // Fallos dirigidos al líder: es donde Raft tiene sus casos difíciles.
                if let Some(leader) = leader {
                    if self.rng.chance(0.5) {
                        self.crash(leader);
                    } else {
                        let rest: Vec<NodeId> = self
                            .ids
                            .iter()
                            .copied()
                            .filter(|&id| id != leader)
                            .collect();
                        self.net.partition(&[vec![leader], rest]);
                        self.stats.partitions += 1;
                    }
                }
            }
            35..50 => {
                let mut ids = self.ids.clone();
                self.rng.shuffle(&mut ids);
                let cut = self.rng.range(1, ids.len() as u64) as usize;
                let (a, b) = ids.split_at(cut);
                self.net.partition(&[a.to_vec(), b.to_vec()]);
                self.stats.partitions += 1;
            }
            50..65 => self.net.heal(),
            65..72 => {
                if !up.is_empty() {
                    let victim = up[self.rng.below(up.len() as u64) as usize];
                    if let Some(Node::Up { store, .. }) = self.nodes.get_mut(&victim) {
                        store.disk_mut().fail_next_sync();
                    }
                }
            }
            72..82 => {
                if let Some(leader) = leader {
                    self.reconfigure(leader);
                }
            }
            82..88 => {
                if let Some(leader) = leader {
                    self.transfer(leader);
                }
            }
            _ => {
                self.net.config.drop = self.rng.below(20) as f64 / 100.0;
                self.net.config.duplicate = self.rng.below(5) as f64 / 100.0;
                self.net.config.max_delay = self.rng.range(5, 101) * MILLIS;
            }
        }
        let next = self.now + self.rng.range(10 * MILLIS, 300 * MILLIS);
        if next < CHAOS_END {
            self.events.push(next, Event::Chaos);
        }
    }

    fn calm(&mut self) {
        self.chaos = false;
        self.net.heal();
        self.net.config = NetConfig::default();
        for id in self.ids.clone() {
            match self.nodes.get_mut(&id) {
                Some(Node::Up { store, .. }) => store.disk_mut().clear_faults(),
                _ => self.start(id),
            }
        }
    }

    fn propose(&mut self) {
        let id = self.ids[self.rng.below(self.ids.len() as u64) as usize];
        if let Some(Node::Up { raft, .. }) = self.nodes.get_mut(&id) {
            let value = format!("{}:{}", self.seed, self.next_value).into_bytes();
            if raft.propose(value).is_ok() {
                self.next_value += 1;
                self.process(id);
            }
        }
        self.read();
        let next = self.now + self.rng.range(5 * MILLIS, 50 * MILLIS);
        if next < PROPOSALS_END {
            self.events.push(next, Event::Propose);
        }
    }

    fn run(mut self) -> (Stats, u64) {
        loop {
            let ev = self.events.next_time();
            let net = self.net.next_time();
            let use_net = match (ev, net) {
                (_, None) => false,
                (None, Some(_)) => true,
                (Some(e), Some(n)) => n < e,
            };
            let next = if use_net { net } else { ev };
            match next {
                Some(t) if t <= SIM_END => self.now = t,
                _ => break,
            }

            if use_net {
                let (_, packet) = self.net.pop().expect("hay mensaje");
                self.mix(&[self.now, 1, packet.from, packet.to]);
                if !self.net.connected(packet.from, packet.to) {
                    continue;
                }
                if let Some(Node::Up { raft, .. }) = self.nodes.get_mut(&packet.to) {
                    raft.step(packet.from, packet.msg);
                    self.process(packet.to);
                }
                continue;
            }

            let (_, event) = self.events.pop().expect("hay evento");
            match event {
                Event::Tick { node, incarnation } => {
                    self.mix(&[self.now, 2, node]);
                    if self.incarnation[&node] != incarnation {
                        continue;
                    }
                    if let Some(Node::Up { raft, .. }) = self.nodes.get_mut(&node) {
                        raft.tick();
                        self.process(node);
                    }
                    if self.incarnation[&node] == incarnation {
                        let mut next = self.now + self.tick_period[&node];
                        if self.chaos && self.rng.chance(0.002) {
                            // Salto de reloj: el nodo pasa un rato sin ver avanzar el tiempo.
                            next += self.rng.range(100 * MILLIS, SECOND);
                            self.stats.clock_jumps += 1;
                        }
                        self.events.push(next, Event::Tick { node, incarnation });
                    }
                }
                Event::Restart(node) => {
                    self.mix(&[self.now, 3, node]);
                    if matches!(self.nodes[&node], Node::Down { .. }) {
                        self.start(node);
                    }
                }
                Event::Chaos => {
                    self.mix(&[self.now, 4]);
                    self.chaos();
                }
                Event::Propose => {
                    self.mix(&[self.now, 5]);
                    self.propose();
                }
                Event::Calm => {
                    self.mix(&[self.now, 6]);
                    self.calm();
                }
            }
        }
        self.final_checks();
        self.stats.committed = self.checker.committed.len() as u64;
        (self.stats, self.trace)
    }

    fn final_checks(&self) {
        let seed = self.seed;
        let nodes: Vec<(&Raft, Machine)> = self
            .nodes
            .values()
            .map(|n| match n {
                Node::Up { raft, machine, .. } => (raft.as_ref(), *machine),
                Node::Down { .. } => panic!("semilla {seed}: queda un nodo caído al final"),
            })
            .collect();

        let leaders: Vec<&Raft> = nodes
            .iter()
            .map(|(r, _)| *r)
            .filter(|r| r.role() == Role::Leader)
            .collect();
        assert!(
            !leaders.is_empty(),
            "semilla {seed}: no hay líder tras 10 s de calma"
        );
        // El líder de término más alto, y ningún miembro de su grupo va por delante. Un
        // nodo retirado sí puede: ya nadie le hace caso.
        let leader = leaders
            .iter()
            .max_by_key(|r| r.term())
            .expect("hay algún líder");
        for (raft, _) in nodes
            .iter()
            .filter(|(r, _)| leader.members().contains(r.id()))
        {
            assert!(
                raft.term() <= leader.term(),
                "semilla {seed}: el miembro {} va por el término {} y el líder por el {}",
                raft.id(),
                raft.term(),
                leader.term()
            );
        }

        let commit = leader.commit_index();
        let last_committed = self
            .checker
            .committed
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0);
        assert_eq!(
            commit, last_committed,
            "semilla {seed}: el líder confirma {commit} pero se llegó a confirmar {last_committed}"
        );
        let after_calm = self
            .checker
            .committed
            .values()
            .any(|e| e.term == leader.term() && !e.data.is_empty());
        assert!(
            after_calm,
            "semilla {seed}: no se confirmó nada en el último término"
        );

        // Los miembros del grupo, voten o no, tienen todo lo confirmado: en su estado y,
        // lo que no hayan compactado, en su log.
        let members = leader.members();
        assert!(
            members.voters.len() >= 3,
            "semilla {seed}: quedan {} votantes",
            members.voters.len()
        );
        for (raft, machine) in nodes.iter().filter(|(r, _)| members.contains(r.id())) {
            let id = raft.id();
            assert_eq!(
                raft.commit_index(),
                commit,
                "semilla {seed}: el nodo {id} no alcanzó al líder"
            );
            assert_eq!(
                raft.members(),
                members,
                "semilla {seed}: el nodo {id} tiene otros miembros"
            );
            assert_eq!(
                *machine,
                self.checker.state(commit),
                "semilla {seed}: el nodo {id} no tiene el estado confirmado"
            );
            for (&index, entry) in &self.checker.committed {
                if index > raft.snapshot_index() {
                    assert_eq!(
                        raft.entry(index),
                        Some(entry),
                        "semilla {seed}: el nodo {id} perdió la entrada confirmada {index}"
                    );
                }
            }
        }
    }
}

fn chaos_net() -> NetConfig {
    NetConfig {
        min_delay: MILLIS,
        max_delay: 20 * MILLIS,
        drop: 0.05,
        duplicate: 0.02,
    }
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().map(|v| {
        v.parse()
            .unwrap_or_else(|_| panic!("{name} no es un número"))
    })
}

#[test]
fn same_seed_same_execution() {
    let (stats_a, trace_a) = Sim::new(42).run();
    let (stats_b, trace_b) = Sim::new(42).run();
    assert_eq!(trace_a, trace_b);
    assert_eq!(stats_a.committed, stats_b.committed);
    let (_, trace_c) = Sim::new(43).run();
    assert_ne!(trace_a, trace_c);
}

#[test]
fn raft_survives_simulated_faults() {
    if let Some(seed) = env_u64("KABI_SIM_SEED") {
        let (stats, _) = Sim::new(seed).run();
        eprintln!("semilla {seed}: {stats:?}");
        return;
    }
    let seeds = env_u64("KABI_SIM_SEEDS").unwrap_or(64);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let next = AtomicU64::new(0);
    let failures = Mutex::new(Vec::new());
    let totals = Mutex::new(Stats::default());

    // Silencia los paneles de cada semilla fallida; se informan juntos al final.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= seeds {
                        break;
                    }
                    match catch_unwind(AssertUnwindSafe(|| Sim::new(seed).run())) {
                        Ok((s, _)) => {
                            let mut t = totals.lock().unwrap();
                            t.committed += s.committed;
                            t.max_term = t.max_term.max(s.max_term);
                            t.crashes += s.crashes;
                            t.sync_failures += s.sync_failures;
                            t.partitions += s.partitions;
                            t.clock_jumps += s.clock_jumps;
                            t.compactions += s.compactions;
                            t.installs += s.installs;
                            t.conf_changes += s.conf_changes;
                            t.reads += s.reads;
                            t.failed_reads += s.failed_reads;
                            t.transfers += s.transfers;
                            t.handovers += s.handovers;
                        }
                        Err(e) => {
                            let msg = e
                                .downcast_ref::<String>()
                                .cloned()
                                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                                .unwrap_or_default();
                            failures.lock().unwrap().push((seed, msg));
                        }
                    }
                }
            });
        }
    });
    std::panic::set_hook(hook);

    let totals = *totals.lock().unwrap();
    eprintln!("{seeds} semillas: {totals:?}");
    let mut failures = failures.into_inner().unwrap();
    failures.sort();
    assert!(
        failures.is_empty(),
        "fallaron {} de {seeds} semillas (reproducir con KABI_SIM_SEED=<semilla>):\n{}",
        failures.len(),
        failures
            .iter()
            .take(20)
            .map(|(s, m)| format!("  {s}: {m}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(totals.crashes > 0 && totals.partitions > 0 && totals.sync_failures > 0);
    assert!(totals.compactions > 0 && totals.installs > 0 && totals.conf_changes > 0);
    assert!(totals.reads > 0 && totals.failed_reads > 0 && totals.handovers > 0);
}
