//! Un grupo Raft sobre disco y red de verdad. Ver "Diseño del hito 23".
//!
//! Tres piezas:
//!
//! - **Quién es quién.** Cada nodo tiene un certificado propio y conoce la huella del de
//!   cada compañero ([`Peer`]). Las conexiones entre nodos son TLS 1.3 con autenticación
//!   mutua y la huella fijada en los dos sentidos, como la de una clave de SSH: quien
//!   llama solo acepta el certificado del nodo al que llama, y quien escucha solo
//!   acepta los de sus compañeros. No hay autoridad que firme ni fechas que caduquen:
//!   cambiar un certificado es cambiar una huella en la configuración de los demás.
//! - **Quién habla.** El remitente de un mensaje es el dueño del certificado de la
//!   conexión por la que llega, nunca algo que el mensaje diga. Cada conexión lleva
//!   mensajes en un solo sentido: de quien llama a quien escucha.
//! - **El orden.** Un hilo lleva el [`Raft`] y hace lo que su [`kabi_raft::Ready`]
//!   pide, en su orden: escribir y sincronizar, enviar, instalar y aplicar. Si escribir
//!   o sincronizar falla, el grupo se para en este nodo: no se reintenta un `fsync`.
//!
//! El log del grupo va cifrado en disco con la clave maestra del nodo
//! ([`ClusterConfig::encryption`]), con una clave nueva en cada compactación.
//!
//! Lo que se replica es opaco: lo entiende la [`StateMachine`] del anfitrión. La libreta
//! de direcciones es fija: los cambios de miembros de Raft solo pueden nombrar nodos que
//! ya están en ella.

use kabi_env::{Disk, NodeId, Rng};
use kabi_raft::codec::{self, MAX_MESSAGE};
use kabi_raft::{
    ConfChange, ConfError, Entry, EntryKind, Index, LogStore, Membership, Message, Raft, ReadError,
    Role, Term, TransferError,
};
use kabi_runtime::FileDisk;
use kabi_storage::Encryption;
use kabi_wire::tls::Fingerprint;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Mensajes que esperan a salir hacia un compañero. Si no da abasto se tiran los
/// nuevos: Raft los repite.
const OUTBOX: usize = 1024;
/// Cada cuánto mira un hilo bloqueado si hay que parar.
const POLL: Duration = Duration::from_millis(100);
/// Plazo para conectar, para acabar el saludo de TLS y para escribir un mensaje.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Espera entre intentos de conexión.
const RETRY: Duration = Duration::from_millis(200);

/// El certificado de un nodo y su clave privada.
pub struct Identity {
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Identity {
    /// Un certificado nuevo firmado por sí mismo, en memoria.
    pub fn generate() -> Result<Identity, ClusterError> {
        let made = rcgen::generate_simple_self_signed(vec!["kabidb-node".to_string()])
            .map_err(|e| ClusterError::Tls(e.to_string()))?;
        let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        Ok(Identity {
            certs: vec![made.cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(key),
        })
    }

    /// El certificado y la clave de dos ficheros PEM.
    pub fn load(cert: &Path, key: &Path) -> Result<Identity, ClusterError> {
        let tls = |what: &Path, e: String| ClusterError::Tls(format!("{}: {e}", what.display()));
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
            .map_err(|e| tls(cert, e.to_string()))?
            .collect::<Result<_, _>>()
            .map_err(|e| tls(cert, e.to_string()))?;
        if certs.is_empty() {
            return Err(tls(cert, "no contiene ningún certificado".to_string()));
        }
        let key = PrivateKeyDer::from_pem_file(key).map_err(|e| tls(key, e.to_string()))?;
        Ok(Identity { certs, key })
    }

    /// La huella que los compañeros fijan.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(&self.certs[0])
    }
}

impl fmt::Debug for Identity {
    /// La clave privada no se enseña.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({})", self.fingerprint())
    }
}

/// Un compañero: su número, dónde escucha y la huella de su certificado.
#[derive(Debug, Clone)]
pub struct Peer {
    pub id: NodeId,
    pub addr: SocketAddr,
    pub fingerprint: Fingerprint,
}

/// Acepta solo certificados cuya huella está en la lista. Comprueba la firma del
/// saludo, así que quien presenta el certificado tiene su clave privada.
#[derive(Debug)]
struct Pinned {
    allowed: Vec<Fingerprint>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl Pinned {
    fn check(&self, cert: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        if self.allowed.contains(&Fingerprint::of(cert)) {
            return Ok(());
        }
        let why = rustls::CertificateError::ApplicationVerificationFailure;
        Err(rustls::Error::InvalidCertificate(why))
    }
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

impl ClientCertVerifier for Pinned {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn pinned(allowed: Vec<Fingerprint>) -> Arc<Pinned> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    Arc::new(Pinned {
        allowed,
        algorithms: provider.signature_verification_algorithms,
    })
}

/// Configuración de quien escucha: TLS 1.3, y el que llama tiene que presentar el
/// certificado de uno de `allowed`.
pub fn accept_config(
    identity: &Identity,
    allowed: Vec<Fingerprint>,
) -> Result<Arc<rustls::ServerConfig>, ClusterError> {
    let tls = |e: rustls::Error| ClusterError::Tls(e.to_string());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls)?
        .with_client_cert_verifier(pinned(allowed))
        .with_single_cert(identity.certs.clone(), identity.key.clone_key())
        .map_err(tls)?;
    Ok(Arc::new(config))
}

/// Configuración de quien llama a un compañero: TLS 1.3, presenta su certificado y
/// solo acepta el de huella `expected`.
pub fn dial_config(
    identity: &Identity,
    expected: Fingerprint,
) -> Result<Arc<rustls::ClientConfig>, ClusterError> {
    let tls = |e: rustls::Error| ClusterError::Tls(e.to_string());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls)?
        .dangerous()
        .with_custom_certificate_verifier(pinned(vec![expected]))
        .with_client_auth_cert(identity.certs.clone(), identity.key.clone_key())
        .map_err(tls)?;
    Ok(Arc::new(config))
}

/// Lo que el grupo replica: el anfitrión le da sentido.
pub trait StateMachine: Send {
    /// Aplica la entrada confirmada `index`. Se llama en orden y una vez por entrada
    /// desde el último arranque o la última instantánea.
    fn apply(&mut self, index: Index, data: &[u8]);
    /// El estado entero, para compactar el log y para un compañero atrasado.
    fn snapshot(&self) -> Vec<u8>;
    /// Sustituye el estado por el de una instantánea.
    fn restore(&mut self, data: &[u8]);
}

/// Por qué no se hizo lo pedido.
#[derive(Debug)]
pub enum ClusterError {
    /// Este nodo no es el líder; si se sabe, quién lo es.
    NotLeader(Option<NodeId>),
    /// El líder aún no puede: acaba de ser elegido, cede el puesto o tiene otro cambio
    /// de miembros a medias. Se puede repetir.
    Busy,
    /// El nodo dejó de ser líder antes de saber si la propuesta se confirmó: puede que
    /// sí y puede que no.
    Unknown,
    /// Lo pedido no tiene sentido con los miembros de ahora.
    Invalid,
    /// El grupo está parado en este nodo.
    Stopped,
    /// El certificado o la clave no valen.
    Tls(String),
    /// El log del grupo no se pudo abrir, escribir o sincronizar.
    Io(io::Error),
}

impl fmt::Display for ClusterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClusterError::NotLeader(Some(id)) => write!(f, "el líder es el nodo {id}"),
            ClusterError::NotLeader(None) => f.write_str("este nodo no es el líder"),
            ClusterError::Busy => f.write_str("el líder aún no puede; repítalo"),
            ClusterError::Unknown => f.write_str("no se sabe si se confirmó"),
            ClusterError::Invalid => f.write_str("no tiene sentido con los miembros de ahora"),
            ClusterError::Stopped => f.write_str("el grupo está parado en este nodo"),
            ClusterError::Tls(why) => write!(f, "TLS entre nodos: {why}"),
            ClusterError::Io(e) => write!(f, "log del grupo: {e}"),
        }
    }
}

impl std::error::Error for ClusterError {}

/// Cómo está el nodo en su grupo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub role: Role,
    pub term: Term,
    pub leader: Option<NodeId>,
    pub commit: Index,
    pub applied: Index,
    pub members: Membership,
}

/// Con qué arranca un nodo de un grupo.
#[derive(Debug)]
pub struct ClusterConfig {
    /// El número de este nodo.
    pub id: NodeId,
    /// Carpeta del log del grupo: se crean en ella `raft-a.log` y `raft-b.log`.
    pub dir: PathBuf,
    /// Donde escucha a sus compañeros, ya abierto.
    pub listener: TcpListener,
    pub identity: Identity,
    /// Los demás nodos.
    pub peers: Vec<Peer>,
    /// Los miembros con los que nace el grupo; vacío para un nodo que se añadirá.
    pub boot: Membership,
    /// Duración de un tick de Raft.
    pub tick: Duration,
    /// Plazos de Raft, en ticks.
    pub raft: kabi_raft::Config,
    /// Entradas aplicadas entre dos compactaciones del log.
    pub compact_every: u64,
    /// Cifrado del log del grupo en disco: con la clave maestra del nodo, como el
    /// almacén.
    pub encryption: Encryption,
}

type Reply<T> = Sender<Result<T, ClusterError>>;
type Query = Box<dyn FnOnce(&dyn StateMachine) + Send>;
/// De quién es cada huella.
type Who = BTreeMap<[u8; 32], NodeId>;

enum Event {
    Message(NodeId, Message),
    Propose(Vec<u8>, Reply<Index>),
    Read(Query, Reply<()>),
    Conf(ConfChange, Reply<Index>),
    Transfer(NodeId, Reply<()>),
    Status(Sender<Status>),
}

/// Un nodo de un grupo Raft en marcha.
pub struct Cluster {
    events: Sender<Event>,
    stop: Arc<AtomicBool>,
    addr: SocketAddr,
    core: Option<JoinHandle<()>>,
    listener: Option<JoinHandle<()>>,
}

impl fmt::Debug for Cluster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cluster({})", self.addr)
    }
}

impl Cluster {
    /// Abre el log del grupo, restaura el estado y empieza a hablar con los compañeros.
    pub fn start(
        config: ClusterConfig,
        mut machine: Box<dyn StateMachine>,
    ) -> Result<Cluster, ClusterError> {
        let ClusterConfig {
            id,
            dir,
            listener,
            identity,
            peers,
            boot,
            tick,
            raft,
            compact_every,
            encryption,
        } = config;
        std::fs::create_dir_all(&dir).map_err(ClusterError::Io)?;
        let a = FileDisk::open(dir.join("raft-a.log")).map_err(ClusterError::Io)?;
        let b = FileDisk::open(dir.join("raft-b.log")).map_err(ClusterError::Io)?;
        let (store, recovered) = LogStore::open_with(a, b, encryption).map_err(ClusterError::Io)?;
        if let Some(snapshot) = &recovered.snapshot {
            machine.restore(&snapshot.data);
        }

        let addr = listener.local_addr().map_err(ClusterError::Io)?;
        listener.set_nonblocking(true).map_err(ClusterError::Io)?;
        let who: Who = peers.iter().map(|p| (p.fingerprint.0, p.id)).collect();
        let allowed = peers.iter().map(|p| p.fingerprint).collect();
        let accept = accept_config(&identity, allowed)?;
        let stop = Arc::new(AtomicBool::new(false));
        let (events, inbox) = mpsc::channel();

        let mut outboxes = BTreeMap::new();
        for peer in &peers {
            let dial = dial_config(&identity, peer.fingerprint)?;
            let (tx, rx) = mpsc::sync_channel(OUTBOX);
            outboxes.insert(peer.id, tx);
            let (addr, stop) = (peer.addr, Arc::clone(&stop));
            thread::spawn(move || send_loop(addr, &dial, &rx, &stop));
        }

        let listening = {
            let (stop, events) = (Arc::clone(&stop), events.clone());
            thread::spawn(move || listen_loop(&listener, &accept, &who, &events, &stop))
        };

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let rng = Rng::new(nanos ^ id.rotate_left(32));
        let core = Core {
            raft: Raft::new(id, boot, raft, recovered, rng),
            store,
            machine,
            outboxes,
            proposals: BTreeMap::new(),
            reads: BTreeMap::new(),
            next_read: 0,
            compact_every,
            compacted: 0,
        };
        let core_stop = Arc::clone(&stop);
        let running = thread::spawn(move || core.run(&inbox, tick, &core_stop));
        Ok(Cluster {
            events,
            stop,
            addr,
            core: Some(running),
            listener: Some(listening),
        })
    }

    /// Donde este nodo escucha a sus compañeros.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    fn ask<T>(&self, event: impl FnOnce(Reply<T>) -> Event) -> Result<T, ClusterError> {
        let (tx, rx) = mpsc::channel();
        self.events
            .send(event(tx))
            .map_err(|_| ClusterError::Stopped)?;
        rx.recv().map_err(|_| ClusterError::Stopped)?
    }

    /// Propone `data` y espera a que esté confirmado y aplicado en este nodo.
    pub fn propose(&self, data: Vec<u8>) -> Result<Index, ClusterError> {
        self.ask(|reply| Event::Propose(data, reply))
    }

    /// Lee el estado de forma linealizable: `query` ve todo lo confirmado antes de
    /// pedirlo. No escribe nada.
    pub fn read<R: Send + 'static>(
        &self,
        query: impl FnOnce(&dyn StateMachine) -> R + Send + 'static,
    ) -> Result<R, ClusterError> {
        let (tx, rx) = mpsc::channel();
        let query: Query = Box::new(move |machine| {
            let _ = tx.send(query(machine));
        });
        self.ask(|reply| Event::Read(query, reply))?;
        rx.recv().map_err(|_| ClusterError::Stopped)
    }

    /// Propone un cambio de miembros y espera a que esté confirmado.
    pub fn change_members(&self, change: ConfChange) -> Result<Index, ClusterError> {
        self.ask(|reply| Event::Conf(change, reply))
    }

    /// Empieza a ceder el liderazgo a `to`.
    pub fn transfer(&self, to: NodeId) -> Result<(), ClusterError> {
        self.ask(|reply| Event::Transfer(to, reply))
    }

    /// Cómo está el nodo ahora.
    pub fn status(&self) -> Result<Status, ClusterError> {
        let (tx, rx) = mpsc::channel();
        self.events
            .send(Event::Status(tx))
            .map_err(|_| ClusterError::Stopped)?;
        rx.recv().map_err(|_| ClusterError::Stopped)
    }

    /// Para el nodo y espera a que sus hilos acaben.
    pub fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for handle in [self.core.take(), self.listener.take()]
            .into_iter()
            .flatten()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        self.halt();
    }
}

struct Core<D> {
    raft: Raft,
    store: LogStore<D>,
    machine: Box<dyn StateMachine>,
    outboxes: BTreeMap<NodeId, SyncSender<Arc<Vec<u8>>>>,
    /// Propuestas que esperan a aplicarse: el término en que se propusieron.
    proposals: BTreeMap<Index, (Term, Reply<Index>)>,
    /// Lecturas que esperan a que una mayoría confirme al líder.
    reads: BTreeMap<u64, (Query, Reply<()>)>,
    next_read: u64,
    compact_every: u64,
    /// Última entrada hasta la que se compactó.
    compacted: Index,
}

impl<D: Disk> Core<D> {
    fn run(mut self, inbox: &Receiver<Event>, tick: Duration, stop: &AtomicBool) {
        self.compacted = self.raft.snapshot_index();
        let mut next_tick = Instant::now() + tick;
        while !stop.load(Ordering::SeqCst) {
            let wait = next_tick.saturating_duration_since(Instant::now());
            match inbox.recv_timeout(wait.min(POLL)) {
                Ok(event) => self.handle(event),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            let now = Instant::now();
            if now >= next_tick {
                self.raft.tick();
                // Un hilo que se quedó sin tiempo no recupera los ticks perdidos: para
                // Raft el reloj solo va más despacio.
                next_tick = now + tick;
            }
            if let Err(e) = self.settle() {
                crate::log::line(&format!(
                    "el log del grupo no se pudo escribir ({e}): el grupo se para en este nodo"
                ));
                break;
            }
        }
        // Quien espera se entera de que ya no habrá respuesta.
        self.proposals.clear();
        self.reads.clear();
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Message(from, msg) => self.raft.step(from, msg),
            Event::Propose(data, reply) => match self.raft.propose(data) {
                Ok(index) => {
                    self.proposals.insert(index, (self.raft.term(), reply));
                }
                Err(e) if self.raft.role() == Role::Leader => {
                    // El líder cede el puesto.
                    let _ = (e, reply.send(Err(ClusterError::Busy)));
                }
                Err(e) => {
                    let _ = reply.send(Err(ClusterError::NotLeader(e.leader)));
                }
            },
            Event::Conf(change, reply) => match self.raft.propose_conf(change) {
                Ok(index) => {
                    self.proposals.insert(index, (self.raft.term(), reply));
                }
                Err(ConfError::NotLeader(e)) => {
                    let _ = reply.send(Err(ClusterError::NotLeader(e.leader)));
                }
                Err(ConfError::Busy) => {
                    let _ = reply.send(Err(ClusterError::Busy));
                }
                Err(ConfError::Invalid) => {
                    let _ = reply.send(Err(ClusterError::Invalid));
                }
            },
            Event::Read(query, reply) => match self.raft.read(self.next_read) {
                Ok(()) => {
                    self.reads.insert(self.next_read, (query, reply));
                    self.next_read += 1;
                }
                Err(ReadError::NotLeader(e)) => {
                    let _ = reply.send(Err(ClusterError::NotLeader(e.leader)));
                }
                Err(ReadError::NotReady) => {
                    let _ = reply.send(Err(ClusterError::Busy));
                }
            },
            Event::Transfer(to, reply) => {
                let _ = reply.send(match self.raft.transfer(to) {
                    Ok(()) => Ok(()),
                    Err(TransferError::NotLeader(e)) => Err(ClusterError::NotLeader(e.leader)),
                    Err(TransferError::Busy) => Err(ClusterError::Busy),
                    Err(TransferError::Invalid) => Err(ClusterError::Invalid),
                });
            }
            Event::Status(reply) => {
                let _ = reply.send(Status {
                    role: self.raft.role(),
                    term: self.raft.term(),
                    leader: self.raft.leader(),
                    commit: self.raft.commit_index(),
                    applied: self.raft.applied_index(),
                    members: self.raft.members().clone(),
                });
            }
        }
    }

    /// Hace lo que Raft pide, en su orden, hasta que no pide más.
    fn settle(&mut self) -> io::Result<()> {
        loop {
            let ready = self.raft.take_ready();
            if ready.is_empty() {
                break;
            }
            if !ready.persist.is_empty() {
                self.store.write(&ready.persist)?;
                self.store.sync()?;
            }
            for (to, msg) in &ready.messages {
                self.send(*to, msg);
            }
            if let Some(snapshot) = &ready.install {
                self.machine.restore(&snapshot.data);
                self.compacted = snapshot.index;
            }
            for (index, entry) in &ready.committed {
                self.apply(*index, entry);
            }
            for read in ready.reads {
                let Some((query, reply)) = self.reads.remove(&read.ctx) else {
                    continue;
                };
                // Lo confirmado hasta su índice ya está aplicado: se aplicó arriba.
                match read.index {
                    Some(_) => {
                        let _ = reply.send(Ok(()));
                        query(self.machine.as_ref());
                    }
                    None => {
                        let _ = reply.send(Err(ClusterError::NotLeader(self.raft.leader())));
                    }
                }
            }
            let applied = self.raft.applied_index();
            if applied >= self.compacted + self.compact_every
                && self.raft.compact(applied, self.machine.snapshot())
            {
                self.compacted = applied;
            }
        }
        if self.raft.role() != Role::Leader {
            // Lo propuesto como líder puede confirmarse todavía o perderse: no se sabe.
            for (_, (_, reply)) in std::mem::take(&mut self.proposals) {
                let _ = reply.send(Err(ClusterError::Unknown));
            }
        }
        Ok(())
    }

    fn apply(&mut self, index: Index, entry: &Entry) {
        // La entrada vacía de un líder nuevo no es de nadie.
        if entry.kind == EntryKind::Normal && !entry.data.is_empty() {
            self.machine.apply(index, &entry.data);
        }
        if let Some((term, reply)) = self.proposals.remove(&index) {
            // En ese índice quedó la entrada propuesta solo si es de aquel término.
            let _ = reply.send(match entry.term == term {
                true => Ok(index),
                false => Err(ClusterError::Unknown),
            });
        }
    }

    fn send(&self, to: NodeId, msg: &Message) {
        let Some(outbox) = self.outboxes.get(&to) else {
            return;
        };
        let bytes = codec::encode(msg);
        if bytes.len() > MAX_MESSAGE {
            crate::log::line(&format!(
                "un mensaje para el nodo {to} ocupa {} bytes y no se envía",
                bytes.len()
            ));
            return;
        }
        match outbox.try_send(Arc::new(bytes)) {
            Ok(()) | Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {}
        }
    }
}

/// `true` si la operación solo agotó su plazo: se repite.
fn timed_out(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// Lee `buf` entero, mirando de vez en cuando si hay que parar. `Ok(false)` si la
/// conexión se cerró limpiamente antes del primer byte.
fn read_full(src: &mut impl Read, buf: &mut [u8], stop: &AtomicBool) -> io::Result<bool> {
    let mut have = 0;
    while have < buf.len() {
        if stop.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match src.read(&mut buf[have..]) {
            Ok(0) if have == 0 => return Ok(false),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => have += n,
            Err(e) if timed_out(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// Lee un mensaje: `longitud u32 | mensaje`. `Ok(None)` si la conexión se cerró entre
/// dos mensajes. Una longitud mayor que [`MAX_MESSAGE`] o un mensaje que no se entiende
/// es un error: la conexión no sigue.
pub fn read_message(src: &mut impl Read, stop: &AtomicBool) -> io::Result<Option<Message>> {
    let mut len = [0; 4];
    if !read_full(src, &mut len, stop)? {
        return Ok(None);
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "mensaje enorme"));
    }
    let mut bytes = vec![0; len];
    if !read_full(src, &mut bytes, stop)? {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    match codec::decode(&bytes) {
        Some(msg) => Ok(Some(msg)),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mensaje ilegible",
        )),
    }
}

/// Escribe un mensaje ya codificado con su longitud delante.
pub fn write_message(dst: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len()).expect("cabe en MAX_MESSAGE");
    dst.write_all(&len.to_le_bytes())?;
    dst.write_all(bytes)?;
    dst.flush()
}

/// Acaba el saludo de TLS, con plazo.
fn handshake<C, S>(conn: &mut C, sock: &mut TcpStream, stop: &AtomicBool) -> io::Result<()>
where
    C: std::ops::DerefMut<Target = rustls::ConnectionCommon<S>>,
{
    let deadline = Instant::now() + IO_TIMEOUT;
    while conn.is_handshaking() {
        if stop.load(Ordering::SeqCst) || Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match conn.complete_io(sock) {
            Ok(_) => {}
            Err(e) if timed_out(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Lleva los mensajes de este nodo a un compañero. Si la conexión cae, la vuelve a
/// abrir; lo que no pudo salir se pierde, y Raft lo repite.
fn send_loop(
    addr: SocketAddr,
    config: &Arc<rustls::ClientConfig>,
    outbox: &Receiver<Arc<Vec<u8>>>,
    stop: &AtomicBool,
) {
    let name = ServerName::try_from("kabidb-node").expect("nombre válido");
    while !stop.load(Ordering::SeqCst) {
        let connected = (|| {
            let mut sock = TcpStream::connect_timeout(&addr, IO_TIMEOUT)?;
            sock.set_nodelay(true)?;
            sock.set_read_timeout(Some(POLL))?;
            sock.set_write_timeout(Some(IO_TIMEOUT))?;
            let mut conn = rustls::ClientConnection::new(Arc::clone(config), name.clone())
                .map_err(io::Error::other)?;
            handshake(&mut conn, &mut sock, stop)?;
            Ok::<_, io::Error>(rustls::StreamOwned::new(conn, sock))
        })();
        let Ok(mut stream) = connected else {
            // Mientras no hay conexión, lo que se acumula ya es viejo.
            while outbox.try_recv().is_ok() {}
            thread::sleep(RETRY);
            continue;
        };
        loop {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            match outbox.recv_timeout(POLL) {
                Ok(bytes) => {
                    if write_message(&mut stream, &bytes).is_err() {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}

/// Atiende a los compañeros que llaman: un hilo por conexión.
fn listen_loop(
    listener: &TcpListener,
    config: &Arc<rustls::ServerConfig>,
    who: &Who,
    events: &Sender<Event>,
    stop: &Arc<AtomicBool>,
) {
    let who = Arc::new(who.clone());
    let live = Arc::new(Mutex::new(Vec::new()));
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((sock, _)) => {
                let (config, who) = (Arc::clone(config), Arc::clone(&who));
                let (events, stop) = (events.clone(), Arc::clone(stop));
                let handle = thread::spawn(move || {
                    let _ = receive(sock, &config, &who, &events, &stop);
                });
                let mut live = live.lock().unwrap_or_else(|e| e.into_inner());
                live.retain(|h: &JoinHandle<()>| !h.is_finished());
                live.push(handle);
            }
            Err(e) if timed_out(&e) => thread::sleep(Duration::from_millis(20)),
            Err(_) => thread::sleep(POLL),
        }
    }
    let handles = std::mem::take(&mut *live.lock().unwrap_or_else(|e| e.into_inner()));
    for handle in handles {
        let _ = handle.join();
    }
}

/// Lee los mensajes de una conexión entrante. El remitente es el dueño del certificado
/// que presentó; si no es de un compañero, el saludo ya falló.
fn receive(
    mut sock: TcpStream,
    config: &Arc<rustls::ServerConfig>,
    who: &Who,
    events: &Sender<Event>,
    stop: &AtomicBool,
) -> io::Result<()> {
    sock.set_nonblocking(false)?;
    sock.set_nodelay(true)?;
    sock.set_read_timeout(Some(POLL))?;
    sock.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut conn = rustls::ServerConnection::new(Arc::clone(config)).map_err(io::Error::other)?;
    handshake(&mut conn, &mut sock, stop)?;
    let from = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|cert| who.get(&Fingerprint::of(cert).0))
        .copied()
        .ok_or(io::ErrorKind::PermissionDenied)?;
    let mut stream = rustls::StreamOwned::new(conn, sock);
    while let Some(msg) = read_message(&mut stream, stop)? {
        if events.send(Event::Message(from, msg)).is_err() {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn framed(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write_message(&mut out, bytes).unwrap();
        out
    }

    #[test]
    fn messages_are_framed_with_their_length() {
        let stop = AtomicBool::new(false);
        let a = Message::TimeoutNow { term: 7 };
        let b = Message::VoteResp {
            term: 8,
            granted: true,
        };
        let encoded = codec::encode(&a);
        let mut wire = framed(&encoded);
        assert_eq!(wire[..4], (encoded.len() as u32).to_le_bytes());
        assert_eq!(wire[4..], encoded[..]);
        wire.extend(framed(&codec::encode(&b)));
        let mut src = Cursor::new(wire);
        assert_eq!(read_message(&mut src, &stop).unwrap(), Some(a));
        assert_eq!(read_message(&mut src, &stop).unwrap(), Some(b));
        // La conexión se cierra entre dos mensajes: no es un error.
        assert_eq!(read_message(&mut src, &stop).unwrap(), None);
    }

    #[test]
    fn a_broken_stream_is_an_error() {
        let stop = AtomicBool::new(false);
        let kind = |wire: Vec<u8>| {
            let mut src = Cursor::new(wire);
            read_message(&mut src, &stop).unwrap_err().kind()
        };
        let good = framed(&codec::encode(&Message::TimeoutNow { term: 7 }));
        // Cortado en la longitud y en el cuerpo.
        assert_eq!(kind(good[..2].to_vec()), io::ErrorKind::UnexpectedEof);
        assert_eq!(kind(good[..4].to_vec()), io::ErrorKind::UnexpectedEof);
        assert_eq!(
            kind(good[..good.len() - 1].to_vec()),
            io::ErrorKind::UnexpectedEof
        );
        // Ilegible.
        assert_eq!(kind(framed(b"basura")), io::ErrorKind::InvalidData);
        assert_eq!(kind(framed(b"")), io::ErrorKind::InvalidData);
        // Una longitud enorme se rechaza sin reservar ni esperar esos bytes.
        let huge = (MAX_MESSAGE as u32 + 1).to_le_bytes().to_vec();
        assert_eq!(kind(huge), io::ErrorKind::InvalidData);
        // La mayor que se admite se intenta leer.
        let most = (MAX_MESSAGE as u32).to_le_bytes().to_vec();
        assert_eq!(kind(most), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn reading_stops_when_asked() {
        let stop = AtomicBool::new(true);
        let good = framed(&codec::encode(&Message::TimeoutNow { term: 7 }));
        let err = read_message(&mut Cursor::new(good), &stop).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }

    /// Lo que se replica: la lista de lo aplicado.
    #[derive(Default)]
    struct Seen(Vec<(Index, Vec<u8>)>);

    impl StateMachine for Seen {
        fn apply(&mut self, index: Index, data: &[u8]) {
            self.0.push((index, data.to_vec()));
        }

        /// Lo aplicado, a la vista.
        fn snapshot(&self) -> Vec<u8> {
            format!("{:?}", self.0).into_bytes()
        }

        fn restore(&mut self, _data: &[u8]) {
            self.0.clear();
        }
    }

    /// El nodo 1 de un grupo de dos, sobre discos simulados, y lo que saldría hacia el
    /// nodo 2.
    fn node() -> (Core<kabi_sim::SimDisk>, Receiver<Arc<Vec<u8>>>) {
        let disks = (kabi_sim::SimDisk::new(), kabi_sim::SimDisk::new());
        let (store, recovered) = LogStore::open(disks.0, disks.1).unwrap();
        let (tx, rx) = mpsc::sync_channel(OUTBOX);
        let raft = Raft::new(
            1,
            Membership::of(&[1, 2]),
            kabi_raft::Config::default(),
            recovered,
            Rng::new(1),
        );
        let core = Core {
            raft,
            store,
            machine: Box::new(Seen::default()),
            outboxes: BTreeMap::from([(2, tx)]),
            proposals: BTreeMap::new(),
            reads: BTreeMap::new(),
            next_read: 0,
            compact_every: 1000,
            compacted: 0,
        };
        (core, rx)
    }

    fn sent(outbox: &Receiver<Arc<Vec<u8>>>) -> Vec<Message> {
        let mut all = Vec::new();
        while let Ok(bytes) = outbox.try_recv() {
            all.push(codec::decode(&bytes).expect("mensaje válido"));
        }
        all
    }

    /// Lo hace líder del término 1, con su primera entrada confirmada.
    fn lead(core: &mut Core<kabi_sim::SimDisk>, outbox: &Receiver<Arc<Vec<u8>>>) {
        for _ in 0..30 {
            core.raft.tick();
        }
        core.settle().unwrap();
        let granted = true;
        core.handle(Event::Message(2, Message::PreVoteResp { term: 1, granted }));
        core.settle().unwrap();
        core.handle(Event::Message(2, Message::VoteResp { term: 1, granted }));
        core.settle().unwrap();
        assert_eq!(core.raft.role(), Role::Leader);
        let ok = Message::AppendResp {
            term: 1,
            seq: 0,
            success: true,
            index: 1,
        };
        core.handle(Event::Message(2, ok));
        core.settle().unwrap();
        assert_eq!(core.raft.commit_index(), 1);
        sent(outbox);
    }

    fn vote(term: Term) -> Message {
        Message::Vote {
            term,
            last_index: 0,
            last_term: 0,
            force: false,
        }
    }

    /// Nada sale hacia los demás antes de estar en disco: si sincronizar falla, el
    /// mensaje no se envía y el grupo se para.
    #[test]
    fn nothing_is_sent_before_it_is_durable() {
        let (mut core, outbox) = node();
        core.handle(Event::Message(2, vote(1)));
        core.settle().unwrap();
        let yes = Message::VoteResp {
            term: 1,
            granted: true,
        };
        assert_eq!(sent(&outbox), vec![yes]);

        let (mut core, outbox) = node();
        core.store.disk_mut().fail_next_sync();
        core.handle(Event::Message(2, vote(1)));
        assert!(core.settle().is_err());
        assert_eq!(sent(&outbox), vec![]);
    }

    /// Una propuesta se responde cuando se aplica; la entrada vacía del líder nuevo no
    /// llega a la máquina de estados.
    #[test]
    fn a_proposal_is_answered_when_applied() {
        let (mut core, outbox) = node();
        lead(&mut core, &outbox);
        let (tx, rx) = mpsc::channel();
        core.handle(Event::Propose(b"v".to_vec(), tx));
        core.settle().unwrap();
        assert!(rx.try_recv().is_err());
        let ok = Message::AppendResp {
            term: 1,
            seq: 0,
            success: true,
            index: 2,
        };
        core.handle(Event::Message(2, ok));
        core.settle().unwrap();
        assert!(matches!(rx.try_recv(), Ok(Ok(2))));
        let applied = format!("{:?}", [(2 as Index, b"v".to_vec())]);
        assert_eq!(core.machine.snapshot(), applied.into_bytes());
        let (tx, rx) = mpsc::channel();
        core.handle(Event::Status(tx));
        let status = rx.try_recv().unwrap();
        assert_eq!(
            (status.role, status.term, status.leader),
            (Role::Leader, 1, Some(1))
        );
        assert_eq!((status.commit, status.applied), (2, 2));
        assert_eq!(status.members, Membership::of(&[1, 2]));
    }

    /// Si otro líder pisa la entrada propuesta, quien la propuso no recibe un sí:
    /// en ese índice se aplicó otra cosa.
    #[test]
    fn an_overwritten_proposal_is_not_confirmed() {
        let (mut core, outbox) = node();
        lead(&mut core, &outbox);
        let (tx, rx) = mpsc::channel();
        core.handle(Event::Propose(b"mia".to_vec(), tx));
        core.settle().unwrap();
        let theirs = Entry {
            term: 2,
            kind: EntryKind::Normal,
            data: b"suya".to_vec(),
        };
        let append = Message::Append {
            term: 2,
            seq: 0,
            prev_index: 1,
            prev_term: 1,
            entries: vec![theirs],
            commit: 2,
        };
        core.handle(Event::Message(2, append));
        core.settle().unwrap();
        assert!(matches!(rx.try_recv(), Ok(Err(ClusterError::Unknown))));
        assert_eq!(core.raft.entry(2).unwrap().data, b"suya");
    }

    /// Al dejar de ser líder, lo propuesto y sin aplicar queda sin saberse, y las
    /// lecturas pendientes dicen quién manda ahora.
    #[test]
    fn stepping_down_answers_what_was_pending() {
        let (mut core, outbox) = node();
        lead(&mut core, &outbox);
        let (tx, proposal) = mpsc::channel();
        core.handle(Event::Propose(b"v".to_vec(), tx));
        let (tx, read) = mpsc::channel();
        let query: Query = Box::new(|_| panic!("no se llega a leer"));
        core.handle(Event::Read(query, tx));
        core.settle().unwrap();
        assert!(proposal.try_recv().is_err() && read.try_recv().is_err());
        // Un latido de un líder del término siguiente, que no pisa nada.
        let beat = Message::Append {
            term: 2,
            seq: 0,
            prev_index: 0,
            prev_term: 0,
            entries: Vec::new(),
            commit: 0,
        };
        core.handle(Event::Message(2, beat));
        core.settle().unwrap();
        assert!(matches!(
            proposal.try_recv(),
            Ok(Err(ClusterError::Unknown))
        ));
        assert!(matches!(
            read.try_recv(),
            Ok(Err(ClusterError::NotLeader(Some(2))))
        ));
        // Ya de seguidor, dice a quién ir.
        let (tx, rx) = mpsc::channel();
        core.handle(Event::Propose(b"w".to_vec(), tx));
        assert!(matches!(
            rx.try_recv(),
            Ok(Err(ClusterError::NotLeader(Some(2))))
        ));
    }

    /// Una lectura se responde cuando el otro confirma que sigue oyendo al líder, y ve
    /// el estado de ese momento.
    #[test]
    fn a_read_runs_once_the_leader_is_confirmed() {
        let (mut core, outbox) = node();
        // Recién elegido, sin nada confirmado de su término, aún no puede.
        for _ in 0..30 {
            core.raft.tick();
        }
        let granted = true;
        core.handle(Event::Message(2, Message::PreVoteResp { term: 1, granted }));
        core.handle(Event::Message(2, Message::VoteResp { term: 1, granted }));
        core.settle().unwrap();
        let (tx, rx) = mpsc::channel();
        core.handle(Event::Read(Box::new(|_| ()), tx));
        assert!(matches!(rx.try_recv(), Ok(Err(ClusterError::Busy))));

        let outbox2 = outbox;
        let ok = |index| Message::AppendResp {
            term: 1,
            seq: 0,
            success: true,
            index,
        };
        core.handle(Event::Message(2, ok(1)));
        core.settle().unwrap();
        sent(&outbox2);
        let (seen_tx, seen) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        let query: Query = Box::new(move |_| seen_tx.send(()).unwrap());
        core.handle(Event::Read(query, tx));
        core.settle().unwrap();
        assert!(rx.try_recv().is_err() && seen.try_recv().is_err());
        let seq = sent(&outbox2)
            .into_iter()
            .find_map(|m| match m {
                Message::Append { seq, .. } => Some(seq),
                _ => None,
            })
            .expect("pregunta al otro");
        let confirm = Message::AppendResp {
            term: 1,
            seq,
            success: true,
            index: 1,
        };
        core.handle(Event::Message(2, confirm));
        core.settle().unwrap();
        assert!(matches!(rx.try_recv(), Ok(Ok(()))));
        assert!(seen.try_recv().is_ok());
    }

    /// Los errores de Raft llegan con su nombre.
    #[test]
    fn refusals_are_reported() {
        let (mut core, outbox) = node();
        lead(&mut core, &outbox);
        let ask = |core: &mut Core<kabi_sim::SimDisk>, event: fn(Reply<()>) -> Event| {
            let (tx, rx) = mpsc::channel();
            core.handle(event(tx));
            rx.try_recv().unwrap()
        };
        let invalid = ask(&mut core, |r| Event::Transfer(1, r));
        assert!(matches!(invalid, Err(ClusterError::Invalid)));
        assert!(matches!(ask(&mut core, |r| Event::Transfer(2, r)), Ok(())));
        let busy = ask(&mut core, |r| Event::Transfer(2, r));
        assert!(matches!(busy, Err(ClusterError::Busy)));
        // Mientras cede el puesto no admite propuestas ni cambios.
        let (tx, rx) = mpsc::channel();
        core.handle(Event::Propose(b"v".to_vec(), tx));
        assert!(matches!(rx.try_recv(), Ok(Err(ClusterError::Busy))));
        let (tx, rx) = mpsc::channel();
        core.handle(Event::Conf(ConfChange::AddLearner(3), tx));
        assert!(matches!(rx.try_recv(), Ok(Err(ClusterError::Busy))));

        let (mut core, outbox) = node();
        lead(&mut core, &outbox);
        let (tx, rx) = mpsc::channel();
        core.handle(Event::Conf(ConfChange::Promote(9), tx));
        assert!(matches!(rx.try_recv(), Ok(Err(ClusterError::Invalid))));

        let (mut core, _outbox) = node();
        let (tx, rx) = mpsc::channel();
        core.handle(Event::Conf(ConfChange::AddLearner(3), tx));
        assert!(matches!(
            rx.try_recv(),
            Ok(Err(ClusterError::NotLeader(None)))
        ));
        let not_leader = ask(&mut core, |r| Event::Transfer(2, r));
        assert!(matches!(not_leader, Err(ClusterError::NotLeader(None))));
        let (tx, rx) = mpsc::channel();
        core.handle(Event::Read(Box::new(|_| ()), tx));
        assert!(matches!(
            rx.try_recv(),
            Ok(Err(ClusterError::NotLeader(None)))
        ));
    }

    #[test]
    fn only_listed_fingerprints_pass() {
        let (a, b) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        assert_ne!(a.fingerprint(), b.fingerprint());
        let pin = pinned(vec![a.fingerprint()]);
        assert!(pin.check(&a.certs[0]).is_ok());
        assert!(pin.check(&b.certs[0]).is_err());
        assert!(pinned(Vec::new()).check(&a.certs[0]).is_err());
        // La clave privada no sale al depurar.
        let shown = format!("{a:?}");
        assert_eq!(shown, format!("Identity({})", a.fingerprint()));
    }
}
