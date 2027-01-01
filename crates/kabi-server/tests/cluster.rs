//! Un grupo Raft de tres nodos en esta máquina, con sus ficheros y sus conexiones TLS
//! de verdad.

use kabi_raft::codec;
use kabi_raft::{ConfChange, Index, Membership, Message, Role};
use kabi_server::cluster::{
    Cluster, ClusterConfig, ClusterError, Identity, Peer, StateMachine, Status, accept_config,
    dial_config, read_message, write_message,
};
use kabi_storage::{Encryption, Entropy, LocalMasterKey};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_millis(20);
const PATIENCE: Duration = Duration::from_secs(20);

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kabid-cluster-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Lo que se replica en las pruebas: una lista de valores, en orden.
#[derive(Clone, Default)]
struct List(Arc<Mutex<Vec<Vec<u8>>>>);

impl List {
    fn values(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().clone()
    }
}

fn encode(values: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for v in values {
        out.extend_from_slice(&(v.len() as u32).to_le_bytes());
        out.extend_from_slice(v);
    }
    out
}

impl StateMachine for List {
    fn apply(&mut self, _index: Index, data: &[u8]) {
        self.0.lock().unwrap().push(data.to_vec());
    }

    fn snapshot(&self) -> Vec<u8> {
        encode(&self.values())
    }

    fn restore(&mut self, mut data: &[u8]) {
        let mut values = Vec::new();
        while !data.is_empty() {
            let len = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
            values.push(data[4..4 + len].to_vec());
            data = &data[4 + len..];
        }
        *self.0.lock().unwrap() = values;
    }
}

/// Tres nodos (1, 2 y 3) que se conocen, cada uno con su carpeta y su certificado.
struct Group {
    dir: PathBuf,
    addrs: Vec<SocketAddr>,
    prints: Vec<kabi_wire::tls::Fingerprint>,
    certs: Vec<(PathBuf, PathBuf)>,
    nodes: Vec<Option<Cluster>>,
    lists: Vec<List>,
    compact_every: u64,
    encrypted: bool,
}

fn bind(addr: SocketAddr) -> TcpListener {
    let until = Instant::now() + PATIENCE;
    loop {
        match TcpListener::bind(addr) {
            Ok(l) => return l,
            Err(e) if Instant::now() > until => panic!("no se puede escuchar en {addr}: {e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

impl Group {
    fn new(name: &str, compact_every: u64) -> Group {
        Group::with(name, compact_every, true)
    }

    fn with(name: &str, compact_every: u64, encrypted: bool) -> Group {
        let dir = temp(name);
        std::fs::create_dir_all(&dir).unwrap();
        let mut group = Group {
            dir,
            addrs: Vec::new(),
            prints: Vec::new(),
            certs: Vec::new(),
            nodes: Vec::new(),
            lists: Vec::new(),
            compact_every,
            encrypted,
        };
        let mut listeners = Vec::new();
        for n in 0..3 {
            let listener = bind("127.0.0.1:0".parse().unwrap());
            group.addrs.push(listener.local_addr().unwrap());
            listeners.push(listener);
            // El certificado vive en disco, como en un nodo de verdad, para que un
            // reinicio lo vuelva a cargar.
            let made = rcgen::generate_simple_self_signed(vec!["kabidb-node".into()]).unwrap();
            let cert = group.dir.join(format!("node{n}.crt"));
            let key = group.dir.join(format!("node{n}.key"));
            std::fs::write(&cert, made.cert.pem()).unwrap();
            std::fs::write(&key, made.signing_key.serialize_pem()).unwrap();
            let identity = Identity::load(&cert, &key).unwrap();
            group.prints.push(identity.fingerprint());
            group.certs.push((cert, key));
            group.nodes.push(None);
            group.lists.push(List::default());
        }
        for (n, listener) in listeners.into_iter().enumerate() {
            group.start_on(n, listener);
        }
        group
    }

    fn peers(&self, n: usize) -> Vec<Peer> {
        (0..3)
            .filter(|&p| p != n)
            .map(|p| Peer {
                id: p as u64 + 1,
                addr: self.addrs[p],
                fingerprint: self.prints[p],
            })
            .collect()
    }

    fn start_on(&mut self, n: usize, listener: TcpListener) {
        let (cert, key) = &self.certs[n];
        // Cada arranque estrena lista: lo que tenga sale del disco, no de la memoria.
        self.lists[n] = List::default();
        let config = ClusterConfig {
            id: n as u64 + 1,
            dir: self.dir.join(format!("node{n}")),
            listener,
            identity: Identity::load(cert, key).unwrap(),
            peers: self.peers(n),
            boot: Membership::of(&[1, 2, 3]),
            tick: TICK,
            raft: kabi_raft::Config::default(),
            compact_every: self.compact_every,
            encryption: self.encryption(n),
        };
        let machine = Box::new(self.lists[n].clone());
        self.nodes[n] = Some(Cluster::start(config, machine).unwrap());
    }

    /// Cada nodo cifra su log con su propia clave maestra.
    fn encryption(&self, n: usize) -> Encryption {
        if !self.encrypted {
            return Encryption::Off;
        }
        Encryption::On {
            master: Arc::new(LocalMasterKey::new("nodo", [n as u8 + 1; 32])),
            entropy: Entropy::System,
        }
    }

    /// `true` si en los ficheros del log de algún nodo se lee `needle`.
    fn on_disk(&self, needle: &[u8]) -> bool {
        (0..3).any(|n| {
            ["raft-a.log", "raft-b.log"].iter().any(|file| {
                let path = self.dir.join(format!("node{n}")).join(file);
                let bytes = std::fs::read(path).unwrap_or_default();
                bytes.windows(needle.len()).any(|w| w == needle)
            })
        })
    }

    fn start(&mut self, n: usize) {
        let listener = bind(self.addrs[n]);
        self.start_on(n, listener);
    }

    fn stop(&mut self, n: usize) {
        self.nodes[n].take().expect("en marcha").stop();
    }

    fn node(&self, n: usize) -> &Cluster {
        self.nodes[n].as_ref().expect("en marcha")
    }

    fn status(&self, n: usize) -> Status {
        self.node(n).status().unwrap()
    }

    /// Espera a que haya un líder que los nodos en marcha reconocen, y dice cuál.
    fn leader(&self) -> usize {
        let until = Instant::now() + PATIENCE;
        loop {
            let up: Vec<usize> = (0..3).filter(|&n| self.nodes[n].is_some()).collect();
            let leaders: Vec<usize> = up
                .iter()
                .copied()
                .filter(|&n| self.status(n).role == Role::Leader)
                .collect();
            if let [leader] = leaders[..] {
                let id = Some(leader as u64 + 1);
                if up.iter().all(|&n| self.status(n).leader == id) {
                    return leader;
                }
            }
            assert!(Instant::now() < until, "no hay líder");
            std::thread::sleep(TICK);
        }
    }

    /// Propone en el líder, repitiendo mientras el líder cambia o no está listo.
    fn propose(&self, value: &[u8]) -> Index {
        let until = Instant::now() + PATIENCE;
        loop {
            let leader = self.leader();
            match self.node(leader).propose(value.to_vec()) {
                Ok(index) => return index,
                Err(ClusterError::NotLeader(_) | ClusterError::Busy) => {}
                Err(e) => panic!("{e}"),
            }
            assert!(Instant::now() < until, "no se pudo proponer");
            std::thread::sleep(TICK);
        }
    }

    /// Espera a que el nodo tenga exactamente esos valores.
    fn wait_for(&self, n: usize, values: &[Vec<u8>]) {
        let until = Instant::now() + PATIENCE;
        while self.lists[n].values() != values {
            assert!(
                Instant::now() < until,
                "el nodo {n} tiene {} valores y se esperaban {}",
                self.lists[n].values().len(),
                values.len()
            );
            std::thread::sleep(TICK);
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.nodes.clear();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn values(range: std::ops::Range<u32>) -> Vec<Vec<u8>> {
    range.map(|i| format!("valor {i}").into_bytes()).collect()
}

#[test]
fn three_nodes_replicate_and_read() {
    let group = Group::new("replicate", 1000);
    let leader = group.leader();
    let follower = (leader + 1) % 3;
    let all = values(0..10);
    for v in &all {
        group.propose(v);
    }
    for n in 0..3 {
        group.wait_for(n, &all);
    }
    // La lectura ve todo lo propuesto, sin escribir nada.
    let leader = group.leader();
    let commit = group.status(leader).commit;
    let seen = group.node(leader).read(|m| m.snapshot()).unwrap();
    assert_eq!(seen, encode(&all));
    assert_eq!(group.status(leader).commit, commit);

    // Un seguidor dice quién es el líder, para proponer y para leer.
    let id = leader as u64 + 1;
    let follower = if follower == leader {
        (leader + 1) % 3
    } else {
        follower
    };
    match group.node(follower).propose(b"x".to_vec()) {
        Err(ClusterError::NotLeader(Some(l))) => assert_eq!(l, id),
        other => panic!("{other:?}"),
    }
    match group.node(follower).read(|_| ()) {
        Err(ClusterError::NotLeader(Some(l))) => assert_eq!(l, id),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_group_survives_losing_its_leader() {
    let mut group = Group::new("failover", 1000);
    let mut all = values(0..5);
    for v in &all {
        group.propose(v);
    }
    let old = group.leader();
    let term = group.status(old).term;
    group.stop(old);
    let new = group.leader();
    assert_ne!(new, old);
    assert!(group.status(new).term > term);
    for v in values(5..10) {
        group.propose(&v);
        all.push(v);
    }
    // El que cayó vuelve con lo que tenía en disco y se pone al día.
    group.start(old);
    for n in 0..3 {
        group.wait_for(n, &all);
    }
    assert_eq!(group.status(old).members, Membership::of(&[1, 2, 3]));
}

#[test]
fn a_restart_recovers_from_disk() {
    let mut group = Group::new("restart", 4);
    let all = values(0..30);
    for v in &all {
        group.propose(v);
    }
    for n in 0..3 {
        group.wait_for(n, &all);
    }
    for n in 0..3 {
        group.stop(n);
    }
    for n in 0..3 {
        group.start(n);
        // Antes de hablar con nadie ya tiene lo de su instantánea.
        assert!(group.lists[n].values().len() >= 24, "nodo {n}");
    }
    let more = b"despues".to_vec();
    group.propose(&more);
    let mut all = all;
    all.push(more);
    for n in 0..3 {
        group.wait_for(n, &all);
    }
}

/// Lo replicado no se lee en los ficheros del log, ni antes ni después de compactar, y
/// un nodo no abre su log con otra clave maestra.
#[test]
fn the_log_on_disk_is_encrypted() {
    let plain = Group::with("plain", 4, false);
    plain.propose(b"valor a la vista");
    for n in 0..3 {
        plain.wait_for(n, &[b"valor a la vista".to_vec()]);
    }
    assert!(plain.on_disk(b"valor a la vista"));
    drop(plain);

    let mut group = Group::new("sealed", 4);
    let mut all = Vec::new();
    for i in 0..10 {
        let value = format!("valor a la vista {i}").into_bytes();
        group.propose(&value);
        all.push(value);
        assert!(!group.on_disk(b"valor a la vista"), "tras {i}");
    }
    for n in 0..3 {
        group.wait_for(n, &all);
    }
    assert!(!group.on_disk(b"valor a la vista"));

    // Con la clave maestra de otro nodo, el log no se abre.
    group.stop(0);
    let (cert, key) = &group.certs[0];
    let config = ClusterConfig {
        id: 1,
        dir: group.dir.join("node0"),
        listener: bind(group.addrs[0]),
        identity: Identity::load(cert, key).unwrap(),
        peers: group.peers(0),
        boot: Membership::of(&[1, 2, 3]),
        tick: TICK,
        raft: kabi_raft::Config::default(),
        compact_every: 4,
        encryption: group.encryption(1),
    };
    match Cluster::start(config, Box::new(List::default())) {
        Err(ClusterError::Io(e)) => assert!(e.to_string().contains("su clave no se abre"), "{e}"),
        other => panic!("{other:?}"),
    }
    group.start(0);
    group.wait_for(0, &all);
}

#[test]
fn a_node_that_fell_behind_gets_the_snapshot() {
    let mut group = Group::new("snapshot", 4);
    group.propose(b"primero");
    let leader = group.leader();
    let late = (leader + 1) % 3;
    group.stop(late);
    // Pierde su disco: vuelve vacío.
    std::fs::remove_dir_all(group.dir.join(format!("node{late}"))).unwrap();
    let mut all = vec![b"primero".to_vec()];
    for v in values(0..30) {
        group.propose(&v);
        all.push(v);
    }
    group.start(late);
    assert!(group.lists[late].values().is_empty());
    group.wait_for(late, &all);
}

#[test]
fn the_leader_hands_over_and_members_change() {
    let group = Group::new("handover", 1000);
    group.propose(b"v");
    let old = group.leader();
    let to = (old + 1) % 3;
    let until = Instant::now() + PATIENCE;
    while group.status(to).role != Role::Leader {
        match group.node(old).transfer(to as u64 + 1) {
            Ok(()) | Err(ClusterError::Busy | ClusterError::NotLeader(_)) => {}
            Err(e) => panic!("{e}"),
        }
        assert!(Instant::now() < until, "no cedió el liderazgo");
        std::thread::sleep(TICK);
    }
    assert_eq!(group.leader(), to);
    assert!(matches!(
        group.node(to).transfer(to as u64 + 1),
        Err(ClusterError::Invalid)
    ));

    // Sale un miembro y vuelve a entrar sin voto.
    let out = old as u64 + 1;
    let until = Instant::now() + PATIENCE;
    loop {
        match group.node(to).change_members(ConfChange::Remove(out)) {
            Ok(_) => break,
            Err(ClusterError::Busy) => {}
            Err(e) => panic!("{e}"),
        }
        assert!(Instant::now() < until);
        std::thread::sleep(TICK);
    }
    let rest: Vec<u64> = (1..=3).filter(|&id| id != out).collect();
    assert_eq!(group.status(to).members, Membership::of(&rest));
    assert!(matches!(
        group.node(to).change_members(ConfChange::Promote(out)),
        Err(ClusterError::Invalid)
    ));
    group
        .node(to)
        .change_members(ConfChange::AddLearner(out))
        .unwrap();
    let members = group.status(to).members;
    assert!(members.learners.contains(&out) && !members.voters.contains(&out));
    group.propose(b"w");
    group.wait_for(old, &[b"v".to_vec(), b"w".to_vec()]);
}

/// Abre una conexión TLS con `identity` al nodo que escucha en `addr`, esperando el
/// certificado `expected`.
fn dial(
    identity: &Identity,
    addr: SocketAddr,
    expected: kabi_wire::tls::Fingerprint,
) -> std::io::Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    let config = dial_config(identity, expected).unwrap();
    let name = rustls::pki_types::ServerName::try_from("kabidb-node").unwrap();
    let mut conn = rustls::ClientConnection::new(config, name).unwrap();
    let mut sock = TcpStream::connect(addr)?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    Ok(rustls::StreamOwned::new(conn, sock))
}

/// Un desconocido no puede hablarle al grupo: su mensaje no llega a Raft.
#[test]
fn a_stranger_is_not_heard() {
    let group = Group::new("stranger", 1000);
    let leader = group.leader();
    let before = group.status(leader);
    let stranger = Identity::generate().unwrap();
    let forged = codec::encode(&Message::Vote {
        term: before.term + 100,
        last_index: u64::MAX,
        last_term: u64::MAX,
        force: true,
    });
    // En TLS 1.3 quien llama acaba su saludo antes de que el otro mire su certificado:
    // el rechazo le llega después, al leer.
    let refused = match dial(&stranger, group.addrs[leader], group.prints[leader]) {
        Err(_) => true,
        Ok(mut stream) => {
            let _ = write_message(&mut stream, &forged);
            let mut byte = [0];
            !matches!(stream.read(&mut byte), Ok(1))
        }
    };
    assert!(refused);
    std::thread::sleep(20 * TICK);
    let after = group.status(leader);
    assert_eq!((after.role, after.term), (Role::Leader, before.term));

    // El mismo mensaje de un compañero sí llega: lo que falla es quién lo envía.
    let peer = (leader + 1) % 3;
    let (cert, key) = &group.certs[peer];
    let known = Identity::load(cert, key).unwrap();
    let mut stream = dial(&known, group.addrs[leader], group.prints[leader]).unwrap();
    write_message(&mut stream, &forged).unwrap();
    let until = Instant::now() + PATIENCE;
    while group.status(leader).term == before.term {
        assert!(Instant::now() < until, "el mensaje del compañero no llegó");
        std::thread::sleep(TICK);
    }
}

/// Quien llama no habla con un nodo que no presenta el certificado esperado.
#[test]
fn a_node_with_another_certificate_is_not_trusted() {
    let group = Group::new("impostor", 1000);
    let (cert, key) = &group.certs[1];
    let me = Identity::load(cert, key).unwrap();
    // Se espera la huella del nodo 2 y contesta el nodo 0.
    assert!(dial(&me, group.addrs[0], group.prints[2]).is_err());
    assert!(dial(&me, group.addrs[0], group.prints[0]).is_ok());
}

fn algorithms() -> rustls::crypto::WebPkiSupportedAlgorithms {
    rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms
}

/// Un cliente que no mira el certificado del servidor: solo para probar qué acepta el
/// servidor.
#[derive(Debug)]
struct Anyone(rustls::crypto::WebPkiSupportedAlgorithms);

impl rustls::client::danger::ServerCertVerifier for Anyone {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// Entre nodos solo TLS 1.3, y sin certificado de cliente no hay conexión.
#[test]
fn only_mutual_tls_1_3() {
    let server = Identity::generate().unwrap();
    // El certificado del cliente, también a mano: para presentarlo con TLS 1.2.
    let dir = temp("tls13");
    std::fs::create_dir_all(&dir).unwrap();
    let made = rcgen::generate_simple_self_signed(vec!["kabidb-node".into()]).unwrap();
    std::fs::write(dir.join("c.crt"), made.cert.pem()).unwrap();
    std::fs::write(dir.join("c.key"), made.signing_key.serialize_pem()).unwrap();
    let client = Identity::load(&dir.join("c.crt"), &dir.join("c.key")).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let accept = accept_config(&server, vec![client.fingerprint()]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let serving = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut heard = Vec::new();
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut conn = rustls::ServerConnection::new(Arc::clone(&accept)).unwrap();
                let shook = (|| {
                    while conn.is_handshaking() {
                        conn.complete_io(&mut sock)?;
                    }
                    Ok::<_, std::io::Error>(())
                })();
                if shook.is_err() {
                    heard.push(None);
                    continue;
                }
                let mut stream = rustls::StreamOwned::new(conn, sock);
                heard.push(read_message(&mut stream, &stop).ok().flatten());
            }
            heard
        })
    };

    let provider = || Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let name = || rustls::pki_types::ServerName::try_from("kabidb-node").unwrap();
    let attempt = |config: Arc<rustls::ClientConfig>| {
        let mut conn = rustls::ClientConnection::new(config, name()).unwrap();
        let mut sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let shook = (|| {
            while conn.is_handshaking() {
                conn.complete_io(&mut sock)?;
            }
            Ok::<_, std::io::Error>(())
        })();
        let mut stream = rustls::StreamOwned::new(conn, sock);
        if shook.is_ok() {
            let bytes = codec::encode(&Message::TimeoutNow { term: 1 });
            let _ = write_message(&mut stream, &bytes);
            let _ = stream.flush();
        }
        // Espera a que el otro lado cierre.
        let mut byte = [0];
        let _ = stream.read(&mut byte);
    };

    // 1: TLS 1.2 con el certificado bueno: lo único que falla es la versión.
    let good = dial_config(&client, server.fingerprint()).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let old = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Anyone(algorithms())))
        .with_client_auth_cert(vec![made.cert.der().clone()], key.into())
        .unwrap();
    attempt(Arc::new(old));
    // 2: TLS 1.3 sin certificado de cliente.
    let bare = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Anyone(algorithms())))
        .with_no_client_auth();
    attempt(Arc::new(bare));
    // 3: como debe ser.
    attempt(good);

    let heard = serving.join().unwrap();
    assert_eq!(
        heard,
        vec![None, None, Some(Message::TimeoutNow { term: 1 })]
    );
}
