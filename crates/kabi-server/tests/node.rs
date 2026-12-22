//! El nodo en disco, sobre directorios temporales (hito 8a).

use kabi_server::node::{self, MIN_MEMORY, Node, NodeError};
use kabi_sql::{Failure, Outcome};
use kabi_types::Value;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

const PW: &str = "correct horse battery";

/// Directorio temporal que se borra al terminar.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("kabid-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        Dir(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rows(node: &mut Node, sql: &str) -> Vec<String> {
    let mut s = node.engine.session();
    let r = node.engine.execute(&mut s, sql, &[]);
    node.engine.close(s);
    match r {
        Ok(Outcome::Rows { rows, .. }) => rows
            .iter()
            .map(|r| {
                r.iter()
                    .map(|v| match v {
                        Value::Int(n) => n.to_string(),
                        Value::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
                        v => format!("{v:?}"),
                    })
                    .collect::<Vec<_>>()
                    .join("|")
            })
            .collect(),
        other => panic!("{sql}: {other:?}"),
    }
}

fn run(node: &mut Node, sql: &str) {
    let mut s = node.engine.session();
    node.engine
        .execute(&mut s, sql, &[])
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    node.engine.close(s);
}

#[test]
fn init_open_and_reopen() {
    let dir = Dir::new();
    assert!(matches!(
        Node::open(&dir.0, MIN_MEMORY),
        Err(NodeError::NotInitialized(_))
    ));
    assert_eq!(node::init(&dir.0, Some(PW)).unwrap(), None);
    for file in [
        "keys/master.key",
        "data/pages.kdb",
        "data/wal.kdb",
        "data/control.kdb",
        "kabid.lock",
    ] {
        assert!(dir.0.join(file).exists(), "{file}");
    }
    assert_eq!(
        fs::metadata(dir.0.join("keys/master.key")).unwrap().len(),
        32
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &str| fs::metadata(dir.0.join(p)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("keys/master.key"), 0o600);
        assert_eq!(mode("keys"), 0o700);
        assert_eq!(mode("data"), 0o700);
        assert_eq!(mode(""), 0o700);
    }
    // Nunca se inicializa encima de algo.
    assert!(matches!(
        node::init(&dir.0, Some(PW)),
        Err(NodeError::NotEmpty(_))
    ));
    let mut node = Node::open(&dir.0, MIN_MEMORY).unwrap();
    assert_eq!(node.dir(), dir.0);
    // `root` tiene la contraseña que se le dio.
    assert!(node.engine.authenticate("root", "localhost", PW).is_ok());
    assert!(matches!(
        node.engine.authenticate("root", "localhost", ""),
        Err(Failure::Error(e)) if e.code == 1045
    ));
    run(&mut node, "create database app");
    run(
        &mut node,
        "create table app.t (id int primary key, v varchar(20000))",
    );
    run(&mut node, "insert into app.t values (1, 'uno')");
    // Una fila mayor que una página.
    let big = "x".repeat(20_000);
    run(&mut node, &format!("insert into app.t values (2, '{big}')"));
    // Dos servidores sobre el mismo directorio, no.
    assert!(matches!(
        Node::open(&dir.0, MIN_MEMORY),
        Err(NodeError::Locked(_))
    ));
    node.shutdown().unwrap();
    // Tras una parada ordenada todo sigue ahí.
    let mut node = Node::open(&dir.0, MIN_MEMORY).unwrap();
    assert_eq!(
        rows(&mut node, "select id, length(v) from app.t order by id"),
        ["1|3", "2|20000"]
    );
    assert!(node.engine.authenticate("root", "localhost", PW).is_ok());
    // Una caída: se suelta sin parar, con una transacción a medias.
    run(&mut node, "insert into app.t values (3, 'tres')");
    let mut s = node.engine.session();
    node.engine.execute(&mut s, "begin", &[]).unwrap();
    node.engine
        .execute(&mut s, "delete from app.t", &[])
        .unwrap();
    drop(node);
    let mut node = Node::open(&dir.0, MIN_MEMORY).unwrap();
    assert_eq!(
        rows(&mut node, "select id from app.t order by id"),
        ["1", "2", "3"]
    );
    let db = node.engine.database();
    let txn = db.begin().unwrap();
    db.verify(txn).unwrap();
}

#[test]
fn the_root_password() {
    // Sin contraseña se genera una, que solo se ve aquí.
    let dir = Dir::new();
    let generated = node::init(&dir.0, None)
        .unwrap()
        .expect("contraseña generada");
    assert_eq!(generated.len(), 24);
    assert!(generated.bytes().all(|b| b.is_ascii_alphanumeric()));
    let other = Dir::new();
    assert_ne!(node::init(&other.0, None).unwrap().unwrap(), generated);
    let mut node = Node::open(&dir.0, MIN_MEMORY).unwrap();
    assert!(
        node.engine
            .authenticate("root", "localhost", &generated)
            .is_ok()
    );
    // Una contraseña corta no vale, y no deja nada a medias.
    let dir = Dir::new();
    assert!(matches!(
        node::init(&dir.0, Some("corta")),
        Err(NodeError::Password(_))
    ));
    assert!(!dir.0.exists());
    // Comillas y barras llegan tal cual.
    let odd = r"it's a \ strange one";
    assert_eq!(node::init(&dir.0, Some(odd)).unwrap(), None);
    let mut node = Node::open(&dir.0, MIN_MEMORY).unwrap();
    assert!(node.engine.authenticate("root", "localhost", odd).is_ok());
}

#[test]
fn the_master_key_is_required() {
    let dir = Dir::new();
    node::init(&dir.0, Some(PW)).unwrap();
    let mut node = Node::open(&dir.0, MIN_MEMORY).unwrap();
    run(&mut node, "create database app");
    run(
        &mut node,
        "create table app.t (id int primary key, v varchar(40))",
    );
    run(
        &mut node,
        "insert into app.t values (1, 'un secreto muy reconocible')",
    );
    node.shutdown().unwrap();
    // Los datos no están en claro en ningún fichero.
    for file in ["pages.kdb", "wal.kdb", "doublewrite.kdb", "control.kdb"] {
        let bytes = fs::read(dir.0.join("data").join(file)).unwrap();
        let needle = b"secreto muy reconocible";
        assert!(!bytes.windows(needle.len()).any(|w| w == needle), "{file}");
    }
    let key = dir.0.join("keys/master.key");
    let good = fs::read(&key).unwrap();
    // Otra clave: no abre.
    let mut wrong = good.clone();
    wrong[0] ^= 1;
    fs::write(&key, &wrong).unwrap();
    assert!(matches!(
        Node::open(&dir.0, MIN_MEMORY),
        Err(NodeError::Engine(_))
    ));
    // De otro tamaño, o ausente.
    fs::write(&key, &good[..31]).unwrap();
    assert!(matches!(
        Node::open(&dir.0, MIN_MEMORY),
        Err(NodeError::Key(_, _))
    ));
    fs::remove_file(&key).unwrap();
    assert!(matches!(
        Node::open(&dir.0, MIN_MEMORY),
        Err(NodeError::Key(_, _))
    ));
    // Legible por otros usuarios: no arranca hasta que se corrige.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(&key, &good).unwrap();
        for mode in [0o640, 0o604, 0o660] {
            fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(Node::open(&dir.0, MIN_MEMORY), Err(NodeError::Key(_, _))),
                "{mode:o}"
            );
        }
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    // En Windows manda la lista de control de acceso: si deja leer a todos, no arranca.
    #[cfg(windows)]
    {
        use kabi_server::acl;
        use std::process::Command;
        fs::write(&key, &good).unwrap();
        assert_eq!(acl::check(&key).unwrap(), Ok(()));
        assert_eq!(acl::check(&dir.0.join("keys")).unwrap(), Ok(()));
        let icacls = |args: &[&str]| {
            let out = Command::new("icacls.exe")
                .arg(&key)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stdout)
            );
        };
        // `S-1-1-0` es «todos» y `S-1-5-32-545`, los usuarios de la máquina.
        for who in ["*S-1-1-0:R", "*S-1-5-32-545:F"] {
            icacls(&["/grant", who]);
            assert!(acl::check(&key).unwrap().is_err(), "{who}");
            assert!(
                matches!(Node::open(&dir.0, MIN_MEMORY), Err(NodeError::Key(_, _))),
                "{who}"
            );
            acl::restrict(&key, false).unwrap();
            assert_eq!(acl::check(&key).unwrap(), Ok(()));
        }
    }
    fs::write(&key, &good).unwrap();
    // Con la suya, sí; y un fallo al abrir no dejó el directorio bloqueado.
    let mut node = Node::open(&dir.0, MIN_MEMORY).unwrap();
    assert_eq!(
        rows(&mut node, "select v from app.t"),
        ["un secreto muy reconocible"]
    );
}

/// `kabid reset-root`: perder la contraseña de `root` no obliga a perder los datos.
#[test]
fn a_lost_root_password_is_replaced_with_the_server_stopped() {
    use std::time::{Duration, Instant};
    let dir = Dir::new();
    // Donde no hay nodo no se hace nada, ni se crea.
    assert!(matches!(
        node::reset_root(&dir.0, Duration::ZERO, None),
        Err(NodeError::NotInitialized(_))
    ));
    assert!(!dir.0.exists());
    node::init(&dir.0, Some(PW)).unwrap();
    let mut open = Node::open(&dir.0, MIN_MEMORY).unwrap();
    run(&mut open, "create database app");
    run(&mut open, "create table app.t (id int primary key)");
    run(&mut open, "insert into app.t values (1), (2)");
    run(&mut open, &format!("create user ana identified by '{PW}'"));
    run(&mut open, "alter user root@localhost account lock");

    // Con el servidor en marcha, no: ni a la primera ni esperando.
    assert!(matches!(
        node::reset_root(&dir.0, Duration::ZERO, None),
        Err(NodeError::Locked(_))
    ));
    let since = Instant::now();
    assert!(matches!(
        node::reset_root(&dir.0, Duration::from_millis(300), None),
        Err(NodeError::Locked(_))
    ));
    assert!(since.elapsed() >= Duration::from_millis(300));
    assert!(!dir.0.join(node::RESETS).exists());

    // Si el servidor está parando, se le espera.
    let stopping = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        open.shutdown().unwrap();
    });
    let new = node::reset_root(&dir.0, Duration::from_secs(30), None).unwrap();
    stopping.join().unwrap();
    assert_eq!(new.len(), 24);
    assert!(new.chars().all(|c| c.is_ascii_alphanumeric()));

    // La vieja ya no vale, la nueva entra aunque la cuenta estuviera bloqueada, y los
    // datos y las demás cuentas siguen como estaban.
    let mut node = Node::open(&dir.0, MIN_MEMORY).unwrap();
    assert!(node.engine.authenticate("root", "localhost", PW).is_err());
    assert!(node.engine.authenticate("root", "localhost", &new).is_ok());
    assert!(node.engine.authenticate("ana", "localhost", PW).is_ok());
    assert_eq!(
        rows(&mut node, "select id from app.t order by id"),
        ["1", "2"]
    );
    node.shutdown().unwrap();

    // Cada vez sale otra, y cada vez queda apuntado en el nodo.
    let again = node::reset_root(&dir.0, Duration::ZERO, None).unwrap();
    assert_ne!(again, new);
    let noted = fs::read_to_string(dir.0.join(node::RESETS)).unwrap();
    let lines: Vec<&str> = noted.lines().collect();
    assert_eq!(lines.len(), 2, "{noted}");
    for line in lines {
        assert!(
            line.ends_with("Z contraseña de root@localhost restablecida con `kabid reset-root`")
        );
        assert!(!line.contains(&new) && !line.contains(&again));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.0.join(node::RESETS))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // Sin la clave maestra no hay restablecimiento: no cambia nada ni queda apuntado.
    let key = dir.0.join("keys").join("master.key");
    let saved = fs::read(&key).unwrap();
    fs::remove_file(&key).unwrap();
    assert!(matches!(
        node::reset_root(&dir.0, Duration::ZERO, None),
        Err(NodeError::Key(..))
    ));
    assert_eq!(fs::read_to_string(dir.0.join(node::RESETS)).unwrap(), noted);
    fs::write(&key, &saved).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(windows)]
    kabi_server::acl::restrict(&key, false).unwrap();
    let mut node = Node::open(&dir.0, MIN_MEMORY).unwrap();
    assert!(
        node.engine
            .authenticate("root", "localhost", &again)
            .is_ok()
    );
    node.shutdown().unwrap();
}
