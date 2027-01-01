# KabiDB Engine

Motor de base de datos distribuido en **Rust**, compatible con **MySQL 8.4 LTS**, con HA
mediante multi-Raft. Repositorio **público**, licencia **Apache 2.0**. El cliente de escritorio
(KabiDB, Tauri) vive en un repo privado aparte y depende solo de `kabi-client`.

## Estructura

Workspace de Cargo; un crate por capa en `crates/`. Las dependencias bajan de capa, nunca suben:

`kabi-server` → `kabi-agent` → `kabi-proc` → `kabi-sql` → `kabi-catalog` → `kabi-txn` → `kabi-raft` → `kabi-storage` → `kabi-types`

`kabi-expr` (expresiones) solo depende de `kabi-types`; lo usan `kabi-catalog` (para
`CHECK`) y `kabi-sql`, que lo reexporta como `kabi_sql::expr`.

`kabi-wire` solo depende de `kabi-types`, y `kabi-client` de esos dos (más `rustls`). `kabi-env` define las interfaces
de disco, reloj y aleatoriedad; `kabi-sim` y `kabi-runtime` las implementan y solo dependen
de `kabi-env`.

## Reglas

- Todo el código de E/S, red, reloj y aleatoriedad pasa por las interfaces de `kabi-env`,
  para poder ejecutarlo en simulación determinista. Nada de `HashMap` con orden aleatorio
  ni relojes del sistema en la lógica: usar `BTreeMap` y el `Rng` con semilla.
- Los protocolos (Raft, transacciones) se escriben como máquinas de estados sin E/S.
- Un cambio en Raft exige pasar 10.000 semillas:
  `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-raft --test simulation`.
  En Raft, los miembros vigentes son los de la última entrada de configuración del log,
  esté confirmada o no; los votos y las confirmaciones solo cuentan de quien vota
  (`Membership::has_quorum`). Un nodo nunca tira entradas que pueden estar confirmadas:
  una instantánea solo sustituye al log si este no enlaza con ella. El `LogStore`
  alterna entre dos ficheros y una generación sin sello no vale.
  Una lectura (`Raft::read`) solo se responde con respuestas de una mayoría a su ronda
  (`seq`) o a una posterior, del mismo término; nunca por reloj. `force` en `Vote` solo
  salta el plazo del líder pegajoso, no las reglas del voto.
  Entre nodos (`kabi-server::cluster`): TLS 1.3 mutuo con huellas fijadas, y el
  remitente de un mensaje es el dueño del certificado de la conexión, no un campo del
  mensaje. `codec::decode` no reserva memoria por una longitud o una cuenta que llega de
  la red. El hilo del grupo sincroniza antes de enviar y se para si no puede.
  En el `LogStore`, el CRC de cada registro cubre su generación (registros de otra no
  valen) y, cifrado, la autenticación cubre generación y offset. CRC mal es una caída
  (final del log); CRC bien y autenticación mal es manipulación y el log no se abre.
  Un cambio en el buffer manager, lo mismo con
  `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-storage --test buffer_sim`, y uno en
  el B+tree (o en el buffer manager) también con `--test btree_sim`. Un cambio en
  transacciones o MVCC: `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-txn --test txn_sim`.
  Un cambio en el catálogo, el DDL, el formato de filas o los índices (o en transacciones):
  `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-catalog --test catalog_sim`, y si
  toca el DML o las claves foráneas, también con `--test fk_sim`.
  Si se cambia el simulador, comprobar que sigue detectando fallos inyectados a mano.
- Réplicas (`kabi-txn/src/local/repl.rs`, `batch.rs`): lo que se replica es el lote de
  cada transacción, nunca páginas ni claves de un nodo. Por encima de `kabi-txn` un
  árbol se nombra con `TreeId` y una clave de esquema con `KeyRef`; nada que se guarde
  en una fila puede nombrar una página (`PageId`) ni una clave local (`KeyId`), porque
  esa fila llega a otros nodos. Todo identificador sale de `TxnManager::tick`, que le
  pone el número del nodo. `apply` recibe todas las entradas confirmadas, en orden; el
  índice aplicado va en la misma mini-transacción que el estado de la transacción; una
  réplica escribe con el identificador de la transacción de origen y antes deshace lo
  que de ella hubiera quedado a medias. La primera entrada de un término nuevo aborta
  lo local (`fence`). Un lote llega de otros nodos: `Batch::decode` no reserva memoria
  por una longitud sin comprobar. Toda escritura nueva del gestor tiene que salir en
  el lote (`batch_of`) y aplicarse en `replay`. Un cambio aquí:
  `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-txn --test repl_sim`, además de la
  `txn_sim`, y `cargo test -p kabi-catalog --test replication`.
- Un cambio en lo que el gestor de transacciones guarda en disco sube `local::FORMAT`:
  un almacén de otro formato no se abre ni se toca.
- En cada pieza de diseño, partir de la mejor estrategia conocida de Oracle, SQL Server,
  MySQL/InnoDB e IBM Db2 (y de la investigación reciente), y dejar escrito de dónde viene.
- Diseñar la base de datos que Claude habría querido usar: errores que dicen qué pasó y
  qué hacer, operaciones que se pueden reintentar o deshacer (papelera, `AS OF`,
  `commit_ts` tras un commit dudoso), y nada que se pierda en silencio. Ver la sección
  "La base de datos que Claude querría usar" del documento de diseño.
- Ninguna página puede perderse: lo que se crea en una transacción se libera si aborta, y
  las simulaciones comprueban que cada página está en un árbol vivo o en la lista libre.
- `crates/kabi-types/src/uca_0900.bin` se genera con `tools/gen_uca.py` a partir de la
  DUCET 9.0.0 (licencia de datos de Unicode, ver `NOTICE`); no se edita a mano.
- Todo lo que llega a disco (páginas, doublewrite, log, control) pasa por `kabi-storage::crypt`
  y va autenticado. Nada de criptografía propia: solo primitivas de `aws-lc-rs`. Los nonces y
  las claves salen de `crypt::Entropy` (`System` en producción); nunca del `Rng` xoshiro, que
  no es criptográfico. Un dato autenticado que no cuadra es `Error::Tampered` y no se repara
  solo. Un cambio en un formato de disco exige los tests de `tests/encryption.rs` y la
  `btree_sim` con 10.000 semillas (que incluye el atacante y el forense).
- Cada árbol de usuario se crea con `BTree::create_keyed` / `TxnManager::create_tree` bajo la
  clave de su esquema; `BTree::create` (clave del sistema) solo para árboles del sistema y del
  catálogo. Nada que dependa de una tabla se guarda fuera de su árbol sin sellarlo con su clave
  (`Store::seal_value`), o sobreviviría a su borrado.
- Una sentencia que escribe varias filas o tablas (cascadas incluidas) va dentro de
  `Database::statement`: si falla, se deshace solo ella. Toda escritura nueva en el
  almacén de versiones debe poder deshacerse con `TxnManager::rollback_to` (filas, árboles,
  claves), de lo más nuevo a lo más viejo.
- Una expresión viene del usuario: se analiza con `kabi_expr::parse` (límites de
  texto y anidamiento) y se enlaza antes de evaluarla. Los hilos que analizan, enlazan o
  evalúan expresiones se crean con `expr::STACK_SIZE` de pila. Una función nueva entra en
  `Func` (nombre, aridad, determinismo), en `codec::FUNCS` al final (nunca reordenar) y en
  la `expr_sim`, y su traducción en `kabi-catalog/src/dialect.rs` (o un motivo para no
  traducirla); un cambio en el formato serializado sube `FORMAT_VERSION`. Un cambio en
  expresiones: `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-expr --test expr_sim`.
- Las sentencias se analizan con `kabi_sql::parse` (una sola; `parse_all` solo si el
  cliente pidió varias). El analizador de expresiones es el de `kabi-expr`, compartido
  por el dialecto `Sql`: lo que solo vale en una sentencia (subconsultas, agregados,
  variables, marcadores, nombres calificados) es un nodo `Ext` y nunca llega al
  catálogo. Sintaxis de MySQL que aún no se implementa: error 1235, nunca aceptarla e
  ignorarla. Toda forma nueva del árbol entra en `print.rs` (el texto normalizado tiene
  que volver al mismo árbol) y en el generador de `sql_sim`. Un cambio en el
  analizador: `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-sql --test sql_sim`.
- Las sentencias se ejecutan con `kabi_sql::Engine::execute`, dentro de un punto de
  guardado: si fallan se deshacen enteras. Una espera (`Failure::Wait`) deshace la
  sentencia y quien llama la repite. El acceso por índice (`exec/access.rs`) solo tiene
  que leer un superconjunto de las filas: el `WHERE` entero se vuelve a evaluar sobre
  cada una, y un `UPDATE`, un `DELETE` o un `SELECT ... FOR UPDATE` lo evalúan otra vez
  sobre la última versión de la fila ya bloqueada. Un cambio en la ejecución:
  `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-sql --test exec_sim`.
- Una consulta se planifica una vez (`exec/query.rs`) y cada expresión se evalúa sobre
  la fila de su operador seguida del entorno: la fila de la consulta de fuera, o la del
  lado izquierdo de un `JOIN`. Los nombres internos (`\0o3`, `\0e1`...) llevan la
  posición. `reach` dice hasta dónde del entorno llega un plan: solo lo que tiene
  `reach == 0` se puede ejecutar una vez y guardar. Una condición del `WHERE` nunca baja
  al lado que un `JOIN` externo rellena con `NULL`.
- El optimizador (`exec/access.rs`, `exec/query/order.rs`) solo decide cómo se leen las
  filas, nunca cuáles salen: un índice o una tabla hash dan candidatas y el filtro
  entero se evalúa sobre cada una. Una clave solo vale si comparar valores equivale a
  comparar claves de índice (`access::fits`); una que no cabe en el tipo de su columna
  hace que esa ejecución lea la tabla entera. Las estadísticas (`ANALYZE TABLE`,
  registro `H` del catálogo) solo cambian el coste estimado: un plan no puede depender
  de que sean exactas. Los grupos de tablas con `JOIN` interno se reordenan; sus
  columnas salen siempre en el orden escrito (`Node::Project`).
- Lo que una consulta lee de un `WITH` (`exec/query/with.rs`) se planifica donde se
  define y todas sus referencias comparten el plan y las filas. La tabla de trabajo de
  una expresión recursiva (`Src::Work`) cambia en cada vuelta: nada que se lea de ella
  se guarda (ni sus filas ni su tabla hash), y solo se puede nombrar una vez, en el
  `FROM` de la parte recursiva.
- Las funciones de ventana (`exec/query/window.rs`) se calculan después de `HAVING` y
  añaden columnas a la fila, sin cambiar el orden de las filas. Solo se admiten
  mientras se resuelven la lista de selección y el `ORDER BY` (`Q::windows`); en
  cualquier otro sitio, 3593. Un bucle por fila que recalcula un marco llama a `tick`.
- Un `UPDATE` o un `DELETE` de varias tablas, o de una con subconsultas, va por el
  planificador (`exec/query/write.rs`): las lecturas de las tablas que se escriben
  bloquean cada fila y dan su última versión (`Scan::lock`), se calcula todo antes de
  escribir nada y cada fila se escribe una vez. Pide `SELECT` sobre lo que lee y el
  permiso de escritura sobre cada tabla que escribe (`auth::need_table`). El de una
  tabla sin subconsultas sigue por el camino corto de `exec/dml.rs`.
- `sql_safe_updates` mira las condiciones (`access::keyed`, `Scan::by_key`), nunca el
  acceso elegido: el plan depende del coste, y un error no puede depender del plan.
- Las variables de sistema están todas en `exec/vars.rs`. Una variable o un valor que
  cambiaría una semántica que el motor no tiene se rechaza (1193, 1235); si aún no
  tiene efecto, se acepta con un aviso. `foreign_key_checks = 0` pasa por
  `exec::unchecked`: antes de escribir marca como no fiables las claves foráneas de la
  tabla y las que apuntan a ella (`Database::distrust_foreign_keys`). Las tablas de
  `information_schema` (`exec/show.rs`) se calculan del catálogo al planificar y son de
  solo lectura.
- Los desbordamientos aritméticos son pánicos también en release
  (`overflow-checks = true`): donde un valor puede dar la vuelta se usa aritmética
  comprobada o se acota antes.
- En `kabi-wire`, lo que llega es de un cliente que puede no estar autenticado: se lee
  solo con `codec::Reader`, que nunca pasa del final del mensaje, y ninguna longitud
  recibida reserva memoria antes de comprobar que sus bytes están. Cada mensaje tiene
  `encode` y `decode`, y entra en `wire_sim`. Un cambio en el códec:
  `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-wire --test wire_sim`.
- Permisos (`exec/auth.rs`): una tabla solo se abre con `bind::table_of`, que pide el
  permiso que la sentencia necesita; código nuevo que llegue a una tabla por otro camino
  (el DDL lo hace por nombre) tiene que llamar antes a `auth::need_table` o
  `auth::need_schema`. Sin ningún permiso sobre una tabla el error es el de tabla
  inexistente (1146), nunca uno que revele que existe. Una contraseña no se guarda, no
  se imprime (`ast::Secret`) ni se registra; se compara en tiempo constante, y un usuario
  que no existe cuesta lo mismo que uno que sí.
- La conexión (`kabi-server/src/conn.rs`) no hace E/S ni conoce TLS: el transporte le
  dice cuándo el canal es seguro. Antes de autenticarse no llega nada al motor: la
  sesión solo sale de `Engine::authenticate` o `Engine::fast_authenticate`, y solo el
  estado `Ready` ejecuta órdenes. La contraseña no se acepta sin canal seguro, y la
  caché de la autenticación rápida se valida contra la derivación guardada de la cuenta.
  Un cambio en la conexión:
  `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-server --test conn_sim`.
- El servidor (`kabi-server/src/server.rs`): un solo hilo toca el motor; los demás
  (aceptar, y leer y escribir por conexión) solo mueven bytes y le hablan por un canal.
  TLS es rustls con `aws_lc_rs`, sin más proveedor. Los bytes que llegan tras el
  `SSLRequest` son de TLS (`Connection::take_tls_bytes`): nunca se interpretan como
  protocolo. Un socket aceptado se pone en modo bloqueante (en macOS hereda el del que
  escucha). Una clave desconocida en `kabid.conf` es un error, no se ignora. Todo límite
  nuevo se comprueba en el hilo del motor. Un cambio aquí: las pruebas de `server` y, si
  toca el protocolo, `tests/compat/pymysql_check.py` contra un `kabid run`.
- Las tareas de fondo (`kabi-server/src/maintenance.rs`) corren en el hilo del motor,
  entre sentencias, y no tienen reloj propio: el servidor les dice la hora, y las pruebas
  también. Una tarea nueva va ahí, nunca en un hilo aparte. No esperan bloqueos (lo que
  no se puede hacer ahora queda para la siguiente vuelta) y un fallo suyo no para el
  servidor. `Database::auto_analyze` lee la tabla entera con el motor parado para los
  demás: por eso tiene un tope de filas.
- Cortar una sentencia (`KILL`, `max_execution_time`): todo bucle del ejecutor que
  recorre filas llama a `Cx::tick` con su trabajo; cada `QUANTUM` filas se pregunta al
  vigilante (`kabi_sql::Watch`). Un bucle nuevo sin `tick` no se puede cortar: entra
  con su caso en `every_loop_counts_its_work` (`kabi-sql/tests/watch.rs`). Una
  sentencia cortada falla como cualquier otra y se deshace con su punto de guardado.
  El motor no tiene las conexiones: `KILL` sale como `Outcome::Kill` y lo resuelve el
  servidor, que pregunta a `Engine::may_kill` (misma cuenta, o `CREATE USER` global
  leído en una transacción nueva). Lo que no se puede cortar se dice igual que lo que
  no existe (1094).
- Mientras el motor ejecuta una sentencia, el servidor (`Front` en `server.rs`)
  atiende la cola cuando el motor le ofrece su puerta (`Watch::attend`, una vez cada
  `QUANTUM` filas). Con las conexiones ya autenticadas solo descifra y guarda lo que
  llega (`Connection::feed`) y mira su siguiente orden (`Connection::peek`): un `KILL`
  para la que ejecuta se apunta, y un `SHOW PROCESSLIST`, un ping o un `SET` de una
  sesión sin transacción abierta se responden ya (`Connection::glance`). Nada más se ejecuta a destiempo ni se adelanta: lo guardado
  se atiende después, antes que lo que quedó en la cola (`backlog`). Si la conexión
  que ejecuta cierra su socket, la sentencia se corta (`Watch::abandoned`). Un cambio
  aquí: `crates/kabi-server/tests/compat/pymysql_check.py` contra un `kabid run`.
- La puerta (`kabi_sql::Door`) es lo único que se le puede pedir al motor con una
  sentencia en curso: autenticar, elegir el esquema inicial, `SHOW PROCESSLIST` y un
  `SET` de una sesión sin transacción abierta (lo que un cliente real envía al
  conectar; con una transacción, `SET autocommit = 1` la confirmaría). No se le añade
  nada que lea o escriba datos de usuario. `Engine` también es una puerta:
  el saludo de `conn.rs` solo usa `Door`, para que entrar con el motor libre y con el
  motor ocupado sea el mismo código. `Connection::login` atiende el saludo y deja de
  leer en cuanto la conexión queda autenticada. Durante una sentencia el servidor
  acepta conexiones, negocia su TLS y las autentica (una autenticación por pregunta
  como mucho), con los mismos límites; la que se va o no se autentica a tiempo se
  retira en el momento, porque no tiene sesión que deshacer.
- `SHOW PROCESSLIST` enseña lo que la sesión puede cortar con `KILL`: la misma regla
  (misma cuenta, o `CREATE USER` global). Las demás conexiones las da el vigilante
  (`Watch::processes`); la que ejecuta la añade el motor, con su texto normalizado.
  El texto de una sentencia que espera un bloqueo pasa por `kabi_sql::discreet`: no se
  enseña si lleva una contraseña (`Statement::carries_secret`) o si no se puede
  analizar. Una sentencia nueva que lleve un secreto entra en `carries_secret`.
- El identificador de una conexión es el del saludo: la conexión se lo pone a su
  sesión (`Session::set_id`) y es el que ven `CONNECTION_ID()` y `KILL`.
- La procedencia de una columna (`ResultColumn::origin`) solo la lleva una referencia
  directa a una columna de una tabla sobre la que la sesión tiene `SELECT`; nunca una
  expresión ni una tabla derivada. `NOT NULL` no se envía.
- El driver (`kabi-client`) no se fía del servidor. Sus reglas están al principio de
  `lib.rs` y cada una tiene su prueba en `tests/rules.rs`: nada se envía antes de TLS
  salvo el `SSLRequest`; la contraseña solo viaja cifrada y como respuesta a un
  `FULL_NEEDED`; solo `caching_sha2_password` (un `AuthSwitch` se rechaza siempre);
  `LOCAL INFILE` no existe; todo lo que llega tiene límite; tras un error que no sea del
  servidor o de uso la conexión queda rota. No existe un modo «TLS sin verificar»: el
  verificador que acepta cualquier certificado solo lo usa `probe`, que no envía
  credenciales. El protocolo (`client.rs`) es genérico sobre `Transport` para que la
  simulación lo enfrente a la `Connection` del servidor: nada de sockets ahí. Una
  capacidad nueva del protocolo se anuncia solo si el driver la implementa entera.
- El nodo en disco (`kabi-server/src/node.rs`): nunca se inicializa sobre un directorio
  con algo dentro, la clave maestra se crea ya con permisos de solo su dueño y no se
  abre si otros la pueden leer, y el directorio se bloquea mientras hay un servidor. La
  contraseña de `root` no se escribe en ningún fichero ni registro: solo se enseña, una
  vez, la que se genera.
- En Windows no hay modos de fichero: lo privado se hace con la lista de control de
  acceso (`kabi-server/src/acl.rs`), con `icacls` y `whoami` por su ruta completa en
  `System32`, y se lee en SDDL. Todo lo que se añada con `#[cfg(unix)]` para proteger
  un fichero necesita su pareja `#[cfg(windows)]`. El lector de SDDL trata lo que no
  entiende como «no es privado».
- El flujo de CI (`.github/workflows/ci.yml`) prueba en Ubuntu, macOS y Windows. Las
  acciones de terceros se fijan por commit y el flujo solo tiene permiso de lectura.
  Un cambio no está hecho hasta que pasa en los tres.
- El servicio de cada sistema está en `packaging/` (systemd, launchd) y en
  `kabi-server/src/service.rs` (Windows, que solo se compila allí: se prueba en el CI).
  Ningún paquete inicializa el nodo: la contraseña de `root` solo se enseña a quien
  ejecuta `kabid init`. Un cambio en cómo arranca o se para `kabid` se comprueba con
  los guiones de `packaging/test/`, que el CI ejecuta en los tres sistemas.
- Los paquetes (`packaging/build/`) no inicializan el nodo ni borran sus datos, ni al
  desinstalar ni al purgar. Un cambio en un paquete se prueba instalándolo: lo hace el
  CI con `packaging/test/`. El flujo de versiones solo publica borradores.
- Las líneas que `kabid init` escribe con la huella y la contraseña generada las lee
  el cliente de escritorio para preparar el servidor de un equipo: son un contrato,
  fijado en `crates/kabi-server/tests/cli.rs`. Cambiarlas rompe ese asistente.
  `kabid reset-root` escribe las mismas dos líneas y entra en el mismo contrato.
- La contraseña de `root` perdida se restablece con `kabid reset-root`
  (`node::reset_root`, `Engine::restore_root`), no borrando el nodo. Solo con el
  servidor parado (toma el bloqueo del directorio; nunca se añade un modo en que el
  servidor atienda sin comprobar contraseñas), solo quien puede leer la clave maestra
  y es la cuenta dueña del nodo, y dejando antes una línea en `resets.log`: si no se
  puede dejar rastro, no se cambia nada. `restore_root` no mira permisos, así que no
  se alcanza desde ninguna sentencia SQL ni desde la red. En Windows lo ejecuta un
  administrador y el nodo es de la cuenta del servicio: `acl::check_for` admite esa
  cuenta además de quien mira, y ninguna otra.
- Los instaladores dicen al terminar lo que falta (`packaging/macos/conclusion.html`,
  el texto final de `packaging/windows/kabidb.wxs`, `packaging/linux/postinst`). Las
  notas de cada versión salen de `packaging/release-notes.md`.
- Lo que el servidor dice mientras corre pasa por `kabi_server::log::line`, nunca por
  `eprintln!`: un servicio de Windows no tiene consola y lo escribe en `kabid.log`.
- El contador `AUTO_INCREMENT` no es transaccional: se guarda por bloques
  (`AUTO_CHUNK`) en una transacción propia, y al abrir sigue después de lo reservado.
  Nunca debe repetir un valor.
- Un `CHECK` fiable (`trusted`) se cumple en todas las filas: `verify` trata lo
  contrario como corrupción. Solo lo marca fiable una validación que vea todas las filas
  (`Validate::Now` con el bloqueo exclusivo, o `validate_check` con una instantánea que
  vea a quien lo impuso, o lo último confirmado si lo impuso la misma transacción).
- En el catálogo, una operación bloquea todo lo que va a escribir antes de escribir
  nada: un `Wait` no puede dejar una sentencia a medias. Las cascadas de claves foráneas
  escriben la madre primero y van dentro de una sentencia (`Database::statement`), que
  se deshace entera si algo falla.
- Una clave foránea se comprueba en lo último confirmado tras bloquear el valor de la
  madre (compartido desde la hija, exclusivo desde la madre al crearlo, borrarlo o
  cambiarlo), nunca en la instantánea: si no, hay sesgo de escritura.
- No se pasa al siguiente hito con cosas pendientes del actual.
- La suite `mysql-test` de MySQL es GPL: se usa solo como prueba externa y nunca se copia
  código suyo al repositorio.
- Dependencias externas con licencia compatible con Apache 2.0 (MIT, Apache, BSD, ISC).

## Comandos

```bash
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all
```
