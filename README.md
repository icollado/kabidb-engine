# KabiDB Engine

Motor de base de datos SQL distribuido, open source (Apache 2.0) y escrito en Rust.

- Compatible con **MySQL 8.4 LTS**: protocolo de cliente, dialecto SQL, tipos y collations.
- **Alta disponibilidad**: los datos se reparten en rangos replicados con Raft (3 o 5 réplicas)
  y el failover es automático.
- **Lógica en servidor**: procedimientos almacenados, funciones, triggers y eventos.
- **Planes de mantenimiento** al estilo SQL Server: copias, índices, estadísticas e integridad.

El cliente de escritorio es **KabiDB**, que vive en un repositorio aparte.

> Estado: fase 1a en curso (nodo único). Hecho:
>
> - B+tree sobre el buffer manager, con log de redo, doublewrite, checkpoints y
>   recuperación tras caída. Se reutiliza el espacio con lista de páginas libres y
>   fusión de hojas, y los valores grandes van a páginas de desbordamiento.
> - Cifrado en disco autenticado: páginas, doublewrite y log con AES-256-GCM y una
>   clave derivada por escritura (NIST SP 800-108), claves de datos envueltas con una
>   clave maestra externa (AES Key Wrap) y HMAC en el registro de control. Una página,
>   un registro del log o un registro de control manipulados se detectan como tales y
>   nunca se reparan en silencio.
> - Borrado por destrucción de clave: una clave por esquema (envuelta con la maestra) y
>   una por cada árbol de tabla o índice (envuelta con la de su esquema), que cifra
>   también sus versiones anteriores. Liberar un árbol destruye su clave; el siguiente
>   checkpoint estrena clave del log, borra los directorios de claves viejos y pone a
>   cero las páginas liberadas y el doublewrite. La vista `purge_status` dice de cada
>   borrado si espera a la purga, al checkpoint o ya está completo.
> - Transacciones MVCC con bloqueos de fila y detección de interbloqueos. Las versiones
>   antiguas se purgan con un horizonte, y se puede leer en el pasado (`AS OF`).
> - Puntos de guardado (`SAVEPOINT`, `ROLLBACK TO`, `RELEASE`, con las reglas de MySQL)
>   que deshacen también el DDL, y sentencias atómicas: una que falla deshace solo lo
>   suyo y la transacción sigue.
> - Expresiones de MySQL 8.4 (`kabi-expr`): parser con su precedencia de operadores,
>   enlace con tipos y colaciones (choques de colación detectados antes de evaluar),
>   evaluación con lógica de tres valores, aritmética exacta que detecta los
>   desbordamientos y modo estricto. Se guardan como texto normalizado y como árbol
>   serializado y validado; las funciones no deterministas quedan marcadas. Límites de
>   tamaño, anidamiento y longitud de resultados frente a entradas hostiles.
> - Analizador de sentencias de MySQL 8.4 (`kabi-sql`): `SELECT` con `JOIN`,
>   subconsultas, `WITH`, funciones de ventana y `UNION`, `INTERSECT` y `EXCEPT`;
>   `INSERT`, `UPDATE` y `DELETE` (también de varias tablas), DDL, transacciones, `SET`,
>   `SHOW` y `EXPLAIN`, más `FLASHBACK TABLE`, `PURGE` y `EXPORT SCHEMA`. Errores con el código de
>   MySQL, la línea y el texto cercano. Lo que MySQL admite y aquí aún no existe se
>   rechaza con 1235 en vez de ignorarse: `MATCH FULL` o un `REFERENCES` de columna, que
>   MySQL acepta sin hacer nada, aquí fallan o crean la clave. Una sola sentencia por
>   texto salvo que se pidan varias, y huella (*digest*) de cada sentencia.
> - Ejecución de sentencias (`kabi-sql`): sesiones con `autocommit`, transacciones y
>   puntos de guardado; DDL transaccional (no confirma la transacción en curso, a
>   diferencia de MySQL); `INSERT` con `IGNORE`, `REPLACE`, `ON DUPLICATE KEY UPDATE` e
>   `INSERT ... SELECT`; `UPDATE` y `DELETE` con `ORDER BY` y `LIMIT`. El acceso por la
>   clave primaria o por un índice sale de los predicados del `WHERE`. Conversión de
>   valores con el modo estricto de MySQL 8.4 y sus códigos de error.
> - Consultas: `JOIN` interno, `LEFT` y `RIGHT` (con `ON` o `USING`), `GROUP BY` y
>   `HAVING` con `COUNT`, `SUM`, `AVG`, `MIN` y `MAX` (también `DISTINCT`), `DISTINCT`,
>   tablas derivadas, subconsultas escalares, `EXISTS` e `IN` (correlacionadas o no), y
>   `UNION`, `INTERSECT` y `EXCEPT`, con `ALL` o sin él (`INTERSECT` liga más fuerte,
>   como en el estándar). Un `JOIN` busca en la tabla interior por su índice con los
>   valores de cada fila exterior; sin índice, la lee una sola vez. Se impone
>   `ONLY_FULL_GROUP_BY`.
> - Expresiones de tabla comunes: `WITH`, que se calcula una vez por sentencia la lean
>   cuantos la lean, y `WITH RECURSIVE` para series, árboles y grafos. Con `UNION` una
>   fila que ya salió no vuelve a salir, así que un grafo con ciclos acaba; con
>   `UNION ALL`, el tope `cte_max_recursion_depth` corta la que no acaba y el error dice
>   cuál es. Una expresión con un error se rechaza aunque nadie la lea.
> - Funciones de ventana: `ROW_NUMBER`, `RANK`, `DENSE_RANK`, `PERCENT_RANK`,
>   `CUME_DIST`, `NTILE`, `LAG`, `LEAD`, `FIRST_VALUE`, `LAST_VALUE`, `NTH_VALUE` y los
>   agregados con `OVER`; particiones, orden, marcos `ROWS` y `RANGE`, y ventanas con
>   nombre (`WINDOW`) que se heredan.
> - `UPDATE` y `DELETE` de varias tablas (`UPDATE a JOIN b ... SET`, `DELETE a, b FROM
>   ...`), y de una tabla con subconsultas. Las filas que se escriben se leen bloqueadas
>   y en su última versión; primero se lee todo y después se escribe, así que una
>   subconsulta puede leer la tabla que se cambia (MySQL lo prohíbe con el error 1093).
> - `sql_safe_updates` pide una condición sobre una clave de cada tabla que se escribe,
>   no que el optimizador haya elegido el índice: en una tabla de dos filas recorrerla
>   es más barato, y `UPDATE t SET ... WHERE id = 1` sigue siendo seguro.
> - Optimizador por coste: `ANALYZE TABLE` guarda en el catálogo las filas de la tabla y
>   un histograma por columna; con ellos se elige el índice, el orden de las tablas de
>   un `JOIN` interno y entre buscar por índice o un hash join. De una tabla sin
>   analizar que entra en un join se leen las primeras filas para saber si es pequeña.
>   `EXPLAIN` da el plan en árbol o en JSON, y `EXPLAIN ANALYZE` lo ejecuta y añade las
>   filas reales de cada operador.
> - Sesión y catálogo visible: variables de sistema (`autocommit`, `foreign_key_checks`,
>   `sql_safe_updates`; las que el motor no implementa se rechazan, nunca se ignoran),
>   `SHOW` (`DATABASES`, `TABLES`, `COLUMNS`, `INDEX`, `CREATE TABLE`, `VARIABLES`,
>   `WARNINGS`, `RECYCLEBIN`), `information_schema` como esquema virtual de solo lectura,
>   sentencias preparadas (`PREPARE`, `EXECUTE`, y por identificador para el protocolo),
>   `PURGE TABLE` y `PURGE RECYCLEBIN`, y `EXPORT SCHEMA` como sentencia.
> - `foreign_key_checks = 0` no comprueba las claves foráneas, pero marca como no
>   fiables las de la tabla escrita y las que apuntan a ella, hasta que se validan
>   (`ALTER TABLE ... VALIDATE CONSTRAINT`). MySQL no deja rastro.
> - Cuentas, roles y permisos: `CREATE USER`, `ALTER USER`, `DROP USER`, `SET PASSWORD`,
>   `GRANT` y `REVOKE` en tres niveles (global, esquema y tabla), roles con
>   `SET ROLE` y `SET DEFAULT ROLE`, y `SHOW GRANTS`. Una cuenta nueva no puede nada, y
>   sin ningún permiso sobre una tabla el error es el de tabla inexistente. La
>   contraseña se guarda derivada (PBKDF2-HMAC-SHA-512 con sal), y cinco fallos
>   seguidos bloquean la cuenta quince minutos.
> - Servidor (`kabid run`): escucha en la red y un cliente de MySQL de verdad se conecta,
>   con TLS 1.2 o 1.3 y un certificado que `kabid init` genera. Sale escuchando solo en
>   `127.0.0.1`. Límites de conexiones (también de las que aún no se han autenticado),
>   tiempo máximo para autenticarse, para esperar un bloqueo y de inactividad
>   (`wait_timeout`), y parada ordenada con `Ctrl-C` o `SIGTERM`. Se configura en
>   `kabid.conf`, donde una clave desconocida es un error.
> - Cortar una sentencia: `KILL QUERY id` desde otra conexión corta la sentencia en
>   curso (o su espera de un bloqueo) con el error 1317 y deshace solo esa sentencia;
>   `KILL id` además cierra la conexión. Llega aunque el motor esté ocupado con ella.
>   Cada cuenta corta sus propias conexiones; las de otra, solo con `CREATE USER`
>   global. `max_execution_time` pone un límite en milisegundos a las consultas
>   (error 3024), y una sentencia cuyo cliente cierra la conexión se corta sola.
> - Ver qué pasa y entrar siempre: `SHOW [FULL] PROCESSLIST` enseña las conexiones que
>   la cuenta puede cortar (las suyas; todas, con `CREATE USER` global), qué ejecuta
>   cada una, cuál espera un bloqueo y desde cuándo. El texto de una sentencia que
>   lleva una contraseña no se enseña. Mientras el motor ejecuta una sentencia larga
>   se puede seguir entrando (con TLS y contraseña, y con los mismos límites), y
>   `SHOW PROCESSLIST`, `KILL`, el ping y los `SET` de sesión que un cliente envía al
>   conectar se atienden sin esperar a que acabe: una consulta lenta no deja fuera a
>   quien viene a cortarla. Cualquier otra orden espera su turno.
> - Procedencia de las columnas: cada columna de un resultado que sale tal cual de una
>   tabla dice su esquema, su tabla, su alias y su nombre real, y si es de la clave
>   primaria, única o `AUTO_INCREMENT`. Con eso un cliente sabe qué fila cambia al
>   editar una celda.
> - Tareas de fondo: el servidor hace solo un checkpoint cada minuto (si se ha escrito
>   algo), purga las versiones viejas y la papelera pasadas 24 horas, y recalcula las
>   estadísticas de una tabla cuando cambia la décima parte de sus filas (500 como
>   mínimo; las de más de 200.000 filas esperan a un `ANALYZE TABLE`). Se ajusta con
>   `checkpoint_seconds`, `retention_hours` y `auto_analyze` en `kabid.conf`.
> - Driver Rust (`kabi-client`): una conexión síncrona, sin hilos, con consultas,
>   sentencias preparadas y cada valor en su tipo. Exige TLS verificado salvo que se
>   pida lo contrario, y confía en un certificado raíz o en la huella SHA-256 del
>   certificado del nodo, que `kabid` enseña al arrancar (como la huella de una clave
>   de SSH). La contraseña nunca viaja sin cifrar, solo se admite
>   `caching_sha2_password`, un servidor no puede pedir ficheros del cliente, y un
>   resultado tiene un límite de memoria.
> - Nodo en disco (`kabid init`): un directorio con los datos cifrados y, aparte, la
>   clave maestra, solo legible por su dueño. `root` sale de la inicialización con
>   contraseña. Dos servidores no abren el mismo directorio, y sin la clave no arranca.
>   En Windows la clave se protege con la lista de control de acceso de su carpeta, y
>   el servidor tampoco arranca si alguien más la puede leer.
> - Conexión de un cliente de MySQL (`kabi-server`): saludo, autenticación
>   `caching_sha2_password` (la contraseña solo viaja por un canal seguro; después basta
>   la respuesta a un reto) y las órdenes `COM_QUERY`, `COM_STMT_PREPARE`,
>   `COM_STMT_EXECUTE` y las de sesión. Es una máquina de estados sin E/S: los sockets y
>   TLS los pone el servidor.
> - Mensajes del protocolo de cliente de MySQL (`kabi-wire`): paquetes, saludo,
>   respuestas `OK`, `ERR` y `EOF`, definiciones de columna, filas de texto y binarias, y
>   las órdenes (`COM_QUERY`, `COM_STMT_PREPARE`, `COM_STMT_EXECUTE`...). Aún sin
>   conexión ni autenticación: son los bytes, en los dos sentidos.
> - `AUTO_INCREMENT` con un contador por tabla que no retrocede con un `ROLLBACK` ni se
>   repite tras una caída, y `DEFAULT (expr)` (`DEFAULT CURRENT_TIMESTAMP`) evaluado en
>   cada sentencia. Los dos se exportan a los seis motores.
> - Catálogo transaccional:
>   - esquemas, tablas en clúster e índices secundarios;
>   - `ADD`/`DROP COLUMN` instantáneos y DDL transaccional;
>   - papelera con `UNDROP` y purga por retención;
>   - tipos `DECIMAL`, `DATE`, `DATETIME`, `TIMESTAMP`, `TIME` y `YEAR`, y collation
>     `utf8mb4_0900_ai_ci`;
>   - restricciones `CHECK` con los errores de MySQL 8.4, `NOT ENFORCED`, validación
>     diferida y en línea sin parar las escrituras (como el `VALIDATE` de Oracle), y
>     nombres únicos por esquema;
>   - claves foráneas con la semántica y los errores de InnoDB (`RESTRICT`, `CASCADE`,
>     `SET NULL` y también `SET DEFAULT`, cascadas de hasta 15 niveles dentro de la
>     sentencia), que bloquean el valor de la clave y no la fila madre (como el `FOR KEY
>     SHARE` de PostgreSQL), con claves no impuestas y validación en línea;
>   - exportación del DDL a MySQL, MariaDB, Oracle, SQL Server, Db2 y PostgreSQL según
>     versión y edición, con los `CHECK` traducidos al dialecto de cada uno.
>
> La fase 0 (simulador, Raft y buffer manager, cada uno con 100.000 semillas) está
> completa.

## Crates

| Crate | Responsabilidad |
| --- | --- |
| `kabi-env` | Interfaces de disco, reloj y aleatoriedad comunes a producción y simulación |
| `kabi-sim` | Simulación determinista: reloj, red, disco y fallos inyectables |
| `kabi-runtime` | Runtime de producción: un hilo por núcleo, io_uring |
| `kabi-types` | Tipos, collations y `sql_mode` de MySQL 8.4 |
| `kabi-storage` | Buffer manager, B+tree, MVCC, checkpoints |
| `kabi-raft` | Multi-Raft, colocación de réplicas, cambios de membresía |
| `kabi-txn` | Transacciones MVCC, bloqueos y el lote de escritura que se replica |
| `kabi-expr` | Expresiones de MySQL 8.4: análisis, enlace, evaluación y serialización |
| `kabi-catalog` | Catálogo transaccional, tablas, índices, `CHECK`, claves foráneas y exportación de DDL |
| `kabi-sql` | Analizador, optimizador por coste y ejecución de sentencias |
| `kabi-proc` | Procedimientos almacenados, funciones y triggers |
| `kabi-agent` | Agente de tareas y planes de mantenimiento |
| `kabi-wire` | Protocolo de cliente MySQL 8.4 |
| `kabi-client` | Driver Rust: conexión con TLS verificado, consultas y sentencias preparadas |
| `kabi-server` | El nodo en disco, la conexión de un cliente, el servidor de red, las tareas de fondo, el servicio de Windows y el binario `kabid` |
| `kabi-tests` | Compatibilidad, Jepsen/Elle y benchmarks |

## Compilar

```bash
cargo build                 # todo el workspace
cargo run -p kabi-server -- init --dir ./nodo   # inicializa un nodo (kabid)
cargo run -p kabi-server -- run --dir ./nodo    # lo arranca: escucha en 127.0.0.1:3306
cargo test                  # pruebas
cargo clippy --all-targets  # lints
```

El motor se compila y se prueba en Ubuntu, macOS y Windows en cada cambio
(`.github/workflows/ci.yml`). En Windows, compilar `aws-lc` necesita NASM.

## Como servicio del sistema

`kabid` arranca con la máquina, con una cuenta que no puede nada más, y se para de
forma ordenada. En los tres casos el nodo se inicializa a mano, una vez, para ver la
contraseña de `root`: mientras no exista, el servicio no arranca.

- **Linux**: `packaging/systemd/kabid.service`, con el usuario `kabidb` que crea
  `packaging/linux/postinst`. El servicio no ve `/home`, no escribe fuera de
  `/var/lib/kabidb`, no tiene capacidades y solo abre sockets de red.
- **macOS**: `packaging/launchd/com.kabidb.kabid.plist`, con el usuario oculto `_kabidb`
  que crea `packaging/macos/postinstall`.
- **Windows**: `kabid service install --dir <directorio>`, como administrador. Registra
  el servicio con su cuenta virtual (`NT SERVICE\KabiDB`) y deja el directorio del
  nodo solo para ella, `SYSTEM` y los administradores. Su registro es `kabid.log`,
  dentro del nodo.

### Paquetes

Cada sistema tiene su paquete, que instala `kabid` y su servicio pero no inicializa el
nodo:

| Sistema | Paquete | Después de instalar |
| --- | --- | --- |
| Ubuntu 22.04 o posterior | `kabidb-engine_X.Y.Z_amd64.deb` | `sudo -u kabidb kabid init --dir /var/lib/kabidb` y `sudo systemctl enable --now kabid` |
| macOS | `kabidb-engine-X.Y.Z-macos-arm64.pkg` | `sudo -u _kabidb /usr/local/bin/kabid init --dir /usr/local/var/kabidb` y `sudo launchctl bootstrap system /Library/LaunchDaemons/com.kabidb.kabid.plist` |
| Windows | `kabidb-engine-X.Y.Z-windows-x64.msi` | como administrador, `kabid init --dir C:\ProgramData\KabiDB` y `kabid service install --dir C:\ProgramData\KabiDB` |

Esos dos pasos los hace también el cliente de escritorio, con «Preparar un servidor en
este equipo»: pide permiso de administrador, ejecuta esas mismas órdenes, enseña la
contraseña de `root` y deja la conexión hecha. Lee la huella y la contraseña de las dos
líneas que escribe `kabid init`, que por eso son un contrato (`tests/cli.rs`).

### Si se pierde la contraseña de `root`

No hace falta borrar el nodo. Con el servicio parado, quien administra la máquina
ejecuta `kabid reset-root` con la cuenta del servicio (en Windows, como administrador):

| Sistema | Orden |
| --- | --- |
| Ubuntu | `sudo systemctl stop kabid`, `sudo -u kabidb kabid reset-root --dir /var/lib/kabidb` y `sudo systemctl start kabid` |
| macOS | `sudo launchctl bootout system/com.kabidb.kabid`, `sudo -u _kabidb /usr/local/bin/kabid reset-root --dir /usr/local/var/kabidb` y `sudo launchctl bootstrap system /Library/LaunchDaemons/com.kabidb.kabid.plist` |
| Windows | `sc stop KabiDB`, `kabid reset-root --dir C:\ProgramData\KabiDB` y `sc start KabiDB` |

Genera una contraseña nueva para `root@localhost` y la enseña una sola vez, con la
huella del certificado. La cuenta queda sin bloqueos y con todos los permisos, aunque
la hubieran bloqueado, dejado sin permisos o borrado. Los datos y las demás cuentas no
se tocan.

No pide la contraseña anterior: quien puede leer la clave maestra del nodo ya tiene
los datos en sus manos, así que no se le da nada que no tuviera. A cambio:

- Solo funciona con el servidor parado. No hay ningún momento en que el servidor
  atienda sin comprobar contraseñas, como pasa con `--skip-grant-tables` en MySQL.
- Solo lo ejecuta la cuenta dueña del nodo (o un administrador, en Windows). Con otra
  cuenta, aunque sea `root` del sistema con un `sudo` a secas, no cambia nada.
- Cada restablecimiento queda apuntado, con su hora, en `resets.log`, dentro del nodo.
  La contraseña no se escribe ahí ni en ningún otro fichero.

El cliente de escritorio hace esos tres pasos desde «Preparar un servidor en este
equipo», con «he perdido la contraseña de root».

Los instaladores de macOS y Windows dicen al terminar qué falta por hacer; el de Ubuntu
lo escribe en la terminal.

Desinstalar para el servicio y quita el programa. Los datos del nodo no se borran nunca.

Los paquetes se construyen con `packaging/build/` y salen de GitHub Actions al publicar
una etiqueta `vX.Y.Z` (`.github/workflows/release.yml`), en un borrador de versión con
sus sumas SHA-256 y su certificado de procedencia. Aún no están firmados.

Para comprobar una instalación, con la huella que enseña `kabid` al arrancar:

```bash
KABI_PASSWORD=… cargo run -p kabi-client --example ping -- 127.0.0.1 3306 root SHA256:…
```

El flujo de CI instala el servicio en los tres sistemas, lo arranca, se conecta por TLS
y lo para (`packaging/test/`).

## Simulación determinista

Raft se prueba en un clúster simulado de 3 o 5 nodos con caídas, `fsync` fallidos,
escrituras rotas, particiones, pérdida y desorden de mensajes y saltos de reloj. Cada
ejecución depende solo de su semilla, así que cualquier fallo se reproduce exactamente.

Además de elegir líder y replicar, el grupo lleva lo que hace falta para ponerlo detrás
de un servidor, todavía sin conectar a él:

- **Pre-Vote, CheckQuorum y líder pegajoso:** un nodo aislado no sube su término ni tumba
  al líder cuando vuelve, y un líder que no oye a una mayoría dimite.
- **Instantáneas:** cada nodo compacta su log con una instantánea de lo aplicado, y a un
  seguidor que necesita lo que ya se olvidó se le envía. En disco el log alterna entre
  dos ficheros: nunca hay un momento sin una copia entera.
- **Cambios de miembros de uno en uno:** un nodo nuevo entra sin voto, se pone al día y
  entonces vota; el líder puede retirarse a sí mismo.
- **Lecturas linealizables sin escribir (ReadIndex):** el líder responde una lectura
  cuando una mayoría confirma que le oyó después de pedirla. No depende de los relojes.
- **Ceder el liderazgo:** el líder pone al día a otro votante y le pasa el puesto sin
  esperar a un plazo de elección, para vaciar un nodo antes de pararlo.

Fuera del simulador, un grupo ya funciona entre procesos (`kabi-server::cluster`), con
sus ficheros y sus conexiones, aunque `kabid` todavía arranca con un solo nodo:

- **TLS mutuo entre nodos, con la huella fijada.** Solo TLS 1.3. Cada nodo conoce la
  huella del certificado de cada compañero: quien llama solo acepta al nodo al que
  llama y quien escucha solo acepta a sus compañeros. El remitente de un mensaje es el
  dueño del certificado de la conexión, nunca algo que el mensaje diga.
- **Mensajes que no se fían de la red.** El formato (`kabi-raft::codec`) no reserva
  memoria por lo que diga una longitud, no admite nada que sobre y tiene un tamaño
  máximo.
- **Nada sale antes de estar en disco.** Si escribir o sincronizar el log falla, el
  grupo se para en ese nodo.
- **El log de Raft va cifrado en disco**, con la clave maestra del nodo y una clave
  nueva en cada compactación. Un registro cambiado, movido de sitio o traído de otra
  generación impide abrir el log; una escritura rota por una caída no: es el final del
  log, como siempre.

En la simulación los miembros cambian, los nodos compactan, el líder cede el puesto y se
piden lecturas durante el caos. Se comprueba
que hay un líder por término, que ningún índice se confirma con dos entradas, que cada
nodo aplica sin huecos (desde el principio o desde su instantánea), que una instantánea
instalada es lo que el grupo confirmó, que una lectura ve todo lo confirmado cuando se
pidió, y que al final todos los miembros tienen todo lo confirmado.

```bash
cargo test -p kabi-raft --test simulation                                   # 64 semillas
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-raft --test simulation    # 10.000 semillas
KABI_SIM_SEED=1234 cargo test -p kabi-raft --test simulation -- --nocapture # reproducir una
```

El buffer manager (`kabi-storage`) sigue el diseño de LeanStore, con páginas de tamaño
variable como Umbra. Las referencias a páginas hijas se *swizzlean* en memoria, las
páginas pasan por una cola de enfriamiento antes de salir, y se cumple la regla WAL. Se
prueba con un pool pequeño, caídas que pierden escrituras en cualquier orden o las
rompen por sectores, y `fsync` fallidos. Un modelo de referencia comprueba que nunca se
pierde una página sincronizada, que ninguna página llega a disco por delante del log y
que toda página rota se detecta por su CRC.

```bash
cargo test -p kabi-storage --test buffer_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-storage --test buffer_sim
```

El B+tree se contrasta con un `BTreeMap` de referencia: inserciones, borrados, lecturas
y recorridos por rango con claves de longitud variable y páginas pequeñas para forzar
árboles profundos, mezclados con `sync`, checkpoints, `fsync` fallidos y caídas en los
cuatro discos (datos, doublewrite, log y control). Tras cada caída, el árbol debe
contener lo confirmado más un prefijo de lo pendiente, con la estructura intacta. Hay
también valores grandes (en cadenas de páginas de desbordamiento), borrados por rango
que fusionan hojas, y árboles que se crean y se liberan enteros. En cada comprobación,
y tras cada caída, toda página debe estar en un árbol vivo o en la lista libre, nunca
en los dos ni en ninguno.

El 80 % de las semillas usa un almacén cifrado, y cada nonce emitido se anota para
comprobar que ninguno se repite en toda la simulación. En algunas caídas, un atacante
cambia sobre una copia de los discos un byte de la raíz, del primer registro del log
tras el checkpoint o del registro de control, y rehace el CRC para que no parezca una
caída. La simulación exige que se detecte como manipulación. Los tests de
`tests/encryption.rs` comprueban además que ningún fichero contiene datos ni claves en
claro y que el almacén no abre sin su clave maestra.

Cada árbol secundario tiene su propia clave. La simulación comprueba que el directorio
de claves contiene exactamente las de los árboles vivos y que una clave destruida queda
destruida del todo tras el checkpoint. En algunas caídas, un forense con la clave
maestra intenta recuperar todas las claves posibles del control y del log, y leer con
ellas cualquier página: también copias antiguas del disco, como las que quedarían en un
SSD. Nunca debe leer una página de una clave destruida.

La durabilidad combina lo mejor de cada motor: redo ARIES con LSN por página (IBM Db2),
mini-transacciones atómicas en el log y doublewrite para páginas rotas (InnoDB), y
checksum por página con reparación desde réplica prevista para el clúster (SQL Server,
Oracle).

```bash
cargo test -p kabi-storage --test btree_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-storage --test btree_sim
```

Las transacciones (`kabi-txn`) se prueban con varias sesiones concurrentes intercaladas
al azar sobre pocas claves, con esperas, interbloqueos, `ROLLBACK`, checkpoints, `fsync`
fallidos y caídas. Cada lectura se compara con el estado confirmado en su instantánea
más las escrituras propias, y tras cada caída solo deben quedar los commits confirmados.
También se prueban:

- la purga y las lecturas `AS OF`, que por debajo del horizonte dan `SnapshotTooOld`;
- los valores grandes;
- los árboles creados y borrados dentro de transacciones;
- los puntos de guardado: volver a uno deja lo propio como estaba entonces y libera
  los árboles creados después.

A veces, y tras la mitad de las caídas, se abortan todas las sesiones y se purga todo.
Entonces no debe quedar ninguna versión, y ninguna página debe perderse.

```bash
cargo test -p kabi-txn --test txn_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-txn --test txn_sim
```

### Lo que una transacción deja para los demás nodos

El almacén se replica por **lo que escribe cada transacción**, no por sus páginas (como
Galera, MySQL Group Replication o CockroachDB, y no como el redo físico de Aurora o de
los grupos de disponibilidad de SQL Server). Cada nodo conserva sus páginas, su log y
sus claves; lo que comparten es el contenido confirmado. `kabid` todavía no lo usa: es
la pieza que lo permitirá.

- **Un lote por transacción.** Al confirmar, el líder saca de su conjunto de escritura
  el valor final de cada fila y los árboles y claves que creó o borró, y lo entrega al
  grupo de Raft. No viajan las intenciones, ni lo abortado, ni las vueltas a un punto de
  guardado. Un lote de más de 16 MiB no se confirma.
- **Nombres que valen en todos los nodos.** Un árbol y una clave de esquema se nombran
  igual en todo el grupo, y cada nodo sabe en qué página o en qué clave suya caen.
  Todo lo que sale del reloj de un nodo lleva su número: dos nodos no reparten nunca el
  mismo identificador.
- **Ninguna clave sale de su nodo.** Cada réplica crea las suyas, envueltas con su
  propia clave maestra. Un grupo puede mezclar nodos cifrados y sin cifrar, y borrar
  una tabla destruye su clave en cada nodo cifrado.
- **Aplicar en orden, una vez.** El índice aplicado se guarda en la misma
  mini-transacción que el commit del lote. Tras una caída, lo que quedó a medias se
  deshace antes de repetirlo. El commit no espera al disco del nodo: lo que se pierda
  se vuelve a aplicar desde el log de Raft.
- **Relevo sin restos.** La primera entrada de un término nuevo aborta lo que el nodo
  tenía a medias de cuando mandaba, y el nodo no vuelve a escribir hasta que es líder y
  ha aplicado su propia primera entrada.
- **Commit en duda.** Si el líder no llega a saber si su lote quedó confirmado, la
  transacción queda preparada, con sus bloqueos, hasta que el log lo dice.
  `commit_ts` responde después.
- **Un nodo que no manda no escribe** (error 1290, como un servidor de MySQL de solo
  lectura), pero lee su instantánea, que es exactamente la de lo último que aplicó.

La simulación pone tres nodos (unos cifrados y otros no) a aplicar el log de un líder
con relevos, caídas a media aplicación, lotes que se pierden o que quedan en duda,
purgas y lectores en cualquier nodo. Comprueba que cada nodo tiene, en cada punto del
log, las filas del modelo; que la instantánea de un lector no cambia mientras el nodo
aplica; y que al final los nodos tienen los mismos árboles y las mismas filas, sin
versiones pendientes, sin páginas perdidas y con las claves justas.

```bash
cargo test -p kabi-txn --test repl_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-txn --test repl_sim
```

El catálogo y las tablas (`kabi-catalog`) se prueban con sesiones que intercalan DDL
(crear y borrar tablas, añadir y quitar columnas, crear y borrar índices) y DML con
valores de dominios pequeños, para forzar claves duplicadas, y a veces incorrectos. Un
modelo guarda cada fila con sus valores físicos y la presenta con la definición actual.
Cada sentencia debe dar el resultado o el error que predice el modelo; los índices deben
coincidir con sus filas (`verify`); y tras cada caída deben quedar el catálogo y las
filas confirmados. Además:

- hay columnas `DECIMAL`, de fecha y hora, y texto con `utf8mb4_0900_ai_ci` (donde `a`
  = `Á` y `ss` = `ß` chocan en una clave única);
- `DROP TABLE` manda a la papelera, `UNDROP` recupera (a veces con otro nombre), y
  `DROP DATABASE` y `CREATE DATABASE` se intercalan con lo demás;
- la purga debe eliminar justo las tablas borradas hasta el horizonte, y al purgarlo
  todo cada página vuelve a la lista libre;
- al purgarlo todo solo quedan las claves de los árboles vivos y del esquema, y tras
  un checkpoint la vista del estado de los borrados los da todos por completos;
- hay puntos de guardado con nombre (repetidos, en mayúsculas o inexistentes) que
  deshacen DML y DDL, e `INSERT` de varias filas como sentencia atómica: todas o
  ninguna;
- hay restricciones `CHECK` (impuestas o no, validadas al crearlas o después, en línea
  y en la misma transacción que las impuso): cada fila que no cumple se rechaza como
  predice el modelo, y `verify` comprueba que las fiables se cumplen en todas las filas.

```bash
cargo test -p kabi-catalog --test catalog_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-catalog --test catalog_sim
```

Las claves foráneas tienen su propia simulación, con un esquema fijo de madre, hija
(por la clave primaria y por un índice único), nieta y una tabla que se apunta a sí
misma, y acciones elegidas al azar en cada semilla. Varias sesiones insertan, cambian y
borran filas a la vez, dejan de imponer y vuelven a imponer las claves y las validan en
línea, con esperas, interbloqueos y caídas. Cada sentencia debe dar lo que predice un
modelo con la misma semántica (cascadas y orden de los errores incluidos), y `verify`
no debe encontrar nunca una fila hija sin madre bajo una clave fiable. Si se quita el
bloqueo compartido del valor de la madre, la simulación encuentra el sesgo de escritura
en pocas semillas.

```bash
cargo test -p kabi-catalog --test fk_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-catalog --test fk_sim
```

La exportación del DDL se configura con un destino como `mysql:8.4`, `mariadb:10.6`,
`oracle:19c:enterprise+advanced-security`, `sqlserver:2019:standard`, `db2:11.5` o
`postgresql:16`, y devuelve las sentencias más los avisos de lo que el destino no puede
expresar igual (rango de enteros sin signo, orden del texto, `NULL` en índices únicos,
cifrado según la edición). Las claves foráneas van al final, como `ALTER TABLE ... ADD CONSTRAINT`, y una acción
que el destino no tiene queda como `RESTRICT`, con aviso. Los `CHECK` se traducen desde
el árbol, no desde el texto:
`<=>`, `XOR`, `LIKE` y los `NULL` conservan la semántica de MySQL, y lo que no tiene
traducción exacta se deja fuera con el motivo.

Las expresiones (`kabi-expr`) se prueban con esquemas, filas y expresiones al azar que
usan todos los operadores, funciones, literales y colaciones. De cada expresión:

- el texto normalizado y la forma serializada vuelven al mismo árbol; un texto o unos
  bytes manipulados dan un error o una expresión estable, nunca un pánico, y cada árbol
  tiene una sola forma serializada;
- el resultado es del tipo calculado al enlazar, y en modo estricto el primer aviso es
  el error;
- se cumplen la doble negación, De Morgan, `IN` como cadena de `OR`, `BETWEEN` como dos
  comparaciones, la simetría de las comparaciones y la conmutatividad de `+` y `*`;
- la aritmética entera y decimal coincide con una referencia en i128, desbordamientos
  incluidos, y el orden del texto con la clave de la colación;
- las expresiones anidadas hasta el límite caben en la pila prevista (`STACK_SIZE`).

```bash
cargo test -p kabi-expr --test expr_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-expr --test expr_sim
```

El analizador de sentencias (`kabi-sql`) se prueba con sentencias generadas al azar
directamente como árbol:

- el texto normalizado de cada una se analiza al mismo árbol y al mismo texto;
- la huella no contiene literales;
- el texto con piezas borradas, repetidas, movidas, cortadas o sustituidas por ruido da
  un error con código o una sentencia cuyo texto normalizado es estable, nunca un
  pánico.

```bash
cargo test -p kabi-sql --test sql_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-sql --test sql_sim
```

La ejecución de sentencias se prueba contra un modelo en memoria que no usa índices.
Cada semilla ejecuta cientos de sentencias SQL al azar:

- los índices cambian durante la prueba (compuestos, descendentes, únicos) y el `WHERE`
  mezcla igualdades, rangos, `OR`, `NOT` y constantes de otro tipo: el acceso elegido da
  las mismas filas que recorrer la tabla;
- `INSERT` (con `IGNORE`, `REPLACE` y `ON DUPLICATE KEY UPDATE`), `UPDATE` y `DELETE` dan
  las mismas filas afectadas, el mismo error y el mismo estado, y una sentencia que falla
  no deja nada;
- transacciones, puntos de guardado y DDL dentro de la transacción;
- con una segunda tabla: `JOIN` interno y externo (con y sin índice en la interior),
  `GROUP BY` con agregados, `DISTINCT`, subconsultas escalares, `EXISTS`, `IN` y `NOT IN`
  con sus `NULL`; `UNION`, `INTERSECT` y `EXCEPT` como multiconjuntos; `WITH` con una
  expresión leída dos veces, series recursivas y caminos por un grafo con ciclos; y
  funciones de ventana (puesto, acumulado por partición, fila anterior);
- `UPDATE` y `DELETE` de varias tablas y con subconsultas: mismas filas afectadas y
  mismo estado en las dos tablas;
- `ANALYZE TABLE` se ejecuta en momentos al azar, así que las mismas consultas corren
  con y sin estadísticas, y con estadísticas viejas: el orden de las tablas, el índice
  o el hash join que elija el optimizador no pueden cambiar el resultado. `EXPLAIN` y
  `EXPLAIN ANALYZE` de esas consultas tampoco;
- una segunda cuenta recibe y pierde permisos al azar, y entra a probarlos: puede
  exactamente lo que el modelo dice, y lo demás da el error de permiso que toca;
- las consultas se repiten preparadas (`PREPARE` y `EXECUTE`) y dan las mismas filas;
  `information_schema` cuenta los mismos índices y columnas que el modelo;
- el contador `AUTO_INCREMENT` no retrocede ni se repite tras reabrir la base de datos;
- una de cada cinco sentencias se ejecuta antes con alguien que pide cortarla en un
  punto al azar: si puede, da el error 1317 y no deja nada (se repite entera y tiene
  que coincidir con el modelo); si no puede, no se entera.

```bash
cargo test -p kabi-sql --test exec_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-sql --test exec_sim
```

El códec del protocolo (`kabi-wire`) se prueba con mensajes al azar de todas las
clases y con capacidades al azar:

- lo que se escribe y se lee vuelve igual, también partido en paquetes que llegan en
  trozos de cualquier tamaño;
- con bytes cambiados, cortados o añadidos, cada lector da un error o un mensaje, nunca
  un pánico ni una lectura fuera del mensaje.

```bash
cargo test -p kabi-wire --test wire_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-wire --test wire_sim
```

La conexión (`kabi-server`) se prueba con muchas conexiones contra el mismo motor:

- clientes honrados, con y sin TLS, cuyos bytes llegan en trozos de cualquier tamaño:
  cada resultado es el que da el motor directamente, y sin TLS no se entra hasta haber
  entrado antes con la contraseña;
- atacantes que no conocen ninguna contraseña y envían saludos, respuestas y órdenes con
  bytes cambiados, cortados o añadidos: la conexión nunca entra en pánico, nunca los da
  por autenticados y nunca ejecuta nada suyo, tampoco un `KILL`;
- un cliente honrado a veces envía un `KILL` (la conexión lo pide y espera el
  veredicto) y a veces alguien pide cortar su sentencia mientras se ejecuta: se corta
  solo si quien lo pide es de su cuenta o tiene el permiso;
- mientras una conexión ejecuta, a veces llega otra nueva, a trozos: entra por la
  puerta del motor y ve la lista de conexiones, pero su consulta no se ejecuta hasta
  que le toca. Llegue cada trozo cuando llegue, recibe lo mismo.

```bash
cargo test -p kabi-server --test conn_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-server --test conn_sim
```

El servidor se prueba con sockets de verdad (`cargo test -p kabi-server --test server`) y,
a mano, contra un cliente real de MySQL: `crates/kabi-server/tests/compat/pymysql_check.py`
usa PyMySQL contra un `kabid run` recién arrancado.

El driver (`kabi-client`) se prueba sin red contra la conexión de verdad del servidor y
contra un servidor malicioso:

- con el servidor honrado, los bytes van y vienen en trozos de cualquier tamaño, se
  entra por el camino que toca (con TLS, sin TLS o no se entra) y cada resultado es el
  que da el motor directamente, con cada valor en su tipo;
- al servidor malicioso se le hace responder lo mismo con bytes cambiados, cortados o
  añadidos: el driver nunca entra en pánico, nunca escribe la contraseña sin cifrar, no
  escribe nada antes de TLS salvo el `SSLRequest`, no guarda más de lo que su límite
  permite y no vuelve a usar una conexión rota.

```bash
cargo test -p kabi-client --test client_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-client --test client_sim
```

Cada regla de seguridad del driver tiene además su prueba contra un servidor de guion
(`--test rules`), y el driver entero se prueba contra un `kabid` de verdad en un puerto
libre (`--test client`).

## Licencia

Apache License 2.0. Consulta [LICENSE](LICENSE). La criptografía es la de AWS-LC, a
través de `aws-lc-rs` (licencias ISC y Apache 2.0); ver `NOTICE`. La tabla de pesos de
`utf8mb4_0900_ai_ci` se deriva de la DUCET 9.0.0 de Unicode, bajo la licencia de datos
de Unicode; ver [NOTICE](NOTICE).
