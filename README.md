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
> - Transacciones MVCC con bloqueos de fila y detección de interbloqueos. Las versiones
>   antiguas se purgan con un horizonte, y se puede leer en el pasado (`AS OF`).
> - Catálogo transaccional:
>   - esquemas, tablas en clúster e índices secundarios;
>   - `ADD`/`DROP COLUMN` instantáneos y DDL transaccional;
>   - papelera con `UNDROP` y purga por retención;
>   - tipos `DECIMAL`, `DATE`, `DATETIME`, `TIMESTAMP`, `TIME` y `YEAR`, y collation
>     `utf8mb4_0900_ai_ci`;
>   - exportación del DDL a MySQL, MariaDB, Oracle, SQL Server, Db2 y PostgreSQL según
>     versión y edición.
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
| `kabi-txn` | HLC, intenciones, commits en paralelo, bloqueos |
| `kabi-catalog` | Catálogo transaccional, tablas, índices y exportación de DDL |
| `kabi-sql` | Parser, optimizador y ejecución vectorizada |
| `kabi-proc` | Procedimientos almacenados, funciones y triggers |
| `kabi-agent` | Agente de tareas y planes de mantenimiento |
| `kabi-wire` | Protocolo de cliente MySQL 8.4 |
| `kabi-client` | Driver Rust y API de administración del clúster |
| `kabi-server` | Binario del nodo (`kabid`) |
| `kabi-tests` | Compatibilidad, Jepsen/Elle y benchmarks |

## Compilar

```bash
cargo build                 # todo el workspace
cargo run -p kabi-server    # arranca el nodo (kabid)
cargo test                  # pruebas
cargo clippy --all-targets  # lints
```

## Simulación determinista

Raft se prueba en un clúster simulado de 3 o 5 nodos con caídas, `fsync` fallidos,
escrituras rotas, particiones, pérdida y desorden de mensajes y saltos de reloj. Cada
ejecución depende solo de su semilla, así que cualquier fallo se reproduce exactamente.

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
- los árboles creados y borrados dentro de transacciones.

A veces, y tras la mitad de las caídas, se abortan todas las sesiones y se purga todo.
Entonces no debe quedar ninguna versión, y ninguna página debe perderse.

```bash
cargo test -p kabi-txn --test txn_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-txn --test txn_sim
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
  todo cada página vuelve a la lista libre.

```bash
cargo test -p kabi-catalog --test catalog_sim
KABI_SIM_SEEDS=10000 cargo test --release -p kabi-catalog --test catalog_sim
```

La exportación del DDL se configura con un destino como `mysql:8.4`, `mariadb:10.6`,
`oracle:19c:enterprise+advanced-security`, `sqlserver:2019:standard`, `db2:11.5` o
`postgresql:16`, y devuelve las sentencias más los avisos de lo que el destino no puede
expresar igual (rango de enteros sin signo, orden del texto, `NULL` en índices únicos,
cifrado según la edición).

## Licencia

Apache License 2.0. Consulta [LICENSE](LICENSE). La tabla de pesos de
`utf8mb4_0900_ai_ci` se deriva de la DUCET 9.0.0 de Unicode, bajo la licencia de datos
de Unicode; ver [NOTICE](NOTICE).
