# KabiDB Engine

Motor de base de datos SQL distribuido, open source (Apache 2.0) y escrito en Rust.

- Compatible con **MySQL 8.4 LTS**: protocolo de cliente, dialecto SQL, tipos y collations.
- **Alta disponibilidad**: los datos se reparten en rangos replicados con Raft (3 o 5 réplicas)
  y el failover es automático.
- **Lógica en servidor**: procedimientos almacenados, funciones, triggers y eventos.
- **Planes de mantenimiento** al estilo SQL Server: copias, índices, estadísticas e integridad.

El cliente de escritorio es **KabiDB**, que vive en un repositorio aparte.

> Estado: esqueleto inicial. Todavía no hay nada funcional.

## Crates

| Crate | Responsabilidad |
| --- | --- |
| `kabi-sim` | Simulación determinista: reloj, red, disco y fallos inyectables |
| `kabi-runtime` | Runtime de producción: un hilo por núcleo, io_uring |
| `kabi-types` | Tipos, collations y `sql_mode` de MySQL 8.4 |
| `kabi-storage` | Buffer manager, B+tree, MVCC, checkpoints |
| `kabi-raft` | Multi-Raft, colocación de réplicas, cambios de membresía |
| `kabi-txn` | HLC, intenciones, commits en paralelo, bloqueos |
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

## Licencia

Apache License 2.0. Consulta [LICENSE](LICENSE).
