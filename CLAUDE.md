# KabiDB Engine

Motor de base de datos distribuido en **Rust**, compatible con **MySQL 8.4 LTS**, con HA
mediante multi-Raft. Repositorio **público**, licencia **Apache 2.0**. El cliente de escritorio
(KabiDB, Tauri) vive en un repo privado aparte y depende solo de `kabi-client`.

## Estructura

Workspace de Cargo; un crate por capa en `crates/`. Las dependencias bajan de capa, nunca suben:

`kabi-server` → `kabi-agent` → `kabi-proc` → `kabi-sql` → `kabi-catalog` → `kabi-txn` → `kabi-raft` → `kabi-storage` → `kabi-types`

`kabi-wire` y `kabi-client` solo dependen de `kabi-types`. `kabi-env` define las interfaces
de disco, reloj y aleatoriedad; `kabi-sim` y `kabi-runtime` las implementan y solo dependen
de `kabi-env`.

## Reglas

- Todo el código de E/S, red, reloj y aleatoriedad pasa por las interfaces de `kabi-env`,
  para poder ejecutarlo en simulación determinista. Nada de `HashMap` con orden aleatorio
  ni relojes del sistema en la lógica: usar `BTreeMap` y el `Rng` con semilla.
- Los protocolos (Raft, transacciones) se escriben como máquinas de estados sin E/S.
- Un cambio en Raft exige pasar 10.000 semillas:
  `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-raft --test simulation`.
  Un cambio en el buffer manager, lo mismo con
  `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-storage --test buffer_sim`, y uno en
  el B+tree (o en el buffer manager) también con `--test btree_sim`. Un cambio en
  transacciones o MVCC: `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-txn --test txn_sim`.
  Un cambio en el catálogo, el DDL, el formato de filas o los índices (o en transacciones):
  `KABI_SIM_SEEDS=10000 cargo test --release -p kabi-catalog --test catalog_sim`.
  Si se cambia el simulador, comprobar que sigue detectando fallos inyectados a mano.
- En cada pieza de diseño, partir de la mejor estrategia conocida de Oracle, SQL Server,
  MySQL/InnoDB e IBM Db2 (y de la investigación reciente), y dejar escrito de dónde viene.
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
