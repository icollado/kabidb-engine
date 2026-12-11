# KabiDB Engine

Motor de base de datos distribuido en **Rust**, compatible con **MySQL 8.4 LTS**, con HA
mediante multi-Raft. Repositorio **público**, licencia **Apache 2.0**. El cliente de escritorio
(KabiDB, Tauri) vive en un repo privado aparte y depende solo de `kabi-client`.

## Estructura

Workspace de Cargo; un crate por capa en `crates/`. Las dependencias bajan de capa, nunca suben:

`kabi-server` → `kabi-agent` → `kabi-proc` → `kabi-sql` → `kabi-txn` → `kabi-raft` → `kabi-storage` → `kabi-types`

`kabi-wire` y `kabi-client` solo dependen de `kabi-types`. `kabi-sim` y `kabi-runtime` no
dependen de nadie.

## Reglas

- Todo el código de E/S, red, reloj y aleatoriedad pasa por las interfaces de `kabi-sim` /
  `kabi-runtime`, para poder ejecutarlo en simulación determinista.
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
