//! El servidor de KabiDB: lo que hay entre un cliente de MySQL y el motor.
//!
//! - [`node`]: el nodo en disco, con su clave maestra.
//! - [`conn`]: la conexión de un cliente, una máquina de estados sin E/S que habla el
//!   protocolo, lo autentica y ejecuta sus órdenes.
//! - [`server`]: la escucha TCP, TLS y el bucle que atiende las conexiones.

pub mod conn;
pub mod maintenance;
pub mod node;
pub mod server;
