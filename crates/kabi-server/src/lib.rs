//! El servidor de KabiDB: lo que hay entre un cliente de MySQL y el motor.
//!
//! De momento, la conexión ([`conn::Connection`]): una máquina de estados sin E/S que
//! recibe bytes de un cliente, habla el protocolo, lo autentica y ejecuta sus órdenes.
//! Los sockets y TLS llegan con el hito 8.

pub mod conn;
pub mod node;
