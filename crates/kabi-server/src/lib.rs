//! El servidor de KabiDB: lo que hay entre un cliente de MySQL y el motor.
//!
//! - [`node`]: el nodo en disco, con su clave maestra.
//! - [`acl`]: quién puede leer un fichero en Windows.
//! - [`cluster`]: un grupo Raft sobre disco y red de verdad, con TLS mutuo entre nodos.
//! - [`conn`]: la conexión de un cliente, una máquina de estados sin E/S que habla el
//!   protocolo, lo autentica y ejecuta sus órdenes.
//! - [`log`]: el registro, a la salida de errores o a un fichero.
//! - [`server`]: la escucha TCP, TLS y el bucle que atiende las conexiones.

pub mod acl;
pub mod cluster;
pub mod conn;
pub mod log;
pub mod maintenance;
pub mod node;
pub mod server;
