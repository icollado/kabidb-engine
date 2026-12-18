//! Protocolo de cliente MySQL 8.4, autenticación y TLS. Ver "Hito 7" en el documento de
//! diseño.
//!
//! Este crate no conoce el motor: solo bytes y valores. Cada mensaje se puede escribir
//! y leer, así que el servidor y el cliente Rust comparten el código y cada uno prueba
//! al otro.
//!
//! **Lo que llega no es de fiar.** Un cliente puede no estar autenticado todavía.
//! Ningún byte de entrada puede provocar un pánico, una reserva de memoria sin límite
//! ni una lectura fuera del mensaje: cada longitud se comprueba contra lo que queda
//! ([`codec::Reader`]).

pub mod auth;
pub mod caps;
pub mod codec;
pub mod column;
pub mod command;
pub mod handshake;
pub mod packet;
pub mod reply;
pub mod tls;
pub mod value;

pub use codec::Malformed;
