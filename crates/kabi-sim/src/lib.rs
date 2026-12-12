//! Runtime de simulación determinista: reloj, red, disco y fallos inyectables.
//!
//! Todo se mueve con tiempo virtual y un [`Rng`] con semilla, así que una ejecución
//! se repite exactamente con la misma semilla. Las piezas son:
//!
//! - [`SimDisk`]: disco que pierde lo no sincronizado si el nodo cae, puede romper la
//!   última escritura a medias y puede hacer fallar un `fsync`. Con
//!   [`SimDisk::crash_reordered`] pierde escrituras en cualquier orden y las rompe por
//!   sectores, como un disco real con escrituras en su sitio.
//! - [`Network`]: red con retraso, pérdida, duplicados, desorden y particiones.
//! - [`EventQueue`]: cola de eventos ordenada por tiempo virtual.
//! - [`SimClock`]: reloj virtual.

mod disk;
mod net;
mod queue;

pub use disk::SimDisk;
pub use kabi_env::{Clock, Disk, NodeId, Rng};
pub use net::{NetConfig, Network, Packet};
pub use queue::EventQueue;

/// Un milisegundo en nanosegundos, la unidad del tiempo virtual.
pub const MILLIS: u64 = 1_000_000;

/// Reloj virtual que solo avanza cuando lo mueve el simulador.
#[derive(Debug, Default, Clone)]
pub struct SimClock {
    now: u64,
}

impl SimClock {
    /// Mueve el reloj a `now`. El tiempo nunca retrocede.
    pub fn set(&mut self, now: u64) {
        assert!(now >= self.now, "el tiempo virtual no puede retroceder");
        self.now = now;
    }
}

impl Clock for SimClock {
    fn now_nanos(&self) -> u64 {
        self.now
    }
}
