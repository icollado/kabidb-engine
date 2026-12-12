use crate::queue::EventQueue;
use kabi_env::{NodeId, Rng};
use std::collections::BTreeMap;

/// Comportamiento de la red simulada. Los tiempos van en nanosegundos virtuales.
#[derive(Debug, Clone)]
pub struct NetConfig {
    /// Retraso mínimo de un mensaje.
    pub min_delay: u64,
    /// Retraso máximo de un mensaje. Con retrasos distintos, los mensajes llegan desordenados.
    pub max_delay: u64,
    /// Probabilidad de perder un mensaje.
    pub drop: f64,
    /// Probabilidad de entregar un mensaje dos veces.
    pub duplicate: f64,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            min_delay: crate::MILLIS,
            max_delay: 10 * crate::MILLIS,
            drop: 0.0,
            duplicate: 0.0,
        }
    }
}

/// Mensaje en tránsito.
#[derive(Debug, Clone)]
pub struct Packet<M> {
    /// Nodo que lo envía.
    pub from: NodeId,
    /// Nodo destino.
    pub to: NodeId,
    /// Contenido.
    pub msg: M,
}

/// Red simulada con retraso, pérdidas, duplicados, desorden y particiones.
#[derive(Debug)]
pub struct Network<M> {
    /// Configuración vigente; se puede cambiar en cualquier momento.
    pub config: NetConfig,
    in_flight: EventQueue<Packet<M>>,
    group: BTreeMap<NodeId, u32>,
}

impl<M: Clone> Network<M> {
    /// Red sin particiones.
    pub fn new(config: NetConfig) -> Self {
        Self {
            config,
            in_flight: EventQueue::new(),
            group: BTreeMap::new(),
        }
    }

    /// `true` si `a` y `b` están en el mismo lado de la partición.
    pub fn connected(&self, a: NodeId, b: NodeId) -> bool {
        self.group.get(&a).copied().unwrap_or(0) == self.group.get(&b).copied().unwrap_or(0)
    }

    /// Divide la red: cada grupo solo se comunica dentro de sí mismo.
    pub fn partition(&mut self, groups: &[Vec<NodeId>]) {
        self.group.clear();
        for (i, nodes) in groups.iter().enumerate() {
            for &node in nodes {
                self.group.insert(node, i as u32);
            }
        }
    }

    /// Quita todas las particiones.
    pub fn heal(&mut self) {
        self.group.clear();
    }

    /// Envía un mensaje en el instante `now`. Puede perderse, duplicarse o retrasarse.
    pub fn send(&mut self, now: u64, from: NodeId, to: NodeId, msg: M, rng: &mut Rng) {
        if !self.connected(from, to) || rng.chance(self.config.drop) {
            return;
        }
        let copies = if rng.chance(self.config.duplicate) {
            2
        } else {
            1
        };
        for _ in 0..copies {
            let delay = rng.range(self.config.min_delay, self.config.max_delay + 1);
            self.in_flight.push(
                now + delay,
                Packet {
                    from,
                    to,
                    msg: msg.clone(),
                },
            );
        }
    }

    /// Instante de la próxima llegada.
    pub fn next_time(&self) -> Option<u64> {
        self.in_flight.next_time()
    }

    /// Saca la próxima llegada. Quien llama debe descartarla si, al llegar, los nodos ya
    /// no están conectados ([`Network::connected`]).
    pub fn pop(&mut self) -> Option<(u64, Packet<M>)> {
        self.in_flight.pop()
    }

    /// Mensajes en tránsito.
    pub fn in_flight(&self) -> usize {
        self.in_flight.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_blocks_messages_until_healed() {
        let mut rng = Rng::new(1);
        let mut net = Network::new(NetConfig::default());
        net.partition(&[vec![1], vec![2, 3]]);
        net.send(0, 1, 2, "x", &mut rng);
        net.send(0, 2, 3, "y", &mut rng);
        assert_eq!(net.in_flight(), 1);
        net.heal();
        assert!(net.connected(1, 2));
    }
}
