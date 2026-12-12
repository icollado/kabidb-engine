//! Bloqueos de fila exclusivos con detección de interbloqueos al encolar.
//!
//! Estrategia de InnoDB: los conflictos se resuelven esperando, no abortando, y cada
//! espera añade una arista al grafo de espera. Si la arista cerraría un ciclo, la
//! petición es un interbloqueo y su transacción es la víctima. Sin escalado de bloqueos
//! (Db2 y SQL Server escalan, y eso produce bloqueos falsos).
//!
//! Gestor *sans-IO*: una petición que debe esperar devuelve [`Acquire::Wait`] y quien
//! llama la repite cuando el titular termine. Cada transacción espera como mucho a una
//! sola, así que el grafo tiene una arista de salida por nodo.

use crate::TxnId;
use std::collections::BTreeMap;

/// Clave de bloqueo: tabla (raíz de su árbol) y clave de fila.
pub type LockKey = (u64, Vec<u8>);

/// Resultado de pedir un bloqueo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acquire {
    /// Concedido (o ya era nuestro).
    Granted,
    /// Lo tiene otra transacción: repetir cuando termine.
    Wait(TxnId),
    /// Esperar cerraría un ciclo: la transacción que pide es la víctima.
    Deadlock,
}

/// Tabla de bloqueos.
#[derive(Debug, Default)]
pub struct LockManager {
    held: BTreeMap<LockKey, TxnId>,
    by_txn: BTreeMap<TxnId, Vec<LockKey>>,
    waits_for: BTreeMap<TxnId, TxnId>,
}

impl LockManager {
    /// Pide el bloqueo exclusivo de `key` para `txn`.
    pub fn acquire(&mut self, txn: TxnId, key: &LockKey) -> Acquire {
        match self.held.get(key) {
            None => {
                self.held.insert(key.clone(), txn);
                self.by_txn.entry(txn).or_default().push(key.clone());
                self.waits_for.remove(&txn);
                Acquire::Granted
            }
            Some(&h) if h == txn => {
                self.waits_for.remove(&txn);
                Acquire::Granted
            }
            Some(&h) => {
                // ¿Llega la cadena de esperas desde el titular hasta nosotros?
                let mut cur = h;
                for _ in 0..=self.waits_for.len() {
                    if cur == txn {
                        self.waits_for.remove(&txn);
                        return Acquire::Deadlock;
                    }
                    match self.waits_for.get(&cur) {
                        Some(&next) => cur = next,
                        None => break,
                    }
                }
                self.waits_for.insert(txn, h);
                Acquire::Wait(h)
            }
        }
    }

    /// `true` si `txn` tiene el bloqueo de `key`.
    pub fn holds(&self, txn: TxnId, key: &LockKey) -> bool {
        self.held.get(key) == Some(&txn)
    }

    /// Suelta todo lo de `txn` y borra las esperas hacia ella y desde ella: quienes la
    /// esperaban repetirán su petición.
    pub fn release_all(&mut self, txn: TxnId) {
        for key in self.by_txn.remove(&txn).unwrap_or_default() {
            self.held.remove(&key);
        }
        self.waits_for.remove(&txn);
        self.waits_for.retain(|_, holder| *holder != txn);
    }

    /// Bloqueos concedidos en total.
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// `true` si no hay bloqueos concedidos.
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(n: u8) -> LockKey {
        (1, vec![n])
    }

    #[test]
    fn grant_wait_release() {
        let mut lm = LockManager::default();
        assert_eq!(lm.acquire(1, &k(1)), Acquire::Granted);
        assert_eq!(lm.acquire(1, &k(1)), Acquire::Granted);
        assert_eq!(lm.acquire(2, &k(1)), Acquire::Wait(1));
        lm.release_all(1);
        assert_eq!(lm.acquire(2, &k(1)), Acquire::Granted);
        assert!(lm.holds(2, &k(1)));
    }

    #[test]
    fn detects_cycles() {
        let mut lm = LockManager::default();
        lm.acquire(1, &k(1));
        lm.acquire(2, &k(2));
        lm.acquire(3, &k(3));
        assert_eq!(lm.acquire(1, &k(2)), Acquire::Wait(2));
        assert_eq!(lm.acquire(2, &k(3)), Acquire::Wait(3));
        assert_eq!(lm.acquire(3, &k(1)), Acquire::Deadlock);
        // Sin ciclo falso cuando la espera ya no es real.
        lm.release_all(2);
        assert_eq!(lm.acquire(3, &k(2)), Acquire::Granted);
    }
}
