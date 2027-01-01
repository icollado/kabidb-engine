//! Bloqueos compartidos y exclusivos con detección de interbloqueos al encolar.
//!
//! Estrategia de InnoDB: los conflictos se resuelven esperando, no abortando, y cada
//! espera añade aristas al grafo de espera. Si una arista cerraría un ciclo, la petición
//! es un interbloqueo y su transacción es la víctima. Sin escalado de bloqueos (Db2 y
//! SQL Server escalan, y eso produce bloqueos falsos).
//!
//! Las filas se bloquean en modo exclusivo. El modo compartido sirve para los bloqueos
//! de metadatos (el MDL de MySQL: el DML de una tabla la bloquea compartida y el DDL
//! exclusiva), y en un solo grafo, así que un interbloqueo entre DDL y DML se detecta
//! igual que uno entre filas.
//!
//! Gestor *sans-IO*: una petición que debe esperar devuelve [`Acquire::Wait`] y quien
//! llama la repite cuando el titular termine.

use crate::TxnId;
use std::collections::{BTreeMap, BTreeSet};

/// Clave de bloqueo: espacio (raíz del árbol de una tabla, o un espacio reservado) y
/// clave dentro de él.
pub type LockKey = (u64, Vec<u8>);

/// Modo de un bloqueo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LockMode {
    /// Compatible con otros compartidos.
    Shared,
    /// Incompatible con cualquier otro.
    Exclusive,
}

/// Resultado de pedir un bloqueo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acquire {
    /// Concedido (o ya era nuestro en un modo igual o más fuerte).
    Granted,
    /// Lo tiene otra transacción en un modo incompatible: repetir cuando termine.
    Wait(TxnId),
    /// Esperar cerraría un ciclo: la transacción que pide es la víctima.
    Deadlock,
}

#[derive(Debug, Default)]
struct Holders {
    exclusive: Option<TxnId>,
    shared: BTreeSet<TxnId>,
}

impl Holders {
    /// Titulares incompatibles con `txn` pidiendo en `mode`.
    fn conflicts(&self, txn: TxnId, mode: LockMode) -> Vec<TxnId> {
        let mut out: Vec<TxnId> = self.exclusive.filter(|&h| h != txn).into_iter().collect();
        if mode == LockMode::Exclusive {
            out.extend(self.shared.iter().copied().filter(|&h| h != txn));
        }
        out
    }

    fn is_empty(&self) -> bool {
        self.exclusive.is_none() && self.shared.is_empty()
    }
}

/// Tabla de bloqueos.
#[derive(Debug, Default)]
pub struct LockManager {
    held: BTreeMap<LockKey, Holders>,
    by_txn: BTreeMap<TxnId, BTreeSet<LockKey>>,
    waits_for: BTreeMap<TxnId, BTreeSet<TxnId>>,
}

impl LockManager {
    /// Pide el bloqueo exclusivo de `key` para `txn`.
    pub fn acquire(&mut self, txn: TxnId, key: &LockKey) -> Acquire {
        self.acquire_mode(txn, key, LockMode::Exclusive)
    }

    /// Pide el bloqueo de `key` en `mode` para `txn`. Pedir exclusivo teniendo
    /// compartido lo sube de modo.
    pub fn acquire_mode(&mut self, txn: TxnId, key: &LockKey, mode: LockMode) -> Acquire {
        let conflicts = self
            .held
            .get(key)
            .map(|h| h.conflicts(txn, mode))
            .unwrap_or_default();
        if conflicts.is_empty() {
            let h = self.held.entry(key.clone()).or_default();
            match mode {
                LockMode::Exclusive => {
                    h.shared.remove(&txn);
                    h.exclusive = Some(txn);
                }
                LockMode::Shared if h.exclusive != Some(txn) => {
                    h.shared.insert(txn);
                }
                LockMode::Shared => {}
            }
            self.by_txn.entry(txn).or_default().insert(key.clone());
            self.waits_for.remove(&txn);
            return Acquire::Granted;
        }
        if conflicts.iter().any(|&h| self.reaches(h, txn)) {
            self.waits_for.remove(&txn);
            return Acquire::Deadlock;
        }
        self.waits_for
            .insert(txn, conflicts.iter().copied().collect());
        Acquire::Wait(conflicts[0])
    }

    /// ¿Llega alguna cadena de esperas desde `from` hasta `to`?
    fn reaches(&self, from: TxnId, to: TxnId) -> bool {
        let mut seen = BTreeSet::new();
        let mut stack = vec![from];
        while let Some(cur) = stack.pop() {
            if cur == to {
                return true;
            }
            if !seen.insert(cur) {
                continue;
            }
            if let Some(next) = self.waits_for.get(&cur) {
                stack.extend(next.iter().copied());
            }
        }
        false
    }

    /// `true` si `txn` tiene el bloqueo exclusivo de `key`.
    pub fn holds(&self, txn: TxnId, key: &LockKey) -> bool {
        self.held.get(key).is_some_and(|h| h.exclusive == Some(txn))
    }

    /// Modo en que `txn` tiene `key`, si lo tiene.
    pub fn mode_of(&self, txn: TxnId, key: &LockKey) -> Option<LockMode> {
        let h = self.held.get(key)?;
        if h.exclusive == Some(txn) {
            Some(LockMode::Exclusive)
        } else if h.shared.contains(&txn) {
            Some(LockMode::Shared)
        } else {
            None
        }
    }

    /// `true` si `txn` tiene algún bloqueo.
    pub fn holds_any(&self, txn: TxnId) -> bool {
        self.by_txn.get(&txn).is_some_and(|keys| !keys.is_empty())
    }

    /// Suelta todo lo de `txn` y borra las esperas hacia ella y desde ella: quienes la
    /// esperaban repetirán su petición.
    pub fn release_all(&mut self, txn: TxnId) {
        for key in self.by_txn.remove(&txn).unwrap_or_default() {
            if let Some(h) = self.held.get_mut(&key) {
                if h.exclusive == Some(txn) {
                    h.exclusive = None;
                }
                h.shared.remove(&txn);
                if h.is_empty() {
                    self.held.remove(&key);
                }
            }
        }
        self.waits_for.remove(&txn);
        self.waits_for.retain(|_, holders| {
            holders.remove(&txn);
            !holders.is_empty()
        });
    }

    /// Suelta los bloqueos de `txn` en el espacio `space` (un árbol que la transacción
    /// liberó al volver a un punto de guardado: sus páginas se pueden reutilizar).
    pub fn release_space(&mut self, txn: TxnId, space: u64) {
        let Some(mine) = self.by_txn.get_mut(&txn) else {
            return;
        };
        let keys: Vec<LockKey> = mine.iter().filter(|k| k.0 == space).cloned().collect();
        for key in keys {
            mine.remove(&key);
            if let Some(h) = self.held.get_mut(&key) {
                if h.exclusive == Some(txn) {
                    h.exclusive = None;
                }
                h.shared.remove(&txn);
                if h.is_empty() {
                    self.held.remove(&key);
                }
            }
        }
    }

    /// Claves con algún bloqueo concedido.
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
    use LockMode::{Exclusive, Shared};

    fn k(n: u8) -> LockKey {
        (1, vec![n])
    }

    #[test]
    fn releasing_a_space_keeps_the_other_locks() {
        let mut m = LockManager::default();
        assert_eq!(m.acquire(1, &(7, vec![1])), Acquire::Granted);
        assert_eq!(m.acquire(1, &(8, vec![1])), Acquire::Granted);
        m.release_space(1, 7);
        assert!(!m.holds(1, &(7, vec![1])));
        assert!(m.holds(1, &(8, vec![1])));
        assert_eq!(m.acquire(2, &(7, vec![1])), Acquire::Granted);
        assert_eq!(m.acquire(2, &(8, vec![1])), Acquire::Wait(1));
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

    #[test]
    fn shared_locks_coexist_and_block_exclusive() {
        let mut lm = LockManager::default();
        assert_eq!(lm.acquire_mode(1, &k(1), Shared), Acquire::Granted);
        assert_eq!(lm.acquire_mode(2, &k(1), Shared), Acquire::Granted);
        assert_eq!(lm.acquire_mode(3, &k(1), Exclusive), Acquire::Wait(1));
        lm.release_all(1);
        assert_eq!(lm.acquire_mode(3, &k(1), Exclusive), Acquire::Wait(2));
        lm.release_all(2);
        assert_eq!(lm.acquire_mode(3, &k(1), Exclusive), Acquire::Granted);
        assert_eq!(lm.acquire_mode(1, &k(1), Shared), Acquire::Wait(3));
        // Un exclusivo cubre al compartido de la misma transacción.
        assert_eq!(lm.acquire_mode(3, &k(1), Shared), Acquire::Granted);
        assert_eq!(lm.mode_of(3, &k(1)), Some(Exclusive));
    }

    #[test]
    fn upgrade_deadlock_is_detected() {
        // Dos lectores que quieren subir a exclusivo: el clásico interbloqueo de MDL.
        let mut lm = LockManager::default();
        lm.acquire_mode(1, &k(1), Shared);
        lm.acquire_mode(2, &k(1), Shared);
        assert_eq!(lm.acquire_mode(1, &k(1), Exclusive), Acquire::Wait(2));
        assert_eq!(lm.acquire_mode(2, &k(1), Exclusive), Acquire::Deadlock);
        lm.release_all(2);
        assert_eq!(lm.acquire_mode(1, &k(1), Exclusive), Acquire::Granted);
        assert!(lm.holds(1, &k(1)));
    }
}
