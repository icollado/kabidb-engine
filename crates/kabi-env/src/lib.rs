//! Interfaces del entorno (disco, reloj, aleatoriedad) que comparten el runtime de
//! producción (`kabi-runtime`) y el de simulación determinista (`kabi-sim`).
//!
//! El código del motor solo habla con el mundo exterior a través de estas interfaces.
//! Así se ejecuta igual en producción y dentro del simulador, donde cada fallo se
//! reproduce con una semilla.

use std::io;

/// Identificador de un nodo del clúster. El 0 está reservado y no es un nodo válido.
pub type NodeId = u64;

/// Reloj monotónico.
pub trait Clock {
    /// Nanosegundos transcurridos desde un origen fijo.
    fn now_nanos(&self) -> u64;
}

/// Fichero o dispositivo con E/S posicional.
///
/// Las escrituras no son duraderas hasta que [`Disk::sync`] termina bien. Si `sync`
/// falla, el contenido no sincronizado queda indeterminado: quien llama debe detener el
/// proceso y recuperarse desde lo último sincronizado, nunca reintentar el `sync`.
pub trait Disk {
    /// Tamaño actual en bytes.
    fn len(&self) -> u64;

    /// `true` si el disco está vacío.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Lee exactamente `buf.len()` bytes desde `offset`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;

    /// Escribe `data` en `offset`, ampliando el tamaño si hace falta.
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;

    /// Recorta o amplía el tamaño a `len` bytes.
    fn set_len(&mut self, len: u64) -> io::Result<()>;

    /// Hace duraderas todas las escrituras anteriores.
    fn sync(&mut self) -> io::Result<()>;
}

/// Generador pseudoaleatorio determinista (xoshiro256**).
///
/// La misma semilla produce siempre la misma secuencia, en cualquier plataforma.
#[derive(Debug, Clone)]
pub struct Rng {
    s: [u64; 4],
}

impl Rng {
    /// Crea un generador a partir de una semilla (expandida con SplitMix64).
    pub fn new(seed: u64) -> Self {
        let mut x = seed;
        let mut next = || {
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        Self {
            s: [next(), next(), next(), next()],
        }
    }

    /// Siguiente valor de 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// Entero uniforme en `0..n`. `n` debe ser mayor que 0.
    pub fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0, "Rng::below(0)");
        ((u128::from(self.next_u64()) * u128::from(n)) >> 64) as u64
    }

    /// Entero uniforme en `lo..hi`. Exige `lo < hi`.
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        assert!(lo < hi, "Rng::range({lo}, {hi}) vacío");
        lo + self.below(hi - lo)
    }

    /// `true` con probabilidad `p`.
    pub fn chance(&mut self, p: f64) -> bool {
        ((self.next_u64() >> 11) as f64 / (1u64 << 53) as f64) < p
    }

    /// Generador independiente derivado de este, para dárselo a un componente.
    pub fn fork(&mut self) -> Self {
        Self::new(self.next_u64())
    }

    /// Baraja `items` (Fisher-Yates).
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            items.swap(i, j);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Rng;

    #[test]
    fn same_seed_same_sequence() {
        let mut a = Rng::new(7);
        let mut b = Rng::new(7);
        for _ in 0..1000 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        assert_ne!(Rng::new(7).next_u64(), Rng::new(8).next_u64());
    }

    #[test]
    fn range_stays_in_bounds() {
        let mut rng = Rng::new(1);
        for _ in 0..10_000 {
            let v = rng.range(10, 20);
            assert!((10..20).contains(&v));
        }
    }

    #[test]
    fn chance_is_roughly_calibrated() {
        let mut rng = Rng::new(3);
        let hits = (0..100_000).filter(|_| rng.chance(0.25)).count();
        assert!((23_000..27_000).contains(&hits), "{hits}");
    }
}
