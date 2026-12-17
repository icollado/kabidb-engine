//! `caching_sha2_password`: lo que calcula el cliente.
//!
//! El servidor envía un reto aleatorio y el cliente responde sin enviar la contraseña:
//! `SHA256(contraseña) XOR SHA256(SHA256(SHA256(contraseña)) || reto)`. Quien conozca
//! `SHA256(SHA256(contraseña))` puede comprobarlo; quien escuche no puede repetirlo con
//! otro reto.

use aws_lc_rs::digest;

/// Nombre del método.
pub const PLUGIN: &str = "caching_sha2_password";
/// Primer byte de los datos del servidor: la autenticación rápida bastó.
pub const FAST_OK: u8 = 0x03;
/// Primer byte de los datos del servidor: hace falta la contraseña, por un canal
/// seguro.
pub const FULL_NEEDED: u8 = 0x04;
/// Lo que envía un cliente sin canal seguro para pedir la clave RSA del servidor.
pub const REQUEST_PUBLIC_KEY: u8 = 0x02;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut cx = digest::Context::new(&digest::SHA256);
    for p in parts {
        cx.update(p);
    }
    cx.finish().as_ref().try_into().expect("32 bytes")
}

/// Respuesta del cliente al reto `nonce`. Sin contraseña, la respuesta es vacía.
pub fn scramble(password: &[u8], nonce: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let once = sha256(&[password]);
    let mask = sha256(&[&sha256(&[&once]), nonce]);
    once.iter().zip(mask).map(|(a, b)| a ^ b).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scramble_depends_on_password_and_nonce() {
        let nonce = [7u8; 20];
        let a = scramble(b"secreto", &nonce);
        assert_eq!(a.len(), 32);
        assert_eq!(a, scramble(b"secreto", &nonce));
        assert_ne!(a, scramble(b"secreta", &nonce));
        assert_ne!(a, scramble(b"secreto", &[8u8; 20]));
        assert!(scramble(b"", &nonce).is_empty());
        // Quien conoce SHA256(SHA256(contraseña)) recupera SHA256(contraseña) y la
        // comprueba: es lo que hace el servidor.
        let twice = sha256(&[&sha256(&[b"secreto"])]);
        let mask = sha256(&[&twice, &nonce]);
        let once: Vec<u8> = a.iter().zip(mask).map(|(x, m)| x ^ m).collect();
        assert_eq!(sha256(&[&once]), twice);
    }
}
