//! Huella de un certificado: lo que un cliente fija para reconocer a un servidor cuyo
//! certificado está firmado por sí mismo, como la huella de una clave de SSH.

use aws_lc_rs::digest;
use std::fmt;
use std::str::FromStr;

/// SHA-256 del certificado en DER.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub [u8; 32]);

impl Fingerprint {
    /// Huella de un certificado en DER.
    pub fn of(cert_der: &[u8]) -> Self {
        let d = digest::digest(&digest::SHA256, cert_der);
        Fingerprint(d.as_ref().try_into().expect("32 bytes"))
    }
}

impl fmt::Display for Fingerprint {
    /// `SHA256:` y 64 dígitos hexadecimales en minúsculas.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SHA256:")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// El texto no es una huella.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadFingerprint;

impl fmt::Display for BadFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("una huella son 64 dígitos hexadecimales, con o sin `SHA256:` delante")
    }
}

impl std::error::Error for BadFingerprint {}

impl FromStr for Fingerprint {
    type Err = BadFingerprint;

    /// Admite el prefijo `SHA256:` y dos puntos o espacios entre los bytes. Tienen que
    /// ser exactamente 32 bytes: una huella cortada no vale.
    fn from_str(s: &str) -> Result<Self, BadFingerprint> {
        let s = s.trim();
        let body = match s.get(..7) {
            Some(p) if p.eq_ignore_ascii_case("SHA256:") => &s[7..],
            _ => s,
        };
        let mut out = [0u8; 32];
        let mut n = 0;
        for c in body.chars().filter(|c| !matches!(c, ':' | ' ')) {
            let d = c.to_digit(16).ok_or(BadFingerprint)? as u8;
            if n >= 64 {
                return Err(BadFingerprint);
            }
            out[n / 2] = out[n / 2] << 4 | d;
            n += 1;
        }
        if n != 64 {
            return Err(BadFingerprint);
        }
        Ok(Fingerprint(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_are_written_and_read() {
        // SHA-256 de la cadena vacía.
        let empty = "SHA256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let f = Fingerprint::of(b"");
        assert_eq!(f.to_string(), empty);
        assert_eq!(format!("{f:?}"), empty);
        assert_eq!(empty.parse::<Fingerprint>(), Ok(f));
        assert_eq!(empty[7..].to_uppercase().parse::<Fingerprint>(), Ok(f));
        assert_eq!(
            format!("sha256:{}", &empty[7..]).parse::<Fingerprint>(),
            Ok(f)
        );
        let colons: Vec<String> = f.0.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(
            format!(" {} ", colons.join(":")).parse::<Fingerprint>(),
            Ok(f)
        );
        assert_ne!(Fingerprint::of(b"a"), f);
        // Se resume el certificado entero, no su principio.
        assert_ne!(
            Fingerprint::of(&[7u8; 40]),
            Fingerprint::of(&[[7u8; 39].as_slice(), &[8]].concat())
        );
        assert_eq!(
            Fingerprint::of(b"abc").to_string(),
            "SHA256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        for bad in [
            "",
            "SHA256:",
            &empty[..empty.len() - 1],
            &format!("{empty}0"),
            &format!("{}g", &empty[..empty.len() - 1]),
            &format!("MD5:{}", &empty[7..]),
        ] {
            assert_eq!(bad.parse::<Fingerprint>(), Err(BadFingerprint), "{bad}");
        }
    }
}
