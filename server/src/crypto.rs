use std::{fs, io, net::IpAddr, path::Path};

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, SanType};
use sha2::{Digest, Sha256};

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(data: impl AsRef<[u8]>) -> String {
    hex(&Sha256::digest(data.as_ref()))
}

/// 256 random bits as hex. Long enough that a plain SHA-256 is a safe way to store it.
pub fn random_secret() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the system random generator must work");
    hex(&b)
}

/// A code a person can type, for example "K7QF-M2XA-9TRC-4HWD" (80 bits).
pub fn setup_code() -> String {
    const LETTERS: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("the system random generator must work");
    let mut s = String::new();
    for (i, x) in b.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            s.push('-');
        }
        s.push(LETTERS[usize::from(x % 32)] as char);
    }
    s
}

pub fn same(a: &str, b: &str) -> bool {
    // Comparing digests hides where the first difference is.
    Sha256::digest(a) == Sha256::digest(b)
}

pub fn hash_password(password: &str) -> Result<String, String> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    PasswordHash::new(stored)
        .is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

pub struct TlsFiles {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    /// SHA-256 of the DER certificate, lower-case hex. The PCs pin this value.
    pub sha256: String,
}

/// Loads the certificate, or makes one at first start.
/// It is valid for 10 years because every PC pins it: a new one means visiting all PCs again.
pub fn load_or_create_cert(dir: &Path, ip: IpAddr) -> io::Result<TlsFiles> {
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    if !cert_path.exists() && !key_path.exists() {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, format!("OfficeAdminStarter {ip}"));
        p.subject_alt_names = vec![SanType::IpAddress(ip)];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = time::OffsetDateTime::now_utc();
        p.not_before = now - time::Duration::days(2);
        p.not_after = now + time::Duration::days(3650);
        let key = KeyPair::generate().map_err(io::Error::other)?;
        let cert = p.self_signed(&key).map_err(io::Error::other)?;
        write_private(&key_path, key.serialize_pem().as_bytes())?;
        fs::write(&cert_path, cert.pem())?;
    }
    let cert_pem = fs::read(&cert_path)?;
    let key_pem = fs::read(&key_path)?;
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let der = CertificateDer::from_pem_slice(&cert_pem).map_err(io::Error::other)?;
    Ok(TlsFiles { sha256: sha256_hex(&der), cert_pem, key_pem })
}

fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_round_trip() {
        let h = hash_password("correct horse").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("x", "not a hash"));
    }

    #[test]
    fn codes_and_secrets() {
        assert_eq!(setup_code().len(), 19);
        assert_eq!(random_secret().len(), 64);
        assert_ne!(random_secret(), random_secret());
        assert!(same("a", "a") && !same("a", "b"));
    }
}
