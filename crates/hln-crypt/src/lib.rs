//! HLN CRYPT — established primitives only: XChaCha20-Poly1305, HKDF-SHA256,
//! X25519 key agreement, bucket padding (SHADOW), replay window.
use chacha20poly1305::{aead::{Aead, KeyInit}, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use std::collections::HashSet;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroize;

#[derive(Debug)]
pub struct CryptError(pub String);
impl std::fmt::Display for CryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{}", self.0) }
}
impl std::error::Error for CryptError {}
pub type Result<T> = std::result::Result<T, CryptError>;
fn err<T>(m: &str) -> Result<T> { Err(CryptError(m.into())) }

pub fn random_bytes<const N: usize>() -> [u8; N] { let mut b = [0u8; N]; OsRng.fill_bytes(&mut b); b }

pub fn to_hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }
pub fn from_hex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 { return err("odd hex length"); }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2], 16).map_err(|_| CryptError("bad hex".into()))).collect()
}

/// Encrypt: returns nonce(24) || ciphertext.
pub fn encrypt(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce_bytes = random_bytes::<24>();
    let ct = cipher.encrypt(XNonce::from_slice(&nonce_bytes),
        chacha20poly1305::aead::Payload { msg: plaintext, aad })
        .map_err(|_| CryptError("encrypt failed".into()))?;
    Ok([nonce_bytes.as_slice(), &ct].concat())
}
pub fn decrypt(key: &[u8; 32], data: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 24 + 16 { return err("ciphertext too short"); }
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher.decrypt(XNonce::from_slice(&data[..24]),
        chacha20poly1305::aead::Payload { msg: &data[24..], aad })
        .map_err(|_| CryptError("decrypt failed (wrong key or tampered)".into()))
}

pub fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).expect("32-byte expand");
    out
}

/// X25519 static keypair for wrapping room keys to a peer.
pub struct WrapKeypair { secret: StaticSecret }
impl WrapKeypair {
    pub fn generate() -> Self { Self { secret: StaticSecret::random_from_rng(OsRng) } }
    pub fn from_bytes(b: [u8; 32]) -> Self { Self { secret: StaticSecret::from(b) } }
    pub fn public_bytes(&self) -> [u8; 32] { XPublic::from(&self.secret).to_bytes() }
    fn shared(&self, peer_public: &[u8; 32]) -> [u8; 32] {
        let shared = self.secret.diffie_hellman(&XPublic::from(*peer_public));
        hkdf32(shared.as_bytes(), b"hln-wrap-salt-v1", b"hln room-key wrap v1")
    }
    /// Wrap (encrypt) a 32-byte room key for `peer_public`.
    pub fn wrap_for(&self, peer_public: &[u8; 32], room_key: &[u8; 32]) -> Result<Vec<u8>> {
        let mut k = self.shared(peer_public);
        let out = encrypt(&k, room_key, b"hln-keyshare-v1");
        k.zeroize(); out
    }
    pub fn unwrap_from(&self, peer_public: &[u8; 32], wrapped: &[u8]) -> Result<[u8; 32]> {
        let mut k = self.shared(peer_public);
        let pt = decrypt(&k, wrapped, b"hln-keyshare-v1")?;
        k.zeroize();
        pt.try_into().map_err(|_| CryptError("wrapped key wrong length".into()))
    }
}

/// SHADOW padding: pad to fixed buckets so frame sizes leak less.
pub const PAD_BUCKETS: [usize; 6] = [256, 512, 1024, 2048, 4096, 8192];
pub fn pad(data: &[u8]) -> Vec<u8> {
    let target = PAD_BUCKETS.iter().copied().find(|&b| b >= data.len() + 4)
        .unwrap_or(((data.len() + 4).div_ceil(8192)) * 8192);
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out.resize(target, 0);
    out
}
pub fn unpad(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 4 { return err("padded frame too short"); }
    let len = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
    if 4 + len > data.len() { return err("padded length out of range"); }
    Ok(data[4..4 + len].to_vec())
}

/// Replay protection: monotonically tracked message ids per sender.
#[derive(Default)]
pub struct ReplayWindow { seen: HashSet<(String, u64)>, }
impl ReplayWindow {
    pub fn check_and_record(&mut self, sender: &str, seq: u64) -> bool {
        self.seen.insert((sender.to_string(), seq))
    }
}

/// Session key rotation (symmetric ratchet step): derive next key, erase old.
pub fn ratchet_step(key: &mut [u8; 32], context: &[u8]) {
    let next = hkdf32(key, b"hln-ratchet-salt-v1", context);
    key.zeroize();
    *key = next;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn encrypt_roundtrip_and_tamper() {
        let key = random_bytes::<32>();
        let ct = encrypt(&key, b"hello horizon", b"aad").unwrap();
        assert_eq!(decrypt(&key, &ct, b"aad").unwrap(), b"hello horizon");
        assert!(decrypt(&random_bytes::<32>(), &ct, b"aad").is_err());
        let mut bad = ct.clone(); bad[30] ^= 1;
        assert!(decrypt(&key, &bad, b"aad").is_err());
        assert!(decrypt(&key, &ct, b"other").is_err());
    }
    #[test] fn wrap_roundtrip() {
        let a = WrapKeypair::generate(); let b = WrapKeypair::generate();
        let room = random_bytes::<32>();
        let wrapped = a.wrap_for(&b.public_bytes(), &room).unwrap();
        assert_eq!(b.unwrap_from(&a.public_bytes(), &wrapped).unwrap(), room);
        let eve = WrapKeypair::generate();
        assert!(eve.unwrap_from(&a.public_bytes(), &wrapped).is_err());
    }
    #[test] fn padding_buckets() {
        for n in [0usize, 10, 250, 300, 5000] {
            let p = pad(&vec![7u8; n]);
            assert!(PAD_BUCKETS.contains(&p.len()) || p.len() % 8192 == 0, "len {}", p.len());
            assert_eq!(unpad(&p).unwrap().len(), n);
        }
        assert_eq!(pad(b"hi").len(), pad(&vec![0u8; 200]).len());
    }
    #[test] fn replay_and_ratchet() {
        let mut w = ReplayWindow::default();
        assert!(w.check_and_record("alice", 1));
        assert!(!w.check_and_record("alice", 1));
        assert!(w.check_and_record("bob", 1));
        let mut k = [3u8; 32]; let old = k;
        ratchet_step(&mut k, b"room-1");
        assert_ne!(k, old);
    }
}
