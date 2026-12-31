//! HLN IDENTITY — Ed25519 peer identity + human fingerprint.
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Serialize, Deserialize)]
pub struct Identity {
    pub name: String,
    seed_hex: String,
    pub public_hex: String,
}
impl Identity {
    pub fn generate(name: &str) -> Self {
        let key = SigningKey::generate(&mut OsRng);
        Self { name: name.into(),
            seed_hex: hex(&key.to_bytes()),
            public_hex: hex(key.verifying_key().as_bytes()) }
    }
    pub fn from_seed(name: &str, seed: [u8; 32]) -> Self {
        let key = SigningKey::from_bytes(&seed);
        Self { name: name.into(), seed_hex: hex(&seed),
            public_hex: hex(key.verifying_key().as_bytes()) }
    }
    pub fn seed(&self) -> [u8; 32] { unhex32(&self.seed_hex) }
    pub fn peer_id(&self) -> String { fingerprint_of(&unhex32(&self.public_hex)) }
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        SigningKey::from_bytes(&self.seed()).sign(msg).to_bytes().to_vec()
    }
}
pub fn verify(public: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(public) else { return false };
    let Ok(sig) = Signature::from_slice(sig) else { return false };
    vk.verify(msg, &sig).is_ok()
}
/// Fingerprint: SHA-256 of public key, grouped hex — compare out of band.
pub fn fingerprint_of(public: &[u8; 32]) -> String {
    let digest = Sha256::digest(public);
    digest[..16].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}
pub fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
pub fn unhex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 { out[i] = u8::from_str_radix(&s[i*2..i*2+2], 16).unwrap_or(0); }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn sign_verify_fingerprint() {
        let id = Identity::generate("alice");
        let sig = id.sign(b"hello");
        assert!(verify(&unhex32(&id.public_hex), b"hello", &sig));
        assert!(!verify(&unhex32(&id.public_hex), b"tampered", &sig));
        assert_eq!(id.peer_id().len(), 47);
        assert_eq!(Identity::from_seed("a", id.seed()).peer_id(), id.peer_id());
    }
}
