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

impl Identity {
    pub fn public_bytes(&self) -> [u8; 32] { unhex32(&self.public_hex) }
    /// Sign the protocol hello-binding payload (identity <-> Noise static).
    pub fn sign_hello_binding(&self, wrap_public_hex: &str, noise_static_hex: &str) -> String {
        hex(&self.sign(&format!("hln-hello-v2|{}|{wrap_public_hex}|{noise_static_hex}", self.name).into_bytes()))
    }
}
/// Verify a hello binding + optional fingerprint pin. Returns peer_id.
pub fn verify_hello_binding(name: &str, identity_public_hex: &str, wrap_public_hex: &str,
                            noise_static_hex: &str, signature_hex: &str,
                            pinned_fingerprint: Option<&str>) -> Result<String, String> {
    let public = unhex32(identity_public_hex);
    let sig: Vec<u8> = (0..signature_hex.len() / 2)
        .map(|i| u8::from_str_radix(&signature_hex[i*2..i*2+2], 16).unwrap_or(0)).collect();
    let payload = format!("hln-hello-v2|{name}|{wrap_public_hex}|{noise_static_hex}").into_bytes();
    if !verify(&public, &payload, &sig) { return Err("identity signature invalid".into()); }
    let peer_id = fingerprint_of(&public);
    if let Some(pin) = pinned_fingerprint {
        if pin != peer_id { return Err(format!("fingerprint pin mismatch: got {peer_id}")); }
    }
    Ok(peer_id)
}

#[cfg(test)]
mod binding_tests {
    use super::*;
    #[test] fn hello_binding_and_pinning() {
        let id = Identity::generate("alice");
        let sig = id.sign_hello_binding("aa", "bb");
        assert_eq!(verify_hello_binding("alice", &id.public_hex, "aa", "bb", &sig, Some(&id.peer_id())).unwrap(), id.peer_id());
        assert!(verify_hello_binding("alice", &id.public_hex, "aa", "cc", &sig, None).is_err());
        assert!(verify_hello_binding("alice", &id.public_hex, "aa", "bb", &sig, Some("00:11")).is_err());
    }
}
