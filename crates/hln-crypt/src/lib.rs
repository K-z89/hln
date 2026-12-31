//! HLN CRYPT — established primitives only: XChaCha20-Poly1305, HKDF-SHA256,
//! X25519 key agreement, bucket padding (SHADOW), replay window.
pub mod media;
pub mod verse;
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
        assert_eq!(pad(b"hi").len(), pad(&[0u8; 200]).len());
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

// ---------- Double Ratchet (per-peer session) ----------
// Signal-style: DH ratchet (X25519) + symmetric sending/receiving chains,
// skipped-message keys for out-of-order delivery, old chain keys erased.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatchetHeader { pub dh_public: [u8; 32], pub n: u32, pub pn: u32 }

fn kdf_root(root: &[u8; 32], dh_out: &[u8]) -> ([u8; 32], [u8; 32]) {
    (hkdf32(dh_out, root, b"hln-dr-root-v1"), hkdf32(dh_out, root, b"hln-dr-chain-v1"))
}
fn chain_step(chain: &mut [u8; 32]) -> [u8; 32] {
    let mk = hkdf32(chain, b"hln-dr-msg-salt", b"hln-dr-message-key");
    let next = hkdf32(chain, b"hln-dr-chain-salt", b"hln-dr-next-chain");
    chain.zeroize(); *chain = next; mk
}

pub struct DoubleRatchet {
    root: [u8; 32],
    dh_self: StaticSecret,
    dh_peer: Option<[u8; 32]>,
    send_chain: Option<[u8; 32]>,
    recv_chain: Option<[u8; 32]>,
    ns: u32, nr: u32, pn: u32,
    skipped: std::collections::HashMap<([u8; 32], u32), [u8; 32]>,
}
impl DoubleRatchet {
    /// Initiator: shared secret from initial handshake + peer's ratchet pubkey.
    pub fn init_initiator(shared: [u8; 32], peer_dh: [u8; 32]) -> Self {
        let dh_self = StaticSecret::random_from_rng(OsRng);
        let dh_out = dh_self.diffie_hellman(&XPublic::from(peer_dh));
        let (root, send_chain) = kdf_root(&shared, dh_out.as_bytes());
        Self { root, dh_self, dh_peer: Some(peer_dh), send_chain: Some(send_chain),
               recv_chain: None, ns: 0, nr: 0, pn: 0, skipped: Default::default() }
    }
    /// Responder: shared secret + own initial ratchet keypair (pubkey shared out-of-band).
    pub fn init_responder(shared: [u8; 32], dh_self: StaticSecret) -> Self {
        Self { root: shared, dh_self, dh_peer: None, send_chain: None,
               recv_chain: None, ns: 0, nr: 0, pn: 0, skipped: Default::default() }
    }
    pub fn new_keypair() -> (StaticSecret, [u8; 32]) {
        let s = StaticSecret::random_from_rng(OsRng);
        let p = XPublic::from(&s).to_bytes(); (s, p)
    }
    pub fn dh_public(&self) -> [u8; 32] { XPublic::from(&self.dh_self).to_bytes() }
    fn dh_ratchet(&mut self, peer_dh: [u8; 32]) {
        self.pn = self.ns; self.ns = 0; self.nr = 0;
        self.dh_peer = Some(peer_dh);
        let dh_out = self.dh_self.diffie_hellman(&XPublic::from(peer_dh));
        let (root, recv) = kdf_root(&self.root, dh_out.as_bytes());
        self.root = root; self.recv_chain = Some(recv);
        self.dh_self = StaticSecret::random_from_rng(OsRng);
        let dh_out = self.dh_self.diffie_hellman(&XPublic::from(peer_dh));
        let (root, send) = kdf_root(&self.root, dh_out.as_bytes());
        self.root = root; self.send_chain = Some(send);
    }
    pub fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<(RatchetHeader, Vec<u8>)> {
        let chain = self.send_chain.as_mut().ok_or_else(|| CryptError("no sending chain yet (receive first)".into()))?;
        let mut mk = chain_step(chain);
        let header = RatchetHeader { dh_public: self.dh_public(), n: self.ns, pn: self.pn };
        self.ns += 1;
        let out = encrypt(&mk, plaintext, aad); mk.zeroize(); out.map(|ct| (header, ct))
    }
    fn skip_until(&mut self, until: u32) {
        if self.nr >= until { return; }
        let (Some(peer), Some(chain)) = (self.dh_peer, self.recv_chain.as_mut()) else { return };
        while self.nr < until && self.skipped.len() < 512 {
            let mk = chain_step(chain);
            self.skipped.insert((peer, self.nr), mk);
            self.nr += 1;
        }
    }
    pub fn decrypt(&mut self, header: &RatchetHeader, ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if let Some(mut mk) = self.skipped.remove(&(header.dh_public, header.n)) {
            let out = decrypt(&mk, ct, aad); mk.zeroize(); return out;
        }
        if self.dh_peer != Some(header.dh_public) {
            self.skip_until(header.pn);
            self.dh_ratchet(header.dh_public);
        }
        if header.n < self.nr { return err("ratchet replay / old message"); }
        self.skip_until(header.n);
        let chain = self.recv_chain.as_mut().ok_or_else(|| CryptError("no receiving chain".into()))?;
        let mut mk = chain_step(chain);
        self.nr += 1;
        let out = decrypt(&mk, ct, aad); mk.zeroize(); out
    }
}

#[cfg(test)]
mod ratchet_tests {
    use super::*;
    fn pair() -> (DoubleRatchet, DoubleRatchet) {
        let shared = random_bytes::<32>();
        let (bob_secret, bob_pub) = DoubleRatchet::new_keypair();
        (DoubleRatchet::init_initiator(shared, bob_pub),
         DoubleRatchet::init_responder(shared, bob_secret))
    }
    #[test] fn double_ratchet_bidirectional_and_dh_steps() {
        let (mut alice, mut bob) = pair();
        for i in 0..5 {
            let (h, ct) = alice.encrypt(format!("a{i}").as_bytes(), b"dr").unwrap();
            assert_eq!(bob.decrypt(&h, &ct, b"dr").unwrap(), format!("a{i}").as_bytes());
            let (h, ct) = bob.encrypt(format!("b{i}").as_bytes(), b"dr").unwrap();
            assert_eq!(alice.decrypt(&h, &ct, b"dr").unwrap(), format!("b{i}").as_bytes());
        }
    }
    #[test] fn double_ratchet_out_of_order_and_replay() {
        let (mut alice, mut bob) = pair();
        let m0 = alice.encrypt(b"zero", b"dr").unwrap();
        let m1 = alice.encrypt(b"one", b"dr").unwrap();
        let m2 = alice.encrypt(b"two", b"dr").unwrap();
        assert_eq!(bob.decrypt(&m2.0, &m2.1, b"dr").unwrap(), b"two");
        assert_eq!(bob.decrypt(&m0.0, &m0.1, b"dr").unwrap(), b"zero");
        assert_eq!(bob.decrypt(&m1.0, &m1.1, b"dr").unwrap(), b"one");
        assert!(bob.decrypt(&m1.0, &m1.1, b"dr").is_err(), "replay must fail");
    }
    #[test] fn double_ratchet_forward_secrecy_keys_differ() {
        let (mut alice, mut bob) = pair();
        let (h1, c1) = alice.encrypt(b"same", b"dr").unwrap();
        let (h2, c2) = alice.encrypt(b"same", b"dr").unwrap();
        assert_ne!(c1, c2);
        assert_eq!(bob.decrypt(&h1, &c1, b"dr").unwrap(), b"same");
        assert_eq!(bob.decrypt(&h2, &c2, b"dr").unwrap(), b"same");
    }
}
