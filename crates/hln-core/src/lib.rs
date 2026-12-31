//! HLN CORE — node runtime: Noise transport, relay, rooms, offline sync,
//! guard (rate/size limits), shadow padding, mesh peer discovery via host.
//! The host relays opaque E2E ciphertext and never holds room keys.
use hln_crypt::{decrypt, encrypt, from_hex, pad, random_bytes, to_hex, unpad, ReplayWindow, WrapKeypair};
use hln_identity::{fingerprint_of, unhex32, verify, verify_hello_binding, Identity};
use hln_protocol::transport::{jitter_delay, read_framed, write_framed};
use hln_protocol::{welcome_binding_payload, Frame, PeerInfo, TransportKind, PROTOCOL_VERSION};
pub use hln_protocol::TransportKind as WireTransport;
use snow::{Builder, StatelessTransportState};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::collections::{HashMap, HashSet};

use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

/// Derive the X25519 Noise static secret from the Ed25519 identity seed.
pub fn noise_secret_from_identity(identity: &Identity) -> Vec<u8> {
    hln_crypt::hkdf32(&identity.seed(), b"hln-noise-static-salt", b"hln noise static v2").to_vec()
}
pub fn noise_public_from_secret(secret: &[u8]) -> [u8; 32] {
    // X25519 base-point multiplication via WrapKeypair (same curve).
    let mut seed = [0u8; 32]; seed.copy_from_slice(&secret[..32]);
    WrapKeypair::from_bytes(seed).public_bytes()
}

// ---------- CONFIG ----------
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct NodeConfig {
    pub host_name: String,
    pub port: u16,
    pub max_connections: usize,
    pub rate_limit_per_minute: u32,
    pub shadow_padding: bool,
    pub batch_delay_ms: u64,
    pub cover_interval_secs: u64,
    pub data_dir: String,
    pub queue_path: String,
    pub banned_peer_ids: Vec<String>,
    pub banned_ips: Vec<String>,
    /// SHADOW wire framing: raw | tls | ws | http (camouflage, not a guarantee).
    #[serde(default = "default_transport")]
    pub transport: String,
    /// Random send delay ceiling in ms (timing shaping).
    #[serde(default)]
    pub jitter_ms: u64,
    /// Pad wire frames to at least this many bytes (0 = bucket padding only).
    #[serde(default)]
    pub pad_to: usize,
}
impl Default for NodeConfig {
    fn default() -> Self { Self {
        host_name: "horizon-host".into(), port: 7331, max_connections: 256,
        rate_limit_per_minute: 600, shadow_padding: true, batch_delay_ms: 0,
        cover_interval_secs: 0, data_dir: ".hln".into(),
        queue_path: ".hln/offline-queue.json".into(),
        banned_peer_ids: Vec::new(), banned_ips: Vec::new(),
        transport: default_transport(), jitter_ms: 0, pad_to: 0,
    } }
}
fn default_transport() -> String { "raw".into() }
impl NodeConfig {
    pub fn transport_kind(&self) -> TransportKind {
        self.transport.parse().unwrap_or_default()
    }
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        if path.extension().is_some_and(|e| e == "toml") { Self::parse_tomlish(&text) }
        else { serde_json::from_str(&text).map_err(|e| e.to_string()) }
    }
    /// Minimal TOML subset: `key = value` lines (strings, ints, bools, string arrays).
    pub fn parse_tomlish(text: &str) -> Result<Self, String> {
        let mut cfg = Self::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('[') { continue; }
            let Some((k, v)) = line.split_once('=') else { continue };
            let (k, v) = (k.trim(), v.trim().trim_matches('"'));
            match k {
                "host_name" => cfg.host_name = v.into(),
                "port" => cfg.port = v.parse().map_err(|_| "bad port")?,
                "max_connections" => cfg.max_connections = v.parse().map_err(|_| "bad max_connections")?,
                "rate_limit_per_minute" => cfg.rate_limit_per_minute = v.parse().map_err(|_| "bad rate")?,
                "shadow_padding" => cfg.shadow_padding = v == "true",
                "batch_delay_ms" => cfg.batch_delay_ms = v.parse().map_err(|_| "bad batch_delay_ms")?,
                "cover_interval_secs" => cfg.cover_interval_secs = v.parse().map_err(|_| "bad cover")?,
                "transport" => cfg.transport = v.into(),
                "jitter_ms" => cfg.jitter_ms = v.parse().map_err(|_| "bad jitter_ms")?,
                "pad_to" => cfg.pad_to = v.parse().map_err(|_| "bad pad_to")?,
                "data_dir" => cfg.data_dir = v.into(),
                "queue_path" => cfg.queue_path = v.into(),
                "banned_peer_ids" | "banned_ips" => {
                    let items: Vec<String> = v.trim_matches(|c| c == '[' || c == ']')
                        .split(',').map(|x| x.trim().trim_matches('"').to_string())
                        .filter(|x| !x.is_empty()).collect();
                    if k == "banned_peer_ids" { cfg.banned_peer_ids = items } else { cfg.banned_ips = items }
                }
                _ => {}
            }
        }
        Ok(cfg)
    }
    pub fn save_json(&self, path: &std::path::Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() { std::fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
        }
        std::fs::write(path, serde_json::to_string_pretty(self).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())
    }
    pub fn is_banned(&self, peer_id: &str, ip: &str) -> bool {
        self.banned_peer_ids.iter().any(|b| b == peer_id) || self.banned_ips.iter().any(|b| b == ip)
    }
}

// ---------- SYNC: persistent offline queue ----------
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct OfflineQueue {
    pub queues: HashMap<String, Vec<Frame>>,
    #[serde(skip)] path: Option<std::path::PathBuf>,
}
impl OfflineQueue {
    pub fn open(path: &std::path::Path) -> Self {
        let mut q: Self = std::fs::read_to_string(path).ok()
            .and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        q.path = Some(path.to_path_buf()); q
    }
    fn persist(&self) {
        if let Some(path) = &self.path {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() { let _ = std::fs::create_dir_all(parent); }
            }
            if let Ok(text) = serde_json::to_string(self) {
                let tmp = path.with_extension("tmp");
                if std::fs::write(&tmp, text).is_ok() { let _ = std::fs::rename(&tmp, path); }
            }
        }
    }
    pub fn push(&mut self, peer_id: &str, frame: Frame) {
        self.queues.entry(peer_id.into()).or_default().push(frame); self.persist();
    }
    pub fn drain(&mut self, peer_id: &str) -> Vec<Frame> {
        let out = self.queues.remove(peer_id).unwrap_or_default();
        if !out.is_empty() { self.persist(); } out
    }
    pub fn total(&self) -> usize { self.queues.values().map(|v| v.len()).sum() }
}

// ---------- SHADOW: cover traffic + batching ----------
pub struct CoverTraffic { pub interval: Duration, next_due: Instant, pub sent: u64 }
impl CoverTraffic {
    pub fn new(interval_secs: u64) -> Self {
        Self { interval: Duration::from_secs(interval_secs), next_due: Instant::now(), sent: 0 }
    }
    pub fn enabled(&self) -> bool { !self.interval.is_zero() }
    pub fn due(&mut self) -> bool {
        if !self.enabled() || Instant::now() < self.next_due { return false; }
        self.next_due = Instant::now() + self.interval; self.sent += 1; true
    }
    /// Random padded dummy payload, indistinguishable in size bucket from real mail.
    pub fn dummy_ciphertext(&self) -> String {
        to_hex(&pad(&hln_crypt::random_bytes::<64>()))
    }
}
pub struct Batcher<T> { pub max_items: usize, pub max_delay: Duration, items: Vec<T>, first_at: Option<Instant> }
impl<T> Batcher<T> {
    pub fn new(max_items: usize, max_delay_ms: u64) -> Self {
        Self { max_items: max_items.max(1), max_delay: Duration::from_millis(max_delay_ms),
               items: Vec::new(), first_at: None }
    }
    /// Push; returns Some(batch) when full or delay elapsed.
    pub fn push(&mut self, item: T) -> Option<Vec<T>> {
        if self.items.is_empty() { self.first_at = Some(Instant::now()); }
        self.items.push(item);
        if self.items.len() >= self.max_items
            || self.first_at.is_some_and(|t| t.elapsed() >= self.max_delay) {
            self.first_at = None; Some(std::mem::take(&mut self.items))
        } else { None }
    }
    pub fn flush(&mut self) -> Vec<T> { self.first_at = None; std::mem::take(&mut self.items) }
    pub fn pending(&self) -> usize { self.items.len() }
}


// ---------- Noise transport ----------
#[derive(Clone)]
pub struct NoiseStream { inner: Arc<NoiseInner> }
struct NoiseInner {
    kind: TransportKind,
    pad_to: usize,
    write: Mutex<TcpStream>,
    read: Mutex<TcpStream>,
    transport: StatelessTransportState,
    remote_static: Option<Vec<u8>>,
    send_nonce: AtomicU64,
    recv_nonce: AtomicU64,
}
impl NoiseStream {
    #[allow(dead_code)]
    fn from_handshake(stream: TcpStream, transport: StatelessTransportState) -> Result<Self, String> {
        Self::from_handshake_rs(stream, transport, None)
    }
    fn from_handshake_rs(stream: TcpStream, transport: StatelessTransportState, remote_static: Option<Vec<u8>>) -> Result<Self, String> {
        Self::from_handshake_kind(stream, transport, remote_static, TransportKind::Raw, 0)
    }
    fn from_handshake_kind(stream: TcpStream, transport: StatelessTransportState,
                           remote_static: Option<Vec<u8>>, kind: TransportKind, pad_to: usize) -> Result<Self, String> {
        let read = stream.try_clone().map_err(|e| e.to_string())?;
        Ok(Self { inner: Arc::new(NoiseInner {
            kind, pad_to,
            write: Mutex::new(stream), read: Mutex::new(read), transport, remote_static,
            send_nonce: AtomicU64::new(0), recv_nonce: AtomicU64::new(0),
        }) })
    }
    #[allow(dead_code)]
    fn write_raw(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
        Self::write_raw_kind(stream, TransportKind::Raw, 0, data)
    }
    fn write_raw_kind(stream: &mut TcpStream, kind: TransportKind, pad_to: usize, data: &[u8]) -> std::io::Result<()> {
        write_framed(stream, kind, data, pad_to)
    }
    #[allow(dead_code)]
    fn read_raw(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
        Self::read_raw_kind(stream, TransportKind::Raw)
    }
    fn read_raw_kind(stream: &mut TcpStream, kind: TransportKind) -> std::io::Result<Vec<u8>> {
        let buf = read_framed(stream, kind)?;
        if buf.len() > 128 * 1024 { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "noise frame too large")); }
        Ok(buf)
    }
    pub fn handshake_initiator(stream: TcpStream) -> Result<Self, String> {
        Self::handshake_initiator_key(stream, None)
    }
    /// Identity-bound: Noise static key derived from identity seed (HKDF),
    /// so the signed hello binding can be checked against the real static.
    pub fn handshake_initiator_identity(stream: TcpStream, identity: &Identity) -> Result<(Self, String), String> {
        Self::handshake_initiator_identity_transport(stream, identity, TransportKind::Raw, 0)
    }
    pub fn handshake_initiator_identity_transport(stream: TcpStream, identity: &Identity,
                                                  kind: TransportKind, pad_to: usize) -> Result<(Self, String), String> {
        let secret = noise_secret_from_identity(identity);
        let noise = Self::handshake_initiator_key_kind(stream, Some(secret.clone()), kind, pad_to)?;
        Ok((noise, to_hex(&noise_public_from_secret(&secret))))
    }
    fn handshake_initiator_key(stream: TcpStream, static_secret: Option<Vec<u8>>) -> Result<Self, String> {
        Self::handshake_initiator_key_kind(stream, static_secret, TransportKind::Raw, 0)
    }
    fn handshake_initiator_key_kind(mut stream: TcpStream, static_secret: Option<Vec<u8>>,
                                    kind: TransportKind, pad_to: usize) -> Result<Self, String> {
        let builder = Builder::new(NOISE_PATTERN.parse().map_err(|e| format!("{e:?}"))?);
        let keypair = builder.generate_keypair().map_err(|e| e.to_string())?;
        let private = static_secret.unwrap_or(keypair.private);
        let mut hs = builder.local_private_key(&private)
            .build_initiator().map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 65535];
        let n = hs.write_message(&[], &mut buf).map_err(|e| e.to_string())?;
        Self::write_raw_kind(&mut stream, kind, pad_to, &buf[..n]).map_err(|e| e.to_string())?;
        let msg = Self::read_raw_kind(&mut stream, kind).map_err(|e| e.to_string())?;
        hs.read_message(&msg, &mut buf).map_err(|e| e.to_string())?;
        let n = hs.write_message(&[], &mut buf).map_err(|e| e.to_string())?;
        Self::write_raw_kind(&mut stream, kind, pad_to, &buf[..n]).map_err(|e| e.to_string())?;
        let remote_static = hs.get_remote_static().map(|b| b.to_vec());
        Self::from_handshake_kind(stream, hs.into_stateless_transport_mode().map_err(|e| e.to_string())?, remote_static, kind, pad_to)
    }
    pub fn handshake_responder(stream: TcpStream) -> Result<Self, String> {
        Self::handshake_responder_key(stream, None)
    }
    pub fn handshake_responder_identity(stream: TcpStream, identity: &Identity) -> Result<(Self, String), String> {
        Self::handshake_responder_identity_transport(stream, identity, TransportKind::Raw, 0)
    }
    pub fn handshake_responder_identity_transport(stream: TcpStream, identity: &Identity,
                                                  kind: TransportKind, pad_to: usize) -> Result<(Self, String), String> {
        let secret = noise_secret_from_identity(identity);
        let noise = Self::handshake_responder_key_kind(stream, Some(secret.clone()), kind, pad_to)?;
        Ok((noise, to_hex(&noise_public_from_secret(&secret))))
    }
    fn handshake_responder_key(stream: TcpStream, static_secret: Option<Vec<u8>>) -> Result<Self, String> {
        Self::handshake_responder_key_kind(stream, static_secret, TransportKind::Raw, 0)
    }
    fn handshake_responder_key_kind(mut stream: TcpStream, static_secret: Option<Vec<u8>>,
                                    kind: TransportKind, pad_to: usize) -> Result<Self, String> {
        let builder = Builder::new(NOISE_PATTERN.parse().map_err(|e| format!("{e:?}"))?);
        let keypair = builder.generate_keypair().map_err(|e| e.to_string())?;
        let private = static_secret.unwrap_or(keypair.private);
        let mut hs = builder.local_private_key(&private)
            .build_responder().map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 65535];
        let msg = Self::read_raw_kind(&mut stream, kind).map_err(|e| e.to_string())?;
        hs.read_message(&msg, &mut buf).map_err(|e| e.to_string())?;
        let n = hs.write_message(&[], &mut buf).map_err(|e| e.to_string())?;
        Self::write_raw_kind(&mut stream, kind, pad_to, &buf[..n]).map_err(|e| e.to_string())?;
        let msg = Self::read_raw_kind(&mut stream, kind).map_err(|e| e.to_string())?;
        hs.read_message(&msg, &mut buf).map_err(|e| e.to_string())?;
        let remote_static = hs.get_remote_static().map(|b| b.to_vec());
        Self::from_handshake_kind(stream, hs.into_stateless_transport_mode().map_err(|e| e.to_string())?, remote_static, kind, pad_to)
    }
    pub fn send_frame(&self, frame: &Frame) -> Result<(), String> {
        let json = serde_json::to_vec(frame).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; json.len() + 64];
        let nonce = self.inner.send_nonce.fetch_add(1, Ordering::SeqCst);
        let n = self.inner.transport.write_message(nonce, &json, &mut buf).map_err(|e| e.to_string())?;
        let mut w = self.inner.write.lock().unwrap();
        Self::write_raw_kind(&mut w, self.inner.kind, self.inner.pad_to, &buf[..n]).map_err(|e| e.to_string())
    }
    pub fn recv_frame(&self) -> Result<Frame, String> {
        let msg = { let mut r = self.inner.read.lock().unwrap();
            Self::read_raw_kind(&mut r, self.inner.kind).map_err(|e| e.to_string())? };
        let mut buf = vec![0u8; msg.len() + 64];
        let nonce = self.inner.recv_nonce.fetch_add(1, Ordering::SeqCst);
        let n = self.inner.transport.read_message(nonce, &msg, &mut buf).map_err(|e| e.to_string())?;
        serde_json::from_slice(&buf[..n]).map_err(|e| e.to_string())
    }
    pub fn remote_static_hex(&self) -> Option<String> {
        self.inner.remote_static.as_ref().map(|b| to_hex(b))
    }
    pub fn set_timeout(&self, d: Duration) {
        let _ = self.inner.read.lock().unwrap().set_read_timeout(Some(d));
    }
}

/// A file received E2E through a room, sha256-verified.
#[derive(Clone, Debug)]
pub struct ReceivedFile {
    pub room: String, pub from_name: String, pub filename: String,
    pub mime: String, pub sha256: String, pub data: Vec<u8>,
}
struct PartialFile {
    room: String, from_name: String, filename: String, mime: String,
    sha256: String, total: u32, chunks: HashMap<u32, Vec<u8>>,
}

/// QR-friendly join string: hln://join?addr=host:port&pin=<fingerprint>&transport=tls
pub fn format_join_link(addr: &str, pin: Option<&str>, transport: TransportKind) -> String {
    let mut out = format!("hln://join?addr={addr}&transport={transport}");
    if let Some(pin) = pin { out.push_str(&format!("&pin={pin}")); }
    out
}
#[derive(Clone, Debug, PartialEq)]
pub struct JoinLink { pub addr: String, pub pin: Option<String>, pub transport: TransportKind }
pub fn parse_join_link(text: &str) -> Result<JoinLink, String> {
    let text = text.trim();
    // Accept a bare addr:port too (Termux-friendly).
    if !text.starts_with("hln://") {
        if text.contains(':') {
            return Ok(JoinLink { addr: text.into(), pin: None, transport: TransportKind::Raw });
        }
        return Err("expected hln://join?addr=host:port or host:port".into());
    }
    let query = text.split('?').nth(1).ok_or("join link missing ?addr=")?;
    let mut addr = None; let mut pin = None; let mut transport = TransportKind::Raw;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "addr" => addr = Some(v.to_string()),
                "pin" => pin = Some(v.to_string()),
                "transport" => transport = v.parse()?,
                _ => {}
            }
        }
    }
    Ok(JoinLink { addr: addr.ok_or("join link missing addr")?, pin, transport })
}

// ---------- GUARD ----------
pub struct RateLimiter { window_start: Instant, count: u32, pub max_per_minute: u32 }
impl Default for RateLimiter { fn default() -> Self { Self::new(600) } }
impl RateLimiter {
    pub fn new(max_per_minute: u32) -> Self { Self { window_start: Instant::now(), count: 0, max_per_minute } }
    pub fn allow(&mut self) -> bool {
        if self.window_start.elapsed() > Duration::from_secs(60) {
            self.window_start = Instant::now(); self.count = 0;
        }
        self.count += 1;
        self.count <= self.max_per_minute
    }
}

// ---------- RELAY / HOST ----------
struct PeerConn { #[allow(dead_code)] info: PeerInfo, sender: NoiseStream, rooms: HashSet<String> }
#[derive(Default)]
struct RelayState {
    peers: HashMap<String, PeerConn>,
    rooms: HashMap<String, HashSet<String>>, // room -> member peer_ids (ever joined)
    offline_queue: OfflineQueue, // SYNC store-and-forward (persistent)
    known_peers: HashMap<String, PeerInfo>, // MESH gossip directory
    cover_frames: u64,
    relayed_ciphertexts: Vec<String>, // for diagnostics/tests: opaque only
}
pub struct RelayServer {
    state: Arc<Mutex<RelayState>>, pub host_name: String,
    pub config: NodeConfig, identity: Identity, connections: Arc<AtomicUsize>,
}
impl RelayServer {
    pub fn new(host_name: &str) -> Self {
        Self::with_config(NodeConfig { host_name: host_name.into(), ..Default::default() })
    }
    pub fn with_config(config: NodeConfig) -> Self {
        let identity = Identity::generate(&config.host_name);
        let mut state = RelayState::default();
        if !config.queue_path.is_empty() {
            state.offline_queue = OfflineQueue::open(std::path::Path::new(&config.queue_path));
        }
        Self { state: Arc::new(Mutex::new(state)), host_name: config.host_name.clone(),
               config, identity, connections: Arc::new(AtomicUsize::new(0)) }
    }
    pub fn host_peer_id(&self) -> String { self.identity.peer_id() }
    pub fn ban_peer(&self, peer_id: &str) {
        // Runtime ban: drop live connection record; config ban persists via file.
        self.state.lock().unwrap().peers.remove(peer_id);
    }
    pub fn active_connections(&self) -> usize { self.connections.load(Ordering::SeqCst) }
    pub fn cover_frames_seen(&self) -> u64 { self.state.lock().unwrap().cover_frames }
    pub fn relayed_ciphertexts(&self) -> Vec<String> {
        self.state.lock().unwrap().relayed_ciphertexts.clone()
    }
    pub fn serve(self: Arc<Self>, listener: TcpListener) {
        for stream in listener.incoming().flatten() {
            {
                // GUARD: hard connection cap.
                if self.connections.fetch_add(1, Ordering::SeqCst) >= self.config.max_connections {
                    self.connections.fetch_sub(1, Ordering::SeqCst);
                    drop(stream); continue;
                }
                let server = Arc::clone(&self);
                std::thread::spawn(move || {
                    server.handle(stream);
                    server.connections.fetch_sub(1, Ordering::SeqCst);
                });
            }
        }
    }
    fn handle(&self, stream: TcpStream) {
        let remote_ip = stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
        if self.config.banned_ips.iter().any(|b| b == &remote_ip) { return; }
        let Ok((noise, host_noise_static)) = NoiseStream::handshake_responder_identity_transport(stream, &self.identity, self.config.transport_kind(), self.config.pad_to) else { return };
        let Ok(Frame::Hello { version, name, identity_public_hex, wrap_public_hex,
                              signature_hex, noise_static_hex }) = noise.recv_frame() else { return };
        // Identity <-> Noise static binding: signature must verify AND the
        // signed static must equal the actual handshake remote static.
        if verify_hello_binding(&name, &identity_public_hex, &wrap_public_hex,
                                &noise_static_hex, &signature_hex, None).is_err() { return; }
        if noise.remote_static_hex().as_deref() != Some(noise_static_hex.as_str()) { return; }
        if version != PROTOCOL_VERSION {
            let _ = noise.send_frame(&Frame::Error { detail: format!("protocol v{version} unsupported, host speaks v{PROTOCOL_VERSION}") });
            return;
        }
        let peer_id = fingerprint_of(&unhex32(&identity_public_hex));
        if self.config.is_banned(&peer_id, &remote_ip) {
            let _ = noise.send_frame(&Frame::Error { detail: "banned (GUARD)".into() });
            return;
        }
        let info = PeerInfo { peer_id: peer_id.clone(), name: name.clone(), wrap_public_hex,
                              identity_public_hex: identity_public_hex.clone() };
        let sender = noise;
        let (rooms, peers, queued) = {
            let mut st = self.state.lock().unwrap();
            st.peers.insert(peer_id.clone(), PeerConn { info: info.clone(), sender: sender.clone(), rooms: HashSet::new() });
            st.known_peers.insert(peer_id.clone(), info.clone());
            (st.rooms.keys().cloned().collect::<Vec<_>>(),
             st.known_peers.values().cloned().collect::<Vec<_>>(),
             st.offline_queue.drain(&peer_id))
        };
        {
            let host_sig = hln_identity::hex(&self.identity.sign(
                &welcome_binding_payload(&peer_id, &host_noise_static)));
            let _ = sender.send_frame(&Frame::Welcome { peer_id: peer_id.clone(),
                host_name: self.host_name.clone(), rooms, peers,
                host_identity_public_hex: self.identity.public_hex.clone(),
                host_noise_static_hex: host_noise_static, host_signature_hex: host_sig });
            for frame in queued { let _ = sender.send_frame(&frame); } // SYNC delivery
        }
        let mut guard = RateLimiter::new(self.config.rate_limit_per_minute);
        loop {
            let frame = sender.recv_frame();
            let Ok(frame) = frame else { break };
            if !guard.allow() {
                let _ = sender.send_frame(&Frame::Error { detail: "rate limit (GUARD)".into() });
                continue;
            }
            match frame {
                Frame::CreateRoom { room } | Frame::JoinRoom { room } => {
                    let others: Vec<NoiseStream> = {
                        let mut st = self.state.lock().unwrap();
                        st.rooms.entry(room.clone()).or_default().insert(peer_id.clone());
                        if let Some(p) = st.peers.get_mut(&peer_id) { p.rooms.insert(room.clone()); }
                        st.peers.iter().filter(|(id, _)| *id != &peer_id)
                            .map(|(_, p)| p.sender.clone()).collect()
                    };
                    for other in others {
                        let _ = other.send_frame(
                            &Frame::PeerJoined { peer: info.clone(), room: room.clone() });
                    }
                    let _ = sender.send_frame(&Frame::Ack { detail: format!("joined {room}") });
                }
                Frame::ListRooms => {
                    let rooms = self.state.lock().unwrap().rooms.keys().cloned().collect();
                    let _ = sender.send_frame(&Frame::RoomList { rooms });
                }
                Frame::KeyShare { ref to_peer, .. } => {
                    let target = {
                        let st = self.state.lock().unwrap();
                        st.peers.get(to_peer).map(|p| p.sender.clone())
                    };
                    match target {
                        Some(t) => { let _ = t.send_frame(&frame); }
                        None => { // SYNC: queue for offline peer
                            let to = to_peer.clone(); self.state.lock().unwrap().offline_queue.push(&to, frame);
                        }
                    }
                }
                Frame::Send { room, seq, ciphertext_hex, epoch } => {
                    // RELAY: forward opaque ciphertext to room members; host has no room key.
                    let deliver = Frame::Deliver { room: room.clone(), from_peer: peer_id.clone(),
                        from_name: name.clone(), seq, ciphertext_hex: ciphertext_hex.clone(), epoch };
                    let (targets, offline) = {
                        let mut st = self.state.lock().unwrap();
                        st.relayed_ciphertexts.push(ciphertext_hex);
                        let members = st.rooms.get(&room).cloned().unwrap_or_default();
                        let mut targets = Vec::new(); let mut offline = Vec::new();
                        for member in members {
                            if member == peer_id { continue; }
                            match st.peers.get(&member) {
                                Some(p) if p.rooms.contains(&room) => targets.push(p.sender.clone()),
                                _ => offline.push(member),
                            }
                        }
                        (targets, offline)
                    };
                    for t in targets { let _ = t.send_frame(&deliver); }
                    if !offline.is_empty() {
                        let mut st = self.state.lock().unwrap();
                        for member in offline {
                            st.offline_queue.push(&member, deliver.clone());
                        }
                    }
                }
                Frame::FileChunk { room, file_id, filename, mime, index, total, sha256, seq, ciphertext_hex, epoch } => {
                    // RELAY file chunk: opaque E2E ciphertext, host has no room key.
                    let deliver = Frame::FileDeliver { room: room.clone(), from_peer: peer_id.clone(),
                        from_name: name.clone(), file_id, filename, mime, index, total, sha256,
                        seq, ciphertext_hex: ciphertext_hex.clone(), epoch };
                    let (targets, offline) = {
                        let mut st = self.state.lock().unwrap();
                        st.relayed_ciphertexts.push(ciphertext_hex);
                        let members = st.rooms.get(&room).cloned().unwrap_or_default();
                        let mut targets = Vec::new(); let mut offline = Vec::new();
                        for member in members {
                            if member == peer_id { continue; }
                            match st.peers.get(&member) {
                                Some(p) if p.rooms.contains(&room) => targets.push(p.sender.clone()),
                                _ => offline.push(member),
                            }
                        }
                        (targets, offline)
                    };
                    for t in targets { let _ = t.send_frame(&deliver); }
                    if !offline.is_empty() {
                        let mut st = self.state.lock().unwrap();
                        for member in offline { st.offline_queue.push(&member, deliver.clone()); }
                    }
                }
                Frame::LeaveRoom { room } => {
                    let others: Vec<NoiseStream> = {
                        let mut st = self.state.lock().unwrap();
                        if let Some(members) = st.rooms.get_mut(&room) { members.remove(&peer_id); }
                        if let Some(p) = st.peers.get_mut(&peer_id) { p.rooms.remove(&room); }
                        st.peers.iter().filter(|(id, _)| *id != &peer_id)
                            .map(|(_, p)| p.sender.clone()).collect()
                    };
                    for other in others {
                        let _ = other.send_frame(&Frame::PeerLeft { peer_id: peer_id.clone(), room: room.clone() });
                    }
                    let _ = sender.send_frame(&Frame::Ack { detail: format!("left {room}") });
                }
                Frame::ListPeers => {
                    let peers = self.state.lock().unwrap().known_peers.values().cloned().collect();
                    let _ = sender.send_frame(&Frame::PeerList { peers });
                }
                Frame::PeerExchange { peers: gossiped } => {
                    // MESH gossip: merge directory, answer with full known list.
                    let all: Vec<PeerInfo> = {
                        let mut st = self.state.lock().unwrap();
                        for peer in gossiped { st.known_peers.entry(peer.peer_id.clone()).or_insert(peer); }
                        st.known_peers.values().cloned().collect()
                    };
                    let _ = sender.send_frame(&Frame::PeerList { peers: all });
                }
                Frame::Cover { .. } => {
                    // SHADOW cover traffic: counted, never delivered.
                    self.state.lock().unwrap().cover_frames += 1;
                }
                _ => {}
            }
        }
        self.state.lock().unwrap().peers.remove(&peer_id);
    }
}

// ---------- CLIENT ----------
pub struct Client {
    noise: NoiseStream,
    pub identity: Identity,
    pub wrap: WrapKeypair,
    pub peer_id: String,
    pub peers: Vec<PeerInfo>,
    pub rooms: Vec<String>,
    room_keys: HashMap<String, Vec<(u64, [u8; 32])>>, // room -> [(epoch, key)]
    pub host_peer_id: Option<String>,
    seq: u64,
    replay: ReplayWindow,
    pub shadow_padding: bool,
    pub batch_delay_ms: u64,
    pub jitter_ms: u64,
    inbox: Vec<Frame>,
    received_files: Vec<ReceivedFile>,
    partial_files: HashMap<String, PartialFile>,
}
impl Client {
    pub fn connect(addr: &str, identity: Identity) -> Result<Self, String> {
        Self::connect_pinned(addr, identity, None)
    }
    /// Connect with optional host fingerprint pinning (TOFU when None).
    pub fn connect_pinned(addr: &str, identity: Identity, pinned_host: Option<&str>) -> Result<Self, String> {
        Self::connect_transport(addr, identity, pinned_host, TransportKind::Raw, 0)
    }
    /// Connect with SHADOW wire framing (raw|tls|ws|http). Host must match.
    pub fn connect_transport(addr: &str, identity: Identity, pinned_host: Option<&str>,
                             kind: TransportKind, pad_to: usize) -> Result<Self, String> {
        let stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let (noise, noise_static_hex) =
            NoiseStream::handshake_initiator_identity_transport(stream, &identity, kind, pad_to)?;
        let wrap = WrapKeypair::generate();
        let wrap_hex = to_hex(&wrap.public_bytes());
        let signature_hex = identity.sign_hello_binding(&wrap_hex, &noise_static_hex);
        noise.send_frame(&Frame::Hello { version: PROTOCOL_VERSION, name: identity.name.clone(),
            identity_public_hex: identity.public_hex.clone(),
            wrap_public_hex: wrap_hex, signature_hex, noise_static_hex })?;
        match noise.recv_frame()? {
            Frame::Welcome { peer_id, rooms, peers, host_identity_public_hex,
                             host_noise_static_hex, host_signature_hex, .. } => {
                // Verify host identity binding + pin.
                let host_public = unhex32(&host_identity_public_hex);
                let host_peer_id = fingerprint_of(&host_public);
                if let Some(pin) = pinned_host {
                    if pin != host_peer_id {
                        return Err(format!("host fingerprint pin mismatch: got {host_peer_id}"));
                    }
                }
                let sig = from_hex(&host_signature_hex).map_err(|e| e.to_string())?;
                if !verify(&host_public, &welcome_binding_payload(&peer_id, &host_noise_static_hex), &sig) {
                    return Err("host identity signature invalid".into());
                }
                if noise.remote_static_hex().as_deref() != Some(host_noise_static_hex.as_str()) {
                    return Err("host Noise static does not match signed binding".into());
                }
                Ok(Self {
                noise, identity, wrap, peer_id, peers, rooms,
                room_keys: HashMap::new(), host_peer_id: Some(host_peer_id),
                seq: 0, replay: ReplayWindow::default(),
                shadow_padding: true, batch_delay_ms: 0, jitter_ms: 0, inbox: Vec::new(),
                received_files: Vec::new(), partial_files: HashMap::new(),
            }) }
            Frame::Error { detail } => Err(detail),
            other => Err(format!("unexpected welcome: {other:?}")),
        }
    }
    pub fn create_room(&mut self, room: &str) -> Result<(), String> {
        self.room_keys.insert(room.into(), vec![(0, random_bytes::<32>())]);
        self.noise.send_frame(&Frame::CreateRoom { room: room.into() })?;
        self.expect_ack()
    }
    pub fn join_room(&mut self, room: &str) -> Result<(), String> {
        self.noise.send_frame(&Frame::JoinRoom { room: room.into() })?;
        self.expect_ack()
    }
    fn expect_ack(&mut self) -> Result<(), String> {
        loop {
            match self.noise.recv_frame()? {
                Frame::Ack { .. } => return Ok(()),
                Frame::Error { detail } => return Err(detail),
                other => self.inbox.push(other),
            }
        }
    }
    /// Share our room key with a peer, wrapped to their X25519 public key.
    pub fn current_epoch(&self, room: &str) -> Option<u64> {
        self.room_keys.get(room).and_then(|v| v.iter().map(|(e, _)| *e).max())
    }
    fn key_for_epoch(&self, room: &str, epoch: u64) -> Option<[u8; 32]> {
        self.room_keys.get(room)?.iter().find(|(e, _)| *e == epoch).map(|(_, k)| *k)
    }
    pub fn share_room_key(&mut self, room: &str, peer: &PeerInfo) -> Result<(), String> {
        let epoch = self.current_epoch(room).ok_or("no room key (create the room first)")?;
        let key = self.key_for_epoch(room, epoch).unwrap();
        let peer_wrap = unhex32(&peer.wrap_public_hex);
        let wrapped = self.wrap.wrap_for(&peer_wrap, &key).map_err(|e| e.to_string())?;
        self.noise.send_frame(&Frame::KeyShare { room: room.into(), to_peer: peer.peer_id.clone(),
            from_peer: self.peer_id.clone(), wrap_public_hex: to_hex(&self.wrap.public_bytes()),
            wrapped_hex: to_hex(&wrapped), epoch })
    }
    /// Leave a room and erase its keys locally.
    pub fn leave_room(&mut self, room: &str) -> Result<(), String> {
        self.noise.send_frame(&Frame::LeaveRoom { room: room.into() })?;
        self.room_keys.remove(room);
        self.expect_ack()
    }
    /// Rekey after a member leaves: new epoch key, shared only with `remaining`.
    /// The departed member's old-epoch key cannot decrypt new messages.
    pub fn rekey_room(&mut self, room: &str, remaining: &[PeerInfo]) -> Result<u64, String> {
        let epoch = self.current_epoch(room).unwrap_or(0) + 1;
        self.room_keys.entry(room.into()).or_default().push((epoch, random_bytes::<32>()));
        for peer in remaining { self.share_room_key(room, peer)?; }
        Ok(epoch)
    }
    pub fn list_peers(&mut self) -> Result<(), String> {
        self.noise.send_frame(&Frame::ListPeers)
    }
    /// MESH gossip: send our known-peer list, merge the host's directory.
    pub fn gossip_peers(&mut self) -> Result<(), String> {
        self.noise.send_frame(&Frame::PeerExchange { peers: self.peers.clone() })
    }
    /// SHADOW cover frame (dropped by relay, bucket-padded dummy).
    pub fn send_cover(&mut self, room: &str) -> Result<(), String> {
        self.noise.send_frame(&Frame::Cover { room: room.into(),
            ciphertext_hex: CoverTraffic::new(1).dummy_ciphertext() })
    }
    pub fn send_room_message(&mut self, room: &str, plaintext: &str) -> Result<(), String> {
        let epoch = self.current_epoch(room).ok_or("no room key yet")?;
        let key = self.key_for_epoch(room, epoch).unwrap();
        if self.batch_delay_ms > 0 { std::thread::sleep(Duration::from_millis(self.batch_delay_ms)); }
        let payload = if self.shadow_padding { pad(plaintext.as_bytes()) } else { plaintext.as_bytes().to_vec() };
        let ct = encrypt(&key, &payload, room.as_bytes()).map_err(|e| e.to_string())?;
        self.seq += 1;
        self.noise.send_frame(&Frame::Send { room: room.into(), seq: self.seq, ciphertext_hex: to_hex(&ct), epoch })
    }
    /// Send a file to a room as chunked E2E FileChunk frames (8 KiB chunks).
    /// Returns file_id. Host relays opaque ciphertext only.
    pub fn send_room_file(&mut self, room: &str, filename: &str, mime: &str, data: &[u8])
        -> Result<String, String> {
        use sha2::Digest;
        let epoch = self.current_epoch(room).ok_or("no room key yet")?;
        let key = self.key_for_epoch(room, epoch).unwrap();
        let sha256 = to_hex(&sha2::Sha256::digest(data));
        let file_id = to_hex(&random_bytes::<8>());
        let chunks: Vec<&[u8]> = if data.is_empty() { vec![&[]] } else { data.chunks(8192).collect() };
        let total = chunks.len() as u32;
        for (i, chunk) in chunks.into_iter().enumerate() {
            if self.jitter_ms > 0 {
                std::thread::sleep(jitter_delay(self.jitter_ms, random_bytes::<1>()[0]));
            }
            let payload = if self.shadow_padding { pad(chunk) } else { chunk.to_vec() };
            let ct = encrypt(&key, &payload, room.as_bytes()).map_err(|e| e.to_string())?;
            self.seq += 1;
            self.noise.send_frame(&Frame::FileChunk { room: room.into(), file_id: file_id.clone(),
                filename: filename.into(), mime: mime.into(), index: i as u32, total,
                sha256: sha256.clone(), seq: self.seq, ciphertext_hex: to_hex(&ct), epoch })?;
        }
        Ok(file_id)
    }
    /// Files fully received+verified so far (drained).
    pub fn take_received_files(&mut self) -> Vec<ReceivedFile> {
        std::mem::take(&mut self.received_files)
    }
    pub fn received_file_count(&self) -> usize { self.received_files.len() }
    /// Process one incoming frame; returns decrypted (room, from, text) if a message.
    pub fn poll(&mut self) -> Result<Option<(String, String, String)>, String> {
        let frame = if let Some(f) = self.inbox.pop() { f } else { self.noise.recv_frame()? };
        match frame {
            Frame::KeyShare { room, wrap_public_hex, wrapped_hex, epoch, .. } => {
                let wrapped = from_hex(&wrapped_hex).map_err(|e| e.to_string())?;
                let key = self.wrap.unwrap_from(&unhex32(&wrap_public_hex), &wrapped)
                    .map_err(|e| e.to_string())?;
                let entry = self.room_keys.entry(room).or_default();
                if !entry.iter().any(|(e, _)| *e == epoch) { entry.push((epoch, key)); }
                Ok(None)
            }
            Frame::Deliver { room, from_peer, from_name, seq, ciphertext_hex, epoch } => {
                if !self.replay.check_and_record(&from_peer, seq) {
                    return Err("replay detected, message dropped".into());
                }
                let key = self.key_for_epoch(&room, epoch)
                    .ok_or("no room key for delivered message epoch")?;
                let ct = from_hex(&ciphertext_hex).map_err(|e| e.to_string())?;
                let payload = decrypt(&key, &ct, room.as_bytes()).map_err(|e| e.to_string())?;
                let plain = if self.shadow_padding { unpad(&payload).unwrap_or(payload) } else { payload };
                Ok(Some((room, from_name, String::from_utf8_lossy(&plain).into_owned())))
            }
            Frame::FileDeliver { room, from_peer, from_name, file_id, filename, mime,
                                 index, total, sha256, seq, ciphertext_hex, epoch } => {
                if !self.replay.check_and_record(&from_peer, seq) {
                    return Err("replay detected, file chunk dropped".into());
                }
                let key = self.key_for_epoch(&room, epoch)
                    .ok_or("no room key for delivered file epoch")?;
                let ct = from_hex(&ciphertext_hex).map_err(|e| e.to_string())?;
                let payload = decrypt(&key, &ct, room.as_bytes()).map_err(|e| e.to_string())?;
                let plain = if self.shadow_padding { unpad(&payload).unwrap_or(payload) } else { payload };
                let entry = self.partial_files.entry(file_id.clone()).or_insert_with(|| PartialFile {
                    room: room.clone(), from_name: from_name.clone(), filename: filename.clone(),
                    mime: mime.clone(), sha256: sha256.clone(), total,
                    chunks: HashMap::new(),
                });
                entry.chunks.insert(index, plain);
                if entry.chunks.len() as u32 >= entry.total {
                    let done = self.partial_files.remove(&file_id).unwrap();
                    let mut data = Vec::new();
                    for i in 0..done.total {
                        data.extend_from_slice(done.chunks.get(&i).ok_or("missing file chunk")?);
                    }
                    use sha2::Digest;
                    if to_hex(&sha2::Sha256::digest(&data)) != done.sha256 {
                        return Err("received file sha256 mismatch".into());
                    }
                    self.received_files.push(ReceivedFile { room: done.room, from_name: done.from_name,
                        filename: done.filename, mime: done.mime, sha256: done.sha256, data });
                }
                Ok(None)
            }
            Frame::PeerJoined { peer, .. } => {
                if !self.peers.iter().any(|p| p.peer_id == peer.peer_id) { self.peers.push(peer); }
                Ok(None)
            }
            Frame::RoomList { rooms } => { self.rooms = rooms; Ok(None) }
            Frame::PeerList { peers } => {
                for peer in peers {
                    if !self.peers.iter().any(|p| p.peer_id == peer.peer_id) { self.peers.push(peer); }
                }
                Ok(None)
            }
            Frame::PeerLeft { .. } => Ok(None),
            _ => Ok(None),
        }
    }
    pub fn set_timeout(&self, d: Duration) { self.noise.set_timeout(d); }
    pub fn has_room_key(&self, room: &str) -> bool { self.room_keys.contains_key(room) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn guard_rate_limit() {
        let mut g = RateLimiter::new(3);
        assert!(g.allow() && g.allow() && g.allow());
        assert!(!g.allow());
    }
}
