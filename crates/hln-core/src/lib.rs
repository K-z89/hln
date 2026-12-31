//! HLN CORE — node runtime: Noise transport, relay, rooms, offline sync,
//! guard (rate/size limits), shadow padding, mesh peer discovery via host.
//! The host relays opaque E2E ciphertext and never holds room keys.
use hln_crypt::{decrypt, encrypt, from_hex, pad, random_bytes, to_hex, unpad, ReplayWindow, WrapKeypair};
use hln_identity::{fingerprint_of, unhex32, Identity};
use hln_protocol::{Frame, PeerInfo, PROTOCOL_VERSION};
use snow::{Builder, StatelessTransportState};
use std::sync::atomic::{AtomicU64, Ordering};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

// ---------- Noise transport ----------
#[derive(Clone)]
pub struct NoiseStream { inner: Arc<NoiseInner> }
struct NoiseInner {
    write: Mutex<TcpStream>,
    read: Mutex<TcpStream>,
    transport: StatelessTransportState,
    send_nonce: AtomicU64,
    recv_nonce: AtomicU64,
}
impl NoiseStream {
    fn from_handshake(stream: TcpStream, transport: StatelessTransportState) -> Result<Self, String> {
        let read = stream.try_clone().map_err(|e| e.to_string())?;
        Ok(Self { inner: Arc::new(NoiseInner {
            write: Mutex::new(stream), read: Mutex::new(read), transport,
            send_nonce: AtomicU64::new(0), recv_nonce: AtomicU64::new(0),
        }) })
    }
    fn write_raw(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
        stream.write_all(&(data.len() as u32).to_be_bytes())?;
        stream.write_all(data)?; stream.flush()
    }
    fn read_raw(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
        let mut len = [0u8; 4]; stream.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len) as usize;
        if len > 128 * 1024 { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "noise frame too large")); }
        let mut buf = vec![0u8; len]; stream.read_exact(&mut buf)?; Ok(buf)
    }
    pub fn handshake_initiator(mut stream: TcpStream) -> Result<Self, String> {
        let builder = Builder::new(NOISE_PATTERN.parse().map_err(|e| format!("{e:?}"))?);
        let keypair = builder.generate_keypair().map_err(|e| e.to_string())?;
        let mut hs = builder.local_private_key(&keypair.private)
            .build_initiator().map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 65535];
        let n = hs.write_message(&[], &mut buf).map_err(|e| e.to_string())?;
        Self::write_raw(&mut stream, &buf[..n]).map_err(|e| e.to_string())?;
        let msg = Self::read_raw(&mut stream).map_err(|e| e.to_string())?;
        hs.read_message(&msg, &mut buf).map_err(|e| e.to_string())?;
        let n = hs.write_message(&[], &mut buf).map_err(|e| e.to_string())?;
        Self::write_raw(&mut stream, &buf[..n]).map_err(|e| e.to_string())?;
        Self::from_handshake(stream, hs.into_stateless_transport_mode().map_err(|e| e.to_string())?)
    }
    pub fn handshake_responder(mut stream: TcpStream) -> Result<Self, String> {
        let builder = Builder::new(NOISE_PATTERN.parse().map_err(|e| format!("{e:?}"))?);
        let keypair = builder.generate_keypair().map_err(|e| e.to_string())?;
        let mut hs = builder.local_private_key(&keypair.private)
            .build_responder().map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 65535];
        let msg = Self::read_raw(&mut stream).map_err(|e| e.to_string())?;
        hs.read_message(&msg, &mut buf).map_err(|e| e.to_string())?;
        let n = hs.write_message(&[], &mut buf).map_err(|e| e.to_string())?;
        Self::write_raw(&mut stream, &buf[..n]).map_err(|e| e.to_string())?;
        let msg = Self::read_raw(&mut stream).map_err(|e| e.to_string())?;
        hs.read_message(&msg, &mut buf).map_err(|e| e.to_string())?;
        Self::from_handshake(stream, hs.into_stateless_transport_mode().map_err(|e| e.to_string())?)
    }
    pub fn send_frame(&self, frame: &Frame) -> Result<(), String> {
        let json = serde_json::to_vec(frame).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; json.len() + 64];
        let nonce = self.inner.send_nonce.fetch_add(1, Ordering::SeqCst);
        let n = self.inner.transport.write_message(nonce, &json, &mut buf).map_err(|e| e.to_string())?;
        let mut w = self.inner.write.lock().unwrap();
        Self::write_raw(&mut w, &buf[..n]).map_err(|e| e.to_string())
    }
    pub fn recv_frame(&self) -> Result<Frame, String> {
        let msg = { let mut r = self.inner.read.lock().unwrap();
            Self::read_raw(&mut r).map_err(|e| e.to_string())? };
        let mut buf = vec![0u8; msg.len() + 64];
        let nonce = self.inner.recv_nonce.fetch_add(1, Ordering::SeqCst);
        let n = self.inner.transport.read_message(nonce, &msg, &mut buf).map_err(|e| e.to_string())?;
        serde_json::from_slice(&buf[..n]).map_err(|e| e.to_string())
    }
    pub fn set_timeout(&self, d: Duration) {
        let _ = self.inner.read.lock().unwrap().set_read_timeout(Some(d));
    }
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
struct PeerConn { info: PeerInfo, sender: NoiseStream, rooms: HashSet<String> }
#[derive(Default)]
struct RelayState {
    peers: HashMap<String, PeerConn>,
    rooms: HashMap<String, HashSet<String>>, // room -> member peer_ids (ever joined)
    offline_queue: HashMap<String, Vec<Frame>>, // SYNC store-and-forward
    relayed_ciphertexts: Vec<String>, // for diagnostics/tests: opaque only
}
pub struct RelayServer { state: Arc<Mutex<RelayState>>, pub host_name: String }
impl RelayServer {
    pub fn new(host_name: &str) -> Self {
        Self { state: Arc::new(Mutex::new(RelayState::default())), host_name: host_name.into() }
    }
    pub fn relayed_ciphertexts(&self) -> Vec<String> {
        self.state.lock().unwrap().relayed_ciphertexts.clone()
    }
    pub fn serve(self: Arc<Self>, listener: TcpListener) {
        for stream in listener.incoming() {
            if let Ok(stream) = stream {
                let server = Arc::clone(&self);
                std::thread::spawn(move || server.handle(stream));
            }
        }
    }
    fn handle(&self, stream: TcpStream) {
        let Ok(noise) = NoiseStream::handshake_responder(stream) else { return };
        let Ok(Frame::Hello { version, name, identity_public_hex, wrap_public_hex }) = noise.recv_frame() else { return };
        if version != PROTOCOL_VERSION {
            let _ = noise.send_frame(&Frame::Error { detail: format!("protocol v{version} unsupported, host speaks v{PROTOCOL_VERSION}") });
            return;
        }
        let peer_id = fingerprint_of(&unhex32(&identity_public_hex));
        let info = PeerInfo { peer_id: peer_id.clone(), name: name.clone(), wrap_public_hex };
        let sender = noise;
        let (rooms, peers, queued) = {
            let mut st = self.state.lock().unwrap();
            st.peers.insert(peer_id.clone(), PeerConn { info: info.clone(), sender: sender.clone(), rooms: HashSet::new() });
            (st.rooms.keys().cloned().collect::<Vec<_>>(),
             st.peers.values().map(|p| p.info.clone()).collect::<Vec<_>>(),
             st.offline_queue.remove(&peer_id).unwrap_or_default())
        };
        {
            let _ = sender.send_frame(&Frame::Welcome { peer_id: peer_id.clone(), host_name: self.host_name.clone(), rooms, peers });
            for frame in queued { let _ = sender.send_frame(&frame); } // SYNC delivery
        }
        let mut guard = RateLimiter::default();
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
                            self.state.lock().unwrap().offline_queue
                                .entry(to_peer.clone()).or_default().push(frame);
                        }
                    }
                }
                Frame::Send { room, seq, ciphertext_hex } => {
                    // RELAY: forward opaque ciphertext to room members; host has no room key.
                    let deliver = Frame::Deliver { room: room.clone(), from_peer: peer_id.clone(),
                        from_name: name.clone(), seq, ciphertext_hex: ciphertext_hex.clone() };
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
                            st.offline_queue.entry(member).or_default().push(deliver.clone());
                        }
                    }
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
    room_keys: HashMap<String, [u8; 32]>,
    seq: u64,
    replay: ReplayWindow,
    pub shadow_padding: bool,
    pub batch_delay_ms: u64,
    inbox: Vec<Frame>,
}
impl Client {
    pub fn connect(addr: &str, identity: Identity) -> Result<Self, String> {
        let stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let noise = NoiseStream::handshake_initiator(stream)?;
        let wrap = WrapKeypair::generate();
        noise.send_frame(&Frame::Hello { version: PROTOCOL_VERSION, name: identity.name.clone(),
            identity_public_hex: identity.public_hex.clone(),
            wrap_public_hex: to_hex(&wrap.public_bytes()) })?;
        match noise.recv_frame()? {
            Frame::Welcome { peer_id, rooms, peers, .. } => Ok(Self {
                noise, identity, wrap, peer_id, peers, rooms,
                room_keys: HashMap::new(), seq: 0, replay: ReplayWindow::default(),
                shadow_padding: true, batch_delay_ms: 0, inbox: Vec::new(),
            }),
            Frame::Error { detail } => Err(detail),
            other => Err(format!("unexpected welcome: {other:?}")),
        }
    }
    pub fn create_room(&mut self, room: &str) -> Result<(), String> {
        self.room_keys.insert(room.into(), random_bytes::<32>());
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
    pub fn share_room_key(&mut self, room: &str, peer: &PeerInfo) -> Result<(), String> {
        let key = self.room_keys.get(room).ok_or("no room key (create the room first)")?;
        let peer_wrap = unhex32(&peer.wrap_public_hex);
        let wrapped = self.wrap.wrap_for(&peer_wrap, key).map_err(|e| e.to_string())?;
        self.noise.send_frame(&Frame::KeyShare { room: room.into(), to_peer: peer.peer_id.clone(),
            from_peer: self.peer_id.clone(), wrap_public_hex: to_hex(&self.wrap.public_bytes()),
            wrapped_hex: to_hex(&wrapped) })
    }
    pub fn send_room_message(&mut self, room: &str, plaintext: &str) -> Result<(), String> {
        let key = *self.room_keys.get(room).ok_or("no room key yet")?;
        if self.batch_delay_ms > 0 { std::thread::sleep(Duration::from_millis(self.batch_delay_ms)); }
        let payload = if self.shadow_padding { pad(plaintext.as_bytes()) } else { plaintext.as_bytes().to_vec() };
        let ct = encrypt(&key, &payload, room.as_bytes()).map_err(|e| e.to_string())?;
        self.seq += 1;
        self.noise.send_frame(&Frame::Send { room: room.into(), seq: self.seq, ciphertext_hex: to_hex(&ct) })
    }
    /// Process one incoming frame; returns decrypted (room, from, text) if a message.
    pub fn poll(&mut self) -> Result<Option<(String, String, String)>, String> {
        let frame = if let Some(f) = self.inbox.pop() { f } else { self.noise.recv_frame()? };
        match frame {
            Frame::KeyShare { room, wrap_public_hex, wrapped_hex, .. } => {
                let wrapped = from_hex(&wrapped_hex).map_err(|e| e.to_string())?;
                let key = self.wrap.unwrap_from(&unhex32(&wrap_public_hex), &wrapped)
                    .map_err(|e| e.to_string())?;
                self.room_keys.insert(room, key);
                Ok(None)
            }
            Frame::Deliver { room, from_peer, from_name, seq, ciphertext_hex } => {
                if !self.replay.check_and_record(&from_peer, seq) {
                    return Err("replay detected, message dropped".into());
                }
                let key = *self.room_keys.get(&room).ok_or("no room key for delivered message")?;
                let ct = from_hex(&ciphertext_hex).map_err(|e| e.to_string())?;
                let payload = decrypt(&key, &ct, room.as_bytes()).map_err(|e| e.to_string())?;
                let plain = if self.shadow_padding { unpad(&payload).unwrap_or(payload) } else { payload };
                Ok(Some((room, from_name, String::from_utf8_lossy(&plain).into_owned())))
            }
            Frame::PeerJoined { peer, .. } => {
                if !self.peers.iter().any(|p| p.peer_id == peer.peer_id) { self.peers.push(peer); }
                Ok(None)
            }
            Frame::RoomList { rooms } => { self.rooms = rooms; Ok(None) }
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
