//! Two independent nodes + host relay: E2E message, host cannot decrypt.
use hln_core::{Client, RelayServer};
use hln_crypt::{decrypt, from_hex, random_bytes};
use hln_identity::Identity;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn host_join_e2e_relay_cannot_read() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let server = Arc::new(RelayServer::new("test-host"));
    let srv = Arc::clone(&server);
    std::thread::spawn(move || srv.serve(listener));

    let mut alice = Client::connect(&addr, Identity::generate("alice")).unwrap();
    let mut bob = Client::connect(&addr, Identity::generate("bob")).unwrap();
    alice.set_timeout(Duration::from_millis(300));
    bob.set_timeout(Duration::from_millis(300));

    alice.create_room("general").unwrap();
    bob.join_room("general").unwrap();

    // Alice learns about Bob via PeerJoined, shares wrapped room key.
    let mut bob_info = None;
    for _ in 0..10 {
        let _ = alice.poll();
        if let Some(p) = alice.peers.iter().find(|p| p.name == "bob") { bob_info = Some(p.clone()); break; }
    }
    let bob_info = bob_info.expect("alice discovers bob (mesh)");
    alice.share_room_key("general", &bob_info).unwrap();

    // Bob receives key share (may need a couple polls).
    for _ in 0..10 { if bob.has_room_key("general") { break; } let _ = bob.poll(); }
    assert!(bob.has_room_key("general"), "bob unwrapped room key");

    alice.send_room_message("general", "hello over the horizon 🌅").unwrap();
    let mut received = None;
    for _ in 0..10 {
        if let Ok(Some(msg)) = bob.poll() { received = Some(msg); break; }
    }
    let (room, from, text) = received.expect("bob receives E2E message");
    assert_eq!(room, "general"); assert_eq!(from, "alice");
    assert_eq!(text, "hello over the horizon 🌅");

    // Host relay only ever saw opaque ciphertext: wrong/no key cannot decrypt,
    // and plaintext never appears in relayed bytes.
    let relayed = server.relayed_ciphertexts();
    assert_eq!(relayed.len(), 1);
    let ct = from_hex(&relayed[0]).unwrap();
    assert!(decrypt(&random_bytes::<32>(), &ct, b"general").is_err());
    assert!(!String::from_utf8_lossy(&ct).contains("horizon"));
}

use hln_core::{Batcher, CoverTraffic, NodeConfig, OfflineQueue};
use hln_protocol::Frame;

fn spawn(config: NodeConfig) -> (String, Arc<RelayServer>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let server = Arc::new(RelayServer::with_config(config));
    let srv = Arc::clone(&server);
    std::thread::spawn(move || srv.serve(listener));
    (addr, server)
}
fn test_config() -> NodeConfig {
    NodeConfig { queue_path: String::new(), ..Default::default() }
}
fn discover(client: &mut Client, name: &str) -> hln_protocol::PeerInfo {
    for _ in 0..20 {
        let _ = client.poll();
        if let Some(p) = client.peers.iter().find(|p| p.name == name) { return p.clone(); }
    }
    panic!("discover {name}");
}
fn recv_text(client: &mut Client) -> String {
    for _ in 0..20 {
        if let Ok(Some((_, _, text))) = client.poll() { return text; }
    }
    panic!("receive message");
}

#[test]
fn rekey_on_leave_departed_cannot_read_new_epoch() {
    let (addr, _server) = spawn(test_config());
    let mut alice = Client::connect(&addr, Identity::generate("alice")).unwrap();
    let mut bob = Client::connect(&addr, Identity::generate("bob")).unwrap();
    let mut carol = Client::connect(&addr, Identity::generate("carol")).unwrap();
    for c in [&mut alice, &mut bob, &mut carol] { c.set_timeout(Duration::from_millis(300)); }
    alice.create_room("general").unwrap();
    bob.join_room("general").unwrap();
    carol.join_room("general").unwrap();
    let bob_info = discover(&mut alice, "bob");
    let carol_info = discover(&mut alice, "carol");
    alice.share_room_key("general", &bob_info).unwrap();
    alice.share_room_key("general", &carol_info).unwrap();
    for c in [&mut bob, &mut carol] {
        for _ in 0..10 { if c.has_room_key("general") { break; } let _ = c.poll(); }
        assert!(c.has_room_key("general"));
    }
    alice.send_room_message("general", "epoch zero").unwrap();
    assert_eq!(recv_text(&mut bob), "epoch zero");
    assert_eq!(recv_text(&mut carol), "epoch zero");
    // Carol leaves; Alice rekeys sharing only with Bob.
    carol.leave_room("general").unwrap();
    let epoch = alice.rekey_room("general", &[bob_info]).unwrap();
    assert_eq!(epoch, 1);
    for _ in 0..10 { if bob.current_epoch("general") == Some(1) { break; } let _ = bob.poll(); }
    assert_eq!(bob.current_epoch("general"), Some(1));
    alice.send_room_message("general", "epoch one secret").unwrap();
    assert_eq!(recv_text(&mut bob), "epoch one secret");
    // Carol (still connected, old key only) cannot decrypt epoch-1 delivery:
    // she left the room so relay does not deliver; and she has no epoch-1 key.
    assert_eq!(carol.current_epoch("general"), None);
}

#[test]
fn gossip_cover_and_pinned_host() {
    let (addr, server) = spawn(test_config());
    let alice = Client::connect_pinned(&addr, Identity::generate("alice"),
        Some(&server.host_peer_id())).unwrap();
    assert_eq!(alice.host_peer_id.as_deref(), Some(server.host_peer_id().as_str()));
    assert!(Client::connect_pinned(&addr, Identity::generate("mallory"),
        Some("00:11:22")).is_err(), "wrong pin must fail");
    let mut alice = alice;
    let mut bob = Client::connect(&addr, Identity::generate("bob")).unwrap();
    alice.set_timeout(Duration::from_millis(300)); bob.set_timeout(Duration::from_millis(300));
    alice.create_room("general").unwrap();
    bob.join_room("general").unwrap();
    let _ = discover(&mut alice, "bob");
    alice.gossip_peers().unwrap();
    alice.list_peers().unwrap();
    for _ in 0..10 { let _ = alice.poll(); }
    assert!(alice.peers.iter().any(|p| p.name == "bob"));
    alice.send_cover("general").unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert!(server.cover_frames_seen() >= 1);
}

#[test]
fn banned_peer_rejected() {
    let mallory = Identity::generate("mallory");
    let mut config = test_config();
    config.banned_peer_ids.push(mallory.peer_id());
    let (addr, _server) = spawn(config);
    assert!(Client::connect(&addr, mallory).is_err());
}

#[test]
fn config_queue_batcher_cover_units() {
    let cfg = NodeConfig::parse_tomlish(
        "host_name = \"h\"\nport = 9999\nshadow_padding = false\nbanned_ips = [\"1.2.3.4\"]\n").unwrap();
    assert_eq!(cfg.port, 9999); assert!(!cfg.shadow_padding);
    assert!(cfg.is_banned("x", "1.2.3.4"));
    let dir = std::env::temp_dir().join(format!("hln-q-{}", std::process::id()));
    let path = dir.join("queue.json");
    {
        let mut q = OfflineQueue::open(&path);
        q.push("peer1", Frame::Ack { detail: "hi".into() });
        assert_eq!(q.total(), 1);
    }
    let mut q2 = OfflineQueue::open(&path);
    assert_eq!(q2.drain("peer1").len(), 1);
    assert_eq!(OfflineQueue::open(&path).total(), 0);
    let _ = std::fs::remove_dir_all(&dir);
    let mut b = Batcher::new(2, 60_000);
    assert!(b.push(1).is_none());
    assert_eq!(b.push(2).unwrap(), vec![1, 2]);
    let mut cover = CoverTraffic::new(60);
    assert!(cover.due()); assert!(!cover.due());
    assert!(!cover.dummy_ciphertext().is_empty());
}

#[test]
fn file_send_e2e_and_join_link() {
    let (addr, server) = spawn(test_config());
    let mut alice = Client::connect(&addr, Identity::generate("alice")).unwrap();
    let mut bob = Client::connect(&addr, Identity::generate("bob")).unwrap();
    alice.set_timeout(Duration::from_millis(300));
    bob.set_timeout(Duration::from_millis(300));
    alice.create_room("files").unwrap();
    bob.join_room("files").unwrap();
    let bob_info = discover(&mut alice, "bob");
    alice.share_room_key("files", &bob_info).unwrap();
    for _ in 0..20 { if bob.has_room_key("files") { break; } let _ = bob.poll(); }
    // Binary "image/video" fixture, >2 chunks.
    let data: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    alice.send_room_file("files", "photo.png", "image/png", &data).unwrap();
    let mut got = Vec::new();
    for _ in 0..30 {
        let _ = bob.poll();
        got = bob.take_received_files();
        if !got.is_empty() { break; }
    }
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].filename, "photo.png");
    assert_eq!(got[0].data, data, "byte-identical file through relay");
    assert!(server.relayed_ciphertexts().len() >= 3);
    // Join link roundtrip.
    let link = hln_core::format_join_link(&addr, Some("abc123"), hln_core::WireTransport::Tls);
    let parsed = hln_core::parse_join_link(&link).unwrap();
    assert_eq!(parsed.addr, addr);
    assert_eq!(parsed.pin.as_deref(), Some("abc123"));
    assert_eq!(parsed.transport, hln_core::WireTransport::Tls);
    assert_eq!(hln_core::parse_join_link("127.0.0.1:7331").unwrap().addr, "127.0.0.1:7331");
}

#[test]
fn tls_transport_host_join_e2e() {
    let cfg = NodeConfig { transport: "tls".into(), pad_to: 1024, ..test_config() };
    let (addr, _server) = spawn(cfg);
    let mut alice = Client::connect_transport(&addr, Identity::generate("alice"), None,
        hln_core::WireTransport::Tls, 1024).unwrap();
    let mut bob = Client::connect_transport(&addr, Identity::generate("bob"), None,
        hln_core::WireTransport::Tls, 1024).unwrap();
    alice.set_timeout(Duration::from_millis(300));
    bob.set_timeout(Duration::from_millis(300));
    alice.create_room("general").unwrap();
    bob.join_room("general").unwrap();
    let bob_info = discover(&mut alice, "bob");
    alice.share_room_key("general", &bob_info).unwrap();
    for _ in 0..20 { if bob.has_room_key("general") { break; } let _ = bob.poll(); }
    alice.send_room_message("general", "over tls-like framing 🕶️").unwrap();
    assert_eq!(recv_text(&mut bob), "over tls-like framing 🕶️");
}
