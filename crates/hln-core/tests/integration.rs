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
    alice.set_timeout(Duration::from_secs(5));
    bob.set_timeout(Duration::from_secs(5));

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
