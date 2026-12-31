//! HLN TERMINAL — CLI + first-boot menu (keyboard navigation).
use clap::{Parser, Subcommand};
use crossterm::{cursor, event::{self, Event, KeyCode}, execute, terminal};
use hln_core::{Client, RelayServer};
use hln_identity::Identity;
use std::io::{self, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "hln", version, about = "🌐 HLN — Horizon Link Network: decentralized, self-hosted, E2E encrypted")]
struct Cli { #[command(subcommand)] command: Option<Cmd> }

#[derive(Subcommand)]
enum Cmd {
    /// Host a network node (relay + rooms). Host never sees plaintext.
    Host { #[arg(long, default_value_t = 7331)] port: u16, #[arg(long, default_value = "horizon-host")] name: String },
    /// Join an existing node, optionally send one message and listen.
    Join { addr: String, #[arg(long, default_value = "peer")] name: String,
           #[arg(long, default_value = "general")] room: String,
           #[arg(long)] send: Option<String>, #[arg(long, default_value_t = 3)] listen_secs: u64 },
    /// Create/show a peer identity (optionally vault-sealed).
    Identity { #[arg(long, default_value = "peer")] name: String, #[arg(long)] password: Option<String> },
    /// System diagnostics: crypto self-test + environment.
    Diagnostics,
    /// Scripted two-node demo proving E2E exchange through a relay.
    Demo,
}

fn diagnostics() {
    println!("🌐 HLN SYSTEM DIAGNOSTICS");
    println!("  protocol        : v{} (Noise XX / XChaCha20-Poly1305)", hln_protocol_version());
    println!("  os / arch       : {} / {}", std::env::consts::OS, std::env::consts::ARCH);
    let key = hln_crypt::random_bytes::<32>();
    let ct = hln_crypt::encrypt(&key, b"diagnostic", b"hln").unwrap();
    let ok = hln_crypt::decrypt(&key, &ct, b"hln").unwrap() == b"diagnostic";
    println!("  crypto self-test: {}", if ok { "✅ XChaCha20-Poly1305 roundtrip" } else { "❌ FAILED" });
    let id = Identity::generate("diagnostics");
    println!("  identity        : ✅ Ed25519 fingerprint {}", id.peer_id());
    println!("  padding buckets : {:?} (SHADOW)", hln_crypt::PAD_BUCKETS);
    println!("  termux/arm64    : supported (no root, std TCP + Rust)");
}
fn hln_protocol_version() -> u32 { 1 }

fn host(port: u16, name: &str) {
    let listener = TcpListener::bind(("0.0.0.0", port)).expect("bind host port");
    println!("🌐 HLN HOST '{name}' listening on 0.0.0.0:{port}");
    println!("   peers join with:  hln join <your-ip>:{port}");
    println!("   relay forwards opaque E2E frames only — plaintext never reaches the host.");
    Arc::new(RelayServer::new(name)).serve(listener);
}

fn join(addr: &str, name: &str, room: &str, send: Option<String>, listen_secs: u64) {
    let identity = Identity::generate(name);
    println!("🪪 identity {} ({})", name, identity.peer_id());
    let mut client = Client::connect(addr, identity).expect("connect + Noise handshake");
    println!("✅ connected via Noise XX; rooms: {:?}", client.rooms);
    client.create_room(room).or_else(|_| client.join_room(room)).expect("enter room");
    println!("🏠 in room '{room}' (peers known: {})", client.peers.len());
    if let Some(text) = send {
        // Share key with known peers first so they can read it.
        let peers = client.peers.clone();
        for peer in &peers { let _ = client.share_room_key(room, peer); }
        client.send_room_message(room, &text).expect("send E2E message");
        println!("📨 sent E2E message to '{room}'");
    }
    client.set_timeout(Duration::from_millis(500));
    let deadline = std::time::Instant::now() + Duration::from_secs(listen_secs);
    while std::time::Instant::now() < deadline {
        if let Ok(Some((room, from, text))) = client.poll() {
            println!("💬 [{room}] {from}: {text}");
        }
    }
}

fn demo() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let server = Arc::new(RelayServer::new("demo-host"));
    let srv = Arc::clone(&server);
    std::thread::spawn(move || srv.serve(listener));
    println!("🌐 demo host relay at {addr}");
    let mut alice = Client::connect(&addr, Identity::generate("alice")).unwrap();
    let mut bob = Client::connect(&addr, Identity::generate("bob")).unwrap();
    alice.set_timeout(Duration::from_secs(5)); bob.set_timeout(Duration::from_secs(5));
    alice.create_room("general").unwrap();
    bob.join_room("general").unwrap();
    let mut bob_info = None;
    for _ in 0..10 { let _ = alice.poll();
        if let Some(p) = alice.peers.iter().find(|p| p.name == "bob") { bob_info = Some(p.clone()); break; } }
    alice.share_room_key("general", &bob_info.expect("discover bob")).unwrap();
    for _ in 0..10 { if bob.has_room_key("general") { break; } let _ = bob.poll(); }
    alice.send_room_message("general", "hello over the horizon 🌅").unwrap();
    for _ in 0..10 {
        if let Ok(Some((room, from, text))) = bob.poll() {
            println!("💬 bob received [{room}] {from}: {text}");
            break;
        }
    }
    println!("🔒 host relayed {} opaque ciphertext frame(s); plaintext unavailable to host",
        server.relayed_ciphertexts().len());
}

const MENU: [&str; 5] = [
    "01 — HOST A NETWORK",
    "02 — JOIN A NETWORK",
    "03 — ADVANCED CONFIGURATION",
    "04 — SYSTEM DIAGNOSTICS",
    "05 — EXIT",
];

fn menu() -> usize {
    // Keyboard navigation with crossterm raw mode; falls back to line input.
    let mut selected = 0usize;
    let mut stdout = io::stdout();
    if terminal::enable_raw_mode().is_err() {
        for item in MENU { println!("  {item}"); }
        print!("choose 1-5: "); let _ = stdout.flush();
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
        return line.trim().parse::<usize>().unwrap_or(5).saturating_sub(1).min(4);
    }
    loop {
        let _ = execute!(stdout, terminal::Clear(terminal::ClearType::All), cursor::MoveTo(0, 0));
        print!("🌐 HLN — HORIZON LINK NETWORK\r\n");
        print!("   decentralized · self-hosted · end-to-end encrypted\r\n\r\n");
        for (i, item) in MENU.iter().enumerate() {
            if i == selected { print!("  ▶ {item}\r\n"); } else { print!("    {item}\r\n"); }
        }
        print!("\r\n  ↑/↓ navigate · Enter select · q quit\r\n");
        let _ = stdout.flush();
        if let Ok(Event::Key(key)) = event::read() {
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => selected = selected.checked_sub(1).unwrap_or(4),
                KeyCode::Down | KeyCode::Char('j') => selected = (selected + 1) % 5,
                KeyCode::Enter => break,
                KeyCode::Char('q') | KeyCode::Esc => { selected = 4; break; }
                KeyCode::Char(c @ '1'..='5') => { selected = c as usize - '1' as usize; break; }
                _ => {}
            }
        }
    }
    let _ = terminal::disable_raw_mode();
    println!();
    selected
}

fn prompt(label: &str, default: &str) -> String {
    print!("{label} [{default}]: "); let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
    let v = line.trim();
    if v.is_empty() { default.into() } else { v.into() }
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Some(Cmd::Host { port, name }) => host(port, &name),
        Some(Cmd::Join { addr, name, room, send, listen_secs }) => join(&addr, &name, &room, send, listen_secs),
        Some(Cmd::Identity { name, password }) => {
            let id = Identity::generate(&name);
            println!("🪪 name        : {}", id.name);
            println!("   fingerprint : {}", id.peer_id());
            println!("   public key  : {}", id.public_hex);
            if let Some(pw) = password {
                let sealed = hln_vault::seal(&pw, &id.seed()).expect("seal vault");
                std::fs::write("hln-identity.vault.json", sealed).expect("write vault");
                println!("🔐 identity sealed to hln-identity.vault.json (Argon2id + XChaCha20-Poly1305)");
            }
        }
        Some(Cmd::Diagnostics) => diagnostics(),
        Some(Cmd::Demo) => demo(),
        None => match menu() {
            0 => { let port: u16 = prompt("port", "7331").parse().unwrap_or(7331);
                   let name = prompt("host name", "horizon-host"); host(port, &name); }
            1 => { let addr = prompt("host address (ip:port)", "127.0.0.1:7331");
                   let name = prompt("your name", "peer");
                   join(&addr, &name, "general", None, 30); }
            2 => { println!("⚙️  ADVANCED CONFIGURATION");
                   println!("   shadow padding : on (buckets {:?})", hln_crypt::PAD_BUCKETS);
                   println!("   guard          : 600 frames/min/peer, 64 KiB max frame");
                   println!("   protocol       : v1, Noise XX, rooms E2E via wrapped room keys");
                   println!("   config via CLI flags: hln host --port N · hln join <addr> --room R"); }
            3 => diagnostics(),
            _ => println!("👋 bye"),
        },
    }
}
