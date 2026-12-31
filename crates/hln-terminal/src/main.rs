//! HLN TERMINAL — CLI + first-boot menu (keyboard navigation).
use clap::{Parser, Subcommand};
use crossterm::{cursor, event::{self, Event, KeyCode}, execute, terminal};
use hln_core::{format_join_link, parse_join_link, Client, NodeConfig, RelayServer, WireTransport};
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
    Host { #[arg(long, default_value_t = 7331)] port: u16, #[arg(long, default_value = "horizon-host")] name: String,
           #[arg(long)] config: Option<String>,
           /// Wire framing: raw|tls|ws|http (SHADOW camouflage).
           #[arg(long, default_value = "raw")] transport: String },
    /// Join an existing node, optionally send one message and listen.
    Join { /// host:port or hln://join?addr=..&pin=..&transport=tls
           addr: String, #[arg(long, default_value = "peer")] name: String,
           #[arg(long, default_value = "general")] room: String,
           #[arg(long)] send: Option<String>, #[arg(long, default_value_t = 3)] listen_secs: u64,
           #[arg(long)] transport: Option<String>,
           /// Send a file E2E to the room.
           #[arg(long)] file: Option<String> },
    /// Create/show a peer identity (optionally vault-sealed).
    Identity { #[arg(long, default_value = "peer")] name: String, #[arg(long)] password: Option<String> },
    /// System diagnostics: crypto self-test + environment.
    Diagnostics,
    /// Scripted two-node demo proving E2E exchange through a relay.
    Demo,
    /// List rooms on a host.
    Rooms { addr: String, #[arg(long, default_value = "peer")] name: String },
    /// List peers known to a host (mesh directory).
    Peers { addr: String, #[arg(long, default_value = "peer")] name: String },
    /// Send one E2E message to a room.
    Send { addr: String, room: String, text: String, #[arg(long, default_value = "peer")] name: String },
    /// Show or initialise node configuration.
    Config { #[command(subcommand)] action: ConfigCmd },
    /// Persistent identity vault.
    Vault { #[command(subcommand)] action: VaultCmd },
    /// Ratatui dashboard panels (status / subsystems / security).
    Dashboard,
    /// VerseCipher: poem-key encryption to verse/emoji/base64url text.
    Verse { #[command(subcommand)] action: VerseCmd },
    /// Media <-> text: turn image/video/any file into copyable text and back.
    Media { #[command(subcommand)] action: MediaCmd },
    /// Guided first run (Termux-friendly): host or join in plain steps.
    Quickstart,
}

#[derive(Subcommand)]
enum VerseCmd {
    /// Encrypt text with a poem/passphrase into verse-like text.
    Encode { #[arg(long)] poem: String, text: String,
             #[arg(long, default_value = "verse")] encoding: String },
    /// Decrypt verse/emoji/base64url text with the same poem.
    Decode { #[arg(long)] poem: String, #[arg(long)] file: Option<String>, text: Option<String> },
}
#[derive(Subcommand)]
enum MediaCmd {
    /// File -> chunked text (base64url|verse|emoji).
    Encode { file: String, #[arg(long)] out: Option<String>,
             #[arg(long, default_value = "base64url")] encoding: String },
    /// Text -> original file (sha256 verified).
    Decode { file: String, #[arg(long, default_value = ".")] out: String },
}
#[derive(Subcommand)]
enum ConfigCmd {
    /// Write a default config file (JSON, or .toml by extension).
    Init { #[arg(long, default_value = "hln.json")] path: String },
    /// Print effective configuration.
    Show { #[arg(long)] path: Option<String> },
}
#[derive(Subcommand)]
enum VaultCmd {
    /// Create a persistent vault-sealed identity.
    Init { #[arg(long, default_value = "peer")] name: String,
           #[arg(long, default_value = ".hln/identity.vault.json")] path: String,
           #[arg(long)] password: String },
    /// Unlock vault and show identity fingerprint.
    Unlock { #[arg(long, default_value = ".hln/identity.vault.json")] path: String,
             #[arg(long, default_value = "peer")] name: String,
             #[arg(long)] password: String },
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
    // Double Ratchet self-test
    let shared = hln_crypt::random_bytes::<32>();
    let (bob_secret, bob_pub) = hln_crypt::DoubleRatchet::new_keypair();
    let mut alice = hln_crypt::DoubleRatchet::init_initiator(shared, bob_pub);
    let mut bob = hln_crypt::DoubleRatchet::init_responder(shared, bob_secret);
    let (h, ct) = alice.encrypt(b"diag", b"hln").unwrap();
    let dr_ok = bob.decrypt(&h, &ct, b"hln").unwrap() == b"diag";
    println!("  double ratchet  : {} DH + symmetric chains, skipped keys", if dr_ok { "✅" } else { "❌" });
    let cfg = NodeConfig::default();
    println!("  guard           : max {} conns, {} frames/min/peer, bans supported",
        cfg.max_connections, cfg.rate_limit_per_minute);
    println!("  sync queue      : persistent at {}", cfg.queue_path);
    println!("  shadow          : padding={} batch={}ms cover={}s",
        cfg.shadow_padding, cfg.batch_delay_ms, cfg.cover_interval_secs);
    println!("  vault           : Argon2id + XChaCha20-Poly1305, file mode 0600");
    println!("  termux/arm64    : supported (no root, std TCP + Rust)");
}
fn hln_protocol_version() -> u32 { hln_protocol::PROTOCOL_VERSION }

fn host(port: u16, name: &str) { host_cfg(port, name, None, "raw") }
fn host_cfg(port: u16, name: &str, config_path: Option<String>, transport: &str) {
    let mut cfg = match &config_path {
        Some(path) => NodeConfig::load(std::path::Path::new(path)).expect("load config"),
        None => NodeConfig::default(),
    };
    if config_path.is_none() { cfg.port = port; cfg.host_name = name.into(); }
    if transport != "raw" { cfg.transport = transport.into(); }
    let listener = TcpListener::bind(("0.0.0.0", cfg.port)).expect("bind host port");
    let server = Arc::new(RelayServer::with_config(cfg.clone()));
    println!("🌐 HLN HOST '{}' listening on 0.0.0.0:{}", cfg.host_name, cfg.port);
    println!("   host fingerprint: {}  (peers can pin this)", server.host_peer_id());
    println!("   peers join with:  hln join <your-ip>:{}", cfg.port);
    println!("   join link (QR-friendly): {}",
        format_join_link(&format!("<your-ip>:{}", cfg.port), Some(&server.host_peer_id()), cfg.transport_kind()));
    println!("   relay forwards opaque E2E frames only — plaintext never reaches the host.");
    server.serve(listener);
}

fn dashboard() {
    use ratatui::{backend::CrosstermBackend, layout::{Constraint, Direction, Layout},
                  widgets::{Block, Borders, Paragraph}, Terminal};
    if terminal::enable_raw_mode().is_err() {
        println!("🌐 HLN DASHBOARD (no TTY — text mode)");
        diagnostics(); return;
    }
    let mut stdout = io::stdout();
    let _ = execute!(stdout, terminal::EnterAlternateScreen);
    let backend = CrosstermBackend::new(stdout);
    let mut term = Terminal::new(backend).expect("terminal");
    let cfg = NodeConfig::default();
    loop {
        let _ = term.draw(|f| {
            let rows = Layout::default().direction(Direction::Vertical)
                .constraints([Constraint::Length(3), Constraint::Min(8), Constraint::Length(3)])
                .split(f.area());
            f.render_widget(Paragraph::new("🌐 HLN — HORIZON LINK NETWORK 🖤")
                .block(Block::default().borders(Borders::ALL).title(" horizon ")), rows[0]);
            let cols = Layout::default().direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(50), Constraint::Percentage(50)]).split(rows[1]);
            f.render_widget(Paragraph::new(format!(
                "protocol   v{} Noise XX · file chunks\nrooms      E2E wrapped keys + rekey epochs\nratchet    Double Ratchet per-peer\nidentity   Ed25519 bound to Noise static\nvault      Argon2id + XChaCha20-Poly1305\nverse      poem-key AEAD -> verse/emoji text\nmedia      photo/video <-> copyable text",
                hln_protocol::PROTOCOL_VERSION))
                .block(Block::default().borders(Borders::ALL).title(" 🔐 security ")), cols[0]);
            f.render_widget(Paragraph::new(format!(
                "guard      ≤{} conns · {}/min/peer\nshadow     padding={} cover={}s\ntransport  raw|tls|ws|http framing 🕶️\nsync       persistent queue\nmesh       peer gossip directory\nrelay      opaque ciphertext only",
                cfg.max_connections, cfg.rate_limit_per_minute, cfg.shadow_padding, cfg.cover_interval_secs))
                .block(Block::default().borders(Borders::ALL).title(" 🌐 network ")), cols[1]);
            f.render_widget(Paragraph::new("q / Esc — quit · hln host · hln join <addr>")
                .block(Block::default().borders(Borders::ALL).title(" keys ")), rows[2]);
        });
        if let Ok(Event::Key(key)) = event::read() {
            if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) { break; }
        }
    }
    let _ = terminal::disable_raw_mode();
    let _ = execute!(io::stdout(), terminal::LeaveAlternateScreen);
}

fn join(addr: &str, name: &str, room: &str, send: Option<String>, listen_secs: u64) {
    join_full(addr, name, room, send, listen_secs, None, None)
}
fn join_full(addr: &str, name: &str, room: &str, send: Option<String>, listen_secs: u64,
             transport: Option<String>, file: Option<String>) {
    let link = parse_join_link(addr).expect("join address / link");
    let kind: WireTransport = transport.as_deref()
        .map(|t| t.parse().expect("transport raw|tls|ws|http"))
        .unwrap_or(link.transport);
    let identity = Identity::generate(name);
    println!("🪪 identity {} ({})", name, identity.peer_id());
    println!("🕶️ transport: {kind} framing (camouflage — not a DPI guarantee)");
    let mut client = Client::connect_transport(&link.addr, identity, link.pin.as_deref(), kind, 0)
        .expect("connect + Noise handshake");
    println!("✅ connected via Noise XX; rooms: {:?}", client.rooms);
    client.create_room(room).or_else(|_| client.join_room(room)).expect("enter room");
    println!("🏠 in room '{room}' (peers known: {})", client.peers.len());
    if send.is_some() || file.is_some() {
        // Share key with known peers first so they can read it.
        let peers = client.peers.clone();
        for peer in &peers { let _ = client.share_room_key(room, peer); }
    }
    if let Some(text) = send {
        client.send_room_message(room, &text).expect("send E2E message");
        println!("📨 sent E2E message to '{room}'");
    }
    if let Some(path) = file {
        let data = std::fs::read(&path).expect("read file");
        let filename = std::path::Path::new(&path).file_name()
            .map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file.bin".into());
        let mime = hln_crypt::media::mime_guess(&filename);
        client.send_room_file(room, &filename, mime, &data).expect("send E2E file");
        println!("📎 sent {filename} ({} bytes, {mime}) E2E to '{room}'", data.len());
    }
    client.set_timeout(Duration::from_millis(500));
    let deadline = std::time::Instant::now() + Duration::from_secs(listen_secs);
    while std::time::Instant::now() < deadline {
        if let Ok(Some((room, from, text))) = client.poll() {
            println!("💬 [{room}] {from}: {text}");
        }
        for f in client.take_received_files() {
            let out = format!("hln-received-{}", f.filename);
            let _ = std::fs::write(&out, &f.data);
            println!("📎 received {} ({} bytes) from {} -> {out}", f.filename, f.data.len(), f.from_name);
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

fn verse_cmd(action: VerseCmd) {
    use hln_crypt::verse::{TextEncoding, VerseCipher};
    match action {
        VerseCmd::Encode { poem, text, encoding } => {
            let enc = TextEncoding::parse(&encoding).expect("encoding verse|emoji|base64url");
            println!("{}", VerseCipher::encrypt_to_text(&poem, text.as_bytes(), enc).expect("verse encode"));
        }
        VerseCmd::Decode { poem, file, text } => {
            let input = match (file, text) {
                (Some(path), _) => std::fs::read_to_string(path).expect("read verse file"),
                (None, Some(t)) => t.replace("\\n", "\n"),
                (None, None) => { let mut b = String::new();
                    io::Read::read_to_string(&mut io::stdin(), &mut b).unwrap(); b }
            };
            let plain = VerseCipher::decrypt_from_text(&poem, &input).expect("verse decode (wrong poem?)");
            println!("{}", String::from_utf8_lossy(&plain));
        }
    }
}
fn media_cmd(action: MediaCmd) {
    use hln_crypt::verse::TextEncoding;
    match action {
        MediaCmd::Encode { file, out, encoding } => {
            let data = std::fs::read(&file).expect("read media file");
            let filename = std::path::Path::new(&file).file_name()
                .map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file.bin".into());
            let enc = TextEncoding::parse(&encoding).expect("encoding base64url|verse|emoji");
            let text = hln_crypt::media::encode_media_text(&filename, &data, enc, 0);
            match out {
                Some(path) => { std::fs::write(&path, &text).expect("write text");
                    println!("📝 {filename} ({} bytes) -> {path} ({} chars of text)", data.len(), text.len()); }
                None => println!("{text}"),
            }
        }
        MediaCmd::Decode { file, out } => {
            let text = std::fs::read_to_string(&file).expect("read media text");
            let bundle = hln_crypt::media::decode_media_text(&text).expect("decode media text");
            std::fs::create_dir_all(&out).expect("create out dir");
            let path = std::path::Path::new(&out).join(&bundle.filename);
            std::fs::write(&path, &bundle.data).expect("write reconstructed file");
            println!("🎞️ {} ({}, {} bytes, sha256 ✅) -> {}", bundle.filename, bundle.mime,
                     bundle.data.len(), path.display());
        }
    }
}
fn quickstart() {
    println!("🌐 HLN QUICKSTART 🦊");
    println!("  Two people, two phones/computers, no central server.");
    println!("  1) One person hosts:    hln host --transport tls");
    println!("     (Termux: same command; keep the app awake / wakelock on)");
    println!("  2) Host shares the join link it prints (hln://join?addr=..&pin=..)");
    println!("  3) Other person joins:  hln join 'hln://join?addr=IP:7331&pin=..&transport=tls' --name you");
    println!("  4) Send a file:         hln join <link> --file photo.jpg");
    println!("  5) Poem encryption:     hln verse encode --poem 'your poem lines' 'secret'");
    println!("  6) Media as text:       hln media encode clip.mp4 --out clip.txt");
    println!("  Honest note: tls/ws/http framing is camouflage, not a DPI guarantee.");
    let choice = prompt("host now? (h) / join now? (j) / just looking (Enter)", "");
    match choice.as_str() {
        "h" => { let port: u16 = prompt("port", "7331").parse().unwrap_or(7331);
                 let t = prompt("transport raw|tls|ws|http", "tls");
                 host_cfg(port, "horizon-host", None, &t); }
        "j" => { let addr = prompt("join link or ip:port", "127.0.0.1:7331");
                 let name = prompt("your name", "peer");
                 join(&addr, &name, "general", None, 300); }
        _ => println!("👋 run `hln` for the menu, `hln diagnostics` to self-test"),
    }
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
        print!("🦊🌐 HLN — HORIZON LINK NETWORK  v1.0.0\r\n");
        print!("   ╭──────────────────────────────╮\r\n   │  🖤 verse · media · shadow 🕶️ │\r\n   ╰──────────────────────────────╯\r\n");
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
        Some(Cmd::Host { port, name, config, transport }) => host_cfg(port, &name, config, &transport),
        Some(Cmd::Join { addr, name, room, send, listen_secs, transport, file }) => join_full(&addr, &name, &room, send, listen_secs, transport, file),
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
        Some(Cmd::Dashboard) => dashboard(),
        Some(Cmd::Verse { action }) => verse_cmd(action),
        Some(Cmd::Media { action }) => media_cmd(action),
        Some(Cmd::Quickstart) => quickstart(),
        Some(Cmd::Rooms { addr, name }) => {
            let client = Client::connect(&addr, Identity::generate(&name)).expect("connect");
            println!("🏠 rooms on {addr}: {:?}", client.rooms);
        }
        Some(Cmd::Peers { addr, name }) => {
            let mut client = Client::connect(&addr, Identity::generate(&name)).expect("connect");
            client.set_timeout(Duration::from_millis(500));
            let _ = client.gossip_peers();
            for _ in 0..4 { let _ = client.poll(); }
            for peer in &client.peers { println!("👤 {} {}", peer.name, peer.peer_id); }
        }
        Some(Cmd::Send { addr, room, text, name }) => join(&addr, &name, &room, Some(text), 1),
        Some(Cmd::Config { action }) => match action {
            ConfigCmd::Init { path } => {
                NodeConfig::default().save_json(std::path::Path::new(&path)).expect("write config");
                println!("⚙️  config written to {path}");
            }
            ConfigCmd::Show { path } => {
                let cfg = match path {
                    Some(p) => NodeConfig::load(std::path::Path::new(&p)).expect("load config"),
                    None => NodeConfig::default(),
                };
                println!("{}", serde_json::to_string_pretty(&cfg).unwrap());
            }
        },
        Some(Cmd::Vault { action }) => match action {
            VaultCmd::Init { name, path, password } => {
                let id = Identity::generate(&name);
                hln_vault::save_to_file(std::path::Path::new(&path), &password, &id.seed())
                    .expect("seal vault");
                println!("🔐 vault sealed at {path}");
                println!("🪪 fingerprint: {}", id.peer_id());
            }
            VaultCmd::Unlock { path, name, password } => {
                let seed = hln_vault::load_from_file(std::path::Path::new(&path), &password)
                    .expect("unlock vault");
                let id = Identity::from_seed(&name, seed);
                println!("🔓 unlocked · fingerprint: {}", id.peer_id());
            }
        },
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
