<div align="center">

# 🌐 HLN — Horizon Link Network 🖤✨

### *decentralized · self-hosted · end-to-end encrypted*

![Rust](https://img.shields.io/badge/Rust-🦀-black) ![Noise](https://img.shields.io/badge/Noise-XX-blue) ![E2E](https://img.shields.io/badge/E2E-XChaCha20--Poly1305-purple) ![License](https://img.shields.io/badge/license-MIT-green)

**No mandatory central server. Every node can host. The host never reads your messages.** 🔒

</div>

## 🚀 Quick start
```bash
cargo build --release -p hln-terminal
./target/release/hln                 # first-boot menu (↑/↓ + Enter)
./target/release/hln host --port 7331
./target/release/hln join 127.0.0.1:7331 --name alice --room general --send "hello 🌅"
./target/release/hln diagnostics
./target/release/hln demo            # two-node E2E proof through a relay
./target/release/hln identity --name alice --password '…'   # vault-sealed identity
```

## 🧩 Subsystems
`hln-crypt` 🔐 · `hln-identity` 🪪 · `hln-protocol` 📡 · `hln-vault` 🗄️ ·
`hln-core` 🌐 (mesh/relay/sync/guard/shadow) · `hln-terminal` 🖥️

## 🔒 Security, honestly
Noise XX transport · Ed25519 identity · X25519-wrapped room keys ·
XChaCha20-Poly1305 room messages · Argon2id vault · replay window ·
bucket padding. **Not** IP anonymity — see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) ·
Protocol: [docs/PROTOCOL.md](docs/PROTOCOL.md)

## 📱 Linux VPS + Android Termux (ARM64, no root)
```bash
# Termux:
pkg install rust git
git clone <this-repo> && cd hln
cargo build --release -p hln-terminal
./target/release/hln host --port 7331   # or join someone
```

## ✅ Tests
```bash
cargo test --workspace   # crypto, vault, padding, replay, protocol, guard,
                         # + integration: host/join E2E, relay cannot decrypt
```

MIT © 2026 Kian 🖤
