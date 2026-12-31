# 📜 Changelog

All notable changes to **HLN — Horizon Link Network** are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and HLN uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] — 2026-12-31 🌅

The first stable horizon: a complete, self-hostable, end-to-end encrypted
communication stack in Rust — six crates, no mandatory central server, and
a phone in Termux is a first-class node. 🦊💌

### Added

- **Decentralized host/join model** — any node can host a network (relay +
  rooms) and any node can join one; a node can do both. The host forwards
  opaque ciphertext only and never holds room keys or plaintext.
- **Join strings** — hosts print a shareable
  `hln://join?addr=<ip:port>&pin=<host-fingerprint>` string (plus the
  chosen transport), so joiners dial the right address *and* pin the
  host's identity fingerprint instead of trusting first contact.
- **Noise XX transport** — `Noise_XX_25519_ChaChaPoly_BLAKE2s` handshake
  with identity-bound static keys: each peer's Ed25519 identity signs a
  binding to its Noise static, verified on both sides before any frame is
  accepted.
- **End-to-end encrypted rooms** — XChaCha20-Poly1305 AEAD under per-room
  keys, wrapped per-peer with X25519 + HKDF-SHA256; room name as AAD,
  replay window per sender.
- **Double Ratchet** — per-peer ratcheting sessions (DH + symmetric
  chains, skipped-message keys) in `hln-crypt`, with a live self-test in
  `hln diagnostics`.
- **Rekey epochs** — when a member leaves, a remaining member mints the
  next epoch key and shares it only with remaining members; the departed
  member's old key cannot read new-epoch messages.
- **VerseCipher poem encryption** — messages sealed so the outside reads
  as verses of a poem, with real AEAD underneath: the poem encodes
  ciphertext, and tampering with a verse fails decryption loudly.
  (`hln verse`)
- **Media-to-text** — turn photos/files into shareable text blocks and
  back, so media can travel through any text-only channel, including an
  HLN room. (`hln media`)
- **DPI-resistant transports** — the same sealed Noise XX frame inside
  `tls`, `ws`, `http`, or `raw` framing, chosen per host/network.
  *Honest limits:* framing resists casual deep packet inspection; it is
  not DPI-proof and no transport is guaranteed to bypass a censor.
- **Identities + vault** — Ed25519 identities with fingerprint peer-ids
  and pinning (`hln-identity`); identity seed sealed at rest with
  Argon2id + XChaCha20-Poly1305, atomic vault file, `0600` on Unix
  (`hln-vault`).
- **Offline delivery (SYNC)** — persistent store-and-forward queue on the
  host; sealed frames for offline peers flush on reconnect and survive
  host restarts.
- **Mesh peer discovery** — `list_peers` / `peer_exchange` gossip keeps a
  known-peer directory in sync through the host. (`hln peers`)
- **SHADOW traffic shaping** — bucket padding, batching delay, and cover
  frames the relay silently drops, blurring message sizes and timing.
- **GUARD abuse limits** — connection cap, per-peer rate limit,
  frame-size cap, and peer/IP bans on the host.
- **Terminal experience** — first-boot keyboard menu, `host` / `join` /
  `send` / `rooms` / `peers` / `config` / `vault` / `identity` /
  `dashboard` / `diagnostics` / `demo` commands, ratatui dashboard
  (`hln-terminal`).
- **Termux ARM64 support** — no root required; `install.sh` detects
  Termux vs. Linux, installs Rust (`pkg` / `apt-get`) if missing, and
  builds the `hln` binary. Step-by-step two-phone guide in
  [`docs/TERMUX.md`](docs/TERMUX.md).
- **Project artwork** — Hori the horizon fox: `assets/banner.svg`,
  `assets/mascot.svg`, `assets/architecture.svg`, `assets/transports.svg`
  (monochrome black + amber/rose, self-contained SVG).

### Architecture

Six Rust crates in one Cargo workspace, dependencies pointing downward:
`hln-terminal` → `hln-core` → {`hln-crypt`, `hln-identity`,
`hln-protocol`}, and `hln-vault` → `hln-crypt`. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md),
[`docs/PROTOCOL.md`](docs/PROTOCOL.md), and
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

### Security notes

- The host is a relay, not a reader: room keys and plaintext never exist
  on it, including in the offline queue.
- Transport camouflage (`tls`/`ws`/`http`) is a *metadata/framing* layer,
  not a secrecy layer — content stays E2E-encrypted even on `raw`.
- HLN is young and **unaudited**. It is not yet a Signal replacement; the
  threat model states exactly what is and is not protected.

### Known limitations

- No NAT traversal: a host behind CGNAT without port forwarding is not
  directly dialable — use a public address, forwarding, or a VPS host.
- DPI resistance is best-effort framing, never a bypass guarantee.
- Metadata (who talks to which host, when, roughly how much) is blurred
  by padding/cover traffic, not erased.

---

## [0.1.0] — 2026-12-30 🌱

The first horizon: a working MVP proving the core idea — *the host relays
sealed letters it cannot open.*

### Added

- Cargo workspace with the six-crate layout (`hln-crypt`, `hln-identity`,
  `hln-protocol`, `hln-vault`, `hln-core`, `hln-terminal`), protocol v2.
- Noise XX transport with identity-bound statics and signed
  hello/welcome bindings; optional host fingerprint pinning in the
  library (`Client::connect_pinned`).
- E2E rooms: XChaCha20-Poly1305 room keys wrapped per-peer via X25519,
  rekey epochs on leave, replay protection.
- Double Ratchet implementation in `hln-crypt` (diagnostics self-test).
- Relay host with persistent offline queue, mesh peer gossip, SHADOW
  padding/cover/batching primitives, and GUARD limits (connection cap,
  rate limit, frame cap, bans).
- Ed25519 identities, fingerprint peer-ids, Argon2id-sealed vault.
- CLI with first-boot keyboard menu, ratatui dashboard, diagnostics, and
  a scripted two-node E2E demo; Termux/ARM64 supported from the start.
- Architecture, protocol, and threat-model documentation; 18 tests
  (unit + localhost relay integration, including relay-cannot-decrypt
  proof).
