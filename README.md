<div align="center">

<pre>
        🌅  ·  ✦  ·  🌐  ·  ✦  ·  🌅
              ╭─────────────────╮
              │   (•‿•)  🦊💌   │   ← Hori, the horizon fox
              │  ╱|  HLN  |╲    │      carries sealed letters,
              │   ‾‾‾‾‾‾‾‾‾     │      never opens them 🔒
              ╰─────────────────╯
        🌊 ~~~ horizon link network ~~~ 🌊
</pre>

# 🌐 HLN — Horizon Link Network 🖤✨

### *decentralized · self-hosted · end-to-end encrypted*

![Rust](https://img.shields.io/badge/Rust-🦀-black)
![Protocol](https://img.shields.io/badge/protocol-v2-7c3aed)
![Noise](https://img.shields.io/badge/Noise-XX_25519_ChaChaPoly_BLAKE2s-blue)
![E2E](https://img.shields.io/badge/E2E-XChaCha20--Poly1305-purple)
![Double Ratchet](https://img.shields.io/badge/Double_Ratchet-hln--crypt-0ea5e9)
![Termux](https://img.shields.io/badge/Termux-ARM64_no_root-16a34a)
![Tests](https://img.shields.io/badge/tests-18_passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

**No mandatory central server. Every node can host. The host never reads your messages.** 🔒

*Run a relay on a VPS, a Raspberry Pi, or your phone in Termux — then let your
people join it. Room messages are sealed end-to-end; the host only forwards
opaque ciphertext it cannot decrypt.*

[🚀 Quickstart](#-quickstart) · [🧩 Subsystems](#-subsystems) ·
[🏗️ Architecture](#-architecture-at-a-glance) · [🔐 Security, honestly](#-security-honestly) ·
[📱 Termux](#-android-termux-arm64-no-root) · [✅ Tests](#-tests) · [🗺️ Roadmap](#️-roadmap)

</div>

---

## 🌟 What is HLN?

HLN is modular, decentralized communication infrastructure written in Rust.
There is no company server you must trust or wait for: **any node can host a
network** (relay + rooms) and **any node can join one** — a node can do both.

- 🏠 **Host your own horizon** — one binary, one TCP port (default `7331`).
- 💌 **End-to-end encrypted rooms** — XChaCha20-Poly1305 under per-room keys,
  wrapped per-peer with X25519. The relay forwards ciphertext only.
- 🪪 **Real identities** — Ed25519 keys, fingerprint peer-ids, and a signed
  binding between your identity and your Noise static key (protocol v2).
- 🔁 **Rekey epochs** — when someone leaves, a remaining member rekeys the
  room; the departed member's old key cannot read new-epoch messages.
- 📬 **Offline delivery** — store-and-forward queue on the host, persisted to
  disk, flushed to you when you reconnect.
- 👥 **Mesh peer discovery** — `list_peers` / `peer_exchange` gossip keeps a
  known-peer directory in sync through the host.
- 🕶️ **SHADOW traffic shaping** — bucket padding, batching delay, and cover
  frames the relay silently drops.
- 🛡️ **GUARD abuse limits** — connection cap, per-peer rate limit, frame-size
  cap, and peer/IP bans.
- 🖥️ **Cute terminal** — first-boot keyboard menu, ratatui dashboard,
  diagnostics with a live Double Ratchet self-test.

> ⚠️ **Honest status:** HLN is a young, unaudited MVP (workspace version
> `0.1.0`, protocol **v2**). It is great for learning, self-hosting with
> friends, and building on — it is **not** yet a Signal replacement. The
> [threat model](docs/THREAT_MODEL.md) says exactly what is and is not
> protected, including the parts still on the roadmap.

---

## 🚀 Quickstart

### Build 🦀

```bash
git clone <repo-url> && cd hln
cargo build --release -p hln-terminal
# binary: ./target/release/hln
```

No binary releases or crates.io packages yet — build from source.
Requires a stable Rust toolchain; everything else is vendored by Cargo.

### First boot 🎛️

```bash
./target/release/hln        # keyboard menu: ↑/↓ (or j/k) + Enter, q to quit
```

```
🌐 HLN — HORIZON LINK NETWORK
   decentralized · self-hosted · end-to-end encrypted

    ▶ 01 — HOST A NETWORK
      02 — JOIN A NETWORK
      03 — ADVANCED CONFIGURATION
      04 — SYSTEM DIAGNOSTICS
      05 — EXIT
```

### Host a network 🏠

```bash
./target/release/hln host --port 7331 --name horizon-host
# 🌐 HLN HOST 'horizon-host' listening on 0.0.0.0:7331
#    host fingerprint: ab:cd:…  (peers can pin this)
#    peers join with:  hln join <your-ip>:7331
```

Open TCP `7331` in your firewall, share your IP/hostname, done. The host
prints its Ed25519 fingerprint so peers can pin it (see
[Security](#-security-honestly)). You can also drive the host from a config
file — when `--config` is given, the file wins over `--port`/`--name`:

```bash
./target/release/hln host --config hln.json
```

### Join + send 💬

```bash
# Join a room, send one E2E message, then listen (default 3s):
./target/release/hln join 127.0.0.1:7331 --name alice --room general \
    --send "hello over the horizon 🌅"

# Just listen a little longer:
./target/release/hln join <host-ip>:7331 --name bob --room general --listen-secs 30

# One-shot send (joins, shares the room key with known peers, sends, listens 1s):
./target/release/hln send <host-ip>:7331 general "psst, sealed with love 💌" --name alice
```

### Rooms & peers 🏠👥

```bash
./target/release/hln rooms <host-ip>:7331 --name alice   # 🏠 rooms on the host
./target/release/hln peers <host-ip>:7331 --name alice   # 👤 known-peer directory (gossip)
```

`peers` performs a `peer_exchange` gossip round and prints the merged
directory as `name + fingerprint`. Note the directory is *known* peers
(everyone the host has seen or heard about via gossip), not only peers online
right now.

### Config ⚙️

```bash
./target/release/hln config init --path hln.json   # write defaults (JSON)
./target/release/hln config show                   # print effective defaults
./target/release/hln config show --path hln.json   # …or from a file (JSON or .toml)
```

| Field | Default | Meaning |
|---|---|---|
| `host_name` | `"horizon-host"` | Name shown in `welcome` |
| `port` | `7331` | TCP listen port |
| `max_connections` | `256` | GUARD hard connection cap |
| `rate_limit_per_minute` | `600` | GUARD frames/min/peer |
| `shadow_padding` | `true` | SHADOW bucket padding |
| `batch_delay_ms` | `0` | Optional send batching delay |
| `cover_interval_secs` | `0` | SHADOW cover-traffic interval (`0` = off) |
| `data_dir` | `".hln"` | Local data directory |
| `queue_path` | `".hln/offline-queue.json"` | Persistent offline queue (`""` = in-memory) |
| `banned_peer_ids` | `[]` | GUARD fingerprint bans |
| `banned_ips` | `[]` | GUARD IP bans |

Config loading accepts JSON, or a minimal TOML subset (`key = value` lines:
strings, ints, bools, string arrays) when the file ends in `.toml`.
`config init` always writes JSON. Example ban list:

```toml
# hln.toml
host_name = "our-horizon"
port = 7331
banned_peer_ids = ["ab:cd:ef:…"]
banned_ips = ["203.0.113.7"]
```

### Identity vault 🗄️🔐

```bash
# Create a persistent, password-sealed identity (Argon2id + XChaCha20-Poly1305,
# atomic write, mode 0600 on Unix):
./target/release/hln vault init --name alice --password 'correct horse battery staple'
# → 🔐 vault sealed at .hln/identity.vault.json
# → 🪪 fingerprint: ab:cd:…

./target/release/hln vault unlock --name alice --password 'correct horse battery staple'
# → 🔓 unlocked · fingerprint: ab:cd:…

# Or generate a one-off identity (optionally sealed to ./hln-identity.vault.json):
./target/release/hln identity --name alice
./target/release/hln identity --name alice --password '…'
```

> 🔑 Passwords passed as CLI flags can leak into shell history and process
> listings — prefer a throwaway shell / history-off session until an
> interactive prompt lands. CLI `join`/`host` currently generate a fresh
> identity per run; wiring the vault identity into join/host is on the
> [roadmap](#️-roadmap), so fingerprints change across restarts for now.

### Dashboard & diagnostics 📊🩺

```bash
./target/release/hln dashboard     # ratatui panels: security / network (q or Esc quits)
./target/release/hln diagnostics   # crypto + Double Ratchet self-tests, guard/shadow/vault summary
./target/release/hln demo          # scripted two-node E2E proof through a relay
```

`demo` spins up a local relay, connects Alice and Bob, shares a wrapped room
key, delivers `hello over the horizon 🌅`, and reports how many opaque
ciphertext frames the host relayed — plaintext never reaches it. The
dashboard shows the node's security/network posture (defaults); without a TTY
it falls back to text diagnostics.

---

## 🧩 Subsystems

Six small crates, each with one job. Dependencies only point "down" the table.

| Crate | Subsystem | Responsibility |
|---|---|---|
| `hln-crypt` 🔐 | **CRYPT** + SHADOW padding | XChaCha20-Poly1305, HKDF-SHA256, X25519 room-key wrap, **Double Ratchet** (DH + symmetric chains, skipped-message keys), bucket padding, replay window |
| `hln-identity` 🪪 | **IDENTITY** | Ed25519 identity, fingerprint peer-ids (`SHA-256(pubkey)[..16]`, colon-hex), sign/verify, signed hello binding + fingerprint pinning |
| `hln-protocol` 📡 | **PROTOCOL** | Versioned wire frames (**v2**), length-prefixed JSON codec, 64 KiB frame guard, hello/welcome binding payloads |
| `hln-vault` 🗄️ | **VAULT** | Identity seed at rest: Argon2id + XChaCha20-Poly1305, atomic file write (`0600` on Unix) |
| `hln-core` 🌐 | **CORE · MESH · RELAY · SYNC · GUARD · SHADOW** | Identity-bound Noise XX transport, relay host, rooms + rekey epochs, persistent offline queue, connection/rate/ban guard, cover traffic + batching, peer gossip, client |
| `hln-terminal` 🖥️ | **TERMINAL** | CLI (`host`/`join`/`rooms`/`peers`/`send`/`config`/`vault`/`identity`/`dashboard`/`diagnostics`/`demo`) + first-boot keyboard menu |

---

## 🏗️ Architecture at a glance

```mermaid
flowchart LR
    subgraph A["🦊 Peer A (alice)"]
        AID["🪪 Ed25519 identity<br/>+ X25519 wrap key"]
        AKEY["🔑 room key · epoch e"]
    end
    subgraph H["🏠 Host node — relay only"]
        RELAY["📡 RELAY<br/>opaque ciphertext"]
        SYNC["📬 SYNC<br/>persistent offline queue"]
        GUARD["🛡️ GUARD<br/>caps · rate · bans"]
        MESH["👥 MESH<br/>known-peer gossip"]
    end
    subgraph B["🦊 Peer B (bob)"]
        BID["🪪 Ed25519 identity<br/>+ X25519 wrap key"]
        BKEY["🔑 room key · epoch e"]
    end

    A -- "Noise XX (identity-bound static)<br/>signed hello → welcome" --> H
    H -- "Noise XX (identity-bound static)<br/>signed hello → welcome" --> B
    A -. "key_share: room key wrapped<br/>X25519 → HKDF → XChaCha" .-> RELAY
    RELAY -. "forwarded opaque,<br/>queued if bob is offline" .-> B
    A == "send: XChaCha(room_key, padded plaintext)<br/>epoch e · seq n" ==> RELAY
    RELAY == "deliver: same ciphertext,<br/>host cannot decrypt 🔒" ==> B
    A -. "cover frames 🕶️" .-> GUARD
    GUARD -. "counted, dropped" .-> RELAY
```

The host is a **relay, not a reader**: it authenticates who connected, routes
frames, queues mail for offline peers, and enforces guard limits — but room
keys and plaintext never exist on it. Full details:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) ·
[docs/PROTOCOL.md](docs/PROTOCOL.md) ·
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## 🔐 Security, honestly

What HLN v2 actually does today:

- **Transport** — `Noise_XX_25519_ChaChaPoly_BLAKE2s` (via `snow`) over TCP,
  with monotonic per-direction nonces. Session keys are forward-secret.
- **Identity-bound Noise** — each side's Noise static secret is derived from
  its Ed25519 identity seed via HKDF, and the `hello`/`welcome` frames carry
  Ed25519 signatures binding *name + wrap key + Noise static key* together.
  The host rejects a hello whose signature fails **or** whose signed static
  doesn't match the actual handshake static; the client checks the host the
  same way.
- **Fingerprint pinning** — peer-ids are human-comparable fingerprints.
  Library clients can pin the host fingerprint (`Client::connect_pinned`);
  a wrong pin fails the connection. The CLI currently connects
  trust-on-first-use (no pin), and host identities are regenerated per run —
  compare fingerprints out of band and see the roadmap.
- **Room encryption** — the room creator generates a random 32-byte key per
  **epoch** and wraps it per member: X25519 DH → HKDF-SHA256 →
  XChaCha20-Poly1305. Messages are bucket-padded (SHADOW), then
  XChaCha20-Poly1305 with the room name as AAD and a random 24-byte nonce.
  `epoch` travels in `key_share`/`send`/`deliver` so old and new keys coexist
  during a rekey.
- **Rekey on leave** — `leave_room` removes membership host-side and erases
  local keys; a remaining member calls `rekey_room` to mint epoch *e+1* and
  share it only with remaining members. Departed members keep only the old
  epoch and cannot read new messages. (Library-level today; automatic
  CLI rekey is roadmap.)
- **Double Ratchet** — `hln-crypt` ships a Signal-style Double Ratchet
  (X25519 DH ratchet + symmetric sending/receiving chains, skipped-message
  keys for out-of-order delivery, replay rejection, old chain/message keys
  zeroized), covered by tests and the `diagnostics` self-test. **Honest
  note:** room traffic currently uses the per-epoch shared room key, not
  per-peer Double Ratchet sessions — wiring the ratchet into the message
  path is the top roadmap item, so room messages don't yet get per-message
  forward secrecy.
- **Replay protection** — per-sender sequence tracking on delivered room
  messages, plus Noise nonce monotonicity on the transport.
- **GUARD bans & limits** — banned IPs are dropped before the handshake,
  banned peer fingerprints after the signed hello; connection cap (default
  256), 600 frames/min/peer, 64 KiB protocol frame cap.
- **Cover traffic** — SHADOW `cover` frames carry bucket-padded dummy
  payloads; the relay counts and drops them, never delivering or queueing
  them. Padding buckets: 256…8192 bytes.
- **Vault at rest** — Argon2id password KDF + XChaCha20-Poly1305, random
  salt, atomic rename, `0600` on Unix. Wrong password fails cleanly.
- **Persistent offline queue** — queued `deliver`/`key_share` frames survive
  host restarts (JSON at `queue_path`). They are ciphertext, but queue
  metadata (who has mail waiting) is visible to whoever can read the file.

What HLN does **not** do (yet): IP anonymity (host/peers see IP addresses —
run Tor/VPN underneath if you need that), metadata hiding (the host sees who
connects, room names, timing), room passwords/invites (anyone who can reach
the host can join a room — they still need a member to share the key to read
anything), or multi-hop mesh routing (gossip syncs the peer directory through
the host; it is not onion routing). No independent security audit has been
done. Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before trusting it
with anything serious. 🖤

---

## 📱 Android Termux (ARM64, no root)

HLN is plain Rust + std TCP, so it builds and runs on a phone:

```bash
# In Termux:
pkg install rust git
git clone <repo-url> && cd hln
cargo build --release -p hln-terminal
./target/release/hln host --port 7331     # host from your phone 🏠
# …or join someone else's horizon:
./target/release/hln join <host-ip>:7331 --name alice --room general --send "hi 🌅"
```

Same story on a Linux VPS or Raspberry Pi: build, open the port, host.
Phone-hosting caveats: Android may kill background Termux processes, and
home/mobile NAT usually means friends can't reach your phone directly —
hosting from a VPS (or joining one) is the reliable path. Termux wake-lock
helps for short sessions.

---

## ✅ Tests

```bash
cargo test --workspace
```

**18 tests, all passing** at the time of writing:

- 🔐 `hln-crypt` (7) — AEAD roundtrip/tamper, X25519 wrap, padding buckets,
  replay + ratchet step, Double Ratchet bidirectional/DH steps,
  out-of-order + replay rejection, per-message key separation.
- 🪪 `hln-identity` (2) — sign/verify/fingerprint, hello binding + pinning.
- 📡 `hln-protocol` (1) — v2 frame roundtrip + oversized-frame guard.
- 🗄️ `hln-vault` (2) — seal/open, wrong password, persistent file roundtrip.
- 🌐 `hln-core` (6) — guard rate limit, plus integration: host/join E2E with
  relay-cannot-decrypt proof, rekey-on-leave (departed member locked out of
  the new epoch), gossip + cover + pinned host, banned peer rejection,
  config/queue/batcher/cover units.

---

## 🗺️ Roadmap

Near-term, in rough priority order:

- [ ] 🔁 Wire **Double Ratchet** sessions into the per-peer message path
      (per-message forward secrecy + post-compromise recovery for rooms/DMs).
- [ ] 🪪 Persistent identities everywhere: vault-backed client identity and
      stable host identity, so fingerprint pinning survives restarts;
      interactive password prompt instead of CLI flags.
- [ ] 🔏 Authenticated `key_share` (sender-signed room/epoch/recipient) and
      signed gossip entries with expiry.
- [ ] 🚪 Automatic rekey on leave in the CLI + room invites/passwords and
      membership authorization.
- [ ] 🕶️ Scheduled cover traffic + batching wired into the CLI client.
- [ ] 📬 Offline-queue caps, expiry, and encryption at rest.
- [ ] 🌍 Multi-host federation / multi-hop relaying, NAT traversal.
- [ ] 📱 Friendlier clients (TUI chat, mobile), fuzzing, and an external
      security audit before any "production-ready" claims.

---

## 📚 Docs

- 🏗️ [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — crates, roles, data flow, state.
- 📡 [docs/PROTOCOL.md](docs/PROTOCOL.md) — protocol **v2** wire format, every frame.
- 🛡️ [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — protected / not protected, honestly.

<div align="center">

*Made with 🖤 by Kian — may your horizons stay linked and your letters stay sealed.* 🌅🦊💌

**MIT © 2026 Kian**

</div>
