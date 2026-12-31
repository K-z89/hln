# 🏗️ HLN Architecture

HLN (Horizon Link Network) is modular, decentralized communication
infrastructure. There is no mandatory central server: any node can **host** a
network (relay + rooms) and any node can **join** one — a node can do both,
and different communities can run completely independent horizons.

The one-sentence design: **the host is a relay, not a reader.** It
authenticates connections, routes frames, queues mail for offline peers, and
enforces abuse limits, but room keys and message plaintext never exist on it.

- Wire format: [PROTOCOL.md](PROTOCOL.md) (protocol **v2**)
- Security claims and limits: [THREAT_MODEL.md](THREAT_MODEL.md)

---

## 🧩 Crates / subsystem boundaries

Six crates in one Cargo workspace (version `0.1.0`, edition 2021). Dependencies
point downward only: `hln-terminal → hln-core → {hln-crypt, hln-identity,
hln-protocol}`, and `hln-vault → hln-crypt`.

| Crate | Subsystem | Responsibility | Key dependencies |
|---|---|---|---|
| `hln-crypt` 🔐 | **CRYPT**, SHADOW padding | XChaCha20-Poly1305 AEAD, HKDF-SHA256, X25519 room-key wrap, Double Ratchet, symmetric ratchet step, bucket padding, replay window, hex helpers | `chacha20poly1305`, `hkdf`, `sha2`, `x25519-dalek`, `rand`, `zeroize` |
| `hln-identity` 🪪 | **IDENTITY** | Ed25519 identity, fingerprint peer-ids, sign/verify, signed hello binding + optional fingerprint pin verification | `ed25519-dalek`, `sha2`, `serde` |
| `hln-protocol` 📡 | **PROTOCOL** | Versioned wire frames (`PROTOCOL_VERSION = 2`), length-prefixed JSON codec, 64 KiB frame guard, canonical hello/welcome binding payloads | `serde`, `serde_json` |
| `hln-vault` 🗄️ | **VAULT** | Identity seed encrypted at rest (Argon2id + XChaCha20-Poly1305), atomic persistent vault file (`0600` on Unix) | `argon2`, `hln-crypt` |
| `hln-core` 🌐 | **CORE · MESH · RELAY · SYNC · GUARD · SHADOW** | Node runtime: identity-bound Noise XX transport, relay server, rooms + rekey epochs, persistent offline queue, connection/rate/ban guard, cover traffic + batching primitives, peer gossip, client | `snow`, `hln-crypt`, `hln-identity`, `hln-protocol` |
| `hln-terminal` 🖥️ | **TERMINAL** | `hln` binary: CLI (`host`/`join`/`rooms`/`peers`/`send`/`config`/`vault`/`identity`/`dashboard`/`diagnostics`/`demo`), first-boot keyboard menu, ratatui dashboard | `clap`, `crossterm`, `ratatui`, all crates above |

### Subsystem map (inside `hln-core` + friends)

| Subsystem | Where | What it does |
|---|---|---|
| **CORE** | `hln-core` (`Client`, `RelayServer`, `NoiseStream`, `NodeConfig`) | Connection lifecycle, room membership, config (JSON / minimal TOML) |
| **RELAY** | `hln-core` (`RelayServer::handle`) | Forwards opaque `key_share`/`deliver` frames; never holds room keys |
| **MESH** | `hln-core` + `peer_exchange`/`list_peers` frames | Known-peer directory, merged via gossip through the host |
| **SYNC** | `hln-core` (`OfflineQueue`) | Persistent store-and-forward for offline peers (JSON file, atomic rename) |
| **GUARD** | `hln-core` (`RateLimiter`, bans, caps) + `hln-protocol` size cap | Max connections, frames/min/peer, frame size, peer/IP bans |
| **SHADOW** | `hln-crypt` padding + `hln-core` (`CoverTraffic`, `Batcher`) | Bucket padding, batching delay, cover frames dropped by relay |
| **CRYPT** | `hln-crypt` | AEAD, HKDF, X25519 wrap, Double Ratchet, replay window |
| **IDENTITY** | `hln-identity` | Ed25519 keys, fingerprints, hello-binding signatures, pinning |
| **VAULT** | `hln-vault` | Argon2id-sealed identity seed on disk |
| **TERMINAL** | `hln-terminal` | CLI, menu, dashboard, diagnostics |

---

## 🌊 System diagram

```mermaid
flowchart TB
    subgraph PeerA["🦊 Peer A"]
        direction TB
        A_TERM["🖥️ TERMINAL<br/>hln join / send"]
        A_CORE["🌐 CORE client<br/>rooms · epochs · replay window"]
        A_CRYPTO["🔐 CRYPT + 🪪 IDENTITY<br/>room keys · wrap key · Ed25519"]
        A_TERM --> A_CORE --> A_CRYPTO
    end

    subgraph Host["🏠 Host node (anyone can run one)"]
        direction TB
        H_RELAY["📡 RELAY<br/>opaque frame routing"]
        H_SYNC["📬 SYNC<br/>persistent offline queue"]
        H_GUARD["🛡️ GUARD<br/>conn cap · rate limit · bans"]
        H_MESH["👥 MESH<br/>known-peer directory"]
        H_RELAY --- H_SYNC
        H_RELAY --- H_GUARD
        H_RELAY --- H_MESH
    end

    subgraph PeerB["🦊 Peer B"]
        direction TB
        B_TERM["🖥️ TERMINAL<br/>hln join / send"]
        B_CORE["🌐 CORE client<br/>rooms · epochs · replay window"]
        B_CRYPTO["🔐 CRYPT + 🪪 IDENTITY<br/>room keys · wrap key · Ed25519"]
        B_TERM --> B_CORE --> B_CRYPTO
    end

    PeerA -- "TCP + Noise XX<br/>identity-bound statics<br/>signed hello / welcome" --> Host
    Host -- "TCP + Noise XX<br/>identity-bound statics<br/>signed hello / welcome" --> PeerB
    PeerA -. "key_share (wrapped room key)<br/>send (E2E ciphertext, epoch e)" .-> H_RELAY
    H_RELAY -. "deliver (same ciphertext)<br/>or SYNC queue if offline" .-> PeerB
```

---

## 🎭 Roles

### 🏠 HOST (`RelayServer`)

- TCP listener (default `0.0.0.0:7331`), one thread per connection, hard
  connection cap (default 256).
- Noise XX responder with an **identity-bound static key** (derived from the
  host's Ed25519 seed via HKDF). Verifies each peer's signed `hello` binding
  and that the signed Noise static equals the actual handshake remote static
  before accepting the peer; rejects protocol-version mismatches with an
  explicit `error` frame.
- Room registry: room name → set of member peer-ids (everyone who has joined
  and not left), plus per-connection "currently in room" tracking used to
  decide live delivery vs. offline queueing.
- Opaque relay: `send` becomes `deliver` for other room members, byte-for-byte
  ciphertext unchanged; `key_share` is routed to its `to_peer`. Anything
  addressed to an offline peer goes to the SYNC queue instead.
- MESH directory: every authenticated peer (and every gossiped `PeerInfo`) is
  merged into a known-peer map served via `welcome`/`peer_list`.
- GUARD enforcement: banned IPs dropped pre-handshake, banned fingerprints
  rejected after the signed hello, per-peer rate limit (default 600
  frames/min), cover frames counted and dropped.
- **Never** generates, receives, or stores room keys or plaintext. It does
  retain relayed ciphertext hex in memory for diagnostics/tests.

Host state is in-memory except the offline queue, which persists to
`queue_path` (default `.hln/offline-queue.json`) and survives restarts.
The host identity is currently generated fresh on each start, so its
fingerprint changes across restarts (persistent host identity is roadmap).

### 🦊 JOIN (`Client`)

- Noise XX initiator with identity-bound static; sends the signed `hello`
  (name + identity public key + per-connection X25519 wrap public key +
  Noise static, all bound by an Ed25519 signature).
- Verifies the host's signed `welcome` binding and static-key match; library
  callers may additionally **pin** the expected host fingerprint
  (`Client::connect_pinned`). The CLI connects trust-on-first-use.
- Room keys: `create_room` mints a random 32-byte epoch-0 key locally;
  `share_room_key` wraps the current-epoch key to a member's X25519 wrap key;
  incoming `key_share` frames are unwrapped and stored per `(room, epoch)`.
- Sending: SHADOW-pad (optional, on by default) → XChaCha20-Poly1305 under
  the current epoch key with the room name as AAD → `send{room, seq, epoch}`.
- Receiving: replay check per `(sender, seq)`, decrypt with the key for the
  frame's epoch, unpad. Non-message frames update local peer/room views.
- Leaving/rekeying: `leave_room` notifies the host and erases local room
  keys; `rekey_room` (called by a remaining member) mints epoch *e+1* and
  shares it only with the remaining members passed in.
- Discovery/shaping helpers: `list_peers`, `gossip_peers`
  (`peer_exchange`), `send_cover`.

### 🖥️ TERMINAL (`hln` binary)

Thin shell over `hln-core`: argument parsing (clap), first-boot keyboard menu
(crossterm raw mode with line-input fallback), ratatui dashboard (security /
network panels; text-diagnostics fallback without a TTY), and diagnostics
(crypto + Double Ratchet self-tests, guard/shadow/vault summary). The CLI
generates a fresh identity per `join`/`host` run today; `vault init/unlock`
manage the persistent sealed identity that future join/host will use.

---

## 🔄 Data flows

### 1. Connect (identity-bound handshake)

```mermaid
sequenceDiagram
    participant C as 🦊 Client
    participant H as 🏠 Host
    C->>H: TCP connect
    C->>H: Noise XX handshake (static = HKDF(identity seed))
    H->>C: Noise XX handshake (static = HKDF(host seed))
    C->>H: hello{version:2, name, identity_pub, wrap_pub, noise_static, signature}
    Note over H: verify Ed25519 signature over<br/>hln-hello-v2|name|wrap_pub|noise_static<br/>+ signed static == handshake static<br/>+ version == 2 + not banned
    H->>C: welcome{peer_id, rooms, peers, host identity/static, host signature}
    Note over C: verify signature over<br/>hln-welcome-v2|peer_id|host_static<br/>+ static match + optional pin
    H->>C: queued deliver/key_share frames (SYNC flush)
```

### 2. Room creation + key share

1. Creator calls `create_room("general")` → local random epoch-0 room key,
   host registers membership, other peers get `peer_joined`.
2. Members `join_room("general")` (host-side membership only — no key yet).
3. Creator (or any key holder) `share_room_key` per member: X25519 DH with
   the member's wrap public key → HKDF-SHA256 → XChaCha20-Poly1305(room key),
   sent as `key_share{room, to_peer, from_peer, wrap_public_hex, wrapped_hex,
   epoch}`. The relay routes it opaquely, or queues it if the member is
   offline.
4. Member unwraps with its wrap secret and stores the key under
   `(room, epoch)`.

### 3. Message delivery

```text
alice ──send{room, seq, epoch, ciphertext}──▶ host relay
host  ──deliver{room, from_peer, from_name, seq, epoch, ciphertext}──▶ each other member
        └─ member offline / not currently in room ─▶ SYNC queue ─▶ flushed on reconnect
bob: replay-check (alice, seq) → XChaCha-decrypt(epoch key, aad=room) → unpad → 💬
```

`from_peer`/`from_name` on `deliver` are filled in by the host from the
authenticated hello, not by the sender. The ciphertext is forwarded
unchanged; the host has no key that can open it.

### 4. Leave + rekey (epoch rotation)

1. Departing member sends `leave_room`; host removes membership and
   broadcasts `peer_left`; the leaver erases its local room keys.
2. A remaining member calls `rekey_room(room, remaining_members)`: new random
   key at epoch *e+1*, `key_share`d only to the remaining members.
3. New messages carry `epoch: e+1`. Remaining members keep older epoch keys
   in memory so in-flight/queued old messages still decrypt; the departed
   member's old key is useless for new-epoch traffic.

Rekey is explicit (library-level) today — the host cannot rekey, by design,
because it never holds room keys.

### 5. Discovery, cover, guard

- `list_peers` → host replies `peer_list` with the full known-peer directory.
- `peer_exchange{peers}` → host merges unknown entries into its directory and
  replies with the full merged `peer_list` (gossip through the host; entries
  are not yet signed — see threat model).
- `cover{room, ciphertext}` → host increments a counter and drops the frame.
  Dummy payloads are bucket-padded random bytes, size-indistinguishable from
  real padded mail at the payload layer.
- Every post-hello frame passes the per-peer rate limiter; over-limit frames
  get an `error` reply and are not processed. Connection attempts beyond
  `max_connections` are dropped immediately.

---

## 🗄️ State & persistence

| State | Where | Survives restart? |
|---|---|---|
| Host identity | Memory (generated per start) | ❌ (roadmap: vault-backed) |
| Rooms / memberships | Host memory | ❌ |
| Known-peer directory | Host memory | ❌ |
| Offline queue (`deliver`/`key_share` per peer-id) | JSON file at `queue_path`, atomic tmp+rename on every push/drain | ✅ (unless `queue_path = ""`) |
| Client identity (CLI join) | Memory (generated per run) | ❌ (roadmap: vault-backed) |
| Vault-sealed identity seed | `.hln/identity.vault.json` (Argon2id + XChaCha, `0600` Unix) | ✅ |
| Room keys per `(room, epoch)` | Client memory only | ❌ |
| Replay window, sequence counter | Client memory (per connection) | ❌ |
| Node config | `hln.json` / `hln.toml` (operator-managed) | ✅ |

---

## ⚙️ Configuration

`NodeConfig` (JSON, or minimal TOML subset by `.toml` extension; `config init`
writes JSON): `host_name`, `port`, `max_connections` (256),
`rate_limit_per_minute` (600), `shadow_padding` (true), `batch_delay_ms` (0),
`cover_interval_secs` (0 = off), `data_dir` (`.hln`), `queue_path`
(`.hln/offline-queue.json`), `banned_peer_ids`, `banned_ips`.

Honest wiring notes: host-side guard/queue/ban fields take effect immediately.
`shadow_padding`/`batch_delay_ms` are client behaviors (library-settable;
CLI uses padding on, no batch delay), and `cover_interval_secs` describes the
`CoverTraffic` primitive — automatic cover scheduling in the CLI client is
not wired yet. `data_dir` is reserved; the queue path is the live setting.

---

## 🧪 Testing shape

`cargo test --workspace` — 18 tests: unit tests per crate (AEAD, wrap,
padding, Double Ratchet, identity binding/pinning, protocol guard, vault,
rate limiter) plus `hln-core` integration tests that run a real relay on
localhost (E2E delivery with relay-cannot-decrypt proof, rekey-on-leave,
gossip + cover + pinned host, banned peer, config/queue/batcher/cover).

## 🗺️ Architectural roadmap

Per-peer Double Ratchet sessions in the message path; persistent vault-backed
identities for host and client; signed `key_share` and gossip entries;
automatic rekey + room invites/authorization; scheduled cover traffic;
queue caps/expiry/encryption; multi-host federation and NAT traversal.
See the README roadmap for the user-facing list.

## v1.0.0 additions

- `hln-crypt::verse` — VerseCipher (Argon2id+HKDF poem key, XChaCha AEAD,
  verse/emoji/base64url text encodings).
- `hln-crypt::media` — media-to-text codec (chunked, sha256-verified).
- `hln-protocol::transport` — raw/tls/ws/http SHADOW framing + jitter.
- File transfer through rooms (chunked E2E frames, relay-opaque).
- `hln quickstart`, join links, install.sh, Termux guide, SVG assets.
