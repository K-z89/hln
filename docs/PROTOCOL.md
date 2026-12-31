# 📡 HLN Protocol v2

Versioned wire protocol for the Horizon Link Network. This document describes
exactly what the current code speaks: `PROTOCOL_VERSION = 2` in
`crates/hln-protocol/src/lib.rs`, transport in `crates/hln-core`, cryptography
in `crates/hln-crypt` / `crates/hln-identity`.

Breaking changes bump `PROTOCOL_VERSION`; the host rejects a mismatched
`hello.version` with an explicit `error` frame. There is no v1 compatibility
mode — v2 peers only talk to v2 hosts.

---

## 🚇 Transport

- **TCP**, one connection per peer↔host pair. Default host port `7331`.
- **Noise XX**: `Noise_XX_25519_ChaChaPoly_BLAKE2s` (via the `snow` crate),
  stateless transport mode with explicit monotonic nonces per direction
  (starting at 0, incremented per message).
- **Identity-bound statics (v2)**: neither side uses a throwaway Noise static
  key. The static secret is derived from the Ed25519 identity seed:

  ```text
  noise_static_secret = HKDF-SHA256(ikm = identity_seed,
                                    salt = "hln-noise-static-salt",
                                    info = "hln noise static v2")
  noise_static_public = X25519(noise_static_secret)
  ```

  The signed `hello`/`welcome` bindings (below) tie this static key to the
  Ed25519 identity, and both sides check the signed static against the actual
  handshake remote static. A relay or impostor cannot silently substitute a
  different Noise endpoint for a known identity.
- **Framing**: Noise handshake messages and transport messages are each
  length-prefixed with a `u32` big-endian length. Raw Noise frames over
  128 KiB are rejected. Inside the Noise channel, each message is one JSON
  frame (serde, internally tagged by `"type"`, `snake_case` variant names).
  The protocol codec caps plaintext frames at **64 KiB**
  (`MAX_FRAME_BYTES`, GUARD).
- **Encoding conventions**: binary values are lowercase hex strings
  (`*_hex` fields). `epoch` fields default to `0` when absent (serde
  default), as do the v2 binding fields in `hello`/`welcome` and
  `PeerInfo.identity_public_hex` — but a v2 host rejects a `hello` whose
  binding signature does not verify, so omitting them is not a valid v2
  login.

---

## 🪪 Identities & fingerprints

- Identity = Ed25519 keypair. `peer_id` (fingerprint) =
  first 16 bytes of `SHA-256(identity_public_key)`, colon-separated hex
  (47 chars, e.g. `ab:cd:…`). Compare fingerprints out of band; library
  clients can pin the host fingerprint (`connect_pinned`).
- Each connection also has a fresh **X25519 wrap keypair** used only for
  receiving wrapped room keys; its public half is announced in `hello` and
  bound to the identity by the hello signature.
- `PeerInfo` (used in `welcome`, `peer_list`, `peer_exchange`, `peer_joined`):

  ```json
  { "peer_id": "ab:cd:…", "name": "alice",
    "wrap_public_hex": "…", "identity_public_hex": "…" }
  ```

---

## 🤝 Handshake: signed hello → welcome

### `hello` (client → host, first frame after Noise handshake)

```json
{ "type": "hello", "version": 2, "name": "alice",
  "identity_public_hex": "…", "wrap_public_hex": "…",
  "noise_static_hex": "…", "signature_hex": "…" }
```

`signature_hex` is the Ed25519 signature, under the identity key, over the
canonical binding payload:

```text
hln-hello-v2|{name}|{wrap_public_hex}|{noise_static_hex}
```

The host accepts the peer only if **all** of these hold, in order:

1. The signature verifies against `identity_public_hex` for that payload.
2. `noise_static_hex` equals the Noise handshake's remote static key.
3. `version == 2` (otherwise `error{"protocol vN unsupported, host speaks v2"}`).
4. The peer fingerprint and source IP are not on the GUARD ban lists
   (banned IPs are dropped even earlier, before the handshake; a banned
   fingerprint gets `error{"banned (GUARD)"}`).

On any binding failure the host simply closes the connection.

### `welcome` (host → client)

```json
{ "type": "welcome", "peer_id": "ab:cd:…", "host_name": "horizon-host",
  "rooms": ["general"], "peers": [ /* PeerInfo… */ ],
  "host_identity_public_hex": "…", "host_noise_static_hex": "…",
  "host_signature_hex": "…" }
```

`host_signature_hex` is the host identity's Ed25519 signature over:

```text
hln-welcome-v2|{peer_id}|{host_noise_static_hex}
```

The client verifies the signature, checks `host_noise_static_hex` against
the handshake remote static, and — if a host fingerprint pin was supplied —
checks `fingerprint(host_identity_public_hex)` against the pin. Any failure
aborts the connection. Immediately after `welcome`, the host flushes any
queued offline frames for this `peer_id` (SYNC, below).

`rooms` is every room name the host knows; `peers` is the host's full
known-peer directory (MESH), including peers not currently online.

---

## 📨 Frame catalogue

All frames are JSON objects with a `"type"` tag. Direction: C→H client to
host, H→C host to client.

| Frame | Dir | Fields | Meaning |
|---|---|---|---|
| `hello` | C→H | `version, name, identity_public_hex, wrap_public_hex, noise_static_hex, signature_hex` | Signed identity binding; must be the first frame |
| `welcome` | H→C | `peer_id, host_name, rooms, peers, host_identity_public_hex, host_noise_static_hex, host_signature_hex` | Signed host binding + initial directory |
| `create_room` | C→H | `room` | Register membership; client mints epoch-0 room key locally first. Host replies `ack`, broadcasts `peer_joined` |
| `join_room` | C→H | `room` | Register membership (key arrives separately via `key_share`). Host replies `ack`, broadcasts `peer_joined` |
| `leave_room` | C→H | `room` | Remove membership; host broadcasts `peer_left`, replies `ack`. Client erases local room keys |
| `list_rooms` | C→H | — | Ask for room names |
| `room_list` | H→C | `rooms` | Answer to `list_rooms` |
| `list_peers` | C→H | — | Ask for the known-peer directory |
| `peer_list` | H→C | `peers` | Answer to `list_peers` / `peer_exchange` (full directory) |
| `peer_exchange` | C→H | `peers` | MESH gossip: client sends its known peers; host merges unknown entries, answers `peer_list` |
| `key_share` | C→H→C | `room, to_peer, from_peer, wrap_public_hex, wrapped_hex, epoch` | Room key for `epoch`, wrapped to `to_peer`. Routed opaquely; queued if recipient offline |
| `send` | C→H | `room, seq, ciphertext_hex, epoch` | E2E room message under the `epoch` key |
| `deliver` | H→C | `room, from_peer, from_name, seq, ciphertext_hex, epoch` | Relayed `send`; `from_*` filled by host from the authenticated hello. Queued if member offline |
| `cover` | C→H | `room, ciphertext_hex` | SHADOW dummy traffic; host counts and drops it, never delivers/queues |
| `peer_joined` | H→C | `peer, room` | A peer created/joined a room (broadcast to all other connected peers) |
| `peer_left` | H→C | `peer_id, room` | A peer left a room (broadcast to all other connected peers) |
| `ack` | H→C | `detail` | e.g. `"joined general"`, `"left general"` |
| `error` | H→C | `detail` | Version mismatch, ban, rate limit, … |

Unknown/unexpected frames from a client are ignored by the host; clients
ignore frame types they don't act on.

---

## 🔑 Room keys, epochs & rekeying

- The room creator generates a random 32-byte room key at **epoch 0**.
  `epoch` (u64) is carried in `key_share`, `send`, and `deliver`, so multiple
  key generations can be in flight at once.
- **Wrapping** a key for one member (`key_share`):

  ```text
  shared  = X25519(sender_wrap_secret, member_wrap_public)
  wrapkey = HKDF-SHA256(ikm = shared, salt = "hln-wrap-salt-v1",
                        info = "hln room-key wrap v1")
  wrapped = nonce(24) ‖ XChaCha20-Poly1305(wrapkey, room_key,
                                           aad = "hln-keyshare-v1")
  ```

  `wrap_public_hex` in the frame is the sender's wrap public key, so the
  recipient can recompute `shared` with its wrap secret. The relay cannot
  unwrap: it has neither wrap secret. (Sender authentication of `key_share`
  beyond the Noise connection is not yet in the protocol — see
  [THREAT_MODEL.md](THREAT_MODEL.md).)
- **Rekey**: after a member leaves (`leave_room` + `peer_left`), a remaining
  member mints a fresh random key at `epoch + 1` and `key_share`s it only to
  remaining members. Senders always use their highest known epoch for the
  room; receivers keep per-epoch keys so queued old-epoch messages still
  decrypt. A departed member holding only old epochs cannot decrypt
  new-epoch `deliver` frames.
- Key distribution is member-driven: joining a room host-side grants no key.
  Until a key holder shares with you, you receive ciphertext you cannot read.

## 💌 Room messages

```text
payload    = SHADOW-pad(plaintext)            # optional, on by default
ciphertext = nonce(24) ‖ XChaCha20-Poly1305(room_key[epoch], payload,
                                            aad = room_name)
send       = { room, seq, epoch, ciphertext_hex = hex(ciphertext) }
```

- **SHADOW padding**: 4-byte big-endian length prefix + plaintext + zero
  padding to the next bucket in `[256, 512, 1024, 2048, 4096, 8192]` bytes
  (larger payloads round up to a multiple of 8192). Receivers unpad after
  decryption. Padding hides exact plaintext length at the payload layer;
  JSON/hex/Noise overhead still varies around it.
- `seq` is a per-client monotonically increasing counter (across rooms,
  starting at 1). Receivers track seen `(from_peer, seq)` pairs and drop
  replays. The window is per-connection-session state.
- Optional client batching delay (`batch_delay_ms`) sleeps before sending to
  blur timing; it does not change the wire format.

## 👥 MESH gossip (`list_peers` / `peer_exchange`)

The host maintains a known-peer directory keyed by `peer_id`, seeded by every
authenticated `hello` and merged with gossiped entries: `peer_exchange`
entries whose `peer_id` is unknown are inserted as-is, then the host answers
with the full directory as `peer_list`. `list_peers` returns the same
directory without merging. Clients merge `peer_list`/`welcome` peers into
their local directory by `peer_id`. Gossip entries are **not signed** in v2 —
treat the directory as hints, and verify fingerprints out of band before
trusting a wrap key from it.

## 🕶️ SHADOW cover traffic (`cover`)

A client may send `cover{room, ciphertext_hex}` where the ciphertext is a
bucket-padded random dummy (64 random bytes, padded). The host increments a
counter and drops the frame: it is never delivered, queued, or acked. The
`CoverTraffic` primitive (interval scheduling) and `Client::send_cover`
exist in `hln-core`; the CLI does not schedule cover automatically yet.

## 📬 SYNC: offline queue

`key_share` frames for an offline `to_peer`, and `deliver` frames for room
members who are offline or not currently in the room, are appended to a
per-`peer_id` queue on the host. The queue is **persistent**: serialized as
JSON to `queue_path` (default `.hln/offline-queue.json`) with an atomic
tmp-file + rename on every push/drain, reloaded on host start, and drained
(sent in order, right after `welcome`) when that peer reconnects. Setting
`queue_path` to `""` keeps the queue in memory only. There is currently no
queue size cap or expiry. Queued frames are ciphertext, but the file reveals
queue metadata (which peer-ids have mail, frame types, rooms, epochs).

## 🛡️ GUARD limits (host-enforced)

| Limit | Default | Behavior |
|---|---|---|
| Max connections | 256 | Excess TCP connections dropped immediately |
| Rate limit | 600 frames/min/peer | Over-limit frames answered with `error{"rate limit (GUARD)"}` and not processed; connection stays open |
| Protocol frame size | 64 KiB | Codec rejects larger plaintext frames |
| Raw Noise frame size | 128 KiB | Connection dropped on oversized frame |
| Banned IPs | config list | Dropped before the Noise handshake |
| Banned peer fingerprints | config list | `error{"banned (GUARD)"}` after signed hello, then close |

All limits except frame sizes are configurable via `NodeConfig`
(see [ARCHITECTURE.md](ARCHITECTURE.md#️-configuration)).

## 🔁 Double Ratchet (library primitive, not yet on the wire)

`hln-crypt` implements a Signal-style Double Ratchet for per-peer sessions:
X25519 DH ratchet + symmetric sending/receiving chains (HKDF-SHA256 root and
chain KDFs), message headers `{dh_public, n, pn}`, skipped-message keys
(capped at 512) for out-of-order delivery, replay rejection, and zeroization
of spent chain/message keys. It is exercised by unit tests and the
`hln diagnostics` self-test, but **protocol v2 room traffic does not use it
yet** — rooms use the per-epoch shared key above. A future protocol version
will define ratchet session setup and header carriage on the wire; until
then, do not assume per-message forward secrecy for room messages.

## Protocol v3 additions (HLN 1.0.0)

- `file_chunk` / `file_deliver` frames: E2E file transfer in 8 KiB chunks
  (file_id, filename, mime, index/total, sha256, epoch). Relay forwards
  opaque ciphertext and queues chunks for offline members like messages.
- Pluggable wire framing under Noise: `raw` (length-prefix), `tls`
  (TLS application-data records), `ws` (WebSocket binary frames), `http`
  (HTTP/1.1 request camouflage). Both peers must select the same transport;
  inner envelope carries payload length + optional padding.
- Join links: `hln://join?addr=host:port&pin=<fingerprint>&transport=tls`.
