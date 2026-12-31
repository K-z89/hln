# 🛡️ HLN Threat Model

What HLN protects, what it does not, and where the sharp edges are — written
against the current code (protocol **v2**, workspace `0.1.0`). HLN is a young,
**unaudited** MVP. This document is deliberately blunt: if a protection is
only a library primitive, only roadmap, or only partial, it says so.

Companion docs: [ARCHITECTURE.md](ARCHITECTURE.md) ·
[PROTOCOL.md](PROTOCOL.md).

---

## 🎯 Assets & adversaries

**Assets:** room message plaintext, room keys (per epoch), identity seeds,
who-talks-to-whom metadata, availability of your horizon.

**Adversaries considered:**

1. **Passive network observer** — sees IP traffic between peers and host.
2. **Malicious or curious host operator** — runs the relay, sees everything
   the relay sees, can drop/delay/reorder/inject frames.
3. **Malicious peer / room member** — authenticated identity, may join rooms,
   gossip false directory entries, spam within guard limits.
4. **Departed member** — legitimately held old room keys, then left/was removed.
5. **Device/file thief** — obtains the vault file or the host's queue file.

**Out of scope:** compromised endpoints (malware, unlocked device),
screenshots by legitimate members, coercion, and global traffic-analysis
adversaries. HLN does not claim to defeat those.

---

## ✅ Protected

### 💌 Message content vs. host and network

Room messages are XChaCha20-Poly1305 under a random 32-byte per-epoch room
key known only to members who were `key_share`d that epoch. Keys are wrapped
per member (X25519 DH → HKDF-SHA256 → XChaCha20-Poly1305); the host relays
`key_share`/`send`/`deliver` ciphertext opaquely and never holds a room key
or plaintext. An integration test proves the relayed bytes cannot be
decrypted without the room key and contain no plaintext. A passive observer
additionally faces the Noise transport layer.

### 🚇 Transport confidentiality & endpoint authentication

`Noise_XX_25519_ChaChaPoly_BLAKE2s` between each peer and the host, with
forward-secret session keys and monotonic nonces. In v2 the Noise static keys
are **identity-bound**: derived from the Ed25519 identity seed via HKDF, and
bound by signed `hello`/`welcome` payloads
(`hln-hello-v2|name|wrap_pub|noise_static`,
`hln-welcome-v2|peer_id|host_static`). Both sides verify the signature *and*
that the signed static equals the actual handshake remote static, so a
man-in-the-middle cannot substitute its own Noise endpoint for a peer or host
identity it doesn't hold the seed for.

### 🪪 Identity & pinning

Peer-ids are Ed25519 fingerprints (`SHA-256(pubkey)[..16]`, colon-hex) meant
for out-of-band comparison. Library clients can pin the host fingerprint
(`Client::connect_pinned`); a mismatched pin aborts the connection, and the
host likewise can verify a peer binding against an expected fingerprint
(`verify_hello_binding` with a pin). Impersonating an existing identity
requires its seed.

### 🔁 Rekey epochs vs. departed members

`leave_room` removes host-side membership (no further live delivery, no
queueing) and erases the leaver's local keys. A remaining member's
`rekey_room` mints a fresh key at `epoch + 1` shared only with remaining
members; `epoch` is explicit in `key_share`/`send`/`deliver`. A departed
member's old-epoch key cannot decrypt new-epoch messages (integration-tested).
Old-epoch messages they already received remain readable to them — rekeying
protects the future, not the past.

### 🔐 Double Ratchet primitive (per-peer, library-level)

`hln-crypt` implements a Signal-style Double Ratchet: X25519 DH ratchet plus
symmetric sending/receiving chains, per-message keys, skipped-message keys
for out-of-order delivery (capped at 512), replay rejection, and zeroization
of spent chain/message keys. Sessions built on it get per-message forward
secrecy and post-compromise recovery after a DH step. **Caveat:** protocol v2
room traffic does not use the ratchet yet (see limits below); today it is a
tested primitive plus a `diagnostics` self-test, ready to wire in.

### 🗄️ Identity at rest (vault)

The identity seed is sealed with Argon2id (random salt) + XChaCha20-Poly1305
in a versioned JSON vault file, written atomically (tmp + rename) with mode
`0600` on Unix. A stolen vault file still requires brute-forcing the
password through Argon2id; a wrong password fails cleanly without partial
output.

### 📬 Offline delivery without plaintext

Store-and-forward is persistent across host restarts (atomic JSON queue at
`queue_path`), so offline peers receive queued `deliver`/`key_share` frames
on reconnect — still as ciphertext the host cannot open.

### 🛡️ Abuse resistance (GUARD)

Connection cap (default 256), per-peer rate limit (default 600 frames/min),
64 KiB protocol frame cap / 128 KiB raw Noise frame cap, banned IPs dropped
pre-handshake, banned peer fingerprints rejected after the signed hello.
Bans are config-file persistent; there is also a runtime `ban_peer` that
drops a live peer record.

### 🕶️ Size/timing shaping (partial)

SHADOW bucket padding (256…8192 bytes) hides exact plaintext length at the
payload layer. Optional batching delay blurs send timing. `cover` frames
(bucket-padded dummies the relay counts and drops) let clients emit traffic
that carries no message. These reduce leakage; they do not eliminate it
(see metadata limits).

### 🔂 Replay resistance

Noise nonces are monotonic per direction. Room deliveries carry per-sender
sequence numbers; receivers track seen `(from_peer, seq)` and drop replays.
Double Ratchet sessions reject replayed/old message numbers outright.

---

## ❌ NOT protected / honest limits

### 🌍 No IP anonymity, no metadata hiding

HLN is **not** Tor. The host sees connecting IP addresses, display names,
identity/wrap public keys, room names joined, connection timing, frame
timing, and approximate frame sizes; network observers see peer↔host
connections and traffic volume. `peer_joined`/`peer_left` are broadcast to
all connected peers, and the known-peer directory (names + fingerprints +
wrap keys) is served to anyone who connects. Padding and cover traffic
soften size/timing signals only. If you need IP anonymity, run HLN over
Tor/VPN; if you need metadata resistance against the host, HLN v2 is not
that system.

### 🏠 The host is trusted for availability and routing honesty

A malicious host cannot read room content, but it can drop, delay, reorder,
or duplicate frames; refuse connections; log metadata forever; and see the
persistent queue's metadata (which peer-ids have mail, rooms, epochs — the
queued frames themselves are ciphertext, stored unencrypted-at-rest as JSON).
It also fills in `deliver.from_peer/from_name` from the authenticated hello —
honest hosts attribute correctly, but attribution is only as trustworthy as
the host. Mitigation: **run your own host** for your community; that's the
point of self-hosting.

### 🔑 `key_share` sender is not yet cryptographically authenticated

A `key_share` proves only that *someone* wrapped a key to your wrap public
key (which is public). The frame's `from_peer` is not signed, and the host
forwards the frame as-is. A malicious host or peer could therefore inject a
`key_share` containing an attacker-chosen room key for an epoch you don't yet
hold, and if you then send under it, the attacker can read those messages.
Existing-epoch keys are not overwritten by later shares, which limits the
window, but first-key acceptance is trust-based today. Signed key shares
(sender identity over room/epoch/recipient/wrapped key) are roadmap — until
then, treat unexpected key shares with suspicion and prefer hosts/members
you trust.

### 👥 Gossip directory is unauthenticated

`peer_exchange` entries are merged into the host's known-peer directory
without signature checks, and directory entries are served to all joiners.
A malicious peer can poison the directory with fake names/fingerprints/wrap
keys (existing entries are not overwritten). Verify fingerprints out of band
before sharing a room key with a directory entry you haven't confirmed.

### 🚪 Rooms have no access control yet

Anyone who can reach the host and complete a signed hello can `join_room`
any room name and receive its ciphertext stream and membership events; there
are no room passwords, invites, or admin roles. Confidentiality rests
entirely on members only `key_share`ing to intended recipients. Relatedly,
the host relays `send` frames to a room's members without verifying the
sender is a member — a non-member can inject ciphertext (unreadable garbage
without the key, but a spam vector within rate limits).

### 🔁 Room keys are shared, per-epoch — not per-message

Until the Double Ratchet is wired into the message path, everyone holding an
epoch key can decrypt every message of that epoch, including recorded past
traffic if the key later leaks. There is no per-sender authentication inside
a room beyond host attribution, no forward secrecy within an epoch, and no
post-compromise recovery until someone rekeys. Rekeying is manual
(library-level `rekey_room`); the CLI does not yet auto-rekey on leave, and
if nobody rekeys, a departed member who kept the key can still decrypt any
new ciphertext they somehow obtain. Members also retain old epoch keys in
memory to decrypt queued mail.

### 🪪 CLI identities are ephemeral today

`hln join` and `hln host` generate a fresh Ed25519 identity per run, so
fingerprints — and therefore pins and ban entries — do not survive restarts,
and the CLI connects trust-on-first-use without pinning. The vault exists
(`vault init/unlock`) but is not yet wired into join/host. Until it is,
fingerprint verification is meaningful within a session and for library
users, not as long-term CLI identity. Vault passwords passed via
`--password` flags can leak through shell history and process listings.

### 📬 Queue and state hygiene

The offline queue has no size cap, expiry, or at-rest encryption; a flood of
mail to offline peers grows the host's disk (rate limits slow this, bans stop
known abusers). Host rooms, memberships, and the peer directory are
memory-only and reset on restart. The host retains relayed ciphertext hex in
memory for diagnostics. Client replay windows and sequence counters are
per-session: a reconnected sender restarts `seq`, and receivers' replay
memory resets too, so cross-session replay protection relies on the Noise
channel and epoch keys rather than durable counters.

### 🧪 Implementation maturity

No independent security audit, no fuzzing campaign, and no formal analysis
have been done. The codebase is small and uses established primitives
(XChaCha20-Poly1305, X25519, Ed25519, HKDF-SHA256, Argon2id, Noise XX) rather
than home-grown ciphers, and 18 tests cover the core flows — but that is not
a substitute for review. Side channels, panic paths on malformed input, and
resource-exhaustion corners beyond the guard limits should be assumed to
exist until proven otherwise.

---

## 🧭 Practical guidance

- 🏠 **Host your own horizon** for people you know; share the host
  fingerprint out of band and pin it in library clients.
- 🔑 Share room keys only with fingerprints you've verified; rekey after
  anyone leaves, and treat a leaked epoch key as compromising that epoch's
  recorded traffic.
- 🗄️ Use a strong vault password; avoid `--password` in shared shells.
- 🕶️ Keep SHADOW padding on; add batching delay / cover traffic where your
  client supports it; use Tor/VPN underneath if IP exposure matters.
- 🚫 Use GUARD bans (`banned_peer_ids`, `banned_ips`) and tight rate limits
  on public-facing hosts; watch the offline queue file's size and permissions.

## 🗺️ Roadmap items that change this model

Per-peer Double Ratchet sessions on the wire; signed `key_share` and gossip
entries; persistent vault-backed host/client identities with CLI pinning and
interactive password entry; automatic rekey on leave plus room
invites/authorization and sender-membership checks; scheduled cover traffic;
queue caps/expiry/encryption; multi-host federation; fuzzing and an external
audit. Each will be reflected here when it actually ships — not before. 🖤

## v1.0.0 notes: VerseCipher, media text, DPI framing

- VerseCipher security = Argon2id + XChaCha20-Poly1305 + poem entropy.
  Verse/emoji encoding is not encryption. Published poems are weak keys.
- Media-to-text is an encoding, not encryption (unless sent E2E in a room
  or verse-encrypted). Anyone with the text can reconstruct the file.
- tls/ws/http framing is traffic camouflage only: no IP anonymity, no
  guaranteed DPI/firewall bypass, host still sees IPs/rooms/timing.
