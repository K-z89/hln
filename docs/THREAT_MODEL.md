# 🛡️ HLN Threat Model

## Protected
- **Content confidentiality**: room messages are XChaCha20-Poly1305 under a
  room key known only to members; the host relays opaque ciphertext.
- **Transport encryption + authenticated handshake**: Noise XX
  (25519/ChaChaPoly/BLAKE2s) between peer and host, forward-secret session keys.
- **Identity**: Ed25519 keys; fingerprint peer-ids for out-of-band verification.
- **Key at rest**: Argon2id + XChaCha vault.
- **Replay**: per-sender sequence window; Noise nonces are monotonic.
- **Resource abuse**: GUARD frame-size cap (64 KiB) + per-peer rate limit.

## NOT protected / honest limits
- **Metadata**: the host sees who connects, room names, timing, frame sizes
  (SHADOW bucket padding reduces size leakage; it does not hide existence).
- **IP anonymity**: NOT provided. Peers/host see IP addresses. Use Tor/VPN
  underneath if you need that; HLN does not claim traffic invisibility.
- **Room-key compromise**: anyone with the room key reads that room until
  rekeyed; MVP has a symmetric ratchet primitive but not full Double Ratchet
  per-message forward secrecy for room keys.
- **Endpoint compromise, malicious members, screenshots**: out of scope.
- **Availability**: a host can drop/delay frames; run your own host.
