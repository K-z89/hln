# 📡 HLN Protocol v1

Versioned wire protocol. Breaking changes bump `PROTOCOL_VERSION` and the
`Hello.version` check rejects mismatches explicitly.

## Transport
TCP + Noise XX (`Noise_XX_25519_ChaChaPoly_BLAKE2s`, snow crate).
Inside Noise: length-prefixed (u32 BE) JSON frames, max 64 KiB (GUARD).

## Frames
`hello{version,name,identity_public_hex,wrap_public_hex}` ·
`welcome{peer_id,host_name,rooms,peers}` · `create_room` · `join_room` ·
`list_rooms`/`room_list` · `key_share{room,to_peer,from_peer,wrap_public_hex,wrapped_hex}` ·
`send{room,seq,ciphertext_hex}` · `deliver{room,from_peer,from_name,seq,ciphertext_hex}` ·
`peer_joined` · `ack` · `error`

## E2E room encryption
Creator generates a random 32-byte room key. For each member it sends a
`key_share`: X25519(creator_wrap_secret, member_wrap_public) → HKDF-SHA256
(info `hln room-key wrap v1`) → XChaCha20-Poly1305(room_key).
Messages: optional SHADOW bucket padding, then
XChaCha20-Poly1305(room_key, payload, aad=room_name), random 24-byte nonce
prepended, hex-encoded in `send.ciphertext_hex`. Relay forwards unchanged.

## Sync / Guard / Shadow
Offline members' `deliver`/`key_share` frames queue on the host and flush
after `welcome` on reconnect. Guard: 600 frames/min/peer, 64 KiB cap.
Shadow: padding buckets 256…8192 bytes + optional batching delay (client).
