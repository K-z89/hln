//! HLN PROTOCOL v1 — versioned wire frames.
//! Transport: Noise XX (snow) over TCP; inside, length-prefixed JSON frames.
//! Room payloads are E2E ciphertext (hex); relays only forward opaque bytes.
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Frame {
    Hello { version: u32, name: String, identity_public_hex: String, wrap_public_hex: String },
    Welcome { peer_id: String, host_name: String, rooms: Vec<String>, peers: Vec<PeerInfo> },
    CreateRoom { room: String },
    JoinRoom { room: String },
    ListRooms,
    RoomList { rooms: Vec<String> },
    /// Opaque key-share: room key wrapped for one peer. Relay cannot read it.
    KeyShare { room: String, to_peer: String, from_peer: String, wrap_public_hex: String, wrapped_hex: String },
    /// Opaque E2E room message. Relay cannot read plaintext.
    Send { room: String, seq: u64, ciphertext_hex: String },
    Deliver { room: String, from_peer: String, from_name: String, seq: u64, ciphertext_hex: String },
    PeerJoined { peer: PeerInfo, room: String },
    Ack { detail: String },
    Error { detail: String },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct PeerInfo { pub peer_id: String, pub name: String, pub wrap_public_hex: String }

pub fn encode(frame: &Frame) -> Vec<u8> {
    let json = serde_json::to_vec(frame).expect("frame serializes");
    let mut out = (json.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&json);
    out
}
pub fn write_frame<W: Write>(w: &mut W, frame: &Frame) -> std::io::Result<()> {
    w.write_all(&encode(frame))?; w.flush()
}
pub fn read_frame<R: Read>(r: &mut R) -> std::io::Result<Frame> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large (GUARD)"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    serde_json::from_slice(&buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn frame_roundtrip_and_guard() {
        let f = Frame::Send { room: "general".into(), seq: 7, ciphertext_hex: "abcd".into() };
        let bytes = encode(&f);
        assert_eq!(read_frame(&mut &bytes[..]).unwrap(), f);
        let huge = (MAX_FRAME_BYTES as u32 + 1).to_be_bytes();
        assert!(read_frame(&mut &huge[..]).is_err());
    }
}
