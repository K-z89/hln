//! HLN SHADOW transports — pluggable wire framing (protocol v3).
//!
//! These framings make HLN traffic *resemble* common protocols on the wire
//! (TLS application-data records, WebSocket binary frames, HTTP requests).
//! Honest limits: this is camouflage/framing only. It does NOT guarantee
//! DPI evasion, IP anonymity, or traffic-analysis resistance; a determined
//! censor can still block by IP/port/behaviour. The payload inside remains
//! Noise-encrypted regardless of framing.
use std::io::{Read, Write};
use std::str::FromStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TransportKind {
    #[default]
    Raw,
    /// TLS 1.2/1.3 application-data record framing (0x17 0x03 0x03 + len).
    Tls,
    /// WebSocket binary frame framing (FIN + opcode 0x2).
    Ws,
    /// HTTP/1.1 request camouflage with Content-Length body.
    Http,
}
impl TransportKind {
    pub fn as_str(&self) -> &'static str {
        match self { Self::Raw => "raw", Self::Tls => "tls", Self::Ws => "ws", Self::Http => "http" }
    }
    pub fn all() -> [Self; 4] { [Self::Raw, Self::Tls, Self::Ws, Self::Http] }
}
impl FromStr for TransportKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "raw" => Ok(Self::Raw),
            "tls" | "tls-record" => Ok(Self::Tls),
            "ws" | "websocket" => Ok(Self::Ws),
            "http" => Ok(Self::Http),
            other => Err(format!("unknown transport '{other}' (raw|tls|ws|http)")),
        }
    }
}
impl std::fmt::Display for TransportKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{}", self.as_str()) }
}

pub const MAX_TRANSPORT_PAYLOAD: usize = 256 * 1024;

fn invalid(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string())
}

/// Wrap payload with an inner length+padding envelope:
/// total_len(4) || payload || zero padding to `pad_to` bucket (0 = none).
fn envelope(payload: &[u8], pad_to: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    if pad_to > out.len() { out.resize(pad_to, 0); }
    out
}
fn unenvelope(data: &[u8]) -> std::io::Result<Vec<u8>> {
    if data.len() < 4 { return Err(invalid("transport envelope too short")); }
    let len = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
    if len > MAX_TRANSPORT_PAYLOAD || 4 + len > data.len() {
        return Err(invalid("transport payload length out of range (GUARD)"));
    }
    Ok(data[4..4 + len].to_vec())
}

/// Frame one message for the wire. `pad_to` pads the inner envelope to at
/// least that many bytes (SHADOW size shaping); 0 disables padding.
pub fn frame_bytes(kind: TransportKind, payload: &[u8], pad_to: usize) -> Vec<u8> {
    let body = envelope(payload, pad_to);
    match kind {
        TransportKind::Raw => {
            let mut out = (body.len() as u32).to_be_bytes().to_vec();
            out.extend_from_slice(&body);
            out
        }
        TransportKind::Tls => {
            // Split into TLS-record-sized chunks (max 16384 like real TLS).
            let mut out = Vec::new();
            for chunk in body.chunks(16384) {
                out.extend_from_slice(&[0x17, 0x03, 0x03]);
                out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                out.extend_from_slice(chunk);
            }
            if body.is_empty() {
                out.extend_from_slice(&[0x17, 0x03, 0x03, 0, 0]);
            }
            out
        }
        TransportKind::Ws => {
            let mut out = vec![0x82u8]; // FIN + binary
            if body.len() < 126 {
                out.push(body.len() as u8);
            } else if body.len() <= u16::MAX as usize {
                out.push(126);
                out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            } else {
                out.push(127);
                out.extend_from_slice(&(body.len() as u64).to_be_bytes());
            }
            out.extend_from_slice(&body);
            out
        }
        TransportKind::Http => {
            let head = format!(
                "POST /hln/v3/sync HTTP/1.1\r\nHost: horizon.link\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                body.len());
            let mut out = head.into_bytes();
            out.extend_from_slice(&body);
            out
        }
    }
}

pub fn write_framed<W: Write>(w: &mut W, kind: TransportKind, payload: &[u8], pad_to: usize)
    -> std::io::Result<()> {
    w.write_all(&frame_bytes(kind, payload, pad_to))?;
    w.flush()
}

/// Read exactly one framed message. Both peers must use the same transport.
pub fn read_framed<R: Read>(r: &mut R, kind: TransportKind) -> std::io::Result<Vec<u8>> {
    match kind {
        TransportKind::Raw => {
            let mut len = [0u8; 4];
            r.read_exact(&mut len)?;
            let len = u32::from_be_bytes(len) as usize;
            if len > MAX_TRANSPORT_PAYLOAD + 4 { return Err(invalid("raw frame too large (GUARD)")); }
            let mut buf = vec![0u8; len];
            r.read_exact(&mut buf)?;
            unenvelope(&buf)
        }
        TransportKind::Tls => {
            // Records accumulate until the inner envelope is complete.
            let mut acc: Vec<u8> = Vec::new();
            loop {
                let mut head = [0u8; 5];
                r.read_exact(&mut head)?;
                if head[0] != 0x17 || head[1] != 0x03 {
                    return Err(invalid("not a TLS application-data record"));
                }
                let len = u16::from_be_bytes([head[3], head[4]]) as usize;
                let mut buf = vec![0u8; len];
                r.read_exact(&mut buf)?;
                acc.extend_from_slice(&buf);
                if acc.len() > MAX_TRANSPORT_PAYLOAD + 8192 {
                    return Err(invalid("tls frame too large (GUARD)"));
                }
                if acc.len() >= 4 {
                    let total = u32::from_be_bytes(acc[..4].try_into().unwrap()) as usize;
                    if acc.len() >= 4 + total {
                        return unenvelope(&acc);
                    }
                }
            }
        }
        TransportKind::Ws => {
            let mut head = [0u8; 2];
            r.read_exact(&mut head)?;
            if head[0] & 0x0f != 0x2 { return Err(invalid("not a websocket binary frame")); }
            let masked = head[1] & 0x80 != 0;
            let len7 = head[1] & 0x7f;
            let len = match len7 {
                126 => { let mut b = [0u8; 2]; r.read_exact(&mut b)?;
                         u16::from_be_bytes(b) as usize }
                127 => { let mut b = [0u8; 8]; r.read_exact(&mut b)?;
                         let v = u64::from_be_bytes(b);
                         if v > (MAX_TRANSPORT_PAYLOAD + 8192) as u64 {
                             return Err(invalid("ws frame too large (GUARD)"));
                         }
                         v as usize }
                n => n as usize,
            };
            if len > MAX_TRANSPORT_PAYLOAD + 8192 { return Err(invalid("ws frame too large (GUARD)")); }
            let mask = if masked { let mut m = [0u8; 4]; r.read_exact(&mut m)?; Some(m) } else { None };
            let mut buf = vec![0u8; len];
            r.read_exact(&mut buf)?;
            if let Some(m) = mask {
                for (i, b) in buf.iter_mut().enumerate() { *b ^= m[i % 4]; }
            }
            unenvelope(&buf)
        }
        TransportKind::Http => {
            // Read headers byte-wise until CRLFCRLF (bounded), parse length.
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                r.read_exact(&mut byte)?;
                head.push(byte[0]);
                if head.len() > 8192 { return Err(invalid("http headers too large (GUARD)")); }
            }
            let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
            let len = text.lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .ok_or_else(|| invalid("http frame missing content-length"))?;
            if len > MAX_TRANSPORT_PAYLOAD + 8192 { return Err(invalid("http frame too large (GUARD)")); }
            let mut buf = vec![0u8; len];
            r.read_exact(&mut buf)?;
            unenvelope(&buf)
        }
    }
}

/// SHADOW jitter: random delay in [0, max_ms] to blur timing patterns.
pub fn jitter_delay(max_ms: u64, seed_byte: u8) -> std::time::Duration {
    if max_ms == 0 { return std::time::Duration::ZERO; }
    std::time::Duration::from_millis((seed_byte as u64 * max_ms) / 255)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transport_roundtrip_all_kinds() {
        for kind in TransportKind::all() {
            for payload in [&b""[..], b"hello horizon", &vec![7u8; 40_000][..]] {
                let wire = frame_bytes(kind, payload, 0);
                let back = read_framed(&mut &wire[..], kind).unwrap();
                assert_eq!(back, payload, "kind {kind}");
            }
            // Padded: wire grows, payload identical.
            let wire = frame_bytes(kind, b"hi", 1024);
            assert!(wire.len() >= 1024);
            assert_eq!(read_framed(&mut &wire[..], kind).unwrap(), b"hi");
            // Two messages back-to-back on one stream.
            let mut wire = frame_bytes(kind, b"one", 0);
            wire.extend(frame_bytes(kind, b"two", 512));
            let mut cur = &wire[..];
            assert_eq!(read_framed(&mut cur, kind).unwrap(), b"one");
            assert_eq!(read_framed(&mut cur, kind).unwrap(), b"two");
        }
    }
    #[test]
    fn transport_looks_like_what_it_claims() {
        assert_eq!(&frame_bytes(TransportKind::Tls, b"x", 0)[..3], &[0x17, 0x03, 0x03]);
        assert_eq!(frame_bytes(TransportKind::Ws, b"x", 0)[0], 0x82);
        let http = frame_bytes(TransportKind::Http, b"x", 0);
        assert!(String::from_utf8_lossy(&http).starts_with("POST /hln/v3/sync HTTP/1.1"));
        assert_eq!("tls".parse::<TransportKind>().unwrap(), TransportKind::Tls);
        assert!("carrier-pigeon".parse::<TransportKind>().is_err());
    }
    #[test]
    fn transport_rejects_garbage() {
        assert!(read_framed(&mut &b"garbage!!"[..], TransportKind::Tls).is_err());
        assert!(read_framed(&mut &b"GET / HTTP/1.1\r\n\r\n"[..], TransportKind::Http).is_err());
    }
}
