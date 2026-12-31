//! HLN VERSE — poem-keyed text encryption.
//!
//! # What this is (and is not)
//!
//! This module is an *encoding + key-derivation* layer on top of the crate's
//! existing, audited AEAD (XChaCha20-Poly1305 via [`crate::encrypt`] /
//! [`crate::decrypt`]). It is **not** a homebrew cipher and does not replace
//! audited cryptography: the verse words / emoji / base64url body is merely a
//! reversible byte encoding of the AEAD output (nonce || ciphertext), exactly
//! like hex or base64 would be. All confidentiality and integrity come from
//! the AEAD tag; a wrong poem or a tampered body fails authentication.
//!
//! # Key derivation
//!
//! The poem is normalized (each line trimmed, internal whitespace collapsed,
//! Unicode-lowercased, empty lines dropped), then:
//!
//! 1. `master = Argon2id(normalized_poem, random 16-byte salt)` — the salt is
//!    stored in the clear in the text header; it is not a secret.
//! 2. Each normalized line `i` gets a domain-separated subkey
//!    `hkdf32(master, salt = line_i, info = "hln-verse-line-{i}")`, binding
//!    both the line's content and its position.
//! 3. The AEAD key is `hkdf32(concat(line_subkeys), salt, "hln-verse-v1-key")`.
//!
//! # Poem entropy matters
//!
//! Argon2id only slows down guessing; it cannot create entropy that is not
//! there. A famous published poem, a song lyric, or a single short line is a
//! low-entropy password that an attacker can dictionary-attack offline
//! against the public salt. Use a long, private, hard-to-guess poem (several
//! original lines) — treat it with the same care as a passphrase. Anyone who
//! has both the text and the poem can decrypt; there is no other secret.
//!
//! # Text format
//!
//! ```text
//! HLN-VERSE-v1
//! encoding=verse
//! salt=<32 hex chars>
//!
//! <encoded AEAD output>
//! ```
//!
//! `encoding` is one of `verse`, `emoji`, `base64url` and is auto-detected
//! from the header on decrypt; the caller never has to specify it.

use crate::{decrypt, encrypt, from_hex, hkdf32, random_bytes, to_hex, CryptError, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use std::collections::HashMap;

/// AAD bound into every verse AEAD operation.
const AAD: &[u8] = b"hln-verse-v1";
/// Random Argon2id salt length, hex-encoded in the header.
const SALT_LEN: usize = 16;

fn err<T>(m: impl Into<String>) -> Result<T> {
    Err(CryptError(m.into()))
}

/// How ciphertext (or media) bytes are rendered as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextEncoding {
    /// One poem-like word per byte, 8 words per line.
    Verse,
    /// One emoji per byte.
    Emoji,
    /// RFC 4648 base64url without padding.
    Base64Url,
}

impl TextEncoding {
    /// Parse `verse` | `emoji` | `base64url` | `b64` (case-insensitive).
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "verse" => Ok(Self::Verse),
            "emoji" => Ok(Self::Emoji),
            "base64url" | "b64" => Ok(Self::Base64Url),
            other => err(format!(
                "unknown text encoding {other:?} (expected verse|emoji|base64url|b64)"
            )),
        }
    }

    /// Canonical header name: `verse`, `emoji`, or `base64url`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verse => "verse",
            Self::Emoji => "emoji",
            Self::Base64Url => "base64url",
        }
    }
}

// ---------------------------------------------------------------------------
// Base64url (RFC 4648 §5, unpadded on encode, padding tolerated on decode)
// ---------------------------------------------------------------------------

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode bytes as unpadded base64url, wrapped at 64 characters per line.
pub fn base64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4 + data.len() / 48);
    let mut col = 0usize;
    let mut push = |out: &mut String, c: u8| {
        if col == 64 {
            out.push('\n');
            col = 0;
        }
        out.push(c as char);
        col += 1;
    };
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        push(&mut out, B64_ALPHABET[(n >> 18) as usize & 63]);
        push(&mut out, B64_ALPHABET[(n >> 12) as usize & 63]);
        if chunk.len() > 1 {
            push(&mut out, B64_ALPHABET[(n >> 6) as usize & 63]);
        }
        if chunk.len() > 2 {
            push(&mut out, B64_ALPHABET[n as usize & 63]);
        }
    }
    out
}

fn b64_value(c: u8) -> Result<u32> {
    match c {
        b'A'..=b'Z' => Ok((c - b'A') as u32),
        b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
        b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => err(format!("invalid base64url character {:?}", c as char)),
    }
}

/// Decode base64url. Whitespace is ignored and trailing `=` padding is
/// tolerated, but non-canonical encodings (e.g. non-zero pad bits) are
/// rejected so that tampering cannot hide in unused bits.
pub fn base64url_decode(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let body = cleaned.trim_end_matches('=');
    if cleaned.len() - body.len() > 2 || body.contains('=') {
        return err("invalid base64url padding");
    }
    if body.len() % 4 == 1 {
        return err("invalid base64url length");
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    for chunk in body.as_bytes().chunks(4) {
        let mut vals = [0u32; 4];
        for (i, &c) in chunk.iter().enumerate() {
            vals[i] = b64_value(c)?;
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    // Canonical-form check: re-encoding must reproduce the input exactly.
    let canonical: String = base64url_encode(&out)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if canonical != body {
        return err("non-canonical base64url encoding");
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Verse words: a fixed 256-word alphabet, one word per byte.
// ---------------------------------------------------------------------------

/// The 256-word verse alphabet. Index = byte value. Order is part of the
/// format and must never change within v1.
const WORDS: [&str; 256] = [
    // sky & land
    "moon", "star", "river", "ocean", "mountain", "forest", "meadow", "valley",
    "desert", "island", "cloud", "rain", "snow", "wind", "thunder", "lightning",
    // light & stone
    "dawn", "dusk", "twilight", "aurora", "horizon", "ember", "flame", "ash",
    "smoke", "stone", "crystal", "pearl", "coral", "amber", "ivory", "silver",
    // flora
    "garden", "rose", "violet", "lily", "tulip", "orchid", "blossom", "petal",
    "leaf", "vine", "branch", "root", "seed", "harvest", "willow", "cedar",
    // time
    "spring", "summer", "autumn", "winter", "morning", "evening", "midnight", "noon",
    "season", "year", "century", "moment", "eternity", "yesterday", "tomorrow", "today",
    // animals
    "wolf", "fox", "deer", "bear", "owl", "eagle", "raven", "sparrow",
    "whale", "dolphin", "tiger", "lion", "horse", "rabbit", "butterfly", "bee",
    // body & soul
    "heart", "soul", "breath", "blood", "bone", "skin", "hand", "eye",
    "voice", "tear", "smile", "dream", "memory", "shadow", "spirit", "mind",
    // home & objects
    "house", "window", "door", "key", "lantern", "candle", "mirror", "letter",
    "book", "page", "ink", "quill", "bell", "tower", "bridge", "road",
    // journey
    "journey", "harbor", "sail", "anchor", "compass", "map", "trail", "path",
    "gate", "shore", "cliff", "cave", "beacon", "lighthouse", "wander", "pilgrim",
    // feelings
    "love", "sorrow", "joy", "hope", "fear", "courage", "mercy", "grace",
    "wonder", "longing", "silence", "laughter", "grief", "peace", "desire", "faith",
    // colour & material
    "crimson", "azure", "emerald", "golden", "scarlet", "indigo", "turquoise", "magenta",
    "lavender", "bronze", "copper", "marble", "velvet", "silk", "linen", "glass",
    // art
    "song", "melody", "rhythm", "harmony", "chorus", "verse", "poem", "story",
    "legend", "myth", "fable", "painting", "statue", "dance", "theatre", "violin",
    // cosmos
    "comet", "planet", "orbit", "eclipse", "nebula", "galaxy", "cosmos", "zenith",
    "nadir", "solstice", "equinox", "meteor", "asteroid", "satellite", "telescope", "constellation",
    // weather & water
    "frost", "hail", "mist", "fog", "dew", "storm", "breeze", "gale",
    "wave", "tide", "current", "foam", "glacier", "volcano", "earthquake", "rainbow",
    // people
    "queen", "king", "child", "mother", "father", "sister", "brother", "friend",
    "stranger", "elder", "youth", "maiden", "knight", "poet", "singer", "dancer",
    // abstract
    "truth", "lie", "secret", "promise", "oath", "curse", "blessing", "fate",
    "fortune", "chance", "destiny", "freedom", "justice", "wisdom", "folly", "mystery",
    // places
    "city", "village", "temple", "palace", "cottage", "castle", "market", "library",
    "museum", "shrine", "altar", "throne", "prison", "ruin", "sanctuary", "oasis",
];

/// Encode bytes as poem-like verse: one word per byte, 8 words per line.
/// This is a plain reversible encoding, not encryption.
pub fn bytes_to_verse(data: &[u8]) -> String {
    let mut lines = Vec::with_capacity(data.len().div_ceil(8));
    for chunk in data.chunks(8) {
        let words: Vec<&str> = chunk.iter().map(|&b| WORDS[b as usize]).collect();
        lines.push(words.join(" "));
    }
    lines.join("\n")
}

/// Decode verse text produced by [`bytes_to_verse`]. Whitespace layout is
/// free-form; case and surrounding punctuation on each word are tolerated.
pub fn verse_to_bytes(s: &str) -> Result<Vec<u8>> {
    let map: HashMap<&str, u8> = WORDS
        .iter()
        .enumerate()
        .map(|(i, &w)| (w, i as u8))
        .collect();
    let mut out = Vec::new();
    for token in s.split_whitespace() {
        let word = token
            .trim_matches(|c: char| !c.is_alphabetic())
            .to_lowercase();
        match map.get(word.as_str()) {
            Some(&b) => out.push(b),
            None => return err(format!("unknown verse word {token:?}")),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Emoji: a fixed 256-emoji alphabet, one emoji per byte. Built from Unicode
// blocks (faces/gestures, animals, nature/food, transport) so every symbol
// is a single scalar value — no ZWJ sequences, no variation selectors.
// ---------------------------------------------------------------------------

const EMOJI_RANGES: [(u32, u32); 4] = [
    (0x1F600, 0x1F64F), // faces & gestures (80)
    (0x1F400, 0x1F43F), // animals (64)
    (0x1F330, 0x1F36F), // nature & food (64)
    (0x1F680, 0x1F6AF), // transport & symbols (48)
];

fn emoji_alphabet() -> Vec<char> {
    let mut v = Vec::with_capacity(256);
    for (lo, hi) in EMOJI_RANGES {
        for cp in lo..=hi {
            // All codepoints in these ranges are assigned single scalars.
            v.push(char::from_u32(cp).expect("emoji range codepoint"));
        }
    }
    debug_assert_eq!(v.len(), 256);
    v
}

/// Encode bytes as emoji: one emoji per byte, 16 per line.
/// This is a plain reversible encoding, not encryption.
pub fn bytes_to_emoji(data: &[u8]) -> String {
    let alphabet = emoji_alphabet();
    let mut lines = Vec::with_capacity(data.len().div_ceil(16));
    for chunk in data.chunks(16) {
        lines.push(chunk.iter().map(|&b| alphabet[b as usize]).collect::<String>());
    }
    lines.join("\n")
}

/// Decode emoji text produced by [`bytes_to_emoji`]. Whitespace is ignored,
/// as is U+FE0F (variation selector) if a platform added it.
pub fn emoji_to_bytes(s: &str) -> Result<Vec<u8>> {
    let map: HashMap<char, u8> = emoji_alphabet()
        .into_iter()
        .enumerate()
        .map(|(i, c)| (c, i as u8))
        .collect();
    let mut out = Vec::new();
    for c in s.chars() {
        if c.is_whitespace() || c == '\u{FE0F}' {
            continue;
        }
        match map.get(&c) {
            Some(&b) => out.push(b),
            None => return err(format!("unknown emoji symbol {c:?}")),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// VerseCipher
// ---------------------------------------------------------------------------

/// Normalize a poem for key derivation: trim each line, collapse internal
/// whitespace to single spaces, Unicode-lowercase, drop empty lines.
fn normalize_poem(poem: &str) -> Result<Vec<String>> {
    let lines: Vec<String> = poem
        .lines()
        .map(|line| {
            line.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase()
        })
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() {
        return err("poem is empty after normalization");
    }
    Ok(lines)
}

/// Argon2id over the normalized poem, then HKDF domain separation per line.
fn derive_key(poem: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let lines = normalize_poem(poem)?;
    let params = Params::new(19 * 1024, 2, 1, Some(32))
        .map_err(|e| CryptError(format!("argon2 params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut master = [0u8; 32];
    argon
        .hash_password_into(lines.join("\n").as_bytes(), salt, &mut master)
        .map_err(|e| CryptError(format!("argon2id failed: {e}")))?;

    // Per-line domain separation: content as HKDF salt, position in info.
    let mut line_keys = Vec::with_capacity(lines.len() * 32);
    for (i, line) in lines.iter().enumerate() {
        let info = format!("hln-verse-line-{i}");
        line_keys.extend_from_slice(&hkdf32(&master, line.as_bytes(), info.as_bytes()));
    }
    master.fill(0);
    let key = hkdf32(&line_keys, salt, b"hln-verse-v1-key");
    line_keys.fill(0);
    Ok(key)
}

fn encode_body(encoding: TextEncoding, data: &[u8]) -> String {
    match encoding {
        TextEncoding::Verse => bytes_to_verse(data),
        TextEncoding::Emoji => bytes_to_emoji(data),
        TextEncoding::Base64Url => base64url_encode(data),
    }
}

fn decode_body(encoding: TextEncoding, body: &str) -> Result<Vec<u8>> {
    match encoding {
        TextEncoding::Verse => verse_to_bytes(body),
        TextEncoding::Emoji => emoji_to_bytes(body),
        TextEncoding::Base64Url => base64url_decode(body),
    }
}

/// Poem-keyed text encryption. See the module docs for the security model:
/// encoding + Argon2id/HKDF key derivation over the crate's AEAD, never a
/// homebrew cipher. Poem entropy is the whole ballgame.
pub struct VerseCipher;

impl VerseCipher {
    /// Encrypt `plaintext` under a key derived from `poem`, rendered as
    /// `HLN-VERSE-v1` text in the requested `encoding`, with a fresh random
    /// salt in the header.
    pub fn encrypt_to_text(
        poem: &str,
        plaintext: &[u8],
        encoding: TextEncoding,
    ) -> Result<String> {
        let salt = random_bytes::<SALT_LEN>();
        let mut key = derive_key(poem, &salt)?;
        let sealed = encrypt(&key, plaintext, AAD);
        key.fill(0);
        let sealed = sealed?;
        Ok(format!(
            "HLN-VERSE-v1\nencoding={}\nsalt={}\n\n{}",
            encoding.as_str(),
            to_hex(&salt),
            encode_body(encoding, &sealed)
        ))
    }

    /// Decrypt `HLN-VERSE-v1` text. The encoding and salt are auto-detected
    /// from the header. A wrong poem (or any tampering) fails AEAD
    /// authentication and returns an error.
    pub fn decrypt_from_text(poem: &str, text: &str) -> Result<Vec<u8>> {
        let mut lines = text.trim_start_matches('\u{FEFF}').lines();
        // Skip leading blank lines, then require the magic line.
        let magic = lines.by_ref().find(|l| !l.trim().is_empty());
        match magic {
            Some(l) if l.trim() == "HLN-VERSE-v1" => {}
            _ => return err("not HLN-VERSE-v1 text (missing header)"),
        }
        let mut encoding: Option<TextEncoding> = None;
        let mut salt: Option<Vec<u8>> = None;
        let mut body_lines: Vec<&str> = Vec::new();
        let mut in_body = false;
        for line in lines {
            if in_body {
                body_lines.push(line);
                continue;
            }
            if line.trim().is_empty() {
                in_body = true;
                continue;
            }
            let (name, value) = line
                .split_once('=')
                .ok_or_else(|| CryptError(format!("malformed verse header line {line:?}")))?;
            match name.trim() {
                "encoding" => {
                    if encoding.is_some() {
                        return err("duplicate encoding header");
                    }
                    encoding = Some(TextEncoding::parse(value)?);
                }
                "salt" => {
                    if salt.is_some() {
                        return err("duplicate salt header");
                    }
                    salt = Some(from_hex(value.trim())?);
                }
                other => return err(format!("unknown verse header {other:?}")),
            }
        }
        if !in_body {
            return err("verse text has no body (missing blank line after header)");
        }
        let encoding = encoding.ok_or_else(|| CryptError("missing encoding header".into()))?;
        let salt = salt.ok_or_else(|| CryptError("missing salt header".into()))?;
        if salt.len() != SALT_LEN {
            return err(format!(
                "verse salt must be {SALT_LEN} bytes, got {}",
                salt.len()
            ));
        }
        let body = body_lines.join("\n");
        if body.trim().is_empty() {
            return err("verse text body is empty");
        }
        let sealed = decode_body(encoding, &body)?;
        let mut key = derive_key(poem, &salt)?;
        let out = decrypt(&key, &sealed, AAD);
        key.fill(0);
        out.map_err(|_| {
            CryptError("verse decrypt failed (wrong poem or tampered text)".into())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POEM: &str = "the river remembers every stone\n\
                        we carried lanterns through the snow\n\
                        your name was written on the harbor wall\n\
                        and winter kept it safe from spring";

    fn fixture() -> Vec<u8> {
        (0..=255u8).chain([0, 1, 2, 250, 255]).collect()
    }

    #[test]
    fn alphabets_are_256_unique() {
        let mut words: Vec<&str> = WORDS.to_vec();
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), 256);
        let mut emoji = emoji_alphabet();
        assert_eq!(emoji.len(), 256);
        emoji.sort_unstable();
        emoji.dedup();
        assert_eq!(emoji.len(), 256);
    }

    #[test]
    fn encoding_parse_and_as_str() {
        assert_eq!(TextEncoding::parse("verse").unwrap(), TextEncoding::Verse);
        assert_eq!(TextEncoding::parse(" Emoji ").unwrap(), TextEncoding::Emoji);
        assert_eq!(
            TextEncoding::parse("base64url").unwrap(),
            TextEncoding::Base64Url
        );
        assert_eq!(TextEncoding::parse("b64").unwrap(), TextEncoding::Base64Url);
        assert!(TextEncoding::parse("hex").is_err());
        for enc in [
            TextEncoding::Verse,
            TextEncoding::Emoji,
            TextEncoding::Base64Url,
        ] {
            assert_eq!(TextEncoding::parse(enc.as_str()).unwrap(), enc);
        }
    }

    #[test]
    fn word_emoji_base64_roundtrips() {
        for data in [Vec::new(), vec![0u8], vec![255u8], fixture()] {
            let verse = bytes_to_verse(&data);
            assert!(verse.lines().all(|l| l.split_whitespace().count() <= 8));
            assert_eq!(verse_to_bytes(&verse).unwrap(), data);

            let emoji = bytes_to_emoji(&data);
            assert_eq!(emoji_to_bytes(&emoji).unwrap(), data);

            let b64 = base64url_encode(&data);
            assert_eq!(base64url_decode(&b64).unwrap(), data);
            // Padding tolerated on decode.
            let padded = format!("{b64}===");
            assert!(base64url_decode(&padded).is_err() || data.len() % 3 == 0);
        }
        // Known base64url vectors (RFC 4648, unpadded).
        assert_eq!(base64url_encode(b""), "");
        assert_eq!(base64url_encode(b"f"), "Zg");
        assert_eq!(base64url_encode(b"fo"), "Zm8");
        assert_eq!(base64url_encode(b"foo"), "Zm9v");
        assert_eq!(base64url_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(base64url_decode("Zm9v").unwrap(), b"foo");
        assert_eq!(base64url_decode("Zg==").unwrap(), b"f");
    }

    #[test]
    fn decoders_reject_garbage() {
        assert!(verse_to_bytes("moon notaword star").is_err());
        assert!(emoji_to_bytes("😀🦄").is_err()); // unicorn is not in the alphabet
        assert!(base64url_decode("a").is_err()); // length % 4 == 1
        assert!(base64url_decode("Zm9v!").is_err());
        assert!(base64url_decode("Zh").is_err()); // non-canonical pad bits
    }

    #[test]
    fn verse_cipher_roundtrip_all_encodings() {
        let plaintext = b"meet me where the river bends, at dawn";
        for enc in [
            TextEncoding::Verse,
            TextEncoding::Emoji,
            TextEncoding::Base64Url,
        ] {
            let text = VerseCipher::encrypt_to_text(POEM, plaintext, enc).unwrap();
            assert!(text.starts_with("HLN-VERSE-v1\n"), "{text}");
            assert!(text.contains(&format!("encoding={}\n", enc.as_str())));
            assert!(text.contains("\nsalt="));
            assert!(text.contains("\n\n"));
            // Encoding auto-detected from the header.
            assert_eq!(
                VerseCipher::decrypt_from_text(POEM, &text).unwrap(),
                plaintext
            );
        }
        // Empty plaintext and binary plaintext also roundtrip.
        let text = VerseCipher::encrypt_to_text(POEM, &[], TextEncoding::Verse).unwrap();
        assert_eq!(VerseCipher::decrypt_from_text(POEM, &text).unwrap(), b"");
        let text = VerseCipher::encrypt_to_text(POEM, &fixture(), TextEncoding::Emoji).unwrap();
        assert_eq!(
            VerseCipher::decrypt_from_text(POEM, &text).unwrap(),
            fixture()
        );
    }

    #[test]
    fn verse_cipher_wrong_poem_and_tamper_fail() {
        let text =
            VerseCipher::encrypt_to_text(POEM, b"secret", TextEncoding::Base64Url).unwrap();
        let wrong = POEM.replace("river", "ocean");
        assert!(VerseCipher::decrypt_from_text(&wrong, &text).is_err());
        assert!(VerseCipher::decrypt_from_text("a totally different poem", &text).is_err());
        assert!(VerseCipher::decrypt_from_text("", &text).is_err());
        assert!(VerseCipher::encrypt_to_text("  \n \n", b"x", TextEncoding::Verse).is_err());

        // Flip one body character to another valid base64url character.
        let (head, body) = text.split_once("\n\n").unwrap();
        let mut chars: Vec<char> = body.chars().collect();
        chars[10] = if chars[10] == 'A' { 'B' } else { 'A' };
        let tampered = format!("{head}\n\n{}", chars.into_iter().collect::<String>());
        assert!(VerseCipher::decrypt_from_text(POEM, &tampered).is_err());

        // Missing / bogus headers fail.
        assert!(VerseCipher::decrypt_from_text(POEM, "hello").is_err());
        assert!(VerseCipher::decrypt_from_text(
            POEM,
            "HLN-VERSE-v1\nencoding=verse\n\nmoon star"
        )
        .is_err());
    }

    #[test]
    fn poem_normalization_is_forgiving() {
        let text = VerseCipher::encrypt_to_text(POEM, b"normalized", TextEncoding::Verse).unwrap();
        let messy = "  THE   River remembers every stone \n\n\
                     we carried lanterns through the snow\n\
                     Your name was written on the harbor wall\n\
                     and winter kept it safe from spring  \n";
        assert_eq!(
            VerseCipher::decrypt_from_text(messy, &text).unwrap(),
            b"normalized"
        );
        // But line order matters (per-line domain separation).
        let swapped = "we carried lanterns through the snow\n\
                       the river remembers every stone\n\
                       your name was written on the harbor wall\n\
                       and winter kept it safe from spring";
        assert!(VerseCipher::decrypt_from_text(swapped, &text).is_err());
    }
}
