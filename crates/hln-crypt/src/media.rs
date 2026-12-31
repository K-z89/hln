//! HLN MEDIA — binary files (photos, clips, documents) as copy-pasteable text.
//!
//! A media bundle is a header plus numbered chunks of encoded bytes
//! (verse words, emoji, or base64url — see [`crate::verse`]):
//!
//! ```text
//! HLN-MEDIA-v1
//! filename=photo.png
//! mime=image/png
//! size=12345
//! sha256=<64 hex chars>
//! encoding=base64url
//! chunks=13
//!
//! --- chunk 1/13 ---
//! <encoded payload>
//! --- chunk 2/13 ---
//! <encoded payload>
//! ```
//!
//! This is an *encoding*, not encryption: anyone with the text can decode
//! the file. The SHA-256 in the header is an integrity check against
//! truncation, reordering, and accidental corruption during copy/paste — it
//! is not a signature, since anyone can recompute it after tampering. For
//! confidentiality, encrypt first (e.g. [`crate::verse::VerseCipher`]) and
//! treat the ciphertext as the media payload.

use crate::verse::{
    base64url_decode, base64url_encode, bytes_to_emoji, bytes_to_verse, emoji_to_bytes,
    verse_to_bytes, TextEncoding,
};
use crate::{to_hex, CryptError, Result};
use sha2::{Digest, Sha256};

/// Chunk size used when the caller passes `chunk_size = 0`.
const DEFAULT_CHUNK_SIZE: usize = 1024;

fn err<T>(m: impl Into<String>) -> Result<T> {
    Err(CryptError(m.into()))
}

/// A decoded media file: header metadata plus the verified raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaBundle {
    pub filename: String,
    pub mime: String,
    /// Lowercase hex SHA-256 of `data`, as declared in the header.
    pub sha256: String,
    /// Declared size in bytes; verified against `data.len()` on decode.
    pub size: u64,
    pub data: Vec<u8>,
}

/// Guess a MIME type from a filename's extension (case-insensitive).
/// Unknown or missing extensions yield `application/octet-stream`.
pub fn mime_guess(filename: &str) -> &'static str {
    let ext = filename
        .rsplit('.')
        .next()
        .filter(|_| filename.contains('.'))
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "mp4" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "pdf" => "application/pdf",
        "txt" => "text/plain",
        "json" => "application/json",
        _ => "application/octet-stream",
    }
}

fn sha256_hex(data: &[u8]) -> String {
    to_hex(&Sha256::digest(data))
}

fn encode_payload(encoding: TextEncoding, data: &[u8]) -> String {
    match encoding {
        TextEncoding::Verse => bytes_to_verse(data),
        TextEncoding::Emoji => bytes_to_emoji(data),
        TextEncoding::Base64Url => base64url_encode(data),
    }
}

fn decode_payload(encoding: TextEncoding, payload: &str) -> Result<Vec<u8>> {
    match encoding {
        TextEncoding::Verse => verse_to_bytes(payload),
        TextEncoding::Emoji => emoji_to_bytes(payload),
        TextEncoding::Base64Url => base64url_decode(payload),
    }
}

/// Encode `data` as `HLN-MEDIA-v1` text in the given `encoding`, split into
/// chunks of `chunk_size` bytes (`0` selects a 1024-byte default). The MIME
/// type is guessed from `filename`; newlines in the filename are replaced so
/// the header stays one `key=value` per line.
pub fn encode_media_text(
    filename: &str,
    data: &[u8],
    encoding: TextEncoding,
    chunk_size: usize,
) -> String {
    let chunk_size = if chunk_size == 0 {
        DEFAULT_CHUNK_SIZE
    } else {
        chunk_size
    };
    let filename: String = filename
        .trim()
        .chars()
        .map(|c| if c == '\n' || c == '\r' { '_' } else { c })
        .collect();
    let filename = if filename.is_empty() {
        "unnamed".to_string()
    } else {
        filename
    };
    let chunks: Vec<&[u8]> = data.chunks(chunk_size).collect();
    let mut out = format!(
        "HLN-MEDIA-v1\nfilename={filename}\nmime={}\nsize={}\nsha256={}\nencoding={}\nchunks={}\n",
        mime_guess(&filename),
        data.len(),
        sha256_hex(data),
        encoding.as_str(),
        chunks.len()
    );
    for (i, chunk) in chunks.iter().enumerate() {
        out.push_str(&format!(
            "\n--- chunk {}/{} ---\n{}",
            i + 1,
            chunks.len(),
            encode_payload(encoding, chunk)
        ));
        if i + 1 < chunks.len() {
            out.push('\n');
        }
    }
    out
}

/// Parse a `--- chunk i/total ---` marker line.
fn parse_chunk_marker(line: &str) -> Option<(usize, usize)> {
    let inner = line.trim().strip_prefix("--- chunk ")?.strip_suffix(" ---")?;
    let (i, total) = inner.split_once('/')?;
    Some((i.trim().parse().ok()?, total.trim().parse().ok()?))
}

/// Decode `HLN-MEDIA-v1` text back into a [`MediaBundle`].
///
/// Verifies that every chunk is present exactly once and in order, that the
/// reassembled length matches the declared `size`, and that its SHA-256
/// matches the header. Any tampering, truncation, reordering, or missing /
/// extra chunk is an error.
pub fn decode_media_text(text: &str) -> Result<MediaBundle> {
    let mut lines = text.trim_start_matches('\u{FEFF}').lines().peekable();
    // Skip leading blank lines, then require the magic line.
    let magic = lines.by_ref().find(|l| !l.trim().is_empty());
    match magic {
        Some(l) if l.trim() == "HLN-MEDIA-v1" => {}
        _ => return err("not HLN-MEDIA-v1 text (missing header)"),
    }

    // Header: key=value lines until a blank line or the first chunk marker.
    let mut filename: Option<String> = None;
    let mut mime: Option<String> = None;
    let mut size: Option<u64> = None;
    let mut sha256: Option<String> = None;
    let mut encoding: Option<TextEncoding> = None;
    let mut chunks: Option<usize> = None;
    while let Some(&line) = lines.peek() {
        if line.trim().is_empty() {
            lines.next();
            break;
        }
        if parse_chunk_marker(line).is_some() {
            break;
        }
        lines.next();
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| CryptError(format!("malformed media header line {line:?}")))?;
        let value = value.trim();
        match name.trim() {
            "filename" => {
                if filename.replace(value.to_string()).is_some() {
                    return err("duplicate filename header");
                }
            }
            "mime" => {
                if mime.replace(value.to_string()).is_some() {
                    return err("duplicate mime header");
                }
            }
            "size" => {
                let parsed: u64 = value
                    .parse()
                    .map_err(|_| CryptError(format!("bad media size {value:?}")))?;
                if size.replace(parsed).is_some() {
                    return err("duplicate size header");
                }
            }
            "sha256" => {
                if sha256.replace(value.to_ascii_lowercase()).is_some() {
                    return err("duplicate sha256 header");
                }
            }
            "encoding" => {
                if encoding.replace(TextEncoding::parse(value)?).is_some() {
                    return err("duplicate encoding header");
                }
            }
            "chunks" => {
                let parsed: usize = value
                    .parse()
                    .map_err(|_| CryptError(format!("bad media chunks {value:?}")))?;
                if chunks.replace(parsed).is_some() {
                    return err("duplicate chunks header");
                }
            }
            other => return err(format!("unknown media header {other:?}")),
        }
    }

    let filename = filename.ok_or_else(|| CryptError("missing filename header".into()))?;
    let mime = mime.ok_or_else(|| CryptError("missing mime header".into()))?;
    let size = size.ok_or_else(|| CryptError("missing size header".into()))?;
    let sha256 = sha256.ok_or_else(|| CryptError("missing sha256 header".into()))?;
    let encoding = encoding.ok_or_else(|| CryptError("missing encoding header".into()))?;
    let total = chunks.ok_or_else(|| CryptError("missing chunks header".into()))?;
    if filename.is_empty() || mime.is_empty() {
        return err("media filename/mime must not be empty");
    }
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return err("media sha256 header is not 64 hex characters");
    }
    if total == 0 && size != 0 {
        return err("media declares 0 chunks but non-zero size");
    }
    if total > 0 && size == 0 {
        return err("media declares chunks but zero size");
    }

    // Chunks: markers must appear as 1/total, 2/total, ..., total/total,
    // each followed by its encoded payload.
    let mut data: Vec<u8> = Vec::new();
    let mut chunk_lens: Vec<usize> = Vec::with_capacity(total);
    let mut expected = 1usize;
    let mut payload_lines: Vec<&str> = Vec::new();
    let mut in_chunk = false;
    // Iterate with a sentinel so the final chunk is flushed uniformly.
    let rest: Vec<&str> = lines.collect();
    for line in rest.iter().copied().chain(std::iter::once("")) {
        let is_marker = parse_chunk_marker(line);
        let is_sentinel = line.is_empty() && !in_chunk && expected > total;
        if is_marker.is_some() || (line.is_empty() && in_chunk && expected > total) || is_sentinel {
            if in_chunk {
                let decoded = decode_payload(encoding, &payload_lines.join("\n"))
                    .map_err(|e| CryptError(format!("chunk {}: {}", expected - 1, e.0)))?;
                if decoded.is_empty() {
                    return err(format!("chunk {} is empty", expected - 1));
                }
                chunk_lens.push(decoded.len());
                data.extend_from_slice(&decoded);
                payload_lines.clear();
                in_chunk = false;
            }
            if let Some((i, marker_total)) = is_marker {
                if marker_total != total {
                    return err(format!(
                        "chunk marker total {marker_total} != header chunks {total}"
                    ));
                }
                if i != expected {
                    return err(format!(
                        "chunk out of order or duplicated: expected {expected}/{total}, got {i}/{total}"
                    ));
                }
                if expected > total {
                    return err("more chunks than declared in header");
                }
                expected += 1;
                in_chunk = true;
            }
            continue;
        }
        if in_chunk {
            payload_lines.push(line);
        } else if !line.trim().is_empty() {
            return err(format!("unexpected content outside media chunks: {line:?}"));
        }
    }
    if expected != total + 1 {
        return err(format!(
            "missing media chunks: got {}, header declares {total}",
            expected - 1
        ));
    }
    // All chunks but the last must be the same length; the last no longer.
    if let Some((&first, rest)) = chunk_lens.split_first() {
        for (idx, &len) in rest.iter().enumerate() {
            let is_last = idx + 2 == chunk_lens.len();
            if (!is_last && len != first) || (is_last && len > first) {
                return err("media chunk lengths are inconsistent (truncated or spliced?)");
            }
        }
    }

    if data.len() as u64 != size {
        return err(format!(
            "media size mismatch: header declares {size} bytes, decoded {}",
            data.len()
        ));
    }
    let actual = sha256_hex(&data);
    if actual != sha256 {
        return err("media sha256 mismatch (tampered or corrupted)");
    }

    Ok(MediaBundle {
        filename,
        mime,
        sha256,
        size,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Binary fixture: every byte value, several times over — larger than
    /// any chunk size used below, so multi-chunk paths are exercised.
    fn fixture() -> Vec<u8> {
        (0..4).flat_map(|_| 0..=255u8).collect()
    }

    #[test]
    fn mime_guesses() {
        assert_eq!(mime_guess("photo.png"), "image/png");
        assert_eq!(mime_guess("photo.JPG"), "image/jpeg");
        assert_eq!(mime_guess("photo.jpeg"), "image/jpeg");
        assert_eq!(mime_guess("anim.gif"), "image/gif");
        assert_eq!(mime_guess("img.webp"), "image/webp");
        assert_eq!(mime_guess("clip.mp4"), "video/mp4");
        assert_eq!(mime_guess("clip.mov"), "video/quicktime");
        assert_eq!(mime_guess("clip.webm"), "video/webm");
        assert_eq!(mime_guess("song.mp3"), "audio/mpeg");
        assert_eq!(mime_guess("doc.pdf"), "application/pdf");
        assert_eq!(mime_guess("notes.txt"), "text/plain");
        assert_eq!(mime_guess("data.json"), "application/json");
        assert_eq!(mime_guess("archive.tar.gz"), "application/octet-stream");
        assert_eq!(mime_guess("noextension"), "application/octet-stream");
        assert_eq!(mime_guess("trailingdot."), "application/octet-stream");
    }

    #[test]
    fn media_roundtrip_all_encodings() {
        let data = fixture();
        for enc in [
            TextEncoding::Verse,
            TextEncoding::Emoji,
            TextEncoding::Base64Url,
        ] {
            // 100-byte chunks over a 1024-byte fixture: 11 chunks.
            let text = encode_media_text("clip.mp4", &data, enc, 100);
            assert!(text.starts_with("HLN-MEDIA-v1\n"), "{text}");
            assert!(text.contains("filename=clip.mp4\n"));
            assert!(text.contains("mime=video/mp4\n"));
            assert!(text.contains(&format!("size={}\n", data.len())));
            assert!(text.contains(&format!("encoding={}\n", enc.as_str())));
            assert!(text.contains("chunks=11\n"));
            assert!(text.contains("--- chunk 1/11 ---"));
            assert!(text.contains("--- chunk 11/11 ---"));

            let bundle = decode_media_text(&text).unwrap();
            assert_eq!(bundle.filename, "clip.mp4");
            assert_eq!(bundle.mime, "video/mp4");
            assert_eq!(bundle.size, data.len() as u64);
            assert_eq!(bundle.sha256, sha256_hex(&data));
            assert_eq!(bundle.sha256.len(), 64);
            assert_eq!(bundle.data, data);
        }
    }

    #[test]
    fn media_roundtrip_empty_and_default_chunk() {
        // Empty file: zero chunks, still verifiable.
        let text = encode_media_text("notes.txt", &[], TextEncoding::Base64Url, 0);
        assert!(text.contains("chunks=0"));
        let bundle = decode_media_text(&text).unwrap();
        assert_eq!(bundle.data, Vec::<u8>::new());
        assert_eq!(bundle.size, 0);
        assert_eq!(bundle.mime, "text/plain");

        // chunk_size = 0 selects the default; a small file is one chunk.
        let text = encode_media_text("data.json", b"{\"ok\":true}", TextEncoding::Emoji, 0);
        assert!(text.contains("chunks=1"));
        let bundle = decode_media_text(&text).unwrap();
        assert_eq!(bundle.data, b"{\"ok\":true}");
        assert_eq!(bundle.mime, "application/json");

        // Newlines in filenames cannot break the header.
        let text = encode_media_text("evil\nname.png", b"x", TextEncoding::Verse, 0);
        let bundle = decode_media_text(&text).unwrap();
        assert_eq!(bundle.filename, "evil_name.png");
        assert_eq!(bundle.mime, "image/png");
    }

    #[test]
    fn media_tamper_detection() {
        let data = fixture();
        let text = encode_media_text("photo.png", &data, TextEncoding::Base64Url, 256);
        assert!(decode_media_text(&text).is_ok());

        // Flip one payload character to another valid base64url character:
        // still decodable, so only the SHA-256 can catch it.
        let marker = "--- chunk 1/4 ---\n";
        let pos = text.find(marker).unwrap() + marker.len();
        let mut tampered = text.clone();
        let orig = tampered.as_bytes()[pos] as char;
        tampered.replace_range(pos..pos + 1, if orig == 'A' { "B" } else { "A" });
        assert!(decode_media_text(&tampered).is_err(), "payload tamper");

        // Tamper with the declared hash, size, and chunk count.
        let bad_hash = text.replacen("sha256=", "sha256=0", 1);
        assert!(decode_media_text(&bad_hash).is_err(), "hash tamper");
        let bad_size = text.replace(
            &format!("size={}", data.len()),
            &format!("size={}", data.len() + 1),
        );
        assert!(decode_media_text(&bad_size).is_err(), "size tamper");
        let bad_chunks = text.replace("chunks=4", "chunks=5");
        assert!(decode_media_text(&bad_chunks).is_err(), "chunk count tamper");

        // Missing final chunk (truncation).
        let truncated = &text[..text.find("--- chunk 4/4 ---").unwrap()];
        assert!(decode_media_text(truncated).is_err(), "missing chunk");

        // Reordered chunks: swap the bodies of chunk 1 and chunk 2 markers.
        let reordered = text
            .replace("--- chunk 1/4 ---", "--- chunk TMP ---")
            .replace("--- chunk 2/4 ---", "--- chunk 1/4 ---")
            .replace("--- chunk TMP ---", "--- chunk 2/4 ---");
        assert!(decode_media_text(&reordered).is_err(), "reordered chunks");

        // Duplicated chunk appended at the end.
        let chunk1_start = text.find("--- chunk 1/4 ---").unwrap();
        let chunk2_start = text.find("--- chunk 2/4 ---").unwrap();
        let duplicated = format!("{text}\n{}", &text[chunk1_start..chunk2_start]);
        assert!(decode_media_text(&duplicated).is_err(), "extra chunk");

        // Garbage / wrong magic.
        assert!(decode_media_text("hello world").is_err());
        assert!(decode_media_text("").is_err());
    }

    #[test]
    fn media_tamper_detection_verse_and_emoji() {
        let data = fixture();
        // Swap one verse word for a different valid word.
        let text = encode_media_text("song.mp3", &data, TextEncoding::Verse, 512);
        let marker = "--- chunk 1/2 ---\n";
        let pos = text.find(marker).unwrap() + marker.len();
        let first_word_end = text[pos..].find(' ').unwrap() + pos;
        let first_word = &text[pos..first_word_end];
        let replacement = if first_word == "moon" { "star" } else { "moon" };
        let tampered = format!("{}{}{}", &text[..pos], replacement, &text[first_word_end..]);
        assert!(decode_media_text(&tampered).is_err(), "verse word tamper");

        // Replace one emoji with a different valid emoji.
        let text = encode_media_text("song.mp3", &data, TextEncoding::Emoji, 512);
        let pos = text.find(marker).unwrap() + marker.len();
        let first = text[pos..].chars().next().unwrap();
        let replacement = if first == '😀' { '😁' } else { '😀' };
        let tampered = format!(
            "{}{}{}",
            &text[..pos],
            replacement,
            &text[pos + first.len_utf8()..]
        );
        assert!(decode_media_text(&tampered).is_err(), "emoji tamper");
    }
}
