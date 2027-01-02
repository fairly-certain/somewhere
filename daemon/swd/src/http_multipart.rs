//! Streaming `multipart/form-data` request body helper for [`super::UnixClient`].

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};
use std::sync::atomic::{AtomicU64, Ordering};

use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Bytes, Frame};
use tokio::io::AsyncReadExt as _;

use super::pool::HttpBody;

/// How much of a multipart-uploaded file one frame carries (64 KiB).
const MULTIPART_CHUNK: usize = 64 << 10;

pub(super) fn multipart_boundary() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let r1 = RandomState::new().build_hasher().finish();
    let r2 = RandomState::new().build_hasher().finish();
    format!("----SwTransfer{r1:016x}{r2:016x}{seq:08x}")
}

pub(super) fn validate_multipart_names(field: &str, filename: &str) -> Result<String, String> {
    if field.is_empty()
        || field
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\\' | ';'))
    {
        return Err(format!("invalid multipart field name {field:?}"));
    }
    if filename.is_empty() || filename.chars().any(char::is_control) {
        return Err(format!("invalid multipart filename {filename:?}"));
    }
    let safe_filename: String = filename
        .chars()
        .filter(|c| !matches!(c, '"' | '\\'))
        .collect();
    if safe_filename.is_empty() {
        return Err(format!("invalid multipart filename {filename:?}"));
    }
    Ok(safe_filename)
}

enum MultipartPhase {
    Head {
        head: Bytes,
        file: tokio::fs::File,
        left: u64,
        tail: Bytes,
    },
    Body {
        file: tokio::fs::File,
        left: u64,
        tail: Bytes,
    },
    Tail(Bytes),
    Done,
}

pub(super) fn multipart_body(
    file: tokio::fs::File,
    size: u64,
    head: Vec<u8>,
    tail: Vec<u8>,
) -> HttpBody {
    let initial = MultipartPhase::Head {
        head: Bytes::from(head),
        file,
        left: size,
        tail: Bytes::from(tail),
    };
    let stream = futures_util::stream::unfold(initial, |phase| async move {
        match phase {
            MultipartPhase::Head {
                head,
                file,
                left,
                tail,
            } => Some((
                Ok(Frame::data(head)),
                MultipartPhase::Body { file, left, tail },
            )),
            MultipartPhase::Body {
                mut file,
                left,
                tail,
            } => {
                if left == 0 {
                    return Some((Ok(Frame::data(tail)), MultipartPhase::Done));
                }
                let want = usize::try_from(left)
                    .unwrap_or(MULTIPART_CHUNK)
                    .min(MULTIPART_CHUNK);
                let mut chunk = vec![0u8; want];
                match file.read(&mut chunk).await {
                    Ok(0) => Some((
                        Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "SW_TRANSFER_SOURCE_CHANGED: source file shrank during multipart upload",
                        )),
                        MultipartPhase::Done,
                    )),
                    Ok(n) => {
                        chunk.truncate(n);
                        let next_left = left.saturating_sub(n as u64);
                        let next_phase = if next_left == 0 {
                            MultipartPhase::Tail(tail)
                        } else {
                            MultipartPhase::Body {
                                file,
                                left: next_left,
                                tail,
                            }
                        };
                        Some((Ok(Frame::data(Bytes::from(chunk))), next_phase))
                    }
                    Err(e) => Some((Err(e), MultipartPhase::Done)),
                }
            }
            MultipartPhase::Tail(tail) => Some((Ok(Frame::data(tail)), MultipartPhase::Done)),
            MultipartPhase::Done => None,
        }
    });
    BodyExt::boxed(StreamBody::new(stream))
}
