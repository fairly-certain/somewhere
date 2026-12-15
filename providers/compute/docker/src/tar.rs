//! Standards-compliant POSIX ustar / PAX tar encoding and strict decoding for Docker Engine's
//! `/containers/{id}/archive` API.
//!
//! - Handles filenames longer than 100 bytes and multibyte UTF-8 via PAX extended headers
//!   (`typeflag = 'x'`, `<len> path=<name>\n`), never silently truncating a leaf name.
//! - Verifies 512-byte alignment, header checksums, octal modes (refusing special permission
//!   bits), PAX record framing, expected entry basename, single-entry cardinality, and
//!   zero-block end-of-archive termination.

use sw_compute::{Action, ProviderError, ProviderRefusal, TransferEntryKind, transfer};

/// Decoded single entry extracted from a Docker `/containers/{id}/archive` tar response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TarEntry {
    pub(crate) name: String,
    pub(crate) kind: TransferEntryKind,
    pub(crate) mode: u32,
    pub(crate) bytes: Vec<u8>,
}

fn integrity_err(machine: &str, msg: impl Into<String>) -> ProviderError {
    ProviderRefusal::new(transfer::reason::SW_TRANSFER_INTEGRITY, msg.into())
        .action(Action::EXEC)
        .resource(machine)
        .into()
}

fn unsafe_path_err(machine: &str, msg: impl Into<String>) -> ProviderError {
    ProviderRefusal::new(transfer::reason::SW_TRANSFER_PATH_UNSAFE, msg.into())
        .action(Action::EXEC)
        .resource(machine)
        .into()
}

fn format_pax_record(key: &str, value: &str) -> Vec<u8> {
    // Format: "<len> <key>=<value>\n" where <len> includes itself.
    let body_len = 1 + key.len() + 1 + value.len() + 1;
    let mut digits = 1usize;
    loop {
        let total = digits + body_len;
        let actual_digits = total.to_string().len();
        if actual_digits == digits {
            return format!("{total} {key}={value}\n").into_bytes();
        }
        digits = actual_digits;
    }
}

fn build_ustar_header(
    name: &[u8],
    mode: u32,
    size: u64,
    typeflag: u8,
) -> Result<[u8; 512], String> {
    if size > 0o77_777_777_777 {
        return Err("tar entry size exceeds ustar octal limit".into());
    }
    let mut header = [0u8; 512];
    let copy_len = name.len().min(100);
    header[..copy_len].copy_from_slice(&name[..copy_len]);
    let mode_field = format!("{:07o}\0", mode & 0o777);
    header[100..108].copy_from_slice(mode_field.as_bytes());
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_field = format!("{size:011o}\0");
    header[124..136].copy_from_slice(size_field.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].fill(b' ');
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|b| u32::from(*b)).sum();
    let checksum_field = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(checksum_field.as_bytes());
    Ok(header)
}

/// Encodes one regular file as a POSIX ustar/PAX tar archive. Emits a PAX extended header when
/// `name` exceeds 100 bytes or contains non-ASCII UTF-8 bytes so filenames never truncate.
pub(crate) fn encode_single_file_tar(
    name: &str,
    content: &[u8],
    mode: u32,
) -> Result<Vec<u8>, String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\0')
        || mode > 0o777
    {
        return Err(format!("invalid tar entry name or mode: {name:?}"));
    }
    let needs_pax = name.len() > 100 || !name.is_ascii();
    let mut out = Vec::with_capacity(2048 + content.len().next_multiple_of(512));
    if needs_pax {
        let pax_payload = format_pax_record("path", name);
        let pax_header =
            build_ustar_header(b"PaxHeaders/entry", 0o600, pax_payload.len() as u64, b'x')?;
        out.extend_from_slice(&pax_header);
        out.extend_from_slice(&pax_payload);
        let pad = pax_payload.len().next_multiple_of(512) - pax_payload.len();
        out.resize(out.len() + pad, 0);
    }
    // Safe fallback name in the ustar field when PAX carries the full path.
    let ustar_name: &[u8] = if needs_pax {
        b"pax-entry"
    } else {
        name.as_bytes()
    };
    let header = build_ustar_header(ustar_name, mode, content.len() as u64, b'0')?;
    out.extend_from_slice(&header);
    out.extend_from_slice(content);
    let pad = content.len().next_multiple_of(512) - content.len();
    out.resize(out.len() + pad + 1024, 0);
    Ok(out)
}

fn parse_octal_strict(field: &[u8]) -> Option<u64> {
    let trimmed = field
        .iter()
        .copied()
        .skip_while(|b| *b == b' ')
        .take_while(|b| *b != 0 && *b != b' ')
        .collect::<Vec<u8>>();
    if trimmed.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(&trimmed).ok()?;
    u64::from_str_radix(text, 8).ok()
}

fn verify_header_checksum(header: &[u8; 512]) -> bool {
    let Some(recorded) = parse_octal_strict(&header[148..156]) else {
        return false;
    };
    let mut unsigned_sum = 0u64;
    let mut signed_sum = 0i64;
    for (idx, &byte) in header.iter().enumerate() {
        let b = if (148..156).contains(&idx) {
            b' '
        } else {
            byte
        };
        unsigned_sum += u64::from(b);
        signed_sum += i64::from(b as i8);
    }
    recorded == unsigned_sum || (signed_sum >= 0 && recorded == signed_sum as u64)
}

fn parse_pax_records(
    payload: &[u8],
    machine: &str,
) -> Result<(Option<String>, Option<u64>), ProviderError> {
    let mut pos = 0usize;
    let mut path: Option<String> = None;
    let mut size: Option<u64> = None;
    while pos < payload.len() {
        let Some(sp) = payload[pos..].iter().position(|&b| b == b' ') else {
            return Err(integrity_err(machine, "malformed PAX record length"));
        };
        let len_str = std::str::from_utf8(&payload[pos..pos + sp])
            .map_err(|_| integrity_err(machine, "non-UTF-8 PAX record length"))?;
        let rec_len: usize = len_str
            .parse()
            .map_err(|_| integrity_err(machine, "invalid PAX record length"))?;
        if rec_len < sp + 2 || pos.saturating_add(rec_len) > payload.len() {
            return Err(integrity_err(machine, "out-of-bounds PAX record length"));
        }
        let rec = &payload[pos + sp + 1..pos + rec_len];
        if rec.last() != Some(&b'\n') {
            return Err(integrity_err(
                machine,
                "PAX record missing trailing newline",
            ));
        }
        let line = std::str::from_utf8(&rec[..rec.len() - 1])
            .map_err(|_| integrity_err(machine, "non-UTF-8 PAX record"))?;
        let Some((key, val)) = line.split_once('=') else {
            return Err(integrity_err(machine, "PAX record missing '=' separator"));
        };
        match key {
            "path" => path = Some(val.to_owned()),
            "size" => {
                let parsed = val
                    .parse::<u64>()
                    .map_err(|_| integrity_err(machine, "invalid PAX size value"))?;
                size = Some(parsed);
            }
            _ => {}
        }
        pos += rec_len;
    }
    Ok((path, size))
}

fn decode_header_name(header: &[u8; 512]) -> Option<String> {
    let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
    let name = std::str::from_utf8(&header[..name_end]).ok()?;
    let prefix_end = header[345..500].iter().position(|&b| b == 0).unwrap_or(155);
    let prefix = std::str::from_utf8(&header[345..345 + prefix_end]).ok()?;
    if prefix.is_empty() {
        Some(name.to_owned())
    } else {
        Some(format!("{prefix}/{name}"))
    }
}

/// Strictly decodes a single-entry Docker `/containers/{id}/archive` tar stream.
pub(crate) fn decode_single_entry_tar(
    raw: &[u8],
    expected_leaf: Option<&str>,
    machine: &str,
) -> Result<TarEntry, ProviderError> {
    if raw.len() < 1024 || !raw.len().is_multiple_of(512) {
        return Err(integrity_err(
            machine,
            "Docker archive is not 512-byte aligned or lacks end-of-archive blocks",
        ));
    }
    let mut pos = 0usize;
    let mut pax_path: Option<String> = None;
    let mut pax_size: Option<u64> = None;
    let mut entry: Option<TarEntry> = None;
    let mut saw_eof_blocks = false;

    while pos + 512 <= raw.len() {
        let block: &[u8; 512] = raw[pos..pos + 512]
            .try_into()
            .map_err(|_| integrity_err(machine, "short tar header block"))?;
        if block.iter().all(|&b| b == 0) {
            // Require at least two zero blocks and only zero padding thereafter.
            if pos + 1024 > raw.len() || !raw[pos..].iter().all(|&b| b == 0) {
                return Err(integrity_err(
                    machine,
                    "Docker archive has incomplete or non-zero end-of-archive padding",
                ));
            }
            saw_eof_blocks = true;
            break;
        }
        if !verify_header_checksum(block) {
            return Err(integrity_err(
                machine,
                "Docker archive tar header checksum mismatch",
            ));
        }
        pos += 512;
        let typeflag = block[156];
        let raw_mode = parse_octal_strict(&block[100..108])
            .ok_or_else(|| integrity_err(machine, "invalid octal mode in Docker archive"))?;
        let header_size = parse_octal_strict(&block[124..136])
            .ok_or_else(|| integrity_err(machine, "invalid octal size in Docker archive"))?;
        let size = pax_size.take().unwrap_or(header_size);
        let size_usize = usize::try_from(size)
            .map_err(|_| integrity_err(machine, "Docker archive entry size overflow"))?;
        let remaining = raw.len().saturating_sub(pos);
        if size_usize > remaining {
            return Err(integrity_err(
                machine,
                "truncated Docker archive entry payload",
            ));
        }
        let padded = size_usize
            .checked_next_multiple_of(512)
            .ok_or_else(|| integrity_err(machine, "Docker archive entry padding overflow"))?;
        let next_pos = pos
            .checked_add(padded)
            .filter(|&end| end <= raw.len())
            .ok_or_else(|| integrity_err(machine, "truncated Docker archive entry payload"))?;
        let payload = &raw[pos..pos + size_usize];
        pos = next_pos;

        match typeflag {
            b'x' => {
                let (p, s) = parse_pax_records(payload, machine)?;
                if p.is_some() {
                    pax_path = p;
                }
                if s.is_some() {
                    pax_size = s;
                }
            }
            b'g' => {
                let _ = parse_pax_records(payload, machine)?;
            }
            b'1' | b'2' => {
                return Err(unsafe_path_err(
                    machine,
                    "refusing symbolic or hard link in Docker archive",
                ));
            }
            b'0' | 0 | b'5' => {
                if entry.is_some() {
                    return Err(integrity_err(
                        machine,
                        "Docker single-file archive contained unexpected extra entry",
                    ));
                }
                let raw_name = pax_path
                    .take()
                    .or_else(|| decode_header_name(block))
                    .ok_or_else(|| integrity_err(machine, "non-UTF-8 tar entry name"))?;
                let clean_name = raw_name.trim_end_matches('/').trim_start_matches("./");
                if let Some(want) = expected_leaf
                    && clean_name != want
                {
                    return Err(integrity_err(
                        machine,
                        format!(
                            "Docker archive entry name {clean_name:?} did not match requested {want:?}"
                        ),
                    ));
                }
                if typeflag == b'5' {
                    entry = Some(TarEntry {
                        name: clean_name.to_owned(),
                        kind: TransferEntryKind::Directory,
                        mode: (raw_mode as u32) & 0o777,
                        bytes: Vec::new(),
                    });
                } else {
                    if raw_mode & !0o777 != 0 {
                        return Err(unsafe_path_err(
                            machine,
                            "refusing special permission bits in Docker archive entry",
                        ));
                    }
                    entry = Some(TarEntry {
                        name: clean_name.to_owned(),
                        kind: TransferEntryKind::Regular,
                        mode: raw_mode as u32,
                        bytes: payload.to_vec(),
                    });
                }
            }
            _ => {
                if entry.is_some() {
                    return Err(integrity_err(
                        machine,
                        "Docker single-file archive contained unexpected extra entry",
                    ));
                }
                entry = Some(TarEntry {
                    name: String::new(),
                    kind: TransferEntryKind::Other,
                    mode: 0,
                    bytes: Vec::new(),
                });
            }
        }
    }

    if !saw_eof_blocks {
        return Err(integrity_err(
            machine,
            "Docker archive missing end-of-archive zero blocks",
        ));
    }
    entry.ok_or_else(|| integrity_err(machine, "Docker archive contained no file entry"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_100_101_byte_and_multibyte_utf8_names_without_truncation() {
        let name_100 = "a".repeat(100);
        let name_101_a = format!("{}x", "a".repeat(100));
        let name_101_b = format!("{}y", "a".repeat(100));
        let name_utf8 = "café-文件-αβγ.bin";

        for name in [
            name_100.as_str(),
            name_101_a.as_str(),
            name_101_b.as_str(),
            name_utf8,
        ] {
            let tar = encode_single_file_tar(name, b"hello", 0o640).expect("encode");
            let decoded = decode_single_entry_tar(&tar, Some(name), "m").expect("decode");
            assert_eq!(decoded.name, name);
            assert_eq!(decoded.bytes, b"hello");
            assert_eq!(decoded.mode, 0o640);
        }

        // Shared 100-byte prefix names must NOT collide on decode verification.
        let tar_a = encode_single_file_tar(&name_101_a, b"A", 0o600).expect("encode a");
        assert!(decode_single_entry_tar(&tar_a, Some(&name_101_b), "m").is_err());
    }

    #[test]
    fn rejects_bad_checksum_malformed_pax_unexpected_name_extra_entry_and_bad_padding() {
        let valid = encode_single_file_tar("good.bin", b"ok", 0o600).expect("encode");

        // Bad checksum
        let mut bad_csum = valid.clone();
        bad_csum[0] ^= 0xff;
        assert!(decode_single_entry_tar(&bad_csum, Some("good.bin"), "m").is_err());

        // Unexpected name
        assert!(decode_single_entry_tar(&valid, Some("other.bin"), "m").is_err());

        // Non-zero trailing padding
        let mut bad_pad = valid.clone();
        let last = bad_pad.len() - 1;
        bad_pad[last] = 1;
        assert!(decode_single_entry_tar(&bad_pad, Some("good.bin"), "m").is_err());

        // Truncated end-of-archive blocks (only 512 zero bytes instead of 1024)
        let trunc = valid[..valid.len() - 512].to_vec();
        assert!(decode_single_entry_tar(&trunc, Some("good.bin"), "m").is_err());

        // Extra entry appended before EOF blocks
        let mut extra = valid[..valid.len() - 1024].to_vec();
        extra.extend_from_slice(&valid);
        assert!(decode_single_entry_tar(&extra, Some("good.bin"), "m").is_err());

        // Malformed PAX record
        let pax_hdr = build_ustar_header(b"PaxHeaders/bad", 0o600, 9, b'x').expect("hdr");
        let mut bad_pax = Vec::new();
        bad_pax.extend_from_slice(&pax_hdr);
        bad_pax.extend_from_slice(b"999 bad=\n");
        bad_pax.resize(1024 + 1024, 0);
        assert!(decode_single_entry_tar(&bad_pax, None, "m").is_err());

        // Finding L: PAX size near usize::MAX must refuse cleanly without arithmetic overflow panic.
        for huge in [usize::MAX as u64, (usize::MAX - 10) as u64, u64::MAX] {
            let rec = format_pax_record("size", &huge.to_string());
            let mut buf = Vec::new();
            let pax_h = build_ustar_header(b"PaxHeaders/huge", 0o600, rec.len() as u64, b'x')
                .expect("pax hdr");
            buf.extend_from_slice(&pax_h);
            buf.extend_from_slice(&rec);
            let pad = (512 - (rec.len() % 512)) % 512;
            buf.resize(buf.len() + pad, 0);
            let file_h = build_ustar_header(b"huge.bin", 0o600, 0, b'0').expect("file hdr");
            buf.extend_from_slice(&file_h);
            buf.resize(buf.len() + 1024, 0);
            let err = decode_single_entry_tar(&buf, Some("huge.bin"), "m")
                .expect_err("huge PAX size must fail without panic");
            assert_eq!(
                err.refusal().expect("refusal").reason,
                transfer::reason::SW_TRANSFER_INTEGRITY
            );
        }
    }
}
