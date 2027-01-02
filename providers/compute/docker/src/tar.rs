//! Standards-compliant POSIX ustar / PAX tar encoding and strict decoding for Docker Engine's
//! `/containers/{id}/archive` API.
//!
//! - Handles filenames longer than 100 bytes and multibyte UTF-8 via PAX extended headers
//!   (`typeflag = 'x'`, `<len> path=<name>\n`), never silently truncating a leaf name.
//! - Verifies 512-byte alignment, header checksums, octal modes (refusing special permission
//!   bits), PAX record framing, expected entry basename, single-entry cardinality, and
//!   zero-block end-of-archive termination.

use std::io::{Read, Seek, SeekFrom, Write};

use sw_compute::{Action, ProviderError, ProviderRefusal, TransferEntryKind, transfer};

const STREAM_BUF_BYTES: usize = 64 * 1024;
const MAX_PAX_PAYLOAD_BYTES: u64 = 64 * 1024;

/// Decoded single entry extracted from a Docker `/containers/{id}/archive` tar response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TarEntry {
    pub(crate) name: String,
    pub(crate) kind: TransferEntryKind,
    pub(crate) mode: u32,
    pub(crate) bytes: Vec<u8>,
}

/// Indexed single entry inside a tar file on disk, enabling zero-copy range reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TarEntryIndex {
    pub(crate) name: String,
    pub(crate) kind: TransferEntryKind,
    pub(crate) mode: u32,
    pub(crate) data_offset: u64,
    pub(crate) data_len: u64,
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

fn validate_tar_entry_args(name: &str, mode: u32) -> Result<bool, String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\0')
        || mode > 0o777
    {
        return Err(format!("invalid tar entry name or mode: {name:?}"));
    }
    Ok(name.len() > 100 || !name.is_ascii())
}

fn write_zeroes(writer: &mut impl Write, mut count: u64) -> Result<(), String> {
    const ZERO_BLOCK: [u8; 1024] = [0u8; 1024];
    while count > 0 {
        let take = usize::try_from(count.min(ZERO_BLOCK.len() as u64)).unwrap_or(ZERO_BLOCK.len());
        writer
            .write_all(&ZERO_BLOCK[..take])
            .map_err(|e| format!("failed writing tar padding: {e}"))?;
        count -= take as u64;
    }
    Ok(())
}

/// Encodes one regular file as a POSIX ustar/PAX tar archive. Emits a PAX extended header when
/// `name` exceeds 100 bytes or contains non-ASCII UTF-8 bytes so filenames never truncate.
pub(crate) fn encode_single_file_tar(
    name: &str,
    content: &[u8],
    mode: u32,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(2048 + content.len().next_multiple_of(512));
    encode_single_file_tar_to_writer(
        name,
        &mut std::io::Cursor::new(content),
        content.len() as u64,
        mode,
        &mut out,
    )?;
    Ok(out)
}

/// Streams one regular file from `reader` into `writer` as a POSIX ustar/PAX tar archive
/// using a fixed 64 KiB buffer so large uploads never buffer the entire archive in RAM.
pub(crate) fn encode_single_file_tar_to_writer(
    name: &str,
    reader: &mut impl Read,
    size: u64,
    mode: u32,
    writer: &mut impl Write,
) -> Result<(), String> {
    let needs_pax = validate_tar_entry_args(name, mode)?;
    if needs_pax {
        let pax_payload = format_pax_record("path", name);
        let pax_header =
            build_ustar_header(b"PaxHeaders/entry", 0o600, pax_payload.len() as u64, b'x')?;
        writer
            .write_all(&pax_header)
            .and_then(|()| writer.write_all(&pax_payload))
            .map_err(|e| format!("failed writing tar PAX header: {e}"))?;
        let pad = pax_payload.len().next_multiple_of(512) - pax_payload.len();
        write_zeroes(writer, pad as u64)?;
    }
    // Safe fallback name in the ustar field when PAX carries the full path.
    let ustar_name: &[u8] = if needs_pax {
        b"pax-entry"
    } else {
        name.as_bytes()
    };
    let header = build_ustar_header(ustar_name, mode, size, b'0')?;
    writer
        .write_all(&header)
        .map_err(|e| format!("failed writing tar header: {e}"))?;

    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut written = 0u64;
    while written < size {
        let want = usize::try_from((size - written).min(buf.len() as u64)).unwrap_or(buf.len());
        let n = reader
            .read(&mut buf[..want])
            .map_err(|e| format!("failed reading tar source payload: {e}"))?;
        if n == 0 {
            return Err(format!(
                "tar source payload ended early ({written} < {size})"
            ));
        }
        writer
            .write_all(&buf[..n])
            .map_err(|e| format!("failed writing tar payload: {e}"))?;
        written = written.saturating_add(n as u64);
    }
    // Guard against the source growing past the verified size.
    let extra = reader
        .read(&mut buf[..1])
        .map_err(|e| format!("failed checking tar source EOF: {e}"))?;
    if extra != 0 {
        return Err("tar source payload grew past expected size".into());
    }

    let pad = (512 - (size % 512)) % 512;
    write_zeroes(writer, pad + 1024)?;
    writer
        .flush()
        .map_err(|e| format!("failed flushing tar archive: {e}"))?;
    Ok(())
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

/// Validates a single-entry Docker tar archive on disk without buffering its payload in RAM,
/// returning the entry's metadata and byte range inside the tar file.
pub(crate) fn index_single_entry_tar_file(
    file: &mut (impl Read + Seek),
    file_len: u64,
    expected_leaf: Option<&str>,
    machine: &str,
) -> Result<TarEntryIndex, ProviderError> {
    if file_len < 1024 || !file_len.is_multiple_of(512) {
        return Err(integrity_err(
            machine,
            "Docker archive is not 512-byte aligned or lacks end-of-archive blocks",
        ));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| integrity_err(machine, format!("failed seeking Docker archive: {e}")))?;

    let mut pos = 0u64;
    let mut pax_path: Option<String> = None;
    let mut pax_size: Option<u64> = None;
    let mut entry: Option<TarEntryIndex> = None;
    let mut saw_eof_blocks = false;
    let mut block = [0u8; 512];
    let mut zero_buf = vec![0u8; STREAM_BUF_BYTES];

    while pos + 512 <= file_len {
        file.seek(SeekFrom::Start(pos))
            .and_then(|_| file.read_exact(&mut block))
            .map_err(|e| {
                integrity_err(
                    machine,
                    format!("failed reading Docker archive header: {e}"),
                )
            })?;
        if block.iter().all(|&b| b == 0) {
            if pos + 1024 > file_len {
                return Err(integrity_err(
                    machine,
                    "Docker archive has incomplete end-of-archive blocks",
                ));
            }
            let mut rem = file_len - pos;
            file.seek(SeekFrom::Start(pos)).map_err(|e| {
                integrity_err(machine, format!("failed seeking Docker archive EOF: {e}"))
            })?;
            while rem > 0 {
                let want =
                    usize::try_from(rem.min(zero_buf.len() as u64)).unwrap_or(zero_buf.len());
                file.read_exact(&mut zero_buf[..want]).map_err(|e| {
                    integrity_err(machine, format!("failed reading Docker archive EOF: {e}"))
                })?;
                if zero_buf[..want].iter().any(|&b| b != 0) {
                    return Err(integrity_err(
                        machine,
                        "Docker archive has non-zero end-of-archive padding",
                    ));
                }
                rem -= want as u64;
            }
            saw_eof_blocks = true;
            break;
        }
        if !verify_header_checksum(&block) {
            return Err(integrity_err(
                machine,
                "Docker archive tar header checksum mismatch",
            ));
        }
        let data_offset = pos + 512;
        let typeflag = block[156];
        let raw_mode = parse_octal_strict(&block[100..108])
            .ok_or_else(|| integrity_err(machine, "invalid octal mode in Docker archive"))?;
        let header_size = parse_octal_strict(&block[124..136])
            .ok_or_else(|| integrity_err(machine, "invalid octal size in Docker archive"))?;
        let size = pax_size.take().unwrap_or(header_size);
        let remaining = file_len.saturating_sub(data_offset);
        if size > remaining {
            return Err(integrity_err(
                machine,
                "truncated Docker archive entry payload",
            ));
        }
        let pad = (512 - (size % 512)) % 512;
        let padded = size
            .checked_add(pad)
            .ok_or_else(|| integrity_err(machine, "Docker archive entry padding overflow"))?;
        let next_pos = data_offset
            .checked_add(padded)
            .filter(|&end| end <= file_len)
            .ok_or_else(|| integrity_err(machine, "truncated Docker archive entry payload"))?;

        match typeflag {
            b'x' | b'g' => {
                if size > MAX_PAX_PAYLOAD_BYTES {
                    return Err(integrity_err(
                        machine,
                        "Docker archive PAX header exceeds size bound",
                    ));
                }
                let mut payload = vec![0u8; size as usize];
                file.read_exact(&mut payload).map_err(|e| {
                    integrity_err(machine, format!("failed reading PAX header: {e}"))
                })?;
                let (p, s) = parse_pax_records(&payload, machine)?;
                if typeflag == b'x' {
                    if p.is_some() {
                        pax_path = p;
                    }
                    if s.is_some() {
                        pax_size = s;
                    }
                }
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
                    .or_else(|| decode_header_name(&block))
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
                    entry = Some(TarEntryIndex {
                        name: clean_name.to_owned(),
                        kind: TransferEntryKind::Directory,
                        mode: (raw_mode as u32) & 0o777,
                        data_offset,
                        data_len: 0,
                    });
                } else {
                    if raw_mode & !0o777 != 0 {
                        return Err(unsafe_path_err(
                            machine,
                            "refusing special permission bits in Docker archive entry",
                        ));
                    }
                    entry = Some(TarEntryIndex {
                        name: clean_name.to_owned(),
                        kind: TransferEntryKind::Regular,
                        mode: raw_mode as u32,
                        data_offset,
                        data_len: size,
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
                entry = Some(TarEntryIndex {
                    name: String::new(),
                    kind: TransferEntryKind::Other,
                    mode: 0,
                    data_offset,
                    data_len: 0,
                });
            }
        }
        pos = next_pos;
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

    #[test]
    fn streams_encode_and_index_single_entry_tar_file() {
        use std::io::Cursor;

        // Multi-chunk payload (> 64 KiB streaming buffer) + regular name.
        let payload: Vec<u8> = (0..(150 * 1024 + 37)).map(|i| (i % 251) as u8).collect();
        let mut tar_bytes = Vec::new();
        encode_single_file_tar_to_writer(
            "stream.bin",
            &mut Cursor::new(&payload),
            payload.len() as u64,
            0o644,
            &mut tar_bytes,
        )
        .expect("stream encode");

        let mut cursor = Cursor::new(&tar_bytes);
        let idx = index_single_entry_tar_file(
            &mut cursor,
            tar_bytes.len() as u64,
            Some("stream.bin"),
            "m",
        )
        .expect("index");
        assert_eq!(idx.name, "stream.bin");
        assert_eq!(idx.kind, TransferEntryKind::Regular);
        assert_eq!(idx.mode, 0o644);
        assert_eq!(idx.data_len, payload.len() as u64);
        let start = idx.data_offset as usize;
        assert_eq!(&tar_bytes[start..start + payload.len()], payload.as_slice());

        // Reject symlink entry, non-zero trailing EOF, wrong leaf, and early source EOF.
        assert!(
            index_single_entry_tar_file(
                &mut Cursor::new(&tar_bytes),
                tar_bytes.len() as u64,
                Some("other.bin"),
                "m"
            )
            .is_err()
        );
        let mut bad_eof = tar_bytes.clone();
        let last = bad_eof.len() - 1;
        bad_eof[last] = 7;
        assert!(
            index_single_entry_tar_file(
                &mut Cursor::new(&bad_eof),
                bad_eof.len() as u64,
                Some("stream.bin"),
                "m"
            )
            .is_err()
        );
        let mut short_out = Vec::new();
        assert!(
            encode_single_file_tar_to_writer(
                "short.bin",
                &mut Cursor::new(b"abc"),
                10,
                0o600,
                &mut short_out
            )
            .is_err()
        );
        let sym_hdr = build_ustar_header(b"link", 0o777, 0, b'2').expect("sym hdr");
        let mut sym_tar = Vec::new();
        sym_tar.extend_from_slice(&sym_hdr);
        sym_tar.resize(1536, 0);
        let err = index_single_entry_tar_file(
            &mut Cursor::new(&sym_tar),
            sym_tar.len() as u64,
            None,
            "m",
        )
        .expect_err("symlink must refuse");
        assert_eq!(
            err.refusal().expect("refusal").reason,
            transfer::reason::SW_TRANSFER_PATH_UNSAFE
        );
    }
}
