//! Archive extraction, SHA-256 hashing, and ELF/Mach-O binary verification.

use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::Path;

use flate2::read::GzDecoder;
use sha2::{Digest as _, Sha256};
use sw_client_cli_core::error::{CliError, CliResult};
use tar::Archive;

use crate::manifest::{MAX_COMPONENT_BINARY_BYTES, hex_lower, is_valid_sha256_hex};

/// Returns `<component>_<os>_<arch>.tar.gz`.
pub fn component_archive_name(component: &str, platform: &str) -> String {
    format!("{component}_{}.tar.gz", platform.replace('-', "_"))
}

/// Computes lowercase hex SHA-256 and byte length of `path`.
pub fn file_sha256_and_size(path: &Path) -> CliResult<(String, i64)> {
    let mut file = File::open(path).map_err(|e| {
        CliError::new(
            "SW_UPDATE_ASSET_MISSING",
            format!("cannot open {}", path.display()),
        )
        .with_cause(e)
    })?;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: i64 = 0;
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            CliError::new(
                "SW_UPDATE_CHECKSUM_FAILED",
                format!("cannot hash {}", path.display()),
            )
            .with_cause(e)
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(i64::try_from(n).unwrap_or(i64::MAX));
    }
    Ok((hex_lower(&hasher.finalize()), total))
}

/// Computes lowercase hex SHA-256 of `bytes`.
pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    sw_digest::sha256_hex(bytes)
}

/// Verifies `path`'s SHA-256 matches `want_hex`.
pub fn verify_file_digest(path: &Path, want_hex: &str, label: &str) -> CliResult<()> {
    let (got, _) = file_sha256_and_size(path).map_err(|e| {
        CliError::new(
            "SW_UPDATE_ASSET_MISSING",
            format!("release asset {label} is missing"),
        )
        .with_cause(e)
    })?;
    if !is_valid_sha256_hex(want_hex) || got != want_hex {
        return Err(CliError::new(
            "SW_UPDATE_CHECKSUM_MISMATCH",
            format!("checksum verification failed for {label}"),
        ));
    }
    Ok(())
}

/// Extracts the single regular `component` entry from a `.tar.gz` archive to `destination`.
pub fn extract_component(archive: &Path, component: &str, destination: &Path) -> CliResult<()> {
    let file = File::open(archive).map_err(|e| {
        CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot open release archive").with_cause(e)
    })?;
    let mut tar = Archive::new(GzDecoder::new(file));
    let mut found = false;
    for entry_res in tar.entries().map_err(|e| {
        CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot read release archive").with_cause(e)
    })? {
        let mut entry = entry_res.map_err(|e| {
            CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot read release archive").with_cause(e)
        })?;
        let name = entry
            .path()
            .ok()
            .and_then(|p| p.to_str().map(str::to_owned))
            .unwrap_or_default();
        if name != component || !entry.header().entry_type().is_file() || found {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("release archive must contain exactly one {component} binary"),
            ));
        }
        let size = entry.header().size().unwrap_or(0);
        if size == 0 || size > MAX_COMPONENT_BINARY_BYTES {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                "invalid binary size",
            ));
        }
        let parent = destination.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .map_err(|e| CliError::new("SW_UPDATE_INSTALL_FAILED", "mkdir failed").with_cause(e))?;
        let mut out = tempfile::NamedTempFile::new_in(parent).map_err(|e| {
            CliError::new("SW_UPDATE_INSTALL_FAILED", "cannot create extracted binary")
                .with_cause(e)
        })?;
        io::copy(&mut (&mut entry).take(size), &mut out).map_err(|e| {
            CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot extract binary").with_cause(e)
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(out.path(), fs::Permissions::from_mode(0o755));
        }
        out.persist_noclobber(destination).map_err(|e| {
            CliError::new(
                "SW_UPDATE_INSTALL_FAILED",
                "cannot persist extracted binary",
            )
            .with_cause(e.error)
        })?;
        found = true;
    }
    if !found {
        return Err(CliError::new(
            "SW_UPDATE_ARCHIVE_INVALID",
            format!("release archive does not contain {component}"),
        ));
    }
    Ok(())
}

/// Computes `(sha256_hex, size)` of the single `component` entry inside a `.tar.gz` archive.
pub fn archive_component_digest_and_size(
    archive: &Path,
    component: &str,
) -> CliResult<(String, i64)> {
    let file = File::open(archive).map_err(|e| {
        CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot open release archive").with_cause(e)
    })?;
    let mut tar = Archive::new(GzDecoder::new(file));
    let mut found: Option<(String, i64)> = None;
    for entry_res in tar.entries().map_err(|e| {
        CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot read release archive").with_cause(e)
    })? {
        let mut entry = entry_res.map_err(|e| {
            CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot read release archive").with_cause(e)
        })?;
        let name = entry
            .path()
            .ok()
            .and_then(|p| p.to_str().map(str::to_owned))
            .unwrap_or_default();
        if name != component || !entry.header().entry_type().is_file() || found.is_some() {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("release archive must contain exactly one {component} binary"),
            ));
        }
        let size = entry.header().size().unwrap_or(0);
        if size == 0 || size > MAX_COMPONENT_BINARY_BYTES {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                "invalid binary size",
            ));
        }
        // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        let mut limited = (&mut entry).take(size);
        loop {
            let n = limited.read(&mut buf).map_err(|e| {
                CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot hash archived binary")
                    .with_cause(e)
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total = total.saturating_add(n as u64);
        }
        if total != size {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                "truncated archived binary",
            ));
        }
        found = Some((
            hex_lower(&hasher.finalize()),
            i64::try_from(total).unwrap_or(i64::MAX),
        ));
    }
    found.ok_or_else(|| {
        CliError::new(
            "SW_UPDATE_ARCHIVE_INVALID",
            format!("archive missing {component}"),
        )
    })
}

/// Verifies executable format and CPU architecture magic headers for `platform`.
pub fn verify_architecture(path: &Path, platform: &str) -> CliResult<()> {
    let mut header = [0u8; 20];
    let n = File::open(path)
        .and_then(|mut f| f.read(&mut header))
        .map_err(|e| {
            CliError::new(
                "SW_UPDATE_BINARY_INVALID",
                format!("cannot read {}", path.display()),
            )
            .with_cause(e)
        })?;
    match platform {
        "darwin-arm64" => {
            if n < 8
                || u32::from_le_bytes([header[0], header[1], header[2], header[3]]) != 0xfeed_facf
            {
                return Err(CliError::new(
                    "SW_UPDATE_BINARY_INVALID",
                    "Darwin asset is not Mach-O",
                ));
            }
            if u32::from_le_bytes([header[4], header[5], header[6], header[7]]) != 0x0100_000c {
                return Err(CliError::new(
                    "SW_UPDATE_BINARY_MISMATCH",
                    "Darwin asset is not ARM64",
                ));
            }
        }
        "linux-amd64" | "linux-arm64" => {
            if n < 20 || &header[..4] != b"\x7fELF" {
                return Err(CliError::new(
                    "SW_UPDATE_BINARY_INVALID",
                    "Linux asset is not ELF",
                ));
            }
            let machine = if header[5] == 2 {
                u16::from_be_bytes([header[18], header[19]])
            } else {
                u16::from_le_bytes([header[18], header[19]])
            };
            let want = if platform == "linux-amd64" {
                62u16
            } else {
                183u16
            };
            if machine != want {
                return Err(CliError::new(
                    "SW_UPDATE_BINARY_MISMATCH",
                    "Linux ELF arch mismatch",
                ));
            }
        }
        _ => {
            return Err(CliError::new(
                "SW_UPDATE_PLATFORM_UNSUPPORTED",
                "unsupported platform",
            ));
        }
    }
    Ok(())
}

// Constructed at runtime so the verifier binary itself does not embed another component's
// contiguous identity marker or legacy Go command path in `.rodata`.
fn identity_marker(component: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(26 + component.len());
    out.extend_from_slice(std::hint::black_box(b"\0SW_RELEASE_IDENTITY:v1:"));
    out.extend_from_slice(std::hint::black_box(component.as_bytes()));
    out.push(0);
    out
}

fn legacy_go_path(suffix: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(36 + suffix.len());
    out.extend_from_slice(std::hint::black_box(
        b"github.com/fairly-certain/somewhere/",
    ));
    out.extend_from_slice(std::hint::black_box(suffix.as_bytes()));
    out
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn verify_binary_identity(path: &Path, component: &str, markers: &[Vec<u8>]) -> CliResult<()> {
    let bytes = read_bounded_binary(path)?;
    if markers.iter().any(|m| contains_bytes(&bytes, m)) {
        return Ok(());
    }
    Err(CliError::new(
        "SW_UPDATE_BINARY_IDENTITY_MISMATCH",
        format!(
            "release binary {} does not carry the expected {component} identity marker",
            path.display()
        ),
    ))
}

/// Verifies a release CLI binary (`somewhere`/`sw`) architecture and command identity offline.
pub fn verify_release_binary(path: &Path, platform: &str) -> CliResult<()> {
    verify_architecture(path, platform)?;
    verify_binary_identity(
        path,
        "somewhere",
        &[
            identity_marker("somewhere"),
            legacy_go_path("clients/cli/cmd/"),
        ],
    )
}

const GUEST_AGENT_IDENTITY_SECTION: &str = ".sw.guestd";
const GUEST_AGENT_IDENTITY_PAYLOAD: &[u8] = b"somewhere:sw-guestd:protocol=1";
const MAX_IDENTITY_SECTION_BYTES: usize = 4096;

const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;

fn read_u16_le(bytes: &[u8], off: usize) -> CliResult<u16> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| CliError::new("SW_UPDATE_BINARY_INVALID", "ELF header offset overflow"))?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| CliError::new("SW_UPDATE_BINARY_INVALID", "truncated ELF u16"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> CliResult<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| CliError::new("SW_UPDATE_BINARY_INVALID", "ELF header offset overflow"))?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| CliError::new("SW_UPDATE_BINARY_INVALID", "truncated ELF u32"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> CliResult<u64> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| CliError::new("SW_UPDATE_BINARY_INVALID", "ELF header offset overflow"))?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| CliError::new("SW_UPDATE_BINARY_INVALID", "truncated ELF u64"))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn elf_offset(raw: u64) -> CliResult<usize> {
    usize::try_from(raw)
        .map_err(|_| CliError::new("SW_UPDATE_BINARY_INVALID", "ELF offset overflows usize"))
}

fn elf_cstr(table: &[u8], off: usize) -> &str {
    let Some(slice) = table.get(off..) else {
        return "";
    };
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..end]).unwrap_or("")
}

fn read_bounded_binary(path: &Path) -> CliResult<Vec<u8>> {
    let file = File::open(path).map_err(|e| {
        CliError::new(
            "SW_UPDATE_BINARY_INVALID",
            format!("cannot read {}", path.display()),
        )
        .with_cause(e)
    })?;
    let max_read = MAX_COMPONENT_BINARY_BYTES.saturating_add(1);
    let mut bytes = Vec::new();
    file.take(max_read).read_to_end(&mut bytes).map_err(|e| {
        CliError::new(
            "SW_UPDATE_BINARY_INVALID",
            format!("cannot read {}", path.display()),
        )
        .with_cause(e)
    })?;
    if bytes.len() as u64 > MAX_COMPONENT_BINARY_BYTES {
        return Err(CliError::new(
            "SW_UPDATE_BINARY_INVALID",
            "guest agent binary exceeds maximum allowed size",
        ));
    }
    Ok(bytes)
}

/// Strict pure-Rust verifier for a static Linux ELF64 `sw-guestd` artifact.
fn verify_static_guest_agent_elf(path: &Path, platform: &str) -> CliResult<()> {
    let bytes = read_bounded_binary(path)?;
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return Err(CliError::new(
            "SW_UPDATE_BINARY_INVALID",
            "cannot read ELF guest agent binary",
        ));
    }
    if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return Err(CliError::new(
            "SW_UPDATE_BINARY_INVALID",
            "guest agent must be a 64-bit little-endian ELF binary",
        ));
    }
    let e_type = read_u16_le(&bytes, 16)?;
    let e_machine = read_u16_le(&bytes, 18)?;
    if e_machine != EM_X86_64 && e_machine != EM_AARCH64 {
        return Err(CliError::new(
            "SW_UPDATE_BINARY_MISMATCH",
            format!("unsupported guest agent ELF architecture {e_machine}"),
        ));
    }
    let want_machine = if platform == "linux-amd64" {
        EM_X86_64
    } else {
        EM_AARCH64
    };
    if e_machine != want_machine {
        return Err(CliError::new(
            "SW_UPDATE_BINARY_MISMATCH",
            "Linux ELF arch mismatch",
        ));
    }
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err(CliError::new(
            "SW_UPDATE_BINARY_INVALID",
            format!("guest agent must be an ELF executable (got type={e_type})"),
        ));
    }

    let e_phoff = elf_offset(read_u64_le(&bytes, 32)?)?;
    let e_shoff = elf_offset(read_u64_le(&bytes, 40)?)?;
    let e_phentsize = usize::from(read_u16_le(&bytes, 54)?);
    let e_phnum = usize::from(read_u16_le(&bytes, 56)?);
    let e_shentsize = usize::from(read_u16_le(&bytes, 58)?);
    let e_shnum = usize::from(read_u16_le(&bytes, 60)?);
    let e_shstrndx = usize::from(read_u16_le(&bytes, 62)?);

    let mut has_load = false;
    for i in 0..e_phnum {
        let base = i
            .checked_mul(e_phentsize)
            .and_then(|off| e_phoff.checked_add(off))
            .ok_or_else(|| CliError::new("SW_UPDATE_BINARY_INVALID", "ELF phdr overflow"))?;
        match read_u32_le(&bytes, base)? {
            PT_LOAD => has_load = true,
            PT_INTERP => {
                return Err(CliError::new(
                    "SW_UPDATE_BINARY_INVALID",
                    "guest agent must be statically linked (found PT_INTERP)",
                ));
            }
            PT_DYNAMIC => {
                let dyn_off = elf_offset(read_u64_le(&bytes, base + 8)?)?;
                let dyn_filesz = elf_offset(read_u64_le(&bytes, base + 32)?)?;
                let dyn_end = dyn_off.checked_add(dyn_filesz).ok_or_else(|| {
                    CliError::new("SW_UPDATE_BINARY_INVALID", "ELF PT_DYNAMIC overflow")
                })?;
                if dyn_end > bytes.len() {
                    return Err(CliError::new(
                        "SW_UPDATE_BINARY_INVALID",
                        "truncated ELF PT_DYNAMIC segment",
                    ));
                }
                let mut cursor = dyn_off;
                while cursor.saturating_add(16) <= dyn_end {
                    let tag = read_u64_le(&bytes, cursor)?;
                    if tag == DT_NULL {
                        break;
                    }
                    if tag == DT_NEEDED {
                        return Err(CliError::new(
                            "SW_UPDATE_BINARY_INVALID",
                            "guest agent must be statically linked (found DT_NEEDED)",
                        ));
                    }
                    cursor += 16;
                }
            }
            _ => {}
        }
    }
    if !has_load {
        return Err(CliError::new(
            "SW_UPDATE_BINARY_INVALID",
            "guest agent ELF binary has no loadable segment",
        ));
    }

    if e_shnum == 0 || e_shstrndx >= e_shnum {
        return Err(CliError::new(
            "SW_UPDATE_BINARY_INVALID",
            "invalid ELF section string table index",
        ));
    }
    let shstr_base = e_shstrndx
        .checked_mul(e_shentsize)
        .and_then(|off| e_shoff.checked_add(off))
        .ok_or_else(|| CliError::new("SW_UPDATE_BINARY_INVALID", "ELF shdr overflow"))?;
    let shstr_off = elf_offset(read_u64_le(&bytes, shstr_base + 24)?)?;
    let shstr_size = elf_offset(read_u64_le(&bytes, shstr_base + 32)?)?;
    let shstr_end = shstr_off
        .checked_add(shstr_size)
        .ok_or_else(|| CliError::new("SW_UPDATE_BINARY_INVALID", "ELF .shstrtab overflow"))?;
    let shstr = bytes
        .get(shstr_off..shstr_end)
        .ok_or_else(|| CliError::new("SW_UPDATE_BINARY_INVALID", "truncated .shstrtab"))?;

    let mut identity_found = false;
    for i in 0..e_shnum {
        let base = i
            .checked_mul(e_shentsize)
            .and_then(|off| e_shoff.checked_add(off))
            .ok_or_else(|| CliError::new("SW_UPDATE_BINARY_INVALID", "ELF shdr overflow"))?;
        let name_off = usize::try_from(read_u32_le(&bytes, base)?).unwrap_or(usize::MAX);
        let name = elf_cstr(shstr, name_off);
        if name == ".go.buildinfo" || name == ".gopclntab" {
            return Err(CliError::new(
                "SW_UPDATE_BINARY_INVALID",
                "unexpected Go binary; expected Rust sw-guestd",
            ));
        }
        if name == GUEST_AGENT_IDENTITY_SECTION {
            let flags = read_u64_le(&bytes, base + 8)?;
            if flags & SHF_ALLOC == 0 || flags & (SHF_WRITE | SHF_EXECINSTR) != 0 {
                return Err(CliError::new(
                    "SW_UPDATE_BINARY_INVALID",
                    format!(
                        "{GUEST_AGENT_IDENTITY_SECTION} identity section must be read-only allocated data"
                    ),
                ));
            }
            let off = elf_offset(read_u64_le(&bytes, base + 24)?)?;
            let size = elf_offset(read_u64_le(&bytes, base + 32)?)?;
            if size == 0 || size > MAX_IDENTITY_SECTION_BYTES {
                return Err(CliError::new(
                    "SW_UPDATE_BINARY_INVALID",
                    format!(
                        "{GUEST_AGENT_IDENTITY_SECTION} identity section has invalid size {size}"
                    ),
                ));
            }
            let end = off.checked_add(size).ok_or_else(|| {
                CliError::new("SW_UPDATE_BINARY_INVALID", "identity section overflow")
            })?;
            let data = bytes.get(off..end).ok_or_else(|| {
                CliError::new("SW_UPDATE_BINARY_INVALID", "truncated identity section")
            })?;
            let trimmed = match data.iter().rposition(|&b| b != 0) {
                Some(idx) => &data[..=idx],
                None => &[],
            };
            if !data.ends_with(&[0]) || trimmed != GUEST_AGENT_IDENTITY_PAYLOAD {
                return Err(CliError::new(
                    "SW_UPDATE_BINARY_INVALID",
                    format!(
                        "unexpected guest agent identity {:?}",
                        String::from_utf8_lossy(trimmed)
                    ),
                ));
            }
            identity_found = true;
        }
    }
    if !identity_found {
        return Err(CliError::new(
            "SW_UPDATE_BINARY_INVALID",
            format!("missing {GUEST_AGENT_IDENTITY_SECTION} identity section"),
        ));
    }
    Ok(())
}

/// Verifies a Linux guest control agent (`sw-guestd`).
pub fn verify_release_guest_agent(path: &Path, platform: &str) -> CliResult<()> {
    if platform != "linux-amd64" && platform != "linux-arm64" {
        return Err(CliError::new(
            "SW_AGENT_PLATFORM_UNSUPPORTED",
            "guest control artifacts require Linux amd64 or arm64",
        ));
    }
    verify_static_guest_agent_elf(path, platform)
}

/// Verifies any host release component (`somewhere`, `sw`, `sw-guestd`, or companions).
pub fn verify_release_component(path: &Path, platform: &str, component: &str) -> CliResult<()> {
    match component {
        "somewhere" | "sw" => verify_release_binary(path, platform),
        "sw-guestd" => verify_release_guest_agent(path, platform),
        "sw-machined" => {
            verify_architecture(path, platform)?;
            verify_binary_identity(
                path,
                component,
                &[
                    identity_marker("sw-machined"),
                    legacy_go_path("runtime/cmd/sw-machined"),
                ],
            )
        }
        "sw-netd" => {
            verify_architecture(path, platform)?;
            verify_binary_identity(path, component, &[legacy_go_path("runtime/cmd/sw-netd")])
        }
        "sw-vpnd" => {
            verify_architecture(path, platform)?;
            verify_binary_identity(path, component, &[legacy_go_path("runtime/cmd/sw-vpnd")])
        }
        _ => verify_architecture(path, platform),
    }
}
