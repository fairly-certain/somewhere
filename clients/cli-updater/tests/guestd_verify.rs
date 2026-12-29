//! Verification tests for the static musl `sw-guestd` binary (ported from Go's
//! `TestVerifyGuestAgentFile*` in `clients/cli/pkg/version/binary_test.go`).
#![allow(
    clippy::disallowed_methods,
    reason = "integration test writes temp fixtures and invokes sw-guestd --version directly"
)]

use std::fs;
use std::path::Path;
use std::process::Command;

use sw_client_cli_updater::verify_release_guest_agent;
use tempfile::TempDir;

const EXTERNAL_AGENT_ENV: &str = "SOMEWHERE_GUESTD_BINARY";
const IDENTITY_SECTION: &str = ".sw.guestd";
const IDENTITY_PAYLOAD: &[u8] = b"somewhere:sw-guestd:protocol=1";

const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;
const ET_REL: u16 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const EM_RISCV: u16 = 243;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_DYNAMIC: u32 = 2;
const SHT_PROGBITS: u32 = 1;
const SHT_STRTAB: u32 = 3;
const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const SHF_STRINGS: u64 = 0x20;

fn read_u16(bytes: &[u8], off: usize) -> Result<u16, String> {
    let slice = bytes
        .get(off..off + 2)
        .ok_or_else(|| "truncated ELF u16".to_owned())?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, String> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or_else(|| "truncated ELF u32".to_owned())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(bytes: &[u8], off: usize) -> Result<u64, String> {
    let slice = bytes
        .get(off..off + 8)
        .ok_or_else(|| "truncated ELF u64".to_owned())?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn cstr_at(table: &[u8], off: usize) -> &str {
    let Some(slice) = table.get(off..) else {
        return "";
    };
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..end]).unwrap_or("")
}

/// Strict static Linux ELF64 verifier matching Go's `version.VerifyGuestAgentFile`.
fn verify_static_guest_agent_elf(path: &Path) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return Err("cannot read ELF guest agent binary".to_owned());
    }
    if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return Err("guest agent must be a 64-bit little-endian ELF binary".to_owned());
    }
    let e_type = read_u16(&bytes, 16)?;
    let e_machine = read_u16(&bytes, 18)?;
    if e_machine != EM_X86_64 && e_machine != EM_AARCH64 {
        return Err(format!(
            "unsupported guest agent ELF architecture {e_machine}"
        ));
    }
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err(format!(
            "guest agent must be an ELF executable (got type={e_type})"
        ));
    }

    let e_phoff = read_u64(&bytes, 32)? as usize;
    let e_shoff = read_u64(&bytes, 40)? as usize;
    let e_phentsize = read_u16(&bytes, 54)? as usize;
    let e_phnum = read_u16(&bytes, 56)? as usize;
    let e_shentsize = read_u16(&bytes, 58)? as usize;
    let e_shnum = read_u16(&bytes, 60)? as usize;
    let e_shstrndx = read_u16(&bytes, 62)? as usize;

    let mut has_load = false;
    for i in 0..e_phnum {
        let base = e_phoff + i * e_phentsize;
        let p_type = read_u32(&bytes, base)?;
        match p_type {
            PT_LOAD => has_load = true,
            PT_INTERP => {
                return Err("guest agent must be statically linked (found PT_INTERP)".into());
            }
            _ => {}
        }
    }
    if !has_load {
        return Err("guest agent ELF binary has no loadable segment".to_owned());
    }

    // Check section headers for Go buildinfo, dynamic needed entries, and `.sw.guestd`.
    if e_shstrndx >= e_shnum {
        return Err("invalid ELF section string table index".to_owned());
    }
    let shstr_base = e_shoff + e_shstrndx * e_shentsize;
    let shstr_off = read_u64(&bytes, shstr_base + 24)? as usize;
    let shstr_size = read_u64(&bytes, shstr_base + 32)? as usize;
    let shstr = bytes
        .get(shstr_off..shstr_off + shstr_size)
        .ok_or_else(|| "truncated .shstrtab".to_owned())?;

    let mut identity_found = false;
    for i in 0..e_shnum {
        let base = e_shoff + i * e_shentsize;
        let name_off = read_u32(&bytes, base)? as usize;
        let name = cstr_at(shstr, name_off);
        if name == ".go.buildinfo" || name == ".gopclntab" {
            return Err("unexpected Go binary; expected Rust sw-guestd".to_owned());
        }
        if name == IDENTITY_SECTION {
            let flags = read_u64(&bytes, base + 8)?;
            if flags & SHF_ALLOC == 0 || flags & (SHF_WRITE | SHF_EXECINSTR) != 0 {
                return Err(format!(
                    "{IDENTITY_SECTION} identity section must be read-only allocated data"
                ));
            }
            let off = read_u64(&bytes, base + 24)? as usize;
            let size = read_u64(&bytes, base + 32)? as usize;
            if size == 0 || size > 4096 {
                return Err(format!(
                    "{IDENTITY_SECTION} identity section has invalid size {size}"
                ));
            }
            let data = bytes
                .get(off..off + size)
                .ok_or_else(|| "truncated identity section".to_owned())?;
            let trimmed = match data.iter().rposition(|&b| b != 0) {
                Some(idx) => &data[..=idx],
                None => &[],
            };
            if trimmed != IDENTITY_PAYLOAD {
                return Err(format!(
                    "unexpected guest agent identity {:?}",
                    String::from_utf8_lossy(trimmed)
                ));
            }
            identity_found = true;
        }
    }
    if !identity_found {
        return Err(format!("missing {IDENTITY_SECTION} identity section"));
    }

    // Reject DT_NEEDED entries in PT_DYNAMIC if present.
    for i in 0..e_phnum {
        let base = e_phoff + i * e_phentsize;
        if read_u32(&bytes, base)? == PT_DYNAMIC {
            let off = read_u64(&bytes, base + 8)? as usize;
            let filesz = read_u64(&bytes, base + 32)? as usize;
            let mut cursor = off;
            while cursor + 16 <= off + filesz {
                let tag = read_u64(&bytes, cursor)?;
                if tag == 0 {
                    break;
                }
                if tag == 1 {
                    return Err(
                        "guest agent must be statically linked (found DT_NEEDED)".to_owned()
                    );
                }
                cursor += 16;
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct ElfFixtureSpec {
    data: u8,
    elf_type: u16,
    machine: u16,
    omit_load: bool,
    add_interp: bool,
    add_go_section: bool,
    omit_identity: bool,
    identity_data: Option<Vec<u8>>,
    section_flags: u64,
}

fn build_elf64_fixture(spec: ElfFixtureSpec) -> Vec<u8> {
    let data = if spec.data == 0 {
        ELFDATA2LSB
    } else {
        spec.data
    };
    let elf_type = if spec.elf_type == 0 {
        ET_DYN
    } else {
        spec.elf_type
    };
    let machine = if spec.machine == 0 {
        EM_X86_64
    } else {
        spec.machine
    };
    let flags = if spec.section_flags == 0 {
        SHF_ALLOC
    } else {
        spec.section_flags
    };
    let id_data = spec
        .identity_data
        .unwrap_or_else(|| [IDENTITY_PAYLOAD, &[0]].concat());

    let mut phdrs: Vec<[u8; 56]> = Vec::new();
    let push_phdr = |phdrs: &mut Vec<[u8; 56]>, p_type: u32, p_flags: u32| {
        let mut ph = [0u8; 56];
        ph[0..4].copy_from_slice(&p_type.to_le_bytes());
        ph[4..8].copy_from_slice(&p_flags.to_le_bytes());
        phdrs.push(ph);
    };
    if !spec.omit_load {
        push_phdr(&mut phdrs, PT_LOAD, 4);
    }
    if spec.add_interp {
        push_phdr(&mut phdrs, PT_INTERP, 4);
    }

    let mut shstrtab = vec![0u8];
    let mut add_name = |name: &str| -> u32 {
        let off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(name.as_bytes());
        shstrtab.push(0);
        off
    };
    let shstr_name = add_name(".shstrtab");
    let id_name = if !spec.omit_identity {
        add_name(IDENTITY_SECTION)
    } else {
        0
    };
    let go_name = if spec.add_go_section {
        add_name(".go.buildinfo")
    } else {
        0
    };

    let phoff = 64usize;
    let data_start = phoff + phdrs.len() * 56;
    let shstr_off = data_start;
    let id_off = shstr_off + shstrtab.len();
    let mut body_len = shstrtab.len();
    if !spec.omit_identity {
        body_len += id_data.len();
    }
    let go_data = b"go";
    let go_off = shstr_off + body_len;
    if spec.add_go_section {
        body_len += go_data.len();
    }
    let shoff = data_start + body_len;

    let mut shdrs: Vec<[u8; 64]> = vec![[0u8; 64]];
    let push_shdr = |shdrs: &mut Vec<[u8; 64]>,
                     name: u32,
                     s_type: u32,
                     s_flags: u64,
                     off: usize,
                     size: usize| {
        let mut sh = [0u8; 64];
        sh[0..4].copy_from_slice(&name.to_le_bytes());
        sh[4..8].copy_from_slice(&s_type.to_le_bytes());
        sh[8..16].copy_from_slice(&s_flags.to_le_bytes());
        sh[24..32].copy_from_slice(&(off as u64).to_le_bytes());
        sh[32..40].copy_from_slice(&(size as u64).to_le_bytes());
        sh[48..56].copy_from_slice(&1u64.to_le_bytes());
        shdrs.push(sh);
    };
    push_shdr(
        &mut shdrs,
        shstr_name,
        SHT_STRTAB,
        0,
        shstr_off,
        shstrtab.len(),
    );
    if !spec.omit_identity {
        push_shdr(
            &mut shdrs,
            id_name,
            SHT_PROGBITS,
            flags,
            id_off,
            id_data.len(),
        );
    }
    if spec.add_go_section {
        push_shdr(
            &mut shdrs,
            go_name,
            SHT_PROGBITS,
            SHF_ALLOC,
            go_off,
            go_data.len(),
        );
    }

    let mut hdr = [0u8; 64];
    hdr[0..4].copy_from_slice(b"\x7fELF");
    hdr[4] = ELFCLASS64;
    hdr[5] = data;
    hdr[6] = 1;
    hdr[16..18].copy_from_slice(&elf_type.to_le_bytes());
    hdr[18..20].copy_from_slice(&machine.to_le_bytes());
    hdr[20..24].copy_from_slice(&1u32.to_le_bytes());
    hdr[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    hdr[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    hdr[52..54].copy_from_slice(&64u16.to_le_bytes());
    hdr[54..56].copy_from_slice(&56u16.to_le_bytes());
    hdr[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
    hdr[58..60].copy_from_slice(&64u16.to_le_bytes());
    hdr[60..62].copy_from_slice(&(shdrs.len() as u16).to_le_bytes());
    hdr[62..64].copy_from_slice(&1u16.to_le_bytes());

    let mut out = Vec::new();
    out.extend_from_slice(&hdr);
    for ph in &phdrs {
        out.extend_from_slice(ph);
    }
    out.extend_from_slice(&shstrtab);
    if !spec.omit_identity {
        out.extend_from_slice(&id_data);
    }
    if spec.add_go_section {
        out.extend_from_slice(go_data);
    }
    for sh in &shdrs {
        out.extend_from_slice(sh);
    }
    out
}

#[test]
fn built_guestd_passes_updater_verification_and_reports_version_json() {
    let Ok(raw) = std::env::var(EXTERNAL_AGENT_ENV) else {
        return;
    };
    let binary = raw.trim();
    if binary.is_empty() {
        return;
    }
    let path = Path::new(binary);
    assert!(
        path.is_file(),
        "{EXTERNAL_AGENT_ENV} points to missing binary: {}",
        path.display()
    );

    let platform = if cfg!(target_arch = "aarch64") {
        "linux-arm64"
    } else {
        "linux-amd64"
    };
    verify_release_guest_agent(path, platform).expect("updater accepts built sw-guestd");
    verify_static_guest_agent_elf(path).expect("built sw-guestd is a valid static Rust ELF64");

    let out = Command::new(path)
        .arg("--version")
        .output()
        .expect("run sw-guestd --version");
    assert!(
        out.status.success(),
        "sw-guestd --version failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let val: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse sw-guestd --version JSON");
    assert_eq!(val["product"], "somewhere");
    assert_eq!(val["command"], "sw-guestd");
    assert_eq!(val["protocol"], 1);
    assert_eq!(val["os"], "linux");
    assert!(
        val["version"].as_str().is_some_and(|v| !v.is_empty()),
        "missing version field: {val}"
    );
}

#[test]
fn verify_release_guest_agent_rejects_non_elf_wrong_arch_and_non_linux() {
    let dir = TempDir::new().expect("tempdir");

    let script = dir.path().join("script");
    fs::write(&script, b"#!/bin/sh\necho hi\n").expect("write script");
    assert!(verify_release_guest_agent(&script, "linux-amd64").is_err());

    let arm64 = dir.path().join("arm64");
    fs::write(
        &arm64,
        build_elf64_fixture(ElfFixtureSpec {
            machine: EM_AARCH64,
            elf_type: ET_EXEC,
            ..ElfFixtureSpec::default()
        }),
    )
    .expect("write arm64 fixture");
    assert!(verify_release_guest_agent(&arm64, "linux-arm64").is_ok());
    assert!(verify_release_guest_agent(&arm64, "linux-amd64").is_err());
    assert!(verify_release_guest_agent(&arm64, "darwin-arm64").is_err());
}

#[test]
fn static_guest_agent_elf_validator_rejects_dynamic_and_forged_fixtures() {
    let dir = TempDir::new().expect("tempdir");
    let cases = [
        (
            "valid amd64 PIE",
            ElfFixtureSpec {
                machine: EM_X86_64,
                elf_type: ET_DYN,
                ..ElfFixtureSpec::default()
            },
            None,
        ),
        (
            "valid arm64 EXEC",
            ElfFixtureSpec {
                machine: EM_AARCH64,
                elf_type: ET_EXEC,
                ..ElfFixtureSpec::default()
            },
            None,
        ),
        (
            "unsupported arch",
            ElfFixtureSpec {
                machine: EM_RISCV,
                ..ElfFixtureSpec::default()
            },
            Some("unsupported guest agent ELF architecture"),
        ),
        (
            "big endian",
            ElfFixtureSpec {
                data: ELFDATA2MSB,
                ..ElfFixtureSpec::default()
            },
            Some("64-bit little-endian ELF"),
        ),
        (
            "relocatable object",
            ElfFixtureSpec {
                elf_type: ET_REL,
                ..ElfFixtureSpec::default()
            },
            Some("ELF executable"),
        ),
        (
            "no load segment",
            ElfFixtureSpec {
                omit_load: true,
                ..ElfFixtureSpec::default()
            },
            Some("no loadable segment"),
        ),
        (
            "dynamic interpreter",
            ElfFixtureSpec {
                add_interp: true,
                ..ElfFixtureSpec::default()
            },
            Some("PT_INTERP"),
        ),
        (
            "go binary with marker",
            ElfFixtureSpec {
                add_go_section: true,
                ..ElfFixtureSpec::default()
            },
            Some("unexpected Go binary"),
        ),
        (
            "missing identity section",
            ElfFixtureSpec {
                omit_identity: true,
                ..ElfFixtureSpec::default()
            },
            Some("missing .sw.guestd identity section"),
        ),
        (
            "wrong identity value",
            ElfFixtureSpec {
                identity_data: Some(b"other-app:forged:protocol=1\0".to_vec()),
                ..ElfFixtureSpec::default()
            },
            Some("unexpected guest agent identity"),
        ),
        (
            "writable identity section",
            ElfFixtureSpec {
                section_flags: SHF_ALLOC | SHF_WRITE,
                ..ElfFixtureSpec::default()
            },
            Some("read-only allocated data"),
        ),
        (
            "executable identity section",
            ElfFixtureSpec {
                section_flags: SHF_ALLOC | SHF_EXECINSTR,
                ..ElfFixtureSpec::default()
            },
            Some("read-only allocated data"),
        ),
        (
            "non-allocated identity section",
            ElfFixtureSpec {
                section_flags: SHF_STRINGS,
                ..ElfFixtureSpec::default()
            },
            Some("read-only allocated data"),
        ),
    ];

    for (name, spec, want_err) in cases {
        let path = dir.path().join(name.replace(' ', "_"));
        fs::write(&path, build_elf64_fixture(spec)).expect("write fixture");
        let res = verify_static_guest_agent_elf(&path);
        match want_err {
            None => assert!(res.is_ok(), "{name} rejected: {res:?}"),
            Some(substr) => {
                let err = res.expect_err(&format!("{name} unexpectedly accepted"));
                assert!(
                    err.contains(substr),
                    "{name}: got {err:?}, want substring {substr:?}"
                );
            }
        }
    }

    let script = dir.path().join("script");
    fs::write(&script, b"#!/bin/sh\necho hi\n").expect("write script");
    assert!(
        verify_static_guest_agent_elf(&script)
            .expect_err("non-ELF accepted")
            .contains("cannot read ELF")
    );
}
