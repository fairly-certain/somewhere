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
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const SHT_PROGBITS: u32 = 1;
const SHT_STRTAB: u32 = 3;
const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const SHF_STRINGS: u64 = 0x20;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;

#[derive(Default)]
struct ElfFixtureSpec {
    data: u8,
    elf_type: u16,
    machine: u16,
    omit_load: bool,
    add_interp: bool,
    add_dt_needed: bool,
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
    let push_phdr =
        |phdrs: &mut Vec<[u8; 56]>, p_type: u32, p_flags: u32, p_offset: usize, p_filesz: usize| {
            let mut ph = [0u8; 56];
            ph[0..4].copy_from_slice(&p_type.to_le_bytes());
            ph[4..8].copy_from_slice(&p_flags.to_le_bytes());
            ph[8..16].copy_from_slice(&(p_offset as u64).to_le_bytes());
            ph[32..40].copy_from_slice(&(p_filesz as u64).to_le_bytes());
            phdrs.push(ph);
        };
    if !spec.omit_load {
        push_phdr(&mut phdrs, PT_LOAD, 4, 0, 0);
    }
    if spec.add_interp {
        push_phdr(&mut phdrs, PT_INTERP, 4, 0, 0);
    }

    let mut dyn_bytes = Vec::new();
    if spec.add_dt_needed {
        dyn_bytes.extend_from_slice(&DT_NEEDED.to_le_bytes());
        dyn_bytes.extend_from_slice(&1u64.to_le_bytes());
        dyn_bytes.extend_from_slice(&DT_NULL.to_le_bytes());
        dyn_bytes.extend_from_slice(&0u64.to_le_bytes());
    }
    let dyn_phdr_idx = if spec.add_dt_needed {
        let idx = phdrs.len();
        push_phdr(&mut phdrs, PT_DYNAMIC, 6, 0, dyn_bytes.len());
        Some(idx)
    } else {
        None
    };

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
    let dyn_off = shstr_off + body_len;
    if let Some(idx) = dyn_phdr_idx {
        phdrs[idx][8..16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        body_len += dyn_bytes.len();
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
    out.extend_from_slice(&dyn_bytes);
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
    verify_release_guest_agent(path, platform)
        .expect("production verify_release_guest_agent accepts built static Rust sw-guestd");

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
fn verify_release_guest_agent_rejects_dynamic_and_forged_fixtures() {
    let dir = TempDir::new().expect("tempdir");
    let cases = [
        (
            "valid amd64 PIE",
            "linux-amd64",
            ElfFixtureSpec {
                machine: EM_X86_64,
                elf_type: ET_DYN,
                ..ElfFixtureSpec::default()
            },
            None,
        ),
        (
            "valid arm64 EXEC",
            "linux-arm64",
            ElfFixtureSpec {
                machine: EM_AARCH64,
                elf_type: ET_EXEC,
                ..ElfFixtureSpec::default()
            },
            None,
        ),
        (
            "unsupported arch",
            "linux-amd64",
            ElfFixtureSpec {
                machine: EM_RISCV,
                ..ElfFixtureSpec::default()
            },
            Some("unsupported guest agent ELF architecture"),
        ),
        (
            "big endian",
            "linux-amd64",
            ElfFixtureSpec {
                data: ELFDATA2MSB,
                ..ElfFixtureSpec::default()
            },
            Some("64-bit little-endian ELF"),
        ),
        (
            "relocatable object",
            "linux-amd64",
            ElfFixtureSpec {
                elf_type: ET_REL,
                ..ElfFixtureSpec::default()
            },
            Some("ELF executable"),
        ),
        (
            "no load segment",
            "linux-amd64",
            ElfFixtureSpec {
                omit_load: true,
                ..ElfFixtureSpec::default()
            },
            Some("no loadable segment"),
        ),
        (
            "dynamic interpreter",
            "linux-amd64",
            ElfFixtureSpec {
                add_interp: true,
                ..ElfFixtureSpec::default()
            },
            Some("PT_INTERP"),
        ),
        (
            "dynamic needed entry",
            "linux-amd64",
            ElfFixtureSpec {
                add_dt_needed: true,
                ..ElfFixtureSpec::default()
            },
            Some("DT_NEEDED"),
        ),
        (
            "go binary with marker",
            "linux-amd64",
            ElfFixtureSpec {
                add_go_section: true,
                ..ElfFixtureSpec::default()
            },
            Some("unexpected Go binary"),
        ),
        (
            "missing identity section",
            "linux-amd64",
            ElfFixtureSpec {
                omit_identity: true,
                ..ElfFixtureSpec::default()
            },
            Some("missing .sw.guestd identity section"),
        ),
        (
            "wrong identity value",
            "linux-amd64",
            ElfFixtureSpec {
                identity_data: Some(b"other-app:forged:protocol=1\0".to_vec()),
                ..ElfFixtureSpec::default()
            },
            Some("unexpected guest agent identity"),
        ),
        (
            "writable identity section",
            "linux-amd64",
            ElfFixtureSpec {
                section_flags: SHF_ALLOC | SHF_WRITE,
                ..ElfFixtureSpec::default()
            },
            Some("read-only allocated data"),
        ),
        (
            "executable identity section",
            "linux-amd64",
            ElfFixtureSpec {
                section_flags: SHF_ALLOC | SHF_EXECINSTR,
                ..ElfFixtureSpec::default()
            },
            Some("read-only allocated data"),
        ),
        (
            "non-allocated identity section",
            "linux-amd64",
            ElfFixtureSpec {
                section_flags: SHF_STRINGS,
                ..ElfFixtureSpec::default()
            },
            Some("read-only allocated data"),
        ),
    ];

    for (name, platform, spec, want_err) in cases {
        let path = dir.path().join(name.replace(' ', "_"));
        fs::write(&path, build_elf64_fixture(spec)).expect("write fixture");
        let res = verify_release_guest_agent(&path, platform);
        match want_err {
            None => assert!(res.is_ok(), "{name} rejected: {res:?}"),
            Some(substr) => {
                let err = res
                    .expect_err(&format!("{name} unexpectedly accepted"))
                    .to_string();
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
        verify_release_guest_agent(&script, "linux-amd64")
            .expect_err("non-ELF accepted")
            .to_string()
            .contains("cannot read ELF")
    );
}
