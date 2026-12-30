//! The embedded staged guest provisioning bundle (`provisioning-on-verbs.md`, decision 2): the
//! 39 scripts and guest documents under `cli/internal/assets/provision/`, embedded from one
//! source so the family and Go base construction stay identical.

use sha2::{Digest, Sha256};

/// One embedded file: its path relative to `cli/internal/assets/provision/` and raw bytes.
pub(crate) struct BundleFile {
    pub(crate) rel: &'static str,
    pub(crate) bytes: &'static [u8],
}

macro_rules! bundle_files {
    ($($rel:literal),* $(,)?) => {
        &[
            $(
                BundleFile {
                    rel: $rel,
                    bytes: include_bytes!(concat!("../../../../clients/assets/provision/", $rel)),
                },
            )*
        ]
    };
}

/// Every file under `clients/assets/provision/`, sorted lexicographically.
pub(crate) const BUNDLE_FILES: &[BundleFile] = bundle_files![
    "docs/somewhere/browser.md",
    "docs/somewhere/data-and-sandboxes.md",
    "docs/somewhere/execution.md",
    "docs/somewhere/local-services.md",
    "docs/somewhere/mobile.md",
    "docs/mailpit.md",
    "guest/apple-repository.sh",
    "guest/chrome-devtools-mcp.sh",
    "guest/guest-AGENTS.md",
    "guest/install-diagnostics.sh",
    "guest/mailpit.service",
    "guest/mailpit.sh",
    "guest/npm-routing.conf.in",
    "guest/pinned.sh",
    "guest/provision-apple.sh",
    "guest/provision.sh",
    "guest/refresh-default-repo.sh",
    "guest/sw-android-emu.sh",
    "guest/sw-android-provision.sh",
    "guest/sw-guestd.service",
    "guest/sw-ios-sim.sh",
    "guest/sw-offload-hook.sh",
    "guest/sync-agent-tools.py",
    "guest/sync-agent-tools.sh",
    "guest/sync-guides.py",
    "guest/toolchain.sh",
    "guest/toolchains.json",
    "guest/zshrc.vm",
];

/// Content digest of the embedded provisioning bundle, byte-for-byte identical to Go's
/// `machine.BundleDigest()`: non-Markdown files sorted by `"provision/<rel>"`, each hashed
/// as `"{name}\0{hex_sha256}\n"`.
pub fn bundle_digest() -> String {
    let mut files: Vec<&BundleFile> = BUNDLE_FILES
        .iter()
        .filter(|f| !f.rel.ends_with(".md"))
        .collect();
    files.sort_by_key(|f| f.rel);
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut outer = Sha256::new();
    for file in files {
        let inner = Sha256::digest(file.bytes);
        outer.update(b"provision/");
        outer.update(file.rel.as_bytes());
        outer.update(b"\0");
        for byte in inner {
            let hex = format!("{byte:02x}");
            outer.update(hex.as_bytes());
        }
        outer.update(b"\n");
    }
    let sum = outer.finalize();
    let mut out = String::with_capacity(sum.len() * 2);
    for byte in sum {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Packs every embedded provisioning file into a POSIX ustar tar archive suitable for
/// streaming to `tar -xf - -C <dest>` inside a guest. Shell scripts get mode `0755`; all
/// other files get mode `0644`.
pub(crate) fn pack_tar() -> Vec<u8> {
    let mut out = Vec::with_capacity(256 * 1024);
    for file in BUNDLE_FILES {
        let mode: u32 = if file.rel.ends_with(".sh") {
            0o755
        } else {
            0o644
        };
        write_tar_entry(&mut out, file.rel, mode, file.bytes);
    }
    // Two 512-byte zero blocks terminate a POSIX tar archive.
    out.resize(out.len() + 1024, 0);
    out
}

fn write_tar_entry(out: &mut Vec<u8>, path: &str, mode: u32, data: &[u8]) {
    let mut header = [0u8; 512];
    let name_bytes = path.as_bytes();
    assert!(
        name_bytes.len() <= 100,
        "bundle path exceeds ustar name field: {path}"
    );
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    write_octal(&mut header[100..108], u64::from(mode));
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], data.len() as u64);
    write_octal(&mut header[136..148], 0);
    // Checksum field is spaces while summing.
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let check_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(check_str.as_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
}

fn write_octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let text = format!("{value:0width$o}");
    let bytes = text.as_bytes();
    let start = bytes.len().saturating_sub(width);
    field[..width].copy_from_slice(&bytes[start..]);
    field[width] = 0;
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use super::*;

    fn collect_files(root: &Path, dir: &Path, out: &mut BTreeSet<String>) {
        for entry in std::fs::read_dir(dir).expect("read provision dir") {
            let entry = entry.expect("dir entry");
            let ft = entry.file_type().expect("file type");
            let path = entry.path();
            if ft.is_dir() {
                collect_files(root, &path, out);
            } else if ft.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .expect("relative")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel);
            }
        }
    }

    #[test]
    fn embedded_bundle_matches_every_file_on_disk() {
        let disk_root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/assets/provision");
        let mut on_disk = BTreeSet::new();
        collect_files(&disk_root, &disk_root, &mut on_disk);
        let embedded: BTreeSet<String> = BUNDLE_FILES.iter().map(|f| f.rel.to_owned()).collect();
        assert_eq!(
            embedded, on_disk,
            "BUNDLE_FILES must cover every file under clients/assets/provision/"
        );
        let digest = bundle_digest();
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        let tar = pack_tar();
        assert!(tar.len() > 2048);
        assert_eq!(tar.len() % 512, 0);
    }
}
