//! Compile-time build identity and embedded asset index generation for `sw-client-cli-core`.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

fn emit(line: &str) {
    let mut out = std::io::stdout();
    let _ = writeln!(out, "{line}");
}

fn main() {
    emit("cargo:rerun-if-env-changed=SOMEWHERE_VERSION");
    emit("cargo:rerun-if-env-changed=SOMEWHERE_COMMIT");
    emit("cargo:rerun-if-env-changed=SOMEWHERE_BUILD_DATE");
    let rust_ver = std::env::var("CARGO_PKG_RUST_VERSION").unwrap_or_else(|_| "1.100".to_owned());
    emit(&format!(
        "cargo:rustc-env=SOMEWHERE_RUSTC_VERSION=rust{rust_ver}"
    ));

    let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let Ok(out_dir) = std::env::var("OUT_DIR") else {
        return;
    };
    let assets_root = PathBuf::from(manifest_dir).join("../cli/pkg/assets");
    let out_dir = PathBuf::from(out_dir);

    let mut generated = String::new();
    for (const_name, subdir) in [
        ("PROVISION_FILES", "provision"),
        ("RUNTIME_FILES", "runtime"),
        ("SKILLS_FILES", "skills"),
    ] {
        let dir = assets_root.join(subdir);
        emit(&format!("cargo:rerun-if-changed={}", dir.display()));
        let mut files = Vec::new();
        collect_files(&dir, &dir, &mut files);
        files.sort();
        generated.push_str(&format!(
            "/// Embedded `{subdir}/` files.\npub const {const_name}: &[(&str, &[u8])] = &[\n"
        ));
        for rel in files {
            let abs = dir.join(&rel);
            emit(&format!("cargo:rerun-if-changed={}", abs.display()));
            let abs_str = abs.to_string_lossy().replace('\\', "/");
            generated.push_str(&format!("    ({rel:?}, include_bytes!({abs_str:?})),\n"));
        }
        generated.push_str("];\n\n");
    }

    if let Ok(mut tmp) = tempfile::NamedTempFile::new_in(&out_dir) {
        let _ = tmp.write_all(generated.as_bytes());
        let _ = tmp.persist(out_dir.join("embedded_assets.rs"));
    }
}

fn collect_files(root: &Path, cur: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            emit(&format!("cargo:rerun-if-changed={}", path.display()));
            collect_files(root, &path, out);
        } else if path.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
}
