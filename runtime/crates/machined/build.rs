//! Compile-time build identity and embedded installer script tracking for `sw-machined`.

use std::io::Write as _;

fn emit(line: &str) {
    let mut out = std::io::stdout();
    let _ = writeln!(out, "{line}");
}

fn main() {
    emit("cargo:rerun-if-env-changed=SOMEWHERE_VERSION");
    emit("cargo:rerun-if-env-changed=SOMEWHERE_COMMIT");
    emit("cargo:rerun-if-env-changed=SOMEWHERE_BUILD_DATE");
    emit("cargo:rerun-if-changed=../../../clients/cli/pkg/assets/host/install-runtime-linux.sh");
    emit("cargo:rerun-if-changed=../../../clients/cli/pkg/assets/host/prerequisites-linux.sh");

    let pkg = std::env::var("CARGO_PKG_RUST_VERSION").unwrap_or_else(|_| "1.100".to_owned());
    emit(&format!(
        "cargo:rustc-env=SOMEWHERE_RUSTC_VERSION=rust{pkg}"
    ));
}
