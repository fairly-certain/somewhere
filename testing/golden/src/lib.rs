//! Runtime-free golden snapshot blessing and comparison helpers.
//!
//! Replaces copy-pasted `SOMEWHERE_SCHEMA_BLESS` blocks across domain families while enforcing
//! one uniform rule: blessing MUST NEVER run in CI (`CI` env var set alongside the bless var
//! panics loudly).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests write temporary golden files"
    )
)]

use std::path::{Path, PathBuf};

/// Default environment variable enabling golden blessing locally.
pub const DEFAULT_BLESS_ENV: &str = "SOMEWHERE_SCHEMA_BLESS";

/// Compares `actual` against `<manifest_dir>/<rel_path>`, or writes `<manifest_dir>/<rel_path>`
/// when `SOMEWHERE_SCHEMA_BLESS=1` is set outside CI.
///
/// Panics immediately if both `CI` and `SOMEWHERE_SCHEMA_BLESS=1` are set so CI can never
/// silently overwrite committed fixtures.
#[track_caller]
pub fn bless_or_compare(manifest_dir: &str, rel_path: &str, actual: &str, label: &str) {
    bless_or_compare_env(manifest_dir, rel_path, DEFAULT_BLESS_ENV, actual, label);
}

/// Like [`bless_or_compare`], parameterized by the bless environment variable name.
#[track_caller]
pub fn bless_or_compare_env(
    manifest_dir: &str,
    rel_path: &str,
    bless_env: &str,
    actual: &str,
    label: &str,
) {
    let bless = std::env::var(bless_env).is_ok_and(|v| v == "1");
    let in_ci = std::env::var_os("CI").is_some_and(|v| !v.is_empty());
    let path = PathBuf::from(manifest_dir).join(rel_path);
    compare_with_flags(&path, bless_env, bless, in_ci, actual, label);
}

/// Pure testable core of [`bless_or_compare_env`].
#[track_caller]
pub fn compare_with_flags(
    path: &Path,
    bless_env: &str,
    bless: bool,
    in_ci: bool,
    actual: &str,
    label: &str,
) {
    assert!(
        !(bless && in_ci),
        "refusing to bless golden fixture {} while CI is set ({bless_env}=1 is local-only)",
        path.display()
    );
    if bless {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|e| {
                panic!("create parent dir for {}: {e}", path.display());
            });
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "home(files): local-only golden snapshot blessing; refused in CI"
        )]
        std::fs::write(path, actual).unwrap_or_else(|e| {
            panic!("write golden fixture {}: {e}", path.display());
        });
        return;
    }
    let committed = std::fs::read_to_string(path).unwrap_or_default();
    assert!(
        committed == actual,
        "{label} differs from {}: set {bless_env}=1 to bless if intended\nnow:\n{actual}",
        path.display()
    );
}

/// Emits a standard `reasons` golden test comparing a family's `CLASSES` and `HINTS` against
/// `tests/reasons.json`.
#[macro_export]
macro_rules! family_reasons_test {
    ($family_label:expr, $classes:expr, $hints:expr) => {
        #[test]
        fn every_reason_class_and_hint_is_the_snapshot_committed() {
            let text = sw_verb::reasons::snapshot($classes, $hints);
            $crate::bless_or_compare(
                env!("CARGO_MANIFEST_DIR"),
                "tests/reasons.json",
                &text,
                concat!("the ", $family_label, " family's reasons"),
            );
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_passes_on_match_and_blesses_locally() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tests/sample.json");
        compare_with_flags(
            &path,
            DEFAULT_BLESS_ENV,
            true,
            false,
            "{\"a\":1}\n",
            "sample",
        );
        compare_with_flags(
            &path,
            DEFAULT_BLESS_ENV,
            false,
            false,
            "{\"a\":1}\n",
            "sample",
        );
    }

    #[test]
    #[should_panic(expected = "refusing to bless golden fixture")]
    fn planted_bless_in_ci_panics_loudly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tests/sample.json");
        compare_with_flags(
            &path,
            DEFAULT_BLESS_ENV,
            true,
            true,
            "{\"a\":1}\n",
            "sample",
        );
    }

    #[test]
    #[should_panic(expected = "differs from")]
    fn planted_drift_fails_comparison() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tests/sample.json");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, "{\"a\":1}\n").expect("write");
        compare_with_flags(
            &path,
            DEFAULT_BLESS_ENV,
            false,
            false,
            "{\"a\":2}\n",
            "sample",
        );
    }
}
