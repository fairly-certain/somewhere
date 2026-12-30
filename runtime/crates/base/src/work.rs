//! Public base build work manifests, reviews, and file SHA-256 verification
//! (`runtime/internal/basework`).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sw_machined_core::fs::{sha256_hex, strictfile::validate_relative_name};
use sw_machined_core::{CoreError, CoreResult};

use crate::{
    is_guest_user, is_id32, is_platform, is_positive_u64_str, is_safe_kernel_release,
    is_sha256_hex, is_uuid_lower,
};

pub const MAX_WORK_METADATA_BYTES: usize = 8 << 20;
pub const MAX_WORK_RECEIPT_BYTES: usize = 1 << 20;
pub const MAX_WORK_FILE_BYTES: i64 = 8 << 30;
pub const MAX_WORK_TOTAL_BYTES: i64 = 33 << 30;
pub const BUILDER_PROFILE: &str = "reusable-application-v1";
pub const REQUIRED_WORK_FILES: &[&str] = &[
    "plan/build-plan.json",
    "inputs/inputs.json",
    "inputs/input-plan.json",
    "inputs/provision.tar",
];

/// Opaque bounded public approval bytes (`basework.Inputs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildWorkInputs {
    pub sha256: String,
    pub payload: Vec<u8>,
}

impl BuildWorkInputs {
    pub fn from_payload(payload: Vec<u8>) -> CoreResult<Self> {
        let sha256 = sha256_hex(&payload);
        let inputs = Self { sha256, payload };
        inputs.validate()?;
        Ok(inputs)
    }

    pub fn validate(&self) -> CoreResult<()> {
        if self.payload.is_empty()
            || self.payload.len() > MAX_WORK_METADATA_BYTES
            || !is_sha256_hex(&self.sha256)
            || sha256_hex(&self.payload) != self.sha256
        {
            return Err(CoreError::invalid(
                "SW_WORK_INPUTS_INVALID",
                "public build work inputs differ from their approved digest",
            ));
        }
        Ok(())
    }
}

/// Guest/root target binding for build work (`basework.Target`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildWorkTarget {
    pub machine_id: String,
    pub root_id: String,
    pub root_guid: String,
    pub guest_user: String,
    pub guest_machine_id: String,
    pub kernel_release: String,
    pub platform: String,
    pub url_host: String,
    pub host_alias: String,
}

impl BuildWorkTarget {
    pub fn validate(&self) -> CoreResult<()> {
        if !is_id32(&self.machine_id)
            || !is_id32(&self.root_id)
            || !is_id32(&self.guest_machine_id)
            || !is_positive_u64_str(&self.root_guid)
            || !is_guest_user(&self.guest_user)
            || !is_safe_kernel_release(&self.kernel_release)
            || !is_platform(&self.platform)
        {
            return Err(CoreError::invalid(
                "SW_WORK_TARGET_INVALID",
                "invalid public build work target",
            ));
        }
        Ok(())
    }
}

/// One declared input file inside a build work manifest (`basework.File`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildWorkFile {
    pub name: String,
    pub bytes: i64,
    pub sha256: String,
}

impl BuildWorkFile {
    pub fn validate(&self) -> CoreResult<()> {
        validate_relative_name(&self.name)?;
        if self.name.contains(['\\', '\0', '\r', '\n'])
            || !self.name.starts_with("inputs/") && self.name != "plan/build-plan.json"
            || self.name.matches('/').count() != 1
            || self.bytes <= 0
            || self.bytes > MAX_WORK_FILE_BYTES
            || !is_sha256_hex(&self.sha256)
        {
            return Err(CoreError::invalid(
                "SW_WORK_FILE_INVALID",
                format!(
                    "build work file {:?} has invalid name, size, or digest",
                    self.name
                ),
            ));
        }
        Ok(())
    }
}

/// Public build work manifest describing exact file inventory and target binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildWorkManifest {
    pub schema: u32,
    pub build_id: String,
    pub inputs_sha256: String,
    pub build_sha256: String,
    pub source_sha256: String,
    pub companion_sha256: String,
    pub target: BuildWorkTarget,
    pub files: Vec<BuildWorkFile>,
    pub total_bytes: i64,
}

impl BuildWorkManifest {
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema != 1
            || !is_id32(&self.build_id)
            || !is_sha256_hex(&self.inputs_sha256)
            || !is_sha256_hex(&self.build_sha256)
            || !is_sha256_hex(&self.source_sha256)
            || !is_sha256_hex(&self.companion_sha256)
        {
            return Err(CoreError::invalid(
                "SW_WORK_MANIFEST_INVALID",
                "invalid build work manifest schema, build_id, or digests",
            ));
        }
        self.target.validate()?;
        if self.files.len() < REQUIRED_WORK_FILES.len() || self.files.len() > 260 {
            return Err(CoreError::invalid(
                "SW_WORK_FILES_COUNT",
                format!(
                    "build work manifest lists {} files; expected 4..=260",
                    self.files.len()
                ),
            ));
        }
        let mut seen = BTreeSet::new();
        let mut total = 0i64;
        for file in &self.files {
            file.validate()?;
            if !seen.insert(file.name.as_str()) {
                return Err(CoreError::invalid(
                    "SW_WORK_FILE_DUPLICATE",
                    format!("duplicate build work file {:?}", file.name),
                ));
            }
            total = total.saturating_add(file.bytes);
        }
        if total != self.total_bytes || total > MAX_WORK_TOTAL_BYTES {
            return Err(CoreError::invalid(
                "SW_WORK_TOTAL_BYTES",
                "build work manifest total_bytes differs from sum of declared files",
            ));
        }
        for required in REQUIRED_WORK_FILES {
            if !seen.contains(required) {
                return Err(CoreError::invalid(
                    "SW_WORK_FILE_MISSING",
                    format!("required build work file {required:?} is missing"),
                ));
            }
        }
        Ok(())
    }

    pub fn digest(&self) -> CoreResult<String> {
        self.validate()?;
        Ok(sha256_hex(&serde_json::to_vec(self)?))
    }
}

/// Reviewed public build work summary (`basework.Review`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildWorkReview {
    pub schema: u32,
    pub inputs_sha256: String,
    pub build_sha256: String,
    pub source_sha256: String,
    pub companion_sha256: String,
    pub target: BuildWorkTarget,
    pub files: Vec<BuildWorkFile>,
    pub total_bytes: i64,
}

/// Execution result bound to a [`BuildWorkReview`] (`basework.Result`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildWorkResult {
    pub schema: u32,
    pub inputs_sha256: String,
    pub build_sha256: String,
    pub result_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receipt: Vec<u8>,
    pub guest_boot_id: String,
    pub started_at: Timestamp,
    pub completed_at: Timestamp,
}

impl BuildWorkResult {
    pub fn validate(&self, review: &BuildWorkReview) -> CoreResult<()> {
        if self.schema != 1
            || self.inputs_sha256 != review.inputs_sha256
            || self.build_sha256 != review.build_sha256
            || !is_sha256_hex(&self.result_sha256)
            || !is_uuid_lower(&self.guest_boot_id)
            || self.completed_at < self.started_at
        {
            return Err(CoreError::invalid(
                "SW_WORK_RESULT_INVALID",
                "build work result does not match review",
            ));
        }
        if !self.receipt.is_empty()
            && (self.receipt.len() > MAX_WORK_RECEIPT_BYTES
                || sha256_hex(&self.receipt) != self.result_sha256)
        {
            return Err(CoreError::invalid(
                "SW_WORK_RECEIPT_INVALID",
                "build work receipt bytes differ from result_sha256",
            ));
        }
        Ok(())
    }
}

/// Pure inspection of a [`BuildWorkManifest`] against the expected verifier SHA-256.
pub fn inspect_build_work(
    manifest: &BuildWorkManifest,
    verifier_sha256: &str,
) -> CoreResult<BuildWorkReview> {
    manifest.validate()?;
    if !is_sha256_hex(verifier_sha256) || manifest.companion_sha256 != verifier_sha256 {
        return Err(CoreError::invalid(
            "SW_WORK_VERIFIER_MISMATCH",
            "build work manifest companion_sha256 differs from verifier digest",
        ));
    }
    Ok(BuildWorkReview {
        schema: manifest.schema,
        inputs_sha256: manifest.inputs_sha256.clone(),
        build_sha256: manifest.build_sha256.clone(),
        source_sha256: manifest.source_sha256.clone(),
        companion_sha256: manifest.companion_sha256.clone(),
        target: manifest.target.clone(),
        files: manifest.files.clone(),
        total_bytes: manifest.total_bytes,
    })
}

/// Reviews [`BuildWorkInputs`] together with its manifest and verifier digest.
pub fn review_build_work(
    inputs: &BuildWorkInputs,
    manifest: &BuildWorkManifest,
    verifier_sha256: &str,
) -> CoreResult<BuildWorkReview> {
    inputs.validate()?;
    let review = inspect_build_work(manifest, verifier_sha256)?;
    if inputs.sha256 != manifest.inputs_sha256 {
        return Err(CoreError::invalid(
            "SW_WORK_INPUTS_MISMATCH",
            "build work inputs digest differs from manifest inputs_sha256",
        ));
    }
    Ok(review)
}

/// Verifies a non-empty, unique set of relative work files on disk against exact byte sizes
/// and SHA-256 digests, refusing symlinks and path escapes.
pub fn verify_work_files(root: &Path, files: &[BuildWorkFile]) -> CoreResult<i64> {
    if files.is_empty() {
        return Err(CoreError::invalid(
            "SW_WORK_FILES_EMPTY",
            "work file list must not be empty",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut total = 0i64;
    for entry in files {
        validate_relative_name(&entry.name)?;
        if entry.name.contains(['\\', '\0', '\r', '\n'])
            || entry.bytes <= 0
            || entry.bytes > MAX_WORK_FILE_BYTES
            || !is_sha256_hex(&entry.sha256)
            || !seen.insert(entry.name.as_str())
        {
            return Err(CoreError::invalid(
                "SW_WORK_FILE_INVALID",
                format!("invalid or duplicate work file {:?}", entry.name),
            ));
        }
        let path = root.join(&entry.name);
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| CoreError::fs("SW_WORK_STAT", format!("lstat {}: {err}", entry.name)))?;
        if !meta.is_file() {
            return Err(CoreError::invalid(
                "SW_WORK_NOT_REGULAR",
                format!(
                    "work file {:?} must be a regular file and not a symlink",
                    entry.name
                ),
            ));
        }
        let actual_bytes = stream_verify_sha256(&path, entry.bytes, &entry.sha256)?;
        total = total.saturating_add(actual_bytes);
        if total > MAX_WORK_TOTAL_BYTES {
            return Err(CoreError::invalid(
                "SW_WORK_TOTAL_BYTES",
                "verified work files exceed 33 GiB budget",
            ));
        }
    }
    Ok(total)
}

fn stream_verify_sha256(
    path: &Path,
    expected_bytes: i64,
    expected_sha256: &str,
) -> CoreResult<i64> {
    let mut file =
        File::open(path).map_err(|err| CoreError::io(format!("open {}", path.display()), err))?;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0i64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| CoreError::io(format!("read {}", path.display()), err))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as i64);
        if total > expected_bytes {
            return Err(CoreError::invalid(
                "SW_WORK_SIZE_MISMATCH",
                format!("{} exceeds declared size", path.display()),
            ));
        }
        hasher.update(&buf[..n]);
    }
    let hex = hex_lower(&hasher.finalize());
    if total != expected_bytes || hex != expected_sha256 {
        return Err(CoreError::invalid(
            "SW_WORK_DIGEST_MISMATCH",
            format!("{} differs from declared size or SHA-256", path.display()),
        ));
    }
    Ok(total)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(ch: char) -> String {
        ch.to_string().repeat(32)
    }

    fn digest(ch: char) -> String {
        ch.to_string().repeat(64)
    }

    fn write_fixture(root: &Path) -> Vec<BuildWorkFile> {
        let contents = [
            ("plan/build-plan.json", b"{}\n".as_slice()),
            ("inputs/inputs.json", b"{\"schema\":1}\n".as_slice()),
            ("inputs/input-plan.json", b"{\"schema\":2}\n".as_slice()),
            ("inputs/provision.tar", b"tar-bytes".as_slice()),
        ];
        let mut files = Vec::new();
        for (name, bytes) in contents {
            let full = root.join(name);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, bytes).unwrap();
            files.push(BuildWorkFile {
                name: name.to_owned(),
                bytes: bytes.len() as i64,
                sha256: sha256_hex(bytes),
            });
        }
        files
    }

    fn sample_manifest(inputs_sha256: String, files: Vec<BuildWorkFile>) -> BuildWorkManifest {
        let total_bytes = files.iter().map(|f| f.bytes).sum();
        BuildWorkManifest {
            schema: 1,
            build_id: id('a'),
            inputs_sha256,
            build_sha256: digest('b'),
            source_sha256: digest('c'),
            companion_sha256: digest('d'),
            target: BuildWorkTarget {
                machine_id: id('1'),
                root_id: id('2'),
                root_guid: "42".to_owned(),
                guest_user: "builder".to_owned(),
                guest_machine_id: id('3'),
                kernel_release: "6.8.0-generic".to_owned(),
                platform: "linux-amd64".to_owned(),
                url_host: "builder.local".to_owned(),
                host_alias: "172.22.0.1".to_owned(),
            },
            files,
            total_bytes,
        }
    }

    #[test]
    fn reviews_and_verifies_valid_work_files() {
        let dir = tempfile::tempdir().unwrap();
        let files = write_fixture(dir.path());
        let inputs = BuildWorkInputs::from_payload(br#"{"approved":true}"#.to_vec()).unwrap();
        let manifest = sample_manifest(inputs.sha256.clone(), files.clone());
        let review = review_build_work(&inputs, &manifest, &digest('d')).unwrap();
        let total = verify_work_files(dir.path(), &files).unwrap();
        assert_eq!(total, review.total_bytes);

        let result = BuildWorkResult {
            schema: 1,
            inputs_sha256: review.inputs_sha256.clone(),
            build_sha256: review.build_sha256.clone(),
            result_sha256: sha256_hex(b"ok"),
            receipt: b"ok".to_vec(),
            guest_boot_id: "11111111-2222-3333-4444-555555555555".to_owned(),
            started_at: "2026-12-29T10:00:00Z".parse().unwrap(),
            completed_at: "2026-12-29T10:05:00Z".parse().unwrap(),
        };
        assert!(result.validate(&review).is_ok());
    }

    #[test]
    fn refuses_empty_duplicate_traversal_tampered_and_zero_byte_files() {
        let dir = tempfile::tempdir().unwrap();
        let files = write_fixture(dir.path());
        assert!(verify_work_files(dir.path(), &[]).is_err());

        let mut dup = files.clone();
        dup.push(files[0].clone());
        assert!(verify_work_files(dir.path(), &dup).is_err());

        let mut bad_path = files.clone();
        bad_path[0].name = "../etc/passwd".to_owned();
        assert!(verify_work_files(dir.path(), &bad_path).is_err());

        let mut zero_bytes = files.clone();
        zero_bytes[0].bytes = 0;
        assert!(verify_work_files(dir.path(), &zero_bytes).is_err());

        let mut wrong_sha = files;
        wrong_sha[0].sha256 = digest('f');
        assert!(verify_work_files(dir.path(), &wrong_sha).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_work_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.txt");
        fs::write(&target, b"hello").unwrap();
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let files = vec![BuildWorkFile {
            name: "link.txt".to_owned(),
            bytes: 5,
            sha256: sha256_hex(b"hello"),
        }];
        assert!(verify_work_files(dir.path(), &files).is_err());
    }
}
