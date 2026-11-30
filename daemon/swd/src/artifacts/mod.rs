//! Host artifact cache (`artifacts.status.v1`, `artifacts.fetch.v1`, `artifacts.serve.v1`):
//! keeps every SHA-256-pinned guest download from `toolchains.json` under
//! `~/.local/share/somewhere/artifacts/sha256/<digest>` and serves them read-only
//! to Firecracker guests on the bridge via `swd --serve-artifacts`.

pub mod registry;
mod serve;
pub mod server;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::join_all;
use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use sw_compute::{Clock, ProcessRunner};
use sw_core::Composer;
use sw_kernel::describe::{CliHint, Describe};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    Reason, Receipt, SchemaDoc,
};
use tokio::sync::Semaphore;

use crate::SwdError;

pub const ADAPTER: &str = "host-artifacts";
pub const STATUS_CAPABILITY: &str = "artifacts.status.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): swd's own verb name
pub const FETCH_CAPABILITY: &str = "artifacts.fetch.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): swd's own verb name
pub const SERVE_CAPABILITY: &str = "artifacts.serve.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): swd's own verb name

pub const UNIT: &str = "sw-artifact-cache.service";
pub const PORT: u16 = 9419;
const DEFAULT_PARALLEL: usize = 4;
const FETCH_ATTEMPTS: usize = 3;

const REASON_FETCH_FAILED: Reason = Reason::new("SW_ARTIFACT_FETCH_FAILED");

const TOOLCHAINS_JSON: &str =
    include_str!("../../../../clients/cli/pkg/assets/provision/guest/toolchains.json");

const STATUS_INPUT: &str = r#"{"type":"object","properties":{"verify":{"type":"boolean"},"all_architectures":{"type":"boolean"}},"additionalProperties":false}"#;
const STATUS_OUTPUT: &str = r#"{"type":"object","properties":{"root":{"type":"string"},"bytes":{"type":"integer"},"artifacts":{"type":"array"},"unpinned":{"type":"array"}}}"#;
const FETCH_INPUT: &str = r#"{"type":"object","properties":{"parallel":{"type":"integer"},"all_architectures":{"type":"boolean"}},"additionalProperties":false}"#;
const FETCH_OUTPUT: &str = r#"{"type":"object","properties":{"root":{"type":"string"},"started_at":{"type":"string"},"seconds":{"type":"number"},"downloaded_bytes":{"type":"integer"},"stored_bytes":{"type":"integer"},"artifacts":{"type":"array"},"refused":{"type":"array"},"failed":{"type":"array"}}}"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pin {
    pub name: String,
    pub arch: String,
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
struct Entry {
    name: String,
    arch: String,
    url: String,
    sha256: String,
    state: &'static str,
    bytes: u64,
    #[serde(skip_serializing_if = "is_zero_f64")]
    seconds: f64,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

#[derive(Debug, Serialize)]
struct StatusDoc {
    root: String,
    bytes: u64,
    artifacts: Vec<Entry>,
    unpinned: Vec<String>,
}

#[derive(Debug, Serialize)]
struct FetchDoc {
    root: String,
    started_at: String,
    seconds: f64,
    downloaded_bytes: u64,
    stored_bytes: u64,
    artifacts: Vec<Entry>,
    refused: Vec<String>,
    failed: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ToolchainsFile {
    #[serde(default)]
    downloads: BTreeMap<String, PinnedGroup>,
    #[serde(default)]
    java: BTreeMap<String, PinnedGroup>,
    #[serde(default)]
    maven: BTreeMap<String, PinnedGroup>,
    #[serde(default)]
    node: BTreeMap<String, PinnedGroup>,
}

#[derive(Debug, Deserialize)]
struct PinnedGroup {
    #[serde(default)]
    files: BTreeMap<String, PinnedFile>,
}

#[derive(Debug, Deserialize)]
struct PinnedFile {
    url: String,
    sha256: String,
}

fn host_go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn parse_pins(all_architectures: bool) -> Result<Vec<Pin>, EffectError> {
    let parsed: ToolchainsFile = serde_json::from_str(TOOLCHAINS_JSON)
        .map_err(|e| err_failed(REASON_FETCH_FAILED, format!("toolchains.json: {e}")))?;
    let arch = if all_architectures {
        None
    } else {
        Some(host_go_arch())
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (section, groups) in [
        ("downloads", parsed.downloads),
        ("java", parsed.java),
        ("maven", parsed.maven),
        ("node", parsed.node),
    ] {
        for (key, group) in groups {
            for (file_arch, file) in group.files {
                if let Some(want) = arch
                    && file_arch != want
                    && file_arch != "any"
                {
                    continue;
                }
                if seen.insert(file.sha256.clone()) {
                    out.push(Pin {
                        name: format!("{section}/{key}"),
                        arch: file_arch,
                        url: file.url,
                        sha256: file.sha256,
                    });
                }
            }
        }
    }
    Ok(out)
}

pub(crate) fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hash_file(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(digest)
}

fn default_root(home: &Path) -> PathBuf {
    home.join(".local")
        .join("share")
        .join("somewhere")
        .join("artifacts")
}

pub(crate) fn err_failed(reason: Reason, message: String) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason,
        message,
        chain: Vec::new(),
        retryable: false,
    }
}

pub(crate) fn to_output_map<T: Serialize>(
    value: &T,
    reason: Reason,
) -> Result<Map<String, Value>, EffectError> {
    match serde_json::to_value(value).map_err(|e| err_failed(reason, e.to_string()))? {
        Value::Object(map) => Ok(map),
        _ => Ok(Map::new()),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusArgs {
    #[serde(default)]
    verify: bool,
    #[serde(default)]
    all_architectures: bool,
}

struct ArtifactsStatus {
    root: PathBuf,
}

impl Execute for ArtifactsStatus {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: StatusArgs = serde_json::from_value(call.arguments.clone()).map_err(|e| {
                err_failed(
                    sw_kernel::reason::SW_INTENT_ARGUMENTS,
                    format!("invalid artifacts.status.v1 arguments: {e}"),
                )
            })?;
            let pins = parse_pins(args.all_architectures)?;
            let sha_dir = self.root.join("sha256");
            let mut pinned = BTreeSet::new();
            let mut entries = Vec::with_capacity(pins.len());
            let mut total_bytes = 0u64;
            let mut present = 0usize;
            for pin in pins {
                pinned.insert(pin.sha256.clone());
                let path = sha_dir.join(&pin.sha256);
                let mut entry = Entry {
                    name: pin.name,
                    arch: pin.arch,
                    url: pin.url,
                    sha256: pin.sha256.clone(),
                    state: "absent",
                    bytes: 0,
                    seconds: 0.0,
                    error: String::new(),
                };
                match std::fs::symlink_metadata(&path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(err_failed(
                            REASON_FETCH_FAILED,
                            format!("stat {}: {e}", path.display()),
                        ));
                    }
                    Ok(meta) if !meta.file_type().is_file() => {
                        entry.state = "corrupt";
                        entry.error = "not a regular file".into();
                    }
                    Ok(meta) => {
                        entry.state = "present";
                        entry.bytes = meta.len();
                        total_bytes = total_bytes.saturating_add(meta.len());
                        if args.verify {
                            match hash_file(&path) {
                                Ok(got) if got == pin.sha256 => {}
                                Ok(got) => {
                                    entry.state = "corrupt";
                                    entry.error = format!("hashes to {got}");
                                }
                                Err(e) => {
                                    return Err(err_failed(
                                        REASON_FETCH_FAILED,
                                        format!("hash {}: {e}", path.display()),
                                    ));
                                }
                            }
                        }
                        if entry.state == "present" {
                            present += 1;
                        }
                    }
                }
                entries.push(entry);
            }
            let mut unpinned = Vec::new();
            if let Ok(dir) = std::fs::read_dir(&sha_dir) {
                for item in dir.flatten() {
                    if let Some(name) = item.file_name().to_str()
                        && !pinned.contains(name)
                    {
                        unpinned.push(name.to_owned());
                    }
                }
            }
            unpinned.sort();
            let doc = StatusDoc {
                root: self.root.display().to_string(),
                bytes: total_bytes,
                artifacts: entries,
                unpinned,
            };
            let summary = format!(
                "{present} of {} pins present ({total_bytes} bytes); {} unpinned.",
                doc.artifacts.len(),
                doc.unpinned.len()
            );
            Ok(Receipt {
                provider: ADAPTER.into(),
                native: json!({"present": present, "total": doc.artifacts.len(), "bytes": total_bytes}),
                output: to_output_map(&doc, REASON_FETCH_FAILED)?,
                summary,
                resource_generation: None,
            })
        })
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FetchArgs {
    #[serde(default)]
    parallel: Option<usize>,
    #[serde(default)]
    all_architectures: bool,
}

struct ArtifactsFetch {
    root: PathBuf,
    clock: Arc<dyn Clock>,
}

impl ArtifactsFetch {
    async fn fetch_one(&self, client: &reqwest::Client, pin: Pin) -> Entry {
        use std::os::unix::fs::PermissionsExt as _;
        let started = self.clock.now();
        let sha_dir = self.root.join("sha256");
        let path = sha_dir.join(&pin.sha256);
        let mut entry = Entry {
            name: pin.name.clone(),
            arch: pin.arch.clone(),
            url: pin.url.clone(),
            sha256: pin.sha256.clone(),
            state: "failed",
            bytes: 0,
            seconds: 0.0,
            error: String::new(),
        };
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_file() && hash_file(&path).is_ok_and(|got| got == pin.sha256) {
                entry.state = "present";
                entry.bytes = meta.len();
                entry.seconds = self
                    .clock
                    .now()
                    .duration_since(started)
                    .as_secs_f64()
                    .max(0.0);
                return entry;
            }
            let _ = std::fs::remove_file(&path);
        }
        let mut last_err = String::new();
        for _ in 0..FETCH_ATTEMPTS {
            match client.get(&pin.url).send().await {
                Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                    Ok(bytes) => {
                        let got: String = Sha256::digest(&bytes)
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect();
                        if got != pin.sha256 {
                            entry.state = "refused";
                            entry.error = format!(
                                "refused {}: {} served {} bytes with sha256 {got}, but toolchains.json pins {}",
                                pin.name,
                                pin.url,
                                bytes.len(),
                                pin.sha256
                            );
                            entry.seconds = self
                                .clock
                                .now()
                                .duration_since(started)
                                .as_secs_f64()
                                .max(0.0);
                            return entry;
                        }
                        match sw_store::durable::replace(&path, &bytes) {
                            Ok(()) => {
                                let _ = std::fs::set_permissions(
                                    &path,
                                    std::fs::Permissions::from_mode(0o400),
                                );
                                entry.state = "fetched";
                                entry.bytes = bytes.len() as u64;
                                entry.seconds = self
                                    .clock
                                    .now()
                                    .duration_since(started)
                                    .as_secs_f64()
                                    .max(0.0);
                                return entry;
                            }
                            Err(e) => last_err = format!("storing {}: {e}", path.display()),
                        }
                    }
                    Err(e) => last_err = format!("downloading {}: {e}", pin.url),
                },
                Ok(resp) => last_err = format!("{} answered {}", pin.url, resp.status()),
                Err(e) => last_err = format!("downloading {}: {e}", pin.url),
            }
        }
        entry.error = last_err;
        entry.seconds = self
            .clock
            .now()
            .duration_since(started)
            .as_secs_f64()
            .max(0.0);
        entry
    }
}

impl Execute for ArtifactsFetch {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: FetchArgs = serde_json::from_value(call.arguments.clone()).map_err(|e| {
                err_failed(
                    sw_kernel::reason::SW_INTENT_ARGUMENTS,
                    format!("invalid artifacts.fetch.v1 arguments: {e}"),
                )
            })?;
            let pins = parse_pins(args.all_architectures)?;
            for pin in &pins {
                if !valid_digest(&pin.sha256) {
                    return Err(err_failed(
                        REASON_FETCH_FAILED,
                        format!(
                            "the pin {} has an invalid digest {:?}",
                            pin.name, pin.sha256
                        ),
                    ));
                }
            }
            std::fs::create_dir_all(self.root.join("sha256"))
                .map_err(|e| err_failed(REASON_FETCH_FAILED, e.to_string()))?;
            let client = reqwest::Client::builder()
                .user_agent(concat!("swd/", env!("CARGO_PKG_VERSION")))
                .connect_timeout(Duration::from_secs(15))
                .timeout(Duration::from_secs(1200))
                .build()
                .map_err(|e| err_failed(REASON_FETCH_FAILED, e.to_string()))?;

            let started = self.clock.now();
            let parallel = args.parallel.unwrap_or(DEFAULT_PARALLEL).clamp(1, 16);
            let permits = Arc::new(Semaphore::new(parallel));
            let futs = pins.into_iter().map(|pin| {
                let permits = Arc::clone(&permits);
                let client = client.clone();
                async move {
                    let _permit = permits.acquire_owned().await;
                    self.fetch_one(&client, pin).await
                }
            });
            let artifacts = join_all(futs).await;
            let mut downloaded_bytes = 0u64;
            let mut stored_bytes = 0u64;
            let mut refused = Vec::new();
            let mut failed = Vec::new();
            let mut fetched_count = 0usize;
            for entry in &artifacts {
                match entry.state {
                    "fetched" => {
                        fetched_count += 1;
                        downloaded_bytes = downloaded_bytes.saturating_add(entry.bytes);
                        stored_bytes = stored_bytes.saturating_add(entry.bytes);
                    }
                    "present" => stored_bytes = stored_bytes.saturating_add(entry.bytes),
                    "refused" => refused.push(format!("{} ({})", entry.name, entry.arch)),
                    _ => failed.push(format!("{} ({})", entry.name, entry.arch)),
                }
            }
            let seconds = self
                .clock
                .now()
                .duration_since(started)
                .as_secs_f64()
                .max(0.0);
            let doc = FetchDoc {
                root: self.root.display().to_string(),
                started_at: started.to_string(),
                seconds,
                downloaded_bytes,
                stored_bytes,
                artifacts,
                refused,
                failed,
            };
            let summary = format!(
                "{} pins in {seconds:.0} s: {fetched_count} fetched, {} refused, {} failed.",
                doc.artifacts.len(),
                doc.refused.len(),
                doc.failed.len()
            );
            Ok(Receipt {
                provider: ADAPTER.into(),
                native: json!({"fetched": fetched_count, "refused": doc.refused.len(), "failed": doc.failed.len()}),
                output: to_output_map(&doc, REASON_FETCH_FAILED)?,
                summary,
                resource_generation: None,
            })
        })
    }
}

pub fn register(
    composer: &mut Composer,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
    home: PathBuf,
) -> Result<(), SwdError> {
    let bad =
        |e: &dyn std::fmt::Display| SwdError::Failed(format!("the artifacts capabilities: {e}"));
    let root = default_root(&home);
    composer.adapter(ADAPTER);

    let mut status_decl = CapabilityDecl::new(
        CapabilityName::new(STATUS_CAPABILITY).map_err(|e| bad(&e))?,
        SchemaDoc::parse(STATUS_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(STATUS_OUTPUT).map_err(|e| bad(&e))?,
        Effect::RepeatableRead(Arc::new(ArtifactsStatus { root: root.clone() })),
        ADAPTER,
    );
    status_decl.timeout = SignedDuration::from_mins(5);
    status_decl.publishes = vec!["operation".into()];
    status_decl.describe = Describe {
        summary:
            "Inspect which SHA-256-pinned guest downloads are present in the host artifact store."
                .into(),
        use_when: Some(
            "Never directly: invoked by sw host artifacts status to check host artifact cache completeness.".into(),
        ),
        avoid_when: None,
        prerequisites: Vec::new(),
        example: Some(json!({})),
        arguments: BTreeMap::from([
            (
                "verify".into(),
                "Hash every stored file against its pinned SHA-256.".into(),
            ),
            (
                "all_architectures".into(),
                "Inspect both amd64 and arm64 pins.".into(),
            ),
        ]),
        cli: Some(CliHint {
            path: Some(vec!["host".into(), "artifacts".into(), "status".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        }),
    };
    composer.capability(status_decl);

    let mut fetch_decl = CapabilityDecl::new(
        CapabilityName::new(FETCH_CAPABILITY).map_err(|e| bad(&e))?,
        SchemaDoc::parse(FETCH_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(FETCH_OUTPUT).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(ArtifactsFetch {
            root: root.clone(),
            clock,
        })),
        ADAPTER,
    );
    fetch_decl.timeout = SignedDuration::from_mins(60);
    fetch_decl.publishes = vec!["operation".into()];
    fetch_decl.describe = Describe {
        summary: "Download every SHA-256-pinned guest artifact missing from the host store and verify its digest.".into(),
        use_when: Some("Never directly: invoked by sw host artifacts fetch before Firecracker base builds.".into()),
        avoid_when: None,
        prerequisites: Vec::new(),
        example: Some(json!({})),
        arguments: BTreeMap::from([
            ("parallel".into(), "Files downloaded at once (default 4).".into()),
            ("all_architectures".into(), "Fetch both amd64 and arm64 pins.".into()),
        ]),
        cli: Some(CliHint {
            path: Some(vec!["host".into(), "artifacts".into(), "fetch".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        }),
    };
    composer.capability(fetch_decl);

    serve::register(composer, runner, home, root)?;
    Ok(())
}
