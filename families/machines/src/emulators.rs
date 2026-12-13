//! Live emulator observations are independent of provider inventory ETags.
use std::env;
use std::fs::{File, symlink_metadata};
use std::io::Read;
use std::path::{Path, PathBuf};

use jiff::SignedDuration;
use serde_json::Value;
use sw_compute::emulators::{MAX_BYTES, MAX_ENTRIES, validate};
use sw_compute::{ExecChunk, Executor, InstanceId, OperationContext, RunReply, RunRequest};
use sw_kernel_types::{EffectError, EffectFuture};

use crate::handlers::{Served, refused};
use crate::idle::{MAX_CONCURRENT_PROBES, join_bounded};
use crate::reason;
use crate::row::MachineRow;

const PROBE: &str = r#"
uid=$(id -u)
for file in \
    /run/somewhere/emulators.json \
    "${XDG_RUNTIME_DIR:+$XDG_RUNTIME_DIR/somewhere-emulators.json}" \
    "${XDG_RUNTIME_DIR:+$XDG_RUNTIME_DIR/emulators.json}" \
    "$HOME/.local/state/somewhere/emulators.json" \
    /tmp/somewhere-emulators.json
do
    case "$file" in
        /*) ;;
        *) continue ;;
    esac
    if test -f "$file" && test ! -L "$file" && test -r "$file"; then
        if [ "$file" = /tmp/somewhere-emulators.json ]; then
            owner=$(stat -c %u "$file" 2>/dev/null || stat -f %u "$file" 2>/dev/null || echo "")
            [ "$owner" = "$uid" ] || continue
        fi
        head -c 32769 "$file"
        exit 0
    fi
done
"#;
const TIMEOUT: SignedDuration = SignedDuration::from_secs(5);
const SIMULATOR: &str = "ios-sim";
pub(crate) const LOOPBACK: &str = "127.0.0.1";

fn parse(bytes: &[u8]) -> Vec<Value> {
    if bytes.is_empty() || bytes.len() > MAX_BYTES {
        return Vec::new();
    }
    serde_json::from_slice::<Vec<Value>>(bytes)
        .unwrap_or_default()
        .into_iter()
        .take(MAX_ENTRIES)
        .filter_map(validate)
        .collect()
}

async fn probe(executor: &dyn Executor, op: &OperationContext, name: &str) -> Option<Vec<Value>> {
    let request = RunRequest::home(name, ["sh", "-c", PROBE], TIMEOUT);
    let RunReply::Ran(mut session) = executor.run(op, request).await.ok()? else {
        return None;
    };
    // Also bound the receiving side, even if a guest ignores head's output limit.
    let mut bytes = Vec::new();
    loop {
        match session.stream.next().await?.ok()? {
            ExecChunk::Stdout(chunk) if chunk.len() <= MAX_BYTES - bytes.len() => {
                bytes.extend(chunk)
            }
            ExecChunk::Stderr(_) => {}
            ExecChunk::Exit(0) => return Some(parse(&bytes)),
            _ => return None,
        }
    }
}

fn mac_provider(kind: &str) -> bool {
    matches!(kind, "apple" | "macos")
}

pub(crate) fn host_path(kind: &str) -> Option<PathBuf> {
    if !mac_provider(kind) {
        return None;
    }
    let dir = env::var_os("XDG_RUNTIME_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME")
                .filter(|s| !s.is_empty())
                .map(|home| PathBuf::from(home).join(".local/state/somewhere"))
        })?;
    Some(dir.join("emulators.json"))
}

fn active_ios(path: &Path) -> Option<Vec<Value>> {
    let meta = symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_BYTES as u64 {
        return None;
    }
    let file = File::open(path).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() || opened.len() > MAX_BYTES as u64 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
            return None;
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    let mut entries = parse(&bytes);
    entries.retain(|e| e["platform"] == "ios" && e["state"] != "stopped");
    (!entries.is_empty()).then_some(entries)
}

fn host_platform() -> String {
    let os = match env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    };
    format!("{os}-{arch}")
}

pub(crate) fn simulator_id(kind: &str) -> String {
    format!("res_{kind}_{SIMULATOR}")
}

impl Served {
    pub(crate) async fn observe_emulators(
        &self,
        op: &OperationContext,
        id: &InstanceId,
        host: &str,
        rows: &mut Vec<MachineRow>,
        probe_guests: bool,
    ) {
        if probe_guests && let Some(executor) = self.executor.as_deref() {
            let mut probes: Vec<EffectFuture<'_, ()>> = Vec::new();
            for row in &mut *rows {
                row.emulators.clear();
                if row.observed == "running" {
                    probes.push(Box::pin(async move {
                        row.emulators = probe(executor, op, &row.fleet.name)
                            .await
                            .unwrap_or_default();
                    }));
                }
            }
            join_bounded(probes, MAX_CONCURRENT_PROBES).await;
        }

        let kind = self.kind.as_str();
        if !mac_provider(kind) || rows.iter().any(|r| r.fleet.name == SIMULATOR) {
            return;
        }
        let Some(entries) = self.emulator_path.as_deref().and_then(active_ios) else {
            return;
        };
        let mut row = MachineRow::creating(host, kind, id.as_str(), SIMULATOR);
        row.resource.generation = 1;
        row.platform = host_platform();
        row.observed = "running".into();
        row.fleet.state = row.observed.clone();
        row.address = Some(LOOPBACK.into());
        row.emulators = entries;
        rows.push(row);
    }

    /// The reserved host target must never fall through to a provider preview or address.
    pub(crate) fn simulator_stream(
        &self,
        name: &str,
        port: u16,
    ) -> Result<Option<SimulatorStream>, EffectError> {
        if !mac_provider(self.kind.as_str()) || name != SIMULATOR {
            return Ok(None);
        }
        self.emulator_path
            .as_ref()
            .map(|path| SimulatorStream(path.clone()))
            .filter(|stream| stream.allows(port))
            .map(Some)
            .ok_or_else(|| {
                refused(
                    reason::SW_MACHINE_GUEST_UNREACHABLE,
                    format!(
                        "{}/{SIMULATOR} has no active simulator stream on port {port}",
                        self.kind
                    ),
                )
            })
    }
}

/// A long-lived listener must check each new connection in case the bridge has
/// stopped and another host service has taken its port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SimulatorStream(PathBuf);

impl SimulatorStream {
    pub fn allows(&self, port: u16) -> bool {
        active_ios(&self.0).is_some_and(|entries| {
            entries
                .iter()
                .any(|e| e["stream_port"].as_u64() == Some(u64::from(port)))
        })
    }
}

#[cfg(test)]
mod tests;
