//! The Docker Engine API's answers as the kind reads them, recorded against API version 1.56
//! and negotiated across API versions `1.44..=1.56`. Each type decodes the exchanges recorded
//! live from Docker Engine 29.9.2 under `testdata/engine/`, so the fixture tests fail first
//! when the engine changes. A member the kind does not read is ignored.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sw_compute::MachineState;

/// The highest API version this build recorded and prefers (`/v1.56/...`).
pub const API_VERSION: &str = "1.56";

/// The lowest Docker Engine API version this build supports when negotiating down to older
/// engines (e.g. Ubuntu 24.04 LTS Docker 27/28). All endpoints and JSON fields the kind uses
/// are stable from Docker Engine API 1.44 onward.
pub const MIN_SUPPORTED_API_VERSION: &str = "1.44";

/// The engine API versions whose exchanges this build recorded directly.
pub const RECORDED_API_VERSIONS: &[&str] = &[API_VERSION];

/// Parses a Docker Engine API version (`"<major>.<minor>"`) into numeric components so version
/// comparisons are numeric rather than lexicographic (e.g. `"1.100" > "1.56"`).
pub fn parse_api_version(version: &str) -> Option<(u32, u32)> {
    let (major, minor) = version.trim().split_once('.')?;
    if major.is_empty()
        || minor.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// The labels the kind reads, as the engine answers them. Docker sends `null` for none.
pub type Labels = BTreeMap<String, String>;

fn labels<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Labels, D::Error> {
    Ok(Option::<Labels>::deserialize(d)?.unwrap_or_default())
}

/// `GET /version`, read unversioned so that any engine answers it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Version {
    pub version: String,
    pub api_version: String,
    #[serde(default, rename = "MinAPIVersion")]
    pub min_api_version: String,
    pub os: String,
    pub arch: String,
}

impl Version {
    /// Whether this build recorded the engine's exact API version.
    pub fn recorded(&self) -> bool {
        RECORDED_API_VERSIONS.contains(&self.api_version.as_str())
    }

    /// Negotiates the highest Docker Engine API version supported by both this build
    /// (`MIN_SUPPORTED_API_VERSION..=API_VERSION`) and the engine
    /// (`[min_api_version, api_version]`).
    ///
    /// - When the engine's range covers `1.56` (e.g. Docker 29.9 `1.56` or Docker 29.10 `1.57`
    ///   with `MinAPIVersion <= 1.56`), returns `Some("1.56")`.
    /// - When the engine is older (`1.44..=1.55`), negotiates down to the engine's
    ///   `api_version`.
    /// - Refuses (`None`) any engine whose `api_version < 1.44`, whose `min_api_version > 1.56`,
    ///   or whose version strings are malformed.
    pub fn negotiated_api(&self) -> Option<String> {
        let client_min = parse_api_version(MIN_SUPPORTED_API_VERSION)?;
        let client_max = parse_api_version(API_VERSION)?;
        let engine_max = parse_api_version(&self.api_version)?;
        let engine_min = if self.min_api_version.trim().is_empty() {
            (0, 0)
        } else {
            parse_api_version(&self.min_api_version)?
        };
        if engine_min > engine_max {
            return None;
        }
        let low = client_min.max(engine_min);
        let high = client_max.min(engine_max);
        if low > high {
            return None;
        }
        Some(format!("{}.{}", high.0, high.1))
    }

    /// Whether this build can speak to the engine within its supported API range.
    pub fn supported(&self) -> bool {
        self.negotiated_api().is_some()
    }
}

/// `GET /info`, the members an absence's proof names: the engine's identity and its clock.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Info {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "SystemTime")]
    pub system_time: String,
    #[serde(rename = "ServerVersion")]
    pub server_version: String,
}

/// An error answer: `{"message": ...}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ErrorResponse {
    pub message: String,
}

/// `{"Id": ...}`, the answer to a create, a commit and an exec create.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IdResponse {
    #[serde(rename = "Id")]
    pub id: String,
}

/// A container's status, as the engine's `State.Status` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerStatus {
    Created,
    Running,
    Paused,
    Restarting,
    Removing,
    Exited,
    Dead,
    /// A status this build did not record.
    #[serde(other)]
    Unrecorded,
}

impl ContainerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ContainerStatus::Created => "created",
            ContainerStatus::Running => "running",
            ContainerStatus::Paused => "paused",
            ContainerStatus::Restarting => "restarting",
            ContainerStatus::Removing => "removing",
            ContainerStatus::Exited => "exited",
            ContainerStatus::Dead => "dead",
            ContainerStatus::Unrecorded => "unrecorded",
        }
    }

    /// The machine state a status maps to: a container that never ran or has exited is
    /// stopped, so it can be woken. A running one runs. A paused one is paused, a restarting
    /// or dying one moves, and a dead one is broken, each in the engine's word. A status this
    /// build did not record moves, so no verb acts on it.
    pub fn machine_state(self) -> MachineState {
        let native = self.as_str().to_owned();
        match self {
            ContainerStatus::Created | ContainerStatus::Exited => MachineState::Stopped,
            ContainerStatus::Running => MachineState::Running,
            ContainerStatus::Paused => MachineState::Paused { native },
            ContainerStatus::Restarting
            | ContainerStatus::Removing
            | ContainerStatus::Unrecorded => MachineState::Moving { native },
            ContainerStatus::Dead => MachineState::Broken { native },
        }
    }

    /// Whether the kind starts and stops a container in this status: a paused, restarting,
    /// dying or dead container is the engine's to settle first.
    pub fn transitions(self) -> bool {
        matches!(
            self,
            ContainerStatus::Created | ContainerStatus::Exited | ContainerStatus::Running
        )
    }
}

/// One row of `GET /containers/json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContainerSummary {
    pub id: String,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default, deserialize_with = "labels")]
    pub labels: Labels,
    #[serde(default)]
    pub state: String,
}

/// `State` of an inspected container.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContainerState {
    pub status: ContainerStatus,
    pub running: bool,
    /// `0001-01-01T00:00:00Z` before the first start.
    pub started_at: String,
    pub finished_at: String,
    #[serde(default)]
    pub exit_code: i64,
}

/// `Config` of an inspected container or image: the members the kind reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Config {
    #[serde(default, deserialize_with = "labels")]
    pub labels: Labels,
    #[serde(default)]
    pub image: Option<String>,
    /// The user the container runs as, empty for the image's default, which is root.
    #[serde(default)]
    pub user: String,
    /// The environment as `NAME=value`, where an image may name its user's `HOME`.
    #[serde(default, deserialize_with = "nullable")]
    pub env: Vec<String>,
}

/// A list the engine writes as null when it is empty.
fn nullable<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(Option::<Vec<String>>::deserialize(d)?.unwrap_or_default())
}

/// `HostConfig` of an inspected container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct HostConfig {
    /// The memory limit in bytes; zero for none.
    #[serde(default)]
    pub memory: i64,
}

/// `GET /containers/{id}/json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContainerInspect {
    pub id: String,
    /// The name with its leading slash, `/forge-local-int-1`.
    pub name: String,
    pub created: String,
    pub state: ContainerState,
    #[serde(default)]
    pub config: Config,
    /// The image ID it was created from.
    pub image: String,
    #[serde(default)]
    pub host_config: HostConfig,
    /// The container's mounts, where its broker channel is one.
    #[serde(default, deserialize_with = "mounts")]
    pub mounts: Vec<Mount>,
    #[serde(default)]
    pub network_settings: NetworkSettings,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct NetworkSettings {
    #[serde(default, rename = "IPAddress")]
    pub ip_address: String,
    #[serde(default, deserialize_with = "networks")]
    pub networks: std::collections::BTreeMap<String, EndpointSettings>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct EndpointSettings {
    #[serde(default, rename = "IPAddress")]
    pub ip_address: String,
}

fn networks<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<std::collections::BTreeMap<String, EndpointSettings>, D::Error> {
    Ok(
        Option::<std::collections::BTreeMap<String, EndpointSettings>>::deserialize(d)?
            .unwrap_or_default(),
    )
}

impl ContainerInspect {
    /// The host directory bound at the broker channel's target, when the container has one.
    pub fn channel(&self) -> Option<&str> {
        self.mounts
            .iter()
            .find(|m| m.kind == "bind" && m.destination == crate::instance::CHANNEL_TARGET)
            .map(|m| m.source.as_str())
    }

    /// The container's primary IP address across its attached networks, when assigned.
    pub fn ip_address(&self) -> Option<&str> {
        if !self.network_settings.ip_address.is_empty() {
            return Some(self.network_settings.ip_address.as_str());
        }
        self.network_settings
            .networks
            .values()
            .map(|e| e.ip_address.as_str())
            .find(|ip| !ip.is_empty())
    }
}

/// One mount of an inspected container: the members the kind reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Mount {
    #[serde(default, rename = "Type")]
    pub kind: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub destination: String,
}

/// The mounts, which the engine writes as null when there are none.
fn mounts<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Mount>, D::Error> {
    Ok(Option::<Vec<Mount>>::deserialize(d)?.unwrap_or_default())
}

/// One volume of `GET /volumes`: the kind keeps its owner records and revocations as
/// volumes, since a container's labels cannot change after it is made (F58).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Volume {
    pub name: String,
    #[serde(default, deserialize_with = "labels")]
    pub labels: Labels,
    /// RFC 3339, as the engine writes it.
    #[serde(default)]
    pub created_at: String,
}

/// `GET /volumes`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct VolumeList {
    #[serde(default)]
    pub volumes: Option<Vec<Volume>>,
}

/// One row of `GET /images/json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ImageSummary {
    pub id: String,
    #[serde(default)]
    pub repo_tags: Option<Vec<String>>,
    #[serde(default, deserialize_with = "labels")]
    pub labels: Labels,
    /// Seconds since the epoch.
    #[serde(default)]
    pub created: i64,
}

/// `GET /images/{name}/json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ImageInspect {
    pub id: String,
    #[serde(default)]
    pub repo_tags: Option<Vec<String>>,
    #[serde(default)]
    pub config: Config,
    #[serde(default)]
    pub created: String,
}

/// `GET /exec/{id}/json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExecInspect {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Running")]
    pub running: bool,
    #[serde(rename = "ExitCode", default)]
    pub exit_code: Option<i64>,
}

pub(crate) fn gone(
    id: &sw_compute::ResourceId,
    name: &str,
    generation: sw_compute::ResourceGeneration,
    version: &Version,
) -> sw_compute::Resource {
    sw_compute::Resource {
        id: id.clone(),
        name: name.to_owned(),
        external_id: None,
        generation,
        state: MachineState::Broken {
            native: "deleted".into(),
        },
        platform: sw_compute::Platform {
            os: version.os.clone(),
            arch: version.arch.clone(),
        },
        memory_mib: None,
        actions: std::collections::BTreeSet::new(),
        idle_since: None,
        provenance: None,
        channel: None,
        address: None,
        metadata: Default::default(),
    }
}

/// Which stream a frame of a multiplexed exec stream carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    /// Written on standard output.
    Stdin,
    Stdout,
    Stderr,
}

/// A multiplexed stream that does not decode: the engine's stream format changed, or the
/// answer was cut.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the multiplexed stream does not decode at byte {at}: {problem}")]
pub struct FrameError {
    pub at: usize,
    pub problem: &'static str,
}

/// The frames of a multiplexed exec stream (the API's "Stream format"): an eight-byte header
/// `[STREAM_TYPE, 0, 0, 0, SIZE1..SIZE4]` with the size big-endian, then the payload.
pub fn frames(bytes: &[u8]) -> Result<Vec<(StreamKind, Vec<u8>)>, FrameError> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let Some(header) = bytes.get(at..at + 8) else {
            return Err(FrameError {
                at,
                problem: "a header shorter than eight bytes",
            });
        };
        let kind = match header[0] {
            0 => StreamKind::Stdin,
            1 => StreamKind::Stdout,
            2 => StreamKind::Stderr,
            _ => {
                return Err(FrameError {
                    at,
                    problem: "a stream type other than 0, 1 or 2",
                });
            }
        };
        let size = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
        let start = at + 8;
        let Some(payload) = bytes.get(start..start + size) else {
            return Err(FrameError {
                at,
                problem: "a payload shorter than its header says",
            });
        };
        out.push((kind, payload.to_vec()));
        at = start + size;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_decodes_frame_by_frame_and_a_cut_one_is_refused() {
        let mut bytes = vec![2, 0, 0, 0, 0, 0, 0, 4];
        bytes.extend_from_slice(b"err\n");
        bytes.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 3]);
        bytes.extend_from_slice(b"out");
        assert_eq!(
            frames(&bytes),
            Ok(vec![
                (StreamKind::Stderr, b"err\n".to_vec()),
                (StreamKind::Stdout, b"out".to_vec())
            ])
        );
        assert!(frames(&bytes[..bytes.len() - 1]).is_err());
        assert!(frames(&[1, 0, 0]).is_err());
        assert!(frames(&[9, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert_eq!(frames(&[]), Ok(Vec::new()));
    }

    #[test]
    fn a_status_names_its_machine_state() {
        assert_eq!(
            ContainerStatus::Created.machine_state(),
            MachineState::Stopped
        );
        assert_eq!(
            ContainerStatus::Exited.machine_state(),
            MachineState::Stopped
        );
        assert_eq!(
            ContainerStatus::Running.machine_state(),
            MachineState::Running
        );
        let native = |s: &str| s.to_owned();
        assert_eq!(
            ContainerStatus::Paused.machine_state(),
            MachineState::Paused {
                native: native("paused")
            }
        );
        for moving in [ContainerStatus::Restarting, ContainerStatus::Removing] {
            assert_eq!(
                moving.machine_state(),
                MachineState::Moving {
                    native: native(moving.as_str())
                }
            );
        }
        assert_eq!(
            ContainerStatus::Dead.machine_state(),
            MachineState::Broken {
                native: native("dead")
            }
        );
        for status in [
            ContainerStatus::Paused,
            ContainerStatus::Restarting,
            ContainerStatus::Removing,
            ContainerStatus::Dead,
        ] {
            assert_eq!(
                status.machine_state().word(),
                status.as_str(),
                "the row keeps the engine's word"
            );
        }
        assert!(!ContainerStatus::Dead.transitions());
        let read: ContainerStatus = serde_json::from_str("\"hibernating\"").expect("decodes");
        assert_eq!(read, ContainerStatus::Unrecorded);
    }

    #[test]
    fn api_version_parsing_is_numeric_and_strict() {
        assert_eq!(parse_api_version("1.44"), Some((1, 44)));
        assert_eq!(parse_api_version("1.56"), Some((1, 56)));
        assert_eq!(parse_api_version("1.57"), Some((1, 57)));
        assert_eq!(parse_api_version("1.100"), Some((1, 100)));
        assert!(parse_api_version("1.100") > parse_api_version("1.56"));
        for bad in ["", "1", "1.", ".56", "1.56.0", "+1.56", "1.-56", "v1.56"] {
            assert_eq!(parse_api_version(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn version_negotiates_within_supported_range_and_refuses_outside() {
        let ver = |api: &str, min: &str| Version {
            version: "29.10.1".into(),
            api_version: api.into(),
            min_api_version: min.into(),
            os: "linux".into(),
            arch: "amd64".into(),
        };
        assert_eq!(
            ver("1.56", "1.40").negotiated_api().as_deref(),
            Some("1.56")
        );
        assert_eq!(
            ver("1.57", "1.44").negotiated_api().as_deref(),
            Some("1.56")
        );
        assert_eq!(
            ver("1.57", "1.40").negotiated_api().as_deref(),
            Some("1.56")
        );
        assert_eq!(
            ver("1.100", "1.56").negotiated_api().as_deref(),
            Some("1.56")
        );
        assert_eq!(
            ver("1.47", "1.24").negotiated_api().as_deref(),
            Some("1.47")
        );
        assert_eq!(
            ver("1.44", "1.44").negotiated_api().as_deref(),
            Some("1.44")
        );
        assert_eq!(ver("1.50", "").negotiated_api().as_deref(), Some("1.50"));

        assert_eq!(ver("1.40", "1.24").negotiated_api(), None);
        assert_eq!(ver("1.43", "1.24").negotiated_api(), None);
        assert_eq!(ver("1.65", "1.60").negotiated_api(), None);
        assert_eq!(ver("1.57", "1.57").negotiated_api(), None);
        assert_eq!(ver("1.50", "1.55").negotiated_api(), None);
        assert_eq!(ver("bad", "1.40").negotiated_api(), None);
        assert_eq!(ver("1.56", "bad").negotiated_api(), None);
    }
}
