//! The provider role (provider-kinds-k2.md, "The provider role in the manifest"): what a
//! bundle that serves a provider kind declares beside its factory, so the daemon builds an
//! instance and answers the synchronous parts of the traits without asking the process.
//!
//! The kind's executable writes its own manifest from its factory and its [`Role`]
//! ([`manifest`]), so the manifest comes from the code. The daemon reads a manifest's role back
//! as a [`Provider`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::{Constraints, Factory, ProviderKind, Verb};
use sw_kernel_types::{ProviderClass, SchemaDoc};

use crate::docker_socket::{DEFAULT_DOCKER_SOCKET, DockerSocketEnv, docker_socket_candidates};
use crate::wire::{PROTOCOL, verb_name};

/// Why a role cannot be read or written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the provider role: {0}")]
pub struct RoleError(pub String);

fn bad(message: impl Into<String>) -> RoleError {
    RoleError(message.into())
}

/// Closed typed capability set declared on a Bundle Protocol 2 manifest (`caps: [...]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleCap {
    HttpBroker,
    Stdio,
    DockerSocket,
    IngressActuator,
    HostCallbacks,
    FileTransfer,
    Captures,
    Preview,
}

impl BundleCap {
    pub const ALL: &'static [BundleCap] = &[
        BundleCap::HttpBroker,
        BundleCap::Stdio,
        BundleCap::DockerSocket,
        BundleCap::IngressActuator,
        BundleCap::HostCallbacks,
        BundleCap::FileTransfer,
        BundleCap::Captures,
        BundleCap::Preview,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            BundleCap::HttpBroker => "http_broker",
            BundleCap::Stdio => "stdio",
            BundleCap::DockerSocket => "docker_socket",
            BundleCap::IngressActuator => "ingress_actuator",
            BundleCap::HostCallbacks => "host_callbacks",
            BundleCap::FileTransfer => "file_transfer",
            BundleCap::Captures => "captures",
            BundleCap::Preview => "preview",
        }
    }
}

/// How an instance's configuration narrows the kind's constraints: the JSON Pointer of each
/// member that narrows one. An instance narrows and never widens.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Narrowing {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architectures: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mib: Option<String>,
}

/// A socket `deps.http` may reach for an instance: the configuration's value at `pointer`,
/// else `default`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketRule {
    pub pointer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<PathBuf>,
}

/// Where a seal keeps a capture's ID in the native answer a capture's receipt gave: JSON
/// Pointers tried in order, and the pattern an ID matches. [`sw_compute::Captures::sealed`]
/// is synchronous, so the daemon reads it from this rule and never asks the process.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    pub pointers: Vec<String>,
    pub pattern: String,
}

/// What a kind declares beside its factory for its bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub bundle: String,
    pub version: String,
    pub publisher: String,
    /// The hosts the bundle runs on, as `GOOS/GOARCH`.
    pub platforms: Vec<String>,
    pub narrowing: Narrowing,
    pub sockets: Vec<SocketRule>,
    /// The readiness steps, in order.
    pub ready: Vec<String>,
    /// Whether the bundle implements `economics.observe`.
    pub economics: bool,
    /// Whether the bundle implements native `FileTransfer` RPCs (`transfer.*`).
    pub file_transfer: bool,
    /// The provider accepts interactive runs and returns a terminal attachment.
    pub tty_attach: bool,
    pub sealed: Sealed,
    /// How many calls one process runs at once, 1 to 64.
    pub in_flight: u32,
    /// The memory, CPU and processes the process asks to be limited to (K4).
    pub resources: Resources,
    /// The HTTPS destinations the process reaches through the broker, in the manifest's
    /// shape (K3): each `{name, base, account, credential, methods, paths}`.
    pub destinations: Vec<Value>,
}

/// What a bundle's process asks to be limited to, beside its calls (K4): memory in MiB, CPU in
/// per cent of one CPU, and processes and threads. One left out is the daemon's default for an
/// untrusted bundle and unlimited for a trusted one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Resources {
    pub memory_mib: Option<u32>,
    pub cpu_percent: Option<u32>,
    pub tasks: Option<u32>,
}

/// The provider role as the daemon reads it from a checked manifest.
#[derive(Debug, Clone)]
pub struct Provider {
    /// The bundle's ID.
    pub bundle: String,
    pub kind: ProviderKind,
    pub verbs: BTreeSet<Verb>,
    pub constraints: Constraints,
    pub class: ProviderClass,
    /// The instance configuration's schema: the manifest's `configuration` document.
    pub schema: SchemaDoc,
    pub narrowing: Narrowing,
    pub sockets: Vec<SocketRule>,
    pub ready: Vec<String>,
    pub economics: bool,
    /// The provider serves native `FileTransfer` RPCs (`transfer.*`).
    pub file_transfer: bool,
    /// The provider accepts interactive runs and returns a terminal attachment.
    pub tty_attach: bool,
    pub sealed: Sealed,
    /// The schema a capture ID matches, compiled from `sealed.pattern`.
    pattern: SchemaDoc,
}

/// The verbs paired as an instance's traits serve them: an allocator allocates and deletes,
/// a lifecycle starts and stops, and the capture verbs capture and restore.
const PAIRS: [(Verb, Verb); 3] = [
    (Verb::Allocate, Verb::Delete),
    (Verb::Start, Verb::Stop),
    (Verb::Capture, Verb::Restore),
];

impl Provider {
    /// The role a manifest's `provider` member declares, with its configuration schema.
    pub fn read(bundle: &str, member: &Value, schema: SchemaDoc) -> Result<Provider, RoleError> {
        #[derive(Deserialize)]
        struct Member {
            kind: String,
            verbs: Vec<String>,
            constraints: Constraints,
            class: String,
            #[serde(default)]
            narrowing: Narrowing,
            #[serde(default)]
            sockets: Vec<SocketRule>,
            #[serde(default)]
            ready: Vec<String>,
            #[serde(default)]
            economics: bool,
            #[serde(default)]
            file_transfer: bool,
            #[serde(default)]
            tty_attach: bool,
            #[serde(default)]
            sealed: Sealed,
        }
        let member: Member =
            serde_json::from_value(member.clone()).map_err(|e| bad(e.to_string()))?;
        let kind = ProviderKind::new(member.kind.clone()).map_err(|e| bad(e.to_string()))?;
        let mut verbs = BTreeSet::new();
        for name in &member.verbs {
            let verb =
                crate::wire::verb_of(name).ok_or_else(|| bad(format!("{name} is not a verb")))?;
            if !verbs.insert(verb) {
                return Err(bad(format!("{name} is named twice")));
            }
        }
        if verbs.is_empty() {
            return Err(bad("it names no verb"));
        }
        for (one, other) in PAIRS {
            if verbs.contains(&one) != verbs.contains(&other) {
                return Err(bad(format!(
                    "{} and {} are served together or not at all",
                    verb_name(one),
                    verb_name(other)
                )));
            }
        }
        if member.class != "evidence_only" {
            return Err(bad(format!(
                "its class is {}; a bundle may declare evidence_only only",
                member.class
            )));
        }
        for pointer in member
            .narrowing
            .architectures
            .iter()
            .chain(&member.narrowing.max_memory_mib)
            .chain(member.sockets.iter().map(|s| &s.pointer))
            .chain(&member.sealed.pointers)
        {
            if !pointer.is_empty() && !pointer.starts_with('/') {
                return Err(bad(format!("{pointer:?} is not a JSON Pointer")));
            }
        }
        let pattern = SchemaDoc::parse(
            &json!({"type": "string", "pattern": member.sealed.pattern}).to_string(),
        )
        .map_err(|e| bad(format!("sealed.pattern: {e}")))?;
        Ok(Provider {
            bundle: bundle.to_owned(),
            kind,
            verbs,
            constraints: member.constraints,
            class: ProviderClass::EvidenceOnly,
            schema,
            narrowing: member.narrowing,
            sockets: member.sockets,
            ready: member.ready,
            economics: member.economics,
            file_transfer: member.file_transfer,
            tty_attach: member.tty_attach,
            sealed: member.sealed,
            pattern,
        })
    }

    /// The constraints an instance with `configuration` serves: the kind's, narrowed by the
    /// role's pointers, or why the configuration widens them.
    pub fn narrowed(&self, configuration: &Value) -> Result<Constraints, String> {
        let mut constraints = self.constraints.clone();
        if let Some(arch) = self
            .narrowing
            .architectures
            .as_deref()
            .and_then(|p| configuration.pointer(p))
        {
            let arch = arch
                .as_str()
                .ok_or_else(|| format!("its architecture {arch} is not a name"))?;
            if !constraints.architectures.iter().any(|a| a == arch) {
                return Err(format!("arch {arch} is not one the kind runs"));
            }
            constraints.architectures = vec![arch.to_owned()];
        }
        if let Some(memory) = self
            .narrowing
            .max_memory_mib
            .as_deref()
            .and_then(|p| configuration.pointer(p))
        {
            let memory = memory
                .as_u64()
                .and_then(|m| u32::try_from(m).ok())
                .ok_or_else(|| format!("its most memory {memory} is not a number of MiB"))?;
            constraints.max_memory_mib = Some(
                constraints
                    .max_memory_mib
                    .map_or(memory, |kind| kind.min(memory)),
            );
        }
        Ok(constraints)
    }
}

/// One socket rule resolved for a configured instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AllowedSocket {
    /// The socket path the bundle names in `deps.http` (either explicitly configured or the
    /// manifest default).
    pub(crate) path: PathBuf,
    /// True when the instance omitted an explicit `socket` and the rule defaulted to the Docker
    /// engine socket (`/var/run/docker.sock`), so the unconfined host daemon resolves the live
    /// Docker socket (honoring `DOCKER_HOST`, rootless `$XDG_RUNTIME_DIR/docker.sock`, Docker
    /// Desktop, OrbStack, Colima, `/var/run/docker.sock`, Rancher Desktop).
    pub(crate) auto_docker: bool,
}

impl Provider {
    /// The sockets an instance with `configuration` may reach through `deps.http`, with whether
    /// an omitted Docker default should resolve lazily on the host.
    pub(crate) fn allowed_sockets(&self, configuration: &Value) -> Vec<AllowedSocket> {
        self.sockets
            .iter()
            .filter_map(|rule| {
                if let Some(explicit) = configuration.pointer(&rule.pointer).and_then(Value::as_str)
                {
                    Some(AllowedSocket {
                        path: PathBuf::from(explicit),
                        auto_docker: false,
                    })
                } else {
                    rule.default.clone().map(|default| AllowedSocket {
                        auto_docker: default == Path::new(DEFAULT_DOCKER_SOCKET),
                        path: default,
                    })
                }
            })
            .collect()
    }

    /// The sockets an instance with `configuration` may reach through `deps.http`.
    pub fn sockets(&self, configuration: &Value) -> Vec<PathBuf> {
        self.allowed_sockets(configuration)
            .into_iter()
            .map(|s| s.path)
            .collect()
    }

    /// Every host socket path that should be masked inside the bundle's sandbox (`bwrap` /
    /// `sandbox-exec`) so confined providers must go through `deps.http`: includes the configured
    /// sockets plus host Docker discovery candidates when `socket` is omitted.
    pub fn confined_sockets(&self, configuration: &Value) -> Vec<PathBuf> {
        self.confined_sockets_under(configuration, &DockerSocketEnv::from_process())
    }

    /// [`Self::confined_sockets`] under `env`. `DOCKER_HOST` narrows discovery to its one
    /// socket, so the default candidates are masked beside it: naming one socket must not
    /// leave the host's other Docker sockets open to the sandbox.
    fn confined_sockets_under(&self, configuration: &Value, env: &DockerSocketEnv) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut push = |path: PathBuf| {
            if !out.contains(&path) {
                out.push(path);
            }
        };
        let defaults = DockerSocketEnv {
            docker_host: None,
            ..env.clone()
        };
        for allowed in self.allowed_sockets(configuration) {
            push(allowed.path);
            if allowed.auto_docker {
                for candidate in docker_socket_candidates(env)
                    .into_iter()
                    .chain(docker_socket_candidates(&defaults))
                {
                    push(candidate);
                }
            }
        }
        out
    }

    /// The capture a seal keeps in `native`, by the role's rule.
    pub fn sealed(&self, native: &Value) -> Option<sw_compute::CaptureId> {
        self.sealed
            .pointers
            .iter()
            .filter_map(|p| native.pointer(p))
            .filter_map(Value::as_str)
            .find(|id| self.pattern.check(&json!(id)).is_ok())
            .map(|id| sw_compute::CaptureId(id.to_owned()))
    }
}

/// The provider member of the manifest the kind's factory and role make.
fn member(factory: &Factory, role: &Role) -> Value {
    let mut out = json!({
        "kind": factory.kind.as_str(),
        "verbs": factory.verbs.iter().map(|v| verb_name(*v)).collect::<Vec<_>>(),
        "constraints": factory.constraints,
        "class": "evidence_only",
        "narrowing": role.narrowing,
        "sockets": role.sockets,
        "ready": role.ready,
        "sealed": role.sealed,
    });
    if role.file_transfer {
        out["file_transfer"] = json!(true);
    }
    if role.tty_attach {
        out["tty_attach"] = json!(true);
    }
    if role.economics {
        out["economics"] = json!(true);
    }
    out
}

impl Role {
    /// Derives the closed typed [`BundleCap`] list for a compute provider role.
    pub fn caps(&self, factory: &Factory) -> Vec<BundleCap> {
        let mut caps = vec![BundleCap::Stdio];
        if !self.destinations.is_empty() || !self.sockets.is_empty() {
            caps.push(BundleCap::HttpBroker);
        }
        if self
            .sockets
            .iter()
            .any(|s| s.default.as_deref() == Some(Path::new(DEFAULT_DOCKER_SOCKET)))
        {
            caps.push(BundleCap::DockerSocket);
        }
        if self.file_transfer {
            caps.push(BundleCap::FileTransfer);
        }
        if factory.verbs.contains(&Verb::Capture) {
            caps.push(BundleCap::Captures);
        }
        caps.sort();
        caps.dedup();
        caps
    }
}

/// The manifest and the schema documents its digests name, as `manifest.json` and
/// `schemas.json` hold them, written from the kind's factory and role.
pub fn manifest(factory: &Factory, role: &Role) -> (Value, BTreeMap<String, Value>) {
    let schema = factory.schema.digest().to_string();
    let mut manifest = json!({
        "bundle": role.bundle,
        "version": role.version,
        "publisher": role.publisher,
        "host_protocol": {"min": PROTOCOL, "max": PROTOCOL},
        "platforms": role.platforms,
        "host": "subprocess",
        "provides": [],
        "requires": [],
        "optional": [],
        "configuration": schema,
        "permissions": [],
        "network": [],
        "secrets": [],
        "devices": [],
        "limits": {"in_flight": role.in_flight},
        "caps": role.caps(factory),
        "provider": member(factory, role),
    });
    for (name, value) in [
        ("memory_mib", role.resources.memory_mib),
        ("cpu_percent", role.resources.cpu_percent),
        ("tasks", role.resources.tasks),
    ] {
        if let Some(value) = value {
            manifest["limits"][name] = json!(value);
        }
    }
    if !role.destinations.is_empty() {
        manifest["destinations"] = json!(role.destinations);
    }
    let schemas = BTreeMap::from([(schema, factory.schema.value().clone())]);
    (manifest, schemas)
}

/// The RFC 8785 digest of `manifest`, the digest its process says hello with.
pub fn digest(manifest: &Value) -> Result<String, RoleError> {
    sw_digest::digest::<sw_digest::Bundle>(&manifest.to_string())
        .map(|d| d.to_string())
        .map_err(|e| bad(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(member: Value) -> Result<Provider, RoleError> {
        Provider::read(
            "k",
            &member,
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        )
    }

    fn member(verbs: &[&str], class: &str) -> Value {
        json!({
            "kind": "k",
            "verbs": verbs,
            "constraints": {"architectures": ["amd64", "arm64"], "isolation": "container", "persistence": "persistent", "allocation": "allocate", "hosts": []},
            "class": class,
            "narrowing": {"architectures": "/arch", "max_memory_mib": "/max_memory_mib"},
            "sockets": [{"pointer": "/socket", "default": "/var/run/k.sock"}],
            "sealed": {"pointers": ["/capture/image", "/image"], "pattern": "^sha256:[0-9a-f]{4}$"},
        })
    }

    #[test]
    fn a_role_pairs_its_verbs_and_claims_evidence_only() {
        assert!(
            provider(member(
                &["inventory", "allocate", "delete"],
                "evidence_only"
            ))
            .is_ok()
        );
        assert!(provider(member(&["inventory", "allocate"], "evidence_only")).is_err());
        assert!(provider(member(&["inventory"], "authoritative")).is_err());
        assert!(provider(member(&[], "evidence_only")).is_err());
    }

    #[test]
    fn an_instance_narrows_and_reaches_its_own_socket_and_a_seal_names_its_capture() {
        let role = provider(member(&["inventory"], "evidence_only")).expect("a role");
        let narrowed = role
            .narrowed(&json!({"arch": "arm64", "max_memory_mib": 64}))
            .expect("narrowed");
        assert_eq!(narrowed.architectures, ["arm64"]);
        assert_eq!(narrowed.max_memory_mib, Some(64));
        assert!(role.narrowed(&json!({"arch": "riscv"})).is_err());
        assert_eq!(role.sockets(&json!({})), [PathBuf::from("/var/run/k.sock")]);
        assert_eq!(
            role.sockets(&json!({"socket": "/tmp/d.sock"})),
            [PathBuf::from("/tmp/d.sock")]
        );
        assert_eq!(
            role.sealed(&json!({"capture": {"image": "sha256:abcd"}})),
            Some(sw_compute::CaptureId("sha256:abcd".into()))
        );
        assert_eq!(role.sealed(&json!({"image": "sha256:zz"})), None);
    }

    #[test]
    fn provider_role_ignores_unknown_optional_fields_and_keeps_required_checks() {
        let mut widened = member(&["inventory"], "evidence_only");
        widened["future_flag"] = json!(true);
        widened["narrowing"]["future_gpu"] = json!("/gpu");
        widened["sockets"][0]["future_tls"] = json!(true);
        widened["sealed"]["future_format"] = json!("oci");
        assert!(provider(widened).is_ok());

        let mut missing_required = member(&["inventory"], "evidence_only");
        missing_required.as_object_mut().unwrap().remove("kind");
        assert!(provider(missing_required).is_err());
    }

    #[test]
    fn omitted_docker_socket_enables_host_discovery_and_confinement_while_explicit_stays_verbatim()
    {
        let mut docker_member = member(&["inventory"], "evidence_only");
        docker_member["kind"] = json!("docker");
        docker_member["sockets"] =
            json!([{"pointer": "/socket", "default": DEFAULT_DOCKER_SOCKET}]);
        let role = provider(docker_member).expect("docker role");

        let omitted = role.allowed_sockets(&json!({}));
        assert_eq!(
            omitted,
            [AllowedSocket {
                path: PathBuf::from(DEFAULT_DOCKER_SOCKET),
                auto_docker: true,
            }]
        );
        let confined = role.confined_sockets(&json!({}));
        assert!(confined.contains(&PathBuf::from(DEFAULT_DOCKER_SOCKET)));

        let explicit = role.allowed_sockets(&json!({"socket": "/tmp/pinned.sock"}));
        assert_eq!(
            explicit,
            [AllowedSocket {
                path: PathBuf::from("/tmp/pinned.sock"),
                auto_docker: false,
            }]
        );
        assert_eq!(
            role.confined_sockets(&json!({"socket": "/tmp/pinned.sock"})),
            [PathBuf::from("/tmp/pinned.sock")]
        );
    }

    /// `DOCKER_HOST` used to replace the candidate list, so the sandbox masked that one
    /// socket and left `/var/run/docker.sock` and the per-user sockets reachable.
    #[test]
    fn docker_host_adds_its_socket_to_the_masked_set_and_never_unmasks_the_defaults() {
        let mut docker_member = member(&["inventory"], "evidence_only");
        docker_member["kind"] = json!("docker");
        docker_member["sockets"] =
            json!([{"pointer": "/socket", "default": DEFAULT_DOCKER_SOCKET}]);
        let role = provider(docker_member).expect("docker role");
        let env = DockerSocketEnv {
            docker_host: None,
            xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
            home: Some(PathBuf::from("/home/alice")),
        };
        let defaults = role.confined_sockets_under(&json!({}), &env);
        assert!(defaults.contains(&PathBuf::from("/run/user/1000/docker.sock")));

        for docker_host in ["unix:///custom/docker.sock", "tcp://127.0.0.1:2375"] {
            let confined = role.confined_sockets_under(
                &json!({}),
                &DockerSocketEnv {
                    docker_host: Some(docker_host.into()),
                    ..env.clone()
                },
            );
            for path in &defaults {
                assert!(confined.contains(path), "{docker_host} unmasks {path:?}");
            }
        }
        let custom = role.confined_sockets_under(
            &json!({}),
            &DockerSocketEnv {
                docker_host: Some("unix:///custom/docker.sock".into()),
                ..env
            },
        );
        assert!(custom.contains(&PathBuf::from("/custom/docker.sock")));
    }
}
