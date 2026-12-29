//! Deterministic binary and test cache key computation for the prebuilt daemon harness.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::LandError;
use crate::harness_meta::{Crate, DIST_CONFIG};
use crate::harness_snapshot::{HostSnapshot, tree_ids, tree_of};

/// Fast debug harness profile.
pub const DEV_PROFILE: &str = "dev";
/// Default gates harness profile.
pub const GATES_PROFILE: &str = "gates";
/// Shipped release-equivalent harness profile.
pub const DIST_PROFILE: &str = "dist";
/// Environment variable selecting the daemon build profile for the harness.
pub const HARNESS_PROFILE_ENV: &str = "SOMEWHERE_HARNESS_PROFILE";

pub(crate) const TESTS_FOLDER: &str = "tests";

pub(crate) const HARNESS_FILES: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "rust-toolchain",
    DIST_CONFIG,
    "cli/internal/updater/official_trust_roots.json",
    "clients/cli/internal/updater/official_trust_roots.json",
    "clients/cli/pkg/updater/official_trust_roots.json",
];

pub(crate) const HARNESS_FOLDERS: &[&str] = &[
    "cli/internal/assets/provision",
    "clients/cli/internal/assets/provision",
    "clients/cli/pkg/assets/provision",
    "tools/internal/assets/provision",
    "runtime/internal/assets/provision",
    "clients/web",
];

pub(crate) const STAMP_VARS: &[&str] = &[
    "SOMEWHERE_VERSION",
    "SOMEWHERE_COMMIT",
    "SOMEWHERE_BUILD_DATE",
];

pub(crate) const CARGO_ENV_UNSET: &[&str] = &[
    "MAKEFLAGS",
    "MFLAGS",
    "MAKELEVEL",
    "MAKEOVERRIDES",
    "CARGO_MAKEFLAGS",
    "RUSTUP_TOOLCHAIN",
    "RUSTFLAGS",
    "CARGO_BUILD_BUILD_DIR",
    "SOMEWHERE_VERSION",
    "SOMEWHERE_COMMIT",
    "SOMEWHERE_BUILD_DATE",
];

/// Returns the harness profile named by `SOMEWHERE_HARNESS_PROFILE` (`gates` by default).
pub fn harness_profile() -> Result<String, LandError> {
    let val = std::env::var(HARNESS_PROFILE_ENV).unwrap_or_default();
    match val.as_str() {
        "" | GATES_PROFILE => Ok(GATES_PROFILE.to_owned()),
        DEV_PROFILE => Ok(DEV_PROFILE.to_owned()),
        DIST_PROFILE => Ok(DIST_PROFILE.to_owned()),
        other => Err(LandError::Message(format!(
            "{HARNESS_PROFILE_ENV}={other}: the harness builds swd with the {DEV_PROFILE}, {GATES_PROFILE} or shipped {DIST_PROFILE} profile"
        ))),
    }
}

/// Names the Rust packages and binaries a checkout's daemon harness uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessSpec {
    /// Daemon crate package name.
    pub daemon_pkg: String,
    /// Daemon binary name.
    pub daemon_bin: String,
    /// Harness helper binary name.
    pub harness_bin: String,
    /// Docker provider crate package name.
    pub docker_pkg: String,
    /// Docker provider binary name.
    pub docker_bin: String,
    /// Broker crate package name.
    pub broker_pkg: String,
    /// Broker binary name.
    pub broker_bin: String,
}

impl Default for HarnessSpec {
    fn default() -> Self {
        Self {
            daemon_pkg: "swd".to_owned(),
            daemon_bin: "swd".to_owned(),
            harness_bin: "swd-harness".to_owned(),
            docker_pkg: "sw-provider-docker".to_owned(),
            docker_bin: "sw-kind-docker".to_owned(),
            broker_pkg: "sw-broker".to_owned(),
            broker_bin: "sw-broker".to_owned(),
        }
    }
}

impl HarnessSpec {
    pub(crate) fn normalized(&self) -> Self {
        let d = Self::default();
        Self {
            daemon_pkg: if self.daemon_pkg.is_empty() {
                d.daemon_pkg
            } else {
                self.daemon_pkg.clone()
            },
            daemon_bin: if self.daemon_bin.is_empty() {
                d.daemon_bin
            } else {
                self.daemon_bin.clone()
            },
            harness_bin: if self.harness_bin.is_empty() {
                d.harness_bin
            } else {
                self.harness_bin.clone()
            },
            docker_pkg: if self.docker_pkg.is_empty() {
                d.docker_pkg
            } else {
                self.docker_pkg.clone()
            },
            docker_bin: if self.docker_bin.is_empty() {
                d.docker_bin
            } else {
                self.docker_bin.clone()
            },
            broker_pkg: if self.broker_pkg.is_empty() {
                d.broker_pkg
            } else {
                self.broker_pkg.clone()
            },
            broker_bin: if self.broker_bin.is_empty() {
                d.broker_bin
            } else {
                self.broker_bin.clone()
            },
        }
    }

    pub(crate) fn is_default(&self) -> bool {
        self.normalized() == Self::default()
    }

    pub(crate) fn binaries(&self, profile: &str) -> Vec<HarnessBinary> {
        let s = self.normalized();
        vec![
            HarnessBinary {
                package: s.daemon_pkg,
                bin: s.daemon_bin.clone(),
                profile: profile.to_owned(),
                features: Vec::new(),
                dest: format!("{profile}/{}", s.daemon_bin),
                env: "SOMEWHERE_SWD_BINARY".to_owned(),
                stamped: true,
            },
            HarnessBinary {
                package: self.daemon_pkg.clone(),
                bin: s.harness_bin.clone(),
                profile: DEV_PROFILE.to_owned(),
                features: vec!["harness".to_owned()],
                dest: s.harness_bin,
                env: "SOMEWHERE_SWD_HARNESS".to_owned(),
                stamped: false,
            },
            HarnessBinary {
                package: s.docker_pkg,
                bin: s.docker_bin.clone(),
                profile: DEV_PROFILE.to_owned(),
                features: Vec::new(),
                dest: s.docker_bin,
                env: "SOMEWHERE_DOCKER_BUNDLE".to_owned(),
                stamped: false,
            },
            HarnessBinary {
                package: s.broker_pkg,
                bin: s.broker_bin.clone(),
                profile: DEV_PROFILE.to_owned(),
                features: Vec::new(),
                dest: s.broker_bin,
                env: String::new(),
                stamped: false,
            },
        ]
    }

    pub(crate) fn roots(&self) -> [String; 3] {
        let s = self.normalized();
        [s.daemon_pkg, s.docker_pkg, s.broker_pkg]
    }

    pub(crate) fn test_args(&self) -> Vec<String> {
        let s = self.normalized();
        vec![
            "test".to_owned(),
            "-p".to_owned(),
            s.daemon_pkg,
            "--locked".to_owned(),
            "--features".to_owned(),
            "harness".to_owned(),
        ]
    }
}

/// One compiled binary tracked by the harness cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HarnessBinary {
    pub package: String,
    pub bin: String,
    pub profile: String,
    pub features: Vec<String>,
    pub dest: String,
    pub env: String,
    pub stamped: bool,
}

impl HarnessBinary {
    pub(crate) fn cargo_args(&self) -> Vec<String> {
        let mut args = vec![
            "build".to_owned(),
            "-p".to_owned(),
            self.package.clone(),
            "--locked".to_owned(),
            "--bin".to_owned(),
            self.bin.clone(),
        ];
        if self.profile != DEV_PROFILE {
            args.push("--profile".to_owned());
            args.push(self.profile.clone());
        }
        if self.profile == DIST_PROFILE {
            args.push("--config".to_owned());
            args.push(DIST_CONFIG.to_owned());
        }
        if !self.features.is_empty() {
            args.push("--features".to_owned());
            args.push(self.features.join(","));
        }
        args
    }
}

/// Content-addressed digest for the compiled harness binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessKey {
    /// 64-character lowercase SHA-256 hex digest.
    pub hex: String,
    /// Canonical input description hashed to produce `hex`.
    pub text: String,
    /// Cargo profile used for the daemon binary.
    pub profile: String,
    /// Package/binary spec.
    pub spec: HarnessSpec,
}

impl HarnessKey {
    /// First 12 hex digits of the key.
    pub fn short(&self) -> &str {
        &self.hex[..self.hex.len().min(12)]
    }

    pub(crate) fn binaries(&self) -> Vec<HarnessBinary> {
        self.spec.normalized().binaries(&self.profile)
    }
}

/// Content-addressed digest for the harness test suite plus the binary key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestsKey {
    /// 64-character lowercase SHA-256 hex digest.
    pub hex: String,
    /// Canonical input description hashed to produce `hex`.
    pub text: String,
}

impl TestsKey {
    /// First 12 hex digits of the key.
    pub fn short(&self) -> &str {
        &self.hex[..self.hex.len().min(12)]
    }
}

/// Pair of binary and tests keys for a checkout revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessKeys {
    /// Key covering the compiled binaries.
    pub binary: HarnessKey,
    /// Key covering the harness tests and binary key.
    pub tests: TestsKey,
    /// Git tree object ID the keys were computed from.
    pub(crate) tree: String,
}

pub(crate) fn harness_stamp(key: &HarnessKey) -> BTreeMap<String, String> {
    let stamp = format!("harness-{}", key.short());
    BTreeMap::from([
        ("SOMEWHERE_VERSION".to_owned(), stamp.clone()),
        ("SOMEWHERE_COMMIT".to_owned(), stamp),
    ])
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[derive(Debug, Clone)]
pub(crate) struct KeyInputs {
    pub profile: String,
    pub spec: HarnessSpec,
    pub crates: Vec<String>,
    pub files: Vec<String>,
    pub config: Vec<String>,
    pub toolchain: String,
    pub env: Vec<String>,
}

impl KeyInputs {
    pub(crate) fn key(&self) -> HarnessKey {
        let profile = if self.profile.is_empty() {
            GATES_PROFILE
        } else {
            &self.profile
        };
        let spec = self.spec.normalized();
        let mut b = String::new();
        b.push_str("forge harness binary key 6\n");
        let _ = writeln!(b, "profile {profile}");
        for bin in spec.binaries(profile) {
            let _ = writeln!(
                b,
                "binary {} cargo {} stamped={}",
                bin.dest,
                bin.cargo_args().join(" "),
                bin.stamped
            );
        }
        let _ = writeln!(b, "unset {}", STAMP_VARS.join(" "));
        for (name, lines) in [
            ("crate", &self.crates),
            ("file", &self.files),
            ("config", &self.config),
        ] {
            for l in lines {
                let _ = writeln!(b, "{name} {l}");
            }
        }
        for line in self.toolchain.trim().split('\n') {
            let _ = writeln!(b, "toolchain {}", line.trim());
        }
        for e in &self.env {
            let _ = writeln!(b, "env {e}");
        }
        let hex = sha256_hex(b.as_bytes());
        HarnessKey {
            hex,
            text: b,
            profile: profile.to_owned(),
            spec,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct TestsInputs {
    pub binary: String,
    pub spec: HarnessSpec,
    pub crates: Vec<String>,
    pub groups: Vec<String>,
}

impl TestsInputs {
    pub(crate) fn key(&self) -> TestsKey {
        let spec = self.spec.normalized();
        let mut b = String::new();
        b.push_str("forge harness tests key 1\n");
        let _ = writeln!(b, "binary {}", self.binary);
        let _ = writeln!(b, "tests cargo {}", spec.test_args().join(" "));
        for (name, lines) in [("crate", &self.crates), ("group", &self.groups)] {
            for l in lines {
                let _ = writeln!(b, "{name} {l}");
            }
        }
        let hex = sha256_hex(b.as_bytes());
        TestsKey { hex, text: b }
    }
}

fn closure_of(crates: &[Crate], roots: &[String], dev: bool) -> Vec<Crate> {
    let by_name: BTreeMap<&str, &Crate> = crates.iter().map(|c| (c.name.as_str(), c)).collect();
    let mut seen = BTreeSet::new();
    let mut stack: Vec<&str> = roots.iter().map(String::as_str).collect();
    while let Some(name) = stack.pop() {
        let Some(c) = by_name.get(name) else {
            continue;
        };
        if !seen.insert(name) {
            continue;
        }
        for d in &c.deps {
            stack.push(d.as_str());
        }
        if dev {
            for d in &c.dev_deps {
                stack.push(d.as_str());
            }
        }
    }
    let mut out: Vec<Crate> = crates
        .iter()
        .filter(|c| seen.contains(c.name.as_str()))
        .cloned()
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn groups_of(crates: &[Crate]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for c in crates {
        let top = c.dir.split('/').next().unwrap_or(&c.dir);
        set.insert(top.to_owned());
    }
    set.into_iter().collect()
}

/// Computes the binary and tests harness keys for `rev` (or working tree when empty).
pub(crate) fn harness_key_with_snapshot(
    root: &Path,
    rev: &str,
    snap: &HostSnapshot,
) -> Result<(HarnessKeys, Vec<Crate>), LandError> {
    let spec = HarnessSpec::default();
    let roots = spec.roots();
    let closure = closure_of(&snap.crates, &roots, true);
    let binaries = closure_of(&snap.crates, &roots, false);
    let groups = groups_of(&closure);

    let mut paths: Vec<String> = closure.iter().map(|c| c.dir.clone()).collect();
    let closure_len = paths.len();
    let groups_end = closure_len + groups.len();
    paths.extend(groups.iter().cloned());
    paths.extend(HARNESS_FILES.iter().map(|s| (*s).to_owned()));
    paths.extend(HARNESS_FOLDERS.iter().map(|s| (*s).to_owned()));

    let tree = tree_of(root, rev, &paths)?;
    let mut ids = tree_ids(root, &tree, &paths[..closure_len])?;
    let group_ids = tree_ids(root, &tree, &paths[closure_len..groups_end])?;
    ids.extend(group_ids);
    let extra_ids = tree_ids(root, &tree, &paths[groups_end..])?;
    ids.extend(extra_ids);

    let folders: Vec<String> = binaries.iter().map(|c| format!("{}/", c.dir)).collect();
    let entries = tree_ids(root, &tree, &folders)?;

    let mut crate_lines = Vec::new();
    for c in &binaries {
        if !ids.contains_key(&c.dir) {
            return Err(LandError::Message(format!(
                "{}'s folder {} is not in the tree",
                c.name, c.dir
            )));
        }
        let prefix = format!("{}/", c.dir);
        let mut mine: Vec<&String> = entries
            .keys()
            .filter(|p| {
                p.strip_prefix(&prefix)
                    .is_some_and(|rest| !rest.contains('/'))
            })
            .collect();
        mine.sort();
        let tests_entry = format!("{}/{TESTS_FOLDER}", c.dir);
        for p in mine {
            if p != &tests_entry {
                crate_lines.push(format!("{} {p} {}", c.name, entries[p]));
            }
        }
    }

    let mut file_lines = Vec::new();
    for f in HARNESS_FILES.iter().chain(HARNESS_FOLDERS.iter()) {
        let id = ids.get(*f).map_or("absent", String::as_str);
        file_lines.push(format!("{f} {id}"));
    }

    let binary = KeyInputs {
        profile: snap.profile.clone(),
        spec: spec.clone(),
        crates: crate_lines,
        files: file_lines,
        config: snap.config.clone(),
        toolchain: snap.toolchain.clone(),
        env: snap.env.clone(),
    }
    .key();

    let mut test_crates = Vec::new();
    for c in &closure {
        let Some(id) = ids.get(&c.dir) else {
            return Err(LandError::Message(format!(
                "{}'s folder {} is not in the tree",
                c.name, c.dir
            )));
        };
        test_crates.push(format!("{} {} {id}", c.name, c.dir));
    }
    let test_groups: Vec<String> = groups
        .iter()
        .map(|g| format!("{g} {}", ids.get(g).map_or("", String::as_str)))
        .collect();
    let tests = TestsInputs {
        binary: binary.hex.clone(),
        spec,
        crates: test_crates,
        groups: test_groups,
    }
    .key();

    Ok((
        HarnessKeys {
            binary,
            tests,
            tree,
        },
        binaries,
    ))
}
