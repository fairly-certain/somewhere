//! Input/output shapes, argument schema helpers, and Law 8 sanitization for `compute.advise.v1`.

use serde::{Deserialize, Serialize};
use sw_compute::{BillingModel, HostPressure, PressureBand};
use sw_verb::schemars::JsonSchema;

use crate::placement::Candidate;
use crate::providers::ProviderRow;
use crate::requirements::{JurisdictionAsked, ResidencyAsked, WorkloadShape};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub(crate) enum AdviseMode {
    #[default]
    Auto,
    Local,
    Remote,
}

/// Input arguments for `compute.advise.v1`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct AdviseArguments {
    #[serde(default)]
    pub workload: Option<String>,
    #[serde(default)]
    pub command_class: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub memory_mib: Option<u64>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    #[schemars(with = "WorkloadShape")]
    pub workload_shape: Option<WorkloadShape>,
    #[serde(default)]
    pub shards: Option<u32>,
    #[serde(default)]
    pub estimated_duration_secs: Option<u32>,
    #[serde(default)]
    #[schemars(with = "ResidencyAsked")]
    pub residency: Option<ResidencyAsked>,
    #[serde(default)]
    #[schemars(with = "JurisdictionAsked")]
    pub jurisdiction: Option<JurisdictionAsked>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub needs_vpn: Option<bool>,
    #[serde(default)]
    pub bound_target: Option<String>,
    #[serde(default)]
    pub instance: Option<String>,
    #[serde(default)]
    #[schemars(with = "AdviseMode")]
    pub mode: Option<AdviseMode>,
    #[serde(default)]
    pub allow_payg: Option<bool>,
    #[serde(default)]
    #[schemars(schema_with = "crate::schema::budget")]
    pub budget_per_hour: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct AdviseHostPressure {
    pub(crate) band: PressureBand,
    pub(crate) cpu_load_ratio: f64,
    pub(crate) mem_available_mib: u64,
    pub(crate) mem_total_mib: u64,
    pub(crate) active_heavy_jobs: u32,
}

impl From<&HostPressure> for AdviseHostPressure {
    fn from(hp: &HostPressure) -> Self {
        Self {
            band: hp.band,
            cpu_load_ratio: (hp.cpu_load_ratio * 100.0).round() / 100.0,
            mem_available_mib: hp.mem_available_mib,
            mem_total_mib: hp.mem_total_mib,
            active_heavy_jobs: hp.active_heavy_jobs,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct AdviceFallback {
    pub(crate) decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) instance: Option<String>,
    pub(crate) reason: String,
}

/// Output of `compute.advise.v1`.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct AdviceMade {
    pub(crate) decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) instance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) billing_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) account_scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) estimated_hourly_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) estimated_cost_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::object")]
    pub(crate) host_pressure: Option<AdviseHostPressure>,
    pub(crate) reason: String,
    pub(crate) needs_approval: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) plan_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::object_or_null")]
    pub(crate) fallback: Option<AdviceFallback>,
    pub(crate) next_action: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) next_actions: Vec<String>,
}

pub(crate) fn infer_default_memory_mib(
    explicit_memory_mib: Option<u64>,
    workload: Option<&str>,
    cmd_head: Option<&str>,
    estimated_duration_secs: Option<u32>,
) -> u64 {
    if let Some(m) = explicit_memory_mib.filter(|&m| m > 0) {
        return m;
    }
    let workload = workload.unwrap_or_default().to_ascii_lowercase();
    if workload.contains("full") {
        return 32768;
    }
    let raw_head = cmd_head.unwrap_or_default().trim();
    let exe = raw_head.split_ascii_whitespace().next().unwrap_or_default();
    let exe = exe.strip_prefix("./").unwrap_or(exe).to_ascii_lowercase();
    if workload.contains("android")
        || workload.contains("e2e")
        || workload.contains("core")
        || workload.contains("gradle")
        || matches!(exe.as_str(), "gradle" | "gradlew")
    {
        return 16384;
    }
    if workload.contains("small")
        || workload.contains("quick")
        || workload.contains("unit")
        || estimated_duration_secs.is_some_and(|s| s < 15)
    {
        return 1024;
    }
    if matches!(
        exe.as_str(),
        "go" | "python"
            | "python3"
            | "pytest"
            | "node"
            | "npm"
            | "pnpm"
            | "yarn"
            | "bun"
            | "deno"
            | "sh"
            | "bash"
            | "zsh"
            | "dash"
            | "fish"
            | "echo"
            | "printf"
            | "ls"
            | "pwd"
            | "cat"
            | "true"
            | "false"
            | "git"
    ) {
        return 1024;
    }
    if workload.contains("check") {
        return 4096;
    }
    if matches!(
        exe.as_str(),
        "cargo"
            | "cargo-nextest"
            | "nextest"
            | "rustc"
            | "make"
            | "gmake"
            | "bazel"
            | "buck2"
            | "cmake"
            | "mvn"
            | "mvnw"
            | "xcodebuild"
            | "swift"
            | "dotnet"
    ) || workload.contains("cargo")
        || workload.contains("rust")
        || workload.contains("build")
    {
        return 8192;
    }
    1024
}

pub(crate) fn infer_memory_mib(args: &AdviseArguments, cmd_head: &str) -> u64 {
    infer_default_memory_mib(
        args.memory_mib,
        args.workload.as_deref(),
        Some(cmd_head),
        args.estimated_duration_secs,
    )
}

pub(crate) fn infer_shape(args: &AdviseArguments, cmd_head: &str) -> Option<WorkloadShape> {
    if args.shards.unwrap_or(1) > 1 {
        return Some(WorkloadShape::Fanout);
    }
    if let Some(shape) = args.workload_shape {
        return Some(shape);
    }
    let head = cmd_head.strip_prefix("./").unwrap_or(cmd_head);
    if head.starts_with("cargo")
        || head.starts_with("gradlew")
        || head.starts_with("gradle")
        || head.starts_with("mvn")
        || head.starts_with("playwright")
        || head.starts_with("make")
    {
        return Some(WorkloadShape::LongBuild);
    }
    None
}

pub(crate) fn is_trivial_command(args: &AdviseArguments, cmd_head: &str) -> bool {
    if args.estimated_duration_secs.is_some_and(|s| s < 15) {
        return true;
    }
    matches!(
        cmd_head,
        "git status" | "git diff" | "git log" | "ls" | "pwd" | "echo"
    )
}

pub(crate) fn describe_args() -> [(&'static str, &'static str); 17] {
    [
        ("workload", "Workload label (e.g. rust-check)."),
        ("command_class", "Classified command token."),
        ("command", "Command head (sanitized)."),
        ("memory_mib", "Memory in MiB."),
        ("tags", "Required snapshot/toolchain tags."),
        (
            "workload_shape",
            "burst_cpu, interactive, long_build, or fanout.",
        ),
        ("shards", "Parallel shard count."),
        (
            "estimated_duration_secs",
            "Estimated seconds (<15s stays local).",
        ),
        ("residency", "Data-residency zone."),
        ("jurisdiction", "Legal jurisdiction."),
        ("region", "Region slug or prefix."),
        ("needs_vpn", "Requires corporate VPN."),
        ("bound_target", "Bound sandbox (<instance>/<machine>)."),
        ("instance", "Explicit provider instance override."),
        ("mode", "auto, local, or remote."),
        ("allow_payg", "Allow PAYG spend (default false)."),
        ("budget_per_hour", "Max hourly spend."),
    ]
}

pub(crate) fn is_local_row(row: &ProviderRow) -> bool {
    row.billing_model() == Some(BillingModel::LocalFree)
        || (row.economics.is_none() && row.cost.is_none() && row.primary)
}

pub(crate) trait RowBillingExt {
    fn billing_model(&self) -> Option<BillingModel>;
}

impl RowBillingExt for ProviderRow {
    fn billing_model(&self) -> Option<BillingModel> {
        self.economics
            .as_ref()
            .map(|e| e.billing_model)
            .or_else(|| self.cost.as_ref().map(|_| BillingModel::Payg))
    }
}

pub(crate) fn summarize_rejections(candidates: &[Candidate]) -> String {
    if candidates.is_empty() {
        return "No provider instances are configured or observed.".into();
    }
    let mut ordered: Vec<&Candidate> = candidates.iter().collect();
    ordered.sort_by_key(|c| {
        c.reasons
            .iter()
            .any(|r| r.code == crate::placement::ReasonCode::TagMismatch)
    });
    let parts: Vec<String> = ordered
        .into_iter()
        .take(4)
        .map(|c| {
            let codes: Vec<&str> = c.reasons.iter().map(|r| r.code.as_str()).collect();
            format!("{} ({})", c.instance, codes.join(", "))
        })
        .collect();
    format!("No provider instance fits: {}.", parts.join("; "))
}

#[cfg(test)]
mod tests {
    use super::{
        AdviseArguments, infer_default_memory_mib, infer_memory_mib, summarize_rejections,
    };
    use crate::placement::{Candidate, ReasonCode, Rejection};

    fn rejected(instance: &str, codes: &[ReasonCode]) -> Candidate {
        Candidate {
            owner: "dmn_test".into(),
            instance: instance.into(),
            kind: "boat".into(),
            accepted: false,
            reasons: codes
                .iter()
                .map(|&code| Rejection {
                    code,
                    detail: format!("{code:?}"),
                })
                .collect(),
            cost: None,
            cost_known: false,
            available_mib: 0,
            owned_mib: 0,
            generation: 0,
            configuration: None,
            billing_model: None,
            economics_summary: None,
            data_locality: None,
        }
    }

    #[test]
    fn summarize_rejections_prioritizes_tag_matching_candidates_before_take_4() {
        let candidates = vec![
            rejected("boat", &[ReasonCode::TagMismatch]),
            rejected("boat-app-core", &[ReasonCode::TagMismatch]),
            rejected("boat-app-full", &[ReasonCode::TagMismatch]),
            rejected("boat-app-small", &[ReasonCode::TagMismatch]),
            rejected("boat-dev", &[ReasonCode::MemoryLimit]),
            rejected("exe-dev", &[ReasonCode::MemoryLimit, ReasonCode::Capacity]),
        ];

        let summary = summarize_rejections(&candidates);
        assert_eq!(
            summary,
            "No provider instance fits: boat-dev (memory_limit); exe-dev (memory_limit, capacity); boat (tag_mismatch); boat-app-core (tag_mismatch)."
        );
    }

    #[test]
    fn summarize_rejections_handles_empty_and_all_tag_mismatch() {
        assert_eq!(
            summarize_rejections(&[]),
            "No provider instances are configured or observed."
        );

        let all_mismatch = vec![
            rejected("boat", &[ReasonCode::TagMismatch]),
            rejected("exe", &[ReasonCode::TagMismatch]),
        ];
        assert_eq!(
            summarize_rejections(&all_mismatch),
            "No provider instance fits: boat (tag_mismatch); exe (tag_mismatch)."
        );
    }

    #[test]
    fn infer_memory_mib_defaults_lightweight_commands_to_1024_and_preserves_heavy_tiers() {
        for cmd in [
            "go",
            "go test",
            "python",
            "python3",
            "pytest",
            "node",
            "npm test",
            "pnpm test",
            "bun test",
            "sh",
            "bash",
            "echo",
        ] {
            let args = AdviseArguments::default();
            assert_eq!(
                infer_memory_mib(&args, cmd),
                1024,
                "lightweight command {cmd:?} should default to 1024 MiB"
            );
        }

        for workload in ["small", "quick-check", "unit-tests"] {
            let args = AdviseArguments {
                workload: Some(workload.into()),
                ..AdviseArguments::default()
            };
            assert_eq!(
                infer_memory_mib(&args, ""),
                1024,
                "lightweight workload {workload:?} should default to 1024 MiB"
            );
        }

        // Unspecified general ad-hoc command defaults to 1024 MiB.
        assert_eq!(infer_default_memory_mib(None, None, None, None), 1024);

        // Heavy build/test commands keep 8192 MiB.
        for cmd in [
            "cargo",
            "cargo test",
            "rustc",
            "make smoke",
            "bazel test",
            "cmake",
            "mvn test",
        ] {
            let args = AdviseArguments::default();
            assert_eq!(
                infer_memory_mib(&args, cmd),
                8192,
                "heavy command {cmd:?} should infer 8192 MiB"
            );
        }

        // Gradle / android / e2e / core keep 16384 MiB.
        for (workload, cmd) in [
            (None, "gradle test"),
            (None, "./gradlew assemble"),
            (Some("android-build"), ""),
            (Some("e2e"), ""),
            (Some("core"), ""),
        ] {
            let args = AdviseArguments {
                workload: workload.map(str::to_owned),
                ..AdviseArguments::default()
            };
            assert_eq!(
                infer_memory_mib(&args, cmd),
                16384,
                "workload={workload:?} cmd={cmd:?} should infer 16384 MiB"
            );
        }

        // Full workloads keep 32768 MiB.
        let full = AdviseArguments {
            workload: Some("full-suite".into()),
            ..AdviseArguments::default()
        };
        assert_eq!(infer_memory_mib(&full, "go test"), 32768);

        // Explicit memory_mib is 100% respected without override.
        let explicit = AdviseArguments {
            workload: Some("full".into()),
            memory_mib: Some(2048),
            ..AdviseArguments::default()
        };
        assert_eq!(infer_memory_mib(&explicit, "cargo test"), 2048);
    }
}
