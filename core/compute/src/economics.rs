//! Provider economics, pricing tiers, allowances, and live quota telemetry.
//!
//! A provider reports its pricing tiers, billing model (`local_free`, `included_pool`,
//! `payg`), remaining allowance/wallet headroom, and live start/sandbox/snapshot quotas
//! through [`Economics`], beside the verbs. Every field beyond `currency`, `billing_model`,
//! `source`, and `tiers` is optional so local, included-plan, and pay-as-you-go providers
//! share one uniform shape without inventing numbers they do not observe.

use serde::{Deserialize, Serialize};
use sw_kernel_types::EffectFuture;

use crate::error::ProviderError;
use crate::factory::Cost;

/// Geographic data-residency zone where compute executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataResidency {
    /// Runs on the user's own local host.
    Local,
    /// European Union datacenters (e.g. Frankfurt, Dublin, Paris, Amsterdam, Helsinki).
    Eu,
    /// United States datacenters.
    Us,
    /// Switzerland datacenters.
    Ch,
    /// United Kingdom datacenters.
    Uk,
    /// Asia-Pacific datacenters.
    Ap,
}

impl DataResidency {
    pub fn as_str(self) -> &'static str {
        match self {
            DataResidency::Local => "local",
            DataResidency::Eu => "eu",
            DataResidency::Us => "us",
            DataResidency::Ch => "ch",
            DataResidency::Uk => "uk",
            DataResidency::Ap => "ap",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" => Some(Self::Local),
            "eu" => Some(Self::Eu),
            "us" => Some(Self::Us),
            "ch" => Some(Self::Ch),
            "uk" => Some(Self::Uk),
            "ap" => Some(Self::Ap),
            _ => None,
        }
    }

    /// Infers a residency zone from common cloud region identifiers (for example `fra1`,
    /// `dub1`, `eu`, `europe-west1`, `us-east-1`, `iad1`, `zrh`, `lon`, `tyo`).
    pub fn from_region(region: &str) -> Option<Self> {
        let r = region.trim().to_ascii_lowercase();
        if r.is_empty() {
            return None;
        }
        if r == "local" {
            return Some(Self::Local);
        }
        // Check non-EU European zones (CH, UK) before generic `europe-` / `eu-` prefixes.
        if r == "ch"
            || r.starts_with("ch-")
            || r == "europe-west6"
            || r.starts_with("europe-west6-")
            || r == "eu-central-2"
            || matches!(r.as_str(), "zrh" | "zrh1" | "gva")
        {
            return Some(Self::Ch);
        }
        if r == "uk"
            || r.starts_with("uk-")
            || r == "europe-west2"
            || r.starts_with("europe-west2-")
            || r == "eu-west-2"
            || matches!(r.as_str(), "lon" | "lon1" | "lhr" | "lhr1")
        {
            return Some(Self::Uk);
        }
        if r == "eu"
            || r.starts_with("eu-")
            || r.starts_with("europe-")
            || matches!(
                r.as_str(),
                "fra"
                    | "fra1"
                    | "dub"
                    | "dub1"
                    | "ams"
                    | "ams1"
                    | "cdg"
                    | "cdg1"
                    | "arn"
                    | "arn1"
                    | "fsn1"
                    | "nbg1"
                    | "hel1"
                    | "mad"
                    | "mil"
                    | "waw"
                    | "fr-par"
                    | "nl-ams"
                    | "pl-waw"
            )
            || r.starts_with("fr-par-")
            || r.starts_with("nl-ams-")
            || r.starts_with("pl-waw-")
            || r.starts_with("de-")
            || r.starts_with("fi-")
        {
            return Some(Self::Eu);
        }
        if r == "us"
            || r.starts_with("us-")
            || matches!(
                r.as_str(),
                "iad"
                    | "iad1"
                    | "sfo"
                    | "sfo1"
                    | "pdx"
                    | "pdx1"
                    | "cle1"
                    | "nyc"
                    | "lax"
                    | "dal"
                    | "ord"
                    | "dfw"
                    | "ash"
                    | "hil"
            )
        {
            return Some(Self::Us);
        }
        if r == "ap"
            || r.starts_with("ap-")
            || r.starts_with("asia-")
            || matches!(
                r.as_str(),
                "tyo" | "hnd1" | "sin" | "sin1" | "syd" | "syd1" | "bom1" | "icn1" | "kix1"
            )
        {
            return Some(Self::Ap);
        }
        None
    }
}

/// Legal jurisdiction of the entity operating the compute instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataJurisdiction {
    /// Hardware controlled directly by the local user.
    Local,
    /// Headquartered and operated under EU legal jurisdiction (no US CLOUD Act entity).
    EuSovereign,
    /// Operated by a US-headquartered entity (even when running inside EU datacenters).
    UsEntity,
    /// Headquartered and operated under Swiss legal jurisdiction.
    ChSovereign,
    /// Operated by a UK-headquartered entity.
    UkEntity,
}

impl DataJurisdiction {
    pub fn as_str(self) -> &'static str {
        match self {
            DataJurisdiction::Local => "local",
            DataJurisdiction::EuSovereign => "eu_sovereign",
            DataJurisdiction::UsEntity => "us_entity",
            DataJurisdiction::ChSovereign => "ch_sovereign",
            DataJurisdiction::UkEntity => "uk_entity",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "local" => Some(Self::Local),
            "eu_sovereign" => Some(Self::EuSovereign),
            "us_entity" => Some(Self::UsEntity),
            "ch_sovereign" => Some(Self::ChSovereign),
            "uk_entity" => Some(Self::UkEntity),
            _ => None,
        }
    }
}

/// Where a provider instance executes and under which legal jurisdiction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataLocality {
    /// Provider region slug (for example `fra1`, `eu`, `europe-west1`, `us-east-1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Geographic data-residency zone (`local`, `eu`, `us`, `ch`, `uk`, `ap`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residency: Option<DataResidency>,
    /// Legal jurisdiction of the operating entity (`local`, `eu_sovereign`, `us_entity`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jurisdiction: Option<DataJurisdiction>,
}

impl DataLocality {
    pub fn local() -> Self {
        Self {
            region: None,
            residency: Some(DataResidency::Local),
            jurisdiction: Some(DataJurisdiction::Local),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.region.is_none() && self.residency.is_none() && self.jurisdiction.is_none()
    }

    /// Combines an operator override (`primary`) over a provider-reported `fallback`,
    /// inferring `residency` from `region` when residency is otherwise unstated.
    pub fn merge(primary: Option<&Self>, fallback: Option<&Self>) -> Option<Self> {
        let region = primary
            .and_then(|p| p.region.clone())
            .or_else(|| fallback.and_then(|f| f.region.clone()));
        let residency = primary
            .and_then(|p| p.residency)
            .or_else(|| {
                primary.and_then(|p| p.region.as_deref().and_then(DataResidency::from_region))
            })
            .or_else(|| fallback.and_then(|f| f.residency))
            .or_else(|| region.as_deref().and_then(DataResidency::from_region));
        let jurisdiction = primary
            .and_then(|p| p.jurisdiction)
            .or_else(|| fallback.and_then(|f| f.jurisdiction));
        let merged = Self {
            region,
            residency,
            jurisdiction,
        };
        (!merged.is_empty()).then_some(merged)
    }

    /// Whether `self.region` matches `asked` (case-insensitive exact match or prefix match
    /// on `-` / digit boundary, so `fra` matches `fra1` and `eu` matches `eu-central-1`).
    pub fn matches_region(&self, asked: &str) -> bool {
        let Some(actual) = self.region.as_deref() else {
            return false;
        };
        let actual = actual.trim().to_ascii_lowercase();
        let asked = asked.trim().to_ascii_lowercase();
        if actual == asked {
            return true;
        }
        let Some(rest) = actual.strip_prefix(&asked) else {
            return false;
        };
        rest.starts_with('-') || rest.starts_with(|c: char| c.is_ascii_digit())
    }
}

/// How running compute on an instance is billed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingModel {
    /// Local host compute (Firecracker, Apple VM, Docker): $0/hr, bounded by host capacity.
    LocalFree,
    /// Draws first from a prepaid/included monthly allowance before hitting a wallet/overage.
    IncludedPool,
    /// Pay-as-you-go cloud billing from minute one.
    Payg,
}

impl BillingModel {
    /// Placement preference rank (lower is preferred): local free -> included pool -> PAYG.
    pub fn rank(self) -> u8 {
        match self {
            BillingModel::LocalFree => 0,
            BillingModel::IncludedPool => 1,
            BillingModel::Payg => 2,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            BillingModel::LocalFree => "local_free",
            BillingModel::IncludedPool => "included_pool",
            BillingModel::Payg => "payg",
        }
    }
}

/// Where the reported rate card and quota figures came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EconomicsSource {
    /// Fetched live from the provider's limits or billing API.
    Api,
    /// Shipped default rate card bundled in the provider (check `as_of` for freshness).
    ProviderDefault,
    /// Overridden by the operator in Forge configuration.
    ConfigOverride,
}

/// Unit pricing for one machine size / SKU offered by the provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PriceTier {
    pub size: String,
    pub vcpu: u32,
    pub memory_mib: u64,
    pub running_usd_per_hour: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_usd_per_day: Option<f64>,
    /// False when the current account plan does not allow creating this tier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

/// Prepaid/included allowance and wallet headroom for an account.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Allowance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub included_remaining_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub included_total_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renews_at: Option<String>,
}

/// Usage against one rate limit or resource quota window.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct QuotaWindow {
    pub used: u64,
    pub limit: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overage_usd_per_unit: Option<f64>,
}

impl QuotaWindow {
    /// Remaining capacity in this window (`remaining` if reported, else `limit - used`).
    pub fn left(&self) -> u64 {
        self.remaining
            .unwrap_or_else(|| self.limit.saturating_sub(self.used))
    }
}

/// Live quota and rate-limit state observed from the provider.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Quotas {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_sandboxes: Option<QuotaWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_snapshots: Option<QuotaWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_minute: Option<QuotaWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_hour: Option<QuotaWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_day: Option<QuotaWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_start: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_blocked_reason: Option<String>,
}

/// Provider pricing, allowance, and live quota observation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderEconomics {
    pub currency: String,
    pub billing_model: BillingModel,
    pub source: EconomicsSource,
    /// ISO date (e.g. `2026-11-23`) for fallback rate cards so staleness is visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<String>,
    /// RFC 3339 timestamp when live quotas/rates were observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tiers: Vec<PriceTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowance: Option<Allowance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quotas: Option<Quotas>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_locality: Option<DataLocality>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Non-secret account scope hash (`sha256(kind + ":" + accountId)` hex) identifying the
    /// billing account this instance shares quotas and resources with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_scope: Option<String>,
    /// True when this provider is exempt from server-side TTL caps (for example `local_free`
    /// host providers or flat-rate unlimited providers such as `exe`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub server_ttl_exempt: bool,
}

impl ProviderEconomics {
    /// Economics for a local host provider (Firecracker, Apple VM, Docker): $0/hr.
    pub fn local_free(notes: Option<String>) -> Self {
        Self {
            currency: "USD".into(),
            billing_model: BillingModel::LocalFree,
            source: EconomicsSource::ProviderDefault,
            as_of: None,
            observed_at: None,
            tiers: Vec::new(),
            allowance: None,
            quotas: None,
            data_locality: Some(DataLocality::local()),
            notes,
            account_scope: None,
            server_ttl_exempt: true,
        }
    }

    /// The smallest tier that fits `memory_mib` (or the cheapest available tier when
    /// `memory_mib` is `None`). Returns `None` if a specific memory ask matches only an
    /// unavailable tier or exceeds every tier.
    pub fn tier_for(&self, memory_mib: Option<u64>) -> Option<&PriceTier> {
        let mut candidates: Vec<&PriceTier> = self
            .tiers
            .iter()
            .filter(|t| t.available != Some(false))
            .filter(|t| memory_mib.is_none_or(|m| t.memory_mib >= m))
            .collect();
        candidates.sort_by(|a, b| {
            a.memory_mib
                .cmp(&b.memory_mib)
                .then_with(|| a.running_usd_per_hour.total_cmp(&b.running_usd_per_hour))
        });
        candidates.first().copied()
    }

    /// The smallest unavailable tier that would otherwise fit `memory_mib`, for clear
    /// rejection reasons when a plan restricts a larger size (e.g. Boat `xlarge`).
    pub fn unavailable_tier_for(&self, memory_mib: u64) -> Option<&PriceTier> {
        let mut blocked: Vec<&PriceTier> = self
            .tiers
            .iter()
            .filter(|t| t.available == Some(false) && t.memory_mib >= memory_mib)
            .collect();
        blocked.sort_by_key(|t| t.memory_mib);
        blocked.first().copied()
    }

    /// Hourly cost for `memory_mib` (or default/cheapest available tier when `None`).
    pub fn effective_hourly_cost(&self, memory_mib: Option<u64>) -> Option<Cost> {
        if self.billing_model == BillingModel::LocalFree && self.tiers.is_empty() {
            return Some(Cost {
                per_hour: 0.0,
                currency: self.currency.clone(),
            });
        }
        self.tier_for(memory_mib).map(|tier| Cost {
            per_hour: tier.running_usd_per_hour,
            currency: self.currency.clone(),
        })
    }

    /// Compact one-line summary for agents and placement candidates.
    pub fn summary(&self, memory_mib: Option<u64>) -> String {
        let mut parts = Vec::new();
        match self.billing_model {
            BillingModel::LocalFree => parts.push("local ($0/h)".into()),
            BillingModel::IncludedPool | BillingModel::Payg => {
                if let Some(tier) = self.tier_for(memory_mib) {
                    parts.push(format!(
                        "{} (${:.3}/h)",
                        tier.size, tier.running_usd_per_hour
                    ));
                } else {
                    parts.push(self.billing_model.as_str().into());
                }
            }
        }
        if let Some(a) = &self.allowance
            && let Some(rem) = a.included_remaining_usd
        {
            let wallet = a.wallet_usd.unwrap_or(0.0);
            parts.push(format!("${rem:.2} pool left, ${wallet:.2} wallet"));
        }
        if let Some(q) = &self.quotas {
            if let Some(active) = &q.active_sandboxes {
                parts.push(format!("{}/{} running", active.used, active.limit));
            }
            if let Some(snaps) = &q.saved_snapshots {
                parts.push(format!("{}/{} snapshots", snaps.used, snaps.limit));
            }
            if let Some(day) = &q.starts_day {
                parts.push(format!("{}/{} starts/24h", day.used, day.limit));
            }
        }
        parts.join(" · ")
    }
}

/// Optional read-only provider observation of pricing tiers, allowances, and live quotas.
pub trait Economics: Send + Sync {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>>;
}

/// Constant `$0/h` economics for local host providers.
#[derive(Debug, Clone)]
pub struct LocalFreeEconomics {
    notes: Option<String>,
}

impl LocalFreeEconomics {
    pub fn new(notes: impl Into<Option<String>>) -> Self {
        Self {
            notes: notes.into(),
        }
    }
}

impl Economics for LocalFreeEconomics {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        let econ = ProviderEconomics::local_free(self.notes.clone());
        Box::pin(async move { Ok(econ) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_residency_infers_eu_us_ch_uk_ap_regions() {
        assert_eq!(DataResidency::from_region("eu"), Some(DataResidency::Eu));
        assert_eq!(
            DataResidency::from_region("eu-west-1"),
            Some(DataResidency::Eu)
        );
        assert_eq!(
            DataResidency::from_region("europe-west1-b"),
            Some(DataResidency::Eu)
        );
        assert_eq!(DataResidency::from_region("fra"), Some(DataResidency::Eu));
        assert_eq!(DataResidency::from_region("fra1"), Some(DataResidency::Eu));
        assert_eq!(DataResidency::from_region("cdg1"), Some(DataResidency::Eu));
        assert_eq!(DataResidency::from_region("dub1"), Some(DataResidency::Eu));
        assert_eq!(
            DataResidency::from_region("fr-par-1"),
            Some(DataResidency::Eu)
        );
        assert_eq!(
            DataResidency::from_region("nl-ams"),
            Some(DataResidency::Eu)
        );
        assert_eq!(
            DataResidency::from_region("us-east-1"),
            Some(DataResidency::Us)
        );
        assert_eq!(DataResidency::from_region("iad1"), Some(DataResidency::Us));
        assert_eq!(DataResidency::from_region("sfo1"), Some(DataResidency::Us));
        assert_eq!(
            DataResidency::from_region("europe-west6-a"),
            Some(DataResidency::Ch)
        );
        assert_eq!(DataResidency::from_region("zrh1"), Some(DataResidency::Ch));
        assert_eq!(
            DataResidency::from_region("europe-west2-a"),
            Some(DataResidency::Uk)
        );
        assert_eq!(DataResidency::from_region("lhr1"), Some(DataResidency::Uk));
        assert_eq!(
            DataResidency::from_region("ap-southeast-1"),
            Some(DataResidency::Ap)
        );
        assert_eq!(DataResidency::from_region("hnd1"), Some(DataResidency::Ap));
        assert_eq!(
            DataResidency::from_region("local"),
            Some(DataResidency::Local)
        );
        assert_eq!(DataResidency::from_region("unknown-dc"), None);
    }

    #[test]
    fn data_locality_merge_prefers_override_and_infers_residency() {
        let provider = DataLocality {
            region: Some("us-east-1".into()),
            residency: Some(DataResidency::Us),
            jurisdiction: Some(DataJurisdiction::UsEntity),
        };
        let override_loc = DataLocality {
            region: Some("fra1".into()),
            residency: None,
            jurisdiction: Some(DataJurisdiction::EuSovereign),
        };
        let merged = DataLocality::merge(Some(&override_loc), Some(&provider)).expect("merged");
        assert_eq!(merged.region.as_deref(), Some("fra1"));
        assert_eq!(merged.residency, Some(DataResidency::Eu));
        assert_eq!(merged.jurisdiction, Some(DataJurisdiction::EuSovereign));

        let inferred = DataLocality::merge(
            Some(&DataLocality {
                region: Some("fra1".into()),
                residency: None,
                jurisdiction: None,
            }),
            None,
        )
        .expect("inferred");
        assert_eq!(inferred.residency, Some(DataResidency::Eu));
    }

    #[test]
    fn data_locality_matches_region_exact_and_prefix_boundaries() {
        let loc = DataLocality {
            region: Some("fra1".into()),
            residency: Some(DataResidency::Eu),
            jurisdiction: Some(DataJurisdiction::UsEntity),
        };
        assert!(loc.matches_region("fra1"));
        assert!(loc.matches_region("FRA1"));
        assert!(loc.matches_region("fra"));
        assert!(!loc.matches_region("fr"));

        let eu_zone = DataLocality {
            region: Some("europe-west1-b".into()),
            residency: Some(DataResidency::Eu),
            jurisdiction: Some(DataJurisdiction::UsEntity),
        };
        assert!(eu_zone.matches_region("europe-west1"));
        assert!(eu_zone.matches_region("europe"));
        assert!(!eu_zone.matches_region("eu"));
    }
}
