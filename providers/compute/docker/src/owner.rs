//! What an instance owns on the engine, and the one test of it. Every container and image the
//! kind makes carries the instance's label and the resource's, and a container's name is the
//! instance's prefix and the resource's name. An object is the instance's only when all of
//! them agree. Anything else on the engine, such as another person's database container, is
//! invisible: it is never listed, and a write that names it is refused before any call that
//! could change it.

use sha2::{Digest as _, Sha256};
use sw_compute::AttemptKey;
use sw_kernel_types::Attempt;

use crate::wire::Labels;

/// The instance that made an object.
pub const LABEL_INSTANCE: &str = "dev.fairlycertain.somewhere.instance";
/// The resource, by its name on the instance.
pub const LABEL_RESOURCE: &str = "dev.fairlycertain.somewhere.resource";
/// The attempt that created a container, by its key ([`AttemptLabels`]).
pub const LABEL_ATTEMPT: &str = "dev.fairlycertain.somewhere.attempt";
/// The attempt that captured an image, by its key ([`AttemptLabels`]).
pub const LABEL_CAPTURE: &str = "dev.fairlycertain.somewhere.capture";
/// The daemon that made a container or image, or that an owner record names (F58).
pub const LABEL_DAEMON: &str = "dev.fairlycertain.somewhere.daemon";
/// The daemon a revocation names: its writes to the instance are refused (F58).
pub const LABEL_REVOKED: &str = "dev.fairlycertain.somewhere.revoked";
/// The container name a restore in place made a container under before it took the machine's
/// name: what it was staged as. The engine cannot change a container's labels, so the label
/// stays after the rename; a container is staged only while one of its names is this one.
pub const LABEL_STAGING: &str = "dev.fairlycertain.somewhere.staging";
/// The container an owner record is about, by its engine ID: a record outlives nothing it
/// names, so a machine made again under the same name inherits no owner (F58).
pub const LABEL_CONTAINER: &str = "dev.fairlycertain.somewhere.container";
/// Prefix for caller-supplied provider-opaque metadata labels (such as `forge.context` / `lease_until`).
pub const LABEL_META_PREFIX: &str = "dev.fairlycertain.somewhere.meta.";

/// What a volume is to the instance (F58). The instance reads and removes only volumes that
/// are one of these, whatever the engine's label filter returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolumeRole {
    /// An adoption's record that `daemon` owns the container `container` of `resource`.
    OwnerRecord {
        resource: String,
        daemon: String,
        container: String,
    },
    /// The revocation of `daemon` on the instance.
    Revocation { daemon: String },
}

/// The prefix of every capture's tag.
const CAPTURE_TAG: &str = "capture-";

/// Why a name cannot be a resource's or a prefix.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{what} {value:?} must be 1 to {max} characters of a-z, 0-9 and '-', starting with a letter or digit{end}"
)]
pub struct InvalidName {
    pub what: &'static str,
    pub value: String,
    pub max: usize,
    pub end: &'static str,
}

fn plain(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && text
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// A resource's name: a container name's tail and an image repository's, so it holds what
/// both grammars take.
pub fn resource_name(text: &str) -> Result<String, InvalidName> {
    let alnum = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let bytes = text.as_bytes();
    // A single '_' between letters or digits, which the repository grammar takes as a
    // separator; any other '_' it refuses.
    let underscores = bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'_')
        .all(|(i, _)| i > 0 && alnum(bytes.get(i - 1)) && alnum(bytes.get(i + 1)));
    let rest = text.replace('_', "-");
    if !text.is_empty() && text.len() <= 63 && underscores && plain(&rest) && alnum(bytes.last()) {
        Ok(text.to_owned())
    } else {
        Err(InvalidName {
            what: "a machine name",
            value: text.to_owned(),
            max: 63,
            end: ", ending with a letter or digit, with a '_' only between two letters or digits",
        })
    }
}

/// The values of the attempt and capture labels that name one attempt's work. New work carries
/// the contract's [`AttemptKey`]. Before K1 the kind derived its own key, from the digest of
/// `forge-provider-docker`, the Operation and the restart number, and a create or capture in
/// flight across the upgrade still carries it. So the kind reads both for one release
/// (provider-kinds.md, "Docker on the new contract").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptLabels {
    key: AttemptKey,
    before_k1: String,
}

impl AttemptLabels {
    /// The labels of `attempt`, whose contract key is `key`.
    pub fn of(attempt: &Attempt, key: &AttemptKey) -> Self {
        let digest = Sha256::digest(format!(
            "forge-provider-docker:{}:{}",
            attempt.operation,
            attempt.restart.get()
        ));
        Self {
            key: key.clone(),
            before_k1: digest[..16].iter().map(|b| format!("{b:02x}")).collect(),
        }
    }

    /// The value new work is labelled with: the contract's key.
    pub fn key(&self) -> &str {
        self.key.as_str()
    }

    /// The value work begun before K1 carries.
    pub fn before_k1(&self) -> &str {
        &self.before_k1
    }

    /// Whether a label's `value` names this attempt, by either key.
    pub fn names(&self, value: &str) -> bool {
        value == self.key.as_str() || value == self.before_k1
    }
}

/// An instance's ownership on the engine: its ID and its name prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    instance: String,
    prefix: String,
}

impl Owner {
    /// The owner for `instance`, with `prefix`, or `forge-<instance>-` when none is given.
    pub fn new(instance: &str, prefix: Option<&str>) -> Result<Self, InvalidName> {
        let prefix = match prefix {
            Some(prefix) => prefix.to_owned(),
            None => format!("forge-{}-", instance.replace(['_', '.'], "-")),
        };
        if prefix.len() > 64 || !plain(&prefix) || !prefix.ends_with('-') || prefix.contains("--") {
            return Err(InvalidName {
                what: "a name prefix",
                value: prefix,
                max: 64,
                end: ", ending with a single '-'",
            });
        }
        Ok(Self {
            instance: instance.to_owned(),
            prefix,
        })
    }

    pub fn instance(&self) -> &str {
        &self.instance
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// The container name of the resource `name`, which is also its captures' repository.
    pub fn container(&self, name: &str) -> String {
        format!("{}{name}", self.prefix)
    }

    /// The resource name a restore in place of `name` under the attempt `key` stages its
    /// container as: `<name>-r<the key's first 8 digits>`.
    pub fn staging(name: &str, key: &str) -> String {
        format!("{name}-r{}", &key[..key.len().min(8)])
    }

    /// The labels of the container a restore in place of `name` under `attempt` of
    /// `daemon` stages as `staged`, a container name: the machine's own, and the staging
    /// label.
    pub fn staged_labels(&self, name: &str, attempt: &str, daemon: &str, staged: &str) -> Labels {
        let mut labels = self.container_labels(name, attempt, daemon);
        labels.insert(LABEL_STAGING.to_owned(), staged.to_owned());
        labels
    }

    /// The tag of the capture `key` made.
    pub fn capture_tag(key: &str) -> String {
        format!("{CAPTURE_TAG}{}", &key[..key.len().min(16)])
    }

    /// The labels of a container `attempt` of `daemon` creates for `name`.
    pub fn container_labels(&self, name: &str, attempt: &str, daemon: &str) -> Labels {
        Labels::from([
            (LABEL_INSTANCE.to_owned(), self.instance.clone()),
            (LABEL_RESOURCE.to_owned(), name.to_owned()),
            (LABEL_ATTEMPT.to_owned(), attempt.to_owned()),
            (LABEL_DAEMON.to_owned(), daemon.to_owned()),
        ])
    }

    /// The labels of an image `attempt` of `daemon` captures of `name`.
    pub fn capture_labels(&self, name: &str, attempt: &str, daemon: &str) -> Labels {
        Labels::from([
            (LABEL_INSTANCE.to_owned(), self.instance.clone()),
            (LABEL_RESOURCE.to_owned(), name.to_owned()),
            (LABEL_CAPTURE.to_owned(), attempt.to_owned()),
            (LABEL_DAEMON.to_owned(), daemon.to_owned()),
        ])
    }

    /// The volume that records `daemon` as the owner of `name`'s container `container`
    /// after an adoption. The name carries the container's short ID, since the engine keeps
    /// a volume that exists already, labels and all, when it is asked to make it again.
    pub fn owner_record(&self, name: &str, daemon: &str, container: &str) -> String {
        format!(
            "{}{name}.owner.{daemon}.{}",
            self.prefix,
            &container[..container.len().min(12)]
        )
    }

    /// The labels of `name`'s owner record for `daemon` and the container `container`.
    pub fn owner_labels(&self, name: &str, daemon: &str, container: &str) -> Labels {
        Labels::from([
            (LABEL_INSTANCE.to_owned(), self.instance.clone()),
            (LABEL_RESOURCE.to_owned(), name.to_owned()),
            (LABEL_DAEMON.to_owned(), daemon.to_owned()),
            (LABEL_CONTAINER.to_owned(), container.to_owned()),
        ])
    }

    /// What the volume `name` with `labels` is to the instance: one of its owner records or
    /// revocations, its labels naming this instance and its name the one the instance gives
    /// it. None for anything else, which the instance never reads or removes.
    pub fn volume_role(&self, name: &str, labels: &Labels) -> Option<VolumeRole> {
        if labels.get(LABEL_INSTANCE).map(String::as_str) != Some(self.instance.as_str()) {
            return None;
        }
        if let Some(daemon) = labels.get(LABEL_REVOKED) {
            return (name == self.revocation(daemon)).then(|| VolumeRole::Revocation {
                daemon: daemon.clone(),
            });
        }
        let resource = resource_name(labels.get(LABEL_RESOURCE)?).ok()?;
        let daemon = labels.get(LABEL_DAEMON)?.clone();
        let container = labels.get(LABEL_CONTAINER)?.clone();
        (name == self.owner_record(&resource, &daemon, &container)).then_some(
            VolumeRole::OwnerRecord {
                resource,
                daemon,
                container,
            },
        )
    }

    /// The volume that revokes `daemon` on the instance.
    pub fn revocation(&self, daemon: &str) -> String {
        format!("{}revoked.{daemon}", self.prefix)
    }

    /// The labels of the revocation of `daemon`.
    pub fn revocation_labels(&self, daemon: &str) -> Labels {
        Labels::from([
            (LABEL_INSTANCE.to_owned(), self.instance.clone()),
            (LABEL_REVOKED.to_owned(), daemon.to_owned()),
        ])
    }

    /// The engine's label filter for the instance's objects and the extra `labels`, which
    /// the engine joins with and.
    pub fn filter(&self, labels: &[(&str, &str)]) -> String {
        let mut wanted = vec![format!("{LABEL_INSTANCE}={}", self.instance)];
        wanted.extend(labels.iter().map(|(k, v)| format!("{k}={v}")));
        serde_json::json!({ "label": wanted }).to_string()
    }

    /// The resource a container is, when it is the instance's: its labels name this instance
    /// and a valid resource, and one of its names is the instance's name for that resource.
    /// None for anything else, which the instance never lists or touches.
    pub fn container_resource<'a>(
        &self,
        labels: &Labels,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Option<String> {
        if labels.get(LABEL_INSTANCE).map(String::as_str) != Some(self.instance.as_str()) {
            return None;
        }
        let resource = resource_name(labels.get(LABEL_RESOURCE)?).ok()?;
        let wanted = self.container(&resource);
        let staged = labels.get(LABEL_STAGING);
        let names: Vec<&str> = names
            .into_iter()
            .map(|n| n.strip_prefix('/').unwrap_or(n))
            .collect();
        // A container still staged by a restore in place is not yet the machine.
        if staged.is_some_and(|s| names.contains(&s.as_str())) {
            return None;
        }
        names.contains(&wanted.as_str()).then_some(resource)
    }

    /// Whether an image is a capture of this instance's: its labels name this instance, a
    /// valid resource and a capture attempt.
    pub fn capture_of(&self, labels: &Labels) -> Option<(String, String)> {
        if labels.get(LABEL_INSTANCE).map(String::as_str) != Some(self.instance.as_str()) {
            return None;
        }
        let resource = resource_name(labels.get(LABEL_RESOURCE)?).ok()?;
        let key = labels.get(LABEL_CAPTURE)?.clone();
        Some((resource, key))
    }
}

/// Merges `ttl_seconds`, `lease_until`, and `reap_action` into caller-supplied machine metadata.
pub(crate) fn merge_metadata(
    metadata: &std::collections::BTreeMap<String, String>,
    ttl_seconds: Option<u64>,
    reap_action: Option<sw_compute::ReapAction>,
    lease_until: Option<jiff::Timestamp>,
) -> std::collections::BTreeMap<String, String> {
    let mut out = metadata.clone();
    if let Some(ttl) = ttl_seconds {
        out.entry("sw.ttl_seconds".to_owned())
            .or_insert_with(|| ttl.to_string());
    }
    if let Some(lu) = lease_until {
        out.entry("sw.lease_until".to_owned())
            .or_insert_with(|| lu.to_string());
    }
    if let Some(ra) = reap_action {
        out.entry("sw.reap_action".to_owned())
            .or_insert_with(|| ra.as_str().to_owned());
    }
    out
}

/// Inserts caller-supplied metadata into Docker container labels under [`LABEL_META_PREFIX`].
pub(crate) fn apply_metadata(
    mut labels: Labels,
    metadata: &std::collections::BTreeMap<String, String>,
) -> Labels {
    for (k, v) in metadata {
        labels.insert(format!("{LABEL_META_PREFIX}{k}"), v.clone());
    }
    labels
}

/// Reads caller-supplied metadata back from Docker container labels under [`LABEL_META_PREFIX`].
pub(crate) fn extract_metadata(labels: &Labels) -> std::collections::BTreeMap<String, String> {
    labels
        .iter()
        .filter_map(|(k, v)| {
            k.strip_prefix(LABEL_META_PREFIX)
                .map(|key| (key.to_owned(), v.clone()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_container_is_the_instances_only_when_its_labels_and_name_agree() {
        let owner = Owner::new("local", None).expect("an owner");
        assert_eq!(owner.prefix(), "forge-local-");
        let labels = owner.container_labels("int-1", "k", "dmn_a");
        assert_eq!(
            owner.container_resource(&labels, ["/forge-local-int-1"]),
            Some("int-1".into())
        );
        assert_eq!(
            owner.container_resource(&labels, ["/withcontext-postgres"]),
            None
        );
        let other = Owner::new("elsewhere", Some("forge-local-")).expect("an owner");
        assert_eq!(
            other.container_resource(&labels, ["/forge-local-int-1"]),
            None
        );
        assert_eq!(
            owner.container_resource(&Labels::new(), ["/forge-local-int-1"]),
            None,
            "an unlabelled container under the instance's name is not the instance's"
        );
    }

    #[test]
    fn names_and_prefixes_hold_what_container_and_repository_names_take() {
        assert!(resource_name("int-9443").is_ok());
        assert!(resource_name("conformance-timeout-hang_before").is_ok());
        for bad in [
            "", "Int", "a__b", "a-_b", "_a", "a_", "a.b", "-a", "a-", "a/b",
        ] {
            assert!(resource_name(bad).is_err(), "{bad}");
        }
        assert_eq!(
            Owner::new("boat.eu_1", None).map(|o| o.prefix().to_owned()),
            Ok("forge-boat-eu-1-".into())
        );
        for bad in ["forge", "Forge-", "forge--", "-forge-"] {
            assert!(Owner::new("local", Some(bad)).is_err(), "{bad}");
        }
        assert_eq!(
            Owner::capture_tag("0123456789abcdef0123"),
            "capture-0123456789abcdef"
        );
    }

    #[test]
    fn merge_apply_and_extract_metadata_preserves_ttl_reap_and_lease() {
        use std::collections::BTreeMap;
        use sw_compute::ReapAction;

        let lu: jiff::Timestamp = "2027-01-02T20:00:00Z".parse().expect("ts");
        let caller = BTreeMap::from([("team".to_owned(), "core".to_owned())]);
        let merged = merge_metadata(&caller, Some(3600), Some(ReapAction::Delete), Some(lu));
        assert_eq!(merged.get("team").map(String::as_str), Some("core"));
        assert_eq!(
            merged.get("sw.ttl_seconds").map(String::as_str),
            Some("3600")
        );
        assert_eq!(
            merged.get("sw.reap_action").map(String::as_str),
            Some("delete")
        );
        assert_eq!(
            merged.get("sw.lease_until").map(String::as_str),
            Some("2027-01-02T20:00:00Z")
        );

        // Explicit caller metadata keys win over defaults.
        let explicit = BTreeMap::from([("sw.ttl_seconds".to_owned(), "900".to_owned())]);
        let kept = merge_metadata(&explicit, Some(3600), None, None);
        assert_eq!(kept.get("sw.ttl_seconds").map(String::as_str), Some("900"));

        let labels = apply_metadata(Labels::new(), &merged);
        assert_eq!(
            labels
                .get("dev.fairlycertain.somewhere.meta.sw.ttl_seconds")
                .map(String::as_str),
            Some("3600")
        );
        assert_eq!(extract_metadata(&labels), merged);
    }
}
