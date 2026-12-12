//! The thin-client release catalog (`UpdateClientCatalogEntry`, `UpdateClientTarget`): what a
//! client may download, checked before it is offered, and who the rollout offers it to.
//!
//! A target is offered only when its download is an `https://` URL with a 64-hex lowercase
//! SHA-256, and its signature, when named, is a complete `https://` URL and SHA-256 pair. A
//! target that fails is left out of the catalog, as an unreadable one is.
//!
//! The signature fields are **metadata**, not trust: a download is trusted only after the
//! client checks its SHA-256 and verifies the detached signature cryptographically against its
//! own trust roots. A matching `sig_sha256` proves only that the signature file arrived intact.
//!
//! Rollout eligibility ([`UpdateClientCatalogEntry::in_rollout`]) follows the same rule as the
//! daemon's `updates` View (`swd::updates::presence`): a `rollout_percent` over 100 is invalid
//! and offers the release to no one, `required` or not; otherwise `required` always offers it,
//! an absent `rollout_percent` offers it to everyone, `0` to no one, and `1..=100` to the
//! clients whose stable FNV-1a bucket is below it.
//!
//! A `<target>-sig` companion entry that is present but invalid refuses `<target>` itself, so
//! a signed download never reads as an unsigned one.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::default_on_null;

/// One thin client's release in the manifest's `clients` catalog (`UpdateClientCatalogEntry`).
///
/// `archive` / `archive_sha256` name the primary download every daemon understands; a
/// multi-platform client such as `somewhere-desktop` also carries per-platform `targets`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateClientCatalogEntry {
    #[serde(deserialize_with = "default_on_null")]
    pub version: String,
    #[serde(deserialize_with = "default_on_null")]
    pub archive: String,
    #[serde(deserialize_with = "default_on_null")]
    pub archive_sha256: String,
    pub appcast: Option<String>,
    pub min_daemon_api: Option<u64>,
    /// Per-platform downloads by target (`macos-arm64`, `macos-arm64-dmg`, `linux-x64`,
    /// `linux-x64-sig`, `linux-arm64`, `windows-x64`, ...). Unreadable or invalid targets are
    /// skipped ([`UpdateClientTarget::validate`]).
    #[serde(
        deserialize_with = "deserialize_valid_targets",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub targets: BTreeMap<String, UpdateClientTarget>,
    /// The release notes, an `https://` URL; any other is dropped as it is read.
    #[serde(
        deserialize_with = "deserialize_https_or_none",
        skip_serializing_if = "Option::is_none"
    )]
    pub notes_url: Option<String>,
    /// Whether a client older than `version` must update before it keeps working.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    /// The share of clients, 0 to 100, offered this release; all when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollout_percent: Option<u64>,
}

/// One platform's download of a thin client release (`UpdateClientTarget`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateClientTarget {
    /// The download, an `https://` URL.
    #[serde(deserialize_with = "default_on_null")]
    pub url: String,
    /// The download's SHA-256, 64 lowercase hex digits. Never defaulted: a target without
    /// one fails [`UpdateClientTarget::validate`].
    #[serde(deserialize_with = "default_on_null")]
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// A detached signature over the download, such as an Ed25519 `.sig`: metadata until the
    /// client verifies it cryptographically.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig_url: Option<String>,
    /// The signature file's SHA-256; set together with `sig_url` or not at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig_sha256: Option<String>,
}

/// A checked download and its detached signature, when the catalog names one.
///
/// `signature_url` and `signature_sha256` are both set or both absent. They are metadata: a
/// client trusts the download only after verifying the signature against its trust roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientDownload {
    /// The catalog target key the download came from, such as `linux-x64`.
    pub target: String,
    pub url: String,
    pub sha256: String,
    pub size: Option<u64>,
    pub signature_url: Option<String>,
    pub signature_sha256: Option<String>,
}

/// Whether `url` is an `https://` URL with a real host: the scheme exactly `https://`, an
/// authority with no userinfo, a host of DNS labels or a bracketed IPv6 literal, an optional
/// port of 1 to 65535 digits' value, and no whitespace, control character or backslash
/// anywhere. `https://:443/file`, `https://user@host/` and `https://host:/` are refused.
pub(crate) fn is_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return false;
    }
    let (host, port) = if let Some(literal) = authority.strip_prefix('[') {
        let Some((inside, after)) = literal.split_once(']') else {
            return false;
        };
        // A bracketed host is an IPv6 address, parsed as one: a literal of the right
        // characters but no address (`[dead]`, nine groups) is refused.
        if inside.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        match after {
            "" => (inside, None),
            port => match port.strip_prefix(':') {
                Some(port) => (inside, Some(port)),
                None => return false,
            },
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if let Some(port) = port
        && !(!port.is_empty()
            && port.len() <= 5
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u32>().is_ok_and(|p| (1..=65_535).contains(&p)))
    {
        return false;
    }
    if authority.starts_with('[') {
        return true;
    }
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Whether `digest` is a SHA-256 written as 64 lowercase hex digits.
pub(crate) fn is_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks a signature URL and digest as one unit: both valid, or both absent.
fn signature_pair(url: Option<&str>, sha256: Option<&str>) -> Result<(), String> {
    match (url, sha256) {
        (None, None) => Ok(()),
        (Some(url), Some(sha)) => {
            if !is_https_url(url) {
                return Err(format!("sig_url {url:?} is not an https:// URL"));
            }
            if !is_sha256_hex(sha) {
                return Err(format!("sig_sha256 {sha:?} is not 64 lowercase hex digits"));
            }
            Ok(())
        }
        (Some(_), None) => Err("sig_url is set without sig_sha256".into()),
        (None, Some(_)) => Err("sig_sha256 is set without sig_url".into()),
    }
}

impl UpdateClientTarget {
    /// Checks the target: an `https://` download with a 64-hex lowercase SHA-256, and a
    /// signature that is a complete `https://` URL and SHA-256 pair or absent.
    pub fn validate(&self) -> Result<(), String> {
        if !is_https_url(&self.url) {
            return Err(format!("url {:?} is not an https:// URL", self.url));
        }
        if !is_sha256_hex(&self.sha256) {
            return Err(format!(
                "sha256 {:?} is not 64 lowercase hex digits",
                self.sha256
            ));
        }
        signature_pair(self.sig_url.as_deref(), self.sig_sha256.as_deref())
    }
}

impl UpdateClientCatalogEntry {
    /// The download for `target` (such as `linux-x64`), checked: its own `sig_url` and
    /// `sig_sha256`, else the `<target>-sig` entry's URL and digest, name the signature. A
    /// target that fails [`UpdateClientTarget::validate`], or whose companion signature entry
    /// does, offers no download.
    pub fn download(&self, target: &str) -> Option<ClientDownload> {
        let main = self.targets.get(target)?;
        main.validate().ok()?;
        let (signature_url, signature_sha256) = match (&main.sig_url, &main.sig_sha256) {
            (Some(url), Some(sha)) => (Some(url.clone()), Some(sha.clone())),
            _ => match self.targets.get(&format!("{target}-sig")) {
                Some(sig) => {
                    sig.validate().ok()?;
                    (Some(sig.url.clone()), Some(sig.sha256.clone()))
                }
                None => (None, None),
            },
        };
        Some(ClientDownload {
            target: target.to_owned(),
            url: main.url.clone(),
            sha256: main.sha256.clone(),
            size: main.size,
            signature_url,
            signature_sha256,
        })
    }

    /// Whether `client_id` is offered this release. A `rollout_percent` over 100 is invalid
    /// and offers it to no one, even a `required` release; otherwise `required` always is,
    /// an absent `rollout_percent` offers it to every client, `0` to none, and `1..=100` to the
    /// clients whose [`rollout_bucket`] is below it.
    pub fn in_rollout(&self, client_id: &str) -> bool {
        // An invalid percentage is refused before `required` is read, as the daemon's check
        // leaves such an entry out of its catalog whatever `required` says.
        if self.rollout_percent.is_some_and(|p| p > 100) {
            return false;
        }
        if self.required == Some(true) {
            return true;
        }
        match self.rollout_percent {
            None => true,
            Some(percent @ 1..=100) => rollout_bucket(client_id) < percent,
            Some(_) => false,
        }
    }
}

/// The 0-99 rollout bucket of `client_id` (64-bit FNV-1a over its UTF-8 bytes, mod 100).
pub fn rollout_bucket(client_id: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in client_id.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash % 100
}

fn deserialize_valid_targets<'de, D>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, UpdateClientTarget>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Option<BTreeMap<String, Value>> = Option::deserialize(deserializer)?;
    let mut valid = BTreeMap::new();
    let mut invalid = Vec::new();
    for (key, value) in raw.unwrap_or_default() {
        match serde_json::from_value::<UpdateClientTarget>(value)
            .ok()
            .filter(|t| t.validate().is_ok())
        {
            Some(target) => {
                valid.insert(key, target);
            }
            None => invalid.push(key),
        }
    }
    // A `<target>-sig` companion that is present but invalid refuses `<target>` too: dropping
    // only the companion would make a signed download read as an unsigned one.
    for key in invalid {
        if let Some(base) = key.strip_suffix("-sig") {
            valid.remove(base);
        }
    }
    Ok(valid)
}

fn deserialize_https_or_none<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<Value>::deserialize(deserializer)?;
    Ok(raw
        .and_then(|v| v.as_str().map(str::to_owned))
        .filter(|url| is_https_url(url)))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn hex(c: char) -> String {
        c.to_string().repeat(64)
    }

    #[test]
    fn a_desktop_catalog_entry_reads_valid_targets_and_signature_pairs() {
        let entry: UpdateClientCatalogEntry = serde_json::from_value(json!({
            "version": "0.9.0",
            "archive": "d-linux-x64.tar.zst",
            "archive_sha256": hex('b'),
            "rollout_percent": 50,
            "notes_url": "https://example.invalid/notes",
            "targets": {
                "linux-x64": {"url": "https://example.invalid/d-linux-x64.tar.zst", "sha256": hex('b'), "size": 39},
                "linux-x64-sig": {"url": "https://example.invalid/d-linux-x64.tar.zst.sig", "sha256": hex('e')},
                "macos-arm64": {"url": "https://example.invalid/d.zip", "sha256": hex('f'), "sig_url": "https://example.invalid/d.zip.sig", "sig_sha256": hex('a'), "future": 1},
                "broken": "not an object"
            },
            "future_member": {"x": 1}
        }))
        .unwrap();
        assert_eq!(entry.targets.len(), 3, "an unreadable target is skipped");
        assert_eq!(
            entry.notes_url.as_deref(),
            Some("https://example.invalid/notes")
        );

        let linux = entry.download("linux-x64").unwrap();
        assert_eq!(linux.size, Some(39));
        assert_eq!(
            linux.signature_url.as_deref(),
            Some("https://example.invalid/d-linux-x64.tar.zst.sig"),
            "the <target>-sig entry names the signature"
        );
        assert_eq!(linux.signature_sha256, Some(hex('e')));
        let mac = entry.download("macos-arm64").unwrap();
        assert_eq!(
            mac.signature_url.as_deref(),
            Some("https://example.invalid/d.zip.sig")
        );
        assert_eq!(mac.signature_sha256, Some(hex('a')));
        assert!(entry.download("windows-x64").is_none());
    }

    #[test]
    fn targets_without_https_a_full_sha256_or_a_whole_signature_pair_are_refused() {
        let entry: UpdateClientCatalogEntry = serde_json::from_value(json!({
            "version": "0.9.0",
            "notes_url": "http://example.invalid/notes",
            "targets": {
                "plain-http": {"url": "http://example.invalid/d", "sha256": hex('a')},
                "file": {"url": "file:///tmp/d", "sha256": hex('a')},
                "space": {"url": "https://example.invalid/d x", "sha256": hex('a')},
                "no-host": {"url": "https:///d", "sha256": hex('a')},
                "no-sha": {"url": "https://example.invalid/d"},
                "short-sha": {"url": "https://example.invalid/d", "sha256": "abc"},
                "upper-sha": {"url": "https://example.invalid/d", "sha256": hex('A')},
                "sig-no-sha": {"url": "https://example.invalid/d", "sha256": hex('a'), "sig_url": "https://example.invalid/d.sig"},
                "sha-no-sig": {"url": "https://example.invalid/d", "sha256": hex('a'), "sig_sha256": hex('b')},
                "sig-http": {"url": "https://example.invalid/d", "sha256": hex('a'), "sig_url": "http://example.invalid/d.sig", "sig_sha256": hex('b')},
                "ok": {"url": "https://example.invalid/d", "sha256": hex('a')},
                "ok-companion": {"url": "https://example.invalid/d", "sha256": hex('a')},
                "ok-companion-sig": {"url": "http://example.invalid/d.sig", "sha256": hex('b')},
                "unreadable-companion": {"url": "https://example.invalid/d", "sha256": hex('a')},
                "unreadable-companion-sig": "not an object"
            }
        }))
        .unwrap();
        assert_eq!(entry.notes_url, None, "a non-https notes URL is dropped");
        assert_eq!(
            entry.targets.keys().collect::<Vec<_>>(),
            vec!["ok"],
            "only fully valid targets whose companions are valid are kept"
        );
        assert!(entry.download("ok").is_some());
        assert!(entry.download("no-sha").is_none());
        // A companion that is present but invalid refuses its target: it never reads as an
        // unsigned download.
        assert!(entry.download("ok-companion").is_none());

        // Built by hand past the reader, an invalid companion refuses the download.
        let mut by_hand = entry.clone();
        by_hand.targets.insert(
            "ok-sig".into(),
            UpdateClientTarget {
                url: "https://example.invalid/d.sig".into(),
                sha256: String::new(),
                ..UpdateClientTarget::default()
            },
        );
        assert!(by_hand.download("ok").is_none());
        assert!(
            UpdateClientTarget {
                url: "https://example.invalid/d".into(),
                ..UpdateClientTarget::default()
            }
            .validate()
            .unwrap_err()
            .contains("sha256")
        );
    }

    #[test]
    fn a_url_needs_a_real_https_host_and_nothing_hidden_in_its_authority() {
        for good in [
            "https://example.invalid/d",
            "https://example.invalid:8443/d?x=1#f",
            "https://a-b.example.invalid",
            "https://[2001:db8::1]:443/d",
            "https://[::ffff:192.0.2.1]/d",
            "https://127.0.0.1/d",
        ] {
            assert!(is_https_url(good), "{good}");
        }
        for bad in [
            "https://:443/file",
            "https:///d",
            "https://",
            "https://user@example.invalid/d",
            "https://user:pw@example.invalid/d",
            "https://example.invalid:/d",
            "https://example.invalid:0/d",
            "https://example.invalid:65536/d",
            "https://example.invalid:44a/d",
            "https://exa mple.invalid/d",
            "https://example.invalid/d\u{7}",
            "https://example.invalid\\@evil.invalid/d",
            "https://-bad.example.invalid/d",
            "https://bad..example.invalid/d",
            "https://[]/d",
            "https://[::1/d",
            "https://[::1]x/d",
            "https://[dead]/file",
            "https://[1:2:3:4:5:6:7:8:9]/file",
            "HTTPS://example.invalid/d",
            "http://example.invalid/d",
            "ftp://example.invalid/d",
        ] {
            assert!(!is_https_url(bad), "{bad}");
        }
    }

    /// The precedence the daemon's `updates` View applies too
    /// (`swd::updates::presence::tests::rollout_matches_the_client_core_vector`).
    #[test]
    fn rollout_precedence_and_buckets_match_the_shared_vector() {
        assert_eq!(rollout_bucket("desktop-1"), rollout_bucket("desktop-1"));
        for (id, bucket) in [
            ("client-0", 15),
            ("client-1", 4),
            ("desktop-1", 37),
            ("", 37),
        ] {
            assert_eq!(rollout_bucket(id), bucket, "{id}");
        }
        let entry = |required: Option<bool>, percent: Option<u64>| UpdateClientCatalogEntry {
            required,
            rollout_percent: percent,
            ..UpdateClientCatalogEntry::default()
        };
        // "desktop-1" is bucket 37.
        let cases = [
            (None, None, true),
            (None, Some(0), false),
            (None, Some(37), false),
            (None, Some(38), true),
            (None, Some(100), true),
            (None, Some(101), false),
            (None, Some(u64::MAX), false),
            (Some(true), Some(0), true),
            (Some(true), Some(101), false),
            (Some(true), Some(u64::MAX), false),
            (Some(false), Some(0), false),
        ];
        for (required, percent, offered) in cases {
            assert_eq!(
                entry(required, percent).in_rollout("desktop-1"),
                offered,
                "required={required:?} rollout_percent={percent:?}"
            );
        }
        let half = entry(None, Some(50));
        let inside = (0..1000)
            .filter(|i| half.in_rollout(&format!("client-{i}")))
            .count();
        assert!(
            (400..600).contains(&inside),
            "{inside} of 1000 in a 50% rollout"
        );
    }

    #[test]
    fn an_old_entry_writes_none_of_the_newer_members_back() {
        let old = UpdateClientCatalogEntry {
            version: "0.43.0".into(),
            archive: "ForgeMac.zip".into(),
            archive_sha256: hex('a'),
            ..UpdateClientCatalogEntry::default()
        };
        let written = serde_json::to_value(&old).unwrap();
        for absent in ["targets", "notes_url", "required", "rollout_percent"] {
            assert!(written.get(absent).is_none(), "{absent} written: {written}");
        }
    }
}
