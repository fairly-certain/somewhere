//! Release versions and their order (the Stage 1 channel taxonomy): a version names its
//! channel by its form, and two versions compare only when both are channel releases or both
//! are local builds.
//!
//! - `stable`: `vX.Y.Z`
//! - `beta`: `vX.Y.Z-beta.N`
//! - `canary`: `vX.Y.Z-canary.RUN.COMMIT`, COMMIT 7 to 40 lowercase hex digits
//! - `local`: `dev-YYYYMMDDTHHMMSSZ-COMMIT`
//!
//! Each number is `0` or has no leading zero. Channel releases compare `(X, Y, Z)`
//! numerically, then canary before beta before stable for one `X.Y.Z`, then the canary's run
//! or the beta's number. Two local builds compare by their time. A local build and a channel
//! release do not compare.

use std::cmp::Ordering;
use std::fmt;

/// A release channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Channel {
    Stable,
    Beta,
    Canary,
    Local,
}

impl Channel {
    pub const ALL: [Channel; 4] = [
        Channel::Stable,
        Channel::Beta,
        Channel::Canary,
        Channel::Local,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Channel::Stable => "stable",
            Channel::Beta => "beta",
            Channel::Canary => "canary",
            Channel::Local => "local",
        }
    }

    pub fn parse(text: &str) -> Option<Channel> {
        Channel::ALL.into_iter().find(|c| c.as_str() == text)
    }
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What follows `X.Y.Z` in a channel release.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pre {
    Canary { run: u64 },
    Beta { n: u64 },
    Stable,
}

impl Pre {
    /// For one `X.Y.Z`: canary (1) < beta (2) < stable (3).
    fn rank(&self) -> u8 {
        match self {
            Pre::Canary { .. } => 1,
            Pre::Beta { .. } => 2,
            Pre::Stable => 3,
        }
    }

    fn number(&self) -> u64 {
        match self {
            Pre::Canary { run } => *run,
            Pre::Beta { n } => *n,
            Pre::Stable => 0,
        }
    }
}

/// A parsed release version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    form: Form,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Form {
    Release {
        major: u64,
        minor: u64,
        patch: u64,
        pre: Pre,
    },
    Local {
        stamp: String,
    },
}

/// `0|[1-9][0-9]*`, as a number that fits.
fn number(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !digits || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.parse().ok()
}

/// `[0-9a-f]{7,40}`.
fn commit(text: &str) -> bool {
    (7..=40).contains(&text.len()) && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `[0-9]{8}T[0-9]{6}Z`.
fn stamp(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 16
        && bytes.iter().enumerate().all(|(i, b)| match i {
            8 => *b == b'T',
            15 => *b == b'Z',
            _ => b.is_ascii_digit(),
        })
}

impl Version {
    /// The version `text` names, or none when it has none of the four forms.
    pub fn parse(text: &str) -> Option<Version> {
        if let Some(rest) = text.strip_prefix("dev-") {
            let (time, hash) = rest.split_once('-')?;
            return (stamp(time) && commit(hash)).then(|| Version {
                form: Form::Local {
                    stamp: time.to_owned(),
                },
            });
        }
        let rest = text.strip_prefix('v')?;
        let (core, pre) = match rest.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (rest, None),
        };
        let mut parts = core.split('.');
        let (Some(major), Some(minor), Some(patch), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        let pre = match pre {
            None => Pre::Stable,
            Some(pre) => {
                let fields: Vec<&str> = pre.split('.').collect();
                match fields.as_slice() {
                    ["beta", n] => Pre::Beta { n: number(n)? },
                    ["canary", run, hash] if commit(hash) => Pre::Canary { run: number(run)? },
                    _ => return None,
                }
            }
        };
        Some(Version {
            form: Form::Release {
                major: number(major)?,
                minor: number(minor)?,
                patch: number(patch)?,
                pre,
            },
        })
    }

    /// The channel the version's form names.
    pub fn channel(&self) -> Channel {
        match &self.form {
            Form::Local { .. } => Channel::Local,
            Form::Release { pre, .. } => match pre {
                Pre::Canary { .. } => Channel::Canary,
                Pre::Beta { .. } => Channel::Beta,
                Pre::Stable => Channel::Stable,
            },
        }
    }

    /// The order of two versions, or none for a local build against a channel release.
    pub fn compare(&self, other: &Version) -> Option<Ordering> {
        match (&self.form, &other.form) {
            (Form::Local { stamp: a }, Form::Local { stamp: b }) => Some(a.cmp(b)),
            (
                Form::Release {
                    major: a1,
                    minor: a2,
                    patch: a3,
                    pre: ap,
                },
                Form::Release {
                    major: b1,
                    minor: b2,
                    patch: b3,
                    pre: bp,
                },
            ) => Some((a1, a2, a3, ap.rank(), ap.number()).cmp(&(
                b1,
                b2,
                b3,
                bp.rank(),
                bp.number(),
            ))),
            (Form::Local { .. }, Form::Release { .. })
            | (Form::Release { .. }, Form::Local { .. }) => None,
        }
    }
}

/// Whether `candidate` is newer than `current`: both read and compare, and `candidate`
/// orders after.
pub fn newer(candidate: &str, current: &str) -> bool {
    match (Version::parse(candidate), Version::parse(current)) {
        (Some(c), Some(r)) => c.compare(&r) == Some(Ordering::Greater),
        _ => false,
    }
}

/// A thin client's version, which a catalog may write without the `v`: `0.42.0` reads as
/// `v0.42.0`.
pub fn client(text: &str) -> Option<Version> {
    Version::parse(text).or_else(|| Version::parse(&format!("v{text}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap_or_else(|| panic!("{text} reads"))
    }

    #[test]
    fn each_form_names_its_channel() {
        assert_eq!(v("v0.42.0").channel(), Channel::Stable);
        assert_eq!(v("v0.42.0-beta.3").channel(), Channel::Beta);
        assert_eq!(v("v0.42.0-canary.118.8d1ce54").channel(), Channel::Canary);
        assert_eq!(
            v("dev-20261125T210000Z-8d1ce5452").channel(),
            Channel::Local
        );
        for channel in Channel::ALL {
            assert_eq!(Channel::parse(channel.as_str()), Some(channel));
        }
    }

    #[test]
    fn malformed_versions_do_not_read() {
        for text in [
            "",
            "0.42.0",
            "v01.2.3",
            "v1.02.3",
            "v1.2.03",
            "v1.2",
            "v1.2.3.4",
            "v1.2.3-beta",
            "v1.2.3-beta.01",
            "v1.2.3-rc.1",
            "v1.2.3-canary.5",
            "v1.2.3-canary.5.ABCDEF1",
            "v1.2.3-canary.5.abc12",
            "v1.2.3-canary.05.abcdef1",
            "dev-20261125T210000-8d1ce54",
            "dev-20261125T210000Z-8d1",
            "dev-2026112T210000Z-8d1ce54",
            "v99999999999999999999.0.0",
        ] {
            assert!(Version::parse(text).is_none(), "{text:?} read");
        }
    }

    #[test]
    fn channel_releases_order_by_number_then_channel_then_run() {
        let ordered = [
            "v0.9.9",
            "v0.42.0-canary.7.abcdef1",
            "v0.42.0-canary.118.8d1ce54",
            "v0.42.0-beta.1",
            "v0.42.0-beta.10",
            "v0.42.0",
            "v0.42.1-canary.1.abcdef1",
            "v1.0.0",
        ];
        for pair in ordered.windows(2) {
            assert_eq!(
                v(pair[0]).compare(&v(pair[1])),
                Some(Ordering::Less),
                "{pair:?}"
            );
            assert_eq!(v(pair[1]).compare(&v(pair[0])), Some(Ordering::Greater));
        }
        assert!(newer("v0.43.0", "v0.42.0"));
        assert!(!newer("v0.42.0-beta.2", "v0.42.0"));
    }

    // Edge case: a working tree's build never orders against a channel release, so a
    // developer's daemon is never told a stable release is an update, and two local builds
    // order by their time alone.
    #[test]
    fn local_builds_order_only_against_each_other() {
        let early = v("dev-20261125T210000Z-aaaaaaa");
        let late = v("dev-20261126T080000Z-0000000");
        assert_eq!(early.compare(&late), Some(Ordering::Less));
        assert_eq!(early.compare(&v("v9.9.9")), None);
        assert_eq!(v("v0.0.1").compare(&late), None);
        assert!(!newer("v9.9.9", "dev-20261125T210000Z-aaaaaaa"));
        assert!(!newer("dev-20261125T210000Z-aaaaaaa", "dev"));
    }

    #[test]
    fn a_client_version_may_omit_the_v() {
        assert_eq!(client("0.42.0"), Some(v("v0.42.0")));
        assert_eq!(client("v0.42.0-beta.1"), Some(v("v0.42.0-beta.1")));
        assert_eq!(client("latest"), None);
    }
}
