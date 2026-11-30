//! Serde helpers for the types the kernel shares with other crates. `forge-digest` has no
//! serde dependency, so a [`Digest`] is written through its `Display` and read through its
//! `FromStr`, in its contract form `sha256:<hex>`.

use serde::{Deserialize, Deserializer, Serializer};
use sw_digest::{Digest, DigestKind};

/// A `Digest<K>` as its contract string.
pub mod digest {
    use super::*;

    pub fn serialize<K: DigestKind, S: Serializer>(
        digest: &Digest<K>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(digest)
    }

    pub fn deserialize<'de, K: DigestKind, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Digest<K>, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// An optional `Digest<K>` as its contract string or null.
pub mod opt_digest {
    use super::*;

    pub fn serialize<K: DigestKind, S: Serializer>(
        digest: &Option<Digest<K>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match digest {
            Some(digest) => serializer.collect_str(digest),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, K: DigestKind, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Digest<K>>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| text.parse().map_err(serde::de::Error::custom))
            .transpose()
    }
}
