//! Verb argument and output schema wrappers for user-managed multi-VPN profiles;
//! pure types, parsers, validators, and [`VpnProfileStore`] live in [`sw_vpn_types::profile_store`].

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_verb::schema::{array, object, open, string};
use sw_verb::schemars::JsonSchema;

pub use sw_vpn_types::profile_store::*;

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileIdArguments {
    /// Target VPN profile ID.
    #[schemars(length(min = 1))]
    pub(crate) id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ProfilesObserved {
    #[schemars(schema_with = "array")]
    pub(crate) profiles: Vec<StoredProfileRow>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ProfileUpserted {
    #[schemars(schema_with = "object")]
    pub(crate) profile: StoredProfileRow,
    #[schemars(schema_with = "array")]
    pub(crate) profiles: Vec<StoredProfileRow>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ProfileDeleted {
    #[schemars(schema_with = "string")]
    pub(crate) id: String,
    pub(crate) deleted: bool,
    #[schemars(schema_with = "array")]
    pub(crate) profiles: Vec<StoredProfileRow>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ProfileStateResult {
    #[schemars(schema_with = "object")]
    pub(crate) profile: StoredProfileRow,
    #[schemars(schema_with = "array")]
    pub(crate) profiles: Vec<StoredProfileRow>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ProfileSwitched {
    #[schemars(schema_with = "string")]
    pub(crate) default_vpn: String,
    #[schemars(schema_with = "array")]
    pub(crate) profiles: Vec<StoredProfileRow>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
}
