//! The manifest from the code (K3 decision 4): `<executable> manifest <directory>` writes
//! `manifest.json` and `schemas.json` from the kind's constants, its [`Describe`] and the
//! JSON Schema of its configuration type, so the code and the manifest cannot drift.

use std::collections::BTreeMap;

use schemars::r#gen::SchemaSettings;
use serde_json::Value;
use sw_bundle::{Role, SocketRule};
use sw_kernel_types::SchemaDoc;

use crate::describe::{Describe, Destination};
use crate::{Kind, SdkError};

/// What Cargo says of the kind's package, which [`main!`](crate::main) reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Package {
    /// The executable's name, which names the bundle.
    pub bundle: &'static str,
    pub version: &'static str,
    /// `CARGO_PKG_AUTHORS`: the first author is the bundle's publisher.
    pub authors: &'static str,
}

impl Package {
    /// The publisher: the first author without an address, or the bundle's own name.
    pub fn publisher(&self) -> String {
        self.authors
            .split(':')
            .map(|a| a.split('<').next().unwrap_or_default().trim())
            .find(|a| !a.is_empty())
            .unwrap_or(self.bundle)
            .to_owned()
    }
}

/// The JSON Schema of `K::Config`, with every subschema inline: the kernel refuses a
/// reference.
pub fn schema<K: Kind>() -> Result<SchemaDoc, SdkError> {
    let generator = SchemaSettings::draft2019_09()
        .with(|s| {
            s.inline_subschemas = true;
            s.meta_schema = None;
        })
        .into_generator();
    let root = generator.into_root_schema_for::<K::Config>();
    let mut value = serde_json::to_value(&root).map_err(|e| SdkError::Schema(e.to_string()))?;
    if let Value::Object(members) = &mut value {
        for key in ["definitions", "$defs"] {
            if members
                .get(key)
                .and_then(Value::as_object)
                .is_some_and(|m| m.is_empty())
            {
                members.remove(key);
            }
        }
    }
    SchemaDoc::parse(&value.to_string()).map_err(|e| SdkError::Schema(e.to_string()))
}

/// The provider role [`sw_bundle`] writes the manifest from.
pub fn role<K: Kind>(package: &Package) -> Role {
    role_of(&K::describe(), package, K::FILE_TRANSFER, K::TTY_ATTACH)
}

pub(crate) fn role_of(
    describe: &Describe,
    package: &Package,
    file_transfer: bool,
    tty_attach: bool,
) -> Role {
    Role {
        bundle: package.bundle.to_owned(),
        version: package.version.to_owned(),
        publisher: package.publisher(),
        platforms: describe.platforms.clone(),
        narrowing: describe.narrowing.clone(),
        sockets: describe
            .destinations
            .iter()
            .filter_map(|d| match d {
                Destination::Unix {
                    pointer, default, ..
                } => Some(SocketRule {
                    pointer: pointer.clone(),
                    default: default.clone(),
                }),
                Destination::Https { .. } => None,
            })
            .collect(),
        ready: describe.ready.clone(),
        economics: describe.economics,
        file_transfer,
        tty_attach,
        sealed: describe.sealed.clone().unwrap_or_default(),
        in_flight: describe.in_flight,
        resources: describe.resources,
        destinations: describe
            .destinations
            .iter()
            .filter_map(Destination::manifest)
            .collect(),
    }
}

/// The manifest and the schema documents its digests name.
pub fn manifest<K: Kind>(package: &Package) -> Result<(Value, BTreeMap<String, Value>), SdkError> {
    let factory = crate::factory::<K>()?;
    Ok(sw_bundle::role::manifest(&factory, &role::<K>(package)))
}
