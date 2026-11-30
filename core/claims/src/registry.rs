//! Shared thread-safe registry of claim types, condition types, and named walks (decisions 4, 16, 17).

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use serde_json::json;
use sw_digest::{CanonicalError, Digest, Registry as RegistryKind};
use sw_kernel_types::SchemaDoc;

use crate::model::{ClaimError, ClaimObject, ClaimType, NamedWalk, ObjectKind};
use crate::row::ClaimInput;

#[derive(Debug, Default)]
struct Inner {
    types: BTreeMap<String, RegisteredType>,
    walks: BTreeMap<String, RegisteredWalk>,
}

#[derive(Debug, Clone)]
struct RegisteredType {
    def: ClaimType,
    digest: String,
    owner: Option<String>,
    value_schema: Option<SchemaDoc>,
    arguments_schema: Option<SchemaDoc>,
}

#[derive(Debug, Clone)]
struct RegisteredWalk {
    def: NamedWalk,
    digest: String,
    owner: Option<String>,
}

/// Shared registry of registered claim/condition types and named walks.
///
/// Cloneable handle backed by an `Arc<RwLock<_>>` so families, `forge-extensions` at bundle load,
/// and the walker `Packet` all read the same live vocabulary.
#[derive(Debug, Clone, Default)]
pub struct ClaimTypeRegistry {
    inner: Arc<RwLock<Inner>>,
}

impl ClaimTypeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a built-in (family-owned) claim or condition type.
    pub fn register_type(&self, def: ClaimType) -> Result<(), ClaimError> {
        self.insert_type(def, None)
    }

    /// Registers a built-in (family-owned) named walk.
    pub fn register_walk(&self, def: NamedWalk) -> Result<(), ClaimError> {
        self.insert_walk(def, None)
    }

    /// Atomically validates and registers all claim types and named walks declared by a bundle.
    /// If any definition is invalid or conflicts with an existing one, nothing is added.
    pub fn register_bundle(
        &self,
        bundle: &str,
        types: Vec<ClaimType>,
        walks: Vec<NamedWalk>,
    ) -> Result<(), ClaimError> {
        let mut prepared_types = Vec::with_capacity(types.len());
        for def in types {
            prepared_types.push(compile_type(def, Some(bundle.to_owned()))?);
        }
        let mut prepared_walks = Vec::with_capacity(walks.len());
        for def in walks {
            def.validate()?;
            let digest = def.digest()?.to_string();
            prepared_walks.push(RegisteredWalk {
                def,
                digest,
                owner: Some(bundle.to_owned()),
            });
        }

        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        for item in &prepared_types {
            if let Some(existing) = guard.types.get(&item.def.name)
                && existing.digest != item.digest
            {
                return Err(ClaimError::TypeConflict {
                    name: item.def.name.clone(),
                });
            }
        }
        for item in &prepared_walks {
            if let Some(existing) = guard.walks.get(&item.def.name)
                && existing.digest != item.digest
            {
                return Err(ClaimError::WalkConflict {
                    name: item.def.name.clone(),
                });
            }
        }
        for item in prepared_types {
            guard.types.entry(item.def.name.clone()).or_insert(item);
        }
        for item in prepared_walks {
            guard.walks.entry(item.def.name.clone()).or_insert(item);
        }
        Ok(())
    }

    /// Validates that `types` and `walks` for `bundle` compile and conflict with no existing
    /// registry entry, without mutating the registry.
    pub fn validate_bundle(
        &self,
        bundle: &str,
        types: Vec<ClaimType>,
        walks: Vec<NamedWalk>,
    ) -> Result<(), ClaimError> {
        let mut prepared_types = Vec::with_capacity(types.len());
        for def in types {
            prepared_types.push(compile_type(def, Some(bundle.to_owned()))?);
        }
        let mut prepared_walks = Vec::with_capacity(walks.len());
        for def in walks {
            def.validate()?;
            let digest = def.digest()?.to_string();
            prepared_walks.push(RegisteredWalk {
                def,
                digest,
                owner: Some(bundle.to_owned()),
            });
        }
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        for item in &prepared_types {
            if let Some(existing) = guard.types.get(&item.def.name)
                && existing.digest != item.digest
            {
                return Err(ClaimError::TypeConflict {
                    name: item.def.name.clone(),
                });
            }
        }
        for item in &prepared_walks {
            if let Some(existing) = guard.walks.get(&item.def.name)
                && existing.digest != item.digest
            {
                return Err(ClaimError::WalkConflict {
                    name: item.def.name.clone(),
                });
            }
        }
        Ok(())
    }

    /// Removes types and walks owned exclusively by `bundle`.
    pub fn unregister_bundle(&self, bundle: &str) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard
            .types
            .retain(|_, v| v.owner.as_deref() != Some(bundle));
        guard
            .walks
            .retain(|_, v| v.owner.as_deref() != Some(bundle));
    }

    fn insert_type(&self, def: ClaimType, owner: Option<String>) -> Result<(), ClaimError> {
        let compiled = compile_type(def, owner)?;
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.types.get(&compiled.def.name) {
            if existing.digest == compiled.digest {
                return Ok(());
            }
            return Err(ClaimError::TypeConflict {
                name: compiled.def.name,
            });
        }
        guard.types.insert(compiled.def.name.clone(), compiled);
        Ok(())
    }

    fn insert_walk(&self, def: NamedWalk, owner: Option<String>) -> Result<(), ClaimError> {
        def.validate()?;
        let digest = def.digest()?.to_string();
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.walks.get(&def.name) {
            if existing.digest == digest {
                return Ok(());
            }
            return Err(ClaimError::WalkConflict { name: def.name });
        }
        guard
            .walks
            .insert(def.name.clone(), RegisteredWalk { def, digest, owner });
        Ok(())
    }

    /// Looks up a registered claim type by name.
    pub fn get_type(&self, name: &str) -> Option<ClaimType> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.types.get(name).map(|r| r.def.clone())
    }

    /// Returns all registered claim types in name order.
    pub fn types(&self) -> Vec<ClaimType> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.types.values().map(|r| r.def.clone()).collect()
    }

    /// Looks up a registered named walk by name.
    pub fn get_walk(&self, name: &str) -> Option<NamedWalk> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.walks.get(name).map(|r| r.def.clone())
    }

    /// Returns all registered named walks in name order.
    pub fn walks(&self) -> Vec<NamedWalk> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.walks.values().map(|r| r.def.clone()).collect()
    }

    /// Validates a claim input against its registered claim type schema and returns the type.
    pub fn validate_claim(&self, input: &ClaimInput) -> Result<ClaimType, ClaimError> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let registered =
            guard
                .types
                .get(&input.claim_type)
                .ok_or_else(|| ClaimError::UnknownType {
                    name: input.claim_type.clone(),
                })?;
        match (&registered.def.object, &input.object) {
            (ObjectKind::Subject { .. }, ClaimObject::Subject { .. }) => {}
            (ObjectKind::Reference { source }, ClaimObject::Reference(reference)) => {
                reference.validate()?;
                if let Some(expected) = source
                    && reference.source != *expected
                {
                    return Err(ClaimError::InvalidClaim {
                        claim_type: input.claim_type.clone(),
                        reason: format!(
                            "expected reference source {expected:?}, got {:?}",
                            reference.source
                        ),
                    });
                }
            }
            (ObjectKind::Value { .. }, ClaimObject::Value { value }) => {
                if let Some(schema) = &registered.value_schema {
                    schema
                        .check(value)
                        .map_err(|why| ClaimError::InvalidClaim {
                            claim_type: input.claim_type.clone(),
                            reason: format!("value schema check failed: {why}"),
                        })?;
                }
            }
            _ => {
                return Err(ClaimError::InvalidClaim {
                    claim_type: input.claim_type.clone(),
                    reason: "object kind does not match registered claim type".into(),
                });
            }
        }
        if let Some(arg_schema) = &registered.arguments_schema {
            let args = input
                .arguments
                .as_ref()
                .ok_or_else(|| ClaimError::InvalidClaim {
                    claim_type: input.claim_type.clone(),
                    reason: "claim type requires typed arguments".into(),
                })?;
            arg_schema
                .check(args)
                .map_err(|why| ClaimError::InvalidClaim {
                    claim_type: input.claim_type.clone(),
                    reason: format!("arguments schema check failed: {why}"),
                })?;
        }
        Ok(registered.def.clone())
    }

    /// Canonical digest of the entire type and named-walk registry.
    pub fn digest(&self) -> Result<Digest<RegistryKind>, CanonicalError> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let types: Vec<(&str, &str)> = guard
            .types
            .iter()
            .map(|(k, v)| (k.as_str(), v.digest.as_str()))
            .collect();
        let walks: Vec<(&str, &str)> = guard
            .walks
            .iter()
            .map(|(k, v)| (k.as_str(), v.digest.as_str()))
            .collect();
        let doc = json!({
            "types": types,
            "walks": walks,
        });
        sw_digest::digest::<RegistryKind>(&doc.to_string())
    }
}

fn compile_type(def: ClaimType, owner: Option<String>) -> Result<RegisteredType, ClaimError> {
    def.validate()?;
    let value_schema = match &def.object {
        ObjectKind::Value { schema } => Some(SchemaDoc::parse(&schema.to_string()).map_err(
            |e| ClaimError::InvalidType {
                name: def.name.clone(),
                reason: format!("value schema invalid: {e}"),
            },
        )?),
        ObjectKind::Subject { .. } | ObjectKind::Reference { .. } => None,
    };
    let arguments_schema =
        match &def.arguments_schema {
            Some(schema) => Some(SchemaDoc::parse(&schema.to_string()).map_err(|e| {
                ClaimError::InvalidType {
                    name: def.name.clone(),
                    reason: format!("arguments_schema invalid: {e}"),
                }
            })?),
            None => None,
        };
    let digest = def.digest()?.to_string();
    Ok(RegisteredType {
        def,
        digest,
        owner,
        value_schema,
        arguments_schema,
    })
}
