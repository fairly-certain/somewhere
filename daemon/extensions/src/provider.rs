//! Provider bundles (provider-kinds-k2.md, decisions 5 and 6): an installed bundle with the
//! provider role serves every instance of its kind from one process. The composition root
//! reads the installed bundles with [`providers`] before it configures any instance, registers
//! each bundle's factory beside the compiled-in kinds', and hands the sessions to the module
//! host, whose start of the bundle fills its session and whose end of it empties it. The
//! daemon starts each provider bundle with a configured instance as its own
//! `kernel.module.start.v1`.

use std::collections::BTreeMap;
use std::path::Path;

use sw_bundle::{Forbidden, Session};
use sw_compute::Factory;

use crate::installed;

/// The provider bundles this daemon serves, by bundle ID.
#[derive(Debug, Clone, Default)]
pub struct Providers {
    sessions: BTreeMap<String, Session>,
}

impl Providers {
    /// Each bundle's factory, whose instances reach its process through its session.
    pub fn factories(&self) -> Vec<Factory> {
        self.sessions.values().map(Session::factory).collect()
    }

    /// The session of the bundle `bundle`.
    pub fn session(&self, bundle: &str) -> Option<&Session> {
        self.sessions.get(bundle)
    }

    /// Every bundle's session.
    pub fn sessions(&self) -> impl Iterator<Item = &Session> {
        self.sessions.values()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

/// The provider bundles installed under `dir`. A directory that does not load is reported
/// when the extensions register, as any bad bundle is.
pub(crate) fn providers(
    dir: &Path,
    forbidden: Forbidden,
    ceilings: &crate::scope::Ceilings,
) -> Providers {
    providers_from_roots(&[dir], forbidden, ceilings)
}

/// The provider bundles installed across `roots` in precedence order, preferring each bundle's
/// active `.current` generation.
pub(crate) fn providers_from_roots(
    roots: &[&Path],
    forbidden: Forbidden,
    ceilings: &crate::scope::Ceilings,
) -> Providers {
    let loaded = installed::load_from_roots(roots, ceilings);
    let mut selected: BTreeMap<String, installed::Installed> = BTreeMap::new();
    for inst in loaded.installed {
        let id = inst.manifest.id().to_owned();
        let is_cur = loaded.current.get(&id) == Some(&inst.generation);
        if is_cur || !selected.contains_key(&id) {
            selected.insert(id, inst);
        }
    }
    let sessions = selected
        .into_values()
        .filter_map(|installed| {
            let mut provider = installed.manifest.provider()?;
            // A person's raise holds for the build it names only (K4): any other build of the
            // bundle is evidence only.
            let (class, why) =
                crate::class::class_of(&installed.dir, &installed.generation.to_string());
            tracing::info!(bundle = %installed.manifest.id(), class = class.name(), %why, "provider.class");
            provider.class = class;
            // An untrusted bundle's every answer passes the text rule (K4).
            let session = match installed.trust {
                installed::Trust::Trusted => Session::new(provider, forbidden.clone()),
                installed::Trust::Untrusted => Session::third_party(provider, forbidden.clone()),
            };
            Some((installed.manifest.id().to_owned(), session))
        })
        .collect();
    Providers { sessions }
}
