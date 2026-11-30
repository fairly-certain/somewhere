//! Composition-root bundle registry fetcher and `kernel.module.upgrade.v1` wiring (`forged`).
//!
//! Supports OCI Distribution v2 multi-platform Image Indexes, HTTPS mirror `index.json`,
//! ProGet (`DynArtifactRegistry`), and `file://` local bundle directories without shelling out
//! to `gh` or `docker`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use sw_bundle::registry_role::DynArtifactRegistry;
use sw_compute::Clock;
use sw_config::{BundleDesiredConfig, BundleRegistryConfig, BundleRegistryKind, BundleTrust};
use sw_core::Composer;
use sw_extensions::confine::Confine;
use sw_extensions::installed::{self, INSTALL, MANIFEST, SCHEMAS, Trust};
use sw_extensions::provider::Providers;
use sw_extensions::signature::{CONFORMANCE_SIGNATURE, SIGNATURE};
use sw_extensions::upgrade::{
    BundleFetcher, FetchError, FetchRequest, FetchedBundle, UpgradeSettings,
};
use sw_kernel::EffectFuture;

use crate::SwdError;
use crate::artifacts::registry::ProGetHttpRegistry;
use crate::config::{self, Config};
use crate::serve::Paths;

/// Registers `kernel.module.upgrade.v1` on the `"forged"` adapter using [`OciBundleFetcher`],
/// optionally wired with bundle-backed [`sw_extensions::Roles`] for `RegistryRole` lookups.
pub(crate) fn register_with_roles(
    composer: &mut Composer,
    paths: &Paths,
    config: &Config,
    clock: Arc<dyn Clock>,
    roles: Option<sw_extensions::Roles>,
) -> Result<(), SwdError> {
    let config_dir = paths
        .config
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();
    // Content-addressed Plane-2 bundle store (`<data_dir>/bundles/<id>/<sha256>/`) under
    // `paths.state` so multiple Contexts pinning different digests coexist without clobbering.
    let bundles_dir = paths.state.join("bundles");
    let fetcher = Arc::new(
        OciBundleFetcher::new(config.bundle_registries.clone(), config.bundles.clone())
            .with_roles(roles),
    );
    let desired_trust = config
        .bundles
        .iter()
        .map(|(id, cfg)| {
            let t = match cfg.trust {
                BundleTrust::Trusted => Trust::Trusted,
                BundleTrust::Untrusted => Trust::Untrusted,
            };
            (id.clone(), t)
        })
        .collect();
    let settings = UpgradeSettings {
        bundles_dir,
        config_dir: config_dir.clone(),
        work_dir: paths.state.join("extensions"),
        confine: Confine {
            state: paths.state.clone(),
            socket: paths.socket.clone(),
            config: config_dir,
            runtime: std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .filter(|d| d.is_absolute()),
            sockets: paths.control.iter().cloned().collect(),
        },
        ceilings: config::ceilings(&config.extensions),
        kill_group: Arc::new(crate::process::kill_group),
        now: Arc::new(move || clock.now()),
        providers: Providers::default(),
        daemon: composer.daemon(),
        desired_trust,
        probe_timeout: Duration::from_secs(5),
        default_drain_timeout: Duration::from_secs(5),
        fetcher,
        modules: None,
    };
    let decl = sw_extensions::upgrade::declaration(settings, "swd")
        .map_err(|e| SwdError::Failed(format!("kernel.module.upgrade.v1: {e}")))?;
    composer.capability(decl);
    Ok(())
}

/// Multi-transport bundle fetcher supporting OCI v2, HTTPS mirror `index.json`, ProGet, and `file://`.
#[derive(Debug, Clone)]
pub struct OciBundleFetcher {
    registries: BTreeMap<String, BundleRegistryConfig>,
    desired: BTreeMap<String, BundleDesiredConfig>,
    roles: Option<sw_extensions::Roles>,
    client: reqwest::Client,
}

impl OciBundleFetcher {
    pub fn new(
        registries: BTreeMap<String, BundleRegistryConfig>,
        desired: BTreeMap<String, BundleDesiredConfig>,
    ) -> Self {
        Self {
            registries,
            desired,
            roles: None,
            client: reqwest::Client::new(),
        }
    }

    #[must_use]
    pub fn with_roles(mut self, roles: Option<sw_extensions::Roles>) -> Self {
        self.roles = roles;
        self
    }

    /// Returns a bundle-backed [`DynArtifactRegistry`] scoped to `context` when a `RegistryRole`
    /// pack is installed.
    pub fn role_registry_in(
        &self,
        name: Option<&str>,
        context: &sw_kernel::ContextId,
    ) -> Option<Arc<dyn DynArtifactRegistry>> {
        let roles = self.roles.as_ref()?;
        name.and_then(|n| roles.artifact_registry_in(n, context))
            .or_else(|| roles.any_artifact_registry_in(context))
    }

    /// Returns a bundle-backed [`DynArtifactRegistry`] in the default Context when a `RegistryRole`
    /// pack is installed.
    pub fn role_registry(&self, name: Option<&str>) -> Option<Arc<dyn DynArtifactRegistry>> {
        self.role_registry_in(name, &sw_kernel::ContextId::default())
    }

    async fn fetch_inner(&self, req: &FetchRequest) -> Result<FetchedBundle, FetchError> {
        let desired = self.desired.get(&req.bundle);
        let reference = req
            .reference
            .clone()
            .or_else(|| desired.and_then(|d| d.reference.clone()));
        let version = req
            .version
            .clone()
            .or_else(|| desired.and_then(|d| d.version.clone()));
        let reg_name = req
            .registry
            .clone()
            .or_else(|| desired.and_then(|d| d.registry.clone()));

        if let Some(ref_str) = &reference
            && let Some(local_path) = ref_str.strip_prefix("file://")
        {
            return fetch_local_dir(Path::new(local_path), ref_str);
        }

        let reg = if let Some(name) = &reg_name {
            self.registries
                .get(name)
                .ok_or_else(|| {
                    FetchError::FetchFailed(format!("unknown bundle registry {name:?}"))
                })?
                .clone()
        } else if let Some(first) = self.registries.values().next() {
            first.clone()
        } else {
            return Err(FetchError::FetchFailed(format!(
                "no bundle_registries configured for {}",
                req.bundle
            )));
        };

        match reg.kind {
            BundleRegistryKind::Local => {
                let base = reg.url.strip_prefix("file://").unwrap_or(&reg.url);
                let dir = match (&version, Path::new(base).join(&req.bundle)) {
                    (Some(ver), b) if b.join(ver).is_dir() => b.join(ver),
                    (_, b) => b,
                };
                fetch_local_dir(&dir, &format!("file://{}", dir.display()))
            }
            BundleRegistryKind::Oci => {
                let target_ref = reference.unwrap_or_else(|| {
                    let ver = version.as_deref().unwrap_or("latest");
                    format!("{}:{ver}", req.bundle)
                });
                self.fetch_oci(&reg.url, &target_ref, &req.platform).await
            }
            BundleRegistryKind::Https => {
                self.fetch_https_mirror(&reg.url, &req.bundle, version.as_deref(), &req.platform)
                    .await
            }
            BundleRegistryKind::Proget => {
                let ver = version.as_deref().unwrap_or("latest");
                if let Some(role_reg) = self.role_registry_in(reg_name.as_deref(), &req.context) {
                    self.fetch_proget(role_reg.as_ref(), &req.bundle, ver).await
                } else {
                    let proget = ProGetHttpRegistry::new(&reg.url, reg.broker_destination.clone());
                    self.fetch_proget(&proget, &req.bundle, ver).await
                }
            }
        }
    }

    async fn fetch_oci(
        &self,
        registry_url: &str,
        reference: &str,
        platform: &str,
    ) -> Result<FetchedBundle, FetchError> {
        let (base, repo, tag_or_digest) = parse_oci_reference(registry_url, reference);
        let manifest_url = format!("{base}/v2/{repo}/manifests/{tag_or_digest}");
        let raw = self
            .get_bytes(
                &manifest_url,
                Some("application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json"),
            )
            .await?;
        let parsed: ValueMap = serde_json::from_slice(&raw)
            .map_err(|e| FetchError::FetchFailed(format!("OCI manifest decode: {e}")))?;
        let manifest: OciManifest = if let Some(manifests) = parsed.manifests {
            let (want_os, want_arch) = platform.split_once('/').unwrap_or((platform, ""));
            let chosen = manifests
                .iter()
                .find(|m| {
                    m.platform
                        .as_ref()
                        .is_some_and(|p| p.os == want_os && p.architecture == want_arch)
                })
                .or_else(|| {
                    manifests.iter().find(|m| {
                        m.platform
                            .as_ref()
                            .is_some_and(|p| p.os == "any" || p.architecture == "any")
                    })
                })
                .ok_or_else(|| {
                    FetchError::FetchFailed(format!(
                        "OCI index at {manifest_url} has no platform entry for {platform}"
                    ))
                })?;
            let sub_url = format!("{base}/v2/{repo}/manifests/{}", chosen.digest);
            let sub_bytes = self
                .get_bytes(&sub_url, Some("application/vnd.oci.image.manifest.v1+json"))
                .await?;
            serde_json::from_slice(&sub_bytes).map_err(|e| {
                FetchError::FetchFailed(format!("OCI platform manifest decode: {e}"))
            })?
        } else {
            OciManifest {
                layers: parsed.layers.unwrap_or_default(),
            }
        };

        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut executable_name = None;
        for layer in &manifest.layers {
            let title = layer
                .annotations
                .get("org.opencontainers.image.title")
                .or_else(|| {
                    layer
                        .annotations
                        .get("dev.fairlycertain.somewhere.bundle.file")
                })
                .cloned()
                .ok_or_else(|| {
                    FetchError::FetchFailed(format!(
                        "OCI layer {} lacks org.opencontainers.image.title",
                        layer.digest
                    ))
                })?;
            let blob_url = format!("{base}/v2/{repo}/blobs/{}", layer.digest);
            let bytes = self.get_bytes(&blob_url, None).await?;
            verify_sha256_digest(&bytes, &layer.digest)?;
            if layer
                .annotations
                .get("dev.fairlycertain.somewhere.bundle.executable")
                .is_some_and(|v| v == "true")
            {
                executable_name = Some(title.clone());
            }
            files.insert(title, bytes);
        }

        assemble_fetched_files(files, executable_name, Some(reference.to_owned()))
    }

    async fn fetch_https_mirror(
        &self,
        base_url: &str,
        bundle: &str,
        version: Option<&str>,
        platform: &str,
    ) -> Result<FetchedBundle, FetchError> {
        let base = base_url.trim_end_matches('/');
        let index_url = format!("{base}/index.json");
        let index_bytes = self.get_bytes(&index_url, None).await?;
        let index: MirrorIndex = serde_json::from_slice(&index_bytes)
            .map_err(|e| FetchError::FetchFailed(format!("mirror index.json decode: {e}")))?;
        let entry = index
            .bundles
            .into_iter()
            .find(|e| {
                e.bundle == bundle
                    && version.is_none_or(|v| e.version == v)
                    && (e.platform == platform || e.platform == "any")
            })
            .ok_or_else(|| {
                FetchError::FetchFailed(format!(
                    "mirror {index_url} has no entry for {bundle} on {platform}"
                ))
            })?;
        let mut files = BTreeMap::new();
        let manifest_bytes = self.get_bytes(&entry.manifest.url, None).await?;
        verify_sha256_digest(&manifest_bytes, &entry.manifest.digest)?;
        files.insert(MANIFEST.into(), manifest_bytes);

        let schemas_bytes = self.get_bytes(&entry.schemas.url, None).await?;
        verify_sha256_digest(&schemas_bytes, &entry.schemas.digest)?;
        files.insert(SCHEMAS.into(), schemas_bytes);

        let exe_bytes = self.get_bytes(&entry.executable.url, None).await?;
        verify_sha256_digest(&exe_bytes, &entry.executable.digest)?;
        files.insert(entry.executable_name.clone(), exe_bytes);

        if let Some(sig) = &entry.bundle_sig {
            let bytes = self.get_bytes(&sig.url, None).await?;
            verify_sha256_digest(&bytes, &sig.digest)?;
            files.insert(SIGNATURE.into(), bytes);
        }
        if let Some(conf) = &entry.conformance {
            let bytes = self.get_bytes(&conf.url, None).await?;
            verify_sha256_digest(&bytes, &conf.digest)?;
            files.insert(sw_extensions::class::CONFORMANCE.into(), bytes);
        }
        if let Some(conf_sig) = &entry.conformance_sig {
            let bytes = self.get_bytes(&conf_sig.url, None).await?;
            verify_sha256_digest(&bytes, &conf_sig.digest)?;
            files.insert(CONFORMANCE_SIGNATURE.into(), bytes);
        }
        assemble_fetched_files(files, Some(entry.executable_name), Some(index_url))
    }

    async fn fetch_proget(
        &self,
        registry: &dyn DynArtifactRegistry,
        bundle: &str,
        version: &str,
    ) -> Result<FetchedBundle, FetchError> {
        let loc = registry
            .resolve(bundle, version)
            .await
            .map_err(|e| FetchError::FetchFailed(format!("proget resolve: {e}")))?;
        let bytes = self.get_bytes(&loc.url, None).await?;
        verify_sha256_digest(&bytes, &loc.digest)?;
        let env: ProgetBundleEnvelope = serde_json::from_slice(&bytes)
            .map_err(|e| FetchError::FetchFailed(format!("proget bundle envelope decode: {e}")))?;
        let executable_bytes = base64::engine::general_purpose::STANDARD
            .decode(env.executable_base64.as_bytes())
            .map_err(|e| FetchError::FetchFailed(format!("proget executable base64: {e}")))?;
        verify_sha256_digest(
            &executable_bytes,
            &format!("sha256:{}", env.executable_sha256),
        )?;
        let mut files = BTreeMap::new();
        files.insert(MANIFEST.into(), env.manifest_json.into_bytes());
        files.insert(SCHEMAS.into(), env.schemas_json.into_bytes());
        files.insert(env.executable_name.clone(), executable_bytes);
        if let Some(sig) = env.bundle_sig {
            files.insert(SIGNATURE.into(), sig.into_bytes());
        }
        if let Some(conf) = env.conformance_json {
            files.insert(sw_extensions::class::CONFORMANCE.into(), conf.into_bytes());
        }
        if let Some(conf_sig) = env.conformance_sig {
            files.insert(CONFORMANCE_SIGNATURE.into(), conf_sig.into_bytes());
        }
        assemble_fetched_files(files, Some(env.executable_name), Some(loc.url))
    }

    async fn get_bytes(&self, url: &str, accept: Option<&str>) -> Result<Vec<u8>, FetchError> {
        let mut req = self.client.get(url);
        if let Some(accept) = accept {
            req = req.header(reqwest::header::ACCEPT, accept);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| FetchError::FetchFailed(format!("GET {url}: {e}")))?;
        if !resp.status().is_success() {
            return Err(FetchError::FetchFailed(format!(
                "GET {url}: HTTP {}",
                resp.status()
            )));
        }
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| FetchError::FetchFailed(format!("read {url}: {e}")))
    }
}

impl BundleFetcher for OciBundleFetcher {
    fn fetch<'a>(
        &'a self,
        request: &'a FetchRequest,
    ) -> EffectFuture<'a, Result<FetchedBundle, FetchError>> {
        Box::pin(self.fetch_inner(request))
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn verify_sha256_digest(bytes: &[u8], expected: &str) -> Result<(), FetchError> {
    let want = expected.strip_prefix("sha256:").unwrap_or(expected);
    let actual = sha256_hex(bytes);
    if !actual.eq_ignore_ascii_case(want) {
        return Err(FetchError::DigestMismatch(format!(
            "digest mismatch: expected sha256:{want}, got sha256:{actual}"
        )));
    }
    Ok(())
}

fn parse_oci_reference(registry_url: &str, reference: &str) -> (String, String, String) {
    let base = registry_url.trim_end_matches('/');
    let base = base.strip_suffix("/v2").unwrap_or(base).to_owned();
    let without_host = if let Some(after) = reference.split_once('/') {
        if after.0.contains('.') || after.0.contains(':') || after.0 == "localhost" {
            after.1
        } else {
            reference
        }
    } else {
        reference
    };
    if let Some((repo, digest)) = without_host.split_once('@') {
        return (base, repo.to_owned(), digest.to_owned());
    }
    if let Some((repo, tag)) = without_host.rsplit_once(':') {
        return (base, repo.to_owned(), tag.to_owned());
    }
    (base, without_host.to_owned(), "latest".to_owned())
}

fn fetch_local_dir(dir: &Path, reference: &str) -> Result<FetchedBundle, FetchError> {
    let read_str = |name: &str| -> Result<String, FetchError> {
        std::fs::read_to_string(dir.join(name))
            .map_err(|e| FetchError::FetchFailed(format!("{}: {e}", dir.join(name).display())))
    };
    let manifest_json = read_str(MANIFEST)?;
    let schemas_json = read_str(SCHEMAS)?;
    let mut executable_name = None;
    let mut signer = None;
    if let Ok(install_str) = std::fs::read_to_string(dir.join(INSTALL)) {
        let install: installed::Install = serde_json::from_str(&install_str)
            .map_err(|e| FetchError::FetchFailed(format!("install.json: {e}")))?;
        executable_name = Some(install.executable);
        signer = install.signer;
    }
    let exe_name = executable_name.ok_or_else(|| {
        FetchError::FetchFailed(format!(
            "{}: missing install.json executable",
            dir.display()
        ))
    })?;
    let executable_bytes = std::fs::read(dir.join(&exe_name))
        .map_err(|e| FetchError::FetchFailed(format!("{}: {e}", dir.join(&exe_name).display())))?;
    let executable_sha256 = sha256_hex(&executable_bytes);
    let parsed_manifest: serde_json::Value = serde_json::from_str(&manifest_json)
        .map_err(|e| FetchError::FetchFailed(format!("manifest.json: {e}")))?;
    let version = parsed_manifest["version"]
        .as_str()
        .unwrap_or("0.0.0")
        .to_owned();
    Ok(FetchedBundle {
        manifest_json,
        schemas_json,
        executable_name: exe_name,
        executable_sha256,
        executable_bytes,
        bundle_sig: std::fs::read_to_string(dir.join(SIGNATURE)).ok(),
        conformance_json: std::fs::read_to_string(dir.join(sw_extensions::class::CONFORMANCE)).ok(),
        conformance_sig: std::fs::read_to_string(dir.join(CONFORMANCE_SIGNATURE)).ok(),
        signer,
        version,
        resolved_reference: Some(reference.to_owned()),
    })
}

fn assemble_fetched_files(
    mut files: BTreeMap<String, Vec<u8>>,
    executable_hint: Option<String>,
    resolved_reference: Option<String>,
) -> Result<FetchedBundle, FetchError> {
    let take_str =
        |files: &mut BTreeMap<String, Vec<u8>>, name: &str| -> Result<String, FetchError> {
            let bytes = files.remove(name).ok_or_else(|| {
                FetchError::FetchFailed(format!("bundle artifact missing {name}"))
            })?;
            String::from_utf8(bytes)
                .map_err(|e| FetchError::FetchFailed(format!("{name} is not UTF-8: {e}")))
        };
    let manifest_json = take_str(&mut files, MANIFEST)?;
    let schemas_json = take_str(&mut files, SCHEMAS)?;
    let bundle_sig = files
        .remove(SIGNATURE)
        .and_then(|b| String::from_utf8(b).ok());
    let conformance_json = files
        .remove(sw_extensions::class::CONFORMANCE)
        .and_then(|b| String::from_utf8(b).ok());
    let conformance_sig = files
        .remove(CONFORMANCE_SIGNATURE)
        .and_then(|b| String::from_utf8(b).ok());
    let _ = files.remove(INSTALL);
    let (executable_name, executable_bytes) = if let Some(name) = executable_hint {
        let bytes = files
            .remove(&name)
            .ok_or_else(|| FetchError::FetchFailed(format!("missing executable {name}")))?;
        (name, bytes)
    } else {
        files.into_iter().next().ok_or_else(|| {
            FetchError::FetchFailed("bundle artifact contains no executable".into())
        })?
    };
    let executable_sha256 = sha256_hex(&executable_bytes);
    let parsed_manifest: serde_json::Value = serde_json::from_str(&manifest_json)
        .map_err(|e| FetchError::FetchFailed(format!("manifest.json: {e}")))?;
    let version = parsed_manifest["version"]
        .as_str()
        .unwrap_or("0.0.0")
        .to_owned();
    Ok(FetchedBundle {
        manifest_json,
        schemas_json,
        executable_name,
        executable_bytes,
        executable_sha256,
        bundle_sig,
        conformance_json,
        conformance_sig,
        signer: None,
        version,
        resolved_reference,
    })
}

#[derive(Debug, Deserialize)]
struct ValueMap {
    #[serde(default)]
    manifests: Option<Vec<OciIndexEntry>>,
    #[serde(default)]
    layers: Option<Vec<OciLayer>>,
}

#[derive(Debug, Deserialize)]
struct OciIndexEntry {
    digest: String,
    #[serde(default)]
    platform: Option<OciPlatform>,
}

#[derive(Debug, Deserialize)]
struct OciPlatform {
    os: String,
    architecture: String,
}

#[derive(Debug, Deserialize)]
struct OciManifest {
    #[serde(default)]
    layers: Vec<OciLayer>,
}

#[derive(Debug, Deserialize)]
struct OciLayer {
    digest: String,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct MirrorIndex {
    bundles: Vec<MirrorBundleEntry>,
}

#[derive(Debug, Deserialize)]
struct MirrorBundleEntry {
    bundle: String,
    version: String,
    platform: String,
    executable_name: String,
    manifest: MirrorBlobRef,
    schemas: MirrorBlobRef,
    executable: MirrorBlobRef,
    #[serde(default)]
    bundle_sig: Option<MirrorBlobRef>,
    #[serde(default)]
    conformance: Option<MirrorBlobRef>,
    #[serde(default)]
    conformance_sig: Option<MirrorBlobRef>,
}

#[derive(Debug, Deserialize)]
struct MirrorBlobRef {
    url: String,
    digest: String,
}

#[derive(Debug, Deserialize)]
struct ProgetBundleEnvelope {
    manifest_json: String,
    schemas_json: String,
    executable_name: String,
    executable_base64: String,
    executable_sha256: String,
    #[serde(default)]
    bundle_sig: Option<String>,
    #[serde(default)]
    conformance_json: Option<String>,
    #[serde(default)]
    conformance_sig: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path as AxumPath, State};
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::json;

    #[derive(Clone)]
    struct MockOci {
        index_json: Vec<u8>,
        platform_digest: String,
        platform_manifest: Vec<u8>,
        blobs: BTreeMap<String, Vec<u8>>,
    }

    #[tokio::test]
    async fn oci_fetcher_resolves_multiplatform_index_mirror_proget_and_local() {
        let manifest_bytes = br#"{"bundle":"forge-doctor","version":"0.2.0"}"#.to_vec();
        let schemas_bytes = br#"{}"#.to_vec();
        let exe_bytes = b"#!/bin/sh\necho ok\n".to_vec();
        let sig_bytes =
            b"-----BEGIN SSH SIGNATURE-----\nfake\n-----END SSH SIGNATURE-----\n".to_vec();

        let dig = |b: &[u8]| format!("sha256:{}", sha256_hex(b));
        let mut blobs = BTreeMap::new();
        blobs.insert(dig(&manifest_bytes), manifest_bytes.clone());
        blobs.insert(dig(&schemas_bytes), schemas_bytes.clone());
        blobs.insert(dig(&exe_bytes), exe_bytes.clone());
        blobs.insert(dig(&sig_bytes), sig_bytes.clone());

        let platform = sw_extensions::manifest::platform();
        let (os, arch) = platform.split_once('/').unwrap();
        let platform_manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "layers": [
                {"digest": dig(&manifest_bytes), "annotations": {"org.opencontainers.image.title": "manifest.json"}},
                {"digest": dig(&schemas_bytes), "annotations": {"org.opencontainers.image.title": "schemas.json"}},
                {"digest": dig(&exe_bytes), "annotations": {"org.opencontainers.image.title": "forge-doctor", "dev.fairlycertain.somewhere.bundle.executable": "true"}},
                {"digest": dig(&sig_bytes), "annotations": {"org.opencontainers.image.title": "bundle.sig"}}
            ]
        }))
        .unwrap();
        let platform_digest = dig(&platform_manifest);
        let index_json = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {"digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "platform": {"os": "other", "architecture": "other"}},
                {"digest": platform_digest, "platform": {"os": os, "architecture": arch}}
            ]
        }))
        .unwrap();

        let state = Arc::new(MockOci {
            index_json,
            platform_digest: platform_digest.clone(),
            platform_manifest,
            blobs,
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let base_for_mirror = base_url.clone();
        let m_dig = dig(&manifest_bytes);
        let s_dig = dig(&schemas_bytes);
        let e_dig = dig(&exe_bytes);

        let b_for_proget = base_url.clone();
        let m_str = String::from_utf8(manifest_bytes.clone()).unwrap();
        let s_str = String::from_utf8(schemas_bytes.clone()).unwrap();
        let exe_b64 = base64::engine::general_purpose::STANDARD.encode(&exe_bytes);
        let exe_sha = sha256_hex(&exe_bytes);
        let proget_envelope = serde_json::to_vec(&json!({
            "manifest_json": m_str,
            "schemas_json": s_str,
            "executable_name": "forge-doctor",
            "executable_base64": exe_b64,
            "executable_sha256": exe_sha
        }))
        .unwrap();
        let proget_dig = dig(&proget_envelope);

        let app = Router::new()
            .route(
                "/proget/v1/artifacts/forge-doctor/0.2.0",
                get(move || {
                    let u = format!("{b_for_proget}/proget/files/forge-doctor-0.2.0.json");
                    let d = proget_dig.clone();
                    async move {
                        Json(json!({
                            "name": "forge-doctor",
                            "version": "0.2.0",
                            "digest": d,
                            "url": u,
                            "broker_destination": null
                        }))
                    }
                }),
            )
            .route(
                "/proget/files/forge-doctor-0.2.0.json",
                get(move || {
                    let body = proget_envelope.clone();
                    async move { body }
                }),
            )
            .route(
                "/v2/forge/bundles/forge-doctor/manifests/{reference}",
                get(
                    |State(st): State<Arc<MockOci>>, AxumPath(reference): AxumPath<String>| async move {
                        if reference == "0.2.0" {
                            Ok(st.index_json.clone())
                        } else if reference == "tampered" {
                            Ok(serde_json::to_vec(&json!({
                                "layers": [
                                    {"digest": "sha256:bad", "annotations": {"org.opencontainers.image.title": "manifest.json"}}
                                ]
                            }))
                            .unwrap())
                        } else if reference == st.platform_digest {
                            Ok(st.platform_manifest.clone())
                        } else {
                            Err(StatusCode::NOT_FOUND)
                        }
                    },
                ),
            )
            .route(
                "/v2/forge/bundles/forge-doctor/blobs/{digest}",
                get(
                    |State(st): State<Arc<MockOci>>, AxumPath(digest): AxumPath<String>| async move {
                        if digest == "sha256:bad" {
                            return Ok(b"tampered".to_vec());
                        }
                        st.blobs.get(&digest).cloned().ok_or(StatusCode::NOT_FOUND)
                    },
                ),
            )
            .route(
                "/mirror/index.json",
                get(move || {
                    let b = base_for_mirror.clone();
                    let m_dig = m_dig.clone();
                    let s_dig = s_dig.clone();
                    let e_dig = e_dig.clone();
                    let plat = sw_extensions::manifest::platform();
                    async move {
                        Json(json!({
                            "bundles": [{
                                "bundle": "forge-doctor",
                                "version": "0.2.0",
                                "platform": plat,
                                "executable_name": "forge-doctor",
                                "manifest": {"url": format!("{b}/v2/forge/bundles/forge-doctor/blobs/{m_dig}"), "digest": m_dig},
                                "schemas": {"url": format!("{b}/v2/forge/bundles/forge-doctor/blobs/{s_dig}"), "digest": s_dig},
                                "executable": {"url": format!("{b}/v2/forge/bundles/forge-doctor/blobs/{e_dig}"), "digest": e_dig}
                            }]
                        }))
                    }
                }),
            )
            .with_state(state);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let registries = BTreeMap::from([
            (
                "ghcr".into(),
                BundleRegistryConfig {
                    kind: BundleRegistryKind::Oci,
                    url: base_url.clone(),
                    broker_destination: None,
                    trusted_signers: Vec::new(),
                },
            ),
            (
                "mirror".into(),
                BundleRegistryConfig {
                    kind: BundleRegistryKind::Https,
                    url: format!("{base_url}/mirror"),
                    broker_destination: None,
                    trusted_signers: Vec::new(),
                },
            ),
            (
                "proget".into(),
                BundleRegistryConfig {
                    kind: BundleRegistryKind::Proget,
                    url: format!("{base_url}/proget"),
                    broker_destination: None,
                    trusted_signers: Vec::new(),
                },
            ),
        ]);
        let fetcher = OciBundleFetcher::new(registries, BTreeMap::new());

        // OCI fetch
        let fetched = fetcher
            .fetch(&FetchRequest {
                context: sw_kernel::ContextId::default(),
                bundle: "forge-doctor".into(),
                registry: Some("ghcr".into()),
                reference: Some("ghcr.io/forge/bundles/forge-doctor:0.2.0".into()),
                version: Some("0.2.0".into()),
                digest: None,
                platform: platform.clone(),
            })
            .await
            .expect("OCI fetch");
        assert_eq!(fetched.executable_name, "forge-doctor");
        assert_eq!(fetched.executable_bytes, exe_bytes);
        assert!(fetched.bundle_sig.is_some());

        // Tampered OCI blob fails with DigestMismatch
        let tampered = fetcher
            .fetch(&FetchRequest {
                context: sw_kernel::ContextId::default(),
                bundle: "forge-doctor".into(),
                registry: Some("ghcr".into()),
                reference: Some("ghcr.io/forge/bundles/forge-doctor:tampered".into()),
                version: None,
                digest: None,
                platform: platform.clone(),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(tampered, FetchError::DigestMismatch(_)),
            "{tampered:?}"
        );

        // ProGet DynArtifactRegistry fetch
        let proget_fetched = fetcher
            .fetch(&FetchRequest {
                context: sw_kernel::ContextId::default(),
                bundle: "forge-doctor".into(),
                registry: Some("proget".into()),
                reference: None,
                version: Some("0.2.0".into()),
                digest: None,
                platform: platform.clone(),
            })
            .await
            .expect("ProGet fetch");
        assert_eq!(proget_fetched.executable_bytes, exe_bytes);

        // HTTPS mirror fetch
        let mirrored = fetcher
            .fetch(&FetchRequest {
                context: sw_kernel::ContextId::default(),
                bundle: "forge-doctor".into(),
                registry: Some("mirror".into()),
                reference: None,
                version: Some("0.2.0".into()),
                digest: None,
                platform: platform.clone(),
            })
            .await
            .expect("mirror fetch");
        assert_eq!(mirrored.executable_sha256, sha256_hex(&exe_bytes));

        // file:// local directory fetch
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(MANIFEST), &manifest_bytes).unwrap();
        std::fs::write(dir.path().join(SCHEMAS), &schemas_bytes).unwrap();
        std::fs::write(dir.path().join("forge-doctor"), &exe_bytes).unwrap();
        std::fs::write(
            dir.path().join(INSTALL),
            json!({
                "executable": "forge-doctor",
                "executable_sha256": sha256_hex(&exe_bytes),
                "trust": "trusted"
            })
            .to_string(),
        )
        .unwrap();
        let local = fetcher
            .fetch(&FetchRequest {
                context: sw_kernel::ContextId::default(),
                bundle: "forge-doctor".into(),
                registry: None,
                reference: Some(format!("file://{}", dir.path().display())),
                version: None,
                digest: None,
                platform,
            })
            .await
            .expect("local file:// fetch");
        assert_eq!(local.executable_bytes, exe_bytes);

        server.abort();
    }
}
