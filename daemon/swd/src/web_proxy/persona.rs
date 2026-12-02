//! Phase 4B dev SSO / persona-switching proxy (`ingress.persona.*` / `/__sw_oidc/*`):
//! - Loads org-neutral persona specifications from `<config>/personas.yaml` (re-read lazily so
//!   edits take effect immediately without restarting `swd`; missing file yields an empty catalog).
//! - Generates a daemon-scoped Ed25519 signing keypair (`EdDSA` / RFC 8037) and publishes the
//!   public JWK at `/__sw_oidc/jwks.json` plus OIDC discovery at
//!   `/__sw_oidc/.well-known/openid-configuration` on every `*.sw.localhost` host.
//! - Signs short-lived (60s) EdDSA JWTs (`X-Somewhere-JWT`) and trusted-proxy headers
//!   (`X-Somewhere-Persona`, `X-Somewhere-Subject`, `X-Somewhere-Email`, `X-Somewhere-Roles`,
//!   `X-Somewhere-Acting-Principal`) for active machine persona bindings or persona-scoped Phase 4A
//!   agent grants, while ALWAYS stripping client-supplied `X-Somewhere-*` identity headers first.
//! - Keeps acting vs tested identities strictly isolated: an agent grant without a persona NEVER
//!   inherits a human's machine persona, and `agent_allowed: false` personas cannot be bound to
//!   delegated agent grants.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use ssh_key::PrivateKey;
use ssh_key::private::Ed25519Keypair;
use sw_compute::Clock;
use sw_family_ingress::{
    ActivePersonaBinding, IngressError, PersonaClearOutcome, PersonaSetOutcome, PersonaSetRequest,
    PersonaSpec, PersonasSnapshot,
};

use super::proxy::WebProxy;

pub(crate) const PERSONAS_CONFIG_FILE: &str = "personas.yaml";
pub(crate) const OIDC_ISSUER_PATH: &str = "/__sw_oidc";
pub(crate) const OIDC_DISCOVERY_PATH: &str = "/__sw_oidc/.well-known/openid-configuration";
pub(crate) const OIDC_JWKS_PATH: &str = "/__sw_oidc/jwks.json";
pub(crate) const OIDC_USERINFO_PATH: &str = "/__sw_oidc/userinfo";

const JWT_TTL_SECONDS: i64 = 60;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersonasYamlFile {
    #[serde(default)]
    #[allow(dead_code)]
    version: Option<u32>,
    #[serde(default)]
    personas: BTreeMap<String, PersonaYamlEntry>,
}

fn default_agent_allowed() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersonaYamlEntry {
    sub: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    claims: BTreeMap<String, Value>,
    #[serde(default = "default_agent_allowed")]
    agent_allowed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredBinding {
    machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_generation: Option<String>,
    persona: String,
    sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
    acting_principal: String,
    created_at: Timestamp,
    expires_at: Timestamp,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoredBindingsFile {
    bindings: Vec<StoredBinding>,
}

fn sign_ed25519(key: &PrivateKey, msg: &[u8]) -> Result<Vec<u8>, String> {
    fn sign_with<K: ssh_key::SigningKey>(key: &K, data: &[u8]) -> Result<Vec<u8>, String> {
        let sig = key
            .try_sign(data)
            .map_err(|e| format!("ed25519 sign failed: {e}"))?;
        Ok(sig.as_bytes().to_vec())
    }
    sign_with(key, msg)
}

fn key_id_for_public(pub_bytes: &[u8; 32]) -> String {
    let digest = Sha256::digest(pub_bytes);
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("sw-oidc-{hex}")
}

fn load_catalog(path: &Path) -> Result<Vec<PersonaSpec>, IngressError> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(IngressError::Failed(format!(
                "read {}: {err}",
                path.display()
            )));
        }
    };
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let parsed: PersonasYamlFile = serde_saphyr::from_str(&text)
        .map_err(|err| IngressError::Failed(format!("parse {}: {err}", path.display())))?;
    let mut specs = Vec::with_capacity(parsed.personas.len());
    for (name, entry) in parsed.personas {
        let trimmed_name = name.trim();
        let trimmed_sub = entry.sub.trim();
        if trimmed_name.is_empty() || trimmed_sub.is_empty() {
            continue;
        }
        specs.push(PersonaSpec {
            name: trimmed_name.to_owned(),
            sub: trimmed_sub.to_owned(),
            email: entry
                .email
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            display_name: entry
                .name
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            roles: entry
                .roles
                .into_iter()
                .map(|r| r.trim().to_owned())
                .filter(|r| !r.is_empty())
                .collect(),
            claims: entry.claims,
            agent_allowed: entry.agent_allowed,
        });
    }
    Ok(specs)
}

/// Manages dev SSO persona definitions (`personas.yaml`), active Generation-bound human machine
/// bindings (`<state>/ingress-personas.json`), and ephemeral Ed25519 JWT/OIDC signing.
pub(crate) struct PersonaManager {
    proxy: Arc<WebProxy>,
    clock: Arc<dyn Clock>,
    config_path: PathBuf,
    state_path: PathBuf,
    authority: String,
    keypair: PrivateKey,
    public_bytes: [u8; 32],
    key_id: String,
    bindings: Mutex<BTreeMap<String, StoredBinding>>,
    next_jti: Mutex<u64>,
}

impl std::fmt::Debug for PersonaManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersonaManager")
            .field("authority", &self.authority)
            .field("key_id", &self.key_id)
            .field("config_path", &self.config_path)
            .finish_non_exhaustive()
    }
}

const OIDC_KEY_FILE: &str = "ingress-oidc-key.pem";

/// Loads a persisted Ed25519 OIDC signing key from `key_path`, or generates and persists a new
/// `0600` OpenSSH PEM keypair so `kid` and `/__sw_oidc/jwks.json` remain stable across restarts.
fn load_or_create_signing_key(key_path: &Path) -> (PrivateKey, [u8; 32]) {
    if let Ok(existing) = PrivateKey::read_openssh_file(key_path)
        && let Some(ed) = existing.key_data().ed25519()
    {
        return (existing.clone(), ed.public.0);
    }
    use rand::Rng as _;
    let mut seed = [0u8; 32];
    rand::make_rng::<rand::rngs::StdRng>().fill_bytes(&mut seed);
    let kp = Ed25519Keypair::from_seed(&seed);
    let public_bytes = kp.public.0;
    let keypair = PrivateKey::from(kp);
    if let Some(parent) = key_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(pem) = keypair.to_openssh(ssh_key::LineEnding::LF) {
        if let Err(err) = sw_store::durable::replace(key_path, pem.as_bytes()) {
            tracing::warn!(path = %key_path.display(), error = %err, "web-proxy.oidc-key-save-failed");
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
    (keypair, public_bytes)
}

impl PersonaManager {
    pub(crate) fn new(
        proxy: Arc<WebProxy>,
        clock: Arc<dyn Clock>,
        config_path: PathBuf,
        state_path: PathBuf,
        authority: String,
    ) -> Self {
        let key_path = state_path.with_file_name(OIDC_KEY_FILE);
        let (keypair, public_bytes) = load_or_create_signing_key(&key_path);
        let key_id = key_id_for_public(&public_bytes);
        let mut initial = BTreeMap::new();
        if let Ok(bytes) = std::fs::read(&state_path)
            && let Ok(file) = serde_json::from_slice::<StoredBindingsFile>(&bytes)
        {
            for binding in file.bindings {
                initial.insert(binding.machine.clone(), binding);
            }
        }
        Self {
            proxy,
            clock,
            config_path,
            state_path,
            authority,
            keypair,
            public_bytes,
            key_id,
            bindings: Mutex::new(initial),
            next_jti: Mutex::new(1),
        }
    }

    fn lock_bindings(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, StoredBinding>> {
        self.bindings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn save(&self, map: &BTreeMap<String, StoredBinding>) {
        if let Some(parent) = self.state_path.parent()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            tracing::warn!(path = %self.state_path.display(), error = %err, "web-proxy.personas-dir-failed");
            return;
        }
        let file = StoredBindingsFile {
            bindings: map.values().cloned().collect(),
        };
        if let Ok(mut bytes) = serde_json::to_vec_pretty(&file) {
            bytes.push(b'\n');
            if let Err(err) = sw_store::durable::replace(&self.state_path, &bytes) {
                tracing::warn!(path = %self.state_path.display(), error = %err, "web-proxy.personas-save-failed");
            }
        }
    }

    fn next_jti(&self, now: Timestamp) -> String {
        let mut seq = self.next_jti.lock().unwrap_or_else(PoisonError::into_inner);
        let n = *seq;
        *seq += 1;
        format!("swjwt_{}_{n}", now.as_second())
    }

    pub(crate) fn jwks_document(&self) -> Value {
        let x = URL_SAFE_NO_PAD.encode(self.public_bytes);
        json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "alg": "EdDSA",
                "use": "sig",
                "kid": self.key_id,
                "x": x,
            }]
        })
    }

    pub(crate) fn discovery_document(&self, host: &str) -> Value {
        let base = format!("http://{host}{OIDC_ISSUER_PATH}");
        json!({
            "issuer": base,
            "jwks_uri": format!("http://{host}{OIDC_JWKS_PATH}"),
            "userinfo_endpoint": format!("http://{host}{OIDC_USERINFO_PATH}"),
            "id_token_signing_alg_values_supported": ["EdDSA"],
            "subject_types_supported": ["public"],
            "claims_supported": [
                "iss", "sub", "aud", "exp", "iat", "jti",
                "email", "name", "roles", "persona",
                "machine", "machine_generation", "acting_principal", "grant_id"
            ]
        })
    }

    /// Validates a persona name for either human machine binding (`for_agent = false`) or a
    /// delegated agent grant (`for_agent = true`, requiring `agent_allowed: true`).
    pub(crate) fn resolve_persona(
        &self,
        name: &str,
        for_agent: bool,
    ) -> Result<PersonaSpec, IngressError> {
        let catalog = load_catalog(&self.config_path)?;
        let Some(spec) = catalog.into_iter().find(|p| p.name == name) else {
            return Err(IngressError::PersonaUnavailable(format!(
                "persona {name:?} is not defined in {}",
                self.config_path.display()
            )));
        };
        if for_agent && !spec.agent_allowed {
            return Err(IngressError::PersonaUnavailable(format!(
                "persona {name:?} has agent_allowed: false and cannot be bound to an agent grant"
            )));
        }
        Ok(spec)
    }

    fn to_active(&self, b: &StoredBinding, now: Timestamp) -> ActivePersonaBinding {
        let stale = now >= b.expires_at
            || self
                .proxy
                .ingress_snapshot(&self.authority)
                .endpoints
                .iter()
                .find(|ep| ep.machine == b.machine)
                .is_none_or(|ep| {
                    ep.state != "running" || ep.machine_generation != b.machine_generation
                });
        ActivePersonaBinding {
            key: format!("{}/{}", self.authority, b.machine),
            authority: self.authority.clone(),
            machine: b.machine.clone(),
            machine_generation: b.machine_generation.clone(),
            persona: b.persona.clone(),
            sub: b.sub.clone(),
            email: b.email.clone(),
            roles: b.roles.clone(),
            acting_principal: b.acting_principal.clone(),
            created_at: b.created_at,
            expires_at: b.expires_at,
            stale,
        }
    }

    fn active_rows(
        &self,
        map: &BTreeMap<String, StoredBinding>,
        now: Timestamp,
    ) -> Vec<ActivePersonaBinding> {
        map.values().map(|b| self.to_active(b, now)).collect()
    }

    pub(crate) fn observe(&self) -> Result<PersonasSnapshot, IngressError> {
        let catalog = load_catalog(&self.config_path)?;
        let now = self.clock.now();
        let rows = {
            let map = self.lock_bindings();
            self.active_rows(&map, now)
        };
        Ok(PersonasSnapshot {
            authority: self.authority.clone(),
            issuer_path: OIDC_ISSUER_PATH.into(),
            jwks_path: OIDC_JWKS_PATH.into(),
            key_id: self.key_id.clone(),
            catalog,
            rows,
        })
    }

    pub(crate) async fn set(
        &self,
        req: PersonaSetRequest,
    ) -> Result<PersonaSetOutcome, IngressError> {
        let spec = self.resolve_persona(&req.persona, false)?;
        let listed = self
            .proxy
            .listed(&req.machine)
            .await
            .map_err(|e| IngressError::Failed(format!("{e:?}")))?;
        let Some(listed) = listed else {
            return Err(IngressError::MachineNotFound(req.machine));
        };
        if !listed.running {
            return Err(IngressError::MachineNotRunning {
                machine: req.machine,
                state: listed.state,
            });
        }
        let now = self.clock.now();
        let expires_at = now
            .checked_add(SignedDuration::from_secs(
                i64::try_from(req.ttl_seconds).unwrap_or(14_400),
            ))
            .map_err(|e| IngressError::Failed(format!("compute persona expiry: {e}")))?;
        let record = StoredBinding {
            machine: listed.name.clone(),
            machine_generation: listed.generation,
            persona: spec.name,
            sub: spec.sub,
            email: spec.email,
            roles: spec.roles,
            acting_principal: req.acting_principal,
            created_at: now,
            expires_at,
        };
        let mut map = self.lock_bindings();
        map.insert(record.machine.clone(), record.clone());
        self.save(&map);
        let binding = self.to_active(&record, now);
        let rows = self.active_rows(&map, now);
        Ok(PersonaSetOutcome {
            binding,
            issuer_path: OIDC_ISSUER_PATH.into(),
            jwks_path: OIDC_JWKS_PATH.into(),
            key_id: self.key_id.clone(),
            rows,
        })
    }

    pub(crate) fn clear(&self, machine: &str) -> PersonaClearOutcome {
        let now = self.clock.now();
        let mut map = self.lock_bindings();
        let cleared = map.remove(machine).is_some();
        if cleared {
            self.save(&map);
        }
        let rows = self.active_rows(&map, now);
        PersonaClearOutcome {
            machine: machine.to_owned(),
            cleared,
            rows,
        }
    }

    pub(super) async fn active_human_persona(
        &self,
        machine: &str,
    ) -> Option<(PersonaSpec, Option<String>, String)> {
        let now = self.clock.now();
        let binding = {
            let map = self.lock_bindings();
            map.get(machine).cloned()?
        };
        if now >= binding.expires_at {
            return None;
        }
        let Ok(Some(listed)) = self.proxy.listed(machine).await else {
            return None;
        };
        if !listed.running || listed.generation != binding.machine_generation {
            return None;
        }
        let spec = self.resolve_persona(&binding.persona, false).ok()?;
        Some((spec, binding.machine_generation, binding.acting_principal))
    }

    pub(super) fn build_claims(
        &self,
        host: &str,
        machine: &str,
        machine_generation: Option<&str>,
        spec: &PersonaSpec,
        acting_principal: &str,
        grant_id: Option<&str>,
    ) -> Value {
        let now = self.clock.now();
        let iat = now.as_second();
        let exp = iat.saturating_add(JWT_TTL_SECONDS);
        let aud = host.split(':').next().unwrap_or(host);
        let mut obj = Map::new();
        for (k, v) in &spec.claims {
            obj.insert(k.clone(), v.clone());
        }
        obj.insert(
            "iss".into(),
            json!(format!("http://{host}{OIDC_ISSUER_PATH}")),
        );
        obj.insert("aud".into(), json!(aud));
        obj.insert("sub".into(), json!(spec.sub));
        obj.insert("iat".into(), json!(iat));
        obj.insert("exp".into(), json!(exp));
        obj.insert("jti".into(), json!(self.next_jti(now)));
        obj.insert("persona".into(), json!(spec.name));
        obj.insert("roles".into(), json!(spec.roles));
        obj.insert("machine".into(), json!(machine));
        obj.insert("acting_principal".into(), json!(acting_principal));
        if let Some(gen_id) = machine_generation {
            obj.insert("machine_generation".into(), json!(gen_id));
        }
        if let Some(email) = &spec.email {
            obj.insert("email".into(), json!(email));
        }
        if let Some(display_name) = &spec.display_name {
            obj.insert("name".into(), json!(display_name));
        }
        if let Some(gid) = grant_id {
            obj.insert("grant_id".into(), json!(gid));
        }
        Value::Object(obj)
    }

    pub(super) fn sign_jwt(&self, claims: &Value) -> Result<String, String> {
        let header = json!({
            "alg": "EdDSA",
            "typ": "JWT",
            "kid": self.key_id,
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
        let payload_b64 = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig = sign_ed25519(&self.keypair, signing_input.as_bytes())?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    pub(super) fn inject_persona_headers(
        &self,
        headers: &mut HeaderMap,
        jwt: &str,
        spec: &PersonaSpec,
        acting_principal: &str,
    ) {
        let pairs: [(&str, Option<String>); 6] = [
            ("x-somewhere-jwt", Some(jwt.to_owned())),
            ("x-somewhere-persona", Some(spec.name.clone())),
            ("x-somewhere-subject", Some(spec.sub.clone())),
            ("x-somewhere-email", spec.email.clone()),
            (
                "x-somewhere-roles",
                (!spec.roles.is_empty()).then(|| spec.roles.join(",")),
            ),
            (
                "x-somewhere-acting-principal",
                Some(acting_principal.to_owned()),
            ),
        ];
        for (name, value) in pairs {
            if let Some(v) = value
                && let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(name.as_bytes()),
                    HeaderValue::from_str(&v),
                )
            {
                headers.insert(hn, hv);
            }
        }
    }
}
