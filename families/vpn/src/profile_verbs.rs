//! Typed multi-VPN profile management verbs (OpenVPN `.ovpn`, WireGuard `.conf`,
//! OpenConnect, Tailscale, and host-interface):
//! - `vpn.profiles.observe.v1` (`RepeatableRead`): list managed profiles & live status
//! - `vpn.profile.upsert.v1` (`IdempotentWrite`): import `.ovpn`/`.conf` or edit a profile
//! - `vpn.profile.delete.v1` (`IdempotentWrite`): disconnect and remove a profile
//! - `vpn.profile.connect.v1` (`IdempotentWrite`, `Interactive`): connect with inline 2FA
//! - `vpn.profile.disconnect.v1` (`IdempotentWrite`): disconnect one named profile
//! - `vpn.profile.switch-default.v1` (`IdempotentWrite`): switch default fallback VPN

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::{EffectCall, ViewUpdate};
use sw_verb::schemars::JsonSchema;
use sw_verb::{
    Described, IdempotentWrite, NoArguments, Plain, Ran, RepeatableRead, Verb, complete, declare,
};

use crate::failure::VpnFailure;
pub(crate) use crate::profile_connect::{CODE_EXPIRY, ConnectProfile, STEP_LIMIT};
use crate::profile_store::{
    ProfileDeleted, ProfileIdArguments, ProfileStateResult, ProfileSwitched, ProfileUpsertRequest,
    ProfileUpserted, ProfilesObserved, StoredProfileRow, VpnMfaMode, VpnProfileStore,
    VpnRoutingMode, validate_binding_name, validate_profile_id, validate_routes,
    validate_synthetic_prefix,
};
use crate::profiles::VpnDriver;
use crate::{ADAPTER, Family, RegisterError, VPN_VIEW, name, workflow};

const REDACTED_SECRET_MARKER: &str = "[REDACTED]";

/// Redacts sensitive credential and private-key fields from `vpn.profile.upsert.v1` arguments
/// before the kernel writes them to the SQLite journal, Views, or ATIF exports.
pub(crate) fn redact_upsert_journal_arguments(args: &mut Value) {
    let Some(obj) = args.as_object_mut() else {
        return;
    };
    for key in ["password", "passphrase", "config_content"] {
        if let Some(val) = obj.get_mut(key)
            && val.as_str().is_some_and(|s| !s.is_empty())
        {
            *val = Value::String(REDACTED_SECRET_MARKER.to_owned());
        }
    }
}

pub(crate) fn require_store(family: &Family) -> Result<&Arc<dyn VpnProfileStore>, VpnFailure> {
    family.reach.profile_store.as_ref().ok_or_else(|| {
        VpnFailure::Control("VPN profile management is not enabled on this daemon".into())
    })
}

pub(crate) fn view_rows(profiles: &[StoredProfileRow]) -> Vec<Value> {
    profiles.iter().map(StoredProfileRow::to_view_row).collect()
}

/// `vpn.profiles.observe.v1`.
pub(crate) struct ObserveProfiles {
    pub(crate) family: Arc<Family>,
}

impl Verb for ObserveProfiles {
    const NAME: &'static str = "vpn.profiles.observe.v1";
    type Input = NoArguments;
    type Output = ProfilesObserved;
    type Class = RepeatableRead;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "List all configured multi-VPN profiles and their live connection states into the vpn View.",
            "Inspect configured OpenVPN, WireGuard, OpenConnect, and Tailscale profiles.",
        )
        .prerequisite("the multi-VPN profile store is readable", None)
        .example(json!({}))
    }

    async fn run(
        &self,
        _input: NoArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<ProfilesObserved>, VpnFailure> {
        let store = require_store(&self.family)?;
        let profiles = store.list().await.map_err(VpnFailure::Control)?;
        let rows = view_rows(&profiles);
        let summary = format!("{} VPN profile(s) configured", profiles.len());
        let native = json!({"count": profiles.len()});
        Ok(Ran::new(
            ProfilesObserved { profiles, rows },
            native,
            summary,
        ))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileUpsertArguments {
    /// Profile slug (`[a-z0-9][a-z0-9-]{0,31}`, e.g. `work`, `client-b`).
    #[schemars(length(min = 1))]
    pub(crate) id: String,
    /// Tunnel engine (`openvpn`, `wireguard`, `openconnect`, `tailscale`, `host-interface`).
    /// Omitted on update preserves the existing profile's driver (defaults to `openvpn` on create).
    #[serde(default)]
    #[schemars(with = "Option<crate::schemas::VpnDriverSchema>")]
    pub(crate) driver: Option<VpnDriver>,
    /// Optional raw `.ovpn` or WireGuard `.conf` text to import into `0600` private storage.
    #[serde(default)]
    pub(crate) config_content: Option<String>,
    /// Optional local path to an existing `.ovpn` or `.conf` file to import.
    #[serde(default)]
    pub(crate) config_file: Option<String>,
    /// Optional remote server host/URL (e.g. `vpn.company.com:1194`).
    #[serde(default)]
    pub(crate) target: Option<String>,
    /// Optional transport/protocol (`udp`, `tcp`, `anyconnect`, `gp`, `pulse`, `fortinet`).
    #[serde(default)]
    pub(crate) protocol: Option<String>,
    /// Routing isolation mode (`split_gateway` default, `proxy_only`, or `full_tunnel`).
    #[serde(default)]
    #[schemars(with = "Option<crate::schemas::VpnRoutingModeSchema>")]
    pub(crate) routing_mode: Option<VpnRoutingMode>,
    /// Optional username for auth-user-pass / OpenConnect.
    #[serde(default)]
    pub(crate) username: Option<String>,
    /// Optional password stored in `0600` private storage (never returned in Views).
    #[serde(default)]
    pub(crate) password: Option<String>,
    /// Optional private key passphrase stored in `0600` private storage.
    #[serde(default)]
    pub(crate) passphrase: Option<String>,
    /// Clear previously saved credentials for this profile when true.
    #[serde(default)]
    pub(crate) clear_credentials: bool,
    /// Two-factor authentication mode (`auto`, `none`, `otp_prompt`, `static_challenge`).
    #[serde(default)]
    #[schemars(with = "Option<crate::schemas::VpnMfaModeSchema>")]
    pub(crate) mfa_mode: Option<VpnMfaMode>,
    /// Optional named secret binding (`kind = "otp"`) resolved automatically on 2FA challenge.
    #[serde(default)]
    pub(crate) otp_binding: Option<String>,
    /// Clear any previously configured `otp_binding` when true.
    #[serde(default)]
    pub(crate) clear_otp_binding: bool,
    /// Optional named secret binding resolved dynamically for password auth (never saved to disk).
    #[serde(default)]
    pub(crate) password_binding: Option<String>,
    /// Clear any previously configured `password_binding` when true.
    #[serde(default)]
    pub(crate) clear_password_binding: bool,
    /// Split-tunnel domain suffixes routed through this VPN (omitted on update preserves existing).
    #[serde(default)]
    pub(crate) domains: Option<Vec<String>>,
    /// Split-tunnel CIDR routes routed through this VPN (omitted on update preserves existing).
    #[serde(default)]
    pub(crate) routes: Option<Vec<String>>,
    /// Custom DNS servers for this VPN (omitted on update preserves existing).
    #[serde(default)]
    pub(crate) dns: Option<Vec<String>>,
    /// Optional non-overlapping synthetic IPv4 prefix (e.g. `198.18.0.0/16`).
    #[serde(default)]
    pub(crate) synthetic_prefix: Option<String>,
    /// Optional dedicated SOCKS5 proxy listen address (e.g. `127.0.0.1:1081`).
    #[serde(default)]
    pub(crate) socks_listen: Option<String>,
    /// Optional dedicated HTTP CONNECT proxy listen address (e.g. `127.0.0.1:8119`).
    #[serde(default)]
    pub(crate) http_listen: Option<String>,
    /// Optional tunnel MTU override.
    #[serde(default)]
    pub(crate) mtu: Option<u16>,
    /// Route tie-break priority (higher wins; omitted on update preserves existing).
    #[serde(default)]
    pub(crate) priority: Option<i32>,
    /// Whether this profile starts automatically with `sw-vpnd multi` (omitted on update preserves existing).
    #[serde(default)]
    pub(crate) enabled: Option<bool>,
    /// Make this profile the default fallback VPN.
    #[serde(default)]
    pub(crate) make_default: bool,
}

/// `vpn.profile.upsert.v1`.
pub(crate) struct UpsertProfile {
    pub(crate) family: Arc<Family>,
}

impl Verb for UpsertProfile {
    const NAME: &'static str = "vpn.profile.upsert.v1";
    type Input = ProfileUpsertArguments;
    type Output = ProfileUpserted;
    type Class = IdempotentWrite;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Create or update a named VPN profile (OpenVPN, WireGuard, OpenConnect, or Tailscale).",
            "Configure or import a VPN profile from Somewhere Desktop or CLI without hand-editing vpns.yaml.",
        )
        .prerequisite("a valid VPN profile configuration is supplied", None)
        .example(json!({
            "id": "work",
            "driver": "openvpn",
            "mfa_mode": "otp_prompt",
            "domains": ["corp.example.com"],
            "make_default": true
        }))
        .arguments(&[
            ("id", "Profile slug (lowercase letters, digits, hyphens)."),
            ("driver", "VPN driver: openvpn, wireguard, openconnect, tailscale, or host-interface."),
            ("config_content", "Optional raw .ovpn or WireGuard .conf text (stored 0600, never echoed)."),
            ("config_file", "Optional existing .ovpn or .conf path on disk to import."),
            ("target", "Optional remote server host or URL."),
            ("protocol", "Optional transport or VPN protocol (udp, tcp, anyconnect, gp, pulse, fortinet)."),
            ("routing_mode", "Host vs. split routing mode: split_gateway (default), proxy_only, or full_tunnel."),
            ("username", "Optional username for auth-user-pass or OpenConnect."),
            ("password", "Optional password stored in 0600 private storage (never echoed)."),
            ("passphrase", "Optional private key passphrase stored in 0600 private storage."),
            ("clear_credentials", "When true, remove saved credentials for this profile."),
            ("mfa_mode", "2FA mode: auto, none, otp_prompt, or static_challenge."),
            ("otp_binding", "Optional named secret binding (kind=otp) resolved automatically on 2FA challenge."),
            ("clear_otp_binding", "When true, remove any configured otp_binding."),
            ("password_binding", "Optional named secret binding resolved dynamically for password auth."),
            ("clear_password_binding", "When true, remove any configured password_binding."),
            ("domains", "Split-tunnel domains routed through this VPN."),
            ("routes", "Split-tunnel CIDR prefixes routed through this VPN."),
            ("dns", "Custom DNS servers for this VPN."),
            ("synthetic_prefix", "Optional non-overlapping synthetic IPv4 CIDR prefix."),
            ("socks_listen", "Optional dedicated SOCKS5 proxy listen address."),
            ("http_listen", "Optional dedicated HTTP CONNECT proxy listen address."),
            ("mtu", "Optional tunnel MTU override."),
            ("priority", "Route tie-break priority (higher wins)."),
            ("enabled", "Whether this profile auto-starts with sw-vpnd multi."),
            ("make_default", "When true, make this profile the default fallback VPN."),
        ])
    }

    async fn run(
        &self,
        args: ProfileUpsertArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<ProfileUpserted>, VpnFailure> {
        let store = require_store(&self.family)?;
        if args.password.as_deref() == Some(REDACTED_SECRET_MARKER)
            || args.passphrase.as_deref() == Some(REDACTED_SECRET_MARKER)
            || args.config_content.as_deref() == Some(REDACTED_SECRET_MARKER)
        {
            return Err(VpnFailure::RuleArguments(
                "VPN credentials were withheld from the journal and lost across restart; re-submit the profile credentials".into(),
            ));
        }
        let id = validate_profile_id(&args.id).map_err(VpnFailure::RuleArguments)?;
        let otp_binding = trimmed_opt(args.otp_binding)
            .map(|b| validate_binding_name(&b))
            .transpose()
            .map_err(VpnFailure::RuleArguments)?;
        let password_binding = trimmed_opt(args.password_binding)
            .map(|b| validate_binding_name(&b))
            .transpose()
            .map_err(VpnFailure::RuleArguments)?;
        let routes = args
            .routes
            .map(|list| validate_routes(&list))
            .transpose()
            .map_err(VpnFailure::RuleArguments)?;
        let raw_synthetic = trimmed_opt(args.synthetic_prefix);
        let synthetic_prefix = if raw_synthetic.is_some() {
            let existing = store.list().await.map_err(VpnFailure::Control)?;
            validate_synthetic_prefix(&id, raw_synthetic.as_deref(), &existing)
                .map_err(VpnFailure::RuleArguments)?
        } else {
            None
        };
        let req = ProfileUpsertRequest {
            id,
            driver: args.driver,
            config_content: args.config_content.filter(|s| !s.trim().is_empty()),
            config_file: trimmed_opt(args.config_file),
            target: trimmed_opt(args.target),
            protocol: trimmed_opt(args.protocol),
            routing_mode: args.routing_mode,
            username: trimmed_opt(args.username),
            password: args.password.filter(|s| !s.is_empty()),
            passphrase: args.passphrase.filter(|s| !s.is_empty()),
            clear_credentials: args.clear_credentials,
            mfa_mode: args.mfa_mode,
            otp_binding,
            clear_otp_binding: args.clear_otp_binding,
            password_binding,
            clear_password_binding: args.clear_password_binding,
            domains: args.domains,
            routes,
            dns: args.dns,
            synthetic_prefix,
            socks_listen: trimmed_opt(args.socks_listen),
            http_listen: trimmed_opt(args.http_listen),
            mtu: args.mtu,
            priority: args.priority,
            enabled: args.enabled,
            make_default: args.make_default,
        };
        let (profile, profiles) = store.upsert(req).await.map_err(VpnFailure::Control)?;
        let rows = view_rows(&profiles);
        let summary = format!(
            "saved {} VPN profile {} ({}, {})",
            profile.driver.as_str(),
            profile.id,
            profile.routing_mode.as_str(),
            profile.mfa_mode.as_str()
        );
        // Never record passwords, passphrases, or raw config text in native audit metadata.
        let native = json!({
            "id": profile.id,
            "driver": profile.driver.as_str(),
            "routing_mode": profile.routing_mode.as_str(),
            "has_config_file": profile.has_config_file,
            "has_credentials": profile.has_credentials,
            "mfa_mode": profile.mfa_mode.as_str(),
            "otp_binding": profile.otp_binding,
            "password_binding": profile.password_binding,
            "domains": profile.domains.len(),
            "routes": profile.routes.len(),
        });
        Ok(Ran::new(
            ProfileUpserted {
                profile,
                profiles,
                rows,
            },
            native,
            summary,
        ))
    }
}

/// `vpn.profile.delete.v1`.
pub(crate) struct DeleteProfile {
    pub(crate) family: Arc<Family>,
}

impl Verb for DeleteProfile {
    const NAME: &'static str = "vpn.profile.delete.v1";
    type Input = ProfileIdArguments;
    type Output = ProfileDeleted;
    type Class = IdempotentWrite;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Disconnect and delete a named VPN profile and its private config/credentials files.",
            "Remove an obsolete VPN profile from Somewhere.",
        )
        .prerequisite("the named VPN profile exists in the vpn View", None)
        .example(json!({"id": "client-old"}))
        .arguments(&[("id", "VPN profile ID to delete.")])
    }

    async fn run(
        &self,
        args: ProfileIdArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<ProfileDeleted>, VpnFailure> {
        let store = require_store(&self.family)?;
        let id = validate_profile_id(&args.id).map_err(VpnFailure::RuleArguments)?;
        let (deleted, profiles) = store.delete(&id).await.map_err(VpnFailure::Control)?;
        let rows = view_rows(&profiles);
        let summary = if deleted {
            format!("deleted VPN profile {id}")
        } else {
            format!("VPN profile {id} did not exist")
        };
        Ok(Ran::new(
            ProfileDeleted {
                id: id.clone(),
                deleted,
                profiles,
                rows,
            },
            json!({"id": id, "deleted": deleted}),
            summary,
        ))
    }
}

/// `vpn.profile.disconnect.v1`.
pub(crate) struct DisconnectProfile {
    pub(crate) family: Arc<Family>,
}

impl Verb for DisconnectProfile {
    const NAME: &'static str = "vpn.profile.disconnect.v1";
    type Input = ProfileIdArguments;
    type Output = ProfileStateResult;
    type Class = IdempotentWrite;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Disconnect one named VPN profile without disturbing other simultaneous tunnels.",
            "Stop one VPN tunnel independently.",
        )
        .prerequisite("the named VPN profile is configured in the vpn View", None)
        .example(json!({"id": "work"}))
        .arguments(&[("id", "VPN profile ID to disconnect.")])
    }

    async fn run(
        &self,
        args: ProfileIdArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<ProfileStateResult>, VpnFailure> {
        let store = require_store(&self.family)?;
        let id = validate_profile_id(&args.id).map_err(VpnFailure::RuleArguments)?;
        let (profile, profiles) = store.disconnect(&id).await.map_err(VpnFailure::Control)?;
        let rows = view_rows(&profiles);
        let summary = format!("disconnected VPN profile {id}");
        Ok(Ran::new(
            ProfileStateResult {
                profile,
                profiles,
                rows,
            },
            json!({"id": id, "state": "off"}),
            summary,
        ))
    }
}

/// `vpn.profile.switch-default.v1`.
pub(crate) struct SwitchDefaultProfile {
    pub(crate) family: Arc<Family>,
}

impl Verb for SwitchDefaultProfile {
    const NAME: &'static str = "vpn.profile.switch-default.v1";
    type Input = ProfileIdArguments;
    type Output = ProfileSwitched;
    type Class = IdempotentWrite;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Switch the default fallback VPN profile without disconnecting other simultaneous tunnels.",
            "Choose which configured VPN handles traffic that does not match a specific split-tunnel domain.",
        )
        .prerequisite("the named VPN profile is configured in the vpn View", None)
        .example(json!({"id": "work"}))
        .arguments(&[("id", "VPN profile ID to set as default.")])
    }

    async fn run(
        &self,
        args: ProfileIdArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<ProfileSwitched>, VpnFailure> {
        let store = require_store(&self.family)?;
        let id = validate_profile_id(&args.id).map_err(VpnFailure::RuleArguments)?;
        let (default_vpn, profiles) = store
            .switch_default(&id)
            .await
            .map_err(VpnFailure::Control)?;
        let rows = view_rows(&profiles);
        let summary = format!("default VPN switched to {default_vpn}");
        Ok(Ran::new(
            ProfileSwitched {
                default_vpn: default_vpn.clone(),
                profiles,
                rows,
            },
            json!({"default_vpn": default_vpn}),
            summary,
        ))
    }
}

fn trimmed_opt(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn register_write_cap<V>(
    composer: &mut Composer,
    verb: V,
    lease_name: &str,
    lease_ttl: SignedDuration,
    timeout: SignedDuration,
) -> Result<(), RegisterError>
where
    V: Verb<Mode = Plain, Class = IdempotentWrite> + Send + Sync + 'static,
{
    composer.capability(complete(declare(verb, ADAPTER).options(|o| {
        o.timeout = timeout;
        o.leases = workflow(lease_name, lease_ttl);
        o.publishes = vec![VPN_VIEW.into(), "operation".into()];
    }))?);
    Ok(())
}

/// Registers the 6 multi-VPN profile management verbs and hooks their View updates into `vpn`.
pub(crate) fn register_profiles(
    composer: &mut Composer,
    family: &Arc<Family>,
) -> Result<(), RegisterError> {
    let f = family.clone();
    composer.capability(complete(
        declare(ObserveProfiles { family: f }, ADAPTER).options(|o| {
            o.timeout = SignedDuration::from_secs(30);
            o.publishes = vec![VPN_VIEW.into(), "operation".into()];
        }),
    )?);
    crate::profile_discover::register_discover(composer, family)?;
    crate::gateway_reconcile::register_reconcile(composer, family)?;
    crate::gateway_verify::register_verify(composer, family)?;
    crate::pack_templates::register_packs(composer, family)?;
    crate::profile_log::register_log(composer, family)?;
    let t30 = SignedDuration::from_secs(30);
    let l2m = SignedDuration::from_mins(2);
    composer.capability(complete(
        declare(
            UpsertProfile {
                family: family.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.timeout = t30;
            o.leases = workflow("vpn-profiles", l2m);
            o.publishes = vec![VPN_VIEW.into(), "operation".into()];
            o.redact_journal = Some(sw_kernel_types::ArgumentsRedact(Arc::new(
                redact_upsert_journal_arguments,
            )));
        }),
    )?);
    register_write_cap(
        composer,
        DeleteProfile {
            family: family.clone(),
        },
        "vpn-profiles",
        l2m,
        t30,
    )?;
    register_write_cap(
        composer,
        DisconnectProfile {
            family: family.clone(),
        },
        "vpn-profiles",
        l2m,
        t30,
    )?;
    register_write_cap(
        composer,
        SwitchDefaultProfile {
            family: family.clone(),
        },
        "vpn-profiles",
        l2m,
        t30,
    )?;
    composer.capability(complete(
        declare(
            ConnectProfile {
                family: family.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.interruptible = true;
            o.timeout = STEP_LIMIT;
            o.leases = workflow("vpn-profile-connect", CODE_EXPIRY + STEP_LIMIT);
            o.publishes = vec![VPN_VIEW.into(), "operation".into()];
        }),
    )?);
    if composer.folds(VPN_VIEW) {
        for cap_str in [
            ObserveProfiles::NAME,
            UpsertProfile::NAME,
            ConnectProfile::NAME,
            DisconnectProfile::NAME,
            SwitchDefaultProfile::NAME,
        ] {
            composer.update(
                VPN_VIEW,
                ViewUpdate {
                    capability: name(cap_str)?,
                    rows: "/rows".into(),
                    whole: false,
                },
            );
        }
    }
    Ok(())
}
