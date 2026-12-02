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
use sw_kernel_types::{
    Code, EffectCall, InteractionKind, InteractionReply, InteractionRequest, Place, SecretPath,
    ViewUpdate,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{
    Answer, Asks, Described, IdempotentWrite, Interactive, NoArguments, Plain, Ran, RepeatableRead,
    Verb, complete, declare,
};

use crate::connect::{CODE_EXPIRY, CONNECT_LIMIT};
use crate::failure::{VpnFailure, reason};
use crate::profile_store::{
    ProfileConnectRequest, ProfileDeleted, ProfileIdArguments, ProfileStateResult, ProfileSwitched,
    ProfileUpsertRequest, ProfileUpserted, ProfilesObserved, StoredProfileRow, VpnMfaMode,
    VpnProfileStore, validate_profile_id,
};
use crate::profiles::VpnDriver;
use crate::{ADAPTER, Family, RegisterError, VPN_VIEW, name, workflow};

const PROFILE_POLL: SignedDuration = SignedDuration::from_secs(1);
const PROFILE_CODE_CHECK: SignedDuration = SignedDuration::from_secs(5);

fn default_true() -> bool {
    true
}

fn require_store(family: &Family) -> Result<&Arc<dyn VpnProfileStore>, VpnFailure> {
    family.reach.profile_store.as_ref().ok_or_else(|| {
        VpnFailure::Control("VPN profile management is not enabled on this daemon".into())
    })
}

fn view_rows(profiles: &[StoredProfileRow]) -> Vec<Value> {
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
    #[serde(default)]
    pub(crate) driver: VpnDriver,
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
    pub(crate) mfa_mode: Option<VpnMfaMode>,
    /// Split-tunnel domain suffixes routed through this VPN.
    #[serde(default)]
    pub(crate) domains: Vec<String>,
    /// Split-tunnel CIDR routes routed through this VPN.
    #[serde(default)]
    pub(crate) routes: Vec<String>,
    /// Custom DNS servers for this VPN.
    #[serde(default)]
    pub(crate) dns: Vec<String>,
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
    /// Route tie-break priority (higher wins).
    #[serde(default)]
    pub(crate) priority: i32,
    /// Whether this profile starts automatically with `sw-vpnd multi`.
    #[serde(default = "default_true")]
    pub(crate) enabled: bool,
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
            ("username", "Optional username for auth-user-pass or OpenConnect."),
            ("password", "Optional password stored in 0600 private storage (never echoed)."),
            ("passphrase", "Optional private key passphrase stored in 0600 private storage."),
            ("clear_credentials", "When true, remove saved credentials for this profile."),
            ("mfa_mode", "2FA mode: auto, none, otp_prompt, or static_challenge."),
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
        let id = validate_profile_id(&args.id).map_err(VpnFailure::RuleArguments)?;
        let req = ProfileUpsertRequest {
            id,
            driver: args.driver,
            config_content: args.config_content.filter(|s| !s.trim().is_empty()),
            config_file: trimmed_opt(args.config_file),
            target: trimmed_opt(args.target),
            protocol: trimmed_opt(args.protocol),
            username: trimmed_opt(args.username),
            password: args.password.filter(|s| !s.is_empty()),
            passphrase: args.passphrase.filter(|s| !s.is_empty()),
            clear_credentials: args.clear_credentials,
            mfa_mode: args.mfa_mode,
            domains: args.domains,
            routes: args.routes,
            dns: args.dns,
            synthetic_prefix: trimmed_opt(args.synthetic_prefix),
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
            "saved {} VPN profile {} ({})",
            profile.driver.as_str(),
            profile.id,
            profile.mfa_mode.as_str()
        );
        // Never record passwords, passphrases, or raw config text in native audit metadata.
        let native = json!({
            "id": profile.id,
            "driver": profile.driver.as_str(),
            "has_config_file": profile.has_config_file,
            "has_credentials": profile.has_credentials,
            "mfa_mode": profile.mfa_mode.as_str(),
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

/// `vpn.profile.connect.v1` (interactive: raises `code_entry` when the VPN asks for 2FA).
pub(crate) struct ConnectProfile {
    pub(crate) family: Arc<Family>,
}

impl Verb for ConnectProfile {
    const NAME: &'static str = "vpn.profile.connect.v1";
    type Input = ProfileIdArguments;
    type Output = ProfileStateResult;
    type Class = IdempotentWrite;
    type Failure = VpnFailure;
    type Mode = Asks;

    fn describe() -> Described {
        Described::new(
            "Connect a named multi-VPN profile, asking the person for a one-shot 2FA code when required.",
            "Connect any configured OpenVPN, WireGuard, OpenConnect, or Tailscale profile.",
        )
        .prerequisite("the named VPN profile is configured in the vpn View", None)
        .example(json!({"id": "work"}))
        .arguments(&[("id", "VPN profile ID to connect.")])
    }

    async fn run(
        &self,
        _input: ProfileIdArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<ProfileStateResult>, VpnFailure> {
        Err(VpnFailure::ConnectOnlyAsked)
    }
}

impl Interactive for ConnectProfile {
    fn undriven(&self) -> Option<VpnFailure> {
        Some(VpnFailure::ConnectOnlyAsked)
    }

    async fn step(
        &self,
        args: ProfileIdArguments,
        _call: EffectCall<'_>,
        latest: Option<&InteractionReply>,
    ) -> Result<Answer<ProfileStateResult>, VpnFailure> {
        let store = require_store(&self.family)?;
        let id = validate_profile_id(&args.id).map_err(VpnFailure::RuleArguments)?;
        let req = match latest {
            Some(InteractionReply {
                code: Some(secret),
                request,
                ..
            }) => ProfileConnectRequest {
                id: id.clone(),
                attempt_id: request.clone(),
                code: Some(secret.expose().to_owned()),
            },
            _ => ProfileConnectRequest {
                id: id.clone(),
                attempt_id: None,
                code: None,
            },
        };
        let (mut profile, mut profiles) = store.connect(req).await.map_err(VpnFailure::Control)?;
        let deadline = self.family.reach.clock.now() + CONNECT_LIMIT;
        loop {
            match profile.state.as_str() {
                "connected" => {
                    let rows = view_rows(&profiles);
                    let summary = format!("VPN profile {} is connected.", profile.id);
                    let native = json!({"id": profile.id, "state": "connected"});
                    return Ok(Answer::Done(Ran::new(
                        ProfileStateResult {
                            profile,
                            profiles,
                            rows,
                        },
                        native,
                        summary,
                    )));
                }
                "needs_code" => {
                    let purpose = profile.challenge_prompt.clone().unwrap_or_else(|| {
                        format!("Enter the 2FA verification code for VPN '{}'.", profile.id)
                    });
                    return Ok(Answer::Ask(InteractionRequest {
                        kind: InteractionKind::CodeEntry,
                        subject: format!("vpn:{}", profile.id),
                        account: Some(profile.id.clone()),
                        purpose,
                        place: Place::App,
                        consumer: Some("sw-vpnd".into()),
                        secret_path: SecretPath::RequestBodyOnce,
                        request: profile.attempt_id.clone(),
                        expiry: CODE_EXPIRY,
                        check: Some(PROFILE_CODE_CHECK),
                    }));
                }
                "authentication_failed" | "failed" => {
                    let msg = profile
                        .problem
                        .clone()
                        .unwrap_or_else(|| format!("VPN profile {} failed to connect", profile.id));
                    return Err(VpnFailure::CannotConnect {
                        reason: reason::SW_VPN_NOT_CONNECTED,
                        code: Code::AuthenticationFailed,
                        message: msg,
                    });
                }
                "connecting" => {
                    if self.family.reach.clock.now() >= deadline {
                        return Err(VpnFailure::CannotConnect {
                            reason: reason::SW_VPN_CONNECT_TIMEOUT,
                            code: Code::Timeout,
                            message: format!(
                                "VPN profile {} did not finish connecting in time",
                                profile.id
                            ),
                        });
                    }
                    self.family.reach.clock.sleep(PROFILE_POLL).await;
                    profile = store.poll_profile(&id).await.map_err(VpnFailure::Control)?;
                    if profile.state == "connected" {
                        profiles = store.list().await.map_err(VpnFailure::Control)?;
                    }
                }
                other => {
                    let msg = profile.problem.clone().unwrap_or_else(|| {
                        format!("VPN profile {} ended in state {other}", profile.id)
                    });
                    return Err(VpnFailure::Control(msg));
                }
            }
        }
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
    let t30 = SignedDuration::from_secs(30);
    let l2m = SignedDuration::from_mins(2);
    register_write_cap(
        composer,
        UpsertProfile {
            family: family.clone(),
        },
        "vpn-profiles",
        l2m,
        t30,
    )?;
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
            o.timeout = CONNECT_LIMIT + SignedDuration::from_mins(1);
            o.leases = workflow("vpn-profile-connect", CODE_EXPIRY + CONNECT_LIMIT);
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
