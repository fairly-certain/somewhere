//! Interactive `vpn.profile.connect.v1` verb with secret-binding 2FA and dynamic password support.

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::SecretKind;
use sw_kernel_types::{
    Code, EffectCall, InteractionKind, InteractionReply, InteractionRequest, Place, Reason,
    SecretPath,
};
use sw_verb::{Answer, Asks, Described, IdempotentWrite, Interactive, Ran, Verb};

use crate::Family;
use crate::failure::{VpnFailure, reason};
use crate::profile_store::{
    self, ProfileConnectRequest, ProfileIdArguments, ProfileStateResult, StoredProfileRow,
    VpnProfileStore, validate_profile_id,
};
use crate::profile_verbs::{require_store, view_rows};

/// How long a 2FA code prompt remains valid before expiring.
pub(crate) const CODE_EXPIRY: SignedDuration = SignedDuration::from_mins(5);
/// Longest a tunnel may take to come up once started. The VPN engine gives up on a silent server
/// sooner and says why; this is the backstop for engines that do not.
pub(crate) const CONNECT_LIMIT: SignedDuration = SignedDuration::from_secs(90);
/// Longest one step may run: the tunnel itself, plus unlocking a password manager and waiting for
/// its next code.
pub(crate) const STEP_LIMIT: SignedDuration = SignedDuration::from_mins(5);
/// One-time codes change every 30 seconds. Two changes always yield one that was not used.
const NEW_CODE_LIMIT: SignedDuration = SignedDuration::from_secs(65);
const NEW_CODE_POLL: SignedDuration = SignedDuration::from_secs(3);
const PROFILE_POLL: SignedDuration = SignedDuration::from_secs(1);
const PROFILE_CODE_CHECK: SignedDuration = SignedDuration::from_secs(5);

/// `vpn.profile.connect.v1` (interactive: resolves `otp_binding` / `password_binding` or
/// raises `code_entry` when the VPN asks for 2FA).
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
            "Connect a named VPN profile using secret bindings or one-shot 2FA.",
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

/// What reading a one-time code from the password manager came to.
enum AutoCode {
    Fresh(String),
    /// Why no code could be read, to tell the person who is then asked for one.
    Unavailable(String),
}

/// Maps the VPN engine's cause onto the family's reason and contract code.
fn failure_reason(problem_code: Option<&str>) -> (Reason, Code) {
    match problem_code.unwrap_or_default() {
        "SW_NET_AUTH_FAILED" | "SW_NET_AUTH_REQUIRED" => {
            (reason::SW_VPN_SIGN_IN_REJECTED, Code::AuthenticationFailed)
        }
        "SW_NET_ENDPOINT_UNRESOLVED" => (reason::SW_VPN_SERVER_NOT_FOUND, Code::GatewayUnreachable),
        "SW_NET_SERVER_UNREACHABLE" => {
            (reason::SW_VPN_SERVER_UNREACHABLE, Code::GatewayUnreachable)
        }
        "SW_NET_TUNNEL_SETUP_FAILED" => (reason::SW_VPN_TUNNEL_SETUP_FAILED, Code::Failed),
        "SW_NET_CERTIFICATE_INVALID" => (reason::SW_VPN_CERTIFICATE_REJECTED, Code::Failed),
        _ => (reason::SW_VPN_NOT_CONNECTED, Code::Failed),
    }
}

fn attempt_failed(profile: &StoredProfileRow, fallback: &str) -> VpnFailure {
    let (reason, code) = failure_reason(profile.problem_code.as_deref());
    let mut message = profile
        .problem
        .clone()
        .unwrap_or_else(|| format!("VPN profile {} {fallback}", profile.id));
    if let Some(next) = profile.next_action.as_deref() {
        message = format!("{message} {next}");
    }
    VpnFailure::CannotConnect {
        reason,
        code,
        message,
    }
}

impl ConnectProfile {
    /// Reads the profile's one-time code, waiting for the next one when the current code was
    /// already sent. Sending it twice looks to the server like a wrong password.
    async fn fresh_code(
        &self,
        store: &Arc<dyn VpnProfileStore>,
        id: &str,
        context: &str,
        binding: &str,
    ) -> AutoCode {
        let Some(secrets) = self.family.reach.secrets.as_ref() else {
            return AutoCode::Unavailable("no password manager is connected".into());
        };
        let give_up = self.family.reach.clock.now() + NEW_CODE_LIMIT;
        store.note_phase(id, Some(profile_store::phase::GETTING_CODE));
        loop {
            let code = match secrets
                .resolve_binding(context, binding, Some(SecretKind::Otp))
                .await
            {
                Ok(secret) => secret
                    .bytes
                    .as_str()
                    .map(|s| s.trim().to_owned())
                    .unwrap_or_default(),
                Err(err) => {
                    return AutoCode::Unavailable(format!("'{binding}' could not be read: {err}"));
                }
            };
            if code.is_empty() {
                return AutoCode::Unavailable(format!("'{binding}' returned an empty code"));
            }
            if !store.code_was_used(id, &code) {
                return AutoCode::Fresh(code);
            }
            if self.family.reach.clock.now() >= give_up {
                return AutoCode::Unavailable(format!("'{binding}' kept returning a used code"));
            }
            store.note_phase(id, Some(profile_store::phase::WAITING_FOR_NEW_CODE));
            self.family.reach.clock.sleep(NEW_CODE_POLL).await;
        }
    }

    async fn resolve_password_binding(
        &self,
        store: &Arc<dyn VpnProfileStore>,
        id: &str,
        context: &str,
    ) -> Result<Option<String>, VpnFailure> {
        let Ok(profile) = store.poll_profile(id).await else {
            return Ok(None);
        };
        let Some(binding) = profile.password_binding.as_deref() else {
            return Ok(None);
        };
        let Some(secrets) = self.family.reach.secrets.as_ref() else {
            return Err(VpnFailure::Control(format!(
                "VPN profile {id} references password_binding '{binding}', but no secret reader is configured"
            )));
        };
        store.note_phase(id, Some(profile_store::phase::GETTING_PASSWORD));
        let resolved = secrets
            .resolve_binding(context, binding, None)
            .await
            .map_err(|err| {
                VpnFailure::Control(format!(
                    "resolve password_binding '{binding}' for VPN profile {id}: {err}"
                ))
            })?;
        let password = resolved
            .bytes
            .as_str()
            .map(|s| s.trim_end_matches(['\r', '\n']).to_owned())
            .map_err(|_| {
                VpnFailure::Control(format!(
                    "password_binding '{binding}' for VPN profile {id} is not valid UTF-8"
                ))
            })?;
        Ok((!password.is_empty()).then_some(password))
    }
}

impl Interactive for ConnectProfile {
    fn undriven(&self) -> Option<VpnFailure> {
        Some(VpnFailure::ConnectOnlyAsked)
    }

    async fn step(
        &self,
        args: ProfileIdArguments,
        call: EffectCall<'_>,
        latest: Option<&InteractionReply>,
    ) -> Result<Answer<ProfileStateResult>, VpnFailure> {
        let store = require_store(&self.family)?;
        let id = validate_profile_id(&args.id).map_err(VpnFailure::RuleArguments)?;
        let context = call.context.as_str();
        match latest {
            None => store.note_wanted(&id),
            // A sign-in waiting for its code is looked at again every few seconds. Starting it
            // again after a person turned it off would undo what they asked for.
            Some(_) if store.was_turned_off(&id) => {
                return Err(VpnFailure::CannotConnect {
                    reason: reason::SW_VPN_NOT_CONNECTED,
                    code: Code::Failed,
                    message: format!("VPN profile {id} was turned off before it connected."),
                });
            }
            Some(_) => {}
        }
        let req = match latest {
            Some(InteractionReply {
                code: Some(secret),
                request,
                ..
            }) => ProfileConnectRequest {
                id: id.clone(),
                attempt_id: request.clone(),
                code: Some(secret.expose().to_owned()),
                password_override: None,
            },
            _ => {
                let password = self.resolve_password_binding(store, &id, context).await;
                store.note_phase(
                    &id,
                    password.is_ok().then_some(profile_store::phase::STARTING),
                );
                let password_override = password?;
                ProfileConnectRequest {
                    id: id.clone(),
                    attempt_id: None,
                    code: None,
                    password_override,
                }
            }
        };
        let (mut profile, mut profiles) = store
            .clone()
            .connect_for(call.attempt.operation, req)
            .await
            .map_err(VpnFailure::Local)?;
        let mut deadline = self.family.reach.clock.now() + CONNECT_LIMIT;
        let mut tried_otp_binding = latest.is_some();
        loop {
            match profile.state.as_str() {
                "connected" => {
                    if matches!(
                        profile.local_routing_state.as_deref(),
                        Some("attaching" | "recovering")
                    ) {
                        if self.family.reach.clock.now() >= deadline {
                            let phase =
                                if profile.local_routing_state.as_deref() == Some("recovering") {
                                    "recovery"
                                } else {
                                    "attachment"
                                };
                            return Err(VpnFailure::CannotConnect {
                                reason: reason::SW_VPN_CONNECT_TIMEOUT,
                                code: Code::Timeout,
                                message: format!(
                                    "VPN profile {} connected to the tunnel, but local split-DNS {phase} did not finish in time",
                                    profile.id
                                ),
                            });
                        }
                        self.family.reach.clock.sleep(PROFILE_POLL).await;
                        profile = store.poll_profile(&id).await.map_err(VpnFailure::Control)?;
                        if !matches!(
                            profile.local_routing_state.as_deref(),
                            Some("attaching" | "recovering")
                        ) {
                            profiles = store.list().await.map_err(VpnFailure::Control)?;
                        }
                        continue;
                    }
                    return finish_connected(profile, profiles);
                }
                "needs_code" => {
                    let live = store.live_profile(&id).await;
                    let challenge_kind = live
                        .as_ref()
                        .map(|l| l.challenge_kind.as_str())
                        .unwrap_or("");
                    let challenge_url = live.as_ref().map(|l| l.challenge_url.trim()).unwrap_or("");
                    let allow_auto_otp = challenge_allows_auto_otp(
                        challenge_kind,
                        challenge_url,
                        profile.challenge_prompt.as_deref(),
                    );
                    let mut fallback_note = String::new();
                    if allow_auto_otp
                        && !tried_otp_binding
                        && let Some(binding) = profile.otp_binding.clone()
                    {
                        tried_otp_binding = true;
                        match self.fresh_code(store, &id, context, &binding).await {
                            AutoCode::Fresh(code) => {
                                store.note_phase(&id, None);
                                (profile, profiles) = store
                                    .clone()
                                    .connect_for(
                                        call.attempt.operation,
                                        ProfileConnectRequest {
                                            id: id.clone(),
                                            attempt_id: profile.attempt_id.clone(),
                                            code: Some(code),
                                            password_override: None,
                                        },
                                    )
                                    .await
                                    .map_err(VpnFailure::Control)?;
                                // Unlocking a password manager takes as long as the person does.
                                deadline = self.family.reach.clock.now() + CONNECT_LIMIT;
                                continue;
                            }
                            AutoCode::Unavailable(why) => {
                                store.note_phase(&id, None);
                                fallback_note = format!(" (automatic code: {why})");
                            }
                        }
                    }
                    let mut purpose = profile.challenge_prompt.clone().unwrap_or_else(|| {
                        format!("Enter the 2FA verification code for VPN '{}'.", profile.id)
                    });
                    if !challenge_url.is_empty() && !purpose.contains(challenge_url) {
                        purpose.push_str(&format!(" ({challenge_url})"));
                    }
                    if !fallback_note.is_empty() {
                        purpose.push_str(&fallback_note);
                    }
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
                    return Err(attempt_failed(&profile, "failed to connect."));
                }
                // The engine marks an attempt as connecting before it answers, so a tunnel that is
                // down has stopped, not yet to start.
                "disconnected" => {
                    return Err(attempt_failed(
                        &profile,
                        "was disconnected before it finished connecting.",
                    ));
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
                    return Err(VpnFailure::Local(msg));
                }
            }
        }
    }
}

/// Projects a `"connected"` profile row into an honest `vpn.profile.connect.v1` outcome.
pub(crate) fn finish_connected(
    profile: StoredProfileRow,
    profiles: Vec<StoredProfileRow>,
) -> Result<Answer<ProfileStateResult>, VpnFailure> {
    match profile.local_routing_state.as_deref() {
        Some("captive_portal") => {
            let problem = profile.local_routing_problem.clone().unwrap_or_else(|| {
                "SW_VPN_CAPTIVE_PORTAL: Captive portal detected on Wi-Fi; sign in to Wi-Fi before reconnecting VPN."
                    .into()
            });
            Err(VpnFailure::CannotConnect {
                reason: reason::SW_VPN_NOT_CONNECTED,
                code: Code::GatewayUnreachable,
                message: problem,
            })
        }
        Some("degraded") => {
            let problem = profile
                .local_routing_problem
                .clone()
                .unwrap_or_else(|| "local split-DNS routing is unhealthy".into());
            Err(VpnFailure::CannotConnect {
                reason: reason::SW_VPN_NOT_CONNECTED,
                code: Code::GatewayUnreachable,
                message: format!(
                    "VPN profile {} connected to the tunnel, but local split-DNS routing is degraded: {problem}",
                    profile.id
                ),
            })
        }
        Some("proxy_only") => {
            let rows = view_rows(&profiles);
            let summary = format!(
                "VPN profile {} is connected (proxy-only mode; local split DNS is inactive).",
                profile.id
            );
            let native = json!({
                "id": profile.id,
                "state": "connected",
                "local_routing_state": "proxy_only",
            });
            Ok(Answer::Done(Ran::new(
                ProfileStateResult {
                    profile,
                    profiles,
                    rows,
                },
                native,
                summary,
            )))
        }
        other => {
            let rows = view_rows(&profiles);
            let summary = format!("VPN profile {} is connected.", profile.id);
            let native = match other {
                Some(st) => json!({
                    "id": profile.id,
                    "state": "connected",
                    "local_routing_state": st,
                }),
                None => json!({"id": profile.id, "state": "connected"}),
            };
            Ok(Answer::Done(Ran::new(
                ProfileStateResult {
                    profile,
                    profiles,
                    rows,
                },
                native,
                summary,
            )))
        }
    }
}

/// Whether the code request in `live` is one a saved one-time code answers.
#[must_use]
pub fn allows_automatic_code(live: &crate::profiles::LiveProfileStatus) -> bool {
    challenge_allows_auto_otp(
        &live.challenge_kind,
        &live.challenge_url,
        Some(&live.challenge_prompt),
    )
}

/// Returns whether automatic `otp_binding` TOTP resolution is permitted for the active challenge.
///
/// Only empty, `"totp"`, `"otp"`, and `"token"` challenge kinds allow auto-OTP; `"passphrase"`,
/// `"saml_url"`, and URL-bearing prompts require explicit interactive user input.
pub(crate) fn challenge_allows_auto_otp(
    challenge_kind: &str,
    challenge_url: &str,
    prompt: Option<&str>,
) -> bool {
    let kind = challenge_kind.trim();
    if !kind.is_empty() {
        return matches!(kind.to_ascii_lowercase().as_str(), "totp" | "otp" | "token");
    }
    if !challenge_url.trim().is_empty() {
        return false;
    }
    if let Some(p) = prompt {
        let lower = p.to_ascii_lowercase();
        if lower.contains("https://") || lower.contains("http://") || lower.contains("passphrase") {
            return false;
        }
    }
    true
}

/// Settlements include cancellation while parked on an MFA prompt, when no effect is running.
#[derive(Debug)]
pub(crate) struct ConnectSettlement(pub(crate) Arc<dyn VpnProfileStore>);

impl sw_compose::ActivitySink for ConnectSettlement {
    fn on_operation_activity(&self, event: &sw_compose::OperationActivity) {
        if event.capability.as_str() == ConnectProfile::NAME
            && let sw_compose::ActivityPhase::Settled(state) = event.phase
        {
            self.0.clone().connect_settled(event.operation, state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{challenge_allows_auto_otp, finish_connected};
    use crate::failure::{VpnFailure, reason};
    use crate::profile_store::{StoredProfileRow, VpnMfaMode, VpnRoutingMode};
    use crate::profiles::VpnDriver;
    use sw_kernel_types::Code;
    use sw_verb::Answer;

    fn sample_connected_row(
        local_routing_state: Option<&str>,
        local_routing_problem: Option<&str>,
    ) -> StoredProfileRow {
        StoredProfileRow {
            id: "work".into(),
            driver: VpnDriver::OpenVpn,
            placement: "userspace".into(),
            default: true,
            state: "connected".into(),
            switched_off: false,
            enabled: true,
            routing_mode: VpnRoutingMode::SplitGateway,
            remote: None,
            protocol: None,
            domains: vec!["corp.example".into()],
            routes: vec!["10.0.0.0/8".into()],
            dns: Vec::new(),
            synthetic_prefix: None,
            socks_addr: None,
            http_addr: None,
            mfa_mode: VpnMfaMode::Auto,
            otp_binding: None,
            password_binding: None,
            has_config_file: true,
            has_credentials: false,
            username: None,
            attempt_id: None,
            challenge_prompt: None,
            problem: None,
            local_routing_state: local_routing_state.map(str::to_owned),
            local_routing_problem: local_routing_problem.map(str::to_owned),
            phase: None,
            phase_since: None,
            problem_code: None,
            next_action: None,
        }
    }

    #[test]
    fn finish_connected_reports_degraded_proxy_only_and_ready_honestly() {
        let degraded = sample_connected_row(Some("degraded"), Some("UDP 53 timed out"));
        let err = finish_connected(degraded.clone(), vec![degraded])
            .expect_err("degraded local routing must not report clean connect success");
        match err {
            VpnFailure::CannotConnect {
                reason: r,
                code,
                message,
            } => {
                assert_eq!(r, reason::SW_VPN_NOT_CONNECTED);
                assert_eq!(code, Code::GatewayUnreachable);
                assert!(
                    message.contains("connected to the tunnel, but local split-DNS routing is degraded: UDP 53 timed out"),
                    "{message}"
                );
            }
            other => panic!("unexpected failure variant: {other:?}"),
        }

        let proxy = sample_connected_row(Some("proxy_only"), None);
        let Answer::Done(ran) =
            finish_connected(proxy.clone(), vec![proxy]).expect("proxy_only succeeds")
        else {
            panic!("expected Done");
        };
        assert!(ran.summary.contains("proxy-only mode"), "{}", ran.summary);
        assert_eq!(ran.native["local_routing_state"], "proxy_only");

        let ready = sample_connected_row(Some("ready"), None);
        let Answer::Done(ran) =
            finish_connected(ready.clone(), vec![ready]).expect("ready succeeds")
        else {
            panic!("expected Done");
        };
        assert_eq!(ran.summary, "VPN profile work is connected.");
        assert_eq!(ran.native["local_routing_state"], "ready");

        let legacy = sample_connected_row(None, None);
        let Answer::Done(ran) =
            finish_connected(legacy.clone(), vec![legacy]).expect("legacy succeeds")
        else {
            panic!("expected Done");
        };
        assert_eq!(ran.summary, "VPN profile work is connected.");
        assert!(ran.native.get("local_routing_state").is_none());

        let cp = sample_connected_row(
            Some("captive_portal"),
            Some("SW_VPN_CAPTIVE_PORTAL: Sign in on Wi-Fi first"),
        );
        match finish_connected(cp.clone(), vec![cp]).expect_err("captive portal must fail") {
            VpnFailure::CannotConnect {
                reason: r,
                code,
                message,
            } => {
                assert_eq!(r, reason::SW_VPN_NOT_CONNECTED);
                assert_eq!(code, Code::GatewayUnreachable);
                assert_eq!(message, "SW_VPN_CAPTIVE_PORTAL: Sign in on Wi-Fi first");
            }
            other => panic!("unexpected failure variant: {other:?}"),
        }

        let cp_default = sample_connected_row(Some("captive_portal"), None);
        match finish_connected(cp_default.clone(), vec![cp_default])
            .expect_err("captive portal without message must fail")
        {
            VpnFailure::CannotConnect { code, message, .. } => {
                assert_eq!(code, Code::GatewayUnreachable);
                assert!(message.starts_with("SW_VPN_CAPTIVE_PORTAL:"), "{message}");
            }
            other => panic!("unexpected failure variant: {other:?}"),
        }
    }

    #[test]
    fn auto_otp_guard_allows_only_otp_kinds_and_refuses_passphrase_or_saml() {
        assert!(challenge_allows_auto_otp("", "", Some("Enter 2FA code")));
        assert!(challenge_allows_auto_otp("totp", "", Some("Enter code")));
        assert!(challenge_allows_auto_otp("otp", "", Some("Enter code")));
        assert!(challenge_allows_auto_otp("token", "", Some("Enter code")));
        assert!(!challenge_allows_auto_otp(
            "passphrase",
            "",
            Some("Enter private key passphrase")
        ));
        assert!(!challenge_allows_auto_otp(
            "saml_url",
            "https://sso.corp.example/login",
            Some("Complete SSO")
        ));
        assert!(!challenge_allows_auto_otp(
            "",
            "https://sso.corp.example/login",
            Some("Complete SSO")
        ));
        assert!(!challenge_allows_auto_otp(
            "",
            "",
            Some("Complete SSO (https://sso.corp.example/login)")
        ));
        assert!(!challenge_allows_auto_otp(
            "",
            "",
            Some("Enter Private Key Passphrase:")
        ));
    }

    #[tokio::test]
    async fn connect_step_waits_while_attaching_then_completes_or_fails() {
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};

        use jiff::SignedDuration;
        use sw_compute::{Clock, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner};
        use sw_kernel_types::{
            Attempt, AttemptNo, CapabilityName, ContextId, DaemonId, DaemonIdentity, EffectCall,
            EffectFuture, Fence, IntentKey, InteractionReply, OperationId, RestartCount,
        };
        use sw_verb::Interactive;

        use super::ConnectProfile;
        use crate::profile_store::{
            ProfileConnectRequest, ProfileIdArguments, ProfileUpsertRequest, VpnProfileStore,
        };
        use crate::{Family, ModeOptions, Reach};

        #[derive(Debug)]
        struct InstantClock(Mutex<jiff::Timestamp>);
        impl Clock for InstantClock {
            fn now(&self) -> jiff::Timestamp {
                *self.0.lock().expect("clock")
            }
            fn sleep(&self, d: SignedDuration) -> EffectFuture<'_, ()> {
                *self.0.lock().expect("clock") += d;
                Box::pin(async {})
            }
        }

        #[derive(Debug)]
        struct NoopRunner;
        impl ProcessRunner for NoopRunner {
            fn run(
                &self,
                _req: ProcessRequest,
            ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
                Box::pin(async {
                    Ok(ProcessOutput {
                        status: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        truncated: 0,
                    })
                })
            }
        }

        #[derive(Debug)]
        struct SeqStore {
            initial: StoredProfileRow,
            connected: Mutex<bool>,
            polls: Mutex<VecDeque<StoredProfileRow>>,
            poll_count: Mutex<usize>,
            turned_off: bool,
        }
        impl VpnProfileStore for SeqStore {
            fn was_turned_off(&self, _id: &str) -> bool {
                self.turned_off
            }
            fn list(&self) -> EffectFuture<'_, Result<Vec<StoredProfileRow>, String>> {
                let row = self
                    .polls
                    .lock()
                    .expect("lock")
                    .front()
                    .cloned()
                    .unwrap_or_else(|| self.initial.clone());
                Box::pin(async move { Ok(vec![row]) })
            }
            fn upsert(
                &self,
                _req: ProfileUpsertRequest,
            ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>>
            {
                unimplemented!()
            }
            fn delete(
                &self,
                _id: &str,
            ) -> EffectFuture<'_, Result<(bool, Vec<StoredProfileRow>), String>> {
                unimplemented!()
            }
            fn connect(
                &self,
                _req: ProfileConnectRequest,
            ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>>
            {
                *self.connected.lock().expect("lock") = true;
                let row = self.initial.clone();
                Box::pin(async move { Ok((row.clone(), vec![row])) })
            }
            fn poll_profile(
                &self,
                _id: &str,
            ) -> EffectFuture<'_, Result<StoredProfileRow, String>> {
                if !*self.connected.lock().expect("lock") {
                    let row = self.initial.clone();
                    return Box::pin(async move { Ok(row) });
                }
                *self.poll_count.lock().expect("lock") += 1;
                let row = self
                    .polls
                    .lock()
                    .expect("lock")
                    .pop_front()
                    .unwrap_or_else(|| self.initial.clone());
                Box::pin(async move { Ok(row) })
            }
            fn disconnect(
                &self,
                _id: &str,
            ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>>
            {
                unimplemented!()
            }
            fn switch_default(
                &self,
                _id: &str,
            ) -> EffectFuture<'_, Result<(String, Vec<StoredProfileRow>), String>> {
                unimplemented!()
            }
        }

        async fn run_step(
            initial: StoredProfileRow,
            polls: Vec<StoredProfileRow>,
        ) -> (
            Result<Answer<crate::profile_store::ProfileStateResult>, VpnFailure>,
            usize,
        ) {
            let (result, polls, _) = run_step_after(initial, polls, None, false).await;
            (result, polls)
        }

        async fn run_step_after(
            initial: StoredProfileRow,
            polls: Vec<StoredProfileRow>,
            latest: Option<&InteractionReply>,
            turned_off: bool,
        ) -> (
            Result<Answer<crate::profile_store::ProfileStateResult>, VpnFailure>,
            usize,
            bool,
        ) {
            let store = Arc::new(SeqStore {
                initial,
                connected: Mutex::new(false),
                polls: Mutex::new(polls.into()),
                poll_count: Mutex::new(0),
                turned_off,
            });
            let family = Arc::new(Family {
                reach: Reach {
                    runner: Arc::new(NoopRunner),
                    clock: Arc::new(InstantClock(Mutex::new(jiff::Timestamp::UNIX_EPOCH))),
                    contract_version: 1,
                    multi_gateway: None,
                    profile_store: Some(store.clone()),
                    secrets: None,
                    gateway_controller: None,
                    pack_source: None,
                },
                options: ModeOptions::default(),
                condition_emitter: None,
            });
            let attempt = Attempt {
                operation: OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
                restart: RestartCount::new(0),
                fence: serde_json::from_value::<Fence>(serde_json::json!(1)).expect("fence"),
            };
            let daemon =
                DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1));
            let capability = CapabilityName::new("vpn.profile.connect.v1").expect("cap");
            let arguments = serde_json::json!({"id": "work"});
            let key = IntentKey::new("vpn-connect-attaching-test").expect("key");
            let context = ContextId::new("ctx-test").expect("ctx");
            let call = EffectCall {
                attempt: &attempt,
                daemon: &daemon,
                capability: &capability,
                arguments: &arguments,
                provider: "vpn",
                fences: &[],
                children: &[],
                key: &key,
                accepted: jiff::Timestamp::UNIX_EPOCH,
                leases: &[],
                steps: &[],
                missing: &[],
                delegation: None,
                context: &context,
            };
            let verb = ConnectProfile { family };
            let res = verb
                .step(ProfileIdArguments { id: "work".into() }, call, latest)
                .await;
            let count = *store.poll_count.lock().expect("lock");
            let started = *store.connected.lock().expect("lock");
            (res, count, started)
        }

        // Transitions attaching -> attaching -> ready.
        let (ok_res, ok_polls) = run_step(
            sample_connected_row(Some("attaching"), None),
            vec![
                sample_connected_row(Some("attaching"), None),
                sample_connected_row(Some("ready"), None),
            ],
        )
        .await;
        assert_eq!(ok_polls, 2);
        let Answer::Done(ran) = ok_res.expect("completes once ready") else {
            panic!("expected Done");
        };
        assert_eq!(ran.native["local_routing_state"], "ready");

        // Transitions attaching -> degraded.
        let (err_res, err_polls) = run_step(
            sample_connected_row(Some("attaching"), None),
            vec![sample_connected_row(
                Some("degraded"),
                Some("dns bind failed"),
            )],
        )
        .await;
        assert_eq!(err_polls, 1);
        let err = err_res.expect_err("fails once degraded");
        match err {
            VpnFailure::CannotConnect { code, message, .. } => {
                assert_eq!(code, Code::GatewayUnreachable);
                assert!(message.contains("dns bind failed"), "{message}");
            }
            other => panic!("unexpected failure: {other:?}"),
        }

        // Never leaves attaching -> times out honestly.
        let (timeout_res, _) =
            run_step(sample_connected_row(Some("attaching"), None), Vec::new()).await;
        match timeout_res.expect_err("times out while stuck attaching") {
            VpnFailure::CannotConnect {
                reason: r,
                code,
                message,
            } => {
                assert_eq!(r, reason::SW_VPN_CONNECT_TIMEOUT);
                assert_eq!(code, Code::Timeout);
                assert!(
                    message.contains("local split-DNS attachment did not finish in time"),
                    "{message}"
                );
            }
            other => panic!("unexpected failure: {other:?}"),
        }

        // Transitions recovering -> ready.
        let (rec_ok, rec_polls) = run_step(
            sample_connected_row(Some("recovering"), Some("network changed")),
            vec![sample_connected_row(Some("ready"), None)],
        )
        .await;
        assert_eq!(rec_polls, 1);
        let Answer::Done(ran) = rec_ok.expect("recovering completes once ready") else {
            panic!("expected Done");
        };
        assert_eq!(ran.native["local_routing_state"], "ready");

        // Transitions recovering -> captive_portal (fails immediately without extra polls).
        let (cp_err, cp_polls) = run_step(
            sample_connected_row(Some("recovering"), Some("network changed")),
            vec![sample_connected_row(
                Some("captive_portal"),
                Some("SW_VPN_CAPTIVE_PORTAL: hotel Wi-Fi portal"),
            )],
        )
        .await;
        assert_eq!(cp_polls, 1);
        match cp_err.expect_err("captive_portal must fail immediately") {
            VpnFailure::CannotConnect { code, message, .. } => {
                assert_eq!(code, Code::GatewayUnreachable);
                assert!(message.contains("SW_VPN_CAPTIVE_PORTAL:"), "{message}");
            }
            other => panic!("unexpected failure: {other:?}"),
        }

        // Never leaves recovering -> times out honestly.
        let (rec_timeout, _) =
            run_step(sample_connected_row(Some("recovering"), None), Vec::new()).await;
        match rec_timeout.expect_err("times out while stuck recovering") {
            VpnFailure::CannotConnect {
                reason: r,
                code,
                message,
            } => {
                assert_eq!(r, reason::SW_VPN_CONNECT_TIMEOUT);
                assert_eq!(code, Code::Timeout);
                assert!(
                    message.contains("local split-DNS recovery did not finish in time"),
                    "{message}"
                );
            }
            other => panic!("unexpected failure: {other:?}"),
        }

        // Turned off while it waited for a code: looking at it again must not start it again.
        let unanswered = InteractionReply {
            attempt: AttemptNo::FIRST,
            request: None,
            answered: false,
            code: None,
        };
        for (turned_off, starts) in [(false, true), (true, false)] {
            let (result, _, started) = run_step_after(
                sample_connected_row(Some("ready"), None),
                Vec::new(),
                Some(&unanswered),
                turned_off,
            )
            .await;
            assert_eq!(started, starts, "turned off: {turned_off}");
            assert_eq!(result.is_ok(), starts, "turned off: {turned_off}");
        }
    }
}
