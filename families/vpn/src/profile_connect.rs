//! Interactive `vpn.profile.connect.v1` verb with secret-binding 2FA and dynamic password support.

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::SecretKind;
use sw_kernel_types::{
    Code, EffectCall, InteractionKind, InteractionReply, InteractionRequest, Place, SecretPath,
};
use sw_verb::{Answer, Asks, Described, IdempotentWrite, Interactive, Ran, Verb};

use crate::Family;
use crate::failure::{VpnFailure, reason};
use crate::profile_store::{
    ProfileConnectRequest, ProfileIdArguments, ProfileStateResult, VpnProfileStore,
    validate_profile_id,
};
use crate::profile_verbs::{require_store, view_rows};

/// How long a 2FA code prompt remains valid before expiring.
pub(crate) const CODE_EXPIRY: SignedDuration = SignedDuration::from_mins(5);
/// Maximum time allowed for a profile connect attempt to reach connected.
pub(crate) const CONNECT_LIMIT: SignedDuration = SignedDuration::from_mins(10);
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

impl ConnectProfile {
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
                let password_override = self.resolve_password_binding(store, &id, context).await?;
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
        let deadline = self.family.reach.clock.now() + CONNECT_LIMIT;
        let mut tried_otp_binding = latest.is_some();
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
                        && let Some(binding) = profile.otp_binding.as_deref()
                        && let Some(secrets) = self.family.reach.secrets.as_ref()
                    {
                        tried_otp_binding = true;
                        match secrets
                            .resolve_binding(context, binding, Some(SecretKind::Otp))
                            .await
                        {
                            Ok(secret) => {
                                let code = secret
                                    .bytes
                                    .as_str()
                                    .map(|s| s.trim().to_owned())
                                    .unwrap_or_default();
                                drop(secret);
                                if !code.is_empty() {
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
                                    continue;
                                }
                                fallback_note = format!(
                                    " (auto-OTP binding '{binding}' returned an empty code)"
                                );
                            }
                            Err(err) => {
                                fallback_note =
                                    format!(" (auto-OTP binding '{binding}' unavailable: {err})");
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
                    return Err(VpnFailure::Local(msg));
                }
            }
        }
    }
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
    use super::challenge_allows_auto_otp;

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
}
