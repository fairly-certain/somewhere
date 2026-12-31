//! Pluggable external ingress exposure backend for [`super::share::ShareManager`].
//!
//! Dispatches first to an enrolled Bundle Protocol 2 `ingress_role` provider via
//! `sw_extensions::Roles`, falling back to built-in host `tailscale serve` for
//! `"tailscale-serve"`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use jiff::SignedDuration;
use sw_bundle::ingress_role::{
    IngressExposeRequest, IngressExposure, IngressRevokeRequest, IngressRevokeResult, IngressScope,
};
use sw_compute::{ProcessRequest, ProcessRunner};
use sw_extensions::Roles;
use sw_ingress_types::IngressError;
use sw_kernel_types::EffectFuture;

const MIN_TAILSCALE_HTTPS_PORT: u16 = 8443;
const MAX_TAILSCALE_HTTPS_PORT: u16 = 8499;

/// External exposure backend invoked by [`super::share::ShareManager`].
pub trait ShareBackend: Send + Sync {
    fn expose<'a>(
        &'a self,
        provider: &'a str,
        attempt_key: &'a str,
        request: &'a IngressExposeRequest,
    ) -> EffectFuture<'a, Result<IngressExposure, IngressError>>;

    fn revoke<'a>(
        &'a self,
        provider: &'a str,
        attempt_key: &'a str,
        request: &'a IngressRevokeRequest,
    ) -> EffectFuture<'a, Result<(), IngressError>>;
}

/// Production [`ShareBackend`]: dispatches to an enrolled Bundle Protocol 2 `ingress_role`
/// provider when present, and falls back to built-in host `tailscale serve` for
/// `"tailscale-serve"`.
pub struct HostShareBackend {
    roles: Roles,
    runner: Arc<dyn ProcessRunner>,
}

impl std::fmt::Debug for HostShareBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostShareBackend").finish_non_exhaustive()
    }
}

impl HostShareBackend {
    pub fn new(roles: Roles, runner: Arc<dyn ProcessRunner>) -> Self {
        Self { roles, runner }
    }

    async fn run_tailscale(&self, args: &[&str]) -> Result<String, IngressError> {
        let req = ProcessRequest {
            program: PathBuf::from("tailscale"),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            stdin: None,
            timeout: SignedDuration::from_secs(15),
            output_cap: 1 << 16,
        };
        let out =
            self.runner.run(req).await.map_err(|e| {
                IngressError::ProviderUnavailable(format!("tailscale CLI failed: {e}"))
            })?;
        if out.status != 0 {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            let detail = if msg.is_empty() {
                String::from_utf8_lossy(&out.stdout).trim().to_owned()
            } else {
                msg
            };
            return Err(IngressError::ProviderUnavailable(format!(
                "tailscale {} exited with {}: {detail}",
                args.join(" "),
                out.status
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

fn parse_tailnet_dns(status_json: &str) -> Result<String, IngressError> {
    let val: serde_json::Value = serde_json::from_str(status_json)
        .map_err(|e| IngressError::ProviderUnavailable(format!("parse tailscale status: {e}")))?;
    if let Some(state) = val.get("BackendState").and_then(serde_json::Value::as_str)
        && state != "Running"
    {
        return Err(IngressError::ProviderUnavailable(format!(
            "tailscale backend is {state}, not Running"
        )));
    }
    let dns = val
        .pointer("/Self/DNSName")
        .and_then(serde_json::Value::as_str)
        .map(|s| s.trim().trim_end_matches('.'))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            IngressError::ProviderUnavailable(
                "tailscale status --json returned no Self.DNSName".into(),
            )
        })?;
    Ok(dns.to_owned())
}

fn parse_used_tailscale_ports(serve_json: &str) -> BTreeSet<u16> {
    let mut used = BTreeSet::new();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(serve_json) else {
        return used;
    };
    if let Some(tcp) = val.get("TCP").and_then(serde_json::Value::as_object) {
        for key in tcp.keys() {
            if let Ok(port) = key.parse::<u16>() {
                used.insert(port);
            }
        }
    }
    if let Some(web) = val.get("Web").and_then(serde_json::Value::as_object) {
        for key in web.keys() {
            if let Some((_, p)) = key.rsplit_once(':')
                && let Ok(port) = p.parse::<u16>()
            {
                used.insert(port);
            }
        }
    }
    used
}

fn check_revoke_result(provider: &str, result: IngressRevokeResult) -> Result<(), IngressError> {
    if !result.revoked {
        let detail = result
            .detail
            .filter(|d| !d.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "provider {provider:?} did not confirm revoke for share {}",
                    result.share_id
                )
            });
        return Err(IngressError::ProviderUnavailable(detail));
    }
    Ok(())
}

impl ShareBackend for HostShareBackend {
    fn expose<'a>(
        &'a self,
        provider: &'a str,
        attempt_key: &'a str,
        request: &'a IngressExposeRequest,
    ) -> EffectFuture<'a, Result<IngressExposure, IngressError>> {
        Box::pin(async move {
            if let Some(bundle_provider) = self.roles.ingress_provider(provider) {
                return bundle_provider
                    .expose(attempt_key, request)
                    .await
                    .map_err(|e| IngressError::ProviderUnavailable(e.to_string()));
            }
            if provider != "tailscale-serve" {
                return Err(IngressError::ProviderUnavailable(format!(
                    "no ingress_role bundle installed for provider {provider:?}"
                )));
            }
            if request.scope != IngressScope::Tailnet {
                return Err(IngressError::ProviderUnavailable(
                    "built-in tailscale-serve supports only scope \"tailnet\"".into(),
                ));
            }
            let status_json = self.run_tailscale(&["status", "--json"]).await?;
            let dns = parse_tailnet_dns(&status_json)?;
            let used = self
                .run_tailscale(&["serve", "status", "--json"])
                .await
                .map(|raw| parse_used_tailscale_ports(&raw))
                .unwrap_or_default();
            let https_port = match request.https_port {
                Some(p) if !used.contains(&p) => p,
                Some(p) => {
                    return Err(IngressError::ProviderUnavailable(format!(
                        "tailscale serve HTTPS port {p} is already in use"
                    )));
                }
                None => (MIN_TAILSCALE_HTTPS_PORT..=MAX_TAILSCALE_HTTPS_PORT)
                    .find(|p| !used.contains(p))
                    .ok_or_else(|| {
                        IngressError::ProviderUnavailable(format!(
                            "no free tailscale serve HTTPS port in {MIN_TAILSCALE_HTTPS_PORT}..={MAX_TAILSCALE_HTTPS_PORT}"
                        ))
                    })?,
            };
            let target = format!(
                "http://{}:{}",
                request.local_target_host, request.local_target_port
            );
            let https_flag = format!("--https={https_port}");
            self.run_tailscale(&["serve", "--bg", &https_flag, &target])
                .await?;
            Ok(IngressExposure {
                share_id: request.share_id.clone(),
                owner_attempt: attempt_key.to_owned(),
                kind: "tailscale-serve".into(),
                url: format!("https://{dns}:{https_port}/"),
                https_port: Some(https_port),
                scope: IngressScope::Tailnet,
                detail: Some(format!("tailscale serve {https_flag} -> {target}")),
            })
        })
    }

    fn revoke<'a>(
        &'a self,
        provider: &'a str,
        attempt_key: &'a str,
        request: &'a IngressRevokeRequest,
    ) -> EffectFuture<'a, Result<(), IngressError>> {
        Box::pin(async move {
            if let Some(bundle_provider) = self.roles.ingress_provider(provider) {
                let result = bundle_provider
                    .revoke(attempt_key, request)
                    .await
                    .map_err(|e| IngressError::ProviderUnavailable(e.to_string()))?;
                return check_revoke_result(provider, result);
            }
            if provider == "tailscale-serve" {
                let Some(port) = request.https_port else {
                    return Err(IngressError::ProviderUnavailable(format!(
                        "cannot revoke tailscale-serve share {}: missing recorded https_port",
                        request.share_id
                    )));
                };
                let https_flag = format!("--https={port}");
                self.run_tailscale(&["serve", &https_flag, "off"]).await?;
                return Ok(());
            }
            Err(IngressError::ProviderUnavailable(format!(
                "no ingress_role bundle installed for provider {provider:?} to revoke share {}",
                request.share_id
            )))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_compute::{ProcessError, ProcessOutput};

    #[derive(Debug)]
    struct FailingTailscaleRunner;

    impl ProcessRunner for FailingTailscaleRunner {
        fn run(
            &self,
            _request: ProcessRequest,
        ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
            Box::pin(async {
                Ok(ProcessOutput {
                    status: 1,
                    stdout: Vec::new(),
                    stderr: b"tailscale daemon unreachable".to_vec(),
                    truncated: 0,
                })
            })
        }
    }

    #[tokio::test]
    async fn tailscale_revoke_propagates_cli_error() {
        let backend = HostShareBackend::new(Roles::default(), Arc::new(FailingTailscaleRunner));
        let req = IngressRevokeRequest {
            share_id: "shr_1".into(),
            owner_attempt: "op_1:0".into(),
            https_port: Some(8443),
        };
        let err = backend
            .revoke("tailscale-serve", "op_1:0", &req)
            .await
            .expect_err("tailscale revoke failure must propagate");
        assert!(
            matches!(err, IngressError::ProviderUnavailable(ref msg) if msg.contains("tailscale daemon unreachable")),
            "unexpected error: {err:?}"
        );
    }

    #[tokio::test]
    async fn revoke_fails_when_provider_missing_https_port_absent_or_unconfirmed() {
        let backend = HostShareBackend::new(Roles::default(), Arc::new(FailingTailscaleRunner));

        let missing_port = IngressRevokeRequest {
            share_id: "shr_no_port".into(),
            owner_attempt: "op_1:0".into(),
            https_port: None,
        };
        let err = backend
            .revoke("tailscale-serve", "op_1:0", &missing_port)
            .await
            .expect_err("missing https_port must fail");
        assert!(err.to_string().contains("https_port"), "{err}");

        let missing_bundle = IngressRevokeRequest {
            share_id: "shr_missing".into(),
            owner_attempt: "op_2:0".into(),
            https_port: None,
        };
        let err = backend
            .revoke("cloudflare-tunnel", "op_2:0", &missing_bundle)
            .await
            .expect_err("missing external provider must fail");
        assert!(err.to_string().contains("cloudflare-tunnel"), "{err}");

        let err = check_revoke_result(
            "cloudflare-tunnel",
            IngressRevokeResult {
                share_id: "shr_unconfirmed".into(),
                revoked: false,
                detail: Some("tunnel route still active".into()),
            },
        )
        .expect_err("revoked: false must fail");
        assert!(
            err.to_string().contains("tunnel route still active"),
            "{err}"
        );

        assert!(
            check_revoke_result(
                "cloudflare-tunnel",
                IngressRevokeResult {
                    share_id: "shr_ok".into(),
                    revoked: true,
                    detail: None,
                },
            )
            .is_ok()
        );
    }
}
