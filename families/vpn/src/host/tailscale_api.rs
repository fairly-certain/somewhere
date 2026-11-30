//! Tailscale v2 API split-DNS checks and fixes (`Step::SplitDns`), using the login
//! Keychain's OAuth client (`forge-vpn-native-oauth` / `oauth-client`).

use std::collections::BTreeMap;
use std::time::Duration;

use jiff::SignedDuration;
use serde::Deserialize;
use sw_compute::ProcessRequest;

use crate::gateway::Gateway;
use crate::host::{NativeHostSteps, StepError};
use crate::setup::StepReading;

pub(crate) const DEFAULT_BASE: &str = "https://api.tailscale.com";
const NATIVE_OAUTH_SERVICE: &str = "forge-vpn-native-oauth";
const OAUTH_ACCOUNT: &str = "oauth-client";
const NO_OAUTH_MSG: &str = "no Tailscale OAuth client in the Keychain; run sw vpn native oauth";

fn valid_oauth_client(id: &str, secret: &str) -> bool {
    let id_ok = (6..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric());
    let Some(rest) = secret.strip_prefix("tskey-client-") else {
        return false;
    };
    let secret_ok = (10..=200).contains(&rest.len())
        && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    id_ok && secret_ok
}

struct TailscaleClient {
    base: String,
    http: reqwest::Client,
    token: String,
}

impl TailscaleClient {
    async fn load(host: &NativeHostSteps) -> Result<Self, String> {
        let out = host
            .runner
            .run(ProcessRequest {
                program: "security".into(),
                args: vec![
                    "find-generic-password".into(),
                    "-s".into(),
                    NATIVE_OAUTH_SERVICE.into(),
                    "-a".into(),
                    OAUTH_ACCOUNT.into(),
                    "-w".into(),
                ],
                stdin: None,
                timeout: SignedDuration::from_secs(15),
                output_cap: 16 << 10,
            })
            .await
            .map_err(|_| NO_OAUTH_MSG.to_owned())?;
        if out.status != 0 {
            return Err(NO_OAUTH_MSG.to_owned());
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        let trimmed = raw.trim();
        let Some((id, secret)) = trimmed.split_once(':') else {
            return Err(NO_OAUTH_MSG.to_owned());
        };
        if !valid_oauth_client(id, secret) {
            return Err(NO_OAUTH_MSG.to_owned());
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| format!("cannot build HTTP client: {e}"))?;
        let base = host.tailscale_api_base.trim_end_matches('/').to_owned();
        let form = format!("client_id={id}&client_secret={secret}");
        let resp = http
            .post(format!("{base}/api/v2/oauth/token"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form)
            .send()
            .await
            .map_err(|_| {
                "tailscale OAuth login failed: the Tailscale API is unreachable".to_owned()
            })?;
        let status = resp.status();
        let body = resp
            .bytes()
            .await
            .map_err(|e| format!("tailscale OAuth login failed: {e}"))?;
        if !status.is_success() {
            let msg = parse_api_error(&body);
            return Err(format!(
                "tailscale OAuth login failed: tailscale API POST /api/v2/oauth/token returned {} {msg}",
                status.as_u16()
            ));
        }
        #[derive(Deserialize)]
        struct TokenResponse {
            #[serde(default)]
            access_token: String,
        }
        let parsed: TokenResponse = serde_json::from_slice(&body)
            .map_err(|_| "the Tailscale API returned invalid JSON".to_owned())?;
        if parsed.access_token.is_empty() {
            return Err("tailscale OAuth login returned no token".into());
        }
        Ok(Self {
            base,
            http,
            token: parsed.access_token,
        })
    }

    async fn split_dns(&self) -> Result<BTreeMap<String, Vec<String>>, String> {
        let resp = self
            .http
            .get(format!("{}/api/v2/tailnet/-/dns/split-dns", self.base))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|_| "the Tailscale API is unreachable".to_owned())?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            let msg = parse_api_error(&body);
            return Err(format!(
                "tailscale API GET /api/v2/tailnet/-/dns/split-dns returned {} {msg}",
                status.as_u16()
            ));
        }
        serde_json::from_slice(&body)
            .map_err(|_| "the Tailscale API returned invalid JSON".to_owned())
    }

    async fn set_split_dns(&self, domains: &BTreeMap<String, Vec<String>>) -> Result<(), String> {
        let payload = serde_json::to_vec(domains).map_err(|e| e.to_string())?;
        let resp = self
            .http
            .patch(format!("{}/api/v2/tailnet/-/dns/split-dns", self.base))
            .bearer_auth(&self.token)
            .header("content-type", "application/json")
            .body(payload)
            .send()
            .await
            .map_err(|_| "the Tailscale API is unreachable".to_owned())?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            let msg = parse_api_error(&body);
            return Err(format!(
                "tailscale API PATCH /api/v2/tailnet/-/dns/split-dns returned {} {msg}",
                status.as_u16()
            ));
        }
        Ok(())
    }
}

fn parse_api_error(body: &[u8]) -> String {
    #[derive(Deserialize)]
    struct Problem {
        #[serde(default)]
        message: String,
    }
    serde_json::from_slice::<Problem>(body)
        .map(|p| p.message)
        .unwrap_or_default()
}

pub(crate) async fn check_split_dns(
    host: &NativeHostSteps,
    gateway: Option<&Gateway>,
) -> StepReading {
    let rules = match host.gateway_rules(gateway).await {
        Ok(rules) => rules,
        Err(err) => return StepReading::lacks(err.to_string()),
    };
    let api = match TailscaleClient::load(host).await {
        Ok(api) => api,
        Err(err) => return StepReading::lacks(err),
    };
    let current = match api.split_dns().await {
        Ok(current) => current,
        Err(err) => return StepReading::lacks(err),
    };
    let want = [rules.dns_address.clone()];
    let mut elsewhere = Vec::new();
    for domain in &rules.proxy_domains {
        if current.get(domain).map(Vec::as_slice) != Some(&want) {
            elsewhere.push(domain.as_str());
        }
    }
    if !elsewhere.is_empty() {
        return StepReading::lacks(format!(
            "{} not sent to {}",
            elsewhere.join(", "),
            rules.dns_address
        ));
    }
    StepReading::holds(format!("work names go to {}", rules.dns_address))
}

pub(crate) async fn fix_split_dns(
    host: &NativeHostSteps,
    gateway: Option<&Gateway>,
) -> Result<(), StepError> {
    let rules = host.gateway_rules(gateway).await?;
    let api = TailscaleClient::load(host)
        .await
        .map_err(StepError::Failed)?;
    let mut domains = BTreeMap::new();
    for domain in &rules.proxy_domains {
        domains.insert(domain.clone(), vec![rules.dns_address.clone()]);
    }
    api.set_split_dns(&domains).await.map_err(StepError::Failed)
}
