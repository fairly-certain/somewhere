//! Production redirect-free `reqwest` implementation of [`sw_compute::RendezvousHttp`].

use std::collections::BTreeMap;
use std::time::Duration;

use sw_compute::{ProviderError, RendezvousHttp, RendezvousHttpRequest, RendezvousHttpResponse};
use sw_kernel::EffectFuture;

const RENDEZVOUS_HTTP_TIMEOUT: Duration = Duration::from_secs(120);

/// Production [`RendezvousHttp`] implementation backed by `reqwest::Client` with HTTP redirects
/// disabled so SigV4 / Bearer credentials can never be forwarded to an untrusted origin.
#[derive(Debug, Clone)]
pub struct ReqwestRendezvousHttp {
    client: reqwest::Client,
}

impl ReqwestRendezvousHttp {
    /// Builds a redirect-free HTTPS client for brokered R2/S3/GCS rendezvous.
    pub fn new() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(RENDEZVOUS_HTTP_TIMEOUT)
            .build()
            .map_err(|e| format!("build rendezvous HTTP client: {e}"))?;
        Ok(Self { client })
    }
}

impl RendezvousHttp for ReqwestRendezvousHttp {
    fn send<'a>(
        &'a self,
        request: RendezvousHttpRequest,
    ) -> EffectFuture<'a, Result<RendezvousHttpResponse, ProviderError>> {
        let client = self.client.clone();
        Box::pin(async move {
            let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|e| {
                ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: format!("invalid rendezvous HTTP method: {e}"),
                }
            })?;
            let mut builder = client.request(method, &request.url);
            for (k, v) in &request.headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            if !request.body.is_empty() {
                builder = builder.body(request.body);
            }
            let resp = builder.send().await.map_err(|e| ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: format!(
                    "rendezvous HTTP request failed (timeout={}, connect={})",
                    e.is_timeout(),
                    e.is_connect()
                ),
            })?;
            let status = resp.status().as_u16();
            let mut headers = BTreeMap::new();
            for (name, value) in resp.headers() {
                if let Ok(s) = value.to_str() {
                    headers.insert(name.as_str().to_ascii_lowercase(), s.to_owned());
                }
            }
            let body = resp
                .bytes()
                .await
                .map_err(|e| ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: format!("read rendezvous HTTP body failed: {e}"),
                })?
                .to_vec();
            Ok(RendezvousHttpResponse {
                status,
                headers,
                body,
            })
        })
    }
}
