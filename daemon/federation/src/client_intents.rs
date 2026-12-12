//! Context-aware peer Intent submission and lookup methods on [`crate::client::PeerClient`].

use std::time::Duration;

use crate::client::{Answer, PeerClient, PeerError, Submitted, query_value};

impl PeerClient {
    /// Presents an Intent at `address` under the proxy credential `proxy`, the header's
    /// text, as the daemon `claim`: the Operation the authority answered, whether the key
    /// already named it, and who answered. `parent` is the Operation an Operation Intent is
    /// for, or the composite a remote child runs under.
    pub async fn submit_intent(
        &self,
        address: &str,
        claim: &str,
        parent: Option<&str>,
        proxy: &str,
        intent: &serde_json::Value,
        limit: Duration,
    ) -> Result<Submitted, PeerError> {
        self.submit_intent_in_context(
            address,
            claim,
            parent,
            proxy,
            &sw_kernel::ContextId::default(),
            intent,
            limit,
        )
        .await
    }

    /// Presents an Intent at `address` in `context` under the proxy credential `proxy`.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_intent_in_context(
        &self,
        address: &str,
        claim: &str,
        parent: Option<&str>,
        proxy: &str,
        context: &sw_kernel::ContextId,
        intent: &serde_json::Value,
        limit: Duration,
    ) -> Result<Submitted, PeerError> {
        let path = match parent {
            Some(parent) => format!("/v1/peers/intents?parent={}", query_value(parent)),
            None => "/v1/peers/intents".to_owned(),
        };
        let body = serde_json::to_vec(intent).map_err(|e| PeerError::Decode {
            address: address.to_owned(),
            message: e.to_string(),
        })?;
        let mut headers = vec![(crate::proxy::PROXY_HEADER, proxy)];
        if !context.is_default() {
            headers.push((sw_transport::CONTEXT_HEADER, context.as_str()));
        }
        let answer = self
            .send(
                reqwest::Method::POST,
                address,
                &path,
                Some(claim),
                &headers,
                Some(body),
                limit,
            )
            .await?;
        Ok(Submitted {
            existing: answer.status == 200,
            operation: answer.decode()?,
            identity: answer.identity,
        })
    }

    /// The Operation this daemon carried to `address` under `key`, for `principal` or under
    /// `parent`; none when it carried none there.
    pub async fn get_intent(
        &self,
        address: &str,
        claim: &str,
        key: &str,
        parent: Option<&str>,
        principal: &str,
        limit: Duration,
    ) -> Result<Answer<Option<serde_json::Value>>, PeerError> {
        self.get_intent_in_context(
            address,
            claim,
            key,
            parent,
            principal,
            &sw_kernel::ContextId::default(),
            limit,
        )
        .await
    }

    /// The Operation this daemon carried to `address` under `key` in `context`.
    /// Accepts 404 so the responder's Tailscale identity is verified even on absence.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_intent_in_context(
        &self,
        address: &str,
        claim: &str,
        key: &str,
        parent: Option<&str>,
        principal: &str,
        context: &sw_kernel::ContextId,
        limit: Duration,
    ) -> Result<Answer<Option<serde_json::Value>>, PeerError> {
        let mut path = format!(
            "/v1/peers/intents/{}?principal={}",
            query_value(key),
            query_value(principal)
        );
        if let Some(parent) = parent {
            path.push_str(&format!("&parent={}", query_value(parent)));
        }
        let headers: Vec<(&str, &str)> = if context.is_default() {
            Vec::new()
        } else {
            vec![(sw_transport::CONTEXT_HEADER, context.as_str())]
        };
        let answer = self
            .send_accepted(
                reqwest::Method::GET,
                address,
                &path,
                Some(claim),
                &headers,
                None,
                limit,
                &[200, 202, 204, 404],
            )
            .await?;
        let body = if answer.status == 404 {
            None
        } else {
            Some(answer.decode()?)
        };
        Ok(Answer {
            body,
            identity: answer.identity,
        })
    }
}
