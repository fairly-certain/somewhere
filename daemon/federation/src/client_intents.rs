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
        self.read_carried_intent(address, claim, key, parent, principal, context, None, limit)
            .await
    }

    /// The carrier may request a bounded read. Ordinary lookups keep the old query shape.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn read_carried_intent(
        &self,
        address: &str,
        claim: &str,
        key: &str,
        parent: Option<&str>,
        principal: &str,
        context: &sw_kernel::ContextId,
        hydrate_max_bytes: Option<usize>,
        limit: Duration,
    ) -> Result<Answer<Option<serde_json::Value>>, PeerError> {
        let headers: &[(&str, &str)] = if context.is_default() {
            &[]
        } else {
            &[(sw_transport::CONTEXT_HEADER, context.as_str())]
        };
        let request = |budget| async move {
            let path = carried_path(key, principal, parent, budget);
            self.send_accepted(
                reqwest::Method::GET,
                address,
                &path,
                Some(claim),
                headers,
                None,
                limit,
                &[200, 202, 204, 404],
            )
            .await
        };
        let answer = tokio::time::timeout(limit, read_with_budget(hydrate_max_bytes, request))
            .await
            .map_err(|_| PeerError::Timeout {
                address: address.to_owned(),
                limit,
            })??;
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

/// A peer from before the optional query rejects unknown fields. Preserve the
/// original lookup during a rolling upgrade. Never retry a refused principal,
/// permission, oversized budget or write. The caller bounds both GETs together.
async fn read_with_budget<T, F: std::future::Future<Output = Result<T, PeerError>>>(
    budget: Option<usize>,
    get: impl Fn(Option<usize>) -> F,
) -> Result<T, PeerError> {
    match get(budget).await {
        Err(PeerError::Refused {
            status: 400,
            reason,
            message,
            ..
        }) if budget.is_some_and(|n| n <= sw_kernel::MAX_HYDRATE_BYTES)
            && reason == "SW_REQUEST_QUERY"
            && message.contains("unknown field `hydrate_max_bytes`") =>
        {
            get(None).await
        }
        result => result,
    }
}

fn carried_path(
    key: &str,
    principal: &str,
    parent: Option<&str>,
    hydrate_max_bytes: Option<usize>,
) -> String {
    let mut path = format!(
        "/v1/peers/intents/{}?principal={}",
        query_value(key),
        query_value(principal)
    );
    if let Some(parent) = parent {
        path.push_str(&format!("&parent={}", query_value(parent)));
    }
    if let Some(bytes) = hydrate_max_bytes {
        path.push_str(&format!("&hydrate_max_bytes={bytes}"));
    }
    path
}

#[cfg(test)]
mod tests {
    use super::{PeerError, carried_path, read_with_budget};

    #[test]
    fn only_budgeted_reads_extend_the_carried_intent_query() {
        let path = |budget| carried_path("a/b", "one@mac", Some("op_x"), budget);
        let original = "/v1/peers/intents/a%2Fb?principal=one%40mac&parent=op_x";
        assert_eq!(path(None), original);
        assert_eq!(path(Some(0)), format!("{original}&hydrate_max_bytes=0"));
        assert_eq!(
            path(Some(4096)),
            format!("{original}&hydrate_max_bytes=4096")
        );
    }
    #[tokio::test]
    async fn a_strict_old_owner_keeps_the_same_key_parent_and_principal() {
        use axum::extract::FromRequestParts;
        use std::cell::RefCell;
        use sw_transport::extract::Query;

        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct OldQuery {
            principal: String,
            parent: String,
        }

        let visits = RefCell::new(Vec::new());
        let visits_ref = &visits;
        let get = |budget| async move {
            let path = carried_path("a/b", "one@mac", Some("op_x"), budget);
            visits_ref.borrow_mut().push(path.clone());
            let (mut parts, ()) = axum::http::Request::get(path)
                .body(())
                .unwrap()
                .into_parts();
            match Query::<OldQuery>::from_request_parts(&mut parts, &()).await {
                Ok(Query(query)) => Ok((query.principal, query.parent)),
                Err(response) => {
                    let status = response.status().as_u16();
                    let bytes = axum::body::to_bytes(response.into_body(), 8192)
                        .await
                        .unwrap();
                    let error = serde_json::from_slice::<sw_contract::ErrorResponse>(&bytes)
                        .unwrap()
                        .error;
                    Err(PeerError::Refused {
                        address: "owner".into(),
                        status,
                        code: error.code.to_string(),
                        reason: error.reason.unwrap(),
                        message: error.message,
                    })
                }
            }
        };
        assert_eq!(
            read_with_budget(Some(65536), get).await.unwrap(),
            ("one@mac".into(), "op_x".into())
        );
        let raw = "/v1/peers/intents/a%2Fb?principal=one%40mac&parent=op_x";
        assert_eq!(
            *visits.borrow(),
            [format!("{raw}&hydrate_max_bytes=65536"), raw.to_owned()]
        );
        for (status, reason, message) in [
            (400, "SW_REQUEST_QUERY", "invalid principal"),
            (403, "SW_REQUEST_QUERY", "unknown field `hydrate_max_bytes`"),
            (
                400,
                "SW_REQUEST_CONTEXT",
                "unknown field `hydrate_max_bytes`",
            ),
        ] {
            let refused = |budget| async move {
                assert_eq!(budget, Some(12), "must not downgrade any other refusal");
                Err::<(), _>(PeerError::Refused {
                    address: "owner".into(),
                    status,
                    code: "failed".into(),
                    reason: reason.into(),
                    message: message.into(),
                })
            };
            assert!(read_with_budget(Some(12), refused).await.is_err());
        }
    }
}
