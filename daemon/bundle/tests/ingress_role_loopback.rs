//! Protocol 2 stdio loopback tests for `ingress_role` (`RemoteIngressProvider` <-> `serve_ingress`).
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "tests: in-memory duplex stdio loopback"
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::json;
use sw_bundle::frame::{self, Conn};
use sw_bundle::ingress_role::{
    DynIngressProvider, IngressDescribe, IngressExposeRequest, IngressExposure, IngressKind,
    IngressLookupResult, IngressRevokeRequest, IngressRevokeResult, IngressRole, IngressScope,
    IngressVerb, IngressVerifyRequest, IngressVerifyResult,
};
use sw_bundle::limit::Limit;
use sw_bundle::wire::PROTOCOL;
use sw_bundle::{Forbidden, RemoteIngressProvider, RoleSession, serve_ingress};
use sw_compute::{Action, ProviderError, reason};
use sw_kernel_types::ProviderClass;
use tokio::io::BufReader;

#[derive(Debug, Default)]
struct FakeIngressProvider {
    exposures: Arc<Mutex<BTreeMap<String, IngressExposure>>>,
}

impl IngressKind for FakeIngressProvider {
    const NAME: &'static str = "tailscale-serve";
    const VERBS: &'static [IngressVerb] = IngressVerb::ALL;

    fn describe(&self) -> IngressDescribe {
        IngressDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
            scopes: vec![IngressScope::Tailnet],
            owns: vec!["tailscale_serve_port".into()],
        }
    }

    async fn inspect(&self) -> Result<Vec<IngressExposure>, ProviderError> {
        Ok(self.exposures.lock().unwrap().values().cloned().collect())
    }

    async fn expose(
        &self,
        attempt_key: &str,
        request: &IngressExposeRequest,
    ) -> Result<IngressExposure, ProviderError> {
        let https_port = request.https_port.unwrap_or(8443);
        let exposure = IngressExposure {
            share_id: request.share_id.clone(),
            owner_attempt: attempt_key.to_owned(),
            kind: Self::NAME.into(),
            url: format!("https://node.tailnet.ts.net:{https_port}/"),
            https_port: Some(https_port),
            scope: request.scope,
            detail: Some(format!(
                "forwards to {}:{}",
                request.local_target_host, request.local_target_port
            )),
        };
        self.exposures
            .lock()
            .unwrap()
            .insert(request.share_id.clone(), exposure.clone());
        Ok(exposure)
    }

    async fn verify(
        &self,
        request: &IngressVerifyRequest,
    ) -> Result<IngressVerifyResult, ProviderError> {
        let active = self
            .exposures
            .lock()
            .unwrap()
            .get(&request.share_id)
            .is_some_and(|e| e.url == request.url);
        Ok(IngressVerifyResult {
            share_id: request.share_id.clone(),
            url: request.url.clone(),
            holds: active,
            evidence: if active {
                "tailscale serve active".into()
            } else {
                "not exposed".into()
            },
        })
    }

    async fn revoke(
        &self,
        _attempt_key: &str,
        request: &IngressRevokeRequest,
    ) -> Result<IngressRevokeResult, ProviderError> {
        let mut map = self.exposures.lock().unwrap();
        if let Some(existing) = map.get(&request.share_id)
            && existing.owner_attempt != request.owner_attempt
        {
            return Err(ProviderError::refused(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                Action::named("ingress.revoke"),
                format!(
                    "share {} is owned by {}, not {}",
                    request.share_id, existing.owner_attempt, request.owner_attempt
                ),
            ));
        }
        let removed = map.remove(&request.share_id).is_some();
        Ok(IngressRevokeResult {
            share_id: request.share_id.clone(),
            revoked: removed,
            detail: None,
        })
    }

    async fn lookup(
        &self,
        attempt_key: &str,
        share_id: &str,
    ) -> Result<IngressLookupResult, ProviderError> {
        let map = self.exposures.lock().unwrap();
        match map.get(share_id) {
            Some(exp) if exp.owner_attempt == attempt_key => Ok(IngressLookupResult::Exposed {
                exposure: exp.clone(),
            }),
            _ => Ok(IngressLookupResult::Absent),
        }
    }
}

fn full_role() -> IngressRole {
    IngressRole {
        bundle: "sw-ingress-tailscale-serve".into(),
        describe: IngressDescribe {
            kind: "tailscale-serve".into(),
            verbs: IngressVerb::ALL.to_vec(),
            class: ProviderClass::EvidenceOnly,
            scopes: vec![IngressScope::Tailnet],
            owns: vec!["tailscale_serve_port".into()],
        },
    }
}

#[tokio::test]
async fn ingress_role_round_trips_all_verbs_and_enforces_owner_attempt_and_verb_gating() {
    let (to_process, from_daemon) = tokio::io::duplex(64 * 1024);
    let (to_daemon, from_process) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let _ = serve_ingress(FakeIngressProvider::default(), from_daemon, to_daemon).await;
    });

    let (conn, _inbox) = Conn::open(BufReader::new(from_process), to_process);
    let hello = conn
        .call(
            frame::HELLO,
            json!({"protocol": {"min": frame::MIN_VERSION, "max": frame::VERSION}}),
        )
        .await
        .expect("hello succeeds");
    assert_eq!(hello["protocol"].as_i64(), Some(PROTOCOL));
    assert_eq!(hello["ingress_role"]["kind"], "tailscale-serve");
    let probe = conn.call(frame::PROBE, json!({})).await.expect("probe");
    assert_eq!(probe["ready"], true);

    let session = RoleSession::new("sw-ingress-tailscale-serve", Forbidden::default());
    let generation = hello["bundle"].as_str().unwrap_or("gen").to_owned();
    let epoch = session.attach(conn.clone(), Arc::new(Limit::new(4)), generation, None);

    let remote: Arc<dyn DynIngressProvider> =
        Arc::new(RemoteIngressProvider::new(full_role(), session.clone()));
    assert!(remote.inspect().await.unwrap().is_empty());

    let exposure = remote
        .expose(
            "attempt-1",
            &IngressExposeRequest {
                share_id: "shr_01".into(),
                machine: "int-9709".into(),
                machine_generation: Some("res_fc_int-9709:1".into()),
                service: "frontend".into(),
                local_target_host: "127.0.0.1".into(),
                local_target_port: 41234,
                scope: IngressScope::Tailnet,
                ttl_seconds: 3600,
                https_port: Some(8443),
            },
        )
        .await
        .unwrap();
    assert_eq!(exposure.url, "https://node.tailnet.ts.net:8443/");
    assert_eq!(exposure.owner_attempt, "attempt-1");

    let verified = remote
        .verify(&IngressVerifyRequest {
            share_id: "shr_01".into(),
            url: exposure.url.clone(),
        })
        .await
        .unwrap();
    assert!(verified.holds);

    let looked = remote.lookup("attempt-1", "shr_01").await.unwrap();
    assert!(matches!(looked, IngressLookupResult::Exposed { .. }));

    // Wrong owner_attempt is refused.
    let bad_revoke = remote
        .revoke(
            "attempt-2",
            &IngressRevokeRequest {
                share_id: "shr_01".into(),
                owner_attempt: "attempt-2".into(),
                https_port: Some(8443),
            },
        )
        .await;
    assert!(bad_revoke.is_err());

    // Matching owner_attempt revokes cleanly.
    let revoked = remote
        .revoke(
            "attempt-3",
            &IngressRevokeRequest {
                share_id: "shr_01".into(),
                owner_attempt: "attempt-1".into(),
                https_port: Some(8443),
            },
        )
        .await
        .unwrap();
    assert!(revoked.revoked);
    assert!(remote.inspect().await.unwrap().is_empty());

    // Read-only role manifest gates expose before sending any frame.
    let ro = RemoteIngressProvider::new(
        IngressRole {
            bundle: "ro-ingress".into(),
            describe: IngressDescribe {
                kind: "tailscale-serve".into(),
                verbs: vec![IngressVerb::Inspect],
                class: ProviderClass::EvidenceOnly,
                scopes: vec![IngressScope::Tailnet],
                owns: Vec::new(),
            },
        },
        session.clone(),
    );
    let refused = ro
        .expose(
            "attempt-ro",
            &IngressExposeRequest {
                share_id: "shr_02".into(),
                machine: "int-9709".into(),
                machine_generation: None,
                service: "frontend".into(),
                local_target_host: "127.0.0.1".into(),
                local_target_port: 41234,
                scope: IngressScope::Tailnet,
                ttl_seconds: 600,
                https_port: None,
            },
        )
        .await;
    assert!(refused.is_err());

    session.detach(epoch);
    drop(conn);
    server.abort();
}
