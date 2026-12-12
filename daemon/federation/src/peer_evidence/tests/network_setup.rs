//! Two independent daemon stores on loopback. The fixture injects Tailscale
//! evidence at the carrier boundary, and folds the real bind/revoke decisions
//! into each peers cache. No live tailnet, credentials or public endpoint.

use super::{World, tailscale};
use crate::client::CLAIM_HEADER;
use crate::peers::{self, Bound, Claim, EnrollArguments, Role};
use crate::{PeerPreviewAnswer, PeerPreviewBackend};
use jiff::Timestamp;
use reqwest::{Client, RequestBuilder, StatusCode};
use serde_json::Value;
use std::sync::Arc;
use sw_kernel::{DaemonIdentity, EffectError, EffectFuture};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug)]
struct Preview(u16);

impl PeerPreviewBackend for Preview {
    fn resolve_preview(
        &self,
        machine: String,
        port: u16,
        _: Option<String>,
        _: DaemonIdentity,
        _: Timestamp,
    ) -> EffectFuture<'_, Result<PeerPreviewAnswer, EffectError>> {
        Box::pin(async move {
            Ok(PeerPreviewAnswer {
                machine,
                provider: "fixture".into(),
                provider_instance: "fixture".into(),
                external_id: None,
                port,
                url: format!("http://fixture.localhost:{port}"),
                launch_url: None,
                token_protected: false,
                requires_forward: true,
                access: "private".into(),
                has_tcp_target: true,
            })
        })
    }

    fn resolve_tcp_target(
        &self,
        machine: String,
        port: u16,
        _: Option<String>,
        _: Option<String>,
        _: DaemonIdentity,
        _: Timestamp,
    ) -> EffectFuture<'_, Result<(String, u16), EffectError>> {
        assert_eq!((machine.as_str(), port), ("sample", 8080));
        Box::pin(async move { Ok(("127.0.0.1".into(), self.0)) })
    }
}

async fn answer(request: RequestBuilder) -> (StatusCode, Value) {
    let response = request.send().await.expect("peer route");
    let status = response.status();
    let bytes = response.bytes().await.expect("response body");
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("peer JSON")
    };
    (status, body)
}

fn enrol(here: &World, claim: &Claim, node: &str, role: Role) {
    let identity = tailscale(node).identity();
    let (args, freshness) = EnrollArguments::parse(&serde_json::json!({
        "peer": identity.host, "roles": [role], "identity": "new"
    }))
    .expect("enrolment arguments");
    let Bound::Enrolled(row) = peers::bind(
        &[],
        claim,
        &identity,
        &args,
        freshness,
        false,
        here.fed.now(),
    )
    .expect("bind") else {
        panic!("fresh identity rejected");
    };
    here.fed.store_peers(here.daemon.feed().newest(), vec![row]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_preview_needs_reverse_enrolment_even_after_hello_and_stops_on_revoke() {
    let viewer = World::empty(80).await;
    let host = World::empty(81).await;
    let viewer_id = viewer.daemon.info().id.to_string();
    let host_id = host.daemon.info().id.to_string();
    assert_ne!(viewer_id, host_id);
    let at_host = super::serve(&host, Some(tailscale("nViewer"))).await;
    let at_viewer = super::serve(&viewer, Some(tailscale("nHost"))).await;
    let client = Client::builder().no_proxy().build().expect("client");
    let to_host = |route: &str| {
        client
            .get(format!("{at_host}/v1/peers/{route}"))
            .header(CLAIM_HEADER, &viewer_id)
    };
    let to_viewer = |route: &str| {
        client
            .get(format!("{at_viewer}/v1/peers/{route}"))
            .header(CLAIM_HEADER, &host_id)
    };
    let preview = || {
        client
            .post(format!("{at_host}/v1/peers/preview"))
            .header(CLAIM_HEADER, &viewer_id)
            .header("content-type", "application/json")
            .body(r#"{"machine":"sample","port":8080}"#)
    };
    let tunnel = || {
        to_host("tunnel?machine=sample&port=8080")
            .header("connection", "upgrade")
            .header("upgrade", crate::tunnel::TUNNEL_PROTOCOL)
    };

    let (status, body) = answer(to_host("hello")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let host_claim: Claim = serde_json::from_value(body).expect("host claim");
    assert_eq!(host_claim.daemon, host_id);
    enrol(&viewer, &host_claim, "nHost", Role::Authority);

    // A successful hello (including a repeat) is no proof of reciprocal approval.
    assert_eq!(answer(to_host("hello")).await.0, StatusCode::OK);
    for request in [preview(), tunnel()] {
        let (status, body) = answer(request).await;
        assert!(status.is_client_error(), "{status} {body}");
        assert_eq!(body["error"]["reason"], "SW_PEER_UNKNOWN");
    }
    let (status, body) = answer(to_viewer("hello")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let viewer_claim: Claim = serde_json::from_value(body).expect("viewer claim");
    assert_eq!(viewer_claim.daemon, viewer_id);
    enrol(&host, &viewer_claim, "nViewer", Role::Catalogue);

    // Only the catalogue can replicate, only the authority can announce changes.
    let changed = |base: &str, id: &str| {
        client
            .post(format!("{base}/v1/peers/changed"))
            .header(CLAIM_HEADER, id)
    };
    assert_eq!(
        answer(changed(&at_viewer, &host_id)).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        answer(changed(&at_host, &viewer_id)).await.1["error"]["reason"],
        "SW_PEER_ROLE"
    );
    assert_eq!(
        answer(to_viewer("replicate")).await.1["error"]["reason"],
        "SW_PEER_ROLE"
    );
    let (status, body) = answer(to_host("replicate")).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let guest = TcpListener::bind("127.0.0.1:0").await.expect("guest");
    host.fed.set_preview_backend(Arc::new(Preview(
        guest.local_addr().expect("address").port(),
    )));
    let (status, body) = answer(preview()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["preview"]["url"], "http://fixture.localhost:8080");
    let response = tunnel().send().await.expect("tunnel");
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    let mut stream = response.upgrade().await.expect("sw-tcp");
    let (mut socket, _) = guest.accept().await.expect("connected");
    socket.write_all(b"private-preview").await.expect("send");
    let mut marker = [0; 15];
    socket.shutdown().await.expect("finish guest response");
    stream.read_exact(&mut marker).await.expect("read preview");
    assert_eq!(&marker, b"private-preview");
    drop(stream);
    drop(socket);

    let peers = super::peers_now(&host.fed).await.expect("current peers");
    let revoked = peers::revoke(&peers, &viewer_id, host.fed.now()).expect("revoke");
    host.fed
        .store_peers(host.daemon.feed().newest(), vec![revoked]);
    for request in [to_host("hello"), preview(), tunnel()] {
        let (status, body) = answer(request).await;
        assert!(status.is_client_error(), "{status} {body}");
        assert_eq!(body["error"]["reason"], "SW_PEER_REVOKED");
    }
}
