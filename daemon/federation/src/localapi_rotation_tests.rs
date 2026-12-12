use super::*;
use std::fs;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;

fn publish(shared: &Path, listener: &TcpListener, proof: &str) -> PathBuf {
    let port = listener.local_addr().unwrap().port();
    let file = shared.join(format!("sameuserproof-{port}"));
    fs::write(&file, proof).unwrap();
    std::os::unix::fs::symlink(port.to_string(), shared.join("ipnport")).unwrap();
    file
}

async fn answer(listener: &TcpListener, proof: &str, request: &str, body: &str) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut lines = BufReader::new(&mut stream).lines();
    assert!(
        lines
            .next_line()
            .await
            .unwrap()
            .unwrap()
            .starts_with(request)
    );
    let expected = base64::engine::general_purpose::STANDARD.encode(format!(":{proof}"));
    let mut authorised = false;
    while let Some(line) = lines.next_line().await.unwrap() {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("authorization")
        {
            assert!(value.trim() == format!("Basic {expected}"));
            authorised = true;
        }
    }
    assert!(authorised);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
}

async fn status(api: &LocalApi, listener: &TcpListener, proof: &str) {
    let (result, ()) = tokio::join!(
        api.status(true),
        answer(
            listener,
            proof,
            "GET /localapi/v0/status ",
            r#"{"BackendState":"Running"}"#
        )
    );
    assert_eq!(result.unwrap().backend_state, BackendState::Running);
}

async fn bus(api: &LocalApi, listener: &TcpListener, proof: &str) {
    let (result, ()) = tokio::join!(
        api.watch_ipn_bus(),
        answer(
            listener,
            proof,
            "GET /localapi/v0/watch-ipn-bus?",
            "{\"State\":6}\n"
        )
    );
    let mut stream = result.unwrap();
    assert!(stream.next_event().await.unwrap().unwrap().is_relevant());
    assert_eq!(stream.next_event().await.unwrap(), None);
}

#[tokio::test]
async fn discovered_client_follows_port_and_proof_across_restarts() {
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): loopback accepts across app restarts
    tokio::time::timeout(TIMEOUT, async {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path();
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proof = publish(shared, &first, "initial");
        let api = LocalApi::new(Endpoint::discover_at(shared).unwrap());
        status(&api, &first, "initial").await;
        fs::write(&proof, "rotated\n").unwrap();
        status(&api, &first, "rotated").await;
        bus(&api, &first, "rotated").await;

        fs::remove_file(proof).unwrap();
        assert!(matches!(
            api.status(true).await,
            Err(LocalApiError::NotFound(_))
        ));
        fs::remove_file(shared.join("ipnport")).unwrap();
        assert!(matches!(
            api.watch_ipn_bus().await,
            Err(LocalApiError::NotFound(_))
        ));

        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        drop(first);
        publish(shared, &second, "restarted");
        bus(&api, &second, "restarted").await;
        status(&api, &second, "restarted").await;
    })
    .await
    .unwrap();
}
