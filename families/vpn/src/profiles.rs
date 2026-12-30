//! Re-exported from [`sw_vpn_types::profiles`].
pub use sw_vpn_types::profiles::*;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use sw_compute::{HttpRequest, HttpResponse, ProcessError, UnixHttp};
    use sw_kernel_types::EffectFuture;

    #[derive(Debug, Default)]
    struct FakeHttp {
        calls: Mutex<Vec<(String, String)>>,
    }

    impl UnixHttp for FakeHttp {
        fn request<'a>(
            &'a self,
            request: HttpRequest,
        ) -> EffectFuture<'a, Result<HttpResponse, ProcessError>> {
            self.calls
                .lock()
                .expect("lock")
                .push((request.method.clone(), request.path.clone()));
            let body = if request.path == "/v1/vpns" {
                json!({
                    "default": "work",
                    "vpns": [
                        {"id": "work", "driver": "openvpn", "state": "connected", "default": true, "domains": ["corp-a.internal"]},
                        {"id": "client-b", "driver": "wireguard", "state": "connected", "domains": ["corp-b.internal"], "socks_addr": "127.0.0.1:1082"}
                    ]
                })
                .to_string()
                .into_bytes()
            } else {
                json!({"status": {"id": "client-b", "state": "off"}})
                    .to_string()
                    .into_bytes()
            };
            Box::pin(async move {
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body,
                })
            })
        }
    }

    #[tokio::test]
    async fn multi_gateway_lists_and_controls_named_vpns() {
        let http = Arc::new(FakeHttp::default());
        let mg = MultiGateway {
            socket: PathBuf::from("/tmp/multi.sock"),
            http: http.clone(),
        };
        let list = mg.list().await.expect("list");
        assert_eq!(list.len(), 2);
        assert_eq!(list["work"].state, "connected");
        assert_eq!(list["client-b"].socks_addr, "127.0.0.1:1082");
        let down = mg.control("down", "client-b").await.expect("down");
        assert_eq!(down["status"]["state"], json!("off"));
        assert_eq!(http.calls.lock().expect("lock").len(), 2);
    }
}
