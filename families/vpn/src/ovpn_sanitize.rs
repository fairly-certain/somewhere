//! Re-exported from [`sw_vpn_types::ovpn_sanitize`].
pub use sw_vpn_types::ovpn_sanitize::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_corporate_hooks_and_inlines_companion_tls_auth() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("ta.key"), "STATIC-KEY-LINE\n").unwrap();
        let raw = "\
client
dev tun
remote vpn.corp.example 1194
script-security 2
up /etc/openvpn/update-resolv-conf
down /etc/openvpn/update-resolv-conf
setenv CLIENT_CERT 0
verb 4
auth-user-pass /tmp/old-creds.txt
tls-auth ta.key 1
<ca>
-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----
</ca>
";
        let res = sanitize_ovpn_for_v2_helper(raw, Some(tmp.path()));
        assert!(!res.content.contains("script-security"));
        assert!(!res.content.contains("update-resolv-conf"));
        assert!(!res.content.contains("setenv"));
        assert!(!res.content.contains("verb 4"));
        assert!(!res.content.contains("/tmp/old-creds.txt"));
        assert!(res.content.contains("\nauth-user-pass\n"));
        assert!(
            res.content
                .contains("<tls-auth>\nSTATIC-KEY-LINE\n</tls-auth>\nkey-direction 1")
        );
        assert!(res.content.contains("<ca>\n-----BEGIN CERTIFICATE-----"));
        assert!(res.stripped.iter().any(|s| s == "script-security"));
    }

    #[test]
    fn closes_uppercase_and_spaced_tags_and_strips_comments_and_proxy_creds() {
        let raw = "\
# full-line hash comment
; full-line semicolon comment
client
<CA>
-----BEGIN CERTIFICATE-----
CA-BODY
-----END CERTIFICATE-----
</CA>
< CERT >
-----BEGIN CERTIFICATE-----
CERT-BODY
-----END CERTIFICATE-----
</ CERT >
script-security 2
up /tmp/evil.sh
http-proxy-user-pass /etc/proxy-creds.txt
remote vpn.corp.example 1194
";
        let res = sanitize_ovpn_for_v2_helper(raw, None);
        assert!(res.content.contains(
            "<ca>\n-----BEGIN CERTIFICATE-----\nCA-BODY\n-----END CERTIFICATE-----\n</ca>"
        ));
        assert!(res.content.contains(
            "<cert>\n-----BEGIN CERTIFICATE-----\nCERT-BODY\n-----END CERTIFICATE-----\n</cert>"
        ));
        assert!(!res.content.contains("script-security"));
        assert!(!res.content.contains("/tmp/evil.sh"));
        assert!(!res.content.contains("http-proxy-user-pass"));
        assert!(!res.content.contains("/etc/proxy-creds.txt"));
        assert!(!res.content.contains("full-line hash comment"));
        assert!(!res.content.contains("full-line semicolon comment"));
        assert!(res.content.contains("remote vpn.corp.example 1194"));
        assert!(res.stripped.iter().any(|s| s == "script-security"));
        assert!(res.stripped.iter().any(|s| s == "up"));
        assert!(
            res.stripped
                .iter()
                .any(|s| s == "http-proxy-user-pass <file>")
        );
    }
}
