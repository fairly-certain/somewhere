//! User-side OpenVPN `.ovpn` sanitizer for v2 content-only helper uploads.
//!
//! Real-world corporate `.ovpn` profiles frequently contain desktop hooks (`script-security`,
//! `up`, `down`, `setenv`, `verb`, `redirect-gateway`) or companion file references
//! (`ca ca.crt`, `tls-auth ta.key 1`, `auth-user-pass /path/to/creds`). The privileged
//! root helper enforces a strict allowlist as the hard security boundary; sanitizing on the
//! user side during import and when uploading stored v1 profiles to the v2 helper ensures
//! existing profiles upgrade cleanly without weakening the root helper's allowlist.

use std::path::Path;

/// Result of sanitizing an `.ovpn` document for the v2 helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedOvpn {
    pub content: String,
    pub stripped: Vec<String>,
}

const STRIPPABLE_DIRECTIVES: &[&str] = &[
    "script-security",
    "up",
    "down",
    "route-up",
    "route-pre-down",
    "ipchange",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "auth-user-pass-verify",
    "tls-verify",
    "plugin",
    "setenv",
    "setenv-safe",
    "ignore-unknown-option",
    "management",
    "management-query-passwords",
    "management-hold",
    "management-log-cache",
    "management-client-user",
    "management-client-group",
    "redirect-gateway",
    "redirect-private",
    "block-outside-dns",
    "dhcp-option",
    "verb",
    "mute",
    "pull-filter",
];

const INLINEABLE_DIRECTIVES: &[&str] = &[
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "extra-certs",
    "dh",
    "pkcs12",
];

/// Strips disallowed desktop hooks/options, rewrites `auth-user-pass <file>` to bare
/// `auth-user-pass`, strips `http-proxy-user-pass <file>`, and inlines companion PEM/key files
/// relative to `base_dir` when present.
#[must_use]
pub fn sanitize_ovpn_for_v2_helper(raw: &str, base_dir: Option<&Path>) -> SanitizedOvpn {
    let normalized = raw.replace("\r\n", "\n");
    let mut out = Vec::new();
    let mut stripped = Vec::new();
    let mut active_block: Option<String> = None;

    for raw_line in normalized.split('\n') {
        let trimmed = raw_line.trim();
        if let Some(ref block) = active_block {
            if is_closing_tag(trimmed, block) {
                out.push(format!("</{block}>"));
                active_block = None;
                continue;
            }
            if block != "connection" {
                out.push(raw_line.to_owned());
                continue;
            }
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(tag) = parse_open_tag(trimmed) {
            active_block = Some(tag.clone());
            out.push(format!("<{tag}>"));
            continue;
        }

        let cleaned = strip_ovpn_trailing_comment(raw_line);
        let cleaned_trimmed = cleaned.trim();
        if cleaned_trimmed.is_empty() {
            continue;
        }

        let tokens = split_tokens(cleaned_trimmed);
        let Some(first) = tokens.first() else {
            continue;
        };
        let dir = first.to_ascii_lowercase();
        if STRIPPABLE_DIRECTIVES.contains(&dir.as_str()) {
            stripped.push(dir);
            continue;
        }
        if dir == "auth-user-pass"
            && tokens.len() > 1
            && !tokens[1].eq_ignore_ascii_case("[[INLINE]]")
        {
            stripped.push("auth-user-pass <file>".into());
            out.push("auth-user-pass".into());
            continue;
        }
        if dir == "http-proxy-user-pass"
            && tokens.len() > 1
            && !tokens[1].eq_ignore_ascii_case("[[INLINE]]")
        {
            stripped.push("http-proxy-user-pass <file>".into());
            continue;
        }
        if INLINEABLE_DIRECTIVES.contains(&dir.as_str())
            && tokens.len() >= 2
            && !tokens[1].eq_ignore_ascii_case("[[INLINE]]")
            && let Some(dir_path) = base_dir
        {
            let ref_path = {
                let candidate = Path::new(&tokens[1]);
                if candidate.is_absolute() {
                    candidate.to_path_buf()
                } else {
                    dir_path.join(candidate)
                }
            };
            if let Ok(file_text) = std::fs::read_to_string(&ref_path) {
                let body = file_text.replace("\r\n", "\n");
                out.push(format!("<{dir}>"));
                out.push(body.trim_end().to_owned());
                out.push(format!("</{dir}>"));
                if dir == "tls-auth"
                    && let Some(kd) = tokens.get(2)
                    && matches!(kd.as_str(), "0" | "1")
                {
                    out.push(format!("key-direction {kd}"));
                }
                continue;
            }
        }
        out.push(cleaned.to_owned());
    }

    let mut content = out.join("\n");
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    SanitizedOvpn { content, stripped }
}

pub(crate) fn parse_open_tag(trimmed: &str) -> Option<String> {
    let inner = trimmed.strip_prefix('<')?.strip_suffix('>')?.trim();
    if inner.is_empty() || inner.starts_with('/') || inner.contains(['<', '>', ' ', '\t']) {
        return None;
    }
    Some(inner.to_ascii_lowercase())
}

pub(crate) fn is_closing_tag(trimmed: &str, block: &str) -> bool {
    let Some(inner) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
        return false;
    };
    let Some(rest) = inner.trim().strip_prefix('/') else {
        return false;
    };
    rest.trim().eq_ignore_ascii_case(block)
}

/// Strips an unquoted trailing `#...` or `;...` comment from an OpenVPN directive line,
/// respecting `'...'`, `"..."`, and `\` escapes (outside single quotes).
pub(crate) fn strip_ovpn_trailing_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match quote {
            Some('"') => match c {
                '\\' => escaped = true,
                '"' => quote = None,
                _ => {}
            },
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                }
            }
            Some(_) => {}
            None => match c {
                '\\' => escaped = true,
                '"' | '\'' => quote = Some(c),
                '#' | ';' => return line[..idx].trim_end(),
                _ => {}
            },
        }
    }
    line.trim_end()
}

pub(crate) fn split_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                } else {
                    cur.push(c);
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                ' ' | '\t' => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                '#' | ';' => break,
                _ => cur.push(c),
            },
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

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
