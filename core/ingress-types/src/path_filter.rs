//! Path normalization and traversal-resistant filtering for ingress shares and scoped grants.
//!
//! Decodes `%XX` hex escapes (including multi-encoded dot/slash sequences), converts `\` to `/`,
//! collapses repeated slashes, and lexically resolves `.` and `..` dot-segments so inputs like
//! `/%2e%2e/.env`, `/app/../secret`, and `/a/b/../../.env` cannot bypass blocked-path or
//! path-prefix checks.

use crate::types::ShareScope;

/// Sensitive dev-introspection and secret-bearing path prefixes blocked on every share
/// (`tailnet` and `public`) when `block_dev_paths` is enabled.
pub const BLOCKED_SENSITIVE_PREFIXES: &[&str] = &[
    "/.env",
    "/.git",
    "/.svn",
    "/.hg",
    "/.npmrc",
    "/.aws",
    "/.ssh",
    "/.netrc",
    "/.pgpass",
    "/docker-compose",
    "/compose.y",
    "/@fs",
    "/__open-in-editor",
    "/__debug",
    "/__debug__",
    "/__sw_wake",
    "/__sw_grant",
    "/__sw_oidc",
    "/actuator",
    "/swagger",
    "/swagger-ui",
    "/debug",
    "/debug/pprof",
    "/phpinfo",
    "/_profiler",
    "/graphql/playground",
    "/graphiql",
    "/rails/info",
];

/// Vite/React HMR browser runtime shims: allowed on `tailnet` shares so dev SPAs boot cleanly
/// on phones/tablets without disabling the sensitive-path filter, and blocked on `public` shares.
pub const BLOCKED_PUBLIC_HMR_PREFIXES: &[&str] =
    &["/__vite_ping", "/@vite", "/@id", "/@react-refresh"];

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &[u8]) -> (Vec<u8>, bool) {
    let mut decoded = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%'
            && i + 2 < input.len()
            && let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2]))
        {
            let byte = (hi << 4) | lo;
            decoded.push(byte);
            changed = true;
            i += 3;
            if byte == b'%' {
                // Collapse consecutive `%25` runs (`%252525...` -> `%`) in linear time so
                // arbitrarily deep multi-encoding converges without a fixed pass cap.
                while i + 1 < input.len() && input[i] == b'2' && input[i + 1] == b'5' {
                    i += 2;
                }
            }
            continue;
        }
        decoded.push(input[i]);
        i += 1;
    }
    (decoded, changed)
}

fn percent_decode_iteratively(raw: &str) -> String {
    let mut current = raw.as_bytes().to_vec();
    loop {
        let (next, changed) = percent_decode_once(&current);
        current = next;
        if !changed {
            break;
        }
    }
    String::from_utf8_lossy(&current).into_owned()
}

fn reencode_query_and_fragment_delimiters(s: &str) -> String {
    if !s.contains(['?', '#']) {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '?' => out.push_str("%3f"),
            '#' => out.push_str("%23"),
            other => out.push(other),
        }
    }
    out
}

fn resolve_canonical_segments(s: &str) -> String {
    let unified = s.replace('\\', "/");
    let mut segments: Vec<&str> = Vec::new();
    for seg in unified.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }

    if segments.is_empty() {
        "/".into()
    } else {
        format!("/{}", segments.join("/"))
    }
}

/// If `raw` contained percent-encoded `?`, `#`, or `\0` inside its path component, returns the
/// canonicalized path truncated at the first decoded delimiter so downstream servers that re-split
/// or NUL-truncate decoded paths cannot be bypassed.
fn decoded_delimiter_truncated_path(raw: &str) -> Option<String> {
    let without_query = raw.split(['?', '#']).next().unwrap_or(raw);
    let decoded = percent_decode_iteratively(without_query);
    if !decoded.contains(['?', '#', '\0']) {
        return None;
    }
    let truncated = decoded.split(['?', '#', '\0']).next().unwrap_or(&decoded);
    Some(resolve_canonical_segments(&truncated.to_ascii_lowercase()))
}

/// Decodes `%XX` hex escapes to a fixed point, converts `\` to `/`, ASCII-lowercases, collapses
/// repeated `/`, and lexically resolves `.` and `..` dot-segments so encoded or relative traversal
/// paths like `/%2e%2e/.env`, `/app/../secret`, and `/a/b/../../.env` normalize to their canonical
/// target path (`/.env`, `/secret`, `/.env`) before blocked-path or path-prefix checks.
///
/// Any `?` or `#` introduced only by percent-decoding (`%3f` / `%23`) is canonically re-encoded
/// inside its path segment so `normalize_path_for_filter` is strictly idempotent and `..` after
/// `%3f` (`/safe%3f/../.env`) still resolves lexically.
pub fn normalize_path_for_filter(raw: &str) -> String {
    let without_query = raw.split(['?', '#']).next().unwrap_or(raw);
    let decoded = percent_decode_iteratively(without_query).to_ascii_lowercase();
    let escaped = reencode_query_and_fragment_delimiters(&decoded);
    resolve_canonical_segments(&escaped)
}

/// Returns `true` when `raw` contains any path-traversal sequence, dot-segment (`.` or `..`),
/// backslash, or null byte — either literally or after percent-decoding (including nested
/// encoding like `%252e%252e` or `%2f`).
pub fn contains_path_traversal(raw: &str) -> bool {
    if raw.contains('\\') || raw.contains('\0') {
        return true;
    }
    let without_query = raw.split(['?', '#']).next().unwrap_or(raw);
    let decoded = percent_decode_iteratively(without_query);
    if decoded.contains('\\') || decoded.contains('\0') {
        return true;
    }
    decoded.split('/').any(|seg| seg == "." || seg == "..")
}

fn matches_prefixes(path: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| {
        path == *prefix
            || path.starts_with(&format!("{prefix}/"))
            || (*prefix == "/.env" && path.starts_with("/.env."))
            || (*prefix == "/docker-compose" && path.starts_with("/docker-compose."))
            || (*prefix == "/compose.y" && path.starts_with("/compose.y"))
    })
}

fn matches_blocked_for_scope(norm_path: &str, scope: ShareScope) -> bool {
    if matches_prefixes(norm_path, BLOCKED_SENSITIVE_PREFIXES) {
        return true;
    }
    matches!(scope, ShareScope::Public) && matches_prefixes(norm_path, BLOCKED_PUBLIC_HMR_PREFIXES)
}

/// Returns `true` when `raw_path` matches a blocked dev-introspection or secret-bearing path for
/// `scope` after canonical traversal resolution.
pub fn is_blocked_dev_path_for_scope(raw_path: &str, scope: ShareScope) -> bool {
    let path = normalize_path_for_filter(raw_path);
    if matches_blocked_for_scope(&path, scope) {
        return true;
    }
    decoded_delimiter_truncated_path(raw_path)
        .is_some_and(|trunc| matches_blocked_for_scope(&trunc, scope))
}

fn normalized_matches_prefix(path: &str, norm_prefix: &str) -> bool {
    if norm_prefix == "/" {
        return true;
    }
    let trimmed = norm_prefix.trim_end_matches('/');
    path == trimmed || path.starts_with(&format!("{trimmed}/"))
}

/// Returns `true` when `raw_path` falls under the grant `prefix` after canonical traversal
/// resolution.
pub fn path_matches_prefix(raw_path: &str, prefix: &str) -> bool {
    let path = normalize_path_for_filter(raw_path);
    let norm_prefix = normalize_path_for_filter(prefix);
    if !normalized_matches_prefix(&path, &norm_prefix) {
        return false;
    }
    if !norm_prefix.contains("%3f")
        && !norm_prefix.contains("%23")
        && !norm_prefix.contains('\0')
        && let Some(trunc) = decoded_delimiter_truncated_path(raw_path)
    {
        return normalized_matches_prefix(&trunc, &norm_prefix);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_dot_and_dotdot_segments_including_percent_encoded_variants() {
        assert_eq!(normalize_path_for_filter("/%2e%2e/.env"), "/.env");
        assert_eq!(normalize_path_for_filter("/app/../secret"), "/secret");
        assert_eq!(normalize_path_for_filter("/a/b/../../.env"), "/.env");
        assert_eq!(normalize_path_for_filter("/a/b/../../secret"), "/secret");
        assert_eq!(normalize_path_for_filter("/%252e%252e/.env"), "/.env");
        assert_eq!(normalize_path_for_filter("/app/%2e%2e/%2eenv"), "/.env");
        assert_eq!(normalize_path_for_filter("/app%2f..%2fsecret"), "/secret");
        assert_eq!(normalize_path_for_filter("/app/./sub/"), "/app/sub");
        assert_eq!(
            normalize_path_for_filter("//actuator//env?foo=1"),
            "/actuator/env"
        );
        assert_eq!(normalize_path_for_filter("/app\\..\\secret"), "/secret");
        assert_eq!(normalize_path_for_filter("/"), "/");
        assert_eq!(normalize_path_for_filter(""), "/");
    }

    #[test]
    fn blocked_dev_paths_reject_dot_and_encoded_traversal_bypasses() {
        for bypass in [
            "/%2e%2e/.env",
            "/a/b/../../.env",
            "/app/../.env.local",
            "/%252e%252e/.git/config",
            "/app/%2e%2e/actuator/env",
            "/app%2f..%2f.env",
            "/app\\..\\.env",
        ] {
            assert!(
                is_blocked_dev_path_for_scope(bypass, ShareScope::Tailnet),
                "tailnet share must block traversal path {bypass:?}"
            );
            assert!(
                is_blocked_dev_path_for_scope(bypass, ShareScope::Public),
                "public share must block traversal path {bypass:?}"
            );
        }
        assert!(!is_blocked_dev_path_for_scope(
            "/app/dashboard",
            ShareScope::Public
        ));
    }

    #[test]
    fn grant_path_prefix_check_rejects_traversal_escapes() {
        assert!(path_matches_prefix("/app/dashboard", "/app"));
        assert!(path_matches_prefix("/app/./dashboard", "/app"));
        assert!(!path_matches_prefix("/app/../secret", "/app"));
        assert!(!path_matches_prefix("/app/%2e%2e/secret", "/app"));
        assert!(!path_matches_prefix("/app%2f..%2fsecret", "/app"));
        assert!(!path_matches_prefix("/a/b/../../.env", "/a"));
        assert!(!path_matches_prefix("/%2e%2e/.env", "/app"));
    }

    #[test]
    fn contains_path_traversal_catches_literal_and_encoded_dot_segments() {
        for bad in [
            "/%2e%2e/.env",
            "/app/../secret",
            "/a/b/../../.env",
            "/app/./sub",
            "/%252e%252e/secret",
            "/app%2f..%2fsecret",
            "/app\\sub",
            "/app/%00/sub",
        ] {
            assert!(
                contains_path_traversal(bad),
                "expected traversal detection for {bad:?}"
            );
        }
        assert!(!contains_path_traversal("/app/dashboard"));
        assert!(!contains_path_traversal("/v1.2/status"));
        assert!(!contains_path_traversal("/"));
    }

    #[test]
    fn public_and_sensitive_filter_blocks_credential_dotfiles_and_compose_manifests() {
        for blocked in [
            "/.npmrc",
            "/.aws",
            "/.aws/credentials",
            "/.aws/config",
            "/.ssh",
            "/.ssh/id_ed25519",
            "/.ssh/id_rsa",
            "/.netrc",
            "/.pgpass",
            "/docker-compose",
            "/docker-compose.yml",
            "/docker-compose.yaml",
            "/docker-compose.override.yml",
            "/compose.yml",
            "/compose.yaml",
            "/app/../.npmrc",
            "/%2e%2e/.aws/credentials",
            "/app/../docker-compose.yml",
            "/app/../compose.yaml",
        ] {
            assert!(
                is_blocked_dev_path_for_scope(blocked, ShareScope::Public),
                "public share must block sensitive path {blocked:?}"
            );
            assert!(
                is_blocked_dev_path_for_scope(blocked, ShareScope::Tailnet),
                "tailnet share must block sensitive path {blocked:?}"
            );
        }

        // Tailnet keeps Vite HMR runtime shims allowed while public blocks them.
        assert!(!is_blocked_dev_path_for_scope(
            "/@vite/client",
            ShareScope::Tailnet
        ));
        assert!(is_blocked_dev_path_for_scope(
            "/@vite/client",
            ShareScope::Public
        ));

        // Ordinary app routes (including `/compose`) remain unblocked.
        for allowed in ["/app/dashboard", "/compose", "/compose/new", "/api/status"] {
            assert!(
                !is_blocked_dev_path_for_scope(allowed, ShareScope::Public),
                "public share must allow ordinary path {allowed:?}"
            );
            assert!(
                !is_blocked_dev_path_for_scope(allowed, ShareScope::Tailnet),
                "tailnet share must allow ordinary path {allowed:?}"
            );
        }
    }

    #[test]
    fn edge_cases_deep_percent_encoding_and_encoded_delimiters_stay_idempotent_and_safe() {
        // 5-layer percent-encoding of `..` and `.env` must still resolve and block.
        let five_layer = "/%252525252e%252525252e/%252525252eenv";
        assert_eq!(normalize_path_for_filter(five_layer), "/.env");
        assert_eq!(
            normalize_path_for_filter(&normalize_path_for_filter(five_layer)),
            "/.env"
        );
        assert!(is_blocked_dev_path_for_scope(
            five_layer,
            ShareScope::Public
        ));
        assert!(contains_path_traversal(five_layer));

        // Percent-encoded `?` / `#` inside path segments must keep normalization idempotent
        // without blinding `..` traversal or allowing delimiter-smuggled escapes.
        for tricky in [
            "/.env%3ffoo=1",
            "/.aws%23frag",
            "/safe%3f/../.env",
            "/.env%00.txt",
        ] {
            let once = normalize_path_for_filter(tricky);
            let twice = normalize_path_for_filter(&once);
            assert_eq!(once, twice, "idempotence failed for {tricky:?}");
            assert!(
                is_blocked_dev_path_for_scope(tricky, ShareScope::Public),
                "must block encoded-delimiter path {tricky:?}"
            );
        }
        assert!(!path_matches_prefix("/api%3f/../secret", "/api"));
        assert!(!path_matches_prefix("/secret%3f/../../api", "/api"));
        assert!(!path_matches_prefix("/secret%00/../../api", "/api"));
        assert!(path_matches_prefix("/api/search%3fq=1", "/api"));
    }
}
