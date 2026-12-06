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

    mod property_tests {
        use proptest::prelude::*;

        use super::*;

        fn encode_byte_layers(byte: u8, layers: u8, upper_mask: u8) -> String {
            let mut cur = vec![byte];
            for layer in 0..layers {
                let upper = (upper_mask >> layer) & 1 == 1;
                let mut next = String::with_capacity(cur.len() * 3);
                for b in cur {
                    if upper {
                        next.push_str(&format!("%{b:02X}"));
                    } else {
                        next.push_str(&format!("%{b:02x}"));
                    }
                }
                cur = next.into_bytes();
            }
            String::from_utf8(cur).expect("ascii hex")
        }

        fn randomize_case_and_encoding(path: &str, ops: &[(bool, u8, u8)]) -> String {
            let mut out = String::with_capacity(path.len() * 2);
            for (idx, b) in path.bytes().enumerate() {
                let (flip_case, layers, upper_mask) = ops
                    .get(idx % ops.len().max(1))
                    .copied()
                    .unwrap_or((false, 0, 0));
                let c = if flip_case && b.is_ascii_alphabetic() {
                    if b.is_ascii_lowercase() {
                        b.to_ascii_uppercase()
                    } else {
                        b.to_ascii_lowercase()
                    }
                } else {
                    b
                };
                let encodable = matches!(c, b'/' | b'\\' | b'.') || c.is_ascii_alphabetic();
                if encodable && layers > 0 {
                    out.push_str(&encode_byte_layers(c, layers, upper_mask));
                } else {
                    out.push(char::from(c));
                }
            }
            out
        }

        #[derive(Debug, Clone)]
        enum PrefixStep {
            Slash,
            Backslash,
            Dot,
            RootDotDot,
            PushPop(String),
            PushTwoPopTwo(String, String),
        }

        fn seg_name_strategy() -> impl Strategy<Value = String> {
            "[a-z0-9_-]{1,8}".prop_filter("non-dot segment", |s| s != "." && s != "..")
        }

        fn prefix_step_strategy() -> impl Strategy<Value = PrefixStep> {
            prop_oneof![
                Just(PrefixStep::Slash),
                Just(PrefixStep::Backslash),
                Just(PrefixStep::Dot),
                Just(PrefixStep::RootDotDot),
                seg_name_strategy().prop_map(PrefixStep::PushPop),
                (seg_name_strategy(), seg_name_strategy())
                    .prop_map(|(a, b)| PrefixStep::PushTwoPopTwo(a, b)),
            ]
        }

        fn render_root_preserving_prefix(steps: &[PrefixStep], use_backslash: bool) -> String {
            let sep = if use_backslash { '\\' } else { '/' };
            let mut out = String::from("/");
            for step in steps {
                match step {
                    PrefixStep::Slash => out.push('/'),
                    PrefixStep::Backslash => out.push('\\'),
                    PrefixStep::Dot => {
                        out.push('.');
                        out.push(sep);
                    }
                    PrefixStep::RootDotDot => {
                        out.push_str("..");
                        out.push(sep);
                    }
                    PrefixStep::PushPop(a) => {
                        out.push_str(a);
                        out.push(sep);
                        out.push_str("..");
                        out.push(sep);
                    }
                    PrefixStep::PushTwoPopTwo(a, b) => {
                        out.push_str(a);
                        out.push(sep);
                        out.push_str(b);
                        out.push(sep);
                        out.push_str("..");
                        out.push(sep);
                        out.push_str("..");
                        out.push(sep);
                    }
                }
            }
            out
        }

        fn blocked_target_strategy() -> impl Strategy<Value = (String, bool)> {
            let total = BLOCKED_SENSITIVE_PREFIXES.len() + BLOCKED_PUBLIC_HMR_PREFIXES.len();
            (
                0usize..total,
                prop_oneof![
                    Just(""),
                    Just("/credentials"),
                    Just("/config"),
                    Just("/pprof/heap"),
                    Just(".local"),
                    Just(".yml"),
                    Just(".yaml"),
                ],
            )
                .prop_map(|(idx, tail)| {
                    let (base, is_sensitive) = if idx < BLOCKED_SENSITIVE_PREFIXES.len() {
                        (BLOCKED_SENSITIVE_PREFIXES[idx], true)
                    } else {
                        (
                            BLOCKED_PUBLIC_HMR_PREFIXES[idx - BLOCKED_SENSITIVE_PREFIXES.len()],
                            false,
                        )
                    };
                    let suffix_ok = if tail.starts_with('.') {
                        matches!(base, "/.env" | "/docker-compose")
                    } else {
                        base != "/compose.y"
                    };
                    let full = if base == "/compose.y" {
                        if tail == ".yaml" {
                            "/compose.yaml".to_owned()
                        } else {
                            "/compose.yml".to_owned()
                        }
                    } else if suffix_ok {
                        format!("{base}{tail}")
                    } else {
                        base.to_owned()
                    };
                    (full, is_sensitive)
                })
        }

        fn suffix_strategy() -> impl Strategy<Value = String> {
            prop_oneof![
                Just(String::new()),
                "[a-zA-Z0-9_./%&=-]{0,24}".prop_map(|q| format!("?{q}")),
                "[a-zA-Z0-9_./%&=-]{0,24}".prop_map(|f| format!("#{f}")),
                ("[a-zA-Z0-9_./%&=-]{0,16}", "[a-zA-Z0-9_./%&=-]{0,16}")
                    .prop_map(|(q, f)| format!("?{q}#{f}")),
            ]
        }

        fn adversarial_path_strategy() -> impl Strategy<Value = String> {
            let token = prop_oneof![
                Just("/".to_owned()),
                Just("//".to_owned()),
                Just("\\".to_owned()),
                Just(".".to_owned()),
                Just("..".to_owned()),
                Just("%".to_owned()),
                Just("%2e".to_owned()),
                Just("%2E".to_owned()),
                Just("%2f".to_owned()),
                Just("%5c".to_owned()),
                Just("%25".to_owned()),
                Just("%252e".to_owned()),
                Just("%252525252e".to_owned()),
                Just("%3f".to_owned()),
                Just("%23".to_owned()),
                Just("%00".to_owned()),
                Just("%ff".to_owned()),
                Just("?q=1".to_owned()),
                Just("#frag".to_owned()),
                "[a-zA-Z0-9_-]{1,6}".prop_map(|s| s),
            ];
            prop_oneof![
                "\\PC{0,96}",
                prop::collection::vec(token, 0..=20).prop_map(|parts| parts.concat()),
            ]
        }

        proptest! {
            #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

            #[test]
            fn blocked_paths_invariant_under_traversal_casing_multi_encoding_and_suffixes(
                (target, is_sensitive) in blocked_target_strategy(),
                steps in prop::collection::vec(prefix_step_strategy(), 0..=6),
                use_backslash in any::<bool>(),
                ops in prop::collection::vec((any::<bool>(), 0u8..=4, any::<u8>()), 1..=32),
                whole_layers in 0u8..=2,
                suffix in suffix_strategy(),
            ) {
                let prefix = render_root_preserving_prefix(&steps, use_backslash);
                let combined = format!("{prefix}{}", target.trim_start_matches('/'));
                // Cap total per-byte encoding depth at 4 layers (per spec 1..=4 layers, plus fixed-point decoder handles deeper too).
                let bounded_ops: Vec<(bool, u8, u8)> = ops
                    .into_iter()
                    .map(|(flip, l, m)| (flip, l.saturating_sub(whole_layers), m))
                    .collect();
                let mut encoded = randomize_case_and_encoding(&combined, &bounded_ops);
                for layer in 0..whole_layers {
                    let mut next = String::with_capacity(encoded.len() * 3);
                    for b in encoded.bytes() {
                        if matches!(b, b'/' | b'\\' | b'.' | b'%') || b.is_ascii_alphabetic() {
                            if layer % 2 == 0 {
                                next.push_str(&format!("%{b:02x}"));
                            } else {
                                next.push_str(&format!("%{b:02X}"));
                            }
                        } else {
                            next.push(char::from(b));
                        }
                    }
                    encoded = next;
                }
                let crafted = format!("{encoded}{suffix}");

                prop_assert!(
                    is_blocked_dev_path_for_scope(&crafted, ShareScope::Public),
                    "public scope failed to block crafted path {crafted:?} (target={target:?})"
                );
                if is_sensitive {
                    prop_assert!(
                        is_blocked_dev_path_for_scope(&crafted, ShareScope::Tailnet),
                        "tailnet scope failed to block sensitive path {crafted:?} (target={target:?})"
                    );
                }
            }

            #[test]
            fn normalize_path_for_filter_is_idempotent_and_canonical(
                raw in adversarial_path_strategy(),
            ) {
                let norm = normalize_path_for_filter(&raw);
                let twice = normalize_path_for_filter(&norm);

                prop_assert_eq!(
                    &twice,
                    &norm,
                    "normalize_path_for_filter must be idempotent for raw={:?}",
                    raw
                );
                prop_assert!(norm.starts_with('/'), "must start with '/': {norm:?}");
                prop_assert!(!norm.contains('\\'), "must not contain '\\': {norm:?}");
                prop_assert!(!norm.contains("//"), "must not contain '//': {norm:?}");
                prop_assert!(!norm.contains('?'), "must not contain literal '?': {norm:?}");
                prop_assert!(!norm.contains('#'), "must not contain literal '#': {norm:?}");
                prop_assert!(
                    !norm.bytes().any(|b| b.is_ascii_uppercase()),
                    "must be ASCII-lowercased: {norm:?}"
                );
                if norm != "/" {
                    prop_assert!(!norm.ends_with('/'), "non-root must not end with '/': {norm:?}");
                    for seg in norm[1..].split('/') {
                        prop_assert!(
                            !seg.is_empty() && seg != "." && seg != "..",
                            "canonical path {norm:?} retained invalid segment {seg:?}"
                        );
                    }
                }
            }

            #[test]
            fn allowed_prefix_confinement_rejects_traversal_and_sibling_prefixes(
                prefix_segs in prop::collection::vec(seg_name_strategy(), 1..=3),
                child_segs in prop::collection::vec(seg_name_strategy(), 0..=3),
                sibling_char in prop_oneof![Just('-'), Just('_'), Just('.'), Just('2')],
                sibling_tail in "[a-z0-9]{1,6}",
                escape_extra_pops in 0usize..=4,
                outside_seg in seg_name_strategy(),
                ops in prop::collection::vec((any::<bool>(), 0u8..=4, any::<u8>()), 1..=24),
                suffix in suffix_strategy(),
            ) {
                let prefix = format!("/{}", prefix_segs.join("/"));

                // 1. Valid path inside prefix (with internal `./` and `sub/..` staying inside prefix) matches.
                let mut inside = prefix.clone();
                inside.push_str("/./inner/../");
                if !child_segs.is_empty() {
                    inside.push_str(&child_segs.join("/"));
                }
                let crafted_inside = format!(
                    "{}{}",
                    randomize_case_and_encoding(&inside, &ops),
                    suffix
                );
                prop_assert!(
                    path_matches_prefix(&crafted_inside, &prefix),
                    "valid child {crafted_inside:?} should match prefix {prefix:?}"
                );

                // 2. Sibling prefix (e.g. `/api-admin` vs `/api`) never matches.
                let mut sib_segs = prefix_segs.clone();
                if let Some(last) = sib_segs.last_mut() {
                    last.push(sibling_char);
                    last.push_str(&sibling_tail);
                }
                let mut sibling = format!("/{}", sib_segs.join("/"));
                if !child_segs.is_empty() {
                    sibling.push('/');
                    sibling.push_str(&child_segs.join("/"));
                }
                let crafted_sibling = format!(
                    "{}{}",
                    randomize_case_and_encoding(&sibling, &ops),
                    suffix
                );
                prop_assert!(
                    !path_matches_prefix(&crafted_sibling, &prefix),
                    "sibling {crafted_sibling:?} escaped prefix {prefix:?}"
                );

                // 3. Traversal popping out of prefix to root or to a distinct top-level segment never matches.
                let pops = prefix_segs.len() + escape_extra_pops;
                let dotdots = vec![".."; pops].join("/");
                let distinct_outside = if outside_seg == prefix_segs[0] {
                    format!("{outside_seg}-outside")
                } else {
                    outside_seg
                };
                let escaped = format!("{prefix}/{dotdots}/{distinct_outside}");
                let crafted_escaped = format!(
                    "{}{}",
                    randomize_case_and_encoding(&escaped, &ops),
                    suffix
                );
                prop_assert!(
                    !path_matches_prefix(&crafted_escaped, &prefix),
                    "traversal {crafted_escaped:?} escaped prefix {prefix:?}"
                );
            }
        }
    }
}
