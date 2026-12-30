//! Path normalization and traversal-resistant filtering (re-exported from `sw-ingress-types`).

pub use sw_ingress_types::path_filter::{
    BLOCKED_PUBLIC_HMR_PREFIXES, BLOCKED_SENSITIVE_PREFIXES, contains_path_traversal,
    is_blocked_dev_path_for_scope, normalize_path_for_filter, path_matches_prefix,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ShareScope;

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
