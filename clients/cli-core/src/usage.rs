//! Levenshtein unknown-command suggestions, `--delegation` hints, and usage helpers.

use std::collections::BTreeSet;

use crate::error::CliError;

/// Computes the Levenshtein edit distance between two strings in Unicode scalar values.
pub fn levenshtein(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    if a.is_empty() {
        return b_chars.len();
    }
    if b_chars.is_empty() {
        return a.chars().count();
    }
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, ca) in a.chars().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

/// Returns candidate commands matching `unknown` within edit distance
/// `<= min(2, max(1, unknown.chars().count() / 2))` or sharing `unknown` as a prefix.
pub fn suggest_commands(unknown: &str, candidates: &[String]) -> Vec<String> {
    let needle = unknown.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    let max_dist = (needle.chars().count() / 2).clamp(1, 2);
    let mut seen = BTreeSet::new();
    let mut scored: Vec<(usize, &str)> = Vec::new();
    for cand in candidates {
        if cand.is_empty() || !seen.insert(cand.as_str()) {
            continue;
        }
        let lower = cand.to_ascii_lowercase();
        let dist = levenshtein(&needle, &lower);
        let prefix = lower.starts_with(&needle);
        if dist <= max_dist || prefix {
            let rank = if prefix { dist.min(1) } else { dist };
            scored.push((rank, cand.as_str()));
        }
    }
    scored.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    scored.into_iter().map(|(_, s)| s.to_owned()).collect()
}

/// Builds a `SW_UNKNOWN_COMMAND` error with fuzzy suggestions and a `--help` fallback.
pub fn unknown_command_error(path: &str, unknown: &str, candidates: &[String]) -> CliError {
    let mut suggestions: Vec<String> = suggest_commands(unknown, candidates)
        .into_iter()
        .map(|s| format!("{path} {s}"))
        .collect();
    suggestions.push(format!("{path} --help"));
    CliError::new(
        "SW_UNKNOWN_COMMAND",
        format!("unknown command {unknown:?} for {path:?}"),
    )
    .with_suggestions(suggestions)
}

/// Strips the leading binary name (`sw` or `somewhere`) and optional `"admin "` prefix so
/// flag hints match across every entrypoint.
pub fn relative_command_path(cmd_path: &str) -> String {
    let trimmed = cmd_path.trim();
    let rest = match trimmed.split_once(' ') {
        Some((_, r)) => r.trim(),
        None => return String::new(),
    };
    rest.strip_prefix("admin ").unwrap_or(rest).to_owned()
}

fn delegated_read_for(rel: &str) -> Option<String> {
    match rel {
        "fleet" | "machine list" => Some("sw mcp read machines".to_owned()),
        "generations" => Some("sw mcp read generations".to_owned()),
        "daemon status" => Some("sw mcp read daemon".to_owned()),
        "doctor" => Some("sw mcp read readiness".to_owned()),
        "readiness" => Some(
            "sw mcp read readiness --arg subject=<vpn|daemon|aws|machine:<provider>/<name>>"
                .to_owned(),
        ),
        "operation resume" => Some("sw mcp read resume --arg operation=<op_ID>".to_owned()),
        "operation export" => {
            Some("sw mcp read export --arg operation=<op_ID> --arg format=atif".to_owned())
        }
        "pipelines" => Some("sw mcp read pipelines".to_owned()),
        "aws session" => Some("sw mcp read aws".to_owned()),
        "accounts" => Some("sw mcp read accounts".to_owned()),
        "vpn status" => Some("sw mcp read vpn".to_owned()),
        "logs" => Some(format!(
            "sw mcp call {} '{{\"machine\":\"<provider>/<name>\"}}'",
            sw_names::FACTS_OBSERVE_V1
        )),
        _ => None,
    }
}

/// Returns a structured hint error when `--delegation` is passed to a non-MCP command,
/// pointing at the equivalent `sw mcp read` / `sw mcp call` invocation.
pub fn delegation_flag_hint(cmd_path: &str) -> Option<CliError> {
    let rel = relative_command_path(cmd_path);
    if rel == "mcp" || rel.starts_with("mcp ") {
        return None;
    }
    let mut read = delegated_read_for(&rel);
    let mut prefix = rel.as_str();
    while read.is_none()
        && let Some((parent, _)) = prefix.rsplit_once(' ')
    {
        prefix = parent;
        read = delegated_read_for(prefix);
    }
    let target = read.unwrap_or_else(|| {
        "sw mcp read registry, which lists the capabilities, and sw mcp call <capability>"
            .to_owned()
    });
    let hint = format!(
        "Only sw mcp serve, call, read and evidence act for an agent run: run {target} with the same --delegation"
    );
    let mut err = CliError::new(
        "SW_USAGE",
        format!("unknown flag: --delegation for {cmd_path}"),
    )
    .with_hint(hint);
    if let Some(next) = target.split(',').next() {
        err = err.with_next_command(format!("{next} --delegation <decision>"));
    }
    Some(err)
}

/// Returns actionable guidance when a flag a command does not accept belongs on another
/// MCP invocation (matching Go's `nextForFlag`).
pub fn flag_next_hint(cmd_path: &str, message: &str) -> Option<String> {
    let rel = relative_command_path(cmd_path);
    if message.contains("unknown flag: --delegation") {
        return delegation_flag_hint(cmd_path).and_then(|e| e.hint.clone());
    }
    if rel == "mcp call" && message.contains("unknown flag: --operation") {
        return Some(format!(
            "The Operation is an argument: sw mcp call {} '{{\"operation\":\"op_…\",\"revision\":0,\"text\":\"…\"}}'",
            sw_names::KERNEL_OPERATION_NOTE_V1
        ));
    }
    if rel.starts_with("mcp")
        && (message.contains("unknown flag: --continuation")
            || message.contains("unknown flag: --offset"))
    {
        if rel == "mcp evidence" {
            return Some(
                "Read on with --cursor <continuation>, the omissions' continuation of the page before".to_owned(),
            );
        }
        return Some(
            "Read on with --arg cursor=<continuation>, the omissions' continuation of the page before".to_owned(),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levenshtein_and_suggestions_match_typos_and_prefixes() {
        assert_eq!(levenshtein("", ""), 0);
        assert_eq!(levenshtein("kitten", "sitting"), 3);
        assert_eq!(levenshtein("sttus", "status"), 1);

        let candidates: Vec<String> = ["status", "start", "stop", "logs", "up", "down"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(suggest_commands("sttus", &candidates), vec!["status"]);
        assert_eq!(
            suggest_commands("sta", &candidates),
            vec!["start", "status"]
        );
        assert!(suggest_commands("zzzzzz", &candidates).is_empty());
        // Short unknown (len 2) allows max distance 1, so "up" is matched, "logs" is not.
        assert_eq!(suggest_commands("uk", &candidates), vec!["up"]);
    }

    #[test]
    fn unknown_command_error_uses_sw_unknown_command() {
        let candidates = vec!["status".to_owned(), "start".to_owned()];
        let err = unknown_command_error("sw", "sttus", &candidates);
        assert_eq!(err.code, "SW_UNKNOWN_COMMAND");
        assert!(err.suggestions.contains(&"sw status".to_owned()));
        assert!(err.suggestions.contains(&"sw --help".to_owned()));
    }

    #[test]
    fn delegation_flag_hint_maps_known_reads_and_strips_admin() {
        let fleet = delegation_flag_hint("sw fleet").expect("fleet hint");
        assert!(
            fleet
                .hint
                .as_deref()
                .is_some_and(|h| h.contains("sw mcp read machines"))
        );
        let machine_list = delegation_flag_hint("somewhere admin machine list").expect("list");
        assert!(
            machine_list
                .hint
                .as_deref()
                .is_some_and(|h| h.contains("sw mcp read machines"))
        );
        let logs = delegation_flag_hint("sw logs").expect("logs");
        assert!(
            logs.hint
                .as_deref()
                .is_some_and(|h| h.contains(sw_names::FACTS_OBSERVE_V1))
        );
        assert!(delegation_flag_hint("sw mcp read").is_none());
        let fallback = delegation_flag_hint("sw unknown-thing").expect("fallback");
        assert!(
            fallback
                .hint
                .as_deref()
                .is_some_and(|h| h.contains("sw mcp read registry"))
        );
    }

    #[test]
    fn flag_next_hint_covers_mcp_operation_and_continuation() {
        let op = flag_next_hint("sw mcp call", "unknown flag: --operation").expect("op");
        assert!(op.contains(sw_names::KERNEL_OPERATION_NOTE_V1));
        let ev = flag_next_hint("sw mcp evidence", "unknown flag: --continuation").expect("ev");
        assert!(ev.contains("--cursor <continuation>"));
        let rd = flag_next_hint("sw mcp read", "unknown flag: --offset").expect("rd");
        assert!(rd.contains("--arg cursor=<continuation>"));
    }
}
