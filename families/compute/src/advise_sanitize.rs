//! Law 8 pre-commit command-argument sanitizer and redactor for `compute.advise.v1`.
//!
//! Uses a strict 3-stage closed-allowlist parser mirroring `cli/internal/offload/advise.go`:
//! - Stage A: shell tokenization + up to 4 passes of single-string quote unwrapping.
//! - Stage B: skip leading `KEY=VAL` assignments, `env` wrapper flags, and non-auth leading
//!   `-flags` (while rejecting sensitive flags and auth scheme values), then validate the
//!   first positional executable against a closed allowlist.
//! - Stage C: emit only allowlisted subcommands/targets for known build/test/VCS tools,
//!   stopping immediately on the first non-matching or secret-bearing token.

use serde_json::Value;

use crate::advise_allowlist::{
    allowlisted_tool_prefix, in_word_list, is_auth_scheme_word, is_credential_like_token,
    is_safe_executable, is_sensitive_token_word,
};

/// Redacts `"command"` and `"command_class"` in place before kernel admission hashes or logs
/// `compute.advise.v1` arguments (Law 8).
pub(crate) fn redact_arguments(args: &mut Value) {
    let Some(obj) = args.as_object_mut() else {
        return;
    };
    for key in ["command", "command_class"] {
        let Some(raw) = obj.get(key).and_then(Value::as_str) else {
            continue;
        };
        let sanitized = sanitize_command_head(raw);
        if sanitized.is_empty() {
            obj.remove(key);
        } else {
            obj.insert(key.to_owned(), Value::String(sanitized));
        }
    }
}

/// Extracts only an allowlisted executable and safe subcommand/target head from `raw`,
/// returning `""` whenever the input cannot be safely classified.
pub(crate) fn sanitize_command_head(raw: &str) -> String {
    let tokens = normalize_command_tokens(raw);
    if tokens.is_empty() {
        return String::new();
    }
    let Some((exe, exe_idx)) = locate_command_executable(&tokens) else {
        return String::new();
    };
    let tail = tokens.get(exe_idx + 1..).unwrap_or(&[]);
    allowlisted_tool_prefix(&exe, tail).join(" ")
}

fn normalize_command_tokens(raw: &str) -> Vec<String> {
    let mut tokens = split_shell_tokens(raw);
    for _ in 0..4 {
        let Some(first) = tokens.first() else {
            break;
        };
        if tokens.len() != 1 || !first.contains([' ', '\t', '\n', '\r']) {
            break;
        }
        let next = split_shell_tokens(first);
        if next.is_empty() || (next.len() == 1 && next.first() == Some(first)) {
            break;
        }
        tokens = next;
    }
    tokens
}

fn split_shell_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    let flush = |cur: &mut String, in_token: &mut bool, tokens: &mut Vec<String>| {
        if *in_token {
            let tok = cur.trim();
            if !tok.is_empty() {
                tokens.push(tok.to_owned());
            }
            cur.clear();
            *in_token = false;
        }
    };

    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            in_token = true;
            escaped = false;
            continue;
        }
        if quote == Some('\'') {
            if ch == '\'' {
                quote = None;
            } else {
                cur.push(ch);
            }
            in_token = true;
            continue;
        }
        if quote == Some('"') {
            match ch {
                '\\' => escaped = true,
                '"' => quote = None,
                _ => cur.push(ch),
            }
            in_token = true;
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                in_token = true;
            }
            '\'' | '"' => {
                quote = Some(ch);
                in_token = true;
            }
            ' ' | '\t' | '\n' | '\r' => flush(&mut cur, &mut in_token, &mut tokens),
            _ => {
                cur.push(ch);
                in_token = true;
            }
        }
    }
    if escaped {
        cur.push('\\');
    }
    flush(&mut cur, &mut in_token, &mut tokens);
    tokens
}

fn locate_command_executable(tokens: &[String]) -> Option<(String, usize)> {
    let mut require_safe_exe = false;
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].trim();
        if tok.is_empty() || is_env_assign(tok) {
            i += 1;
            continue;
        }
        if let Some(norm) = normalize_executable(tok)
            && norm == "env"
        {
            let (next_idx, used_flags_or_dash_dash) = skip_env_wrapper_args(tokens, i + 1);
            if used_flags_or_dash_dash {
                require_safe_exe = true;
            }
            i = next_idx;
            continue;
        }
        if tok.starts_with('-') {
            if is_leading_auth_flag(tok) {
                return None;
            }
            require_safe_exe = true;
            if tok == "--" || tok == "-" {
                i += 1;
                continue;
            }
            if let Some((_, val)) = tok.split_once('=') {
                if is_auth_header_or_scheme_value(val) {
                    return None;
                }
                i += 1;
                continue;
            }
            if let Some(next) = tokens.get(i + 1).map(|s| s.trim())
                && !next.starts_with('-')
            {
                if is_auth_header_or_scheme_value(next) {
                    return None;
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        let exe = normalize_executable(tok)?;
        if require_safe_exe && !is_safe_post_wrapper_executable(&exe) {
            return None;
        }
        return Some((exe, i));
    }
    None
}

fn skip_env_wrapper_args(tokens: &[String], mut i: usize) -> (usize, bool) {
    let mut used_flags_or_dash_dash = false;
    while i < tokens.len() {
        let tok = tokens[i].trim();
        if tok.is_empty() || is_env_assign(tok) {
            i += 1;
            continue;
        }
        if !tok.starts_with('-') {
            break;
        }
        match tok {
            "--" => return (i + 1, true),
            "-i" | "-0" | "--ignore-environment" | "--null" => {
                used_flags_or_dash_dash = true;
                i += 1;
            }
            "-u" | "-C" | "-S" | "--unset" | "--chdir" | "--split-string" => {
                used_flags_or_dash_dash = true;
                i += if i + 1 < tokens.len() { 2 } else { 1 };
            }
            _ => {
                if (tok.starts_with("--") && tok.contains('='))
                    || tok.starts_with("-u")
                    || tok.starts_with("-C")
                    || tok.starts_with("-S")
                {
                    used_flags_or_dash_dash = true;
                    i += 1;
                    continue;
                }
                return (i, used_flags_or_dash_dash);
            }
        }
    }
    (i, used_flags_or_dash_dash)
}

fn is_env_assign(tok: &str) -> bool {
    let Some((name, _)) = tok.split_once('=') else {
        return false;
    };
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_leading_auth_flag(tok: &str) -> bool {
    if tok.starts_with("-H") || tok.starts_with("-u") {
        return true;
    }
    let lower = tok.to_ascii_lowercase();
    const AUTH_FLAGS: &str = "--header --auth --authorization --bearer --basic --digest --oauth \
        --apikey --api-key --cookie --user --passwd --password --secret --credentials";
    AUTH_FLAGS.split_ascii_whitespace().any(|flag| {
        lower == flag
            || (lower.starts_with(flag) && lower.as_bytes().get(flag.len()) == Some(&b'='))
    }) || is_sensitive_token_word(tok)
        || is_credential_like_token(tok)
}

fn is_auth_header_or_scheme_value(tok: &str) -> bool {
    let trimmed = tok.trim();
    if trimmed.is_empty() {
        return false;
    }
    if is_credential_like_token(trimmed) {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    const WORDS: &str = "authorization bearer basic digest token oauth apikey api-key api_key \
        customscheme x-api-key x-auth-token cookie set-cookie";
    lower
        .split(|c: char| c == ':' || c == '=' || c.is_whitespace())
        .any(|part| in_word_list(WORDS, part))
}

fn is_safe_post_wrapper_executable(exe: &str) -> bool {
    let base = exe.strip_prefix("./").unwrap_or(exe);
    !is_sensitive_token_word(base) && !is_credential_like_token(base) && is_safe_executable(base)
}

fn normalize_executable(tok: &str) -> Option<String> {
    if tok.is_empty() || tok.chars().any(char::is_whitespace) {
        return None;
    }
    if tok.contains("://") || tok.contains("..") || tok.contains("//") || tok.ends_with('/') {
        return None;
    }
    if tok.contains(|c| {
        matches!(
            c,
            ':' | '@'
                | '='
                | '?'
                | '#'
                | '$'
                | '\''
                | '"'
                | '`'
                | '\\'
                | ';'
                | '|'
                | '&'
                | '<'
                | '>'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '!'
                | '*'
                | '%'
                | ','
                | '~'
        )
    }) {
        return None;
    }
    if tok.starts_with('-') {
        return None;
    }
    if let Some(rest) = tok.strip_prefix("./") {
        if rest.is_empty()
            || rest.contains('/')
            || !is_valid_exe_name(rest)
            || is_auth_scheme_word(rest)
            || is_sensitive_token_word(rest)
            || is_credential_like_token(rest)
            || !is_safe_executable(rest)
        {
            return None;
        }
        return Some(format!("./{rest}"));
    }
    if tok.starts_with('.') {
        return None;
    }
    let base = tok.rsplit('/').next().unwrap_or(tok);
    if !is_valid_exe_name(base)
        || is_auth_scheme_word(base)
        || is_sensitive_token_word(base)
        || is_credential_like_token(base)
        || !is_safe_executable(base)
    {
        return None;
    }
    Some(base.to_owned())
}

fn is_valid_exe_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    bytes.len() <= 64
        && first.is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}
