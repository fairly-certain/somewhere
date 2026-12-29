//! Machine shorthand rewriting, ticket/branch reference normalization, and Go duration parsing.

use std::sync::OnceLock;
use std::time::Duration;

use regex::Regex;

use crate::error::{CliError, CliResult};

fn digits_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]+$").unwrap_or_else(|_| unreachable!()))
}

fn ticket_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[Ii][Nn][Tt]-([0-9]+)$").unwrap_or_else(|_| unreachable!()))
}

fn branch_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$").unwrap_or_else(|_| unreachable!())
    })
}

/// Reports whether `value` is a safe Git branch or ref name passed as a command argument.
/// Rejects leading `-`, `..` ranges, `@{` reflog syntax, and `.lock` suffixes.
pub fn safe_branch(value: &str) -> bool {
    branch_re().is_match(value)
        && !value.contains("..")
        && !value.contains("@{")
        && !value.ends_with(".lock")
}

/// Expands a numeric ticket (`8920`) or ticket key (`INT-8920`) into its machine name (`int-8920`).
pub fn parse_machine_ref(value: &str) -> String {
    let trimmed = value.trim();
    if digits_re().is_match(trimmed) {
        return format!("int-{trimmed}");
    }
    if let Some(caps) = ticket_re().captures(trimmed)
        && let Some(num) = caps.get(1)
    {
        return format!("int-{}", num.as_str());
    }
    trimmed.to_ascii_lowercase()
}

/// Expands a numeric ticket (`8920`) or normalizes an `INT-<digits>` ticket key.
pub fn parse_ticket_ref(value: &str) -> String {
    let trimmed = value.trim();
    if digits_re().is_match(trimmed) {
        return format!("INT-{trimmed}");
    }
    if let Some(caps) = ticket_re().captures(trimmed)
        && let Some(num) = caps.get(1)
    {
        return format!("INT-{}", num.as_str());
    }
    trimmed.to_owned()
}

/// Reports whether a root argument can safely introduce the `run` shorthand
/// (`sw 8920 frontend dev` -> `sw run 8920 frontend dev`).
pub fn is_machine_shorthand(arg: &str) -> bool {
    let trimmed = arg.trim();
    trimmed == "base" || digits_re().is_match(trimmed) || ticket_re().is_match(trimmed)
}

/// Expands `sw 8920 frontend dev` into `sw run 8920 frontend dev`.
/// Only checks `args[0]` so global flags remain unambiguous.
pub fn rewrite_shorthand(args: &[String]) -> Vec<String> {
    if let Some(first) = args.first()
        && is_machine_shorthand(first)
    {
        let mut out = Vec::with_capacity(args.len() + 1);
        out.push("run".to_owned());
        out.extend(args.iter().cloned());
        return out;
    }
    args.to_vec()
}

/// Parses either plain integer seconds (e.g. `"30"`) or Go-style duration syntax
/// (e.g. `"500ms"`, `"3s"`, `"1m30s"`, `"2h15m"`, `"100us"`, `"100µs"`, `"100ns"`).
pub fn parse_go_duration(raw: &str) -> CliResult<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(invalid_duration(raw, "duration cannot be empty"));
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    if s.starts_with('-') {
        return Err(invalid_duration(raw, "duration cannot be negative"));
    }
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let secs = s
            .parse::<u64>()
            .map_err(|_| invalid_duration(raw, "integer seconds overflow"))?;
        return Ok(Duration::from_secs(secs));
    }

    let mut total_nanos: u128 = 0;
    let mut rest = s;
    while !rest.is_empty() {
        let (whole, frac, after_num) = take_number(rest, raw)?;
        let (unit_nanos, after_unit) = take_unit(after_num, raw)?;
        let whole_nanos = (whole as u128)
            .checked_mul(unit_nanos)
            .ok_or_else(|| invalid_duration(raw, "duration overflows"))?;
        total_nanos = total_nanos
            .checked_add(whole_nanos)
            .ok_or_else(|| invalid_duration(raw, "duration overflows"))?;
        if let Some((frac_val, frac_scale)) = frac {
            let frac_nanos = (frac_val as u128)
                .checked_mul(unit_nanos)
                .map(|v| v / (frac_scale as u128))
                .ok_or_else(|| invalid_duration(raw, "fractional duration overflows"))?;
            total_nanos = total_nanos
                .checked_add(frac_nanos)
                .ok_or_else(|| invalid_duration(raw, "duration overflows"))?;
        }
        rest = after_unit;
    }

    let secs = u64::try_from(total_nanos / 1_000_000_000)
        .map_err(|_| invalid_duration(raw, "duration exceeds maximum seconds"))?;
    let nanos = (total_nanos % 1_000_000_000) as u32;
    Ok(Duration::new(secs, nanos))
}

/// Parses integer seconds or a Go duration into whole seconds (rounding sub-second
/// non-zero remainders up to the next whole second so `"500ms"` yields `1`).
pub fn parse_duration_seconds(raw: &str) -> CliResult<u64> {
    let d = parse_go_duration(raw)?;
    if d.subsec_nanos() > 0 {
        d.as_secs()
            .checked_add(1)
            .ok_or_else(|| invalid_duration(raw, "duration seconds overflow"))
    } else {
        Ok(d.as_secs())
    }
}

type ParsedNumber<'a> = (u64, Option<(u64, u64)>, &'a str);

fn take_number<'a>(input: &'a str, raw: &str) -> CliResult<ParsedNumber<'a>> {
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let has_int = i > 0;
    let whole = if has_int {
        input[..i]
            .parse::<u64>()
            .map_err(|_| invalid_duration(raw, "number overflows"))?
    } else {
        0
    };
    let mut frac = None;
    let mut has_frac = false;
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let frac_start = i;
        let mut frac_val: u64 = 0;
        let mut frac_scale: u64 = 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            has_frac = true;
            if frac_scale < 1_000_000_000 {
                let d = u64::from(bytes[i] - b'0');
                frac_val = frac_val * 10 + d;
                frac_scale *= 10;
            }
            i += 1;
        }
        if i > frac_start {
            frac = Some((frac_val, frac_scale));
        }
    }
    if !has_int && !has_frac {
        return Err(invalid_duration(raw, "missing numeric value"));
    }
    Ok((whole, frac, &input[i..]))
}

fn take_unit<'a>(input: &'a str, raw: &str) -> CliResult<(u128, &'a str)> {
    let unit_end = input
        .find(|c: char| c.is_ascii_digit() || c == '.')
        .unwrap_or(input.len());
    let unit = &input[..unit_end];
    let nanos: u128 = match unit {
        "ns" => 1,
        "us" | "µs" | "μs" => 1_000,
        "ms" => 1_000_000,
        "s" => 1_000_000_000,
        "m" => 60 * 1_000_000_000,
        "h" => 3600 * 1_000_000_000,
        "" => return Err(invalid_duration(raw, "missing duration unit")),
        other => {
            return Err(invalid_duration(
                raw,
                &format!("unknown duration unit {other:?}"),
            ));
        }
    };
    Ok((nanos, &input[unit_end..]))
}

fn invalid_duration(raw: &str, detail: &str) -> CliError {
    CliError::new(
        "SW_DURATION_INVALID",
        format!("invalid duration {raw:?}: {detail}"),
    )
    .with_hint("Pass integer seconds (e.g. 30) or a Go duration (e.g. 500ms, 3s, 1m30s).")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_and_ticket_normalization() {
        assert_eq!(parse_machine_ref("8920"), "int-8920");
        assert_eq!(parse_machine_ref("INT-8920"), "int-8920");
        assert_eq!(parse_machine_ref("int-42"), "int-42");
        assert_eq!(parse_machine_ref("  Base "), "base");
        assert_eq!(parse_ticket_ref("8920"), "INT-8920");
        assert_eq!(parse_ticket_ref("int-8920"), "INT-8920");
        assert_eq!(parse_ticket_ref("other"), "other");
    }

    #[test]
    fn safe_branch_rejects_git_hazards() {
        assert!(safe_branch("feature/foo-1.2_bar"));
        assert!(!safe_branch("-rf"));
        assert!(!safe_branch("a..b"));
        assert!(!safe_branch("main@{1}"));
        assert!(!safe_branch("refs/heads/main.lock"));
        assert!(!safe_branch(""));
    }

    #[test]
    fn rewrite_shorthand_prepends_run_only_for_machine_refs() {
        let args = vec!["8920".into(), "frontend".into(), "dev".into()];
        assert_eq!(
            rewrite_shorthand(&args),
            vec!["run", "8920", "frontend", "dev"]
        );
        let base = vec!["base".into(), "test".into()];
        assert_eq!(rewrite_shorthand(&base), vec!["run", "base", "test"]);
        let ticket = vec!["INT-101".into(), "echo".into()];
        assert_eq!(rewrite_shorthand(&ticket), vec!["run", "INT-101", "echo"]);
        let flag = vec!["--output".into(), "json".into(), "8920".into()];
        assert_eq!(rewrite_shorthand(&flag), flag);
        let sub = vec!["status".into()];
        assert_eq!(rewrite_shorthand(&sub), sub);
    }

    #[test]
    fn parse_go_duration_accepts_seconds_and_compound_units() {
        assert_eq!(parse_go_duration("0").expect("0"), Duration::ZERO);
        assert_eq!(
            parse_go_duration("30").expect("30"),
            Duration::from_secs(30)
        );
        assert_eq!(
            parse_go_duration("500ms").expect("500ms"),
            Duration::from_millis(500)
        );
        assert_eq!(parse_go_duration("3s").expect("3s"), Duration::from_secs(3));
        assert_eq!(
            parse_go_duration("1m30s").expect("1m30s"),
            Duration::from_secs(90)
        );
        assert_eq!(
            parse_go_duration("1.5s").expect("1.5s"),
            Duration::from_millis(1500)
        );
        assert_eq!(
            parse_go_duration("2h1m500µs").expect("compound"),
            Duration::from_secs(7260) + Duration::from_micros(500)
        );
        assert_eq!(
            parse_go_duration("100us").expect("us"),
            Duration::from_micros(100)
        );
        assert_eq!(
            parse_go_duration("42ns").expect("ns"),
            Duration::from_nanos(42)
        );
        assert_eq!(parse_duration_seconds("500ms").expect("ceil"), 1);
        assert_eq!(parse_duration_seconds("3s").expect("exact"), 3);
        assert!(parse_go_duration("").is_err());
        assert!(parse_go_duration("-5s").is_err());
        assert!(parse_go_duration("10d").is_err());
        assert!(parse_go_duration("abc").is_err());
    }
}
