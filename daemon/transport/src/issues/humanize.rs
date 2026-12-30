//! Human-first titles, plain details, remediation tags, and preserved technical context
//! for the `issues` View.

use super::signals::non_empty;

pub(super) struct HumanizedIssue {
    pub title: String,
    pub detail: String,
    pub hint: Option<String>,
    pub remediation: Option<String>,
    pub technical_detail: Option<String>,
}

pub(super) fn provider_display_name(instance: &str, kind: &str) -> String {
    let inst = instance.trim();
    let kind_lc = kind.trim().to_ascii_lowercase();
    if inst.eq_ignore_ascii_case("local") {
        return match kind_lc.as_str() {
            "firecracker" => "Local Firecracker".into(),
            "apple" => "Local macOS containers".into(),
            "docker" => "Local Docker".into(),
            _ => "Local".into(),
        };
    }
    match inst.to_ascii_lowercase().as_str() {
        "modal" => "Modal".into(),
        "boat" => "Boat".into(),
        "daytona" => "Daytona".into(),
        "firecracker" => "Firecracker".into(),
        "apple" => "macOS containers".into(),
        "docker" => "Docker".into(),
        _ => capitalize(inst),
    }
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

fn strip_exit_status_prefix(s: &str) -> Option<&str> {
    let rest = s.strip_prefix("exit status ")?;
    let (digits, after) = rest.split_once(": ")?;
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(after)
}

pub(super) fn strip_wrapper_prefixes(raw: &str) -> &str {
    const PREFIXES: [&str; 4] = [
        "the local instance's inventory is incomplete: ",
        "machine listing: ",
        "provider read failed: ",
        "error: ",
    ];
    let mut cur = raw.trim();
    loop {
        let lower = cur.to_ascii_lowercase();
        let mut stripped = None;
        for prefix in PREFIXES {
            if lower.starts_with(prefix) {
                stripped = Some(cur[prefix.len()..].trim());
                break;
            }
        }
        if stripped.is_none()
            && let Some(after) = strip_exit_status_prefix(&lower)
        {
            let consumed = lower.len() - after.len();
            stripped = Some(cur[consumed..].trim());
        }
        match stripped {
            Some(next) if !next.is_empty() => cur = next,
            _ => break,
        }
    }
    cur
}

fn has_token(haystack_lc: &str, needle: &str) -> bool {
    haystack_lc
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == needle)
}

pub(super) fn is_apple_container_stopped(instance: &str, kind: &str, raw_detail: &str) -> bool {
    let apple_identity = kind.eq_ignore_ascii_case("apple")
        || (kind.trim().is_empty() && instance.eq_ignore_ascii_case("local"));
    if !apple_identity {
        return false;
    }
    let raw_lc = raw_detail.to_ascii_lowercase();
    raw_lc.contains("container system start")
        || raw_lc.contains("apiserver is not running")
        || raw_lc.contains("not registered with launchd")
}

fn has_non_404_http_status(raw_lc: &str) -> bool {
    for prefix in ["http ", "status ", "returned "] {
        for (idx, _) in raw_lc.match_indices(prefix) {
            let rest = &raw_lc[idx + prefix.len()..];
            let code_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
            if code_len == 3 {
                let code = &rest[..3];
                if code.starts_with('5') || matches!(code, "401" | "403" | "429") {
                    return true;
                }
            }
        }
    }
    false
}

pub(super) fn is_bridge_outdated(raw_detail: &str) -> bool {
    raw_detail.contains("SW_BRIDGE_OUTDATED")
        || raw_detail.to_ascii_lowercase().contains("bridge_outdated")
}

pub(super) fn is_endpoint_404(raw_detail: &str) -> bool {
    let raw_lc = raw_detail.to_ascii_lowercase();
    if has_non_404_http_status(&raw_lc) || is_auth_failure(raw_detail) {
        return false;
    }
    raw_lc.contains("http 404")
        || raw_lc.contains("returned 404")
        || raw_lc.contains("status 404")
        || raw_lc.contains("404 not found")
        || (has_token(&raw_lc, "404")
            && (raw_lc.contains("not found")
                || raw_lc.contains("invalid function call")
                || raw_lc.contains("modal-http")))
}

pub(super) fn is_auth_failure(raw_detail: &str) -> bool {
    let raw_lc = raw_detail.to_ascii_lowercase();
    has_token(&raw_lc, "401")
        || has_token(&raw_lc, "403")
        || has_token(&raw_lc, "unauthorized")
        || has_token(&raw_lc, "forbidden")
        || (has_token(&raw_lc, "rejected")
            && (raw_lc.contains("token")
                || raw_lc.contains("key")
                || raw_lc.contains("auth")
                || raw_lc.contains("credential")))
        || raw_lc.contains("invalid token")
        || raw_lc.contains("missing token")
        || raw_lc.contains("expired token")
}

fn is_tailscale_auth_failure(raw_detail: &str, fix_hint: Option<&str>) -> bool {
    let detail_lc = raw_detail.to_ascii_lowercase();
    let fix_lc = fix_hint.unwrap_or("").to_ascii_lowercase();
    if detail_lc.contains("lan route")
        || detail_lc.contains("accept-routes")
        || detail_lc.contains("subnet route")
        || fix_lc.contains("accept-routes")
    {
        return false;
    }
    detail_lc.contains("login")
        || detail_lc.contains("key expired")
        || detail_lc.contains("key expires")
        || detail_lc.contains("re-authenticate")
        || fix_lc.contains("force-reauth")
}

pub(super) fn is_provider_availability_step(step: &str) -> bool {
    matches!(
        step.trim().to_ascii_lowercase().as_str(),
        "api" | "health" | "daemon" | "connectivity" | "reachability"
    )
}

pub(super) fn humanize_provider(
    instance: &str,
    kind: &str,
    health: &str,
    raw_detail: &str,
    peer_name: Option<&str>,
) -> HumanizedIssue {
    let raw_lc = raw_detail.to_ascii_lowercase();
    let technical_detail = non_empty(Some(raw_detail));

    if is_apple_container_stopped(instance, kind, raw_detail) {
        return match peer_name {
            Some(peer) => HumanizedIssue {
                title: format!("macOS containers on {peer} are off"),
                detail: format!(
                    "Apple's container service is stopped on {peer}. Local and cloud machines on other hosts are unaffected."
                ),
                hint: Some(format!("Run `container system start` on {peer}")),
                remediation: None,
                technical_detail,
            },
            None => HumanizedIssue {
                title: "Local macOS containers are off".into(),
                detail: "Apple's container service is stopped, so local Mac containers cannot be listed or started."
                    .into(),
                hint: Some("container system start".into()),
                remediation: Some("start_apple_container".into()),
                technical_detail,
            },
        };
    }

    let is_modal = instance.eq_ignore_ascii_case("modal")
        || kind.eq_ignore_ascii_case("modal")
        || raw_lc.contains("modal bridge")
        || raw_lc.contains("modal upstream target not found");
    if is_bridge_outdated(raw_detail) {
        let label = if is_modal {
            "Modal".to_owned()
        } else {
            provider_display_name(instance, kind)
        };
        let (title, remediation) = match peer_name {
            Some(peer) => (format!("{label} bridge on {peer} needs an upgrade"), None),
            None => (
                format!("{label} bridge needs an upgrade"),
                Some("open_compute".into()),
            ),
        };
        let (detail, hint) = if is_modal {
            (
                "The deployed Modal bridge is older than this daemon expects. Redeploy it from the somewhere-providers repository (`modal deploy providers/modal/bridge/app.py`) or upgrade the signed Blood bundle."
                    .into(),
                Some("modal deploy providers/modal/bridge/app.py".into()),
            )
        } else {
            let cleaned = strip_wrapper_prefixes(raw_detail);
            let detail = if cleaned.is_empty() {
                format!("The deployed {label} bridge is older than this daemon expects.")
            } else {
                cleaned.to_owned()
            };
            (detail, Some("sw provider list --refresh".into()))
        };
        return HumanizedIssue {
            title,
            detail,
            hint,
            remediation,
            technical_detail,
        };
    }

    if is_endpoint_404(raw_detail) {
        let label = if is_modal {
            "Modal".to_owned()
        } else {
            provider_display_name(instance, kind)
        };
        let (title, remediation) = match peer_name {
            Some(peer) => (
                format!("{label} provider on {peer} endpoint unreachable (404)"),
                None,
            ),
            None => (
                format!("{label} provider endpoint unreachable (404)"),
                Some("open_compute".into()),
            ),
        };
        let detail = if is_modal {
            "The configured Modal endpoint returned HTTP 404. Redeploy the Modal app or remove the provider from config.toml."
                .into()
        } else {
            format!(
                "The configured {label} endpoint returned HTTP 404. Check the provider URL or remove it from config.toml."
            )
        };
        return HumanizedIssue {
            title,
            detail,
            hint: Some("sw provider list --refresh".into()),
            remediation,
            technical_detail,
        };
    }

    if is_auth_failure(raw_detail) {
        let label = if is_modal {
            "Modal".to_owned()
        } else {
            provider_display_name(instance, kind)
        };
        let (title, remediation) = match peer_name {
            Some(peer) => (format!("{label} on {peer} authentication failed"), None),
            None => (
                format!("{label} authentication failed"),
                Some("open_compute".into()),
            ),
        };
        let cleaned = strip_wrapper_prefixes(raw_detail);
        let detail = if cleaned.is_empty() {
            format!("{label} rejected the configured credentials.")
        } else {
            cleaned.to_owned()
        };
        return HumanizedIssue {
            title,
            detail,
            hint: Some("sw provider list --refresh".into()),
            remediation,
            technical_detail,
        };
    }

    let label = provider_display_name(instance, kind);
    let health_word = {
        let h = health.trim().to_ascii_lowercase();
        if h.is_empty() {
            "unavailable".to_owned()
        } else {
            h
        }
    };
    let (title, remediation) = match peer_name {
        Some(peer) => (format!("{label} on {peer} {health_word}"), None),
        None => (
            format!("{label} provider {health_word}"),
            Some("open_compute".into()),
        ),
    };
    let cleaned = strip_wrapper_prefixes(raw_detail);
    let detail = if cleaned.is_empty() {
        format!("{label} is currently {health_word}.")
    } else {
        cleaned.to_owned()
    };
    HumanizedIssue {
        title,
        detail,
        hint: Some("sw provider list --refresh".into()),
        remediation,
        technical_detail,
    }
}

fn strip_version_suffix(cap: &str) -> &str {
    if let Some((stem, tail)) = cap.rsplit_once(".v")
        && !tail.is_empty()
        && tail.bytes().all(|b| b.is_ascii_digit())
    {
        stem
    } else {
        cap
    }
}

fn friendly_capability(cap: &str) -> String {
    if cap == sw_names::INVENTORY_POLL_V1 {
        return "inventory sync".into();
    }
    if cap == sw_kernel::COMPACT_CAPABILITY {
        return "log compaction".into();
    }
    match strip_version_suffix(cap) {
        "tickets.poll" => "ticket sync".into(),
        "gitlab.pipelines.observe" => "GitLab pipeline sync".into(),
        other => other.replace(['.', '_'], " "),
    }
}

pub(super) fn humanize_schedule(
    step: &str,
    instance: Option<&str>,
    last_message: Option<&str>,
    last_reason: Option<&str>,
    raw_detail: &str,
) -> HumanizedIssue {
    let raw_cap = step.strip_prefix("schedule:").unwrap_or(step);
    let raw_cap = raw_cap.split_once('@').map_or(raw_cap, |(c, _)| c);
    let (cap, embedded_inst) = match raw_cap.split_once(':') {
        Some((c, i)) => (c, (!i.trim().is_empty()).then_some(i.trim())),
        None => (raw_cap, None),
    };
    let inst = instance
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(embedded_inst);
    let title = match inst {
        Some(i) => format!("Background sync for {i} is failing"),
        None => format!("Background {} is failing", friendly_capability(cap)),
    };
    let detail = match non_empty(last_message) {
        Some(msg) => strip_wrapper_prefixes(&msg).to_owned(),
        None => {
            "Repeated background checks have failed. The daemon will retry automatically with backoff."
                .into()
        }
    };
    let technical_detail = {
        let mut parts = vec![cap.to_owned()];
        if let Some(d) = non_empty(Some(raw_detail)) {
            parts.push(d);
        }
        if let Some(r) = non_empty(last_reason)
            && !raw_detail.contains(&r)
        {
            parts.push(format!("reason: {r}"));
        }
        Some(parts.join(" — "))
    };
    HumanizedIssue {
        title,
        detail,
        hint: None,
        remediation: None,
        technical_detail,
    }
}

pub(super) fn humanize_readiness(
    subject: &str,
    step: &str,
    raw_detail: &str,
    fix_hint: Option<String>,
    row_instance: Option<&str>,
) -> (Option<String>, HumanizedIssue) {
    if subject == "daemon" && step == "tailscale" {
        let remediation = is_tailscale_auth_failure(raw_detail, fix_hint.as_deref())
            .then(|| "reauth_tailscale".into());
        return (
            None,
            HumanizedIssue {
                title: "Tailscale needs attention".into(),
                detail: strip_wrapper_prefixes(raw_detail).to_owned(),
                hint: fix_hint,
                remediation,
                technical_detail: non_empty(Some(raw_detail)),
            },
        );
    }
    if let Some(subj_inst) = subject.strip_prefix("machine:") {
        let inst = row_instance
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| (!subj_inst.trim().is_empty()).then_some(subj_inst.trim()));
        let inst_str = inst.unwrap_or("");
        if !is_provider_availability_step(step) {
            let label = if inst_str.is_empty() {
                "Provider".to_owned()
            } else {
                provider_display_name(inst_str, "")
            };
            return (
                inst.map(str::to_owned),
                HumanizedIssue {
                    title: format!("{label}: {step} check failed"),
                    detail: strip_wrapper_prefixes(raw_detail).to_owned(),
                    hint: fix_hint,
                    remediation: None,
                    technical_detail: non_empty(Some(raw_detail)),
                },
            );
        }
        if is_apple_container_stopped(inst_str, "", raw_detail)
            || is_bridge_outdated(raw_detail)
            || is_endpoint_404(raw_detail)
            || is_auth_failure(raw_detail)
        {
            let mut h = humanize_provider(inst_str, "", "unavailable", raw_detail, None);
            if h.hint.is_none() {
                h.hint = fix_hint;
            }
            return (inst.map(str::to_owned), h);
        }
        let label = if inst_str.is_empty() {
            "Provider".to_owned()
        } else {
            provider_display_name(inst_str, "")
        };
        return (
            inst.map(str::to_owned),
            HumanizedIssue {
                title: format!("{label} provider health check failed"),
                detail: strip_wrapper_prefixes(raw_detail).to_owned(),
                hint: fix_hint.or_else(|| Some("sw provider list --refresh".into())),
                remediation: Some("open_compute".into()),
                technical_detail: non_empty(Some(raw_detail)),
            },
        );
    }
    let title = if subject == "daemon" {
        capitalize(step)
    } else {
        format!("{}: {}", subject.replace(':', " "), step)
    };
    (
        None,
        HumanizedIssue {
            title,
            detail: raw_detail.to_owned(),
            hint: fix_hint,
            remediation: None,
            technical_detail: None,
        },
    )
}
