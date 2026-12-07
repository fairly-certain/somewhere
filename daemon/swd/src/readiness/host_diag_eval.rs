//! Pure evaluation and clock-offset parsing for daemon host diagnostic readiness steps.

use jiff::Timestamp;
use serde_json::{Value, json};

use super::super::Reading;
use super::{HostDiagFacts, LINUX_SLEEP_TARGETS};

/// Warn when a Tailscale node key expires within 30 days.
const TAILSCALE_EXPIRY_WARN_SECS: i64 = 30 * 24 * 60 * 60;
/// Maximum tolerated absolute clock offset before TLS/AWS/OIDC signatures begin to fail.
const CLOCK_OFFSET_TOLERANCE_SECS: f64 = 1.0;

/// Parses a clock offset string (such as `"-5.880ms"`, `"0.0013 seconds slow of NTP time"`,
/// `"+0.002s"`, `"120us"`) into signed seconds.
pub(crate) fn parse_clock_offset_seconds(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let first = lower.split_whitespace().next()?;
    if let Ok(secs) = first.parse::<f64>()
        && secs.is_finite()
    {
        return Some(if lower.contains("slow") {
            -secs.abs()
        } else {
            secs
        });
    }
    let (num_str, scale) = if let Some(n) = first.strip_suffix("ms") {
        (n, 1e-3)
    } else if let Some(n) = first
        .strip_suffix("us")
        .or_else(|| first.strip_suffix("µs"))
    {
        (n, 1e-6)
    } else if let Some(n) = first.strip_suffix("ns") {
        (n, 1e-9)
    } else {
        (first.strip_suffix('s')?, 1.0)
    };
    let val = num_str.parse::<f64>().ok()?;
    val.is_finite().then_some(val * scale)
}

fn settings_fix(title: &str, command: &str) -> Value {
    json!({
        "kind": "settings",
        "title": title,
        "account": "daemon",
        "args": [command],
    })
}

/// Evaluates [`HostDiagFacts`] into daemon readiness [`Reading`] rows (`tailscale` when
/// installed, `clock sync`, and `power policy`). Pure and deterministic for unit testing.
pub(crate) fn evaluate_host_diag_readings(
    facts: &HostDiagFacts,
    has_local_running_vms: bool,
    now: Timestamp,
) -> Vec<Reading> {
    let mut out = Vec::with_capacity(3);
    if let Some(ts) = evaluate_tailscale(facts, now) {
        out.push(ts);
    }
    out.push(evaluate_clock(facts));
    out.push(evaluate_power(facts, has_local_running_vms));
    out
}

fn evaluate_tailscale(facts: &HostDiagFacts, now: Timestamp) -> Option<Reading> {
    if !facts.tailscale_present {
        return None;
    }
    if !facts.tailscale_status_read {
        return Some(Reading {
            step: "tailscale",
            holds: false,
            detail: "Tailscale CLI is installed, but daemon status could not be read.".into(),
            fix: Some(settings_fix("Inspect Tailscale status", "tailscale status")),
        });
    }
    if !facts
        .tailscale_backend_state
        .eq_ignore_ascii_case("Running")
    {
        let state = if facts.tailscale_backend_state.is_empty() {
            "unknown"
        } else {
            facts.tailscale_backend_state.as_str()
        };
        return Some(Reading {
            step: "tailscale",
            holds: false,
            detail: format!("Tailscale backend state is {state} (expected Running)."),
            fix: Some(settings_fix("Connect Tailscale", "tailscale up")),
        });
    }
    if let Some(expiry) = facts.tailscale_key_expiry {
        let remaining_secs = expiry.as_second() - now.as_second();
        let reauth_cmd = if facts.os == "macos" {
            "tailscale up --force-reauth"
        } else {
            "sudo tailscale up --force-reauth"
        };
        if remaining_secs <= 0 {
            return Some(Reading {
                step: "tailscale",
                holds: false,
                detail: format!("Tailscale node key expired at {expiry}."),
                fix: Some(settings_fix("Re-authenticate Tailscale", reauth_cmd)),
            });
        }
        if remaining_secs <= TAILSCALE_EXPIRY_WARN_SECS {
            let window = if remaining_secs < 86_400 {
                let hours = ((remaining_secs + 3_599) / 3_600).max(1);
                format!("{hours} hour(s)")
            } else {
                let days = (remaining_secs + 86_399) / 86_400;
                format!("{days} day(s)")
            };
            return Some(Reading {
                step: "tailscale",
                holds: false,
                detail: format!(
                    "Tailscale node key expires in {window} ({expiry}); re-authenticate or disable key expiry for unattended hosts."
                ),
                fix: Some(settings_fix("Re-authenticate Tailscale", reauth_cmd)),
            });
        }
    }
    let lan_hijacked = !facts.tailscale_exit_node
        && match facts.os.as_str() {
            "macos" => facts.lan_route_is_tailscale == Some(true),
            "linux" => facts.lan_route_interface.starts_with("tailscale"),
            _ => false,
        };
    if lan_hijacked {
        return Some(Reading {
            step: "tailscale",
            holds: false,
            detail: format!(
                "Default LAN route goes through Tailscale ({}) without an active exit node; local traffic may be hijacked.",
                facts.lan_route_interface
            ),
            fix: Some(settings_fix(
                "Disable Tailscale route acceptance",
                "tailscale set --accept-routes=false",
            )),
        });
    }
    let ver = if facts.tailscale_version.is_empty() {
        String::new()
    } else {
        format!(" (v{})", facts.tailscale_version)
    };
    let key_note = match (facts.tailscale_has_self, facts.tailscale_key_expiry) {
        (true, None) => "key expiry disabled".to_owned(),
        (_, Some(expiry)) => {
            let days = ((expiry.as_second() - now.as_second()) + 86_399) / 86_400;
            let date = expiry.to_string();
            let short_date = date.split('T').next().unwrap_or(date.as_str());
            format!("key valid for {days} day(s) (expires {short_date})")
        }
        (false, None) => "key healthy".to_owned(),
    };
    let exit_note = if facts.tailscale_exit_node {
        "; exit node active"
    } else {
        ""
    };
    Some(Reading::plain(
        "tailscale",
        true,
        format!("Tailscale running{ver}; {key_note} and default route normal{exit_note}."),
    ))
}

fn evaluate_clock(facts: &HostDiagFacts) -> Reading {
    if !facts.clock_probed {
        return Reading::plain(
            "clock sync",
            true,
            "No local NTP probe tool found; clock sync not verified.",
        );
    }
    let source = if facts.clock_source.is_empty() {
        "host NTP"
    } else {
        facts.clock_source.as_str()
    };
    let fix_cmd = if facts.os == "macos" {
        "sudo sntp -sS time.apple.com"
    } else {
        "sudo timedatectl set-ntp true"
    };
    let not_synced = facts.time_synced.eq_ignore_ascii_case("no")
        || facts
            .chrony_leap_status
            .to_ascii_lowercase()
            .contains("not synchroni");
    if not_synced {
        return Reading {
            step: "clock sync",
            holds: false,
            detail: format!(
                "System clock is not NTP-synchronized ({source}); TLS, AWS, and OIDC signatures may fail."
            ),
            fix: Some(settings_fix("Enable NTP clock synchronization", fix_cmd)),
        };
    }
    if let Some(secs) = parse_clock_offset_seconds(&facts.time_offset)
        && secs.abs() > CLOCK_OFFSET_TOLERANCE_SECS
    {
        return Reading {
            step: "clock sync",
            holds: false,
            detail: format!(
                "System clock offset is {secs:.3}s ({source}), exceeding the {CLOCK_OFFSET_TOLERANCE_SECS:.1}s tolerance."
            ),
            fix: Some(settings_fix("Resync system clock", fix_cmd)),
        };
    }
    let offset_note = if facts.time_offset.is_empty() {
        String::new()
    } else {
        format!(" (offset {})", facts.time_offset)
    };
    Reading::plain(
        "clock sync",
        true,
        format!("System clock synchronized via {source}{offset_note}."),
    )
}

fn evaluate_power(facts: &HostDiagFacts, has_local_running_vms: bool) -> Reading {
    if !facts.power_probed {
        return Reading::plain(
            "power policy",
            true,
            "Host power policy could not be read; sleep protection not verified.",
        );
    }
    if facts.os == "macos" {
        return match facts.ac_sleep {
            Some(0) => Reading::plain(
                "power policy",
                true,
                "macOS AC sleep is disabled (sleep 0); running local VMs will not be frozen by idle sleep.",
            ),
            Some(mins) if has_local_running_vms => Reading {
                step: "power policy",
                holds: false,
                detail: format!(
                    "macOS AC sleep is set to {mins} min while local machine(s) are running; idle sleep can freeze running VMs."
                ),
                fix: Some(settings_fix(
                    "Disable AC sleep for VM host",
                    "sudo pmset -c sleep 0",
                )),
            },
            Some(mins) => Reading::plain(
                "power policy",
                true,
                format!(
                    "macOS AC sleep is set to {mins} min; run `sudo pmset -c sleep 0` before leaving local VMs running unattended."
                ),
            ),
            None => Reading::plain(
                "power policy",
                true,
                "macOS AC sleep setting could not be parsed.",
            ),
        };
    }

    let unmasked: Vec<&str> = LINUX_SLEEP_TARGETS
        .iter()
        .copied()
        .filter(|t| {
            facts
                .sleep_targets
                .get(*t)
                .is_some_and(|state| state != "masked" && state != "masked-runtime")
        })
        .collect();
    let idle_suspends = matches!(
        facts.logind_idle_action.to_ascii_lowercase().as_str(),
        "suspend" | "hibernate" | "hybrid-sleep" | "suspend-then-hibernate"
    );

    if unmasked.is_empty() && !idle_suspends {
        return Reading::plain(
            "power policy",
            true,
            "System sleep targets are masked and logind idle suspend is off.",
        );
    }

    let summary = if !unmasked.is_empty() {
        format!("unmasked targets: {}", unmasked.join(", "))
    } else {
        format!("logind IdleAction={}", facts.logind_idle_action)
    };
    if has_local_running_vms {
        Reading {
            step: "power policy",
            holds: false,
            detail: format!(
                "Host sleep/suspend is enabled ({summary}) while local machine(s) are running; idle sleep can freeze running VMs."
            ),
            fix: Some(settings_fix(
                "Mask systemd sleep targets",
                "sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target",
            )),
        }
    } else {
        Reading::plain(
            "power policy",
            true,
            format!(
                "Host sleep/suspend is enabled ({summary}); mask sleep targets if you leave local VMs running unattended."
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn ts(s: &str) -> Timestamp {
        s.parse().expect("valid timestamp")
    }

    #[test]
    fn parses_clock_offset_formats() {
        assert!((parse_clock_offset_seconds("-5.880ms").unwrap() - (-0.00588)).abs() < 1e-9);
        assert!((parse_clock_offset_seconds("+0.0013s").unwrap() - 0.0013).abs() < 1e-9);
        assert!(
            (parse_clock_offset_seconds("0.000421 seconds slow of NTP time").unwrap()
                - (-0.000421))
                .abs()
                < 1e-9
        );
        assert!(
            (parse_clock_offset_seconds("2.500 seconds fast of NTP time").unwrap() - 2.5).abs()
                < 1e-9
        );
        assert!((parse_clock_offset_seconds("250us").unwrap() - 0.00025).abs() < 1e-9);
        assert_eq!(parse_clock_offset_seconds(""), None);
    }

    #[test]
    fn evaluates_tailscale_expiry_and_route_hijack() {
        let now = ts("2026-12-07T12:00:00Z");

        let absent = HostDiagFacts {
            os: "linux".into(),
            ..HostDiagFacts::default()
        };
        assert!(evaluate_tailscale(&absent, now).is_none());

        let expiring = HostDiagFacts {
            os: "linux".into(),
            tailscale_present: true,
            tailscale_status_read: true,
            tailscale_backend_state: "Running".into(),
            tailscale_version: "1.82.0".into(),
            tailscale_key_expiry: Some(ts("2026-12-17T12:00:00Z")),
            ..HostDiagFacts::default()
        };
        let r = evaluate_tailscale(&expiring, now).expect("reading");
        assert!(!r.holds);
        assert!(r.detail.contains("10 day(s)"));
        assert_eq!(
            r.fix
                .as_ref()
                .and_then(|f| f.pointer("/args/0"))
                .and_then(Value::as_str),
            Some("sudo tailscale up --force-reauth")
        );

        let expiring_hours = HostDiagFacts {
            os: "macos".into(),
            tailscale_key_expiry: Some(ts("2026-12-08T02:00:00Z")),
            ..expiring.clone()
        };
        let r = evaluate_tailscale(&expiring_hours, now).expect("reading");
        assert!(!r.holds);
        assert!(r.detail.contains("14 hour(s)"));
        assert_eq!(
            r.fix
                .as_ref()
                .and_then(|f| f.pointer("/args/0"))
                .and_then(Value::as_str),
            Some("tailscale up --force-reauth")
        );

        let key_disabled = HostDiagFacts {
            os: "linux".into(),
            tailscale_present: true,
            tailscale_status_read: true,
            tailscale_has_self: true,
            tailscale_backend_state: "Running".into(),
            tailscale_version: "1.82.0".into(),
            tailscale_key_expiry: None,
            ..HostDiagFacts::default()
        };
        let r = evaluate_tailscale(&key_disabled, now).expect("reading");
        assert!(r.holds);
        assert!(r.detail.contains("key expiry disabled"), "{}", r.detail);

        let key_far = HostDiagFacts {
            tailscale_key_expiry: Some(ts("2027-04-01T12:00:00Z")),
            ..key_disabled
        };
        let r = evaluate_tailscale(&key_far, now).expect("reading");
        assert!(r.holds);
        assert!(
            r.detail
                .contains("key valid for 115 day(s) (expires 2027-04-01)"),
            "{}",
            r.detail
        );

        let hijack = HostDiagFacts {
            os: "linux".into(),
            tailscale_present: true,
            tailscale_status_read: true,
            tailscale_backend_state: "Running".into(),
            lan_route_interface: "tailscale0".into(),
            tailscale_exit_node: false,
            ..HostDiagFacts::default()
        };
        let r = evaluate_tailscale(&hijack, now).expect("reading");
        assert!(!r.holds);
        assert!(r.detail.contains("hijacked"));

        let exit_ok = HostDiagFacts {
            tailscale_exit_node: true,
            ..hijack
        };
        let r = evaluate_tailscale(&exit_ok, now).expect("reading");
        assert!(r.holds);
        assert!(r.detail.contains("exit node active"));
    }

    #[test]
    fn evaluates_clock_and_power_with_running_vms() {
        let now = ts("2026-12-07T12:00:00Z");
        let mut sleep_targets = BTreeMap::new();
        sleep_targets.insert("sleep.target".into(), "static".into());
        sleep_targets.insert("suspend.target".into(), "static".into());
        sleep_targets.insert("hibernate.target".into(), "masked".into());
        sleep_targets.insert("hybrid-sleep.target".into(), "masked".into());

        let facts = HostDiagFacts {
            os: "linux".into(),
            clock_probed: true,
            clock_source: "chrony".into(),
            time_synced: "yes".into(),
            time_offset: "2.350 seconds slow of NTP time".into(),
            power_probed: true,
            sleep_targets,
            ..HostDiagFacts::default()
        };

        let idle = evaluate_host_diag_readings(&facts, false, now);
        assert_eq!(idle.len(), 2);
        assert_eq!(idle[0].step, "clock sync");
        assert!(!idle[0].holds);
        assert_eq!(idle[1].step, "power policy");
        assert!(idle[1].holds);

        let active = evaluate_host_diag_readings(&facts, true, now);
        assert_eq!(active[1].step, "power policy");
        assert!(!active[1].holds);
        assert!(active[1].fix.is_some());
    }
}
