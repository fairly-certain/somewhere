//! macOS `/etc/resolver` guards (`Step::ResolverGuards`). Matches
//! `cli/internal/runtimecli/vpn_helpers.go`.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use crate::gateway::Gateway;
use crate::host::{NativeHostSteps, RootWork, StepError};
use crate::protocol::Rules;
use crate::setup::StepReading;

pub(crate) const RESOLVER_MARKER: &str = "# Managed by Forge work VPN";

pub(crate) fn valid_suffix(suffix: &str) -> bool {
    let bytes = suffix.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 253
        && suffix.contains('.')
        && !suffix.contains("..")
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'.' || *b == b'-')
}

pub(crate) fn guard_files(rules: &Rules) -> Result<BTreeMap<String, String>, String> {
    if rules.dns_address.is_empty() {
        return Err("cannot find the gateway's DNS address; check that it is running".into());
    }
    let mut files = BTreeMap::new();
    for name in &rules.direct_domains {
        let server = if rules.direct_dns_server.is_empty() {
            "1.1.1.1"
        } else {
            &rules.direct_dns_server
        };
        files.insert(name.clone(), server.to_owned());
    }
    for name in &rules.proxy_domains {
        files.insert(name.clone(), rules.dns_address.clone());
    }
    if files.is_empty() {
        return Err("the gateway has no hostname rules to guard".into());
    }
    for (name, server) in &files {
        if !valid_suffix(name) || server.parse::<Ipv4Addr>().is_err() {
            return Err(format!(
                "guard {name:?} needs a lower-case DNS suffix and an IPv4 nameserver"
            ));
        }
    }
    Ok(files)
}

pub(crate) async fn check_resolver_guards(
    host: &NativeHostSteps,
    gateway: Option<&Gateway>,
) -> StepReading {
    let rules = match host.gateway_rules(gateway).await {
        Ok(rules) => rules,
        Err(err) => return StepReading::lacks(err.to_string()),
    };
    let files = match guard_files(&rules) {
        Ok(files) => files,
        Err(err) => return StepReading::lacks(err),
    };
    let mut differ = Vec::new();
    for (name, server) in &files {
        let path = host.resolver_dir.join(name);
        let matches = std::fs::read_to_string(&path)
            .is_ok_and(|content| content.contains(&format!("\nnameserver {server}\n")));
        if !matches {
            differ.push(name.as_str());
        }
    }
    if !differ.is_empty() {
        return StepReading::lacks(format!(
            "{} not guarded for {}",
            differ.join(", "),
            rules.dns_address
        ));
    }
    StepReading::holds(format!(
        "this Mac sends work names to {}",
        rules.dns_address
    ))
}

pub(crate) async fn root_resolver_guards(
    host: &NativeHostSteps,
    gateway: Option<&Gateway>,
) -> Result<RootWork, StepError> {
    let rules = host.gateway_rules(gateway).await?;
    let files = guard_files(&rules).map_err(StepError::Failed)?;
    for name in files.keys() {
        let path = host.resolver_dir.join(name);
        if let Ok(existing) = std::fs::read_to_string(&path)
            && !existing.starts_with(RESOLVER_MARKER)
        {
            return Err(StepError::Failed(format!(
                "{} exists and is not managed by Forge; leaving it unchanged",
                path.display()
            )));
        }
    }
    let account = host.local_account().await?;
    let names: Vec<&str> = files.keys().map(String::as_str).collect();
    Ok(RootWork {
        account,
        purpose: format!(
            "Forge writes resolver guards in /etc/resolver for {}, so this Mac sends work names to the gateway at {} and they fail rather than leak when it is unreachable; /etc/resolver belongs to root.",
            names.join(", "),
            rules.dns_address
        ),
    })
}
