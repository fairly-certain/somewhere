//! `Host` header parsing, `Set-Cookie` parent-domain stripping, and optional `host=localhost`
//! header rewrites for the local web proxy.

use hyper::header::{self, HeaderMap, HeaderValue};

use super::proxy::MuxTarget;
use super::routes;

/// A validated `Host` header naming a local machine under `*.sw.localhost` or legacy `*.localhost`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedHost {
    pub(crate) machine: String,
    #[allow(dead_code)]
    pub(crate) realm: Option<String>,
    /// Normalized lowercase hostname without port or trailing dot (for `Set-Cookie` domain guard).
    pub(crate) hostname: String,
    #[allow(dead_code)]
    pub(crate) legacy: bool,
}

/// Normalizes a `Host` header value to a lowercase hostname without port or trailing dot.
pub(crate) fn normalize_host(host: &str) -> Option<String> {
    let host = host.trim();
    if host.is_empty() || host.starts_with('[') {
        return None;
    }
    let host = match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        Some(_) => return None,
        None => host,
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Returns true when `host` is bare `localhost` (with or without port/trailing dot).
pub(crate) fn is_bare_localhost(host: &str) -> bool {
    normalize_host(host).as_deref() == Some("localhost")
}

/// Parses a `Host` header for a direct guest-port listener:
/// - `<machine>.sw.localhost`
/// - `<machine>.<realm>.sw.localhost`
/// - `<machine>.localhost` (legacy alias)
pub(crate) fn parse_direct_host(host: &str) -> Option<ParsedHost> {
    let hostname = normalize_host(host)?;
    if hostname == "sw.localhost" {
        return None;
    }
    if let Some(prefix) = hostname.strip_suffix(".sw.localhost") {
        let mut labels = prefix.split('.');
        let machine = labels.next()?;
        let realm = labels.next();
        if labels.next().is_some() || !routes::machine_name(machine) {
            return None;
        }
        if let Some(r) = realm
            && !routes::machine_name(r)
        {
            return None;
        }
        return Some(ParsedHost {
            machine: machine.to_owned(),
            realm: realm.map(str::to_owned),
            hostname,
            legacy: false,
        });
    }
    let machine = hostname.strip_suffix(".localhost")?;
    if !routes::machine_name(machine) {
        return None;
    }
    let machine = machine.to_owned();
    Some(ParsedHost {
        machine,
        realm: None,
        hostname,
        legacy: true,
    })
}

/// Parses a `Host` header for the conflict-free loopback mux listener:
/// - `<service>--<machine>.sw.localhost`
/// - `<service>--<machine>.<realm>.sw.localhost`
/// - `<port>--<machine>.sw.localhost` (`port` in `1024..=65535`)
/// - `<port>--<machine>.<realm>.sw.localhost`
pub(crate) fn parse_mux_host(host: &str) -> Option<(ParsedHost, MuxTarget)> {
    let hostname = normalize_host(host)?;
    let prefix = hostname.strip_suffix(".sw.localhost")?;
    let mut labels = prefix.split('.');
    let first = labels.next()?;
    let realm = labels.next();
    if labels.next().is_some() {
        return None;
    }
    if let Some(r) = realm
        && !routes::machine_name(r)
    {
        return None;
    }
    let (selector, machine) = first.split_once("--")?;
    if !routes::machine_name(machine) {
        return None;
    }
    let target = if !selector.is_empty() && selector.bytes().all(|b| b.is_ascii_digit()) {
        let port = selector.parse::<u16>().ok().filter(|p| *p >= 1024)?;
        MuxTarget::Port(port)
    } else if routes::service_name(selector) {
        MuxTarget::Service(selector.to_owned())
    } else {
        return None;
    };
    Some((
        ParsedHost {
            machine: machine.to_owned(),
            realm: realm.map(str::to_owned),
            hostname,
            legacy: false,
        },
        target,
    ))
}

/// Strips any `Set-Cookie` `Domain` attribute broader than `request_hostname` (such as
/// `Domain=.sw.localhost` or `Domain=.acme.sw.localhost`) so sibling machines under the shared
/// `sw.localhost` eTLD+1 can never bleed cookies into one another. Returns how many `Set-Cookie`
/// headers were rewritten to host-only.
pub(crate) fn strip_broad_cookie_domains(headers: &mut HeaderMap, request_hostname: &str) -> usize {
    let mut rewritten: Vec<HeaderValue> = Vec::new();
    let mut stripped = 0usize;
    for value in headers.get_all(header::SET_COOKIE) {
        if let Ok(raw) = value.to_str()
            && let Some(clean) = sanitize_set_cookie(raw, request_hostname)
            && let Ok(clean_value) = HeaderValue::from_str(&clean)
        {
            rewritten.push(clean_value);
            stripped += 1;
            continue;
        }
        rewritten.push(value.clone());
    }
    if stripped > 0 {
        headers.remove(header::SET_COOKIE);
        for value in rewritten {
            headers.append(header::SET_COOKIE, value);
        }
    }
    stripped
}

/// Returns `Some(rewritten)` when a `Set-Cookie` header carries a `Domain` attribute broader than
/// `request_hostname`, stripping that attribute so the cookie becomes host-only.
fn sanitize_set_cookie(raw: &str, request_hostname: &str) -> Option<String> {
    let mut parts = raw.split(';');
    let pair = parts.next()?;
    let mut kept = vec![pair];
    let mut changed = false;
    for attr in parts {
        let drop = attr.split_once('=').is_some_and(|(name, val)| {
            if !name.trim().eq_ignore_ascii_case("domain") {
                return false;
            }
            let domain = val
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            !domain.is_empty() && domain != request_hostname
        });
        if drop {
            changed = true;
        } else {
            kept.push(attr);
        }
    }
    changed.then(|| kept.join(";"))
}

/// Rewrites `Host` and a matching browser `Origin` header to `localhost:<guest_port>` for
/// routes that declare `host=localhost`.
pub(crate) fn rewrite_request_for_localhost(
    headers: &mut HeaderMap,
    browser_host: &str,
    guest_port: u16,
) {
    let upstream_host = format!("localhost:{guest_port}");
    if let Ok(value) = HeaderValue::from_str(&upstream_host) {
        headers.insert(header::HOST, value);
    }
    let expected_origin = format!("http://{browser_host}");
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())
        && origin.eq_ignore_ascii_case(&expected_origin)
        && let Ok(value) = HeaderValue::from_str(&format!("http://{upstream_host}"))
    {
        headers.insert(header::ORIGIN, value);
    }
}

/// Rewrites an upstream `Location` redirect targeting `http://localhost:<guest_port>...` back to
/// `http://<browser_host>...` for routes that declare `host=localhost`.
pub(crate) fn rewrite_location_from_localhost(
    headers: &mut HeaderMap,
    browser_host: &str,
    guest_port: u16,
) {
    let Some(location) = headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return;
    };
    let prefix = format!("http://localhost:{guest_port}");
    let Some(rest) = location.get(..prefix.len()).and_then(|head| {
        head.eq_ignore_ascii_case(&prefix)
            .then(|| &location[prefix.len()..])
    }) else {
        return;
    };
    if !rest.is_empty()
        && !rest.starts_with('/')
        && !rest.starts_with('?')
        && !rest.starts_with('#')
    {
        return;
    }
    let rewritten = format!("http://{browser_host}{rest}");
    if let Ok(value) = HeaderValue::from_str(&rewritten) {
        headers.insert(header::LOCATION, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine_of(host: &str) -> Option<String> {
        parse_direct_host(host).map(|parsed| parsed.machine)
    }

    #[test]
    fn a_host_names_its_machine_with_or_without_a_port() {
        assert_eq!(
            machine_of("int-9327.sw.localhost:30000").as_deref(),
            Some("int-9327")
        );
        assert_eq!(
            machine_of("INT-9327.ACME.SW.LOCALHOST.").as_deref(),
            Some("int-9327")
        );
        assert_eq!(
            parse_direct_host("int-9327.acme.sw.localhost:30000"),
            Some(ParsedHost {
                machine: "int-9327".into(),
                realm: Some("acme".into()),
                hostname: "int-9327.acme.sw.localhost".into(),
                legacy: false,
            })
        );
        assert_eq!(
            machine_of("int-9327.localhost:30000").as_deref(),
            Some("int-9327")
        );
        assert_eq!(
            machine_of("INT-9327.localhost.").as_deref(),
            Some("int-9327")
        );
        assert_eq!(
            machine_of("int-9327.localhost").as_deref(),
            Some("int-9327")
        );
        assert_eq!(machine_of("sw.localhost:30000"), None);
        assert_eq!(machine_of("int-9327.forge.test:30000"), None);
        assert_eq!(machine_of("a.b.localhost:30000"), None);
        assert_eq!(machine_of("a.b.c.sw.localhost:30000"), None);
        assert_eq!(machine_of("localhost:30000"), None);
        assert_eq!(machine_of("[::1]:30000"), None);
        assert_eq!(machine_of("-bad.localhost"), None);
        assert_eq!(machine_of("-bad.sw.localhost"), None);
        assert_eq!(machine_of("int-1.-bad.sw.localhost"), None);
        assert_eq!(machine_of("int-1.sw.localhost:"), None);
        assert_eq!(machine_of("int-1.sw.localhost:abc"), None);
    }

    #[test]
    fn mux_hosts_parse_service_or_port_with_optional_realm() {
        assert_eq!(
            parse_mux_host("web--int-9327.sw.localhost:7480"),
            Some((
                ParsedHost {
                    machine: "int-9327".into(),
                    realm: None,
                    hostname: "web--int-9327.sw.localhost".into(),
                    legacy: false,
                },
                MuxTarget::Service("web".into()),
            ))
        );
        assert_eq!(
            parse_mux_host("30000--int-9327.acme.sw.localhost:7480"),
            Some((
                ParsedHost {
                    machine: "int-9327".into(),
                    realm: Some("acme".into()),
                    hostname: "30000--int-9327.acme.sw.localhost".into(),
                    legacy: false,
                },
                MuxTarget::Port(30000),
            ))
        );
        assert_eq!(parse_mux_host("80--int-9327.sw.localhost:7480"), None);
        assert_eq!(parse_mux_host("int-9327.sw.localhost:7480"), None);
        assert_eq!(parse_mux_host("web--int-9327.localhost:7480"), None);
        assert_eq!(
            parse_mux_host("Bad--int-9327.sw.localhost:7480"),
            Some((
                ParsedHost {
                    machine: "int-9327".into(),
                    realm: None,
                    hostname: "bad--int-9327.sw.localhost".into(),
                    legacy: false,
                },
                MuxTarget::Service("bad".into()),
            ))
        );
        assert_eq!(parse_mux_host("-bad--int-9327.sw.localhost:7480"), None);
        assert_eq!(parse_mux_host("web---bad.sw.localhost:7480"), None);
    }

    #[test]
    fn broad_set_cookie_domains_are_stripped_to_host_only() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static(
                "sid=abc; Path=/; Domain=.sw.localhost; HttpOnly; SameSite=Lax",
            ),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("realm=xyz; Domain=acme.sw.localhost; Secure"),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("exact=ok; Domain=int-1.acme.sw.localhost; Path=/"),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("hostonly=1; Path=/"),
        );
        let stripped = strip_broad_cookie_domains(&mut headers, "int-1.acme.sw.localhost");
        assert_eq!(stripped, 2);
        let values: Vec<&str> = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(
            values,
            vec![
                "sid=abc; Path=/; HttpOnly; SameSite=Lax",
                "realm=xyz; Secure",
                "exact=ok; Domain=int-1.acme.sw.localhost; Path=/",
                "hostonly=1; Path=/",
            ]
        );
    }
}
