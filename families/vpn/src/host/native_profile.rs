//! Native work VPN profile & root-helper host steps: `settings.json`, `helper.json`,
//! `client.conf` (with ustar tar extraction), and `sw-vpn-helper` Unix socket status.

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compute::ProcessRequest;

use crate::host::{NativeHostSteps, RootWork, StepError, write_private};
use crate::setup::StepReading;

pub(crate) const HELPER_INSTALL_DIR: &str = "/usr/local/libexec/sw-vpn";
pub(crate) const HELPER_LEGACY_DIR: &str = "/usr/local/libexec/forge-vpn-spike";
pub(crate) const LAUNCH_DAEMONS_DIR: &str = "/Library/LaunchDaemons";
const HELPER_DAEMON_PLIST_NAME: &str = "dev.fairlycertain.somewhere.vpn-helper.plist";
const HELPER_LEGACY_PLIST_NAME: &str = "com.legacy.somewhere-vpn-helper.plist";
pub(crate) const HELPER_DEFAULT_SOCKET: &str = "/var/run/sw-vpn-helper.sock";
const HELPER_MANAGEMENT_SOCKET: &str = "/var/run/sw-vpn-management.sock";
const HELPER_VERSION: u32 = 1;

pub(crate) const NATIVE_HOSTNAME: &str = "forge-gateway";
const NATIVE_SYNTHETIC_PREFIX: &str = "198.19.0.0/24";
const WORKVPN_DIRECTORY: &str = "/etc/sw-vpn";
const MAX_SOCKET_PATH: usize = 103;

pub(crate) const PROFILE_FILES: &[&str] = &[
    "ca.crt",
    "cert.crt",
    "key.key",
    "ta.key",
    "client.conf",
    "gateway.json",
];
pub(crate) const PROFILE_FILE_DIRECTIVES: &[&str] = &["ca", "cert", "key", "tls-auth"];

const ALLOWED_DIRECTIVES: &[&str] = &[
    "remote",
    "nobind",
    "persist-key",
    "pull",
    "tls-client",
    "remote-cert-tls",
    "auth",
    "cipher",
    "reneg-sec",
    "resolv-retry",
    "tls-cipher",
    "tls-version-min",
    "route-nopull",
    "auth-user-pass",
    "auth-nocache",
    "auth-retry",
    "data-ciphers",
    "data-ciphers-fallback",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeSettings {
    pub(crate) hostname: String,
    pub(crate) state_dir: String,
    pub(crate) helper: String,
    pub(crate) gateway: GatewayConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct GatewayConfig {
    pub(crate) username: String,
    pub(crate) routes: Vec<String>,
    pub(crate) dns_server: String,
    pub(crate) dns_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) proxy_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) direct_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) direct_dns_server: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) synthetic_prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HelperConfig {
    pub(crate) openvpn: String,
    pub(crate) profile: String,
    pub(crate) routes: Vec<String>,
    pub(crate) client_uid: u32,
    pub(crate) socket: String,
    pub(crate) management: String,
}

#[derive(Debug, Deserialize)]
struct HelperResponse {
    version: u32,
    #[serde(default)]
    error: String,
    #[serde(default)]
    build: String,
}

fn valid_hostname(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.first()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.last()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

pub(crate) fn load_native_settings(path: &Path) -> Result<NativeSettings, String> {
    let data = std::fs::read(path)
        .map_err(|e| format!("no native gateway settings at {}: {e}", path.display()))?;
    let s: NativeSettings = serde_json::from_slice(&data)
        .map_err(|e| format!("invalid native gateway settings: {e}"))?;
    if !valid_hostname(&s.hostname) {
        return Err("hostname must be a lower-case DNS label".into());
    }
    if !Path::new(&s.state_dir).is_absolute() {
        return Err("state_dir must be an absolute path".into());
    }
    let control = Path::new(&s.state_dir).join("control.sock");
    if control.to_string_lossy().len() > MAX_SOCKET_PATH {
        return Err(format!(
            "state_dir is too long for its control socket; keep it under {} characters",
            MAX_SOCKET_PATH - "/control.sock".len()
        ));
    }
    if !Path::new(&s.helper).is_absolute() {
        return Err("helper must be the absolute path of the root helper's socket".into());
    }
    if s.gateway.username.is_empty()
        || s.gateway.routes.is_empty()
        || s.gateway.dns_server.is_empty()
    {
        return Err("invalid native gateway configuration".into());
    }
    Ok(s)
}

pub(crate) fn check_profile(host: &NativeHostSteps) -> StepReading {
    let path = host.native_settings_path();
    match load_native_settings(&path) {
        Ok(_) => StepReading::holds(
            path.parent()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        ),
        Err(err) => StepReading::lacks(err),
    }
}

pub(crate) async fn fix_profile(host: &NativeHostSteps) -> Result<(), StepError> {
    let mut args = vec![
        "ssh".to_owned(),
        format!("root@{}", host.target),
        "tar".into(),
        "-C".into(),
        WORKVPN_DIRECTORY.into(),
        "-cf".into(),
        "-".into(),
    ];
    args.extend(PROFILE_FILES.iter().map(|s| (*s).to_owned()));
    let output = host
        .runner
        .run(ProcessRequest {
            program: "tailscale".into(),
            args,
            stdin: None,
            timeout: SignedDuration::from_mins(1),
            output_cap: 8 << 20,
        })
        .await
        .map_err(|e| {
            StepError::Failed(format!(
                "copy the profile from {}, which must be running: {e}",
                host.target
            ))
        })?;
    if output.status != 0 {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let line = stderr
            .lines()
            .map(str::trim)
            .rfind(|l| !l.is_empty())
            .unwrap_or("ssh failed");
        return Err(StepError::Failed(format!(
            "copy the profile from {}, which must be running: {line}",
            host.target
        )));
    }
    let files = parse_tar_archive(&output.stdout).map_err(StepError::Failed)?;
    let mut gateway: GatewayConfig = serde_json::from_slice(&files["gateway.json"])
        .map_err(|e| StepError::Failed(format!("the gateway's gateway.json: {e}")))?;
    let install_dir = host.helper_install_dir.to_string_lossy().into_owned();
    let conf = mac_profile(&files["client.conf"], &install_dir).map_err(StepError::Failed)?;
    let uid = host.local_uid().await?;
    let helper_socket = host.helper_socket.to_string_lossy().into_owned();
    let helper_cfg = HelperConfig {
        openvpn: format!("{install_dir}/openvpn"),
        profile: format!("{install_dir}/client.conf"),
        routes: gateway.routes.clone(),
        client_uid: uid,
        socket: helper_socket.clone(),
        management: HELPER_MANAGEMENT_SOCKET.into(),
    };
    gateway.synthetic_prefix = NATIVE_SYNTHETIC_PREFIX.into();
    let settings = NativeSettings {
        hostname: NATIVE_HOSTNAME.into(),
        state_dir: host.native_state_dir().to_string_lossy().into_owned(),
        helper: helper_socket,
        gateway,
    };
    let mut helper_json =
        serde_json::to_vec_pretty(&helper_cfg).map_err(|e| StepError::Failed(e.to_string()))?;
    helper_json.push(b'\n');
    let mut settings_json =
        serde_json::to_vec_pretty(&settings).map_err(|e| StepError::Failed(e.to_string()))?;
    settings_json.push(b'\n');

    let dir = host.native_profile_dir();
    write_private(&dir.join("client.conf"), &conf)?;
    write_private(&dir.join("helper.json"), &helper_json)?;
    write_private(&dir.join("settings.json"), &settings_json)?;
    for name in ["ca.crt", "cert.crt", "key.key", "ta.key"] {
        write_private(&dir.join(name), &files[name])?;
    }
    Ok(())
}

/// Parses a POSIX/ustar tar stream containing only `PROFILE_FILES` regular files <= 1 MiB.
pub(crate) fn parse_tar_archive(data: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut files = BTreeMap::new();
    let mut pos = 0;
    while pos + 512 <= data.len() {
        let header = &data[pos..pos + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&header[..name_end])
            .map_err(|_| "non-UTF8 entry in the gateway's profile archive".to_owned())?
            .trim_start_matches("./");
        let typeflag = header[156];
        let size_str = std::str::from_utf8(&header[124..136])
            .map_err(|_| "invalid size in the gateway's profile archive".to_owned())?
            .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
        let size = usize::from_str_radix(size_str, 8)
            .map_err(|_| "invalid size in the gateway's profile archive".to_owned())?;
        if (typeflag != b'0' && typeflag != 0) || !PROFILE_FILES.contains(&name) || size > (1 << 20)
        {
            return Err(format!(
                "unexpected entry {name:?} in the gateway's profile archive"
            ));
        }
        pos += 512;
        if pos + size > data.len() {
            return Err("truncated entry in the gateway's profile archive".into());
        }
        files.insert(name.to_owned(), data[pos..pos + size].to_vec());
        pos += (size + 511) & !511;
    }
    for &name in PROFILE_FILES {
        if files.get(name).is_none_or(Vec::is_empty) {
            return Err(format!("the gateway's profile has no {name}"));
        }
    }
    Ok(files)
}

pub(crate) fn mac_profile(conf: &[u8], dir: &str) -> Result<Vec<u8>, String> {
    if !Path::new(dir).is_absolute() || dir.contains([' ', '\t', '"', '\'', '\\']) {
        return Err("the profile folder must be an absolute path without spaces or quotes".into());
    }
    let text =
        std::str::from_utf8(conf).map_err(|_| "client.conf is not valid UTF-8".to_owned())?;
    let mut lines = Vec::new();
    for line in text.lines() {
        let mut fields: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        if fields.is_empty() {
            continue;
        }
        match fields[0].as_str() {
            "ca" | "cert" | "key" | "tls-auth" => {
                if fields.len() < 2 {
                    return Err(format!("{} has no file", fields[0]));
                }
                let Some(name) = fields[1].strip_prefix(&format!("{WORKVPN_DIRECTORY}/")) else {
                    return Err(format!("unexpected profile path {:?}", fields[1]));
                };
                if !PROFILE_FILES.contains(&name) {
                    return Err(format!("unexpected profile path {:?}", fields[1]));
                }
                fields[1] = format!("{dir}/{name}");
                lines.push(fields.join(" "));
            }
            "dev" | "dev-type" | "log" | "route" => {}
            "verb" => lines.push("verb 3".into()),
            other if ALLOWED_DIRECTIVES.contains(&other) => lines.push(fields.join(" ")),
            other => {
                return Err(format!(
                    "unexpected directive {other:?} in the gateway's profile"
                ));
            }
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    Ok(out.into_bytes())
}

fn call_helper_status(socket: &Path) -> Result<HelperResponse, String> {
    let mut stream = UnixStream::connect(socket)
        .map_err(|_| format!("the VPN helper is not running at {}", socket.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let req = json!({"version": HELPER_VERSION, "command": "status"});
    writeln!(stream, "{req}").map_err(|_| {
        "the VPN helper closed the connection; check that it runs for this user".to_owned()
    })?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).map_err(|_| {
        "the VPN helper closed the connection; check that it runs for this user".to_owned()
    })?;
    let resp: HelperResponse = serde_json::from_str(&line).map_err(|_| {
        "the VPN helper closed the connection; check that it runs for this user".to_owned()
    })?;
    if resp.version != HELPER_VERSION {
        return Err(format!(
            "the VPN helper speaks protocol {}, this client {HELPER_VERSION}; restart it from this build",
            resp.version
        ));
    }
    if !resp.error.is_empty() {
        return Err(resp.error);
    }
    Ok(resp)
}

fn short_commit(s: &str) -> &str {
    if s.len() > 7 { &s[..7] } else { s }
}

pub(crate) fn check_root_helper(host: &NativeHostSteps) -> StepReading {
    let settings = match load_native_settings(&host.native_settings_path()) {
        Ok(s) => s,
        Err(err) => return StepReading::lacks(err),
    };
    let state = match call_helper_status(Path::new(&settings.helper)) {
        Ok(s) => s,
        Err(_) => return StepReading::lacks("not running"),
    };
    let daemon_plist = host.launch_daemons_dir.join(HELPER_DAEMON_PLIST_NAME);
    let legacy_plist = host.launch_daemons_dir.join(HELPER_LEGACY_PLIST_NAME);
    let mut detail = format!("starts at boot; build {}", short_commit(&state.build));
    if !daemon_plist.exists() {
        if !legacy_plist.exists() {
            return StepReading::lacks(
                "started by hand; setup installs it to start at boot (stop the hand-started one first)",
            );
        }
        return StepReading::holds(format!(
            "starts at boot from {}; build {}",
            host.helper_legacy_dir.display(),
            short_commit(&state.build)
        ));
    }
    if let Some(want) = host.build_commit.as_deref().filter(|w| !w.is_empty())
        && state.build != want
    {
        detail.push_str(&format!(
            "; this forge is {}, so reinstall with sudo sw-vpn-helper install --from PROFILE_DIR when the VPN can drop",
            short_commit(want)
        ));
    }
    StepReading::holds(detail)
}

pub(crate) async fn root_root_helper(host: &NativeHostSteps) -> Result<RootWork, StepError> {
    let path = host.native_settings_path();
    let _ = load_native_settings(&path).map_err(StepError::Failed)?;
    if host.companion("sw-vpn-helper").is_none() {
        return Err(StepError::Failed(
            "no sw-vpn-helper beside forge or on PATH; make install-local installs it".into(),
        ));
    }
    let account = host.local_account().await?;
    Ok(RootWork {
        account,
        purpose: "Somewhere installs the work VPN's root helper in /usr/local/libexec/sw-vpn with a LaunchDaemon in /Library/LaunchDaemons, which starts it at boot: the native gateway needs root to open the VPN tunnel and set its routes.".into(),
    })
}
