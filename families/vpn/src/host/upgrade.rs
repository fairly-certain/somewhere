//! Cloud work VPN gateway daemon upgrade (`vpn.gateway.upgrade.v1`): validates the offered
//! Linux amd64 ELF binary, reads its Go build info (`vcs.revision`, `vcs.time`,
//! `vcs.modified`) without running it, compares against the running `sw-vpnd version`
//! over Tailscale SSH, and replaces the binary atomically with automatic rollback.

use std::path::Path;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::{Clock, ProcessRequest, ProcessRunner};

use crate::gateway::{Gateway, RemoteGateway};
use crate::host::{NativeHostSteps, StepError};
use crate::protocol::Health;
use crate::release::{
    EVIDENCE_KIND_GATEWAY_ROLLED_BACK, EVIDENCE_SCHEMA_VERSION, UpgradeEvidence, append_evidence,
    host_arch_name,
};

const UPGRADE_TIMEOUT: SignedDuration = SignedDuration::from_mins(5);

const UPGRADE_SCRIPT: &str = concat!(
    "set -eu; umask 077; d=/usr/local/sbin; t=$(mktemp $d/.sw-vpnd.XXXXXX); trap 'rm -f \"$t\"' EXIT\n",
    "cat > \"$t\"; chmod 0755 \"$t\"; \"$t\" rules >/dev/null\n",
    "cp -p $d/sw-vpnd $d/sw-vpnd.previous\n",
    "mv -f \"$t\" $d/sw-vpnd\n",
    "restore() { r=$(mktemp $d/.sw-vpnd.XXXXXX); cp -p $d/sw-vpnd.previous \"$r\"; mv -f \"$r\" $d/sw-vpnd; $d/sw-vpnd reconfigure || true; echo \"upgrade failed: $1; previous daemon restored\" >&2; exit 1; }\n",
    "$d/sw-vpnd reconfigure || restore \"reconfiguration failed\"\n",
    "sleep 3; systemctl is-active --quiet forge-vpn-dns.service forge-vpn-proxy.service || restore \"DNS or proxy service did not start\"\n",
    "$d/sw-vpnd rules",
);

const GO_BUILDINFO_MAGIC: &[u8] = b"\xff Go buildinf:";

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(crate) struct BuildInfo {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) version: String,
    #[serde(default)]
    pub(crate) commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) date: Option<Timestamp>,
    #[serde(default)]
    pub(crate) modified: bool,
}

impl BuildInfo {
    pub(crate) fn newer_than(&self, running: Option<&BuildInfo>) -> bool {
        let Some(running) = running else {
            return true;
        };
        if self.commit == running.commit {
            return self.modified && !running.modified;
        }
        match (self.date, running.date) {
            (Some(offered), Some(current)) => offered > current,
            _ => false,
        }
    }

    fn contract_json(&self) -> Value {
        let mut obj = json!({
            "commit": self.commit,
            "modified": self.modified,
        });
        if !self.version.is_empty() {
            obj["version"] = json!(self.version);
        }
        if let Some(date) = self.date {
            obj["date"] = json!(date.to_string());
        }
        obj
    }
}

/// Verifies that `data` is a 64-bit little-endian Linux x86_64 ELF binary.
pub(crate) fn check_daemon_elf(data: &[u8]) -> Result<(), String> {
    if data.len() < 20 || &data[0..4] != b"\x7fELF" {
        return Err("--daemon-binary must be a Linux amd64 sw-vpnd ELF binary".into());
    }
    let class = data[4];
    let endian = data[5];
    let machine = u16::from_le_bytes([data[18], data[19]]);
    if class != 2 || endian != 1 || machine != 62 {
        return Err("daemon binary architecture must be Linux amd64".into());
    }
    Ok(())
}

/// Reads Go 1.18+ embedded buildinfo (`\xff Go buildinf:` with inline varint strings) from
/// binary bytes without executing the binary.
pub(crate) fn read_go_build_info(data: &[u8]) -> Result<BuildInfo, String> {
    let mut offset = 0;
    while let Some(pos) = find_subslice(&data[offset..], GO_BUILDINFO_MAGIC) {
        let start = offset + pos;
        if start + 32 <= data.len() {
            let flags = data[start + 15];
            // Bit 1 (0x02) indicates inline varint-prefixed version and module info strings
            // introduced in Go 1.18.
            if flags & 0x02 != 0
                && let Some(info) = parse_inline_buildinfo(&data[start + 32..])
            {
                return Ok(info);
            }
        }
        offset = start + GO_BUILDINFO_MAGIC.len();
    }
    Err("cannot read Go build identity from binary".into())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn read_uvarint(mut slice: &[u8]) -> Option<(usize, &[u8])> {
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    for _ in 0..10 {
        let (&byte, rest) = slice.split_first()?;
        slice = rest;
        if byte < 0x80 {
            value |= u64::from(byte) << shift;
            return usize::try_from(value).ok().map(|v| (v, slice));
        }
        value |= u64::from(byte & 0x7f) << shift;
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn parse_inline_buildinfo(slice: &[u8]) -> Option<BuildInfo> {
    // First varint string: Go version string.
    let (ver_len, rest) = read_uvarint(slice)?;
    if ver_len > rest.len() {
        return None;
    }
    let rest = &rest[ver_len..];
    // Second varint string: module/build info lines.
    let (mod_len, rest) = read_uvarint(rest)?;
    if mod_len > rest.len() {
        return None;
    }
    let raw = std::str::from_utf8(&rest[..mod_len]).ok()?;
    let mut info = BuildInfo::default();
    for line in raw.lines() {
        let Some(setting) = line.strip_prefix("build\t") else {
            continue;
        };
        let Some((key, val)) = setting.split_once('=') else {
            continue;
        };
        match key {
            "vcs.revision" => info.commit = val.to_owned(),
            "vcs.time" => info.date = val.parse().ok(),
            "vcs.modified" => info.modified = val == "true",
            _ => {}
        }
    }
    if info.commit.is_empty() {
        return None;
    }
    Some(info)
}

const SIGNED_SWAP_SCRIPT: &str = concat!(
    "set -eu; umask 077; d=/usr/local/sbin; t=$(mktemp $d/.sw-vpnd.XXXXXX); trap 'rm -f \"$t\"' EXIT\n",
    "cat > \"$t\"; chmod 0755 \"$t\"; \"$t\" rules >/dev/null\n",
    "if [ -e $d/sw-vpnd ]; then cp -p $d/sw-vpnd $d/sw-vpnd.previous; fi\n",
    "mv -f \"$t\" $d/sw-vpnd\n",
    "$d/sw-vpnd reconfigure\n",
    "$d/sw-vpnd rules",
);

const ROLLBACK_SCRIPT: &str = concat!(
    "set -eu; umask 077; d=/usr/local/sbin\n",
    "test -x $d/sw-vpnd.previous || { echo \"no previous daemon to restore\" >&2; exit 1; }\n",
    "r=$(mktemp $d/.sw-vpnd.XXXXXX); trap 'rm -f \"$r\"' EXIT\n",
    "cp -p $d/sw-vpnd.previous \"$r\"; mv -f \"$r\" $d/sw-vpnd\n",
    "$d/sw-vpnd reconfigure\n",
    "$d/sw-vpnd rules",
);

pub(crate) const DEFAULT_HEALTH_TIMEOUT_MS: u64 = 5_000;

/// Request passed to [`run_signed_upgrade`].
pub(crate) struct SignedUpgradeRequest<'a> {
    pub(crate) target: &'a str,
    pub(crate) contract_version: u32,
    pub(crate) data: Vec<u8>,
    pub(crate) to_version: String,
    pub(crate) manifest_digest: String,
    pub(crate) health_timeout_ms: u64,
    pub(crate) evidence_path: Option<&'a Path>,
    pub(crate) now: Timestamp,
}

async fn run_ssh_script(
    runner: &dyn ProcessRunner,
    target: &str,
    script: &str,
    stdin: Option<Vec<u8>>,
) -> Result<(), String> {
    let output = runner
        .run(ProcessRequest {
            program: "tailscale".into(),
            args: vec![
                "ssh".into(),
                format!("root@{target}"),
                "sh".into(),
                "-c".into(),
                script.into(),
            ],
            stdin,
            timeout: UPGRADE_TIMEOUT,
            output_cap: 1 << 20,
        })
        .await
        .map_err(|e| e.to_string())?;
    if output.status != 0 {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let line = stderr
            .lines()
            .map(str::trim)
            .rfind(|l| !l.is_empty())
            .unwrap_or("gateway upgrade failed over Tailscale SSH");
        return Err(line.chars().take(400).collect());
    }
    Ok(())
}

async fn verify_gateway_health(
    gateway: &Gateway,
    clock: &Arc<dyn Clock>,
    timeout_ms: u64,
) -> Result<Health, String> {
    let timeout_ms = timeout_ms.max(1);
    let step_ms = (timeout_ms / 4).clamp(1, 200);
    let deadline = clock
        .now()
        .checked_add(SignedDuration::from_millis(
            i64::try_from(timeout_ms).unwrap_or(5_000),
        ))
        .unwrap_or_else(|_| clock.now());
    loop {
        let health = gateway.health().await;
        let problems = health.runtime_problems();
        if problems.is_empty() {
            return Ok(health);
        }
        let now = clock.now();
        if now >= deadline {
            return Err(format!(
                "gateway /v1/health verification failed within {timeout_ms}ms: {}",
                problems.join("; ")
            ));
        }
        let remaining_ms = now.duration_until(deadline).as_millis().max(1);
        let sleep_ms = i64::try_from(step_ms)
            .unwrap_or(200)
            .min(remaining_ms as i64);
        clock.sleep(SignedDuration::from_millis(sleep_ms)).await;
    }
}

pub(crate) async fn run_signed_rollback(
    runner: &Arc<dyn ProcessRunner>,
    gateway: Option<&Gateway>,
    clock: &Arc<dyn Clock>,
    target: &str,
    contract_version: u32,
    health_timeout_ms: u64,
) -> Result<Value, StepError> {
    run_ssh_script(runner.as_ref(), target, ROLLBACK_SCRIPT, None)
        .await
        .map_err(StepError::Failed)?;
    let fallback = Gateway::Remote(RemoteGateway {
        target: target.to_owned(),
        runner: runner.clone(),
    });
    let gw = gateway.unwrap_or(&fallback);
    let health = verify_gateway_health(gw, clock, health_timeout_ms)
        .await
        .map_err(StepError::Failed)?;
    Ok(json!({
        "contract_version": contract_version,
        "target": target,
        "rolled_back": true,
        "upgraded": false,
        "restored": true,
        "health": health.contract(),
        "reason": "The previous gateway daemon was restored and passed /v1/health verification.",
    }))
}

pub(crate) async fn run_signed_upgrade(
    runner: &Arc<dyn ProcessRunner>,
    gateway: Option<&Gateway>,
    clock: &Arc<dyn Clock>,
    req: SignedUpgradeRequest<'_>,
) -> Result<Value, StepError> {
    let fallback = Gateway::Remote(RemoteGateway {
        target: req.target.to_owned(),
        runner: runner.clone(),
    });
    let gw = gateway.unwrap_or(&fallback);
    let remote = match gw {
        Gateway::Remote(r) => r.clone(),
        Gateway::Native(_) => RemoteGateway {
            target: req.target.to_owned(),
            runner: runner.clone(),
        },
    };
    let running_val = remote.version().await;
    let from_version = running_val
        .as_ref()
        .and_then(|v| {
            v.get("version")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| v.get("commit").and_then(Value::as_str))
        })
        .unwrap_or("unknown")
        .to_owned();

    let failure = match run_ssh_script(
        runner.as_ref(),
        req.target,
        SIGNED_SWAP_SCRIPT,
        Some(req.data),
    )
    .await
    {
        Ok(()) => match verify_gateway_health(gw, clock, req.health_timeout_ms).await {
            Ok(health) => {
                return Ok(json!({
                    "contract_version": req.contract_version,
                    "target": req.target,
                    "from_version": from_version,
                    "to_version": req.to_version,
                    "manifest_digest": req.manifest_digest,
                    "upgraded": true,
                    "rolled_back": false,
                    "health": health.contract(),
                    "reason": "The gateway daemon was verified, swapped, reconfigured, and passed /v1/health.",
                }));
            }
            Err(why) => why,
        },
        Err(why) => why,
    };

    let rollback_cmd_ok = run_ssh_script(runner.as_ref(), req.target, ROLLBACK_SCRIPT, None).await;
    let restored_health_ok = if rollback_cmd_ok.is_ok() {
        verify_gateway_health(gw, clock, req.health_timeout_ms)
            .await
            .is_ok()
    } else {
        false
    };
    let rollback_ok = rollback_cmd_ok.is_ok() && restored_health_ok;
    let detail = match rollback_cmd_ok {
        Ok(()) => {
            format!("{failure}; previous daemon restored (restored_health_ok={restored_health_ok})")
        }
        Err(ref rb_err) => format!("{failure}; rollback failed: {rb_err}"),
    };
    if let Some(path) = req.evidence_path {
        let packet = UpgradeEvidence {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            kind: EVIDENCE_KIND_GATEWAY_ROLLED_BACK.to_owned(),
            timestamp: req.now.to_string(),
            host_os: std::env::consts::OS.to_owned(),
            host_arch: host_arch_name().to_owned(),
            from_version,
            to_version: req.to_version,
            manifest_digest: req.manifest_digest,
            reason_code: crate::reason::SW_VPN_UPGRADE.as_str().to_owned(),
            summary: format!(
                "gateway.upgrade.v1 rolled back on {} after failure: {failure}",
                req.target
            ),
            detail: detail.clone(),
            rollback_target: "/usr/local/sbin/sw-vpnd.previous".to_owned(),
            rollback_ok,
            target: Some(req.target.to_owned()),
            boot_id: None,
        };
        let _ = append_evidence(path, &packet);
    }
    Err(StepError::Failed(detail))
}

pub(crate) async fn upgrade_gateway(
    host: &NativeHostSteps,
    binary: &str,
) -> Result<Value, StepError> {
    let path = Path::new(binary);
    let data =
        std::fs::read(path).map_err(|e| StepError::Failed(format!("{}: {e}", path.display())))?;
    check_daemon_elf(&data).map_err(StepError::Failed)?;
    let offered = read_go_build_info(&data)
        .map_err(|e| StepError::Failed(format!("cannot tell whether {binary} is newer: {e}")))?;

    let remote = RemoteGateway {
        target: host.target.clone(),
        runner: host.runner.clone(),
    };
    let running: Option<BuildInfo> = remote
        .version()
        .await
        .and_then(|v| serde_json::from_value::<BuildInfo>(v).ok())
        .filter(|b| !b.commit.is_empty());

    let newer = offered.newer_than(running.as_ref());
    let mut result = json!({
        "contract_version": host.contract_version,
        "offered": offered.contract_json(),
        "newer": newer,
        "upgraded": false,
    });
    if let Some(running) = &running {
        result["running"] = running.contract_json();
    }
    if !newer {
        result["reason"] =
            json!("The running gateway daemon is the same build or newer, so it was kept.");
        return Ok(result);
    }

    let output = host
        .runner
        .run(ProcessRequest {
            program: "tailscale".into(),
            args: vec![
                "ssh".into(),
                format!("root@{}", host.target),
                "sh".into(),
                "-c".into(),
                UPGRADE_SCRIPT.into(),
            ],
            stdin: Some(data),
            timeout: UPGRADE_TIMEOUT,
            output_cap: 1 << 20,
        })
        .await
        .map_err(|e| StepError::Failed(e.to_string()))?;
    if output.status != 0 {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let line = stderr
            .lines()
            .map(str::trim)
            .rfind(|l| !l.is_empty())
            .unwrap_or("gateway upgrade failed over Tailscale SSH");
        return Err(StepError::Failed(line.chars().take(400).collect()));
    }
    result["upgraded"] = json!(true);
    result["reason"] = json!(
        "The gateway's DNS, proxy and page now run the new daemon, and the work VPN stayed up. The VPN control service picks it up at its next restart, which needs a fresh code."
    );
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_elf_with_buildinfo(lines: &str) -> Vec<u8> {
        let mut out = vec![0u8; 64];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[18..20].copy_from_slice(&62u16.to_le_bytes());
        out.extend_from_slice(GO_BUILDINFO_MAGIC);
        out.push(8); // ptr size
        out.push(0x02); // inline strings flag
        out.extend_from_slice(&[0u8; 16]);
        let ver = b"go1.26.0";
        out.push(ver.len() as u8);
        out.extend_from_slice(ver);
        let bytes = lines.as_bytes();
        // Encode length as uvarint.
        let mut n = bytes.len();
        while n >= 0x80 {
            out.push(((n & 0x7f) as u8) | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
        out.extend_from_slice(bytes);
        out
    }

    #[test]
    fn elf_and_go_buildinfo_decode_and_compare() {
        let data = synthetic_elf_with_buildinfo(
            "path\tgithub.com/fairly-certain/somewhere/cli/cmd/sw-vpnd\nbuild\tvcs.revision=abcdef1234567\nbuild\tvcs.time=2026-11-20T12:00:00Z\nbuild\tvcs.modified=false\n",
        );
        assert!(check_daemon_elf(&data).is_ok());
        let info = read_go_build_info(&data).expect("parsed");
        assert_eq!(info.commit, "abcdef1234567");
        assert!(!info.modified);
        assert!(info.newer_than(None));
        assert!(!info.newer_than(Some(&info)));
        let older = BuildInfo {
            commit: "0000000".into(),
            date: Some("2026-11-19T12:00:00Z".parse().unwrap()),
            ..BuildInfo::default()
        };
        assert!(info.newer_than(Some(&older)));
        assert!(!older.newer_than(Some(&info)));
    }
}
