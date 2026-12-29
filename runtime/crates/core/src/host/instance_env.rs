//! Embedded instance environment configurator (`runtime/internal/instanceenv`).

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::fs;

/// Embedded `configure.py` guest configuration script.
pub const CONFIGURE_PY: &str = include_str!("../../assets/configure.py");

/// Public per-instance settings binding (`instanceenv.Binding`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceBinding {
    pub machine_id: String,
    pub root_id: String,
    pub root_guid: String,
    pub guest_boot_id: String,
    pub name: String,
    pub user: String,
    pub url_host: String,
    pub ssh_host: String,
    pub host_alias: String,
}

/// Guest acknowledgement receipt (`instanceenv.Receipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceEnvReceipt {
    pub binding: InstanceBinding,
    pub core_sha256: String,
    pub file_sha256: String,
    pub created: bool,
}

/// Request envelope sent to `configure.py`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceEnvRequest {
    pub binding: InstanceBinding,
    pub contents: String,
}

fn dns_label_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[a-z0-9][a-z0-9.-]{0,252}$")
            .unwrap_or_else(|err| unreachable!("static regex: {err}"))
    })
}

impl InstanceBinding {
    /// Validates required non-empty fields and DNS hostnames.
    pub fn validate(&self) -> CoreResult<()> {
        for (field, val) in [
            ("machine_id", &self.machine_id),
            ("root_id", &self.root_id),
            ("root_guid", &self.root_guid),
            ("guest_boot_id", &self.guest_boot_id),
            ("name", &self.name),
            ("user", &self.user),
            ("host_alias", &self.host_alias),
        ] {
            if val.is_empty() {
                return Err(CoreError::invalid(
                    "SW_INSTANCE_ENV_INVALID",
                    format!("instance binding {field} must not be empty"),
                ));
            }
        }
        if !dns_label_re().is_match(&self.url_host) || !dns_label_re().is_match(&self.ssh_host) {
            return Err(CoreError::invalid(
                "SW_INSTANCE_ENV_INVALID",
                "instance binding url_host and ssh_host must be valid lowercase hostnames",
            ));
        }
        Ok(())
    }

    /// Renders the canonical dotenv settings matching Go's `contents(b Binding)`.
    pub fn render_contents(&self) -> CoreResult<String> {
        self.validate()?;
        let fields = [
            ("SOMEWHERE_BACKEND", "firecracker"),
            ("SOMEWHERE_MACHINE", self.name.as_str()),
            ("SOMEWHERE_URL_HOST", self.url_host.as_str()),
            ("SOMEWHERE_SSH_HOST", self.ssh_host.as_str()),
            ("SOMEWHERE_HOST_ALIAS", self.host_alias.as_str()),
            ("SOMEWHERE_HOST_HOME", ""),
            ("SOMEWHERE_GUEST_USER", self.user.as_str()),
        ];
        let mut out = String::new();
        for (key, value) in fields {
            let quoted = serde_json::to_string(value)?;
            out.push_str(&format!("{key}={quoted}\n"));
        }
        Ok(out)
    }

    /// Builds the request envelope and its expected `core_sha256`.
    pub fn build_request(&self) -> CoreResult<(InstanceEnvRequest, String)> {
        let contents = self.render_contents()?;
        let core_sha256 = fs::sha256_hex(contents.as_bytes());
        Ok((
            InstanceEnvRequest {
                binding: self.clone(),
                contents,
            },
            core_sha256,
        ))
    }

    /// Verifies a guest acknowledgement receipt against this binding and expected core hash.
    pub fn verify_receipt(
        &self,
        receipt: &InstanceEnvReceipt,
        expected_core_sha256: &str,
    ) -> CoreResult<()> {
        let file_hex_ok = receipt.file_sha256.len() == 64
            && receipt
                .file_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if &receipt.binding != self || receipt.core_sha256 != expected_core_sha256 || !file_hex_ok {
            return Err(CoreError::invalid(
                "SW_INSTANCE_ENV_MISMATCH",
                "instance configuration acknowledgement belongs to another instance or settings",
            ));
        }
        Ok(())
    }
}
