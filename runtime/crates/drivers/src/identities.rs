//! Native Linux isolated VM identity driver (`getent`, `groupadd`, `useradd`, `userdel`, `groupdel`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use sw_machined_core::error::{CoreError, CoreResult};
use sw_machined_core::fs::sha256_hex;
use sw_machined_core::process::{CommandRunner, CommandSpec};
use sw_machined_core::wire::HostIdentityRecord;

#[cfg(not(target_os = "linux"))]
use crate::traits::unsupported_linux;
use crate::traits::{
    AccountCleanupEvidence, IdentityDriver, identity_marker, identity_name_for_machine,
    valid_identity_name, valid_sha256,
};

/// Default inclusive range for isolated VM UID/GID allocation.
pub const IDENTITY_ID_MIN: u32 = 200_000;
/// Default inclusive upper bound for isolated VM UID/GID allocation.
pub const IDENTITY_ID_MAX: u32 = 299_999;

/// Native host identity driver backed by shadow-utils and `getent`.
#[derive(Debug, Clone)]
pub struct NativeIdentityDriver {
    runner: Arc<dyn CommandRunner>,
}

impl NativeIdentityDriver {
    /// Creates a new identity driver using `runner`.
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }

    fn run_bin(
        &self,
        path: &str,
        args: &[&str],
    ) -> CoreResult<sw_machined_core::process::CommandOutput> {
        let spec = CommandSpec::new(path)
            .args(args.iter().copied())
            .env("LC_ALL", "C")
            .timeout(Duration::from_secs(30));
        self.runner.run(&spec)
    }

    /// Looks up a single record via `/usr/bin/getent <database> <key>`.
    pub fn lookup(&self, database: &str, key: &str) -> CoreResult<Option<String>> {
        let out = self.run_bin("/usr/bin/getent", &[database, key])?;
        if !out.success {
            if out.code == 2 {
                return Ok(None);
            }
            return Err(CoreError::process(
                "SW_IDENTITY_LOOKUP",
                format!("getent {database} {key} failed with {}", out.code),
            ));
        }
        let value = String::from_utf8(out.stdout)
            .map_err(|err| CoreError::process("SW_IDENTITY_LOOKUP", format!("utf8: {err}")))?;
        let trimmed = value.strip_suffix('\n').unwrap_or(&value);
        if trimmed.is_empty() || trimmed.contains(['\r', '\n']) {
            return Err(CoreError::invalid(
                "SW_IDENTITY_AMBIGUOUS",
                format!("getent {database} {key} returned ambiguous records"),
            ));
        }
        Ok(Some(trimmed.to_owned()))
    }

    fn enumerate_ids(&self, database: &str, field_idx: usize) -> CoreResult<BTreeSet<u32>> {
        let out = self.run_bin("/usr/bin/getent", &[database])?;
        if !out.success {
            return Err(CoreError::process(
                "SW_IDENTITY_ENUMERATE",
                format!("getent {database} failed with {}", out.code),
            ));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut ids = BTreeSet::new();
        for line in text.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if let Some(raw) = fields.get(field_idx)
                && let Ok(id) = raw.parse::<u32>()
            {
                ids.insert(id);
            }
        }
        Ok(ids)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn allocate_impl(
        &self,
        machine_id: &str,
        preferred_uid: Option<u32>,
    ) -> CoreResult<(String, u32, u32)> {
        let name = identity_name_for_machine(machine_id)?;
        let used_uids = self.enumerate_ids("passwd", 2)?;
        let used_gids = self.enumerate_ids("group", 2)?;
        if let Some(pref) = preferred_uid
            && pref > 0
            && pref != u32::MAX
            && !used_uids.contains(&pref)
            && !used_gids.contains(&pref)
        {
            return Ok((name, pref, pref));
        }
        for candidate in IDENTITY_ID_MIN..=IDENTITY_ID_MAX {
            if !used_uids.contains(&candidate) && !used_gids.contains(&candidate) {
                return Ok((name, candidate, candidate));
            }
        }
        Err(CoreError::invalid(
            "SW_IDENTITY_EXHAUSTED",
            "no free isolated UID/GID available in allocation range",
        ))
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn inspect_impl(&self, identity: &HostIdentityRecord) -> CoreResult<Option<(u32, u32)>> {
        if !valid_identity_name(identity) {
            return Err(CoreError::invalid(
                "SW_IDENTITY_INVALID",
                format!("invalid host identity name {}", identity.name),
            ));
        }
        let Some(line) = self.lookup("passwd", &identity.name)? else {
            return Ok(None);
        };
        let fields: Vec<&str> = line.split(':').collect();
        let expected_marker = identity_marker(&identity.machine_id);
        if fields.len() != 7
            || fields[0] != identity.name
            || fields[1] != "x"
            || fields[4] != expected_marker
            || fields[5] != "/nonexistent"
            || fields[6] != "/usr/sbin/nologin"
        {
            return Err(CoreError::invalid(
                "SW_IDENTITY_MISMATCH",
                "host passwd entry differs from expected isolated account shape",
            ));
        }
        let uid: u32 = fields[2].parse().map_err(|_| {
            CoreError::invalid("SW_IDENTITY_INVALID", "invalid UID in passwd entry")
        })?;
        let gid: u32 = fields[3].parse().map_err(|_| {
            CoreError::invalid("SW_IDENTITY_INVALID", "invalid GID in passwd entry")
        })?;
        if uid == 0 || gid == 0 || uid == u32::MAX || gid == u32::MAX {
            return Err(CoreError::invalid(
                "SW_IDENTITY_INVALID",
                "isolated account cannot use privileged or overflow UID/GID",
            ));
        }
        let expected_group = format!("{}:x:{gid}:", identity.name);
        let group = self.lookup("group", &identity.name)?;
        if group.as_deref() != Some(expected_group.as_str()) {
            return Err(CoreError::invalid(
                "SW_IDENTITY_MISMATCH",
                "host group entry differs from isolated account",
            ));
        }
        if self.lookup("passwd", &uid.to_string())?.as_deref() != Some(line.as_str())
            || self.lookup("group", &gid.to_string())?.as_deref() != Some(expected_group.as_str())
        {
            return Err(CoreError::invalid(
                "SW_IDENTITY_ALIAS",
                "numeric UID/GID resolves to an alias account",
            ));
        }
        Ok(Some((uid, gid)))
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn ensure_impl(&self, identity: &HostIdentityRecord) -> CoreResult<()> {
        if !valid_identity_name(identity)
            || identity.uid == 0
            || identity.gid == 0
            || identity.uid == u32::MAX
            || identity.gid == u32::MAX
        {
            return Err(CoreError::invalid(
                "SW_IDENTITY_INVALID",
                "invalid host identity parameters",
            ));
        }
        if let Some((uid, gid)) = self.inspect_impl(identity)? {
            if uid == identity.uid && gid == identity.gid {
                return Ok(());
            }
            return Err(CoreError::invalid(
                "SW_IDENTITY_CONFLICT",
                "existing account UID/GID differs from requested identity",
            ));
        }
        let wanted_group = format!("{}:x:{}:", identity.name, identity.gid);
        match self.lookup("group", &identity.name)? {
            Some(existing) if existing != wanted_group => {
                return Err(CoreError::invalid(
                    "SW_IDENTITY_CONFLICT",
                    "existing group entry differs from requested identity",
                ));
            }
            Some(_) => {}
            None => {
                let gid_s = identity.gid.to_string();
                let out = self.run_bin(
                    "/usr/sbin/groupadd",
                    &["--system", "--gid", &gid_s, "--", &identity.name],
                )?;
                if !out.success {
                    return Err(CoreError::process(
                        "SW_IDENTITY_GROUPADD",
                        format!("groupadd failed with {}", out.code),
                    ));
                }
            }
        }
        let uid_s = identity.uid.to_string();
        let gid_s = identity.gid.to_string();
        let marker = identity_marker(&identity.machine_id);
        let out = self.run_bin(
            "/usr/sbin/useradd",
            &[
                "--system",
                "--no-user-group",
                "--uid",
                &uid_s,
                "--gid",
                &gid_s,
                "--no-create-home",
                "--home-dir",
                "/nonexistent",
                "--shell",
                "/usr/sbin/nologin",
                "--password",
                "!",
                "--comment",
                &marker,
                "--",
                &identity.name,
            ],
        )?;
        if !out.success {
            return Err(CoreError::process(
                "SW_IDENTITY_USERADD",
                format!("useradd failed with {}", out.code),
            ));
        }
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn review_cleanup_impl(
        &self,
        identity: &HostIdentityRecord,
    ) -> CoreResult<AccountCleanupEvidence> {
        if !valid_identity_name(identity) {
            return Err(CoreError::invalid(
                "SW_IDENTITY_INVALID",
                "invalid host identity name",
            ));
        }
        let mut ev = AccountCleanupEvidence {
            machine_id: identity.machine_id.clone(),
            name: identity.name.clone(),
            uid: identity.uid,
            gid: identity.gid,
            ..AccountCleanupEvidence::default()
        };
        if let Some(user_line) = self.lookup("passwd", &identity.name)? {
            let Some((uid, gid)) = self.inspect_impl(identity)? else {
                return Err(CoreError::invalid(
                    "SW_IDENTITY_MISMATCH",
                    "account disappeared during review",
                ));
            };
            if identity.uid != 0 && (uid != identity.uid || gid != identity.gid) {
                return Err(CoreError::invalid(
                    "SW_IDENTITY_MISMATCH",
                    "account UID/GID changed during review",
                ));
            }
            ev.uid = uid;
            ev.gid = gid;
            ev.user_sha256 = sha256_hex(user_line.as_bytes());
        }
        if let Some(group_line) = self.lookup("group", &identity.name)? {
            if ev.gid == 0 || group_line != format!("{}:x:{}:", identity.name, ev.gid) {
                return Err(CoreError::invalid(
                    "SW_IDENTITY_MISMATCH",
                    "group entry differs from reviewed account",
                ));
            }
            ev.group_sha256 = sha256_hex(group_line.as_bytes());
        }
        if let Some(shadow) = self.lookup("shadow", &identity.name)? {
            let fields: Vec<&str> = shadow.split(':').collect();
            if fields.len() != 9
                || fields[0] != identity.name
                || (fields[1] != "!" && fields[1] != "!!")
            {
                return Err(CoreError::invalid(
                    "SW_IDENTITY_SHADOW",
                    "shadow entry is not locked",
                ));
            }
            ev.shadow_sha256 = sha256_hex(shadow.as_bytes());
        }
        if let Some(gshadow) = self.lookup("gshadow", &identity.name)? {
            let fields: Vec<&str> = gshadow.split(':').collect();
            if fields.len() != 4
                || fields[0] != identity.name
                || (fields[1] != "!" && fields[1] != "*")
                || !fields[2].is_empty()
                || !fields[3].is_empty()
            {
                return Err(CoreError::invalid(
                    "SW_IDENTITY_GSHADOW",
                    "gshadow entry is not empty and locked",
                ));
            }
            ev.group_shadow_sha256 = sha256_hex(gshadow.as_bytes());
        }
        validate_cleanup_evidence(&ev)?;
        Ok(ev)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn remove_impl(
        &self,
        identity: &HostIdentityRecord,
        reviewed: &AccountCleanupEvidence,
    ) -> CoreResult<()> {
        validate_cleanup_evidence(reviewed)?;
        if identity.machine_id != reviewed.machine_id || identity.name != reviewed.name {
            return Err(CoreError::invalid(
                "SW_IDENTITY_MISMATCH",
                "cleanup evidence does not match target identity",
            ));
        }
        let current = self.review_cleanup_impl(identity)?;
        if !current.user_sha256.is_empty() {
            if current.user_sha256 != reviewed.user_sha256
                || current.shadow_sha256 != reviewed.shadow_sha256
            {
                return Err(CoreError::invalid(
                    "SW_IDENTITY_CHANGED",
                    "account changed after cleanup review",
                ));
            }
            let out = self.run_bin("/usr/sbin/userdel", &["--", &identity.name])?;
            if !out.success {
                return Err(CoreError::process(
                    "SW_IDENTITY_USERDEL",
                    format!("userdel failed with {}", out.code),
                ));
            }
        }
        if !current.group_sha256.is_empty() {
            if current.group_sha256 != reviewed.group_sha256
                || current.group_shadow_sha256 != reviewed.group_shadow_sha256
            {
                return Err(CoreError::invalid(
                    "SW_IDENTITY_CHANGED",
                    "group changed after cleanup review",
                ));
            }
            let out = self.run_bin("/usr/sbin/groupdel", &["--", &identity.name])?;
            if !out.success {
                return Err(CoreError::process(
                    "SW_IDENTITY_GROUPDEL",
                    format!("groupdel failed with {}", out.code),
                ));
            }
        }
        let after = self.review_cleanup_impl(identity)?;
        if !after.user_sha256.is_empty() || !after.group_sha256.is_empty() {
            return Err(CoreError::invalid(
                "SW_IDENTITY_REMAINS",
                "host account records remain after deletion",
            ));
        }
        Ok(())
    }
}

fn validate_cleanup_evidence(ev: &AccountCleanupEvidence) -> CoreResult<()> {
    for hash in [
        &ev.user_sha256,
        &ev.shadow_sha256,
        &ev.group_sha256,
        &ev.group_shadow_sha256,
    ] {
        if !hash.is_empty() && !valid_sha256(hash) {
            return Err(CoreError::invalid(
                "SW_IDENTITY_EVIDENCE",
                "invalid cleanup evidence digest",
            ));
        }
    }
    if ev.user_sha256.is_empty() != ev.shadow_sha256.is_empty()
        || ev.group_sha256.is_empty() != ev.group_shadow_sha256.is_empty()
    {
        return Err(CoreError::invalid(
            "SW_IDENTITY_EVIDENCE",
            "incomplete account cleanup fingerprint pair",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
impl IdentityDriver for NativeIdentityDriver {
    fn allocate_identity(
        &self,
        machine_id: &str,
        preferred_uid: Option<u32>,
    ) -> CoreResult<(String, u32, u32)> {
        self.allocate_impl(machine_id, preferred_uid)
    }

    fn inspect_identity(&self, identity: &HostIdentityRecord) -> CoreResult<Option<(u32, u32)>> {
        self.inspect_impl(identity)
    }

    fn ensure_identity(&self, identity: &HostIdentityRecord) -> CoreResult<()> {
        self.ensure_impl(identity)
    }

    fn review_cleanup(&self, identity: &HostIdentityRecord) -> CoreResult<AccountCleanupEvidence> {
        self.review_cleanup_impl(identity)
    }

    fn remove_identity(
        &self,
        identity: &HostIdentityRecord,
        reviewed: &AccountCleanupEvidence,
    ) -> CoreResult<()> {
        self.remove_impl(identity, reviewed)
    }
}

#[cfg(not(target_os = "linux"))]
impl IdentityDriver for NativeIdentityDriver {
    fn allocate_identity(&self, _: &str, _: Option<u32>) -> CoreResult<(String, u32, u32)> {
        unsupported_linux()
    }
    fn inspect_identity(&self, _: &HostIdentityRecord) -> CoreResult<Option<(u32, u32)>> {
        unsupported_linux()
    }
    fn ensure_identity(&self, _: &HostIdentityRecord) -> CoreResult<()> {
        unsupported_linux()
    }
    fn review_cleanup(&self, _: &HostIdentityRecord) -> CoreResult<AccountCleanupEvidence> {
        unsupported_linux()
    }
    fn remove_identity(
        &self,
        _: &HostIdentityRecord,
        _: &AccountCleanupEvidence,
    ) -> CoreResult<()> {
        unsupported_linux()
    }
}
