//! Reads cgroup v2 CPU quota limits on Linux.

/// Returns the tightest CPU quota, in CPUs, on this process's cgroup or any ancestor
/// cgroup (`cpu.max`), e.g. `4.0` under `CPUQuota=400%`. Returns `0.0` when unset or
/// unreadable.
pub fn cpu_quota() -> f64 {
    #[cfg(target_os = "linux")]
    {
        let Ok(membership) = std::fs::read_to_string("/proc/self/cgroup") else {
            return 0.0;
        };
        cgroup_quota(std::path::Path::new("/sys/fs/cgroup"), &membership)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0.0
    }
}

/// Reads `cpu.max` in the cgroup named by `membership` (the contents of
/// `/proc/self/cgroup`) under `root` and in every ancestor up to `root`, returning the
/// tightest quota in CPUs (`0.0` if none).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn cgroup_quota(root: &std::path::Path, membership: &str) -> f64 {
    let mut rel_path = "";
    for line in membership.split('\n') {
        if let Some(rest) = line.strip_prefix("0::") {
            rel_path = rest;
        }
    }
    if rel_path.is_empty() {
        return 0.0;
    }

    let cleaned = clean_cgroup_rel(rel_path);
    let mut cur = if cleaned.is_empty() {
        root.to_path_buf()
    } else {
        root.join(cleaned)
    };
    let mut tightest = 0.0_f64;

    while cur.starts_with(root) {
        let q = cpu_max(&cur.join("cpu.max"));
        if q > 0.0 && (tightest == 0.0 || q < tightest) {
            tightest = q;
        }
        if cur == root {
            break;
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent.to_path_buf();
    }
    tightest
}

#[cfg(any(target_os = "linux", test))]
fn clean_cgroup_rel(raw: &str) -> std::path::PathBuf {
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.trim().split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut out = std::path::PathBuf::new();
    for part in parts {
        out.push(part);
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn cpu_max(path: &std::path::Path) -> f64 {
    let Ok(data) = std::fs::read_to_string(path) else {
        return 0.0;
    };
    let mut fields = data.split_whitespace();
    let (Some(quota_str), Some(period_str), None) = (fields.next(), fields.next(), fields.next())
    else {
        return 0.0;
    };
    let Ok(quota) = quota_str.parse::<f64>() else {
        return 0.0;
    };
    let Ok(period) = period_str.parse::<f64>() else {
        return 0.0;
    };
    if !quota.is_finite() || !period.is_finite() || period <= 0.0 {
        return 0.0;
    }
    quota / period
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn cgroup_quota_reads_tightest_cpu_max_above_process() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let write = |rel: &str, content: &str| {
            let p = root.join(rel);
            fs::create_dir_all(&p).expect("mkdir");
            fs::write(p.join("cpu.max"), format!("{content}\n")).expect("write");
        };
        write("user.slice", "max 100000");
        write("user.slice/app.slice", "800000 100000");
        write("user.slice/app.slice/runner.service", "400000 100000");
        write(
            "user.slice/app.slice/runner.service/job.scope",
            "max 100000",
        );
        write("user.slice/app.slice/other.service", "max 100000");

        let cases = [
            ("0::/user.slice/app.slice/runner.service/job.scope\n", 4.0),
            ("0::/user.slice/app.slice/runner.service", 4.0),
            ("0::/user.slice/app.slice/other.service\n", 8.0),
            ("0::/user.slice\n", 0.0),
            ("12:cpu:/user.slice/app.slice\n", 0.0),
            ("", 0.0),
        ];
        for (membership, want) in cases {
            let got = cgroup_quota(root, membership);
            assert!(
                (got - want).abs() < f64::EPSILON,
                "{membership:?}: got {got}, want {want}"
            );
        }
    }
}
