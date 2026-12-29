//! Build memory ceiling, JVM/Node settings, and checksum plan helpers (`runtime/internal/build`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::fs;

/// Default headroom reserved outside build processes (MiB).
pub const DEFAULT_HEADROOM_MIB: i32 = 2048;

const GRADLE_BLOCK_BEGIN: &str =
    "# >>> forge build settings (written by forge; edit the host configuration instead) >>>";
const GRADLE_BLOCK_END: &str = "# <<< forge build settings <<<";

/// Computes build memory ceiling from machine RAM and headroom.
pub fn memory_ceiling_mib(machine_mib: i32, headroom_mib: i32) -> i32 {
    if machine_mib <= 0 {
        return 0;
    }
    (machine_mib - headroom_mib.max(0)).max(1024)
}

/// Derived JVM and Node build settings (`build.Settings`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildSettings {
    pub machine_mib: i32,
    pub ceiling_mib: i32,
}

impl BuildSettings {
    /// Derives settings for a machine with `machine_mib` RAM and `headroom_mib` reserve.
    pub fn for_machine(machine_mib: i32, headroom_mib: i32) -> Self {
        Self {
            machine_mib,
            ceiling_mib: memory_ceiling_mib(machine_mib, headroom_mib),
        }
    }

    /// JVM heap limit (half the ceiling, clamped to `[1024, 3072]` MiB).
    pub fn heap_mib(self) -> i32 {
        if self.ceiling_mib <= 0 {
            return 1536;
        }
        (self.ceiling_mib / 2).clamp(1024, 3072)
    }

    /// Gradle worker count (`2` at `>= 8 GiB`, otherwise `1`).
    pub fn workers(self) -> i32 {
        if self.machine_mib >= 8192 { 2 } else { 1 }
    }

    /// Node `--max-old-space-size` limit (half the ceiling, clamped to `[1024, 4096]` MiB).
    pub fn node_old_space_mib(self) -> i32 {
        if self.ceiling_mib <= 0 {
            return 2048;
        }
        (self.ceiling_mib / 2).clamp(1024, 4096)
    }

    /// `MAVEN_OPTS` string.
    pub fn maven_opts(self) -> String {
        format!("-Xmx{}m", self.heap_mib())
    }

    /// `NODE_OPTIONS` string.
    pub fn node_options(self) -> String {
        format!("--max-old-space-size={}", self.node_old_space_mib())
    }

    /// Renders the managed block for `~/.gradle/gradle.properties`.
    pub fn gradle_properties(self) -> String {
        let heap = self.heap_mib();
        [
            "org.gradle.daemon=false".to_owned(),
            format!(
                "org.gradle.jvmargs=-Xmx{heap}m -XX:MaxMetaspaceSize=512m -XX:+HeapDumpOnOutOfMemoryError"
            ),
            format!("org.gradle.workers.max={}", self.workers()),
            format!("kotlin.daemon.jvmargs=-Xmx{heap}m"),
            "org.gradle.internal.http.connectionTimeout=60000".to_owned(),
            "org.gradle.internal.http.socketTimeout=120000".to_owned(),
        ]
        .join("\n")
            + "\n"
    }

    /// Merges the managed Gradle properties block while preserving user lines.
    pub fn merge_gradle_properties(self, existing: &str) -> String {
        let mut content = strip_gradle_block(existing);
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(GRADLE_BLOCK_BEGIN);
        content.push('\n');
        content.push_str(&self.gradle_properties());
        content.push_str(GRADLE_BLOCK_END);
        content.push('\n');
        content
    }

    /// Writes `~/.gradle/gradle.properties` atomically if changed.
    pub fn write_gradle_properties(self, home: &Path) -> CoreResult<PathBuf> {
        let path = home.join(".gradle").join("gradle.properties");
        let existing = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(err) => return Err(CoreError::io(format!("read {}", path.display()), err)),
        };
        let next = self.merge_gradle_properties(&existing);
        if existing != next {
            fs::write_atomic(&path, next.as_bytes(), 0o600, 0o755)?;
        }
        Ok(path)
    }
}

fn strip_gradle_block(content: &str) -> String {
    let Some(start) = content.find(GRADLE_BLOCK_BEGIN) else {
        return content.to_owned();
    };
    let Some(rel_end) = content[start..].find(GRADLE_BLOCK_END) else {
        return content[..start].to_owned();
    };
    let rest = &content[start + rel_end + GRADLE_BLOCK_END.len()..];
    let rest = rest.strip_prefix('\n').unwrap_or(rest);
    format!("{}{rest}", &content[..start])
}

/// Verifies a SHA-256 checksum string matches `bytes`.
pub fn verify_checksum(bytes: &[u8], expected_sha256: &str) -> CoreResult<()> {
    let actual = fs::sha256_hex(bytes);
    if actual != expected_sha256 {
        return Err(CoreError::invalid(
            "SW_BUILD_CHECKSUM_MISMATCH",
            format!("checksum mismatch: expected {expected_sha256}, got {actual}"),
        ));
    }
    Ok(())
}
