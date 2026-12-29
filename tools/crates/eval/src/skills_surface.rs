//! Generated Agent Skills surface matching Go `internal/eval/agent.go` `SkillsSurface`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use serde::Deserialize;
use serde_json::Value;
use sw_tools_core::process::{CommandSpec, run_captured};

use crate::EvalError;
use crate::agent::{Surface, SurfaceError};
use crate::task::SURFACE_SKILLS;

const GENERATED_BY: &str = "sw skills generate";
const REFERENCES_DIR: &str = "references";
const TOOL_MCP_CALL: &str = "Bash(sw mcp call *)";
const TOOL_MCP_READ: &str = "Bash(sw mcp read *)";
const TOOL_MCP_EVIDENCE: &str = "Bash(sw mcp evidence *)";
const DEFAULT_CLI_BIN: &str = "sw";

/// One parsed generated skill directory.
#[derive(Debug, Clone, Default)]
pub struct SkillDoc {
    /// Directory name (skill slug).
    pub dir: String,
    /// `allowed-tools` entries declared in `SKILL.md` frontmatter.
    pub allowed_tools: Vec<String>,
    /// Frontmatter `metadata` map.
    pub metadata: BTreeMap<String, String>,
    /// Markdown body after closing `---`.
    pub body: String,
    /// Relative paths of files present inside the skill directory (e.g. `references/foo.md`).
    pub files: BTreeSet<String>,
}

impl SkillDoc {
    /// Reports whether this skill was generated from the daemon registry.
    pub fn generated(&self) -> bool {
        self.metadata
            .get("generated-by")
            .is_some_and(|v| v == GENERATED_BY)
    }
}

#[derive(Debug, Deserialize)]
struct Frontmatter {
    #[serde(default)]
    metadata: BTreeMap<String, String>,
    #[serde(default, rename = "allowed-tools")]
    allowed_tools: ToolList,
}

#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
enum ToolList {
    #[default]
    Empty,
    List(Vec<String>),
    Scalar(String),
}

impl ToolList {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::Empty => Vec::new(),
            Self::List(items) => items,
            Self::Scalar(s) => s.split_whitespace().map(str::to_owned).collect(),
        }
    }
}

/// Returns the repository's generated skills asset directory.
pub fn default_skills_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../clients/cli/pkg/assets/skills")
}

/// Loads every skill directory under `root`, failing loudly if the directory or any `SKILL.md`
/// cannot be read or parsed.
pub fn load_skills(root: &Path) -> Result<Vec<SkillDoc>, EvalError> {
    let entries = std::fs::read_dir(root)
        .map_err(|e| EvalError::Message(format!("read skills dir {}: {e}", root.display())))?;
    let mut skills = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            EvalError::Message(format!("read skills dir entry {}: {e}", root.display()))
        })?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let dir = entry.file_name().to_string_lossy().into_owned();
        let manifest_path = path.join("SKILL.md");
        let manifest = std::fs::read_to_string(&manifest_path)
            .map_err(|e| EvalError::Message(format!("read {}: {e}", manifest_path.display())))?;
        let (front_yaml, body) = split_frontmatter(&manifest)
            .map_err(|msg| EvalError::Message(format!("skill {dir}: {msg}")))?;
        let front: Frontmatter = serde_saphyr::from_str(front_yaml)
            .map_err(|e| EvalError::Message(format!("skill {dir}: parse frontmatter: {e}")))?;
        let mut files = BTreeSet::new();
        collect_rel_files(&path, &path, &mut files)?;
        skills.push(SkillDoc {
            dir,
            allowed_tools: front.allowed_tools.into_vec(),
            metadata: front.metadata,
            body: body.to_owned(),
            files,
        });
    }
    skills.sort_by(|a, b| a.dir.cmp(&b.dir));
    Ok(skills)
}

fn collect_rel_files(root: &Path, cur: &Path, out: &mut BTreeSet<String>) -> Result<(), EvalError> {
    let entries = std::fs::read_dir(cur)
        .map_err(|e| EvalError::Message(format!("read {}: {e}", cur.display())))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| EvalError::Message(format!("read {}: {e}", cur.display())))?;
        let path = entry.path();
        if path.is_dir() {
            collect_rel_files(root, &path, out)?;
        } else if let Ok(rel) = path.strip_prefix(root) {
            out.insert(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

fn split_frontmatter(raw: &str) -> Result<(&str, &str), &'static str> {
    let trimmed = raw
        .strip_prefix("---\n")
        .or_else(|| raw.strip_prefix("---\r\n"))
        .ok_or("SKILL.md must start with a --- frontmatter block")?;
    if let Some(pos) = trimmed.find("\n---\n") {
        Ok((&trimmed[..pos], &trimmed[pos + 5..]))
    } else if let Some(pos) = trimmed.find("\r\n---\r\n") {
        Ok((&trimmed[..pos], &trimmed[pos + 7..]))
    } else if let Some(front) = trimmed.strip_suffix("\n---") {
        Ok((front, ""))
    } else {
        Err("SKILL.md frontmatter is not closed with ---")
    }
}

/// Generated Agent Skills surface driving the real `sw` CLI via `run_captured`.
#[derive(Debug)]
pub struct SkillsSurface {
    skills: Vec<SkillDoc>,
    /// Optional load error retained so constructing a handle never swallows missing docs.
    load_error: Option<String>,
    /// CLI executable (`sw` by default).
    pub cli_bin: String,
    /// `HOME` directory pointing `.local/state/somewhere/sw-api.sock` at the scratch daemon.
    pub home: PathBuf,
    /// Delegation grant presented with `--delegation`.
    pub delegation: String,
    /// Optional cooperative cancellation flag passed into CLI subprocesses.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl SkillsSurface {
    /// Creates a `SkillsSurface` loading the generated skills from `clients/cli/pkg/assets/skills`
    /// and invoking `sw` with `HOME` set to `home`.
    pub fn new(home: impl Into<PathBuf>, delegation: impl Into<String>) -> Self {
        let (skills, load_error) = match load_skills(&default_skills_dir()) {
            Ok(list) => (list, None),
            Err(e) => (Vec::new(), Some(e.to_string())),
        };
        Self {
            skills,
            load_error,
            cli_bin: DEFAULT_CLI_BIN.to_owned(),
            home: home.into(),
            delegation: delegation.into(),
            cancel: None,
        }
    }

    /// Creates a `SkillsSurface` with explicit skill documents, CLI binary, and cancel flag.
    pub fn with_skills(
        skills: Vec<SkillDoc>,
        cli_bin: impl Into<String>,
        home: impl Into<PathBuf>,
        delegation: impl Into<String>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            skills,
            load_error: None,
            cli_bin: cli_bin.into(),
            home: home.into(),
            delegation: delegation.into(),
            cancel,
        }
    }

    /// Attaches a cooperative cancellation flag for CLI subprocess invocations.
    pub fn set_cancel(&mut self, cancel: Arc<AtomicBool>) {
        self.cancel = Some(cancel);
    }

    fn ensure_loaded(&self) -> Result<(), SurfaceError> {
        if let Some(err) = &self.load_error {
            return Err(SurfaceError::Other(err.clone()));
        }
        Ok(())
    }

    /// Reports whether any generated skill documents `capability` and allows `sw mcp call`.
    pub fn documented(&self, capability: &str) -> bool {
        let ref_path = format!("{REFERENCES_DIR}/{capability}.md");
        let heading = format!("\n### {capability}\n");
        self.skills.iter().any(|sk| {
            if !sk.generated() || !sk.allowed_tools.iter().any(|t| t == TOOL_MCP_CALL) {
                return false;
            }
            sk.files.contains(&ref_path) || sk.body.contains(&heading)
        })
    }

    /// Reports whether any generated skill allows `tool`.
    pub fn allows(&self, tool: &str) -> bool {
        self.skills
            .iter()
            .any(|sk| sk.generated() && sk.allowed_tools.iter().any(|t| t == tool))
    }

    fn run_cli(
        &self,
        args: &[String],
    ) -> Result<sw_tools_core::process::CommandOutput, SurfaceError> {
        let mut spec = CommandSpec::new(self.cli_bin.clone())
            .args(args.iter().cloned())
            .env("HOME", self.home.as_os_str());
        if let Some(flag) = &self.cancel {
            spec = spec.cancel(Arc::clone(flag));
        }
        run_captured(&spec).map_err(|e| SurfaceError::Other(format!("run {}: {e}", self.cli_bin)))
    }
}

impl Surface for SkillsSurface {
    fn name(&self) -> &'static str {
        SURFACE_SKILLS
    }

    fn call(
        &mut self,
        capability: &str,
        arguments: &Value,
        key: &str,
    ) -> Result<Value, SurfaceError> {
        self.ensure_loaded()?;
        if !self.documented(capability) {
            return Err(SurfaceError::NotOnSurface(format!(
                "no generated skill documents {capability} with sw mcp call"
            )));
        }
        let args_json =
            serde_json::to_string(arguments).map_err(|e| SurfaceError::Other(e.to_string()))?;
        let mut args = vec![
            "mcp".to_owned(),
            "call".to_owned(),
            capability.to_owned(),
            args_json,
            "--key".to_owned(),
            key.to_owned(),
        ];
        if !self.delegation.is_empty() {
            args.push("--delegation".to_owned());
            args.push(self.delegation.clone());
        }
        let output = self.run_cli(&args)?;
        // A tool error exits non-zero with the JSON tool result printed on stdout.
        if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&output.stdout) {
            return Ok(Value::Object(map));
        }
        if !output.success {
            let detail = output.stderr_trimmed();
            let msg = if detail.is_empty() {
                format!("sw mcp call exited with {}", output.code)
            } else {
                format!("sw mcp call exited with {}: {detail}", output.code)
            };
            return Err(SurfaceError::Unreachable(msg));
        }
        let shown = String::from_utf8_lossy(&output.stdout[..output.stdout.len().min(256)]);
        Err(SurfaceError::Other(format!(
            "sw mcp call printed no tool result: {shown:?}"
        )))
    }

    fn read(&self, uri: &str) -> Result<Vec<u8>, SurfaceError> {
        self.ensure_loaded()?;
        let (rest, query) = uri.split_once('?').unwrap_or((uri, ""));
        let params = parse_query(query)?;
        let mut args = if let Some(view) = rest.strip_prefix("sw://views/")
            && self.allows(TOOL_MCP_READ)
        {
            let mut v = vec!["mcp".to_owned(), "read".to_owned(), view.to_owned()];
            for (name, values) in params {
                for val in values {
                    v.push("--arg".to_owned());
                    v.push(format!("{name}={val}"));
                }
            }
            v
        } else if let Some(ev_ref) = rest.strip_prefix("sw://evidence/")
            && self.allows(TOOL_MCP_EVIDENCE)
        {
            let mut v = vec!["mcp".to_owned(), "evidence".to_owned(), ev_ref.to_owned()];
            if let Some(sel) = params
                .get("selector")
                .and_then(|vs| vs.first())
                .filter(|s| !s.is_empty())
            {
                v.push("--selector".to_owned());
                v.push(sel.clone());
            }
            v
        } else {
            return Err(SurfaceError::NotOnSurface(format!(
                "no generated skill allows a command that reads {uri}"
            )));
        };
        if !self.delegation.is_empty() {
            args.push("--delegation".to_owned());
            args.push(self.delegation.clone());
        }
        let output = self.run_cli(&args)?;
        if !output.success {
            let detail = output.stderr_trimmed();
            return Err(SurfaceError::Other(format!(
                "sw {}: exit {}: {detail}",
                args.join(" "),
                output.code
            )));
        }
        Ok(output.stdout)
    }
}

fn parse_query(query: &str) -> Result<BTreeMap<String, Vec<String>>, SurfaceError> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if query.is_empty() {
        return Ok(map);
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode(raw_k)?;
        let v = percent_decode(raw_v)?;
        map.entry(k).or_default().push(v);
    }
    Ok(map)
}

fn percent_decode(input: &str) -> Result<String, SurfaceError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(SurfaceError::Other(format!(
                        "invalid percent escape in query {input:?}"
                    )));
                }
                let hi = hex_val(bytes[i + 1]).ok_or_else(|| {
                    SurfaceError::Other(format!("invalid percent escape in query {input:?}"))
                })?;
                let lo = hex_val(bytes[i + 2]).ok_or_else(|| {
                    SurfaceError::Other(format!("invalid percent escape in query {input:?}"))
                })?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|e| SurfaceError::Other(format!("invalid UTF-8 in query: {e}")))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn loads_repo_generated_skills_and_checks_docs() {
        let skills = load_skills(&default_skills_dir()).expect("load repo skills");
        assert!(!skills.is_empty());
        let surface = SkillsSurface::with_skills(skills, "sw", "/tmp", "", None);
        assert!(surface.documented("machine.stop.v1"));
        assert!(surface.documented("claims.assert.v1"));
        assert!(!surface.documented("nonexistent.cap.v1"));
        assert!(surface.allows(TOOL_MCP_CALL));
        assert!(surface.allows(TOOL_MCP_READ));
        assert!(surface.allows(TOOL_MCP_EVIDENCE));
    }

    #[cfg(unix)]
    #[test]
    fn skills_surface_invokes_cli_with_expected_args_and_handles_tool_error_json() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().expect("tempdir");
        let log_path = tmp.path().join("args.log");
        let script_path = tmp.path().join("fake-sw.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nprintf 'HOME=%s\\n' \"$HOME\" >> '{}'\nif [ \"$2\" = \"call\" ]; then\n  printf '{{\"isError\":true,\"_meta\":{{\"dev.fairlycertain.somewhere/operation\":\"op_9\"}}}}\\n'\n  exit 1\nfi\nprintf '{{\"rows\":[]}}\\n'\n",
            log_path.display(),
            log_path.display()
        );
        std::fs::write(&script_path, script).expect("write script");
        let mut perms = std::fs::metadata(&script_path).expect("meta").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms).expect("chmod");

        let skill = SkillDoc {
            dir: "sw-test".to_owned(),
            allowed_tools: vec![
                TOOL_MCP_CALL.to_owned(),
                TOOL_MCP_READ.to_owned(),
                TOOL_MCP_EVIDENCE.to_owned(),
            ],
            metadata: BTreeMap::from([("generated-by".to_owned(), GENERATED_BY.to_owned())]),
            body: "\n### test.op.v1\n".to_owned(),
            files: BTreeSet::new(),
        };
        let home = tmp.path().join("fake-home");
        let mut surface = SkillsSurface::with_skills(
            vec![skill],
            script_path.to_string_lossy().into_owned(),
            &home,
            "dec_42",
            None,
        );

        let err = surface.call("missing.v1", &json!({}), "k1").unwrap_err();
        assert!(matches!(err, SurfaceError::NotOnSurface(_)));

        let res = surface
            .call("test.op.v1", &json!({"a": 1}), "k2")
            .expect("tool error JSON should return Ok");
        assert_eq!(res["isError"], true);
        assert_eq!(
            res["_meta"]["dev.fairlycertain.somewhere/operation"],
            "op_9"
        );

        let read_out = surface
            .read("sw://views/machines?z=2&a=1")
            .expect("read view");
        assert_eq!(read_out, b"{\"rows\":[]}\n");

        let ev_out = surface
            .read("sw://evidence/ev_1?selector=%2Frecords")
            .expect("read evidence");
        assert_eq!(ev_out, b"{\"rows\":[]}\n");

        let log = std::fs::read_to_string(&log_path).expect("read log");
        assert!(log.contains("mcp call test.op.v1 {\"a\":1} --key k2 --delegation dec_42"));
        assert!(log.contains("mcp read machines --arg a=1 --arg z=2 --delegation dec_42"));
        assert!(log.contains("mcp evidence ev_1 --selector /records --delegation dec_42"));
        assert!(log.contains(&format!("HOME={}", home.display())));
    }

    #[test]
    fn skills_surface_fails_when_cli_binary_missing() {
        let skill = SkillDoc {
            dir: "sw-test".to_owned(),
            allowed_tools: vec![TOOL_MCP_CALL.to_owned()],
            metadata: BTreeMap::from([("generated-by".to_owned(), GENERATED_BY.to_owned())]),
            body: "\n### test.op.v1\n".to_owned(),
            files: BTreeSet::new(),
        };
        let mut surface = SkillsSurface::with_skills(
            vec![skill],
            "/nonexistent/path/to/sw-binary",
            "/tmp",
            "",
            None,
        );
        let err = surface
            .call("test.op.v1", &json!({}), "k1")
            .expect_err("missing binary must fail");
        assert!(matches!(err, SurfaceError::Other(_)));
    }
}
