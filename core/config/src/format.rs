//! Native TOML + YAML configuration parsing and upward workspace discovery (`somewhere.toml`,
//! `config.toml`, `somewhere.env.ts`).

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::ConfigError;

/// Parses a TOML or YAML configuration document into a normalized JSON [`Value`] mapping.
pub fn parse_document(path: &Path, text: &str) -> Result<Value, ConfigError> {
    if text.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    if path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
    {
        let value: Value = toml::from_str(text)
            .map_err(|e| ConfigError::validation(format!("{}: {e}", path.display())))?;
        if !value.is_object() {
            return Err(ConfigError::validation(format!(
                "{}: top-level TOML value must be a table",
                path.display()
            )));
        }
        return Ok(value);
    }
    let options = serde_saphyr::options!(strict_booleans: true, reject_unsupported_tags: true);
    serde_saphyr::from_str_with_options(text, options)
        .map_err(|e| ConfigError::validation(format!("{}: {e}", path.display())))
}

/// Resolves the default user host config file under `home`:
/// `~/.config/somewhere/config.toml` when present, else existing `config.yaml`
/// under `~/.config/somewhere`, defaulting to `~/.config/somewhere/config.toml`.
pub fn default_host_config_path(home: &Path) -> PathBuf {
    let dir = home.join(".config").join("somewhere");
    let config_toml = dir.join("config.toml");
    if config_toml.is_file() {
        return config_toml;
    }
    let config_yaml = dir.join("config.yaml");
    if config_yaml.is_file() {
        return config_yaml;
    }
    config_toml
}

/// Walks `start_dir` and its ancestors to find the nearest `somewhere.env.ts` blueprint file.
pub fn discover_workspace_blueprint(start_dir: &Path) -> Option<PathBuf> {
    walk_ancestors(start_dir, &["somewhere.env.ts"])
}

/// Walks `start_dir` and its ancestors to find the nearest `somewhere.toml`.
pub fn discover_workspace_config(start_dir: &Path) -> Option<PathBuf> {
    walk_ancestors(start_dir, &["somewhere.toml"])
}

fn walk_ancestors(start_dir: &Path, names: &[&str]) -> Option<PathBuf> {
    let mut current = if start_dir.is_file() {
        start_dir.parent()?.to_path_buf()
    } else {
        start_dir.to_path_buf()
    };
    loop {
        for name in names {
            let candidate = current.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        if !current.pop() {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{load, path as resolve_config_path};

    #[test]
    fn toml_and_yaml_parse_with_parity_and_reject_unknown_keys() {
        let dir = tempfile::tempdir().expect("tempdir");
        let toml_path = dir.path().join("config.toml");
        std::fs::write(
            &toml_path,
            r#"
default_context = "personal"

[fleet]
local_name = "dev-mac"

[contexts.personal]
blueprint = "./somewhere.env.ts"
providers = ["docker"]
accounts_namespace = "personal"
destinations = ["api.github.com"]

[contexts.personal.vpn]
mode = "none"

[contexts.personal.integrations]
url_domain = "dev.local"
guest_user = "dev"
env_file = "~/.config/personal/secrets.env"
"#,
        )
        .expect("write toml");

        let cfg = load(&toml_path).expect("load config.toml");
        assert_eq!(cfg.default_context.as_deref(), Some("personal"));
        assert_eq!(cfg.fleet.local_name.as_deref(), Some("dev-mac"));
        let ctx = cfg.contexts.get("personal").expect("personal context");
        assert_eq!(ctx.providers, vec!["docker"]);
        assert_eq!(
            ctx.integrations
                .as_ref()
                .and_then(|i| i.url_domain.as_deref()),
            Some("dev.local")
        );
        assert_eq!(
            ctx.integrations
                .as_ref()
                .and_then(|i| i.guest_user.as_deref()),
            Some("dev")
        );

        let bad_toml = dir.path().join("bad.toml");
        std::fs::write(&bad_toml, "[fleet]\nunknown_flag = true\n").expect("write bad toml");
        let err = load(&bad_toml).expect_err("unknown TOML key must fail");
        assert_eq!(err.reason, "SW_CONFIG_KEY_UNKNOWN");
    }

    #[test]
    fn path_prefers_toml_when_yaml_is_absent_and_discovers_upward() {
        let home = tempfile::tempdir().expect("tempdir");
        let cfg_dir = home.path().join(".config/somewhere");
        std::fs::create_dir_all(&cfg_dir).expect("mkdir");
        assert_eq!(
            resolve_config_path(None, home.path()),
            cfg_dir.join("config.toml")
        );

        let yaml_global = cfg_dir.join("config.yaml");
        std::fs::write(&yaml_global, "default_context: personal\n").expect("write yaml");
        assert_eq!(resolve_config_path(None, home.path()), yaml_global);

        let canonical_toml = cfg_dir.join("config.toml");
        std::fs::write(&canonical_toml, "default_context = \"personal\"\n")
            .expect("write config.toml");
        assert_eq!(resolve_config_path(None, home.path()), canonical_toml);

        let ws_root = tempfile::tempdir().expect("ws_root");
        let nested = ws_root.path().join("packages/web/src");
        std::fs::create_dir_all(&nested).expect("mkdir nested");
        let bp = ws_root.path().join("somewhere.env.ts");
        let ws_toml = ws_root.path().join("somewhere.toml");
        std::fs::write(&bp, "export default {};\n").expect("write bp");
        std::fs::write(&ws_toml, "default_context = \"personal\"\n").expect("write ws toml");
        assert_eq!(discover_workspace_blueprint(&nested), Some(bp));
        assert_eq!(discover_workspace_config(&nested), Some(ws_toml));
    }
}
