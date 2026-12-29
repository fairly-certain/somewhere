//! Single-source configuration field table matching `clients/cli/pkg/config/fields.go`.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::types::Config;
use crate::assets::DEFAULT_CONFIG_YAML;
use crate::error::{CliError, CliResult};

/// Side of the host/guest boundary that reads a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Host-only setting.
    Host,
    /// Guest-only setting.
    Guest,
    /// Read on both host and guest.
    Both,
}

impl Scope {
    /// Canonical lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Guest => "guest",
            Self::Both => "both",
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Applies text constants matching Go's `Applies*`.
pub const APPLIES_NEXT_RUN: &str = "next invocation";
/// Applies text for host/daemon settings.
pub const APPLIES_NEXT_RUN_AND_DAEMON: &str = "next invocation, and swd when it next starts";
/// Applies text for guest-provisioned settings.
pub const APPLIES_REPROVISION: &str =
    "next machine provisioning; existing machines keep their applied value";
/// Applies text for long-running service settings.
pub const APPLIES_SERVICE_RESTART: &str = "next start of the long-running command";

/// Value kind matching Go's `Field.Kind()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// UTF-8 string.
    String,
    /// Signed integer.
    Integer,
    /// Floating-point number.
    Number,
    /// Boolean flag.
    Boolean,
    /// List of strings.
    List,
}

impl FieldKind {
    /// Schema/report type name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::List => "list",
        }
    }
}

/// Typed read/write accessor for one `Config` field.
#[derive(Clone, Copy)]
pub struct Field {
    /// Dotted YAML/TOML key path.
    pub key: &'static str,
    /// Overriding `SOMEWHERE_*` environment variable, or empty if none.
    pub env: &'static str,
    /// Human-readable description.
    pub description: &'static str,
    /// Host/guest scope.
    pub scope: Scope,
    /// When a change takes effect.
    pub applies: &'static str,
    /// When true, value is never printed.
    pub sensitive: bool,
    /// Field value type.
    pub kind: FieldKind,
    pub(crate) get: fn(&Config) -> Value,
    pub(crate) is_set: fn(&Config) -> bool,
    pub(crate) set_env: fn(&mut Config, &str, &str) -> CliResult<()>,
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Field")
            .field("key", &self.key)
            .field("env", &self.env)
            .field("scope", &self.scope)
            .field("applies", &self.applies)
            .field("sensitive", &self.sensitive)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Field {
    /// Returns the field's value as a JSON [`Value`].
    pub fn value(&self, cfg: &Config) -> Value {
        (self.get)(cfg)
    }

    /// Returns whether a value is non-default/non-empty (used for sensitive redaction).
    pub fn is_set(&self, cfg: &Config) -> bool {
        (self.is_set)(cfg)
    }

    /// Formats the field value for human display (redacting sensitive fields).
    pub fn format(&self, cfg: &Config) -> String {
        if self.sensitive {
            return if self.is_set(cfg) {
                "(set, hidden)".to_owned()
            } else {
                "(unset)".to_owned()
            };
        }
        format_json_value(&self.value(cfg))
    }

    /// Applies an environment variable override string into `cfg`.
    pub fn set_from_env(&self, cfg: &mut Config, raw: &str, env_name: &str) -> CliResult<()> {
        (self.set_env)(cfg, raw, env_name)
    }
}

pub(crate) fn format_json_value(val: &Value) -> String {
    match val {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(format_json_value).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Object(_) => val.to_string(),
    }
}

pub(super) fn parse_go_bool(raw: &str, name: &str) -> CliResult<bool> {
    match raw {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(CliError::new(
            "SW_CONFIG_ENV_INVALID",
            format!("{name} must be true or false"),
        )),
    }
}

pub(super) fn parse_go_int(raw: &str, name: &str) -> CliResult<i64> {
    raw.parse::<i64>().map_err(|e| {
        CliError::new(
            "SW_CONFIG_ENV_INVALID",
            format!("{name} must be an integer: {e}"),
        )
    })
}

pub(super) fn parse_env_list(raw: &str) -> Vec<String> {
    raw.replace(',', " ")
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

macro_rules! f_str {
    ($key:expr, $env:expr, $scope:expr, $applies:expr, $sens:expr, $desc:expr, $($path:tt)+) => {
        Field {
            key: $key,
            env: $env,
            description: $desc,
            scope: $scope,
            applies: $applies,
            sensitive: $sens,
            kind: FieldKind::String,
            get: |c| Value::String(c.$($path)+.clone()),
            is_set: |c| !c.$($path)+.is_empty(),
            set_env: |c, v, _| {
                c.$($path)+ = v.to_owned();
                Ok(())
            },
        }
    };
}

macro_rules! f_int {
    ($key:expr, $env:expr, $scope:expr, $applies:expr, $desc:expr, $($path:tt)+) => {
        Field {
            key: $key,
            env: $env,
            description: $desc,
            scope: $scope,
            applies: $applies,
            sensitive: false,
            kind: FieldKind::Integer,
            get: |c| Value::Number(c.$($path)+.into()),
            is_set: |c| c.$($path)+ != 0,
            set_env: |c, v, name| {
                c.$($path)+ = parse_go_int(v, name)?;
                Ok(())
            },
        }
    };
}

macro_rules! f_bool {
    ($key:expr, $env:expr, $scope:expr, $applies:expr, $desc:expr, $($path:tt)+) => {
        Field {
            key: $key,
            env: $env,
            description: $desc,
            scope: $scope,
            applies: $applies,
            sensitive: false,
            kind: FieldKind::Boolean,
            get: |c| Value::Bool(c.$($path)+),
            is_set: |c| c.$($path)+,
            set_env: |c, v, name| {
                c.$($path)+ = parse_go_bool(v, name)?;
                Ok(())
            },
        }
    };
}

macro_rules! f_list {
    ($key:expr, $env:expr, $scope:expr, $applies:expr, $desc:expr, $($path:tt)+) => {
        Field {
            key: $key,
            env: $env,
            description: $desc,
            scope: $scope,
            applies: $applies,
            sensitive: false,
            kind: FieldKind::List,
            get: |c| Value::Array(c.$($path)+.iter().cloned().map(Value::String).collect()),
            is_set: |c| !c.$($path)+.is_empty(),
            set_env: |c, v, _| {
                c.$($path)+ = parse_env_list(v);
                Ok(())
            },
        }
    };
}

pub(super) use {f_bool, f_int, f_list, f_str};

/// Complete ordered field table matching `clients/cli/pkg/config/fields.go`.
pub fn field_table() -> &'static [Field] {
    static TABLE: std::sync::OnceLock<Vec<Field>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut out = Vec::with_capacity(
            super::fields_core::CORE_FIELDS.len() + super::fields_host::HOST_FIELDS.len(),
        );
        out.extend_from_slice(super::fields_core::CORE_FIELDS);
        out.extend_from_slice(super::fields_host::HOST_FIELDS);
        out
    })
}

/// Returns all fields in declaration order.
pub fn fields() -> Vec<&'static Field> {
    field_table().iter().collect()
}

/// Looks up a field definition by dotted key.
pub fn lookup(key: &str) -> Option<&'static Field> {
    field_table().iter().find(|f| f.key == key)
}

/// Returns true if `key` is a strict prefix of any registered field key.
pub fn is_section(key: &str) -> bool {
    let prefix = format!("{key}.");
    field_table().iter().any(|f| f.key.starts_with(&prefix))
}

/// Lists every configuration key in field-table order.
pub fn keys() -> Vec<&'static str> {
    field_table().iter().map(|f| f.key).collect()
}

/// Deserializes the embedded `default-config.yaml` into a [`Config`].
pub fn default_config() -> CliResult<Config> {
    let opts = serde_saphyr::options!(strict_booleans: true, reject_unsupported_tags: true);
    serde_saphyr::from_str_with_options(DEFAULT_CONFIG_YAML, opts).map_err(|e| {
        CliError::new(
            "SW_CONFIG_DEFAULT_INVALID",
            format!("embedded configuration is invalid: {e}"),
        )
    })
}

/// Returns the formatted embedded default value for `key`, or `None` if unknown.
pub fn default_value(key: &str) -> Option<String> {
    let field = lookup(key)?;
    let cfg = default_config().ok()?;
    Some(field.format(&cfg))
}
