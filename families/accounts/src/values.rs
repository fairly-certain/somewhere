//! An account's values and where each came from. A value may be a token, so [`Values`]
//! never prints one: its debug form names the fields only.

use std::collections::BTreeMap;
use std::fmt;

/// An account's values by field name.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Values(BTreeMap<String, String>);

impl Values {
    pub fn new() -> Self {
        Self::default()
    }

    /// The value of `field`, when it is set and not empty.
    pub fn get(&self, field: &str) -> Option<&str> {
        self.0
            .get(field)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    pub fn insert(&mut self, field: impl Into<String>, value: impl Into<String>) {
        self.0.insert(field.into(), value.into());
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Values {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

impl FromIterator<(String, String)> for Values {
    fn from_iter<I: IntoIterator<Item = (String, String)>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

/// Where a value came from: the environment and the older private `.env` files win over
/// the store, as they always did, so nothing that worked before stops working.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Environment,
    Store,
    File,
    Default,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Environment => "environment",
            Source::Store => "store",
            Source::File => "file",
            Source::Default => "default",
        }
    }
}

/// The daemon's environment and the older private `.env` files, which `forged` reads; the
/// family never reads either itself.
pub trait Environment: Send + Sync + fmt::Debug {
    /// A variable of the daemon's environment, when it is set and not empty.
    fn var(&self, name: &str) -> Option<String>;

    /// The value the first older private `.env` file gives `name`.
    fn dotenv(&self, name: &str) -> Option<String>;

    /// Path of the host's shared `secrets.env` file (`~/.config/somewhere/secrets.env`).
    fn secrets_path(&self) -> String {
        String::new()
    }

    /// Reads one zsh startup file (`.zshenv`, `.zprofile`, `.zshrc`) from the user's home.
    fn read_shell_profile(&self, _name: &str) -> Result<Option<String>, String> {
        Ok(None)
    }

    /// Reads the shared `secrets.env` file, returning `(unix_mode, contents)` when present.
    fn read_secrets_file(&self) -> Result<Option<(u32, String)>, String> {
        Ok(None)
    }

    /// Atomically writes the shared `secrets.env` file with `0600` permissions.
    fn write_secrets_file(&self, _contents: &str) -> Result<(), String> {
        Err("shared secrets storage is not configured on this daemon".into())
    }
}

/// A placeholder a template left, which counts as unset.
pub(crate) fn real(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.is_empty() && v != "replace-me")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_never_print() {
        let mut values = Values::new();
        values.insert("token", "glpat-secret");
        assert_eq!(format!("{values:?}"), r#"{"token"}"#);
        assert_eq!(values.get("token"), Some("glpat-secret"));
        values.insert("url", "");
        assert_eq!(values.get("url"), None);
        assert_eq!(real(Some("replace-me".into())), None);
    }
}
