//! Where Forge keeps account values: the login Keychain through `security`, on macOS only,
//! or a 1Password vault through `op`. Values travel to and from either on standard input
//! and output only, never in a command's arguments, and every command runs through the
//! process runner `forged` hands the family, under a deadline with its process group
//! killed at it.
//!
//! The 1Password store reads the service account token `op` signs in with from the
//! daemon's environment, `OP_SERVICE_ACCOUNT_TOKEN`, which the installed daemon takes from
//! `daemon.env`. `forged` passes its environment to the commands it runs and never the
//! token in an argument, and every `op` call names the configured vault, as a service
//! account requires.

use std::fmt;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use sw_compute::{ProcessError, ProcessOutput, ProcessRequest, ProcessRunner};
use sw_kernel_types::EffectFuture;

use crate::values::Values;

/// How long one store command may run.
const STORE_TIMEOUT: SignedDuration = SignedDuration::from_secs(20);

/// The most output a store command keeps: an item is a few kilobytes.
const STORE_OUTPUT: usize = 256 << 10;

/// The store the configuration chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreChoice {
    /// The login Keychain, the default.
    Keychain,
    /// A 1Password vault.
    OnePassword { vault: String },
}

/// Why a store did not answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The store could not be read, such as `op` not signed in or not installed.
    #[error("the {store} store could not be read: {message}")]
    Unreadable {
        store: &'static str,
        message: String,
    },
    /// The store refused the values.
    #[error("the {store} store did not accept the values: {message}")]
    Refused {
        store: &'static str,
        message: String,
    },
    /// A value the store cannot carry, named by its field.
    #[error(
        "the {field} value has spaces, quotes or a leading dash, which the {store} store cannot take"
    )]
    Unstorable { store: &'static str, field: String },
    /// This host has no such store.
    #[error("{0}")]
    Unsupported(String),
}

/// A place account values are kept.
pub trait Store: Send + Sync + fmt::Debug {
    /// `keychain` or `1password`, as the configuration and the accounts View name it.
    fn name(&self) -> &'static str;

    /// The values the store holds for `account`, of the fields named. An account the store
    /// holds nothing for is empty.
    fn get<'a>(
        &'a self,
        account: &'a str,
        fields: &'a [&'a str],
    ) -> EffectFuture<'a, Result<Values, StoreError>>;

    /// Stores `values` for `account`, replacing those fields and keeping the others.
    fn set<'a>(
        &'a self,
        account: &'a str,
        values: &'a Values,
    ) -> EffectFuture<'a, Result<(), StoreError>>;
}

/// The store `choice` names, over `runner`.
pub fn open(choice: &StoreChoice, runner: Arc<dyn ProcessRunner>) -> Arc<dyn Store> {
    match choice {
        StoreChoice::OnePassword { vault } => Arc::new(OnePassword {
            runner,
            vault: vault.clone(),
        }),
        StoreChoice::Keychain => keychain(runner),
    }
}

#[cfg(target_os = "macos")]
fn keychain(runner: Arc<dyn ProcessRunner>) -> Arc<dyn Store> {
    Arc::new(keychain::Keychain { runner })
}

#[cfg(not(target_os = "macos"))]
fn keychain(_runner: Arc<dyn ProcessRunner>) -> Arc<dyn Store> {
    Arc::new(NoKeychain)
}

fn request(program: &str, args: Vec<String>, stdin: Option<Vec<u8>>) -> ProcessRequest {
    ProcessRequest {
        program: program.into(),
        args,
        stdin,
        timeout: STORE_TIMEOUT,
        output_cap: STORE_OUTPUT,
    }
}

/// The first line of a command's standard error, which names its failure without a value.
fn first_line(output: &ProcessOutput) -> String {
    String::from_utf8_lossy(&output.stderr)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("it exited without saying why")
        .chars()
        .take(300)
        .collect()
}

fn ran(error: &ProcessError) -> String {
    match error {
        ProcessError::Spawn { program, .. } => format!("{program} is not installed"),
        other => other.to_string(),
    }
}

/// The login Keychain on a host that has none: it holds nothing, as `security` failing did
/// for the Go daemon on Linux, and it refuses to store.
#[cfg(not(target_os = "macos"))]
#[derive(Debug, Clone, Copy)]
pub struct NoKeychain;

#[cfg(not(target_os = "macos"))]
impl Store for NoKeychain {
    fn name(&self) -> &'static str {
        "keychain"
    }

    fn get<'a>(
        &'a self,
        _account: &'a str,
        _fields: &'a [&'a str],
    ) -> EffectFuture<'a, Result<Values, StoreError>> {
        Box::pin(async { Ok(Values::new()) })
    }

    fn set<'a>(
        &'a self,
        _account: &'a str,
        _values: &'a Values,
    ) -> EffectFuture<'a, Result<(), StoreError>> {
        Box::pin(async {
            Err(StoreError::Unsupported(
                "the login Keychain is macOS's; on this host set accounts.store to 1password"
                    .into(),
            ))
        })
    }
}

/// The Keychain through `security(1)`: each field is one generic password, service
/// `forge-account-<account>`, account the field's name.
#[cfg(target_os = "macos")]
mod keychain {
    use super::*;

    /// `security`'s absolute path, so a daemon launchd starts with a short `PATH` finds it.
    const SECURITY: &str = "/usr/bin/security";

    fn service(account: &str) -> String {
        format!("forge-account-{account}")
    }

    /// What `security -i` can carry: one line, no quotes or backslashes, which its
    /// interactive parser reads as syntax, and no leading dash, which it reads as an option.
    pub(super) fn storable(value: &str) -> bool {
        let forbidden = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\');
        !value.is_empty()
            && value.len() <= 4096
            && !value.starts_with('-')
            && !value.chars().any(forbidden)
    }

    #[derive(Debug)]
    pub(super) struct Keychain {
        pub(super) runner: Arc<dyn ProcessRunner>,
    }

    impl Store for Keychain {
        fn name(&self) -> &'static str {
            "keychain"
        }

        fn get<'a>(
            &'a self,
            account: &'a str,
            fields: &'a [&'a str],
        ) -> EffectFuture<'a, Result<Values, StoreError>> {
            Box::pin(async move {
                let mut values = Values::new();
                for field in fields {
                    let args = vec![
                        "find-generic-password".into(),
                        "-s".into(),
                        service(account),
                        "-a".into(),
                        (*field).to_owned(),
                        "-w".into(),
                    ];
                    // A field the Keychain does not hold makes security exit non-zero.
                    if let Ok(output) = self.runner.run(request(SECURITY, args, None)).await
                        && output.status == 0
                    {
                        let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                        values.insert(*field, value);
                    }
                }
                Ok(values)
            })
        }

        fn set<'a>(
            &'a self,
            account: &'a str,
            values: &'a Values,
        ) -> EffectFuture<'a, Result<(), StoreError>> {
            Box::pin(async move {
                let mut script = String::new();
                for (field, value) in values.iter() {
                    if !storable(value) {
                        return Err(StoreError::Unstorable {
                            store: "keychain",
                            field: field.to_owned(),
                        });
                    }
                    script.push_str(&format!(
                        "add-generic-password -U -s {} -a {field} -l \"Forge {account} {field}\" -w {value}\n",
                        service(account)
                    ));
                }
                let refused = |message: String| StoreError::Refused {
                    store: "keychain",
                    message,
                };
                let output = self
                    .runner
                    .run(request(
                        SECURITY,
                        vec!["-i".into()],
                        Some(script.into_bytes()),
                    ))
                    .await
                    .map_err(|e| refused(ran(&e)))?;
                if output.status != 0 {
                    return Err(refused(first_line(&output)));
                }
                Ok(())
            })
        }
    }
}

/// A 1Password vault through `op(1)`: each account is one item titled `Forge <account>`
/// with a concealed field per value, read whole with one `op item get` and written as a
/// JSON template on standard input.
#[derive(Debug)]
pub struct OnePassword {
    runner: Arc<dyn ProcessRunner>,
    vault: String,
}

/// An item as `op` reads and writes it, with only the members a template needs.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Item {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    title: String,
    category: String,
    #[serde(default)]
    fields: Vec<ItemField>,
}

#[derive(Serialize, Deserialize)]
struct ItemField {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(default)]
    label: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<String>,
}

impl fmt::Debug for ItemField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemField")
            .field("label", &self.label)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// What reading an item found.
enum Found {
    Item(Item),
    Absent,
}

impl OnePassword {
    fn title(account: &str) -> String {
        format!("Forge {account}")
    }

    fn vault_args(&self) -> [String; 2] {
        ["--vault".into(), self.vault.clone()]
    }

    async fn item(&self, account: &str) -> Result<Found, StoreError> {
        let mut args = vec!["item".into(), "get".into(), Self::title(account)];
        args.extend(self.vault_args());
        args.extend(["--format".into(), "json".into()]);
        let unreadable = |message: String| StoreError::Unreadable {
            store: "1password",
            message,
        };
        let output = self
            .runner
            .run(request("op", args, None))
            .await
            .map_err(|e| unreadable(ran(&e)))?;
        if output.status != 0 {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("isn't an item") {
                return Ok(Found::Absent);
            }
            return Err(unreadable(first_line(&output)));
        }
        serde_json::from_slice(&output.stdout)
            .map(Found::Item)
            .map_err(|_| unreadable("op returned an item Somewhere cannot read".into()))
    }
}

impl Store for OnePassword {
    fn name(&self) -> &'static str {
        "1password"
    }

    fn get<'a>(
        &'a self,
        account: &'a str,
        fields: &'a [&'a str],
    ) -> EffectFuture<'a, Result<Values, StoreError>> {
        Box::pin(async move {
            let Found::Item(item) = self.item(account).await? else {
                return Ok(Values::new());
            };
            Ok(item
                .fields
                .into_iter()
                .filter(|f| fields.contains(&f.label.as_str()))
                .filter_map(|f| Some((f.label, f.value?)))
                .collect())
        })
    }

    fn set<'a>(
        &'a self,
        account: &'a str,
        values: &'a Values,
    ) -> EffectFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let (mut item, exists) = match self.item(account).await? {
                Found::Item(item) => (item, true),
                Found::Absent => (
                    Item {
                        title: Self::title(account),
                        category: "API_CREDENTIAL".into(),
                        ..Item::default()
                    },
                    false,
                ),
            };
            for (name, value) in values.iter() {
                match item.fields.iter_mut().find(|f| f.label == name) {
                    Some(field) => field.value = Some(value.to_owned()),
                    None => item.fields.push(ItemField {
                        id: None,
                        label: name.to_owned(),
                        kind: "CONCEALED".into(),
                        value: Some(value.to_owned()),
                    }),
                }
            }
            let refused = |message: String| StoreError::Refused {
                store: "1password",
                message,
            };
            let template = serde_json::to_vec(&item).map_err(|e| refused(e.to_string()))?;
            let mut args: Vec<String> = if exists {
                vec!["item".into(), "edit".into(), Self::title(account)]
            } else {
                vec!["item".into(), "create".into()]
            };
            args.extend(self.vault_args());
            if !exists {
                args.push("-".into());
            }
            let output = self
                .runner
                .run(request("op", args, Some(template)))
                .await
                .map_err(|e| refused(ran(&e)))?;
            if output.status != 0 {
                return Err(refused(format!(
                    "{}; check that op is signed in and may write to the vault",
                    first_line(&output)
                )));
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// A runner that answers each command from a script and records what it was asked.
    #[derive(Debug, Default)]
    struct Scripted {
        answers: Mutex<Vec<ProcessOutput>>,
        asked: Mutex<Vec<ProcessRequest>>,
    }

    impl ProcessRunner for Scripted {
        fn run(
            &self,
            request: ProcessRequest,
        ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
            self.asked.lock().unwrap().push(request);
            let answer = self.answers.lock().unwrap().remove(0);
            Box::pin(async move { Ok(answer) })
        }
    }

    fn output(status: i32, stdout: &str, stderr: &str) -> ProcessOutput {
        ProcessOutput {
            status,
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            truncated: 0,
        }
    }

    fn store(answers: Vec<ProcessOutput>) -> (Arc<Scripted>, OnePassword) {
        let runner = Arc::new(Scripted {
            answers: Mutex::new(answers),
            asked: Mutex::default(),
        });
        let store = OnePassword {
            runner: runner.clone(),
            vault: "Shared with Grok Bot".into(),
        };
        (runner, store)
    }

    #[tokio::test]
    async fn one_password_reads_an_item_whole_and_names_its_vault() {
        let item = r#"{"id":"abc","title":"Forge gitlab","category":"API_CREDENTIAL","vault":{"name":"x"},"fields":[{"id":"t","label":"token","type":"CONCEALED","value":"glpat-secret"},{"id":"n","label":"notes","type":"STRING","value":"x"}]}"#;
        let (runner, store) = store(vec![
            output(0, item, ""),
            output(
                1,
                "",
                "[ERROR] \"Forge jenkins\" isn't an item in the \"Shared with Grok Bot\" vault.",
            ),
            output(1, "", "[ERROR] You are not currently signed in.\nmore"),
        ]);
        let values = store.get("gitlab", &["url", "token"]).await.unwrap();
        assert_eq!(values.get("token"), Some("glpat-secret"));
        assert_eq!(values.get("url"), None);
        assert!(store.get("jenkins", &["token"]).await.unwrap().is_empty());
        let error = store.get("github", &["host"]).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "the 1password store could not be read: [ERROR] You are not currently signed in."
        );
        let asked = runner.asked.lock().unwrap();
        assert_eq!(
            asked[0].args,
            [
                "item",
                "get",
                "Forge gitlab",
                "--vault",
                "Shared with Grok Bot",
                "--format",
                "json"
            ]
        );
        assert!(asked.iter().all(|r| r.args.iter().any(|a| a == "--vault")));
    }

    #[tokio::test]
    async fn one_password_writes_values_on_standard_input_only() {
        let (runner, store) = store(vec![
            output(1, "", "\"Forge jenkins\" isn't an item"),
            output(0, "", ""),
        ]);
        let mut values = Values::new();
        values.insert("token", "jenkins-secret");
        store.set("jenkins", &values).await.unwrap();
        let asked = runner.asked.lock().unwrap();
        let create = &asked[1];
        assert_eq!(
            create.args,
            ["item", "create", "--vault", "Shared with Grok Bot", "-"]
        );
        assert!(!create.args.iter().any(|a| a.contains("jenkins-secret")));
        let template: serde_json::Value =
            serde_json::from_slice(create.stdin.as_deref().unwrap()).unwrap();
        assert_eq!(template["title"], "Forge jenkins");
        assert_eq!(template["fields"][0]["value"], "jenkins-secret");
        assert_eq!(template["fields"][0]["type"], "CONCEALED");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_keychain_refuses_what_security_would_parse() {
        assert!(keychain::storable("glpat-abc123"));
        for bad in ["", "-flag", "two words", "quo\"te", "back\\slash", "it's"] {
            assert!(!keychain::storable(bad), "{bad}");
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn this_host_has_no_keychain() {
        let store = open(&StoreChoice::Keychain, Arc::new(Scripted::default()));
        assert_eq!(store.name(), "keychain");
        assert!(store.get("gitlab", &["token"]).await.unwrap().is_empty());
        let error = store.set("gitlab", &Values::new()).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("set accounts.store to 1password")
        );
    }
}
