//! `accounts.set.v1`: stores an account's values in the configured store and checks them.
//! An Intent's arguments are kept in the log, so a secret value in them is refused: the
//! arguments name the secret field instead, and the handler asks for its value as a
//! `code_entry` interaction whose secret path is `request_body_once`. The value goes once,
//! from the answer, to the store, and is never written to the log, a record or a Decision.
//!
//! The secret's progress is [`SecretAt`], one exhaustive match per run:
//!
//! - **`NotNeeded`**: the change names no secret, so the values are stored at once.
//! - **`Unasked`**: no request raised yet, so the value is asked for.
//! - **`Delivered`**: the answer carried the value, handed over once.
//! - **`Lost`**: an answer arrived but its value did not, as after a restart between the
//!   answer and the run, so the value is asked for again as the next attempt.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_kernel_types::{
    EffectCall, InteractionKind, InteractionReply, InteractionRequest, Place, Secret, SecretPath,
    SourceRefused,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Answer, Asks, Described, IdempotentWrite, Interactive, Ran, Unreadable, Verb};

use crate::Family;
use crate::accounts::{Field, Service};
use crate::failure::AccountsFailure;
use crate::output::Machine;
use crate::values::Values;

/// Replacement marker written in place of any secret-bearing argument before journaling.
pub(crate) const REDACTED_SECRET_MARKER: &str = "[REDACTED]";

/// Scrubs any secret-bearing or unallowlisted `secret` / `values` entries from
/// `accounts.set.v1` arguments before the kernel writes them to SQLite, Views, or ATIF exports.
pub(crate) fn redact_set_journal_arguments(args: &mut Value) {
    let Some(obj) = args.as_object_mut() else {
        return;
    };
    let service = obj
        .get("account")
        .and_then(Value::as_str)
        .and_then(Service::of);
    let fields = service.map(|s| s.fields(None)).unwrap_or_default();

    // Scrub `secret` unless it is an exact allowlisted secret field name for this account.
    if let Some(secret_val) = obj.get_mut("secret") {
        let is_allowed_secret_name = secret_val
            .as_str()
            .is_some_and(|name| fields.iter().any(|f| f.secret && f.name == name));
        if !is_allowed_secret_name && !secret_val.is_null() {
            *secret_val = Value::String(REDACTED_SECRET_MARKER.to_owned());
        }
    }

    // Scrub `values` entries that target a secret field or an unknown field name.
    if let Some(values_val) = obj.get_mut("values")
        && let Some(values_map) = values_val.as_object_mut()
    {
        let mut sanitized = Map::new();
        for (k, v) in std::mem::take(values_map) {
            match fields.iter().find(|f| f.name == k) {
                Some(f) if !f.secret => {
                    sanitized.insert(k, v);
                }
                Some(_) => {
                    sanitized.insert(k, Value::String(REDACTED_SECRET_MARKER.to_owned()));
                }
                None => {
                    sanitized.insert(
                        REDACTED_SECRET_MARKER.to_owned(),
                        Value::String(REDACTED_SECRET_MARKER.to_owned()),
                    );
                }
            }
        }
        *values_map = sanitized;
    }

    // Scrub any unexpected top-level keys (such as `token`, `password`, or `value`).
    for (key, val) in obj.iter_mut() {
        if !matches!(key.as_str(), "account" | "values" | "secret") {
            *val = Value::String(REDACTED_SECRET_MARKER.to_owned());
        }
    }
}

/// Pre-admission check for `accounts.set.v1` so secret values placed in `secret` or `values`
/// are refused before any Intent is journaled.
pub(crate) fn admit_set_arguments(arguments: &Value) -> Result<(), SourceRefused> {
    let Ok(read) = serde_json::from_value::<Arguments>(arguments.clone()) else {
        return Ok(());
    };
    let Some(service) = Service::of(&read.account) else {
        return Ok(());
    };
    let fields = service.fields(None);
    for name in read.values.keys() {
        match fields.iter().find(|f| f.name == name) {
            None => {
                let allowed: Vec<&'static str> = fields
                    .iter()
                    .filter(|f| !f.secret)
                    .map(|f| f.name)
                    .collect();
                let failure = AccountsFailure::NoField {
                    account: read.account,
                    allowed,
                };
                return Err(SourceRefused::new(
                    sw_kernel_types::reason::SW_INTENT_ARGUMENTS,
                    failure.to_string(),
                ));
            }
            Some(f) if f.secret => {
                let failure = AccountsFailure::SecretInArguments {
                    field: name.clone(),
                };
                return Err(SourceRefused::new(
                    sw_kernel_types::reason::SW_INTENT_ARGUMENTS,
                    failure.to_string(),
                ));
            }
            Some(_) => {}
        }
    }
    if let Some(secret_name) = read.secret.as_deref()
        && !fields.iter().any(|f| f.secret && f.name == secret_name)
    {
        let allowed: Vec<&'static str> =
            fields.iter().filter(|f| f.secret).map(|f| f.name).collect();
        let failure = AccountsFailure::NoSecretField {
            account: read.account,
            allowed,
        };
        return Err(SourceRefused::new(
            sw_kernel_types::reason::SW_INTENT_ARGUMENTS,
            failure.to_string(),
        ));
    }
    Ok(())
}

/// How long a request for an account's secret stays open.
pub(crate) const SECRET_EXPIRY: SignedDuration = SignedDuration::from_mins(10);

/// The arguments: the account, its plain values, and the secret field to ask for. The
/// schema says only that `values` is an object and `secret` a string, as it always did.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct Arguments {
    account: String,
    #[serde(default)]
    #[schemars(schema_with = "sw_verb::schema::object")]
    values: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    #[schemars(with = "String")]
    secret: Option<String>,
}

/// A change that reads: the service, its plain values and the secret field, if any.
#[derive(Debug)]
pub(crate) struct Change {
    service: Service,
    values: Values,
    secret: Option<Field>,
}

/// Reads the arguments, refusing a secret value, a field the account lacks and a change
/// with nothing in it.
pub(crate) fn change(
    read: Arguments,
    gcloud_account: Option<&str>,
) -> Result<Change, AccountsFailure> {
    let service = Service::of(&read.account).ok_or_else(|| AccountsFailure::UnknownAccount {
        account: read.account.clone(),
    })?;
    let fields = service.fields(gcloud_account);
    let plain_allowed: Vec<&'static str> = fields
        .iter()
        .filter(|f| !f.secret)
        .map(|f| f.name)
        .collect();
    let secret_allowed: Vec<&'static str> =
        fields.iter().filter(|f| f.secret).map(|f| f.name).collect();
    let mut values = Values::new();
    for (name, value) in read.values {
        match fields.iter().find(|f| f.name == name) {
            None => {
                return Err(AccountsFailure::NoField {
                    account: read.account,
                    allowed: plain_allowed,
                });
            }
            Some(f) if f.secret => {
                return Err(AccountsFailure::SecretInArguments { field: name });
            }
            Some(_) => values.insert(name, value),
        }
    }
    let secret = match read.secret {
        None => None,
        Some(name) => Some(
            fields
                .iter()
                .find(|f| f.name == name && f.secret)
                .cloned()
                .ok_or_else(|| AccountsFailure::NoSecretField {
                    account: read.account.clone(),
                    allowed: secret_allowed,
                })?,
        ),
    };
    if values.is_empty() && secret.is_none() {
        return Err(AccountsFailure::NoValues);
    }
    Ok(Change {
        service,
        values,
        secret,
    })
}

/// Where the secret stands at one run.
#[derive(Debug)]
pub(crate) enum SecretAt<'a> {
    NotNeeded,
    Unasked,
    Delivered(&'a Secret),
    Lost,
}

impl<'a> SecretAt<'a> {
    pub(crate) fn of(secret: Option<&Field>, latest: Option<&'a InteractionReply>) -> Self {
        match (secret, latest) {
            (None, _) => SecretAt::NotNeeded,
            (Some(_), None) => SecretAt::Unasked,
            (Some(_), Some(reply)) => match (&reply.code, reply.answered) {
                (Some(code), true) => SecretAt::Delivered(code),
                (_, true) => SecretAt::Lost,
                (_, false) => SecretAt::Unasked,
            },
        }
    }
}

/// `accounts.set.v1`.
pub(crate) struct AccountsSet {
    pub(crate) family: Arc<Family>,
}

impl Verb for AccountsSet {
    const NAME: &'static str = "accounts.set.v1";
    type Input = Arguments;
    type Output = Machine;
    type Class = IdempotentWrite;
    type Failure = AccountsFailure;
    type Mode = Asks;

    fn describe() -> Described {
        Described::new(
            "Store an account's values in its configured store, asking the person for its secret once.",
            "The accounts View shows an account missing or failing and the person gives its values.",
        )
        .avoid_when(
            "You would pass the secret itself: name the secret field and the person enters it.",
        )
        .prerequisite("account listed", Some("Read sw://views/accounts."))
        .example(
            json!({"account": "gitlab", "values": {"url": "https://gitlab.example.com"}, "secret": "token"}),
        )
        .arguments(&[
            (
                "account",
                "The account's ID as the accounts View names it, such as gitlab or jenkins.",
            ),
            (
                "values",
                "The account's non-secret fields by name, such as {\"url\": \"https://gitlab.example.com\"}.",
            ),
            (
                "secret",
                "The name of the secret field the person is asked for, such as token; never its value.",
            ),
        ])
    }

    /// A caller outside the kernel's driver is answered only when the change names no
    /// secret: a secret is asked for only as an interaction, which only the driver runs.
    async fn run(
        &self,
        args: Arguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Machine>, AccountsFailure> {
        self.step(args, call, None)
            .await?
            .done()
            .ok_or(AccountsFailure::SecretOnlyAsked)
    }

    /// Arguments that do not read are refused with the shape of set's arguments, whatever
    /// serde found, so no value they held is echoed.
    fn unreadable(_: Unreadable) -> AccountsFailure {
        AccountsFailure::SetArguments
    }
}

impl Interactive for AccountsSet {
    async fn step(
        &self,
        args: Arguments,
        _call: EffectCall<'_>,
        latest: Option<&InteractionReply>,
    ) -> Result<Answer<Machine>, AccountsFailure> {
        let reach = &self.family.reach;
        let Change {
            service,
            mut values,
            secret,
        } = change(args, reach.gcloud_account.as_deref())?;
        let account = service.id();
        match SecretAt::of(secret.as_ref(), latest) {
            SecretAt::NotNeeded => {}
            SecretAt::Delivered(code) => {
                if let Some(field) = &secret {
                    values.insert(field.name, code.expose());
                }
            }
            at @ (SecretAt::Unasked | SecretAt::Lost) => {
                let field = secret.as_ref().map_or("secret", |f| f.label);
                let name = secret.as_ref().map_or("secret", |f| f.name);
                let again = if matches!(at, SecretAt::Lost) {
                    " The earlier answer did not reach the store, so it is asked again."
                } else {
                    ""
                };
                return Ok(Answer::Ask(InteractionRequest {
                    kind: InteractionKind::CodeEntry,
                    subject: format!("account:{account}"),
                    account: Some(account.into()),
                    purpose: format!(
                        "Somewhere keeps the {field} for {account} in your {} store and checks it with the service. Enter it here; it goes once to the store and is never written to Somewhere's log.{again}",
                        reach.store.name()
                    ),
                    place: Place::App,
                    consumer: Some("accounts".into()),
                    secret_path: SecretPath::RequestBodyOnce,
                    request: Some(format!("{account}/{name}")),
                    expiry: SECRET_EXPIRY,
                    check: None,
                }));
            }
        }
        let names: Vec<String> = values.iter().map(|(n, _)| n.to_owned()).collect();
        reach
            .store
            .set(account, &values)
            .await
            .map_err(|error| AccountsFailure::Store {
                error,
                store: reach.store.name(),
            })?;
        drop(values);
        let checked = reach.check(service).await;
        let state = checked.state.wire();
        let output = Machine {
            machine: checked.row(),
        };
        let native = json!({"store": reach.store.name(), "account": account, "fields": names});
        let summary = format!(
            "Stored {account} in the {} store; the check says {state}.",
            reach.store.name()
        );
        Ok(Answer::Done(Ran::new(output, native, summary)))
    }
}

#[cfg(test)]
mod tests {
    use sw_kernel_types::AttemptNo;

    use super::*;

    #[test]
    fn a_secret_value_in_the_arguments_is_refused_and_named_fields_are_checked() {
        let read = |arguments: serde_json::Value| {
            serde_json::from_value::<Arguments>(arguments)
                .map_err(|_| AccountsFailure::SetArguments)
                .and_then(|a| change(a, None))
        };
        let refused = |arguments: serde_json::Value| read(arguments).unwrap_err().to_string();
        assert!(
            refused(json!({"account": "gitlab", "values": {"token": "glpat-x"}}))
                .contains("token is secret")
        );
        assert!(
            refused(json!({"account": "gitlab", "values": {"colour": "red"}})).contains("no field")
        );
        assert!(refused(json!({"account": "gitlab", "secret": "url"})).contains("no secret field"));
        assert!(refused(json!({"account": "nowhere", "secret": "token"})).contains("no account"));
        assert!(refused(json!({"account": "gitlab"})).contains("no values"));
        let ok = read(
            json!({"account": "gitlab", "values": {"url": "https://gitlab.example.com"}, "secret": "token"}),
        )
        .unwrap();
        assert_eq!(ok.secret.map(|f| f.name), Some("token"));
        assert_eq!(ok.values.get("url"), Some("https://gitlab.example.com"));
    }

    #[test]
    fn the_secret_is_asked_once_taken_once_and_asked_again_when_lost() {
        let field = Service::Gitlab.fields(None).remove(1);
        let code = Secret::new("glpat-secret".into());
        let delivered = InteractionReply {
            attempt: AttemptNo::FIRST,
            request: Some("gitlab/token".into()),
            answered: true,
            code: Some(code),
        };
        let lost = InteractionReply {
            code: None,
            ..delivered.clone()
        };
        assert!(matches!(
            SecretAt::of(None, Some(&delivered)),
            SecretAt::NotNeeded
        ));
        assert!(matches!(
            SecretAt::of(Some(&field), None),
            SecretAt::Unasked
        ));
        assert!(matches!(
            SecretAt::of(Some(&field), Some(&delivered)),
            SecretAt::Delivered(c) if c.expose() == "glpat-secret"
        ));
        assert!(matches!(
            SecretAt::of(Some(&field), Some(&lost)),
            SecretAt::Lost
        ));
    }

    #[test]
    fn canary_in_secret_or_values_is_redacted_before_journal_and_never_echoed_in_errors() {
        const CANARY: &str = "SW_REDTEAM_ACCT_13579";

        // 1. Canary passed in `secret` argument.
        let mut secret_args = json!({"account": "gitlab", "secret": CANARY});
        let admit_err = admit_set_arguments(&secret_args)
            .expect_err("canary in secret must be refused pre-admission");
        assert!(
            !admit_err.message.contains(CANARY),
            "admit refusal must never echo canary: {}",
            admit_err.message
        );
        assert!(
            admit_err
                .message
                .contains("allowed secret fields are: token"),
            "admit refusal should list allowed secret fields: {}",
            admit_err.message
        );
        let parsed: Arguments = serde_json::from_value(secret_args.clone()).expect("args");
        let change_err = change(parsed, None)
            .expect_err("canary in secret must be refused by change()")
            .to_string();
        assert!(
            !change_err.contains(CANARY),
            "change() error must never echo canary: {change_err}"
        );
        redact_set_journal_arguments(&mut secret_args);
        let serialized = serde_json::to_string(&secret_args).expect("json");
        assert!(
            !serialized.contains(CANARY),
            "redacted journal args must contain 0 occurrences of canary: {serialized}"
        );
        assert_eq!(secret_args["secret"], json!(REDACTED_SECRET_MARKER));

        // 2. Canary passed in `values` under secret field name or unknown key.
        let mut values_secret = json!({"account": "gitlab", "values": {"token": CANARY}});
        assert!(admit_set_arguments(&values_secret).is_err());
        redact_set_journal_arguments(&mut values_secret);
        let serialized_vs = serde_json::to_string(&values_secret).expect("json");
        assert!(!serialized_vs.contains(CANARY), "{serialized_vs}");

        let mut values_unknown = json!({"account": "gitlab", "values": {CANARY: CANARY}});
        let unknown_err = admit_set_arguments(&values_unknown)
            .expect_err("unknown field in values must be refused pre-admission");
        assert!(
            !unknown_err.message.contains(CANARY),
            "{}",
            unknown_err.message
        );
        redact_set_journal_arguments(&mut values_unknown);
        let serialized_vu = serde_json::to_string(&values_unknown).expect("json");
        assert!(!serialized_vu.contains(CANARY), "{serialized_vu}");

        // 3. Valid allowlisted field names are preserved cleanly for normal operation.
        let mut valid = json!({
            "account": "gitlab",
            "values": {"url": "https://gitlab.example.com"},
            "secret": "token"
        });
        assert!(admit_set_arguments(&valid).is_ok());
        redact_set_journal_arguments(&mut valid);
        assert_eq!(valid["secret"], json!("token"));
        assert_eq!(valid["values"]["url"], json!("https://gitlab.example.com"));
    }
}
