//! Thin-client presence: `updates.client.register.v1` records a connected client and folds
//! its row into the `updates` View; `updates.client.reload.v1` asks the clients it names to
//! reload, marks their rows, and the `client.reload_requested` rule raises the notification
//! clients and `/v1/events` subscribers see.
//!
//! Presence lives in the daemon's memory: a client registers again each time it connects,
//! and the View keeps the last row it folded across a restart.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::Clock;
use sw_kernel::{
    Clause, EffectCall, EffectError, EffectFuture, Execute, NotificationRule, Predicate, Receipt,
    Refetch, RuleSource, Side,
};

use super::check::ClientRelease;
use super::{RELOAD, RELOAD_RULE, VIEW, failed, reason, version};

pub(super) const REGISTER_INPUT: &str = r#"{"type":"object","additionalProperties":false,"required":["client_id","client_kind","version","platform","update_driver"],"properties":{"client_id":{"type":"string","minLength":1,"maxLength":128},"client_kind":{"type":"string","minLength":1,"maxLength":64},"version":{"type":"string","minLength":1,"maxLength":64},"platform":{"type":"string","minLength":1,"maxLength":64},"update_driver":{"type":"string","minLength":1,"maxLength":64},"api_version":{"type":"integer","minimum":0}}}"#;

pub(super) const RELOAD_INPUT: &str = r#"{"type":"object","additionalProperties":false,"required":["reason"],"properties":{"reason":{"type":"string","minLength":1,"maxLength":512},"client_id":{"type":"string","minLength":1,"maxLength":128},"client_kind":{"type":"string","minLength":1,"maxLength":64},"target_version":{"type":"string","minLength":1,"maxLength":64}}}"#;

/// How long a reload's notification stays in the View.
const RETAIN: SignedDuration = SignedDuration::from_hours(24);

/// What a client registers with.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct Registration {
    pub(super) client_id: String,
    pub(super) client_kind: String,
    pub(super) version: String,
    pub(super) platform: String,
    pub(super) update_driver: String,
    #[serde(default)]
    pub(super) api_version: Option<u32>,
}

/// What a reload asks.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct ReloadRequest {
    reason: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_kind: Option<String>,
    #[serde(default)]
    target_version: Option<String>,
}

/// A registered client, and the reload asked of it since it last registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientPresence {
    registration: Registration,
    last_seen: Timestamp,
    reload: Option<(String, Option<String>)>,
}

#[derive(Debug, Default)]
struct Inner {
    clients: BTreeMap<String, ClientPresence>,
    catalog: BTreeMap<String, ClientRelease>,
}

/// The clients registered with this daemon and the catalog the last check read, shared by the
/// three capabilities.
#[derive(Debug)]
pub struct ClientPresenceStore {
    daemon_api: u32,
    inner: Mutex<Inner>,
}

impl ClientPresenceStore {
    pub fn new(daemon_api: u32) -> Self {
        Self {
            daemon_api,
            inner: Mutex::new(Inner::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn set_catalog(&self, catalog: BTreeMap<String, ClientRelease>) {
        self.lock().catalog = catalog;
    }

    /// Records a client, clearing any reload asked of it: a client registers again once it
    /// reloaded. Its row.
    pub(super) fn register(
        &self,
        registration: Registration,
        now: Timestamp,
    ) -> Map<String, Value> {
        let mut inner = self.lock();
        let presence = ClientPresence {
            registration,
            last_seen: now,
            reload: None,
        };
        let row = self.row(&presence, &inner.catalog);
        inner
            .clients
            .insert(presence.registration.client_id.clone(), presence);
        row
    }

    /// Every client's row, by client ID.
    pub(super) fn rows(&self) -> Vec<Map<String, Value>> {
        let inner = self.lock();
        inner
            .clients
            .values()
            .map(|p| self.row(p, &inner.catalog))
            .collect()
    }

    /// Whether any thin client is registered: `fleet.converge.v1`'s last wave asks each one
    /// to reload.
    pub(crate) fn has_clients(&self) -> bool {
        !self.lock().clients.is_empty()
    }

    /// Registers a thin client as `updates.client.register.v1` would (tests outside this
    /// module).
    #[cfg(test)]
    pub(crate) fn register_test_client(&self, client_id: &str, now: Timestamp) {
        self.register(
            Registration {
                client_id: client_id.to_owned(),
                client_kind: "desktop".into(),
                version: "v0.46.0".into(),
                platform: "linux-amd64".into(),
                update_driver: "self".into(),
                api_version: None,
            },
            now,
        );
    }

    /// Marks every registered thin client to reload.
    pub(crate) fn reload_all(
        &self,
        reason: &str,
        target_version: Option<&str>,
    ) -> Result<Vec<Map<String, Value>>, EffectError> {
        self.reload(&ReloadRequest {
            reason: reason.to_owned(),
            client_id: None,
            client_kind: None,
            target_version: target_version.map(str::to_owned),
        })
    }

    /// Marks the clients `request` names; the rows of those it marked, or a refusal when it
    /// names a client ID that never registered.
    fn reload(&self, request: &ReloadRequest) -> Result<Vec<Map<String, Value>>, EffectError> {
        let mut inner = self.lock();
        if let Some(id) = &request.client_id
            && !inner.clients.contains_key(id)
        {
            return Err(failed(
                reason::SW_UPDATES_CLIENT_UNKNOWN,
                format!("no thin client {id:?} has registered with this daemon"),
                false,
            ));
        }
        let Inner { clients, catalog } = &mut *inner;
        let mut rows = Vec::new();
        for presence in clients.values_mut().filter(|p| {
            request
                .client_id
                .as_ref()
                .is_none_or(|id| *id == p.registration.client_id)
                && request
                    .client_kind
                    .as_ref()
                    .is_none_or(|kind| *kind == p.registration.client_kind)
        }) {
            presence.reload = Some((request.reason.clone(), request.target_version.clone()));
            rows.push(self.row(presence, catalog));
        }
        Ok(rows)
    }

    /// A client's row: compatible when it speaks this daemon's contract version or names
    /// none; a catalog release newer than its version, which this daemon serves, is
    /// available to it.
    fn row(
        &self,
        presence: &ClientPresence,
        catalog: &BTreeMap<String, ClientRelease>,
    ) -> Map<String, Value> {
        let r = &presence.registration;
        let compatible = r.api_version.is_none_or(|v| v == self.daemon_api);
        let available = catalog.get(&r.client_kind).filter(|release| {
            in_rollout(release, &r.client_id)
                && release.min_daemon_api.is_none_or(|m| m <= self.daemon_api)
                && matches!(
                    (version::client(&release.version), version::client(&r.version)),
                    (Some(a), Some(b)) if a.compare(&b) == Some(std::cmp::Ordering::Greater)
                )
        });
        let mut row = Map::new();
        row.insert("key".into(), json!(format!("client:{}", r.client_id)));
        row.insert("kind".into(), json!("client"));
        row.insert("client_id".into(), json!(r.client_id));
        row.insert("client_kind".into(), json!(r.client_kind));
        row.insert("version".into(), json!(r.version));
        row.insert("platform".into(), json!(r.platform));
        row.insert("update_driver".into(), json!(r.update_driver));
        row.insert("compatible".into(), json!(compatible));
        row.insert("reload_requested".into(), json!(presence.reload.is_some()));
        row.insert("last_seen".into(), json!(presence.last_seen));
        if let Some(release) = available {
            row.insert("available_version".into(), json!(release.version));
        }
        if let Some((why, target)) = &presence.reload {
            row.insert("reload_reason".into(), json!(why));
            if let Some(target) = target {
                row.insert("reload_target_version".into(), json!(target));
            }
        }
        row
    }
}

/// Whether `client_id` is offered `release`, by the precedence `sw-client-core`'s
/// `UpdateClientCatalogEntry::in_rollout` applies too: a `rollout_percent` over 100 (which the
/// check already leaves out of the catalog) is invalid and offers it to no one, `required` or
/// not; otherwise `required` always is, an absent `rollout_percent` offers it to every client,
/// `0` to none, and `1..=100` to the clients whose [`rollout_bucket`] is below it.
pub(super) fn in_rollout(release: &ClientRelease, client_id: &str) -> bool {
    if release.rollout_percent.is_some_and(|p| p > 100) {
        return false;
    }
    if release.required == Some(true) {
        return true;
    }
    match release.rollout_percent {
        None => true,
        Some(percent @ 1..=100) => rollout_bucket(client_id) < u64::from(percent),
        Some(_) => false,
    }
}

/// The 0-99 rollout bucket of `client_id`: 64-bit FNV-1a over its UTF-8 bytes, mod 100, as
/// `sw_client_core::rollout_bucket` computes it.
pub(super) fn rollout_bucket(client_id: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in client_id.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash % 100
}

fn rows_receipt(rows: Vec<Map<String, Value>>, summary: String) -> Receipt {
    let mut output = Map::new();
    output.insert(
        "rows".into(),
        Value::Array(rows.into_iter().map(Value::Object).collect()),
    );
    Receipt {
        provider: sw_core::DAEMON_PROVIDER.into(),
        native: Value::Null,
        output,
        summary,
        resource_generation: None,
    }
}

fn arguments<T: for<'de> Deserialize<'de>>(value: &Value) -> Result<T, EffectError> {
    serde_json::from_value(value.clone()).map_err(|e| EffectError {
        code: sw_kernel::Code::Failed,
        reason: reason::SW_UPDATES_ARGUMENTS,
        message: e.to_string(),
        chain: Vec::new(),
        retryable: false,
    })
}

/// `updates.client.register.v1`.
pub(super) struct Register {
    pub(super) store: Arc<ClientPresenceStore>,
    pub(super) clock: Arc<dyn Clock>,
}

impl Execute for Register {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let registration: Registration = arguments(call.arguments)?;
            let summary = format!(
                "Registered {} {} {} on {}.",
                registration.client_kind,
                registration.client_id,
                registration.version,
                registration.platform
            );
            let row = self.store.register(registration, self.clock.now());
            Ok(rows_receipt(vec![row], summary))
        })
    }
}

/// `updates.client.reload.v1`.
pub(super) struct Reload {
    pub(super) store: Arc<ClientPresenceStore>,
    pub(super) clock: Arc<dyn Clock>,
}

impl Reload {
    pub(super) fn run(&self, arguments_value: &Value) -> Result<Receipt, EffectError> {
        let request: ReloadRequest = arguments(arguments_value)?;
        let rows = self.store.reload(&request)?;
        let mut signal = Map::new();
        signal.insert("kind".into(), json!(RELOAD_RULE));
        signal.insert("reason".into(), json!(request.reason));
        signal.insert("requested_at".into(), json!(self.clock.now()));
        for (name, value) in [
            ("client_id", &request.client_id),
            ("client_kind", &request.client_kind),
            ("target_version", &request.target_version),
        ] {
            if let Some(value) = value {
                signal.insert(name.into(), json!(value));
            }
        }
        let summary = format!(
            "Asked {} thin client{} to reload: {}.",
            rows.len(),
            if rows.len() == 1 { "" } else { "s" },
            request.reason
        );
        let mut receipt = rows_receipt(rows, summary);
        receipt
            .output
            .insert("signal".into(), Value::Object(signal));
        Ok(receipt)
    }
}

impl Execute for Reload {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move { self.run(call.arguments) })
    }
}

/// `client.reload_requested`: a reload a person's updater asked for, alerting once it
/// succeeded with the reload's own summary, and naming the updates View to read.
pub(super) fn reload_requested() -> NotificationRule {
    NotificationRule {
        id: RELOAD_RULE.into(),
        source: RuleSource::Operations,
        // Keep subjects disjoint from `operation-settled` (`operation:{id}`) in the shared Router fold.
        key: "client-reload:{id}".into(),
        rows: String::new(),
        alert_when: Predicate(vec![
            Clause::Exists(Side::Previous),
            Clause::is_in(Side::Current, "capability", &[RELOAD]),
            Clause::is_in(Side::Current, "state", &["succeeded"]),
        ]),
        keep: vec!["capability".into()],
        show: vec!["summary".into()],
        refetch: Some(Refetch {
            view: VIEW.into(),
            arguments: Map::new(),
        }),
        message: Some(Arc::new(|f: &Map<String, Value>| {
            f.get("summary")
                .and_then(Value::as_str)
                .unwrap_or("The host asked its thin clients to reload.")
                .to_owned()
        })),
        retain: Some(RETAIN),
    }
}

#[cfg(test)]
mod tests {
    use sw_compute::ManualClock;

    use super::*;

    fn now() -> Timestamp {
        "2026-11-25T21:00:00Z".parse().unwrap()
    }

    fn mac(id: &str, version: &str, api: Option<u32>) -> Registration {
        Registration {
            client_id: id.into(),
            client_kind: "mac-app".into(),
            version: version.into(),
            platform: "darwin-arm64".into(),
            update_driver: "sparkle".into(),
            api_version: api,
        }
    }

    fn release(version: &str, min_daemon_api: Option<u32>) -> BTreeMap<String, ClientRelease> {
        BTreeMap::from([(
            "mac-app".to_owned(),
            ClientRelease {
                version: version.into(),
                archive: format!("ForgeMac-{version}.zip"),
                archive_sha256: "a".repeat(64),
                appcast: None,
                min_daemon_api,
                ..ClientRelease::default()
            },
        )])
    }

    #[test]
    fn a_client_is_offered_only_a_newer_release_this_daemon_serves() {
        let store = ClientPresenceStore::new(8);
        store.set_catalog(release("0.43.0", Some(8)));
        let row = store.register(mac("a", "0.42.0", Some(8)), now());
        assert_eq!(row["key"], "client:a");
        assert_eq!(row["kind"], "client");
        assert_eq!(row["compatible"], true);
        assert_eq!(row["reload_requested"], false);
        assert_eq!(row["available_version"], "0.43.0");

        let current = store.register(mac("b", "0.43.0", None), now());
        assert!(current.get("available_version").is_none());

        // Edge case: a release that needs a newer daemon contract is not offered, and a client
        // speaking another contract version is incompatible.
        store.set_catalog(release("0.44.0", Some(9)));
        let old = store.register(mac("c", "0.42.0", Some(7)), now());
        assert_eq!(old["compatible"], false);
        assert!(old.get("available_version").is_none());
    }

    /// The vector `sw-client-core`'s `rollout_precedence_and_buckets_match_the_shared_vector`
    /// checks too, so the daemon and its clients offer a release to the same clients.
    #[test]
    fn rollout_matches_the_client_core_vector() {
        for (id, bucket) in [
            ("client-0", 15),
            ("client-1", 4),
            ("desktop-1", 37),
            ("", 37),
        ] {
            assert_eq!(rollout_bucket(id), bucket, "{id}");
        }
        let release = |required: Option<bool>, percent: Option<u8>| ClientRelease {
            required,
            rollout_percent: percent,
            ..ClientRelease::default()
        };
        let cases = [
            (None, None, true),
            (None, Some(0), false),
            (None, Some(37), false),
            (None, Some(38), true),
            (None, Some(100), true),
            (None, Some(101), false),
            (Some(true), Some(0), true),
            (Some(true), Some(101), false),
            (Some(false), Some(0), false),
        ];
        for (required, percent, offered) in cases {
            assert_eq!(
                in_rollout(&release(required, percent), "desktop-1"),
                offered,
                "required={required:?} rollout_percent={percent:?}"
            );
        }
    }

    #[test]
    fn a_zero_percent_rollout_offers_nothing_unless_the_release_is_required() {
        let store = ClientPresenceStore::new(8);
        let mut catalog = release("0.43.0", Some(8));
        catalog.get_mut("mac-app").unwrap().rollout_percent = Some(0);
        store.set_catalog(catalog.clone());
        let row = store.register(mac("a", "0.42.0", Some(8)), now());
        assert!(row.get("available_version").is_none(), "{row:?}");

        catalog.get_mut("mac-app").unwrap().required = Some(true);
        store.set_catalog(catalog);
        let row = store.register(mac("a", "0.42.0", Some(8)), now());
        assert_eq!(row["available_version"], "0.43.0");
    }

    // Failure mode: a reload naming a client that never registered is refused, not a silent
    // success, and marks no row.
    #[test]
    fn a_reload_of_an_unknown_client_is_refused_and_marks_nothing() {
        let store = Arc::new(ClientPresenceStore::new(8));
        store.register(mac("a", "0.42.0", Some(8)), now());
        let reload = Reload {
            store: store.clone(),
            clock: Arc::new(ManualClock::new(now())),
        };
        let refused = reload
            .run(&json!({"reason": "activated", "client_id": "ghost"}))
            .expect_err("unknown client");
        assert_eq!(refused.reason, reason::SW_UPDATES_CLIENT_UNKNOWN);
        assert!(!refused.retryable);
        assert_eq!(store.rows()[0]["reload_requested"], false);
    }

    #[test]
    fn a_reload_marks_matching_clients_signals_and_clears_on_reregistration() {
        let store = Arc::new(ClientPresenceStore::new(8));
        store.register(mac("a", "0.42.0", Some(8)), now());
        store.register(
            Registration {
                client_kind: "web-ui".into(),
                ..mac("w", "1.0.0", Some(8))
            },
            now(),
        );
        let reload = Reload {
            store: store.clone(),
            clock: Arc::new(ManualClock::new(now())),
        };
        let receipt = reload
            .run(&json!({"reason": "host activated v0.43.0", "client_kind": "mac-app", "target_version": "v0.43.0"}))
            .expect("reload");
        let rows = receipt.output["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["key"], "client:a");
        assert_eq!(rows[0]["reload_requested"], true);
        assert_eq!(rows[0]["reload_reason"], "host activated v0.43.0");
        assert_eq!(rows[0]["reload_target_version"], "v0.43.0");
        let signal = &receipt.output["signal"];
        assert_eq!(signal["kind"], RELOAD_RULE);
        assert_eq!(signal["client_kind"], "mac-app");
        assert_eq!(signal["requested_at"], json!(now()));
        assert!(signal.get("client_id").is_none());
        assert_eq!(
            receipt.summary,
            "Asked 1 thin client to reload: host activated v0.43.0."
        );

        let web = store
            .rows()
            .into_iter()
            .find(|r| r["client_id"] == "w")
            .unwrap();
        assert_eq!(web["reload_requested"], false);

        let again = store.register(mac("a", "0.43.0", Some(8)), now());
        assert_eq!(again["reload_requested"], false);
        assert!(again.get("reload_reason").is_none());

        // No client registered of the kind: the signal still goes out, to nobody yet.
        let none = reload
            .run(&json!({"reason": "activated", "client_kind": "linux-tray"}))
            .expect("reload of no client");
        assert_eq!(none.output["rows"], json!([]));
    }

    #[test]
    fn the_rule_alerts_on_a_succeeded_reload_and_not_on_other_writes() {
        let rule = reload_requested();
        assert_eq!(rule.id, RELOAD_RULE);
        assert_eq!(rule.key, "client-reload:{id}");
        assert_ne!(rule.key, crate::notify::operation_settled().key);
        let accepted = json!({"capability": RELOAD, "state": "accepted"});
        let done = json!({"capability": RELOAD, "state": "succeeded", "summary": "Asked 2 thin clients to reload: x."});
        let other = json!({"capability": "machine.start.v1", "state": "succeeded"});
        let failed = json!({"capability": RELOAD, "state": "failed"});
        let obj = |v: &Value| v.as_object().unwrap().clone();
        assert!(rule.alert_when.alerts(Some(&obj(&accepted)), &obj(&done)));
        assert!(!rule.alert_when.alerts(None, &obj(&done)));
        assert!(!rule.alert_when.alerts(Some(&obj(&accepted)), &obj(&other)));
        assert!(!rule.alert_when.alerts(Some(&obj(&accepted)), &obj(&failed)));
        let message = rule.message.as_ref().unwrap();
        assert_eq!(message(&obj(&done)), "Asked 2 thin clients to reload: x.");
    }
}
