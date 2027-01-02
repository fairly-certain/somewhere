//! What `forged` holds for brokered access, in memory: the destinations, each grant in force,
//! each machine's channel and the socket open for it now, the secrets it read, and the counts.
//! The broker asks [`Access::decide`] for each request; the answer is read from memory, never
//! an Intent, and the secret is read from the accounts store once per destination.
//!
//! A grant is bound to its machine's incarnation, the channel directory the machine was made
//! with. A machine made again under the same name, or a copy made from a capture, is given
//! another directory, so a grant of the machine before it never answers for it: a machine's
//! grants end when its delete succeeds without a write of their own. The epoch check reads
//! both halves: the socket the request came on must be the one open for the machine now, and
//! the grant must be for the machine's channel now.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde_json::Value;
use sw_compute::SecretReader;
use sw_kernel_types::{ContextId, Reason, Secret};

pub use crate::access_types::{Answer, Ask, GrantRow, REFUSALS_KEPT};
use crate::access_types::{
    BundleEntry, CachedSecret, Refusal, State, active_grant_in_other_context, apply, channel_of,
    destination_claimed_by_other, refuse, view_rows,
};
use crate::context::{ContextPolicy, resolve_machine, secret_key_in_context};
use crate::destination::{Destination, Destinations, plain_path};
use crate::reason;

/// Brokered access as `forged` holds it.
pub struct Access {
    destinations: Destinations,
    secrets: Arc<dyn SecretReader>,
    now: Arc<dyn Fn() -> Timestamp + Send + Sync>,
    state: Mutex<State>,
    ready: tokio::sync::watch::Sender<bool>,
}

impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Access")
            .field("destinations", &self.destinations)
            .finish_non_exhaustive()
    }
}

impl Access {
    pub fn new(
        destinations: Destinations,
        secrets: Arc<dyn SecretReader>,
        now: Arc<dyn Fn() -> Timestamp + Send + Sync>,
    ) -> Self {
        Self {
            destinations,
            secrets,
            now,
            state: Mutex::new(State::default()),
            ready: tokio::sync::watch::Sender::new(false),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn destinations(&self) -> &Destinations {
        &self.destinations
    }

    /// Takes the grant rows of the `access` View the log holds, at the daemon's start, and
    /// lets the grants and revokes waiting for them run.
    pub fn load(&self, rows: &[Value]) {
        let mut state = self.state();
        state.since.get_or_insert((self.now)());
        for row in rows {
            if row.get("kind").and_then(Value::as_str) != Some("grant") {
                continue;
            }
            // The folded View supplies one current row per key at startup. A
            // delayed snapshot must never displace a write already applied here.
            if let Ok(grant) = serde_json::from_value::<GrantRow>(row.clone())
                && !state.grants.contains_key(&grant.key)
            {
                apply(&mut state, grant);
            }
        }
        drop(state);
        self.ready.send_replace(true);
    }

    /// Waits until [`Access::load`] has run.
    pub async fn loaded(&self) {
        let mut ready = self.ready.subscribe();
        let _ = ready.wait_for(|r| *r).await;
    }

    /// Registers or replaces a context access policy.
    pub fn bind_context(&self, policy: ContextPolicy) {
        self.state().contexts.bind_context(policy);
    }

    /// Binds one `(ContextId, destination)` broker destination definition, overriding any global
    /// destination of the same name for Operations and broker asks in `context`.
    pub fn bind_context_destination(&self, context: &ContextId, destination: Destination) {
        self.state()
            .contexts
            .bind_context_destination(context, destination);
    }

    /// Binds a set of `(ContextId, destination)` broker destination definitions for `context`.
    pub fn bind_context_destinations(&self, context: &ContextId, destinations: Destinations) {
        self.state()
            .contexts
            .bind_context_destinations(context, destinations);
    }

    /// Looks up a configured destination for `context`, preferring a context-bound definition
    /// before falling back to global destinations.
    pub fn destination_in_context(&self, context: &ContextId, name: &str) -> Option<Destination> {
        let state = self.state();
        state
            .contexts
            .destination_for(context, name)
            .or_else(|| self.destinations.get(name))
            .cloned()
    }

    /// Reports whether `name` is bound or actively granted in another Context (not `context`).
    pub fn destination_claimed_by_other_context(
        &self,
        context: &ContextId,
        name: &str,
    ) -> Option<ContextId> {
        let state = self.state();
        destination_claimed_by_other(&state, context, name)
    }

    /// Binds a machine or principal (`docker/a`, `machine:docker/a`, or `bundle:...`) to a context.
    pub fn bind_machine_context(&self, machine: &str, context: &str) {
        self.state().contexts.bind_machine(machine, context);
    }

    /// Returns the bound context name for `principal`, if any.
    pub fn context_of(&self, principal: &str) -> Option<String> {
        self.state()
            .contexts
            .context_of(principal)
            .map(str::to_owned)
    }

    /// Resolves and checks the effective `ContextId` for a machine grant or revoke.
    pub fn resolve_machine_context(
        &self,
        call_context: &ContextId,
        explicit_context: Option<&str>,
        is_delegated: bool,
        machine: &str,
        destination: &str,
    ) -> Result<ContextId, String> {
        let state = self.state();
        state.contexts.resolve_machine_context(
            &state.machines,
            call_context,
            explicit_context,
            is_delegated,
            machine,
            destination,
        )
    }

    /// Resolves and checks the effective `ContextId` for a principal grant or revoke.
    pub fn resolve_principal_context(
        &self,
        call_context: &ContextId,
        explicit_context: Option<&str>,
        is_delegated: bool,
        principal: &str,
        destination: &str,
    ) -> Result<ContextId, String> {
        self.state().contexts.resolve_principal_context(
            call_context,
            explicit_context,
            is_delegated,
            principal,
            destination,
        )
    }

    /// Apply a live write in writer Lease order. The random parts of two
    /// Operation IDs issued in the same millisecond can sort either way.
    pub fn apply(&self, row: GrantRow) {
        apply(&mut self.state(), row);
    }

    /// Every machine that has a channel now, by its principal, with its channel. A machine
    /// left out has no channel, and its socket is no longer one.
    pub fn machines(&self, machines: BTreeMap<String, String>) {
        let mut state = self.state();
        let bundles: Vec<String> = state.bundles.keys().cloned().collect();
        state
            .listening
            .retain(|principal, _| machines.contains_key(principal) || bundles.contains(principal));
        state.machines = machines;
    }

    /// The process of a bundle, `bundle:<bundle>@<executable digest>`, runs with
    /// `destinations`, the ones its manifest declares, and `channel`, its executable's
    /// digest: a grant for it binds to that channel, as a machine's binds to its directory.
    pub fn declare_bundle(&self, principal: &str, channel: &str, destinations: Destinations) {
        self.state().bundles.insert(
            principal.to_owned(),
            BundleEntry {
                channel: channel.to_owned(),
                destinations,
            },
        );
    }

    /// The bundle's process ended: its socket is no longer one, and its grants answer no
    /// request until its next start declares it again.
    pub fn end_bundle(&self, principal: &str) {
        let mut state = self.state();
        state.bundles.remove(principal);
        state.listening.remove(principal);
    }

    /// The channel and the declared destination `name` of the running bundle `principal`.
    pub fn bundle_destination(&self, principal: &str, name: &str) -> Option<(String, Destination)> {
        let state = self.state();
        let entry = state.bundles.get(principal)?;
        Some((entry.channel.clone(), self.declared(entry, name)?))
    }

    /// The destination `name` a bundle may reach: one its manifest declares. The `planted`
    /// feature also takes one `access.yaml` configures, to prove the refusal test catches it.
    fn declared(&self, entry: &BundleEntry, name: &str) -> Option<Destination> {
        entry
            .destinations
            .get(name)
            .or_else(|| {
                cfg!(feature = "planted")
                    .then(|| self.destinations.get(name))
                    .flatten()
            })
            .cloned()
    }

    /// The destination `name` as `principal` may reach it in `context`: a bundle's own declared
    /// one, or a context-bound / global destination from `access.yaml`.
    fn destination_of_in_context(
        &self,
        state: &State,
        context: &ContextId,
        principal: &str,
        name: &str,
    ) -> Option<Destination> {
        if principal.starts_with("bundle:") {
            return state
                .bundles
                .get(principal)
                .and_then(|entry| self.declared(entry, name));
        }
        state
            .contexts
            .destination_for(context, name)
            .or_else(|| self.destinations.get(name))
            .cloned()
    }

    /// The socket of `principal` opened with `epoch`: requests on any other are refused.
    pub fn opened(&self, principal: &str, epoch: &str) {
        self.state()
            .listening
            .insert(principal.to_owned(), epoch.to_owned());
    }

    /// The socket of `principal` closed, as at a stop.
    pub fn closed(&self, principal: &str) {
        self.state().listening.remove(principal);
    }

    /// The principal and channel of the machine `machine` names: its own name as the
    /// machines View has it, or a bare name one machine alone ends with.
    pub fn machine(&self, machine: &str) -> Option<(String, String)> {
        resolve_machine(&self.state().machines, machine)
    }

    /// The principal of a grant of `destination` whose machine `machine` names, by its own
    /// name or a bare name one grant's machine alone ends with: what a revoke of a machine
    /// that is gone finds.
    pub fn granted(&self, machine: &str, destination: &str) -> Option<String> {
        self.granted_in_context(&ContextId::default(), machine, destination)
    }

    /// Context-scoped counterpart of [`Self::granted`].
    pub fn granted_in_context(
        &self,
        context: &ContextId,
        machine: &str,
        destination: &str,
    ) -> Option<String> {
        let state = self.state();
        let mut found = state.grants.values().filter(|g| {
            g.context_id() == *context
                && g.destination == destination
                && (g.principal == format!("machine:{machine}")
                    || (!machine.contains('/') && g.principal.rsplit('/').next() == Some(machine)))
        });
        match (found.next(), found.next()) {
            (Some(g), None) => Some(g.principal.clone()),
            _ => None,
        }
    }

    /// The secret of `destination` as `principal` reaches it, read from where the person
    /// keeps it the first time and kept in memory until its credential TTL expires (if any).
    pub async fn secret(&self, principal: &str, destination: &str) -> Result<Arc<Secret>, String> {
        let context = self
            .context_of(principal)
            .and_then(|c| ContextId::new(c).ok())
            .unwrap_or_default();
        self.secret_in_context(&context, principal, destination)
            .await
    }

    /// Context-scoped counterpart of [`Self::secret`], keying cached secrets by
    /// `(ContextId, destination)` so two Contexts never share a secret cache slot.
    pub async fn secret_in_context(
        &self,
        context: &ContextId,
        principal: &str,
        destination: &str,
    ) -> Result<Arc<Secret>, String> {
        let key = secret_key_in_context(context, principal, destination);
        let now = (self.now)();
        if let Some(cached) = self.state().secrets.get(&key)
            && cached.valid_at(now)
        {
            return Ok(cached.secret.clone());
        }
        let d = {
            let state = self.state();
            self.destination_of_in_context(&state, context, principal, destination)
        }
        .ok_or_else(|| format!("no destination is named {destination}"))?;
        let bytes = self
            .secrets
            .secret_in_context(context.as_str(), &d.account)
            .await
            .map_err(|e| format!("the secret {} could not be read: {e}", d.account))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| format!("the secret {} is not text", d.account))?
            .trim()
            .to_owned();
        if text.is_empty() {
            return Err(format!("the secret {} is empty", d.account));
        }
        let secret = Arc::new(Secret::new(text));
        let expires_at = d.credential.ttl().map(|ttl| (self.now)() + ttl);
        self.state().secrets.insert(
            key,
            CachedSecret {
                secret: secret.clone(),
                expires_at,
            },
        );
        Ok(secret)
    }

    /// Decides one request, from memory: the socket it came on is its machine's now, the
    /// destination is configured, a grant for it is in force for the machine as it is now,
    /// and the method and path are inside the grant. The secret is read once, the first time a
    /// granted request needs it.
    pub async fn decide(&self, ask: &Ask) -> Answer {
        let context = self
            .context_of(&ask.principal)
            .and_then(|c| ContextId::new(c).ok())
            .unwrap_or_default();
        self.decide_in_context(&context, ask).await
    }

    /// Decides one request within an explicit `ContextId`, enforcing `(ContextId, destination)`
    /// isolation across concurrent Contexts.
    pub async fn decide_in_context(&self, context: &ContextId, ask: &Ask) -> Answer {
        let mut read = false;
        loop {
            let answer = self.check_in_context(context, ask);
            match answer {
                Checked::Answer(answer) => {
                    self.count_in_context(context, ask, &answer);
                    return answer;
                }
                Checked::NeedsSecret if !read => {
                    read = true;
                    if let Err(message) = self
                        .secret_in_context(context, &ask.principal, &ask.destination)
                        .await
                    {
                        tracing::warn!(destination = %ask.destination, "access.secret_unreadable");
                        let answer = refuse(reason::SW_ACCESS_SECRET, message);
                        self.count_in_context(context, ask, &answer);
                        return answer;
                    }
                }
                Checked::NeedsSecret => {
                    let answer = refuse(
                        reason::SW_ACCESS_SECRET,
                        format!("the secret of {} is not held", ask.destination),
                    );
                    self.count_in_context(context, ask, &answer);
                    return answer;
                }
            }
        }
    }

    fn check_in_context(&self, context: &ContextId, ask: &Ask) -> Checked {
        let state = self.state();
        let epochs = !cfg!(feature = "planted");
        if epochs && state.listening.get(&ask.principal) != Some(&ask.epoch) {
            return Checked::Answer(refuse(
                reason::SW_ACCESS_EPOCH,
                format!(
                    "the socket this request came on is no longer {}'s: it closed when the machine stopped, or swd opened another since",
                    ask.principal
                ),
            ));
        }
        if let Err(message) =
            state
                .contexts
                .check_principal_in_context(context, &ask.principal, &ask.destination)
        {
            return Checked::Answer(refuse(reason::SW_CONTEXT_BOUNDARY_VIOLATION, message));
        }
        let Some(destination) =
            self.destination_of_in_context(&state, context, &ask.principal, &ask.destination)
        else {
            if !ask.principal.starts_with("bundle:")
                && let Some(other) = destination_claimed_by_other(&state, context, &ask.destination)
            {
                return Checked::Answer(refuse(
                    reason::SW_CONTEXT_BOUNDARY_VIOLATION,
                    format!(
                        "context {:?} principal {} cannot access destination {:?}: bound in context {:?}",
                        context.as_str(),
                        ask.principal,
                        ask.destination,
                        other.as_str()
                    ),
                ));
            }
            return Checked::Answer(refuse(
                reason::SW_ACCESS_DESTINATION_UNKNOWN,
                format!(
                    "{} reaches no destination named {:?}",
                    ask.principal, ask.destination
                ),
            ));
        };
        let key = GrantRow::key_in_context(context, &ask.principal, &ask.destination);
        let Some(grant) = state.grants.get(&key).filter(|g| g.active()) else {
            if let Some(other) = active_grant_in_other_context(&state, context, &ask.destination) {
                return Checked::Answer(refuse(
                    reason::SW_CONTEXT_BOUNDARY_VIOLATION,
                    format!(
                        "context {:?} principal {} holds no grant of {:?}; active grant exists only in context {:?}",
                        context.as_str(),
                        ask.principal,
                        ask.destination,
                        other.as_str()
                    ),
                ));
            }
            return Checked::Answer(refuse(
                reason::SW_ACCESS_NOT_GRANTED,
                format!("{} holds no grant of {}", ask.principal, ask.destination),
            ));
        };
        if epochs && grant.channel.as_ref() != channel_of(&state, &ask.principal) {
            return Checked::Answer(refuse(
                reason::SW_ACCESS_EPOCH,
                format!(
                    "the grant of {} was made for an earlier machine named {}; a machine made again, or made from a capture, holds no grant of the one before it",
                    ask.destination, ask.principal
                ),
            ));
        }
        let method = ask.method.to_ascii_uppercase();
        if !grant.methods.contains(&method) {
            return Checked::Answer(refuse(
                reason::SW_ACCESS_METHOD,
                format!(
                    "the grant of {} allows {}, not {method}",
                    ask.destination,
                    grant.methods.join(", ")
                ),
            ));
        }
        let (base, rewrite_path) = if let Some(after_at) = ask.path.strip_prefix("/@") {
            if destination.credential != crate::destination::Credential::None
                || destination.allowed_hosts.is_empty()
            {
                return Checked::Answer(refuse(
                    reason::SW_ACCESS_PATH,
                    format!(
                        "per-request host routing is only allowed on credential=none destinations with allowed_hosts, not {}",
                        ask.destination
                    ),
                ));
            }
            let Some(slash) = after_at.find('/') else {
                return Checked::Answer(refuse(
                    reason::SW_ACCESS_PATH,
                    format!(
                        "per-request host path {:?} is missing a path after host",
                        ask.path
                    ),
                ));
            };
            let host = &after_at[..slash];
            let rest = &after_at[slash..];
            if let Err(detail) = crate::destination_base::validate_allowed_host(&destination, host)
            {
                return Checked::Answer(refuse(
                    reason::SW_ACCESS_PATH,
                    format!("the destination {}: {detail}", ask.destination),
                ));
            }
            let (rest_path, rest_query) = match rest.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (rest, None),
            };
            if rest_path.contains('#')
                || !plain_path(rest_path)
                || !grant
                    .paths
                    .iter()
                    .any(|p| rest_path.starts_with(p.as_str()))
            {
                return Checked::Answer(refuse(
                    reason::SW_ACCESS_PATH,
                    format!(
                        "the grant of {} allows paths under {}, not {rest_path}",
                        ask.destination,
                        grant.paths.join(", ")
                    ),
                ));
            }
            if let Some(query) = rest_query
                && query
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || c == '#')
            {
                return Checked::Answer(refuse(
                    reason::SW_ACCESS_PATH,
                    format!(
                        "per-request query for {} must not contain control characters, whitespace, or fragments",
                        ask.destination
                    ),
                ));
            }
            (format!("https://{host}"), Some(rest.to_owned()))
        } else {
            let path = ask.path.split(['?', '#']).next().unwrap_or_default();
            if !plain_path(path) || !grant.paths.iter().any(|p| path.starts_with(p.as_str())) {
                return Checked::Answer(refuse(
                    reason::SW_ACCESS_PATH,
                    format!(
                        "the grant of {} allows paths under {}, not {path}",
                        ask.destination,
                        grant.paths.join(", ")
                    ),
                ));
            }
            (destination.base.clone(), None)
        };
        let header = if destination.credential == crate::destination::Credential::None {
            None
        } else {
            let now = (self.now)();
            let Some(cached) = state
                .secrets
                .get(&secret_key_in_context(
                    context,
                    &ask.principal,
                    &ask.destination,
                ))
                .filter(|entry| entry.valid_at(now))
            else {
                return Checked::NeedsSecret;
            };
            destination.credential.header(cached.secret.expose())
        };
        Checked::Answer(Answer::Allow {
            base,
            header,
            rewrite_path,
        })
    }

    fn count_in_context(&self, context: &ContextId, ask: &Ask, answer: &Answer) {
        let now = (self.now)();
        let mut state = self.state();
        state.since.get_or_insert(now);
        let key = GrantRow::key_in_context(context, &ask.principal, &ask.destination);
        let usage = state.usage.entry(key).or_default();
        usage.requests += 1;
        usage.last = Some(now);
        match answer {
            Answer::Allow { .. } => usage.allowed += 1,
            Answer::Refuse { reason, .. } => {
                *usage.refused.entry(reason.to_string()).or_default() += 1;
                let kept = state.refusals.entry(ask.principal.clone()).or_default();
                if kept.len() == REFUSALS_KEPT {
                    kept.pop_front();
                }
                kept.push_back(Refusal {
                    at: now,
                    destination: ask.destination.clone(),
                    method: ask.method.clone(),
                    path: ask
                        .path
                        .split(['?', '#'])
                        .next()
                        .unwrap_or_default()
                        .to_owned(),
                    reason: reason.to_string(),
                });
            }
        }
    }

    /// The bytes one answered request moved, which the broker reports when it ends.
    pub fn used(&self, principal: &str, destination: &str, bytes: u64) {
        let mut state = self.state();
        let context = state
            .contexts
            .context_of(principal)
            .and_then(|c| ContextId::new(c).ok())
            .unwrap_or_default();
        let usage = state
            .usage
            .entry(GrantRow::key_in_context(&context, principal, destination))
            .or_default();
        usage.bytes = usage.bytes.saturating_add(bytes);
    }

    /// A request the broker refused before it asked, such as one that carried its own
    /// credential, counted as a refusal of its principal.
    pub fn refused_at_broker(&self, ask: &Ask, reason: Reason, message: &str) {
        let context = self
            .context_of(&ask.principal)
            .and_then(|c| ContextId::new(c).ok())
            .unwrap_or_default();
        self.count_in_context(
            &context,
            ask,
            &Answer::Refuse {
                reason,
                message: message.to_owned(),
            },
        );
    }

    /// The usage and principal rows of the `access` View, as `access.observe.v1` reads them.
    pub fn rows(&self) -> Vec<Value> {
        view_rows(&self.state())
    }
}

enum Checked {
    Answer(Answer),
    NeedsSecret,
}

#[cfg(test)]
mod gcp_ttl_tests {
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

    use jiff::SignedDuration;
    use sw_compute::ProcessError;
    use sw_kernel::EffectFuture;

    use super::*;
    use crate::destination::{Credential, Destination};

    #[derive(Debug)]
    struct CountingSecrets {
        reads: AtomicUsize,
    }

    impl SecretReader for CountingSecrets {
        fn secret<'a>(&'a self, _name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
            Box::pin(async move {
                let n = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(format!("ya29.token-{n}").into_bytes())
            })
        }
    }

    #[tokio::test]
    async fn gcp_bearer_refreshes_secret_when_ttl_elapses() {
        let clock_secs = Arc::new(AtomicI64::new(1_700_000_000));
        let now_clock = clock_secs.clone();
        let secrets = Arc::new(CountingSecrets {
            reads: AtomicUsize::new(0),
        });
        let dest = Destination {
            name: "gcp-compute".into(),
            base: "https://compute.googleapis.com".into(),
            account: "gcloud".into(),
            credential: Credential::GcpBearer,
            methods: vec!["GET".into()],
            paths: vec!["/compute/v1/projects/".into()],
            allowed_hosts: Vec::new(),
            configurable_base: false,
        }
        .checked()
        .expect("valid destination");
        let access = Access::new(
            Destinations::new(vec![dest]).expect("destinations"),
            secrets.clone(),
            Arc::new(move || {
                Timestamp::from_second(now_clock.load(Ordering::SeqCst)).expect("timestamp")
            }),
        );
        access.opened("m1", "e1");
        access.apply(GrantRow {
            key: GrantRow::key_of("m1", "gcp-compute"),
            kind: "grant".into(),
            principal: "m1".into(),
            destination: "gcp-compute".into(),
            state: "active".into(),
            methods: vec!["GET".into()],
            paths: vec!["/compute/v1/projects/".into()],
            channel: None,
            operation: "op1".into(),
            at: Timestamp::UNIX_EPOCH,
        });
        let ask = Ask {
            principal: "m1".into(),
            epoch: "e1".into(),
            destination: "gcp-compute".into(),
            method: "GET".into(),
            path: "/compute/v1/projects/p/zones/z".into(),
        };

        let first = access.decide(&ask).await;
        let second = access.decide(&ask).await;
        assert_eq!(secrets.reads.load(Ordering::SeqCst), 1);
        assert!(
            matches!(first, Answer::Allow { header: Some((_, ref v)), .. } if v == "Bearer ya29.token-1")
        );
        assert!(
            matches!(second, Answer::Allow { header: Some((_, ref v)), .. } if v == "Bearer ya29.token-1")
        );

        // Advance clock past the 5-minute GcpBearer TTL.
        clock_secs.fetch_add(SignedDuration::from_mins(5).as_secs(), Ordering::SeqCst);
        let third = access.decide(&ask).await;
        assert_eq!(secrets.reads.load(Ordering::SeqCst), 2);
        assert!(
            matches!(third, Answer::Allow { header: Some((_, ref v)), .. } if v == "Bearer ya29.token-2")
        );
    }

    #[tokio::test]
    async fn credential_none_per_request_host_routing_allows_matching_host_without_secrets() {
        let secrets = Arc::new(CountingSecrets {
            reads: AtomicUsize::new(0),
        });
        let signed = Destination {
            name: "boat-transfer".into(),
            base: "https://on.boat.dev".into(),
            account: String::new(),
            credential: Credential::None,
            methods: vec!["GET".into(), "PUT".into()],
            paths: vec!["/file-transfer".into()],
            allowed_hosts: vec!["*.on.boat.dev".into()],
            configurable_base: false,
        }
        .checked()
        .expect("valid signed destination");
        let signed_no_hosts = Destination {
            name: "plain-none".into(),
            base: "https://static.example.com".into(),
            account: String::new(),
            credential: Credential::None,
            methods: vec!["GET".into()],
            paths: vec!["/".into()],
            allowed_hosts: Vec::new(),
            configurable_base: false,
        }
        .checked()
        .expect("valid plain none destination");
        let bearer = Destination {
            name: "bearer-dest".into(),
            base: "https://api.example.com".into(),
            account: "API_TOKEN".into(),
            credential: Credential::Bearer,
            methods: vec!["GET".into()],
            paths: vec!["/".into()],
            allowed_hosts: vec!["*.on.boat.dev".into()],
            configurable_base: false,
        }
        .checked()
        .expect("valid bearer destination");
        let access = Access::new(
            Destinations::new(vec![signed, signed_no_hosts, bearer]).expect("destinations"),
            secrets.clone(),
            Arc::new(|| Timestamp::UNIX_EPOCH),
        );
        access.opened("m1", "e1");
        for (dest, paths) in [
            ("boat-transfer", vec!["/file-transfer"]),
            ("plain-none", vec!["/"]),
            ("bearer-dest", vec!["/"]),
        ] {
            access.apply(GrantRow {
                key: GrantRow::key_of("m1", dest),
                kind: "grant".into(),
                principal: "m1".into(),
                destination: dest.into(),
                state: "active".into(),
                methods: vec!["GET".into(), "PUT".into()],
                paths: paths.into_iter().map(str::to_owned).collect(),
                channel: None,
                operation: format!("op-{dest}"),
                at: Timestamp::UNIX_EPOCH,
            });
        }

        // Valid wildcard host routing rewrites base and path with no credential header.
        let allowed = access
            .decide(&Ask {
                principal: "m1".into(),
                epoch: "e1".into(),
                destination: "boat-transfer".into(),
                method: "PUT".into(),
                path: "/@box-node-a30972dc49b49f75.on.boat.dev/file-transfer?op=upload&sig=abc"
                    .into(),
            })
            .await;
        assert_eq!(
            allowed,
            Answer::Allow {
                base: "https://box-node-a30972dc49b49f75.on.boat.dev".into(),
                header: None,
                rewrite_path: Some("/file-transfer?op=upload&sig=abc".into()),
            }
        );
        assert_eq!(secrets.reads.load(Ordering::SeqCst), 0);

        // Boat signed URL with percent-encoded path in query parameter is allowed verbatim.
        let boat_signed_path = "/@box-node-a30972dc49b49f75.on.boat.dev/file-transfer?op=upload&path=%2Ftmp%2F.sw-stage-abc.tmp&exp=1798924000&sig=deadbeef";
        let allowed_signed = access
            .decide(&Ask {
                principal: "m1".into(),
                epoch: "e1".into(),
                destination: "boat-transfer".into(),
                method: "PUT".into(),
                path: boat_signed_path.into(),
            })
            .await;
        assert_eq!(
            allowed_signed,
            Answer::Allow {
                base: "https://box-node-a30972dc49b49f75.on.boat.dev".into(),
                header: None,
                rewrite_path: Some(
                    "/file-transfer?op=upload&path=%2Ftmp%2F.sw-stage-abc.tmp&exp=1798924000&sig=deadbeef"
                        .into()
                ),
            }
        );

        // Fail closed on disallowed hosts, URL tricks, traversal, encoded slash in path,
        // query control/whitespace/fragment, uppercase, and missing path.
        for bad_path in [
            "/@evil.com/file-transfer?sig=abc",
            "/@127.0.0.1/file-transfer?sig=abc",
            "/@box-node.on.boat.dev:8443/file-transfer?sig=abc",
            "/@box-node.on.boat.dev@evil.com/file-transfer?sig=abc",
            "/@BOX-node.on.boat.dev/file-transfer?sig=abc",
            "/@box-node.on.boat.dev",
            "/@/file-transfer",
            "/@box-node.on.boat.dev/file-transfer/../admin",
            "/@box-node-abc.on.boat.dev/file%2Ftransfer?op=upload",
            "/@box-node-abc.on.boat.dev/file-transfer?op=upload#frag",
            "/@box-node-abc.on.boat.dev/file-transfer#frag",
            "/@box-node-abc.on.boat.dev/file-transfer?op=up load",
            "/@box-node-abc.on.boat.dev/file-transfer?op=upload\n",
            "/@box-node.on.boat.dev/other",
        ] {
            let refused = access
                .decide(&Ask {
                    principal: "m1".into(),
                    epoch: "e1".into(),
                    destination: "boat-transfer".into(),
                    method: "GET".into(),
                    path: bad_path.into(),
                })
                .await;
            assert!(
                matches!(&refused, Answer::Refuse { reason, .. } if reason.as_str() == "SW_ACCESS_PATH"),
                "expected SW_ACCESS_PATH for {bad_path:?}, got {refused:?}"
            );
        }

        // Fail closed on secret-bearing (Bearer) destination with /@host/...
        let bearer_refused = access
            .decide(&Ask {
                principal: "m1".into(),
                epoch: "e1".into(),
                destination: "bearer-dest".into(),
                method: "GET".into(),
                path: "/@box-node.on.boat.dev/file-transfer".into(),
            })
            .await;
        assert!(
            matches!(&bearer_refused, Answer::Refuse { reason, .. } if reason.as_str() == "SW_ACCESS_PATH"),
            "expected SW_ACCESS_PATH for bearer destination, got {bearer_refused:?}"
        );

        // Fail closed on Credential::None with empty allowed_hosts.
        let empty_hosts_refused = access
            .decide(&Ask {
                principal: "m1".into(),
                epoch: "e1".into(),
                destination: "plain-none".into(),
                method: "GET".into(),
                path: "/@box-node.on.boat.dev/file-transfer".into(),
            })
            .await;
        assert!(
            matches!(&empty_hosts_refused, Answer::Refuse { reason, .. } if reason.as_str() == "SW_ACCESS_PATH"),
            "expected SW_ACCESS_PATH for empty allowed_hosts, got {empty_hosts_refused:?}"
        );
        assert_eq!(secrets.reads.load(Ordering::SeqCst), 0);
    }
}
