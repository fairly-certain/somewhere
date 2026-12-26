//! Keeps VPN intent true between requests. Nothing else notices when the VPN engine restarts or a
//! laptop wakes, so without this a person returns to sharing that is on but dead, or to a tunnel
//! waiting for a code that is sitting in their password manager.
//!
//! It only ever restores what a person already asked for: sharing they turned on, and a tunnel that
//! was up. It never starts a VPN that was off, it answers each code request at most once, and a
//! password manager that says no is not asked again until the person connects.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use sw_compute::{Clock, SecretKind, SecretReader};
use sw_core::Daemon;
use sw_family_vpn::{
    BridgeSyncOptions, GatewayPlacement, LiveProfileStatus, ProfileConnectRequest,
    VpnGatewayController as _, VpnProfileStore as _,
};
use sw_kernel::Principal;

use crate::vpn_gateway::HostVpnGatewayController;
use crate::vpn_profiles::HostVpnProfileStore;

const TICK: Duration = Duration::from_secs(5);
/// When no tunnel is up or returning, all known profiles are stopped, and local sharing is not
/// configured for this host, back off so the daemon stops waking the helper socket every 5 seconds.
const IDLE_TICK: Duration = Duration::from_secs(30);
/// While a tunnel is being brought back, so its code request is answered as soon as it is made.
const BUSY_TICK: Duration = Duration::from_secs(1);
const FIRST_RETRY: SignedDuration = SignedDuration::from_secs(15);
const LAST_RETRY: SignedDuration = SignedDuration::from_mins(5);
const CONTEXT: &str = "default";

/// The keeper, which acts only once [`run`] is spawned with it.
#[derive(Debug)]
#[must_use = "nothing restores the VPN until the keeper runs"]
pub(crate) struct Keeper {
    pub(crate) store: Arc<HostVpnProfileStore>,
    pub(crate) gateway: Arc<HostVpnGatewayController>,
    pub(crate) secrets: Option<Arc<dyn SecretReader>>,
    pub(crate) clock: Arc<dyn Clock>,
}

/// Spaces repeated tries further and further apart, without ever giving up.
#[derive(Debug, Default)]
struct Backoff(Option<(Timestamp, SignedDuration)>);

impl Backoff {
    fn is_due(&mut self, now: Timestamp) -> bool {
        let wait = match self.0 {
            Some((next, _)) if now < next => return false,
            Some((_, wait)) => (wait + wait).min(LAST_RETRY),
            None => FIRST_RETRY,
        };
        self.0 = Some((now + wait, wait));
        true
    }
}

#[derive(Debug, Default)]
struct Memory {
    /// The VPN engine last seen running. A new one has forgotten every tunnel.
    engine: Option<String>,
    /// What the engine last said of each profile, to notice a change nobody requested.
    states: BTreeMap<String, String>,
    /// Profiles seen connected and not since stopped by a person or a failure.
    up: BTreeSet<String>,
    /// Tunnels that were up in an engine that has since restarted, to start again.
    lost: BTreeMap<String, Backoff>,
    /// Code requests already answered.
    answered: BTreeSet<String>,
    /// Whether gateway sharing is configured for this host.
    local_sharing_configured: bool,
    sharing_retry: Backoff,
}

/// What reading a dropped tunnel's one-time code came to.
enum Code {
    Fresh(String),
    /// The current code was already sent, so the next one is needed.
    NotYet,
    Unreadable(String),
}

/// Outcome of checking local gateway sharing without touching the bridge socket when unconfigured.
#[derive(Debug, PartialEq, Eq)]
enum SharingProbe {
    NotConfigured,
    RunningOrUnavailable,
    Stopped(GatewayPlacement, Option<String>),
}

impl HostVpnGatewayController {
    /// Checks sharing that is on for this computer while the helper is answering but not running
    /// it, as after the helper restarts. Returns [`SharingProbe::NotConfigured`] without touching
    /// the bridge socket if `gateway.json` is absent or does not target this host.
    async fn stopped_local_sharing(&self) -> SharingProbe {
        let Some((placement, advertised_prefix)) = self.local_sharing_target() else {
            return SharingProbe::NotConfigured;
        };
        let Ok(bridge) = self.query_bridge("GET", "/v1/gateway", None, 2).await else {
            return SharingProbe::RunningOrUnavailable;
        };
        if !bridge.running && bridge.auth_url.is_none() {
            SharingProbe::Stopped(placement, advertised_prefix)
        } else {
            SharingProbe::RunningOrUnavailable
        }
    }
}

impl Memory {
    /// Notes the running `engine` and what it says of each profile, and answers whether anything
    /// changed since the last look.
    fn observe(&mut self, engine: String, live: &BTreeMap<String, LiveProfileStatus>) -> bool {
        let restarted = self.engine.as_ref().is_some_and(|known| *known != engine);
        if restarted {
            for id in &self.up {
                self.lost.entry(id.clone()).or_default();
            }
        }
        self.engine = Some(engine);
        let states = live
            .iter()
            .map(|(id, live)| (id.clone(), live.state.clone()))
            .collect();
        let changed = restarted || self.states != states;
        self.states = states;
        changed
    }

    fn forget(&mut self, id: &str) {
        self.up.remove(id);
        self.lost.remove(id);
    }

    /// Notes `live` and says whether it is a tunnel that dropped and now waits for a code nobody has
    /// answered. A profile that never came up is a person's own attempt, answered by theirs.
    fn owes_an_answer(&mut self, live: &LiveProfileStatus) -> bool {
        match live.state.as_str() {
            "connected" => {
                self.up.insert(live.id.clone());
                false
            }
            "connecting" => false,
            "needs_code" => {
                self.up.contains(&live.id)
                    && !self.answered.contains(&live.attempt_id)
                    && sw_family_vpn::allows_automatic_code(live)
            }
            _ => {
                self.up.remove(&live.id);
                false
            }
        }
    }
}

/// Runs `keeper`, when this daemon has one, until the daemon's lifetime ends.
pub(crate) async fn run(keeper: Option<Keeper>, daemon: Daemon) {
    if let Some(keeper) = keeper {
        keeper.watch(daemon).await;
    }
}

impl Keeper {
    async fn watch(self, daemon: Daemon) {
        let mut memory = Memory::default();
        loop {
            // Register wake before ticking so any manual connect or gateway placement save
            // that lands during the tick or sleep interrupts IDLE_TICK immediately.
            let wake = self.store.keeper_wake().notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            if self.tick(&mut memory).await {
                // The VPN View is otherwise read once a minute, long enough to show a tunnel as
                // up after it dropped.
                let by = Principal::Daemon(daemon.info().id);
                if let Err(error) = daemon
                    .refresh_view_if_stale(sw_family_vpn::VPN_VIEW, 0, 0, by)
                    .await
                {
                    tracing::warn!(%error, "could not refresh the VPN status");
                }
            }
            let pause = self.poll_interval(&memory);
            #[expect(
                clippy::disallowed_methods,
                reason = "the keeper watches for wakes and restarts on a real-time interval"
            )]
            let sleep = tokio::time::sleep(pause);
            tokio::select! {
                _ = wake => {}
                _ = sleep => {}
            }
        }
    }

    fn poll_interval(&self, memory: &Memory) -> Duration {
        if !memory.lost.is_empty() || self.is_returning(memory) {
            BUSY_TICK
        } else if memory.up.is_empty()
            && !memory.local_sharing_configured
            && memory
                .states
                .values()
                .all(|state| state == "disconnected" || state == "off")
        {
            IDLE_TICK
        } else {
            TICK
        }
    }

    /// Whether a tunnel that was up is on its way back.
    fn is_returning(&self, memory: &Memory) -> bool {
        memory.up.iter().any(|id| {
            memory
                .states
                .get(id)
                .is_some_and(|state| matches!(state.as_str(), "connecting" | "needs_code"))
        })
    }

    /// One look at the engine, answering whether what a person sees has changed.
    async fn tick(&self, memory: &mut Memory) -> bool {
        let tunnels = self.keep_tunnels(memory).await;
        let sharing = self.keep_sharing(memory).await;
        tunnels || sharing
    }

    async fn keep_tunnels(&self, memory: &mut Memory) -> bool {
        // An engine that does not answer is on its way back or gone. Either way what was up stays
        // remembered until one does.
        let Some((engine, live)) = self.store.live_snapshot().await else {
            return false;
        };
        let changed = memory.observe(engine, &live);
        // What `live` says of a lost tunnel is from before it was started again. Read as its present
        // state it would look like one a person had stopped.
        let lost: BTreeSet<_> = memory.lost.keys().cloned().collect();
        self.start_lost(memory, &live).await;
        for (id, live) in live {
            if lost.contains(&id) {
                continue;
            }
            if self.store.was_turned_off(&id) {
                memory.forget(&id);
                continue;
            }
            if !memory.owes_an_answer(&live) || self.store.is_connecting(&id).await {
                continue;
            }
            self.answer(memory, &id, live.attempt_id).await;
        }
        changed
    }

    /// Starts each tunnel that was up when the engine restarted.
    async fn start_lost(&self, memory: &mut Memory, live: &BTreeMap<String, LiveProfileStatus>) {
        for id in memory.lost.keys().cloned().collect::<Vec<_>>() {
            let Ok(profile) = self.store.poll_profile(&id).await else {
                memory.forget(&id);
                continue;
            };
            if self.store.was_turned_off(&id) {
                memory.forget(&id);
                continue;
            }
            let started = live.get(&id).is_some_and(|live| {
                matches!(
                    live.state.as_str(),
                    "connected" | "connecting" | "needs_code"
                )
            });
            if started || self.store.is_connecting(&id).await {
                memory.lost.remove(&id);
                continue;
            }
            if !memory
                .lost
                .get_mut(&id)
                .is_some_and(|retry| retry.is_due(self.clock.now()))
            {
                continue;
            }
            let password_override = match profile.password_binding.as_deref() {
                None => None,
                Some(binding) => match self.read(binding, None).await {
                    Ok(password) => Some(password),
                    Err(error) => {
                        tracing::warn!(profile = %id, %error, "could not read the password to restore a VPN");
                        memory.forget(&id);
                        continue;
                    }
                },
            };
            let request = ProfileConnectRequest {
                id: id.clone(),
                attempt_id: None,
                code: None,
                password_override,
            };
            match self.store.connect(request).await {
                Ok(_) => {
                    tracing::info!(profile = %id, "started a VPN again after the VPN helper restarted");
                    memory.lost.remove(&id);
                    memory.states.insert(id, "connecting".into());
                }
                Err(error) => {
                    tracing::warn!(profile = %id, %error, "could not start a VPN again yet");
                }
            }
        }
    }

    /// Answers the code request `attempt` of a tunnel that dropped.
    async fn answer(&self, memory: &mut Memory, id: &str, attempt: String) {
        let code = match self.fresh_code(id).await {
            Code::Fresh(code) => code,
            Code::NotYet => return,
            Code::Unreadable(error) => {
                // Asking again would put the same prompt in front of someone who dismissed it.
                tracing::warn!(profile = %id, %error, "a dropped VPN waits for a person to connect it");
                memory.forget(id);
                return;
            }
        };
        memory.answered.insert(attempt.clone());
        let answer = ProfileConnectRequest {
            id: id.to_owned(),
            attempt_id: Some(attempt),
            code: Some(code),
            password_override: None,
        };
        match self.store.connect(answer).await {
            Ok(_) => tracing::info!(profile = %id, "signed a dropped VPN back in"),
            Err(error) => {
                tracing::warn!(profile = %id, %error, "could not sign a dropped VPN back in");
            }
        }
    }

    async fn fresh_code(&self, id: &str) -> Code {
        let binding = match self.store.poll_profile(id).await {
            Ok(profile) => profile.otp_binding,
            Err(error) => return Code::Unreadable(error),
        };
        let Some(binding) = binding else {
            return Code::Unreadable("no saved code source".into());
        };
        match self.read(&binding, Some(SecretKind::Otp)).await {
            Ok(code) if self.store.code_was_used(id, &code) => Code::NotYet,
            Ok(code) => Code::Fresh(code),
            Err(error) => Code::Unreadable(error),
        }
    }

    /// The secret `binding` names, without its line ending.
    async fn read(&self, binding: &str, kind: Option<SecretKind>) -> Result<String, String> {
        let secrets = self
            .secrets
            .as_ref()
            .ok_or("no password manager is connected")?;
        let secret = secrets
            .resolve_binding(CONTEXT, binding, kind)
            .await
            .map_err(|error| format!("'{binding}' could not be read: {error}"))?;
        let text = secret
            .bytes
            .as_str()
            .map_err(|_| format!("'{binding}' is not text"))?;
        let text = match kind {
            Some(SecretKind::Otp) => text.trim(),
            _ => text.trim_end_matches(['\r', '\n']),
        };
        if text.is_empty() {
            return Err(format!("'{binding}' is empty"));
        }
        Ok(text.to_owned())
    }

    async fn keep_sharing(&self, memory: &mut Memory) -> bool {
        let placement = match self.gateway.stopped_local_sharing().await {
            SharingProbe::NotConfigured => {
                memory.local_sharing_configured = false;
                memory.sharing_retry = Backoff::default();
                return false;
            }
            SharingProbe::RunningOrUnavailable => {
                memory.local_sharing_configured = true;
                memory.sharing_retry = Backoff::default();
                return false;
            }
            SharingProbe::Stopped(placement, _) => {
                memory.local_sharing_configured = true;
                placement
            }
        };
        if !memory.sharing_retry.is_due(self.clock.now()) {
            return false;
        }
        // Strictly confirm persisted intent right before restoring sharing so a stale cache entry
        // can never revive sharing that was just turned off.
        let Ok(strict) = self.gateway.load_state_strict() else {
            return false;
        };
        if strict.placement != placement {
            memory.local_sharing_configured = false;
            return false;
        }
        let synthetic_prefix = strict.advertised_prefix;
        match self.restore_sharing(placement, synthetic_prefix).await {
            Ok(true) => {
                tracing::info!("restored VPN sharing after the VPN helper restarted");
                true
            }
            Ok(false) => {
                tracing::warn!("the VPN helper took the request to share but is not sharing yet");
                false
            }
            Err(error) => {
                tracing::warn!(%error, "could not restore VPN sharing yet");
                false
            }
        }
    }

    async fn restore_sharing(
        &self,
        placement: GatewayPlacement,
        synthetic_prefix: Option<String>,
    ) -> Result<bool, String> {
        let domains = self
            .store
            .list()
            .await?
            .into_iter()
            .filter(|p| p.enabled)
            .flat_map(|p| p.domains)
            .collect();
        // The helper keeps the node's Tailscale identity, so it comes back at the same address and
        // the tailnet's DNS needs no change.
        let bridge = self
            .gateway
            .sync_bridge_with_options(
                placement,
                BridgeSyncOptions {
                    domains,
                    synthetic_prefix,
                    ..BridgeSyncOptions::default()
                },
            )
            .await?;
        Ok(bridge.running)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::{Value, json};
    use sw_compute::{
        HttpRequest, HttpResponse, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner,
        UnixHttp,
    };
    use sw_family_vpn::{NetdClient, ProfileUpsertRequest, VpnDriver};
    use sw_kernel::EffectFuture;

    use super::*;

    fn live(state: &str, attempt: &str) -> LiveProfileStatus {
        LiveProfileStatus {
            id: "work".into(),
            state: state.into(),
            attempt_id: attempt.into(),
            ..LiveProfileStatus::default()
        }
    }

    #[test]
    fn only_a_tunnel_that_was_up_is_signed_back_in_and_only_once() {
        let mut memory = Memory::default();
        assert!(
            !memory.owes_an_answer(&live("needs_code", "first")),
            "a person's own first attempt is theirs to answer"
        );
        memory.owes_an_answer(&live("connected", "first"));
        memory.owes_an_answer(&live("connecting", "second"));
        assert!(memory.owes_an_answer(&live("needs_code", "second")));
        memory.answered.insert("second".into());
        assert!(!memory.owes_an_answer(&live("needs_code", "second")));

        // Turned off, or refused by the server: it stays off until a person connects again.
        for ended in ["disconnected", "failed"] {
            memory.owes_an_answer(&live("connected", "third"));
            memory.owes_an_answer(&live(ended, ""));
            assert!(
                !memory.owes_an_answer(&live("needs_code", "fourth")),
                "{ended}"
            );
        }
    }

    #[test]
    fn a_browser_sign_in_is_never_answered_with_a_code() {
        let mut memory = Memory::default();
        memory.owes_an_answer(&live("connected", "a"));
        let mut asks = live("needs_code", "b");
        asks.challenge_url = "https://sso.corp.example/login".into();
        assert!(!memory.owes_an_answer(&asks));
    }

    #[test]
    fn restoring_backs_off_but_never_stops() {
        let mut retry = Backoff::default();
        let start: Timestamp = "2026-12-22T12:00:00Z".parse().unwrap();
        let mut tries = Vec::new();
        for second in 0..1200 {
            if retry.is_due(start + SignedDuration::from_secs(second)) {
                tries.push(second);
            }
        }
        assert_eq!(tries, [0, 15, 45, 105, 225, 465, 765, 1065]);
    }

    /// The VPN engine as the store reaches it, with one OpenVPN profile that wants a code.
    #[derive(Debug, Default)]
    struct Engine(Mutex<EngineState>);

    #[derive(Debug, Default)]
    struct EngineState {
        instance: u32,
        state: String,
        attempt: u32,
        profile: Option<Value>,
        codes: Vec<String>,
    }

    impl Engine {
        fn restart(&self) {
            let mut st = self.0.lock().unwrap();
            st.instance += 1;
            // The helper keeps its profiles across a restart, all of them down.
            st.state = "disconnected".into();
        }
        fn state(&self) -> String {
            let st = self.0.lock().unwrap();
            st.profile
                .as_ref()
                .map_or_else(|| "absent".into(), |_| st.state.clone())
        }
        fn codes(&self) -> Vec<String> {
            self.0.lock().unwrap().codes.clone()
        }
    }

    impl UnixHttp for Engine {
        fn request(
            &self,
            req: HttpRequest,
        ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
            let mut st = self.0.lock().unwrap();
            let body: Value =
                serde_json::from_slice(&req.body.unwrap_or_default()).unwrap_or_default();
            let instance = format!("engine-{}", st.instance);
            let attempt = format!("attempt-{}", st.attempt);
            let status = |st: &EngineState| {
                let mut row = st.profile.clone().unwrap_or_default();
                row["state"] = json!(st.state);
                row["attempt_id"] = json!(format!("attempt-{}", st.attempt));
                row
            };
            let answer = match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/v1/hello") => json!({
                    "protocol": sw_family_vpn::NETD_PROTOCOL, "daemon_instance_id": instance,
                    "seq": 1, "policy_rev": 1, "drivers": {}
                }),
                ("GET", "/v1/status" | "/v1/challenges") => {
                    let mut challenges = Vec::new();
                    if st.profile.is_some() && st.state == "needs_auth" {
                        challenges.push(json!({
                            "id": "ask", "daemon_instance_id": instance, "profile_id": "work",
                            "attempt_id": attempt, "responder_uid": 1000, "kind": "totp",
                            "prompt": "Enter code"
                        }));
                    }
                    let profiles: Vec<_> = st.profile.iter().map(|_| status(&st)).collect();
                    json!({
                        "daemon_instance_id": instance, "seq": 1, "policy_rev": 1,
                        "dns_revision": 1, "uplinks": [], "gateway": {},
                        "profiles": profiles, "challenges": challenges,
                    })
                }
                ("PUT", "/v1/profiles/work") => {
                    let mut meta = body;
                    meta["revision"] = json!(1);
                    st.profile = Some(json!({"meta": meta, "stats": {}}));
                    st.state = "disconnected".into();
                    status(&st)
                }
                ("POST", "/v1/profiles/work/connect") => {
                    st.attempt += 1;
                    st.state = "needs_auth".into();
                    json!({"event": {"attempt_id": format!("attempt-{}", st.attempt)}, "profile": status(&st)})
                }
                ("POST", "/v1/profiles/work/disconnect") => {
                    st.state = "disconnected".into();
                    json!({"profile": status(&st)})
                }
                ("POST", "/v1/challenges/ask/supply") => {
                    let sent = body["secrets"]["otp"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    st.codes.push(sent);
                    st.state = "connected".into();
                    json!({"ok": true})
                }
                _ => {
                    return Box::pin(async {
                        Ok(HttpResponse {
                            status: 404,
                            body: Vec::new(),
                            headers: Vec::new(),
                        })
                    });
                }
            };
            let body = serde_json::to_vec(&answer).unwrap();
            Box::pin(async move {
                Ok(HttpResponse {
                    status: 200,
                    body,
                    headers: Vec::new(),
                })
            })
        }
    }

    #[derive(Debug)]
    struct Codes {
        code: Mutex<Option<&'static str>>,
        asked: AtomicUsize,
    }

    impl SecretReader for Codes {
        fn secret<'a>(&'a self, _name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            let code = *self.code.lock().unwrap();
            Box::pin(async move {
                code.map(|c| c.as_bytes().to_vec())
                    .ok_or_else(|| ProcessError::Timeout {
                        program: "op".into(),
                        timeout: SignedDuration::from_secs(1),
                    })
            })
        }
    }

    #[derive(Debug)]
    struct NoProcesses;
    impl ProcessRunner for NoProcesses {
        fn run(
            &self,
            req: ProcessRequest,
        ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
            Box::pin(async move {
                Err(ProcessError::Timeout {
                    program: req.program.display().to_string(),
                    timeout: req.timeout,
                })
            })
        }
    }

    #[derive(Debug)]
    struct StepClock(Mutex<Timestamp>);
    impl Clock for StepClock {
        fn now(&self) -> Timestamp {
            *self.0.lock().unwrap()
        }
        fn sleep(&self, d: SignedDuration) -> EffectFuture<'_, ()> {
            *self.0.lock().unwrap() += d;
            Box::pin(async {})
        }
    }

    struct Bench {
        _home: tempfile::TempDir,
        engine: Arc<Engine>,
        codes: Arc<Codes>,
        clock: Arc<StepClock>,
        keeper: Keeper,
        memory: Memory,
    }

    impl Bench {
        /// A profile whose code comes from a password manager, connected with `111111`.
        async fn connected() -> Self {
            let home = tempfile::tempdir().unwrap();
            let clock = Arc::new(StepClock(Mutex::new(
                "2026-12-22T12:00:00Z".parse().unwrap(),
            )));
            let engine = Arc::new(Engine::default());
            let mut store = HostVpnProfileStore::new(home.path(), clock.clone(), Vec::new());
            store.netd_client = NetdClient::new(home.path().join("netd.sock"), engine.clone());
            let store = Arc::new(store);
            let profile = ProfileUpsertRequest {
                id: "work".into(),
                driver: Some(VpnDriver::OpenVpn),
                config_content: Some("client\nproto udp\nremote vpn.corp.example 1194\n".into()),
                username: Some("alice".into()),
                password: Some("secret".into()),
                otp_binding: Some("work-otp".into()),
                make_default: true,
                config_file: None,
                target: None,
                protocol: None,
                routing_mode: None,
                passphrase: None,
                clear_credentials: false,
                mfa_mode: None,
                clear_otp_binding: false,
                password_binding: None,
                clear_password_binding: false,
                domains: None,
                routes: None,
                dns: None,
                synthetic_prefix: None,
                socks_listen: None,
                http_listen: None,
                mtu: None,
                priority: None,
                enabled: None,
            };
            store.upsert(profile).await.unwrap();
            let gateway = Arc::new(HostVpnGatewayController::new(
                home.path(),
                Arc::new(NoProcesses),
                clock.clone(),
                store.clone(),
            ));
            let codes = Arc::new(Codes {
                code: Mutex::new(Some("111111")),
                asked: AtomicUsize::new(0),
            });
            let mut bench = Self {
                _home: home,
                engine,
                codes: codes.clone(),
                clock: clock.clone(),
                keeper: Keeper {
                    store,
                    gateway,
                    secrets: Some(codes),
                    clock,
                },
                memory: Memory::default(),
            };
            bench.connect(None).await;
            let attempt = bench
                .keeper
                .store
                .live_profile("work")
                .await
                .unwrap()
                .attempt_id;
            bench.connect(Some(("111111", attempt))).await;
            bench.tick().await;
            assert_eq!(bench.engine.state(), "connected");
            bench
        }

        async fn connect(&self, code: Option<(&str, String)>) {
            let (code, attempt_id) = code.map(|(c, a)| (c.to_owned(), a)).unzip();
            let request = ProfileConnectRequest {
                id: "work".into(),
                attempt_id,
                code,
                password_override: None,
            };
            self.keeper.store.connect(request).await.unwrap();
        }

        async fn tick(&mut self) -> bool {
            *self.clock.0.lock().unwrap() += SignedDuration::from_secs(5);
            self.keeper.tick(&mut self.memory).await
        }
    }

    #[tokio::test]
    async fn a_tunnel_lost_to_a_helper_restart_comes_back_with_a_code_it_has_not_sent() {
        let mut bench = Bench::connected().await;
        assert!(
            !bench.tick().await,
            "nothing changed, so nothing is refreshed"
        );
        bench.engine.restart();
        assert!(bench.tick().await, "the drop shows at once");
        assert_eq!(bench.engine.state(), "needs_auth", "it was started again");
        assert!(bench.keeper.is_returning(&bench.memory));
        bench.tick().await;
        assert_eq!(
            bench.engine.codes(),
            ["111111"],
            "the same code is refused twice"
        );
        *bench.codes.code.lock().unwrap() = Some("222222");
        bench.tick().await;
        assert_eq!(bench.engine.codes(), ["111111", "222222"]);
        assert!(bench.tick().await, "so does the return");
        assert_eq!(bench.engine.state(), "connected");
        assert!(!bench.keeper.is_returning(&bench.memory));
    }

    #[tokio::test]
    async fn a_tunnel_a_person_turned_off_stays_off_when_the_helper_restarts() {
        let mut bench = Bench::connected().await;
        // Off, then a restart before the keeper next looks.
        bench.keeper.store.disconnect("work").await.unwrap();
        bench.engine.restart();
        for _ in 0..3 {
            bench.tick().await;
        }
        assert_eq!(bench.engine.state(), "disconnected");
        assert_eq!(bench.codes.asked.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_password_manager_that_says_no_is_asked_once() {
        let mut bench = Bench::connected().await;
        *bench.codes.code.lock().unwrap() = None;
        bench.engine.restart();
        for _ in 0..5 {
            bench.tick().await;
        }
        assert_eq!(bench.codes.asked.load(Ordering::SeqCst), 1);
        assert_eq!(
            bench.engine.state(),
            "needs_auth",
            "a person can still answer"
        );
    }

    #[tokio::test]
    async fn poll_interval_backs_off_when_idle_and_speeds_up_for_active_or_returning_tunnels() {
        let mut bench = Bench::connected().await;
        // Active connected tunnel keeps the 5s tick.
        assert_eq!(bench.keeper.poll_interval(&bench.memory), TICK);

        // Helper restart marks the tunnel lost -> 1s busy tick.
        bench.engine.restart();
        bench.tick().await;
        assert_eq!(bench.keeper.poll_interval(&bench.memory), BUSY_TICK);

        // Returning tunnel waiting for code stays on 1s busy tick.
        assert!(bench.keeper.is_returning(&bench.memory));
        assert_eq!(bench.keeper.poll_interval(&bench.memory), BUSY_TICK);

        // Turning the tunnel off drops back to 30s idle tick even though the profile row remains
        // in `memory.states` as "disconnected".
        bench.keeper.store.disconnect("work").await.unwrap();
        bench.tick().await;
        assert!(bench.memory.up.is_empty());
        assert!(bench.memory.lost.is_empty());
        assert!(!bench.memory.local_sharing_configured);
        assert_eq!(bench.keeper.poll_interval(&bench.memory), IDLE_TICK);

        // Completely empty state is also idle.
        let mut empty = Memory::default();
        assert_eq!(bench.keeper.poll_interval(&empty), IDLE_TICK);

        // Local sharing configured for this host keeps the 5s tick.
        empty.local_sharing_configured = true;
        assert_eq!(bench.keeper.poll_interval(&empty), TICK);

        // Non-idle state even without `up` keeps the 5s tick.
        empty.local_sharing_configured = false;
        empty.states.insert("work".into(), "connecting".into());
        assert_eq!(bench.keeper.poll_interval(&empty), TICK);
    }

    #[tokio::test]
    async fn stopped_local_sharing_fast_paths_and_caches_unchanged_gateway_state() {
        let bench = Bench::connected().await;
        let state_dir = crate::vpn::multi_state_dir(bench._home.path());
        std::fs::create_dir_all(&state_dir).unwrap();
        let state_file = state_dir.join("gateway.json");

        // Missing file returns NotConfigured without reading or touching any bridge socket.
        assert_eq!(
            bench.keeper.gateway.stopped_local_sharing().await,
            SharingProbe::NotConfigured
        );
        assert_eq!(
            bench.keeper.gateway.state_file_reads.load(Ordering::SeqCst),
            0
        );

        // Non-local placement ("off") is read once, then served from cache while unchanged.
        std::fs::write(&state_file, r#"{"schema_version":1,"placement":"off"}"#).unwrap();
        assert_eq!(
            bench.keeper.gateway.stopped_local_sharing().await,
            SharingProbe::NotConfigured
        );
        assert_eq!(
            bench.keeper.gateway.stopped_local_sharing().await,
            SharingProbe::NotConfigured
        );
        assert_eq!(
            bench.keeper.gateway.state_file_reads.load(Ordering::SeqCst),
            1
        );

        // Replacing with the other OS's local placement invalidates the cache (new inode/len) and
        // still skips the bridge socket.
        let other = if cfg!(target_os = "macos") {
            "local-linux"
        } else {
            "local-macos"
        };
        let tmp = state_dir.join("gateway.json.tmp");
        std::fs::write(
            &tmp,
            format!(r#"{{"schema_version":1,"placement":"{other}"}}"#),
        )
        .unwrap();
        std::fs::rename(&tmp, &state_file).unwrap();
        assert_eq!(
            bench.keeper.gateway.stopped_local_sharing().await,
            SharingProbe::NotConfigured
        );
        assert_eq!(
            bench.keeper.gateway.state_file_reads.load(Ordering::SeqCst),
            2
        );

        // Deleting the file clears the cache and returns NotConfigured with no extra read.
        std::fs::remove_file(&state_file).unwrap();
        assert_eq!(
            bench.keeper.gateway.stopped_local_sharing().await,
            SharingProbe::NotConfigured
        );
        assert_eq!(
            bench.keeper.gateway.state_file_reads.load(Ordering::SeqCst),
            2
        );
    }
}
