//! The outside world the golden and class-law tests drive the Multi-VPN and Split-Tunnel
//! Gateway family over: an in-memory profile store and gateway controller with a stepping
//! clock. Nothing here reaches a real VPN tunnel, tailnet, or daemon.
#![allow(dead_code, reason = "each test binary uses part of the world")]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

mod profiles;

use jiff::{SignedDuration, Timestamp};
use sw_compute::{Clock, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner};
use sw_core::{Composer, Composition};
use sw_family_vpn::{GatewayPlacement, Reach, Settings, StoredProfileRow, register};
use sw_kernel::EffectFuture;

pub(crate) fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A clock that stands still until something sleeps on it, and then moves past the span at
/// once, so a run that polls ends at its own deadline without waiting.
#[derive(Debug)]
pub(crate) struct Stepping(Mutex<Timestamp>);

impl Stepping {
    pub(crate) fn new() -> Self {
        Self(Mutex::new(
            "2026-11-17T09:00:00Z".parse().expect("an instant"),
        ))
    }
}

impl Clock for Stepping {
    fn now(&self) -> Timestamp {
        *locked(&self.0)
    }

    fn sleep(&self, span: SignedDuration) -> EffectFuture<'_, ()> {
        let mut now = locked(&self.0);
        *now = now.checked_add(span).unwrap_or(*now);
        Box::pin(async {})
    }

    fn manual(&self) -> bool {
        true
    }

    fn awake(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }
}

#[derive(Debug)]
pub(crate) struct World {
    pub(crate) profiles: Mutex<BTreeMap<String, StoredProfileRow>>,
    pub(crate) default_profile: Mutex<String>,
    pub(crate) gateway_placement: Mutex<GatewayPlacement>,
    pub(crate) clock: Arc<Stepping>,
}

impl Default for World {
    fn default() -> Self {
        Self {
            profiles: Mutex::new(BTreeMap::new()),
            default_profile: Mutex::new(String::new()),
            gateway_placement: Mutex::new(GatewayPlacement::Off),
            clock: Arc::new(Stepping::new()),
        }
    }
}

#[derive(Debug)]
struct NoopRunner;

impl ProcessRunner for NoopRunner {
    fn run(
        &self,
        _request: ProcessRequest,
    ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
        Box::pin(async {
            Ok(ProcessOutput {
                status: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                truncated: 0,
            })
        })
    }
}

pub(crate) fn reach(world: &Arc<World>) -> Reach {
    Reach {
        runner: Arc::new(NoopRunner),
        clock: world.clock.clone(),
        contract_version: 9,
        multi_gateway: None,
        profile_store: Some(Arc::new(profiles::FakeProfileStore(world.clone()))),
        secrets: None,
        gateway_controller: Some(Arc::new(profiles::FakeGatewayController(world.clone()))),
        pack_source: None,
    }
}

pub(crate) fn reach_without_store(world: &Arc<World>) -> Reach {
    Reach {
        runner: Arc::new(NoopRunner),
        clock: world.clock.clone(),
        contract_version: 9,
        multi_gateway: None,
        profile_store: None,
        secrets: None,
        gateway_controller: None,
        pack_source: None,
    }
}

pub(crate) fn composition(world: &Arc<World>) -> Composition {
    let mut composer = Composer::new();
    register(&mut composer, Settings { follow: true }, reach(world)).expect("the family registers");
    composer.compose(1).expect("the composition")
}

pub(crate) fn composition_without_store(world: &Arc<World>) -> Composition {
    let mut composer = Composer::new();
    register(
        &mut composer,
        Settings { follow: false },
        reach_without_store(world),
    )
    .expect("the family registers");
    composer.compose(1).expect("the composition")
}

pub(crate) fn ours(name: &str) -> bool {
    name.starts_with("vpn.")
}
