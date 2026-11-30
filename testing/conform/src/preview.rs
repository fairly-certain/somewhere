//! Settles `Instance::preview` and `Instance::economics` RPC calls onto the runner's Tokio
//! runtime so the conformance suite's manual-clock polling loop receives real async answers
//! from out-of-process bundles.

use std::sync::Arc;
use std::time::Duration;

use sw_compute::{
    Economics, Instance, Preview, PreviewAccess, ProviderEconomics, ProviderError, reason,
};
use sw_kernel_types::EffectFuture;
use tokio::runtime::Handle;

const RPC_TIMEOUT: Duration = Duration::from_secs(30);

struct SettledPreview {
    runtime: Handle,
    inner: Arc<dyn Preview>,
}

impl Preview for SettledPreview {
    fn resolve<'a>(
        &'a self,
        machine: &'a str,
        port: u16,
    ) -> EffectFuture<'a, Result<PreviewAccess, ProviderError>> {
        let runtime = self.runtime.clone();
        let inner = self.inner.clone();
        let machine = machine.to_owned();
        Box::pin(async move {
            match runtime.block_on(tokio::time::timeout(
                RPC_TIMEOUT,
                inner.resolve(&machine, port),
            )) {
                Ok(result) => result,
                Err(_) => Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_TIMEOUT,
                    message: format!("preview resolve for {machine}:{port} timed out after 30s"),
                }),
            }
        })
    }
}

struct SettledEconomics {
    runtime: Handle,
    inner: Arc<dyn Economics>,
}

impl Economics for SettledEconomics {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        let runtime = self.runtime.clone();
        let inner = self.inner.clone();
        Box::pin(async move {
            match runtime.block_on(tokio::time::timeout(RPC_TIMEOUT, inner.observe())) {
                Ok(result) => result,
                Err(_) => Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_TIMEOUT,
                    message: "economics observe timed out after 30s".into(),
                }),
            }
        })
    }
}

/// Wraps `instance.preview` and `instance.economics` (when present) so each call settles on
/// `runtime`.
pub(crate) fn settle(mut instance: Instance, runtime: Handle) -> Instance {
    instance.preview = instance.preview.map(|inner| {
        Arc::new(SettledPreview {
            runtime: runtime.clone(),
            inner,
        }) as Arc<dyn Preview>
    });
    instance.economics = instance
        .economics
        .map(|inner| Arc::new(SettledEconomics { runtime, inner }) as Arc<dyn Economics>);
    instance
}
