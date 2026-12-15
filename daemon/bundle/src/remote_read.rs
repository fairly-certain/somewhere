//! Read-only auxiliary traits (`Ready`, `Economics`, and `Preview`) served by [`super::Remote`].

use serde_json::json;
use sw_compute::{
    Economics, Inventory, InventoryPage, InventoryQuery, Preview, PreviewAccess, ProviderEconomics,
    ProviderError, ReadinessReading, Ready,
};
use sw_kernel_types::EffectFuture;

use super::{Class, Remote, method};

impl Inventory for Remote {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        Box::pin(self.send(
            Class::Read,
            Self::request(method::INVENTORY, json!({"query": query})),
        ))
    }
}

impl Ready for Remote {
    fn steps(&self) -> Vec<String> {
        self.shared.provider.ready.clone()
    }

    fn check<'a>(
        &'a self,
        step: &'a str,
    ) -> EffectFuture<'a, Result<ReadinessReading, ProviderError>> {
        Box::pin(self.send(
            Class::Read,
            Self::request(method::READY, json!({"step": step})),
        ))
    }
}

impl Economics for Remote {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        Box::pin(self.send(Class::Read, Self::request(method::ECONOMICS, json!({}))))
    }
}

impl Preview for Remote {
    fn resolve<'a>(
        &'a self,
        machine: &'a str,
        port: u16,
    ) -> EffectFuture<'a, Result<PreviewAccess, ProviderError>> {
        Box::pin(self.send(
            Class::Read,
            Self::request(method::PREVIEW, json!({"machine": machine, "port": port})),
        ))
    }
}
