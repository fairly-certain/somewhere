//! Fault wrapper for brokerless, socketless stdio bundles (such as `sw-reference-provider`)
//! whose `Inventory::observe` makes no `deps.http` exchanges for `Pipe` to intercept.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sw_compute::{
    Action, Fault, FaultKind, Faults, Instance, Inventory, InventoryPage, InventoryQuery,
    ProviderError, reason,
};
use sw_kernel_types::EffectFuture;

struct DirectFailReadFaults {
    inner: Arc<dyn Faults>,
    fail_next_read: Arc<AtomicBool>,
}

impl Faults for DirectFailReadFaults {
    fn inject(&self, fault: Fault) {
        if fault.action == Action::INVENTORY && fault.kind == FaultKind::FailRead {
            self.fail_next_read.store(true, Ordering::SeqCst);
            return;
        }
        self.inner.inject(fault);
    }

    fn clear(&self) {
        self.fail_next_read.store(false, Ordering::SeqCst);
        self.inner.clear();
    }

    fn effects(&self, action: &Action) -> Option<usize> {
        self.inner.effects(action)
    }

    fn exchanges(&self) -> Option<usize> {
        self.inner.exchanges()
    }

    fn whole_read(&self) -> bool {
        true
    }
}

struct DirectFailReadInventory {
    inner: Arc<dyn Inventory>,
    fail_next_read: Arc<AtomicBool>,
}

impl Inventory for DirectFailReadInventory {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        if self.fail_next_read.swap(false, Ordering::SeqCst) {
            return Box::pin(std::future::ready(Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: "injected inventory read failure".into(),
            })));
        }
        self.inner.observe(query)
    }
}

pub(crate) fn wrap_if_no_http(mut instance: Instance, has_http: bool) -> Instance {
    if has_http {
        return instance;
    }
    let fail_next_read = Arc::new(AtomicBool::new(false));
    instance.faults = instance.faults.map(|inner| {
        Arc::new(DirectFailReadFaults {
            inner,
            fail_next_read: fail_next_read.clone(),
        }) as Arc<dyn Faults>
    });
    instance.inventory = instance.inventory.map(|inner| {
        Arc::new(DirectFailReadInventory {
            inner,
            fail_next_read,
        }) as Arc<dyn Inventory>
    });
    instance
}
