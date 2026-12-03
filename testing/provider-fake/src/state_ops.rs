//! Capture, restore, retire, and allocation handlers for the fake provider's [`State`].

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::json;
use sw_compute::{
    Action, AllocationReceipt, AllocationRequest, CaptureId, CaptureReceipt, CaptureRequest,
    LifecycleAction, MachineState, ProviderError, ProviderRefusal, Resource, ResourceGeneration,
    ResourceId, RestoreInto, Standing, Verb, reason,
};

use crate::state::{Deletes, State, Work, changed, platform};

impl State {
    /// A capture, a restore or a retire. A capture of a stopped machine is taken as the
    /// runtime takes a disk generation: the machine is not changed, and the capture's identity
    /// is the ledger's position. A live machine is refused before anything is captured. A
    /// restore makes a new stopped machine from a capture the provider holds, or puts a
    /// stopped machine back to one in place: the machine keeps its name and ID, and its
    /// Generation moves. A retire forgets a capture, so nothing restores from it again.
    pub(crate) fn capture(
        &mut self,
        work: &Work,
        request: &CaptureRequest,
    ) -> Result<CaptureReceipt, ProviderError> {
        let action = request.action();
        match request {
            CaptureRequest::Capture {
                resource,
                generation,
            } => {
                let current = self.held(&action, resource)?;
                if generation.is_some_and(|g| g != current.generation) {
                    return Err(changed(&action, &current));
                }
                if current.state != MachineState::Stopped {
                    return Err(ProviderError::from(
                        ProviderRefusal::new(
                            reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                            format!(
                                "{} captures only a stopped machine, and {resource} is {}",
                                self.name, current.state
                            ),
                        )
                        .action(action)
                        .resource(resource.clone())
                        .constraint("checkpoint: a stopped machine"),
                    ));
                }
                let capture = format!("capture-{}", self.ledger.effects.len() + 1);
                self.captures.insert(capture.clone(), resource.clone());
                self.record(work, action.as_str(), resource);
                Ok(CaptureReceipt {
                    action,
                    native: json!({"capture": capture, "fence": work.attempt.fence.to_string()}),
                    capture: CaptureId(capture),
                    resource: current,
                    repeated: false,
                })
            }
            CaptureRequest::Restore { capture, into } => {
                self.restorable(capture)?;
                match into {
                    RestoreInto::New {
                        name,
                        spec,
                        metadata,
                        reap_action,
                        lease_until,
                    } => {
                        if self.resources.contains_key(name) {
                            return Err(ProviderError::from(
                                ProviderRefusal::new(
                                    reason::SW_PROVIDER_RESOURCE_EXISTS,
                                    format!("{name} already holds a resource of another attempt"),
                                )
                                .action(action)
                                .resource(name.clone()),
                            ));
                        }
                        let mut resource = self.new_resource(name, MachineState::Stopped);
                        resource.channel = spec.channel.clone();
                        resource.metadata =
                            merge_lifecycle_metadata(metadata, *lease_until, *reap_action);
                        self.resources.insert(name.clone(), resource.clone());
                        self.record(work, action.as_str(), name);
                        Ok(CaptureReceipt {
                            action,
                            native: json!({"restored": name, "from": capture, "id": resource.id}),
                            capture: capture.clone(),
                            resource,
                            repeated: false,
                        })
                    }
                    RestoreInto::InPlace {
                        resource,
                        generation,
                    } => {
                        let current = self.held(&action, resource)?;
                        if *generation != current.generation {
                            return Err(changed(&action, &current));
                        }
                        let into = RestoreInto::InPlace {
                            resource: resource.clone(),
                            generation: *generation,
                        };
                        into.admit(&Standing::Listed(current.state.clone()))
                            .map_err(ProviderError::from)?;
                        let mut restored = current;
                        restored.generation = self.next_generation(self.last_generation + 1);
                        restored.idle_since = None;
                        self.resources.insert(resource.clone(), restored.clone());
                        self.record(work, action.as_str(), resource);
                        Ok(CaptureReceipt {
                            action,
                            native: json!({"restored": resource, "from": capture, "in_place": true}),
                            capture: capture.clone(),
                            resource: restored,
                            repeated: false,
                        })
                    }
                }
            }
            CaptureRequest::Retire { capture, resource } => {
                if self.captures.remove(&capture.0).is_none()
                    && self.imported.remove(&capture.0).is_none()
                {
                    return Err(ProviderError::from(
                        ProviderRefusal::new(
                            reason::SW_PROVIDER_TARGET_ABSENT,
                            format!("{} holds no capture {capture}", self.name),
                        )
                        .action(action)
                        .resource(capture.0.clone()),
                    ));
                }
                self.record(work, action.as_str(), resource);
                let machine = match self.resources.get(resource) {
                    Some(held) => held.clone(),
                    None => Resource {
                        id: ResourceId(String::new()),
                        name: resource.clone(),
                        external_id: None,
                        generation: ResourceGeneration(0),
                        state: MachineState::Broken {
                            native: "deleted".into(),
                        },
                        platform: platform(),
                        memory_mib: None,
                        actions: std::collections::BTreeSet::new(),
                        idle_since: None,
                        provenance: None,
                        channel: None,
                        address: None,
                        metadata: Default::default(),
                    },
                };
                Ok(CaptureReceipt {
                    action,
                    native: json!({"retired": capture}),
                    capture: capture.clone(),
                    resource: machine,
                    repeated: false,
                })
            }
        }
    }

    pub(crate) fn allocation(
        &mut self,
        work: &Work,
        a: &AllocationRequest,
    ) -> Result<AllocationReceipt, ProviderError> {
        match a {
            AllocationRequest::Create {
                name,
                purpose,
                spec,
                metadata,
                ttl_seconds,
                reap_action,
                lease_until,
            } => {
                if let Some(ttl) = ttl_seconds {
                    self.sim.last_ttl_seconds = Some(*ttl);
                }
                let (name, action) = match name {
                    Some(name) => (name.clone(), "create"),
                    None => {
                        self.sandboxes += 1;
                        (format!("sbx-{:016x}", self.sandboxes), "allocate")
                    }
                };
                if self.resources.contains_key(&name) {
                    return Err(ProviderError::from(
                        ProviderRefusal::new(
                            reason::SW_PROVIDER_RESOURCE_EXISTS,
                            format!("{name} already holds a resource of another attempt"),
                        )
                        .action(Action::CREATE)
                        .resource(name),
                    ));
                }
                let id = self.next_id();
                let generation = self.next_generation(self.last_generation + 1);
                let resource = Resource {
                    id,
                    name: name.clone(),
                    external_id: None,
                    generation,
                    state: MachineState::Stopped,
                    platform: platform(),
                    memory_mib: None,
                    actions: LifecycleAction::both(),
                    idle_since: None,
                    provenance: None,
                    channel: spec.channel.clone(),
                    address: None,
                    metadata: merge_lifecycle_metadata(metadata, *lease_until, *reap_action),
                };
                self.resources.insert(name.clone(), resource.clone());
                let ledgered = if action == "allocate" {
                    purpose.clone().unwrap_or_default()
                } else {
                    name.clone()
                };
                self.record(work, action, &ledgered);
                let native = if action == "allocate" {
                    json!({"sandbox": name})
                } else {
                    json!({"created": name, "id": resource.id})
                };
                Ok(AllocationReceipt {
                    action: Action::CREATE,
                    resource,
                    repeated: false,
                    native,
                })
            }
            AllocationRequest::Delete { id, generation } => {
                let found = self.resources.values().find(|r| &r.id == id).cloned();
                let Some(resource) = found else {
                    return Err(ProviderError::from(
                        ProviderRefusal::new(
                            reason::SW_PROVIDER_TARGET_ABSENT,
                            format!("the provider lists no resource {id}"),
                        )
                        .action(Action::DELETE)
                        .resource(id.0.clone()),
                    ));
                };
                if &resource.generation != generation {
                    return Err(changed(&Action::DELETE, &resource));
                }
                if self.deletes == Deletes::StoppedOrBroken {
                    Verb::Delete
                        .admit(&resource.name, &Standing::Listed(resource.state.clone()))
                        .map_err(ProviderError::from)?;
                }
                self.resources.remove(&resource.name);
                self.sim.record_deleted(resource.clone());
                self.record(work, "delete", &resource.name);
                Ok(AllocationReceipt {
                    action: Action::DELETE,
                    native: json!({"deleted": resource.name, "id": resource.id}),
                    resource,
                    repeated: false,
                })
            }
        }
    }
}

pub(crate) fn merge_lifecycle_metadata(
    metadata: &BTreeMap<String, String>,
    lease_until: Option<Timestamp>,
    reap_action: Option<sw_compute::ReapAction>,
) -> BTreeMap<String, String> {
    let mut merged = metadata.clone();
    if let Some(lease) = lease_until {
        merged
            .entry("sw.lease_until".to_owned())
            .or_insert_with(|| lease.to_string());
    }
    if let Some(action) = reap_action {
        merged
            .entry("sw.reap_action".to_owned())
            .or_insert_with(|| action.as_str().to_owned());
    }
    merged
}
