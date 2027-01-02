//! One Docker instance: the containers that carry its label ([`Owner`]), their reconcilable
//! create, start, stop, capture and delete, and the lookups that find what an attempt made.
//!
//! - **A create is fenced by its name.** A container's name is the instance's prefix and the
//!   resource's name, and the engine admits one container per name. The container carries the
//!   attempt's key as a label, so a lookup after a lost answer or a killed daemon finds what the
//!   attempt made. A create that finds nothing under its attempt and runs again cannot make a
//!   second container: a late landing of the first and the rerun meet at the name, and the one
//!   that loses finds the other under the same attempt.
//! - **A start and a stop converge.** The engine keeps no request ID for either, so their
//!   lookup is the container's state, as the Firecracker kind's stop is.
//! - **A capture is a commit of a stopped container** into an image that carries the capture
//!   attempt's label, tagged `capture-<key>` in a repository named for the machine. A second
//!   commit under the same attempt, after a lost answer, is removed again, so one image stays.
//!   It is its own verb, on `Captures` ([`crate::export`]), not a lifecycle action.
//! - **Every lookup reads the engine.** A lookup carries the request its write took, so a
//!   create's lookup reads the attempt's label under the request's name, and a delete's reads
//!   whether the named container still stands at the named Generation (F147). Neither needs
//!   this process's memory, so an instance built after a restart answers them as the first
//!   would have.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, AttemptKey, CaptureId,
    CaptureReceipt, Clock, Constraints, CoverageScope, InstanceId, InventoryPage, InventoryQuery,
    LifecycleAction, LookupContext, OperationContext, PageCoverage, Platform, ProviderError,
    ProviderRefusal, Resource, ResourceGeneration, ResourceId, Standing, TransitionReceipt,
    TransitionRequest, Verb, reason,
};
use sw_kernel_types::{CoverageStatus, Disposition, Observation, Reason};

use crate::engine::{Engine, EngineError, Moved, Removed};
use crate::owner::{AttemptLabels, LABEL_ATTEMPT, LABEL_RESOURCE, Owner, resource_name};
use crate::wire::{ContainerInspect, ContainerStatus, ImageSummary, Version};

/// The prefix of every resource ID: `res_docker_<name>`.
const ID_PREFIX: &str = "res_docker_";

/// How many attempts [`Asked`] remembers.
const ASKED_LIMIT: usize = 4096;

/// A machine's resource ID.
pub fn resource_id(name: &str) -> ResourceId {
    ResourceId(format!("{ID_PREFIX}{name}"))
}

/// A container's Generation: the microseconds of the newest of its creation, last start and
/// last stop, which only move forward. A recreated container has a later creation.
pub fn generation(c: &ContainerInspect) -> ResourceGeneration {
    let micros = [&c.created, &c.state.started_at, &c.state.finished_at]
        .into_iter()
        .filter_map(|t| t.parse::<Timestamp>().ok())
        .map(|t| t.as_microsecond())
        .max()
        .unwrap_or(0);
    ResourceGeneration(u64::try_from(micros).unwrap_or(0))
}

/// The lifecycle actions the kind takes on a container in `status`.
pub fn actions(status: ContainerStatus) -> std::collections::BTreeSet<LifecycleAction> {
    if status.transitions() {
        LifecycleAction::both()
    } else {
        std::collections::BTreeSet::new()
    }
}

/// One start or stop as this process asked it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Transition {
    action: LifecycleAction,
    name: String,
}

/// The transition this process asked under each attempt key, the newest [`ASKED_LIMIT`] of
/// them. Only a transition receipt's `repeated` flag reads it, so a start asked twice under
/// one attempt says it was. No lookup reads it, so a restart loses nothing a lookup needs.
#[derive(Debug, Default)]
pub(crate) struct Asked {
    order: VecDeque<AttemptKey>,
    transitions: BTreeMap<AttemptKey, Transition>,
}

impl Asked {
    /// Records `transition` under `key`, and answers whether `key` asked it before.
    fn again(&mut self, key: &AttemptKey, transition: Transition) -> bool {
        match self.transitions.insert(key.clone(), transition.clone()) {
            Some(before) => before == transition,
            None => {
                self.order.push_back(key.clone());
                while self.order.len() > ASKED_LIMIT {
                    if let Some(old) = self.order.pop_front() {
                        self.transitions.remove(&old);
                    }
                }
                false
            }
        }
    }
}

/// What the engine holds under one name.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Found {
    /// The instance's container.
    Ours(Box<ContainerInspect>),
    /// A container the instance does not own holds the name.
    Foreign,
    /// No container holds the name.
    Absent,
}

/// The instance.
pub struct Docker {
    pub(crate) id: InstanceId,
    pub(crate) engine: Engine,
    pub(crate) owner: Owner,
    /// The image a machine is created from: pinned by digest.
    pub(crate) image: String,
    /// The command a machine runs, the image's own when none.
    pub(crate) command: Option<Vec<String>>,
    /// Seconds a stop waits after its TERM before the engine kills the container.
    pub(crate) stop_grace: u32,
    pub(crate) constraints: Constraints,
    pub(crate) asked: Mutex<Asked>,
}

impl std::fmt::Debug for Docker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Docker")
            .field("id", &self.id)
            .field("engine", &self.engine)
            .field("owner", &self.owner)
            .field("image", &self.image)
            .finish_non_exhaustive()
    }
}

/// A failure before any effect: nothing ran.
pub(crate) fn before(action: &Action, error: EngineError) -> ProviderError {
    match error {
        EngineError::Deadline { .. } => ProviderError::refused(
            reason::SW_PROVIDER_TIMEOUT,
            action.clone(),
            error.to_string(),
        ),
        EngineError::Unrecorded { .. } => ProviderError::refused(
            reason::SW_PROVIDER_CONFIGURATION,
            action.clone(),
            error.to_string(),
        ),
        other => ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: other.to_string(),
        },
    }
}

/// A read's failure.
pub(crate) fn unread(error: EngineError) -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_READ_FAILED,
        message: error.to_string(),
    }
}

/// A refusal of `action` on `name` for `reason`, before any effect.
pub(crate) fn refuse(action: &Action, reason: Reason, name: &str, why: String) -> ProviderError {
    ProviderRefusal::new(reason, why)
        .action(action.clone())
        .resource(name)
        .into()
}

/// An action the instance does not take, naming the constraint that rules it out.
pub(crate) fn unsupported(
    action: &Action,
    name: &str,
    constraint: &str,
    why: String,
) -> ProviderError {
    ProviderRefusal::new(reason::SW_PROVIDER_ACTION_UNSUPPORTED, why)
        .action(action.clone())
        .resource(name)
        .constraint(constraint)
        .into()
}

/// The effect's failure: an answer the engine may have acted on is an unknown outcome, which
/// the lookup resolves; a refusal is the engine's own, and nothing ran.
pub(crate) fn effect(
    op: &OperationContext,
    action: &Action,
    name: &str,
    error: EngineError,
) -> ProviderError {
    if error.ambiguous() {
        return ProviderError::OutcomeUnknown {
            action: action.clone(),
            operation: op.attempt.operation,
            cause: error.to_string(),
        };
    }
    match error.status() {
        Some(404) => refuse(
            action,
            reason::SW_PROVIDER_TARGET_ABSENT,
            name,
            error.to_string(),
        ),
        _ => refuse(action, reason::SW_PROVIDER_FAILED, name, error.to_string()),
    }
}

impl Docker {
    pub(crate) fn observation(&self, native: Value) -> Observation {
        Observation {
            provider: self.id.to_string(),
            native,
        }
    }

    pub(crate) fn clock(&self) -> &Arc<dyn Clock> {
        self.engine.clock()
    }

    fn asked(&self) -> std::sync::MutexGuard<'_, Asked> {
        self.asked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Refuses a call whose deadline passed before the engine was asked.
    pub(crate) fn in_time(
        &self,
        op: &OperationContext,
        action: &Action,
    ) -> Result<(), ProviderError> {
        if op.deadline.is_some_and(|d| self.clock().now() >= d) {
            return Err(ProviderError::refused(
                reason::SW_PROVIDER_TIMEOUT,
                action.clone(),
                "the deadline passed before the Docker engine was asked",
            ));
        }
        Ok(())
    }

    /// The container named for `name`, and whether it is the instance's.
    pub(crate) async fn find(
        &self,
        name: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Found, EngineError> {
        let Some(c) = self
            .engine
            .inspect(&self.owner.container(name), deadline)
            .await?
        else {
            return Ok(Found::Absent);
        };
        Ok(
            match self
                .owner
                .container_resource(&c.config.labels, [c.name.as_str()])
            {
                Some(resource) if resource == name => Found::Ours(Box::new(c)),
                _ => Found::Foreign,
            },
        )
    }

    /// The instance's container the attempt `labels` names created, by either of its keys,
    /// with its resource's name. The engine joins label filters with and, so the listing asks
    /// for the instance's containers and the instance reads each one's attempt label itself.
    pub(crate) async fn by_attempt(
        &self,
        labels: &AttemptLabels,
        deadline: Option<Timestamp>,
    ) -> Result<Option<(String, ContainerInspect)>, EngineError> {
        let attempt = |l: &crate::wire::Labels| {
            l.get(LABEL_ATTEMPT)
                .is_some_and(|value| labels.names(value))
        };
        let filter = self.owner.filter(&[]);
        for summary in self.engine.containers(&filter, deadline).await? {
            let names = summary.names.iter().map(String::as_str);
            if !attempt(&summary.labels)
                || self
                    .owner
                    .container_resource(&summary.labels, names)
                    .is_none()
            {
                continue;
            }
            let Some(c) = self.engine.inspect(&summary.id, deadline).await? else {
                continue;
            };
            if let Some(resource) = self
                .owner
                .container_resource(&c.config.labels, [c.name.as_str()])
                && attempt(&c.config.labels)
            {
                return Ok(Some((resource, c)));
            }
        }
        Ok(None)
    }

    /// The machine a container is, as the inventory lists it.
    pub(crate) fn resource(&self, name: &str, c: &ContainerInspect, version: &Version) -> Resource {
        let memory = u64::try_from(c.host_config.memory).unwrap_or(0) >> 20;
        Resource {
            id: resource_id(name),
            name: name.to_owned(),
            external_id: Some(c.id.clone()),
            generation: generation(c),
            state: c.state.status.machine_state(),
            platform: Platform {
                os: version.os.clone(),
                arch: version.arch.clone(),
            },
            memory_mib: u32::try_from(memory).ok().filter(|m| *m > 0),
            actions: actions(c.state.status),
            idle_since: None,
            provenance: None,
            channel: c.channel().map(str::to_owned),
            address: c.ip_address().map(str::to_owned),
            metadata: crate::owner::extract_metadata(&c.config.labels),
        }
    }

    pub(crate) fn native(c: &ContainerInspect) -> Value {
        json!({"container": c.id, "status": c.state.status.as_str(), "image": c.image})
    }

    /// What an absence's proof names: the engine's identity and clock at the read.
    pub(crate) async fn revision(
        &self,
        deadline: Option<Timestamp>,
    ) -> Result<String, EngineError> {
        let info = self.engine.info(deadline).await?;
        Ok(format!(
            "Docker engine {} ({}) at {}",
            info.id, info.server_version, info.system_time
        ))
    }

    /// The machine's container after a write: the receipt reads it again.
    async fn after(
        &self,
        op: &OperationContext,
        action: &Action,
        name: &str,
        version: &Version,
    ) -> Result<(Resource, ContainerInspect), ProviderError> {
        let unknown = |cause: String| ProviderError::OutcomeUnknown {
            action: action.clone(),
            operation: op.attempt.operation,
            cause,
        };
        match self.find(name, op.deadline).await {
            Ok(Found::Ours(c)) => Ok((self.resource(name, &c, version), *c)),
            Ok(_) => Err(unknown(format!(
                "{} no longer lists {name} after the {action}",
                self.id
            ))),
            Err(e) => Err(unknown(format!(
                "the {action} was answered and the read after it failed: {e}"
            ))),
        }
    }

    /// Makes the container `name` under the attempt, from `image`, or finds the one the
    /// attempt made already, and leaves it stopped. Answers the container and whether the
    /// attempt had made it before.
    pub(crate) async fn ensure(
        &self,
        op: &OperationContext,
        name: &str,
        image: &str,
        memory_mib: Option<u64>,
        channel: Option<&str>,
        metadata: &std::collections::BTreeMap<String, String>,
    ) -> Result<(Resource, ContainerInspect, bool), ProviderError> {
        let action = Action::CREATE;
        self.in_time(op, &action)?;
        let deadline = op.deadline;
        let version = self
            .engine
            .known(deadline)
            .await
            .map_err(|e| before(&action, e))?;
        let labels = AttemptLabels::of(&op.attempt, &op.key);
        let mut repeated = false;
        match self
            .by_attempt(&labels, deadline)
            .await
            .map_err(|e| before(&action, e))?
        {
            Some((made, _)) if made != name => {
                return Err(refuse(
                    &action,
                    reason::SW_PROVIDER_KEY_CONFLICT,
                    name,
                    format!("this attempt already created {made}, not {name}"),
                ));
            }
            Some(_) => repeated = true,
            None => match self
                .find(name, deadline)
                .await
                .map_err(|e| before(&action, e))?
            {
                Found::Ours(_) | Found::Foreign => {
                    return Err(refuse(
                        &action,
                        reason::SW_PROVIDER_RESOURCE_EXISTS,
                        name,
                        format!(
                            "the container name {} is held by another container",
                            self.owner.container(name)
                        ),
                    ));
                }
                Found::Absent => {
                    self.admit(op, &action, name).await?;
                    let container_labels = crate::owner::apply_metadata(
                        self.owner
                            .container_labels(name, labels.key(), &op.daemon.id.to_string()),
                        metadata,
                    );
                    let mut body = json!({
                        "Image": image,
                        "Labels": container_labels,
                        "HostConfig": host_config(
                            i64::try_from(memory_mib.unwrap_or(0) << 20).unwrap_or(i64::MAX),
                            channel,
                        ),
                    });
                    if let Some(command) = &self.command {
                        body["Cmd"] = json!(command);
                    }
                    match self
                        .engine
                        .create(&self.owner.container(name), &body, deadline)
                        .await
                    {
                        Ok(_) => {}
                        Err(EngineError::Refused {
                            status: 404,
                            message,
                            ..
                        }) => {
                            return Err(ProviderRefusal::new(
                                reason::SW_PROVIDER_CONFIGURATION,
                                format!("the image {image} is not on the Docker engine ({message}); pull it, then retry"),
                            )
                            .action(action)
                            .resource(name)
                            .into());
                        }
                        // The name is taken: by a late landing of this attempt's own create,
                        // or by another container.
                        Err(EngineError::Refused {
                            status: 409,
                            message,
                            ..
                        }) => match self.by_attempt(&labels, deadline).await {
                            Ok(Some((made, _))) if made == name => repeated = true,
                            _ => {
                                return Err(refuse(
                                    &action,
                                    reason::SW_PROVIDER_RESOURCE_EXISTS,
                                    name,
                                    message,
                                ));
                            }
                        },
                        // The answer was lost, or the call ran past its deadline: the engine
                        // may have made the container, so the outcome is unknown and the
                        // lookup by the attempt's label resolves it.
                        Err(e) => return Err(effect(op, &action, name, e)),
                    }
                }
            },
        }
        let (resource, c) = self.after(op, &action, name, &version).await?;
        Ok((resource, c, repeated))
    }
}

impl Docker {
    /// One listing of the instance's containers, as the inventory reads it.
    pub(crate) async fn listing(
        &self,
        query: InventoryQuery,
    ) -> Result<InventoryPage, ProviderError> {
        let unavailable = |detail: String| InventoryPage {
            resources: Vec::new(),
            coverage: vec![PageCoverage {
                scope: CoverageScope::Inventory,
                status: CoverageStatus::Unavailable,
                complete: false,
                detail: Some(detail),
            }],
            ..InventoryPage::default()
        };
        let listed = async {
            let version = self.engine.known(None).await?;
            let rows = self
                .engine
                .containers(&self.owner.filter(&[]), None)
                .await?;
            Ok::<_, EngineError>((version, rows))
        };
        // A listing that failed is unavailable coverage, never an empty host.
        let (version, rows) = match listed.await {
            Ok(read) => read,
            Err(e) => return Ok(unavailable(e.to_string())),
        };
        let mut resources = Vec::new();
        let mut coverage = vec![PageCoverage {
            scope: CoverageScope::Inventory,
            status: CoverageStatus::Checked,
            complete: true,
            detail: None,
        }];
        for row in rows {
            // The engine filtered by label; the instance checks every row again, so a
            // container that is not its own is never listed, whatever the filter did.
            let Some(name) = self
                .owner
                .container_resource(&row.labels, row.names.iter().map(String::as_str))
            else {
                continue;
            };
            if !query.names.is_empty() && !query.names.contains(&name) {
                continue;
            }
            match self.engine.inspect(&row.id, None).await {
                Ok(Some(c))
                    if self
                        .owner
                        .container_resource(&c.config.labels, [c.name.as_str()])
                        == Some(name.clone()) =>
                {
                    resources.push(self.resource(&name, &c, &version));
                }
                // Removed since the listing, or no longer the instance's: not listed.
                Ok(_) => {}
                Err(e) => coverage.push(PageCoverage {
                    scope: CoverageScope::Resource(name),
                    status: CoverageStatus::Unavailable,
                    complete: false,
                    detail: Some(e.to_string()),
                }),
            }
        }
        resources.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(InventoryPage {
            resources,
            coverage,
            ..InventoryPage::default()
        })
    }
}

/// One capture image of an attempt, with the key its capture label carries.
pub(crate) struct Captured {
    image: ImageSummary,
    key: String,
}

/// The capture images on `name` of the attempt `labels` names, by either key, newest first.
fn captures_of(
    owner: &Owner,
    images: Vec<ImageSummary>,
    name: &str,
    labels: &AttemptLabels,
) -> Vec<Captured> {
    let mut ours: Vec<Captured> = images
        .into_iter()
        .filter_map(|image| match owner.capture_of(&image.labels) {
            Some((resource, key)) if resource == name && labels.names(&key) => {
                Some(Captured { image, key })
            }
            _ => None,
        })
        .collect();
    ours.sort_by_key(|c| std::cmp::Reverse(c.image.created));
    ours
}

impl Docker {
    /// Removes the image `id` when it is one of the instance's captures that no longer
    /// carries its tag: a retired capture. The engine refuses while a container still uses it.
    async fn drop_retired(&self, id: &str, deadline: Option<Timestamp>) -> Result<(), EngineError> {
        let Some(image) = self.engine.image(id, deadline).await? else {
            return Ok(());
        };
        let Some((name, key)) = self.owner.capture_of(&image.config.labels) else {
            return Ok(());
        };
        let reference = format!(
            "{}:{}",
            self.owner.container(&name),
            Owner::capture_tag(&key)
        );
        if image
            .repo_tags
            .as_ref()
            .is_some_and(|tags| tags.contains(&reference))
        {
            return Ok(());
        }
        self.engine
            .remove_image(&image.id, deadline)
            .await
            .map(|_| ())
    }

    async fn captures(
        &self,
        name: &str,
        labels: &AttemptLabels,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<Captured>, EngineError> {
        let images = self
            .engine
            .images(&self.owner.filter(&[(LABEL_RESOURCE, name)]), deadline)
            .await?;
        Ok(captures_of(&self.owner, images, name, labels))
    }

    /// The capture's identity as the seal keeps it.
    fn capture_native(&self, name: &str, key: &str, image: &str, container: &str) -> Value {
        json!({"capture": {
            "image": image,
            "reference": format!("{}:{}", self.owner.container(name), Owner::capture_tag(key)),
            "machine": name,
            "container": container,
            "attempt": key,
        }})
    }

    /// The image the attempt's capture left, preferring the one its own tag names.
    fn chosen<'a>(&self, name: &str, captures: &'a [Captured]) -> Option<&'a Captured> {
        let tagged = |c: &&Captured| {
            let reference = format!(
                "{}:{}",
                self.owner.container(name),
                Owner::capture_tag(&c.key)
            );
            c.image
                .repo_tags
                .as_ref()
                .is_some_and(|t| t.contains(&reference))
        };
        captures.iter().find(tagged).or_else(|| captures.first())
    }

    /// Commits the stopped container `c` of `name` under the attempt, or finds the image the
    /// attempt committed already. Answers the image, what a seal keeps of it, and whether the
    /// attempt had committed it before.
    async fn commit(
        &self,
        op: &OperationContext,
        name: &str,
        c: &ContainerInspect,
    ) -> Result<(CaptureId, Value, bool), ProviderError> {
        let action = Action::CHECKPOINT;
        let deadline = op.deadline;
        let labels = AttemptLabels::of(&op.attempt, &op.key);
        let existing = self
            .captures(name, &labels, deadline)
            .await
            .map_err(|e| before(&action, e))?;
        if let Some(found) = self.chosen(name, &existing) {
            return Ok((
                CaptureId(found.image.id.clone()),
                self.capture_native(name, &found.key, &found.image.id, &c.id),
                true,
            ));
        }
        let key = labels.key();
        let repo = self.owner.container(name);
        let image = self
            .engine
            .commit(
                &c.id,
                &repo,
                &Owner::capture_tag(key),
                &self
                    .owner
                    .capture_labels(name, key, &op.daemon.id.to_string()),
                deadline,
            )
            .await
            .map_err(|e| effect(op, &action, name, e))?;
        // A commit under this attempt whose answer was lost left an image the tag no longer
        // names: removed, so the attempt keeps one capture.
        if let Ok(all) = self.captures(name, &labels, deadline).await {
            for other in all.iter().filter(|c| c.image.id != image) {
                let _ = self.engine.remove_image(&other.image.id, deadline).await;
            }
        }
        Ok((
            CaptureId(image.clone()),
            self.capture_native(name, key, &image, &c.id),
            false,
        ))
    }

    /// The instance's container `name`, read for a write of `action` under `op` at the
    /// Generation the request read, fenced by owner: a container the instance does not own
    /// is refused as if absent, before any call that could change it.
    async fn writable(
        &self,
        op: &OperationContext,
        action: &Action,
        name: &str,
        read: Option<ResourceGeneration>,
    ) -> Result<(Version, Box<ContainerInspect>), ProviderError> {
        self.in_time(op, action)?;
        let deadline = op.deadline;
        let version = self
            .engine
            .known(deadline)
            .await
            .map_err(|e| before(action, e))?;
        let c = match self
            .find(name, deadline)
            .await
            .map_err(|e| before(action, e))?
        {
            Found::Ours(c) => c,
            Found::Foreign | Found::Absent => {
                return Err(refuse(
                    action,
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    name,
                    format!("{} lists no machine {name}", self.id),
                ));
            }
        };
        self.fence(op, action, name, &c).await?;
        let current = generation(&c);
        if let Some(read) = read
            && read != current
        {
            return Err(refuse(
                action,
                reason::SW_PROVIDER_TARGET_CHANGED,
                name,
                format!("{name} is at Generation {current}, not the {read} the request read"),
            ));
        }
        let status = c.state.status;
        if !status.transitions() {
            return Err(unsupported(
                action,
                name,
                "lifecycle: a created, running or exited container",
                format!(
                    "{name}'s container is {}; the engine settles it first",
                    status.as_str()
                ),
            ));
        }
        Ok((version, c))
    }

    /// A capture of the stopped machine `name`: a commit under the attempt. A running machine
    /// is refused before any effect.
    pub(crate) async fn captured(
        &self,
        op: &OperationContext,
        name: &str,
        read: Option<ResourceGeneration>,
    ) -> Result<CaptureReceipt, ProviderError> {
        let action = Action::CHECKPOINT;
        let (version, c) = self.writable(op, &action, name, read).await?;
        if c.state.status == ContainerStatus::Running {
            return Err(unsupported(
                &action,
                name,
                "checkpoint: a stopped machine",
                format!(
                    "{} captures only a stopped machine, and {name} is running",
                    self.id
                ),
            ));
        }
        let (capture, native, repeated) = self.commit(op, name, &c).await?;
        let (resource, _) = self.after(op, &action, name, &version).await?;
        Ok(CaptureReceipt {
            action,
            capture,
            resource,
            repeated,
            native,
        })
    }

    /// The lookup of a capture of `name`: completed when an image of the instance carries the
    /// attempt's key, absent when none does and the machine is stopped, and unknown while it
    /// runs or when the instance no longer lists it.
    pub(crate) async fn capture_lookup(
        &self,
        at: &LookupContext,
        name: &str,
    ) -> Result<Disposition, ProviderError> {
        // A lookup is a new read after the effect, so it is bounded by the client's own read
        // timeout. Its context carries no deadline.
        let deadline: Option<Timestamp> = None;
        let version = self.engine.known(deadline).await.map_err(unread)?;
        let c = match self.find(name, deadline).await.map_err(unread)? {
            Found::Ours(c) => c,
            _ => {
                return Ok(Disposition::Unknown {
                    observation: self.observation(json!({"machine": name, "listed": false})),
                });
            }
        };
        let labels = AttemptLabels::of(&at.attempt, &at.key);
        let key = labels.key();
        let images = self
            .captures(name, &labels, deadline)
            .await
            .map_err(unread)?;
        if let Some(found) = self.chosen(name, &images) {
            let native = self.capture_native(name, &found.key, &found.image.id, &c.id);
            let receipt = CaptureReceipt {
                action: Action::CHECKPOINT,
                capture: CaptureId(found.image.id.clone()),
                resource: self.resource(name, &c, &version),
                repeated: true,
                native: native.clone(),
            };
            return Ok(Disposition::Completed {
                outcome: receipt.receipt(&self.id),
                observation: self.observation(native),
            });
        }
        if c.state.status == ContainerStatus::Running {
            return Ok(Disposition::Unknown {
                observation: self
                    .observation(json!({"machine": name, "status": "running", "capture": null})),
            });
        }
        let revision = self.revision(deadline).await.map_err(unread)?;
        Ok(Disposition::absent_from_state(
            self.observation(json!({"machine": name, "capture": null, "attempt": key})),
            format!(
                "{revision} holds no image of {} under capture attempt {key}; {name} is stopped, so a commit run again captures the same content under the same tag, and a second image of the attempt is removed",
                self.id
            ),
        ))
    }

    pub(crate) async fn transit(
        &self,
        op: &OperationContext,
        request: TransitionRequest,
    ) -> Result<TransitionReceipt, ProviderError> {
        let lifecycle = request.action;
        let action = lifecycle.action();
        let name = request.resource.as_str();
        let (version, c) = self.writable(op, &action, name, request.generation).await?;
        let deadline = op.deadline;
        let prior = self.asked().again(
            &op.key,
            Transition {
                action: lifecycle,
                name: name.to_owned(),
            },
        );
        let running = c.state.status == ContainerStatus::Running;
        let wanted = lifecycle == LifecycleAction::Start;
        let (changed, repeated) = if running == wanted {
            (false, prior)
        } else {
            let moved = if wanted {
                self.engine.start(&c.id, deadline).await
            } else {
                self.engine.stop(&c.id, self.stop_grace, deadline).await
            }
            .map_err(|e| effect(op, &action, name, e))?;
            (moved == Moved::Changed, false)
        };
        let (resource, _) = self.after(op, &action, name, &version).await?;
        Ok(TransitionReceipt {
            action: lifecycle,
            resource,
            changed,
            repeated,
            native: Self::native(&c),
        })
    }

    pub(crate) async fn reconciled(
        &self,
        request: &TransitionRequest,
    ) -> Result<Disposition, ProviderError> {
        let name = request.resource.as_str();
        // A lookup is a new read after the effect, so it is bounded by the client's own read
        // timeout. Its context carries no deadline.
        let deadline: Option<Timestamp> = None;
        let version = self.engine.known(deadline).await.map_err(unread)?;
        let c = match self.find(name, deadline).await.map_err(unread)? {
            Found::Ours(c) => c,
            _ => {
                return Ok(Disposition::Unknown {
                    observation: self.observation(json!({"machine": name, "listed": false})),
                });
            }
        };
        let running = c.state.status == ContainerStatus::Running;
        let native = Self::native(&c);
        let done = match request.action {
            LifecycleAction::Start => running,
            LifecycleAction::Stop => !running,
        };
        if done {
            let receipt = TransitionReceipt {
                action: request.action,
                resource: self.resource(name, &c, &version),
                changed: true,
                repeated: true,
                native: native.clone(),
            };
            return Ok(Disposition::Completed {
                outcome: receipt.receipt(&self.id),
                observation: self.observation(native),
            });
        }
        Ok(Disposition::absent_from_state(
            self.observation(native),
            format!(
                "{name}'s container {} is {} at Generation {}",
                c.id,
                c.state.status.as_str(),
                generation(&c)
            ),
        ))
    }
}

/// The name a create without one gets: the attempt's.
fn named(key: &AttemptKey) -> String {
    format!("sandbox-{}", &key.as_str()[..12])
}

/// The machine `name` with ID `id` as it stood at Generation `generation`, once gone: what
/// the lookup of a delete answers when the engine no longer holds the container, so the
/// receipt names the resource the delete asked for. Its state is broken, in the word
/// `deleted`: no verb acts on it again, and a delete of it is the one that completed.
pub(crate) use crate::wire::gone;

impl Docker {
    pub(crate) async fn allocation(
        &self,
        op: &OperationContext,
        plan: AllocationPlan,
    ) -> Result<AllocationReceipt, ProviderError> {
        match plan.request {
            AllocationRequest::Create {
                name,
                spec,
                metadata,
                ttl_seconds,
                reap_action,
                lease_until,
                ..
            } => {
                let merged =
                    crate::owner::merge_metadata(&metadata, ttl_seconds, reap_action, lease_until);
                let name = name.unwrap_or_else(|| named(&op.key));
                let (resource, c, repeated) = self
                    .ensure(
                        op,
                        &name,
                        &self.image,
                        spec.memory_mib.map(u64::from),
                        spec.channel.as_deref(),
                        &merged,
                    )
                    .await?;
                Ok(AllocationReceipt {
                    action: Action::CREATE,
                    resource,
                    repeated,
                    native: Self::native(&c),
                })
            }
            AllocationRequest::Delete {
                id,
                generation: read,
            } => {
                let action = Action::DELETE;
                let absent = || {
                    refuse(
                        &action,
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        &id.0,
                        format!("{} lists no machine {id}", self.id),
                    )
                };
                let Some(name) =
                    id.0.strip_prefix(ID_PREFIX)
                        .and_then(|n| resource_name(n).ok())
                else {
                    return Err(absent());
                };
                self.in_time(op, &action)?;
                let deadline = op.deadline;
                let version = self
                    .engine
                    .known(deadline)
                    .await
                    .map_err(|e| before(&action, e))?;
                let c = match self
                    .find(&name, deadline)
                    .await
                    .map_err(|e| before(&action, e))?
                {
                    Found::Ours(c) => c,
                    Found::Foreign | Found::Absent => return Err(absent()),
                };
                self.fence(op, &action, &name, &c).await?;
                let current = generation(&c);
                if current != read {
                    return Err(refuse(
                        &action,
                        reason::SW_PROVIDER_TARGET_CHANGED,
                        &name,
                        format!(
                            "{name} is at Generation {current}, not the {read} the request read"
                        ),
                    ));
                }
                // The kind deletes a stopped or broken machine only: a running one is the
                // family's to stop first, so it is refused before any effect, naming its state.
                let resource = self.resource(&name, &c, &version);
                Verb::Delete.admit(&name, &Standing::Listed(resource.state.clone()))?;
                let removed = self
                    .engine
                    .remove(&c.id, false, deadline)
                    .await
                    .map_err(|e| effect(op, &action, &name, e))?;
                // A record that stays names a container that is gone, so it counts for nothing.
                let _ = self.forget_owners(&name, None, deadline).await;
                // A retired capture's image, which the engine kept while this container used
                // it, goes with the last container made from it.
                let _ = self.drop_retired(&c.image, deadline).await;
                Ok(AllocationReceipt {
                    action,
                    resource,
                    repeated: false,
                    native: json!({"container": c.id, "removed": removed == Removed::Now}),
                })
            }
        }
    }

    /// The lookup of an allocation, read from the engine by its request alone.
    pub(crate) async fn allocation_lookup(
        &self,
        at: &LookupContext,
        request: &AllocationRequest,
    ) -> Result<Disposition, ProviderError> {
        // A lookup is a new read after the effect, so it is bounded by the client's own read
        // timeout. Its context carries no deadline.
        let version = self.engine.known(None).await.map_err(unread)?;
        match request {
            AllocationRequest::Create { name, .. } => {
                self.create_lookup(at, name.as_deref(), &version).await
            }
            AllocationRequest::Delete { id, generation } => {
                self.delete_lookup(id, *generation, &version).await
            }
        }
    }

    /// A create is completed when a container of the instance carries the attempt's key under
    /// the request's name, and absent when none carries the key. The name admits one
    /// container, so a create run again under the attempt cannot make a second.
    async fn create_lookup(
        &self,
        at: &LookupContext,
        name: Option<&str>,
        version: &Version,
    ) -> Result<Disposition, ProviderError> {
        let labels = AttemptLabels::of(&at.attempt, &at.key);
        let key = labels.key();
        match self.by_attempt(&labels, None).await.map_err(unread)? {
            // An unnamed create's name is derived from the key it was made under, which may
            // be the kind's key from before K1, so the label alone finds it.
            Some((made, c)) if name.is_none_or(|n| n == made) => {
                let receipt = AllocationReceipt {
                    action: Action::CREATE,
                    resource: self.resource(&made, &c, version),
                    repeated: true,
                    native: Self::native(&c),
                };
                Ok(Disposition::Completed {
                    outcome: receipt.receipt(&self.id),
                    observation: self.observation(json!({"attempt": key, "container": c.id})),
                })
            }
            Some((made, _)) => {
                let asked = name.unwrap_or_default();
                Err(refuse(
                    &Action::CREATE,
                    reason::SW_PROVIDER_KEY_CONFLICT,
                    asked,
                    format!("this attempt created {made}, not {asked}"),
                ))
            }
            None => {
                let name = name.map_or_else(|| named(&at.key), str::to_owned);
                let revision = self.revision(None).await.map_err(unread)?;
                Ok(Disposition::absent_from_state(
                    self.observation(json!({"attempt": key, "machine": name, "container": null})),
                    format!(
                        "{revision} lists no container of {} under attempt {key} or {}; the name {} admits one container, so a create run again under the attempt makes it once",
                        self.id,
                        labels.before_k1(),
                        self.owner.container(&name)
                    ),
                ))
            }
        }
    }

    /// A delete is absent while the named container stands at the named Generation, and
    /// completed once the instance holds no container under the name. At another Generation
    /// the delete is refused, as it would be run again.
    async fn delete_lookup(
        &self,
        id: &ResourceId,
        read: ResourceGeneration,
        version: &Version,
    ) -> Result<Disposition, ProviderError> {
        let action = Action::DELETE;
        let Some(name) =
            id.0.strip_prefix(ID_PREFIX)
                .and_then(|n| resource_name(n).ok())
        else {
            // No container of the instance can carry the ID, so none stands under it.
            return Ok(self.deleted(id, &id.0, read, version));
        };
        match self.find(&name, None).await.map_err(unread)? {
            Found::Ours(c) if generation(&c) == read => Ok(Disposition::absent_from_state(
                self.observation(json!({"machine": name, "container": c.id})),
                format!(
                    "{name}'s container {} still stands at Generation {read}; a delete converges, so run again it removes the container once",
                    c.id
                ),
            )),
            Found::Ours(c) => Err(refuse(
                &action,
                reason::SW_PROVIDER_TARGET_CHANGED,
                &name,
                format!(
                    "{name} is at Generation {}, not the {read} the delete read",
                    generation(&c)
                ),
            )),
            Found::Foreign | Found::Absent => Ok(self.deleted(id, &name, read, version)),
        }
    }

    /// The completed lookup of a delete of `name`, which the instance no longer holds.
    fn deleted(
        &self,
        id: &ResourceId,
        name: &str,
        read: ResourceGeneration,
        version: &Version,
    ) -> Disposition {
        let receipt = AllocationReceipt {
            action: Action::DELETE,
            resource: gone(id, name, read, version),
            repeated: true,
            native: json!({"removed": true}),
        };
        Disposition::Completed {
            outcome: receipt.receipt(&self.id),
            observation: self.observation(json!({"machine": name, "listed": false})),
        }
    }
}

/// Where a machine's broker channel is mounted in its container, read-only (track D's D2):
/// the broker's socket for the machine is `broker.sock` in it. A capture leaves the mount
/// out, as the engine's commit leaves out every mounted volume.
pub const CHANNEL_TARGET: &str = "/run/sw";

/// A container's `HostConfig`: its memory limit in bytes, zero for none, and its broker
/// channel, the host directory bound read-only at [`CHANNEL_TARGET`], when it has one.
pub(crate) fn host_config(memory: i64, channel: Option<&str>) -> Value {
    let mut host = json!({"Memory": memory});
    if let Some(source) = channel {
        host["Mounts"] = json!([{
            "Type": "bind",
            "Source": source,
            "Target": CHANNEL_TARGET,
            "ReadOnly": true,
        }]);
    }
    host
}
