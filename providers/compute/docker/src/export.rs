//! The kind's capture verbs, [`Captures`]: a capture of a stopped machine, a restore from one,
//! and a capture's bytes out of the engine and back in.
//!
//! - **Capture** commits a stopped container under the attempt ([`Docker::captured`]). Its
//!   [`CaptureId`] is the image ID.
//! - **Restore into a new machine** makes a container from a capture image: the image must be
//!   one of this instance's captures, and the container is made under the attempt from it. It
//!   is left stopped, as an allocation leaves one. A create with `from` reaches it through the
//!   machines family, which starts the machine in a child of its own.
//! - **Restore in place** puts a stopped machine back to a capture by making another
//!   container: a container's writable layer cannot be put back. Under the attempt it makes a
//!   container from the capture under a staging name, `<name>-r<8 digits of the key>`, with
//!   the machine's labels, the attempt's and the staging label, records this daemon as the
//!   owner of that container, removes the old container, and renames the new one to the
//!   machine's name. Each step reads the engine first, so a step run again after a death
//!   converges. The machine keeps its name and so its resource ID; its Generation moves.
//! - **Retire** removes a capture's tag, so nothing restores from it again. The engine keeps
//!   an image a container still uses, untagged, and removes it with the last such container.
//! - [`Captures::export`] saves a capture of this instance, by its tag, as the engine's image
//!   tarball, which the client streams into the file the caller names. [`Captures::import`]
//!   streams such a file into an engine, which may be another one, and answers the image ID a
//!   create's `from` then names. Neither touches an image that is not this instance's capture.

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::{
    Action, CaptureId, CaptureReceipt, CaptureRequest, ExportedCapture, ImportedCapture,
    LookupContext, OperationContext, ProviderError, ProviderRefusal, ResourceGeneration,
    RestoreInto, Standing, reason,
};
use sw_kernel_types::Disposition;

use crate::instance::{Docker, Found, before, effect, generation, refuse, unread, unsupported};
use crate::owner::{
    AttemptLabels, LABEL_ATTEMPT, LABEL_INSTANCE, LABEL_RESOURCE, LABEL_STAGING, Owner,
    merge_metadata, resource_name,
};
use crate::wire::{ContainerInspect, ContainerStatus};

/// The action an export and an import name in a refusal.
pub const EXPORT: Action = Action::new("checkpoint.export");
pub const IMPORT: Action = Action::new("checkpoint.import");

/// The format the kind writes a capture in: the engine's image tarball.
pub const FORMAT: &str = "docker-image-tarball";

/// A capture image ID, `sha256:` and 64 lowercase hexadecimal digits.
pub(crate) fn capture_id(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A capture request the instance can serve, as its plan read it.
enum Planned {
    RestoreInPlace {
        capture: CaptureId,
        name: String,
        generation: ResourceGeneration,
    },
    Retire {
        capture: CaptureId,
        name: String,
    },
    Capture {
        resource: String,
        generation: Option<ResourceGeneration>,
    },
    RestoreNew {
        capture: CaptureId,
        name: String,
        memory_mib: Option<u64>,
        channel: Option<String>,
        metadata: std::collections::BTreeMap<String, String>,
    },
}

impl Docker {
    /// Refuses what the instance cannot capture or restore, before any effect, and answers
    /// what it will do.
    fn planned(&self, request: &CaptureRequest) -> Result<Planned, ProviderError> {
        let action = request.action();
        let named = |name: &str| {
            resource_name(name)
                .map(|_| ())
                .map_err(|e| unsupported(&action, name, "names: a-z, 0-9 and '-'", e.to_string()))
        };
        let image_id = |capture: &CaptureId, name: &str| {
            if capture_id(&capture.0) {
                Ok(())
            } else {
                Err(unsupported(
                    &action,
                    name,
                    "from: a capture's image ID",
                    format!(
                        "{capture:?} is not a capture's image ID, sha256: and 64 hexadecimal digits"
                    ),
                ))
            }
        };
        match request {
            CaptureRequest::Capture {
                resource,
                generation,
            } => {
                named(resource)?;
                Ok(Planned::Capture {
                    resource: resource.clone(),
                    generation: *generation,
                })
            }
            CaptureRequest::Restore {
                capture,
                into:
                    RestoreInto::New {
                        name,
                        spec,
                        metadata,
                        reap_action,
                        lease_until,
                    },
            } => {
                named(name)?;
                if !capture_id(&capture.0) {
                    return Err(unsupported(
                        &action,
                        name,
                        "from: a capture's image ID",
                        format!(
                            "{capture:?} is not a capture's image ID, sha256: and 64 hexadecimal digits"
                        ),
                    ));
                }
                if let Some(constraint) = self.constraints.refuses(spec) {
                    return Err(unsupported(
                        &action,
                        name,
                        &constraint,
                        format!("{} cannot create {spec:?}", self.id),
                    ));
                }
                Ok(Planned::RestoreNew {
                    capture: capture.clone(),
                    name: name.clone(),
                    memory_mib: spec.memory_mib.map(u64::from),
                    channel: spec.channel.clone(),
                    metadata: merge_metadata(metadata, None, *reap_action, *lease_until),
                })
            }
            CaptureRequest::Restore {
                capture,
                into:
                    RestoreInto::InPlace {
                        resource,
                        generation,
                    },
            } => {
                named(resource)?;
                image_id(capture, resource)?;
                Ok(Planned::RestoreInPlace {
                    capture: capture.clone(),
                    name: resource.clone(),
                    generation: *generation,
                })
            }
            CaptureRequest::Retire { capture, resource } => {
                named(resource)?;
                image_id(capture, resource)?;
                Ok(Planned::Retire {
                    capture: capture.clone(),
                    name: resource.clone(),
                })
            }
        }
    }

    /// The image `capture` names, which must be one of this instance's captures, for a
    /// restore into `name`.
    pub(crate) async fn capture_image(
        &self,
        deadline: Option<Timestamp>,
        capture: &CaptureId,
        name: &str,
    ) -> Result<String, ProviderError> {
        let action = Action::RESTORE;
        let image = self
            .engine
            .image(&capture.0, deadline)
            .await
            .map_err(|e| before(&action, e))?;
        // A capture is listed while it carries its tag: a retired one is not, though the engine
        // keeps its image while a container uses it.
        let listed = |image: &crate::wire::ImageInspect| {
            capture_reference(&self.owner, &image.config.labels).is_some_and(|reference| {
                image
                    .repo_tags
                    .as_ref()
                    .is_some_and(|tags| tags.contains(&reference))
            })
        };
        match image {
            Some(image) if listed(&image) => Ok(image.id),
            _ => Err(refuse(
                &action,
                reason::SW_PROVIDER_TARGET_ABSENT,
                name,
                format!("{} holds no capture {capture} to restore from", self.id),
            )),
        }
    }

    /// The lookup of a restore into the new machine `name`, as a create's: completed when a
    /// container of the instance carries the attempt's key under the name, and absent when
    /// none carries it. The name admits one container, so a restore run again makes it once.
    async fn restore_lookup(
        &self,
        at: &LookupContext,
        capture: &CaptureId,
        name: &str,
    ) -> Result<Disposition, ProviderError> {
        let version = self.engine.known(None).await.map_err(unread)?;
        let labels = AttemptLabels::of(&at.attempt, &at.key);
        let key = labels.key();
        match self.by_attempt(&labels, None).await.map_err(unread)? {
            Some((made, c)) if made == name => {
                let receipt = CaptureReceipt {
                    action: Action::RESTORE,
                    capture: capture.clone(),
                    resource: self.resource(&made, &c, &version),
                    repeated: true,
                    native: Self::native(&c),
                };
                Ok(Disposition::Completed {
                    outcome: receipt.receipt(&self.id),
                    observation: self.observation(json!({"attempt": key, "container": c.id})),
                })
            }
            Some((made, _)) => Err(refuse(
                &Action::RESTORE,
                reason::SW_PROVIDER_KEY_CONFLICT,
                name,
                format!("this attempt created {made}, not {name}"),
            )),
            None => {
                let revision = self.revision(None).await.map_err(unread)?;
                Ok(Disposition::absent_from_state(
                    self.observation(json!({"attempt": key, "machine": name, "container": null})),
                    format!(
                        "{revision} lists no container of {} under attempt {key} or {}; the name {} admits one container, so a restore run again under the attempt makes it once",
                        self.id,
                        labels.before_k1(),
                        self.owner.container(name)
                    ),
                ))
            }
        }
    }

    pub(crate) async fn capture_or_restore(
        &self,
        op: &OperationContext,
        request: CaptureRequest,
    ) -> Result<CaptureReceipt, ProviderError> {
        match self.planned(&request)? {
            Planned::Capture {
                resource,
                generation,
            } => self.captured(op, &resource, generation).await,
            Planned::RestoreNew {
                capture,
                name,
                memory_mib,
                channel,
                metadata,
            } => {
                self.restore_new(
                    op,
                    &capture,
                    &name,
                    memory_mib,
                    channel.as_deref(),
                    &metadata,
                )
                .await
            }
            Planned::RestoreInPlace {
                capture,
                name,
                generation,
            } => self.restore_in_place(op, &capture, &name, generation).await,
            Planned::Retire { capture, name } => self.retire_capture(op, &capture, &name).await,
        }
    }

    /// The lookup of a capture or a restore. A request the plan refuses never ran, so its
    /// lookup answers the same refusal.
    pub(crate) async fn capture_lookup_of(
        &self,
        at: &LookupContext,
        request: &CaptureRequest,
    ) -> Result<Disposition, ProviderError> {
        match self.planned(request)? {
            Planned::Capture { resource, .. } => self.capture_lookup(at, &resource).await,
            Planned::RestoreNew { capture, name, .. } => {
                self.restore_lookup(at, &capture, &name).await
            }
            Planned::RestoreInPlace { capture, name, .. } => {
                self.in_place_lookup(at, &capture, &name).await
            }
            Planned::Retire { capture, name } => self.retire_lookup(&capture, &name).await,
        }
    }

    pub(crate) async fn export_capture(
        &self,
        op: &OperationContext,
        capture: &Value,
        into: &std::path::Path,
    ) -> Result<ExportedCapture, ProviderError> {
        let deadline = op.deadline;
        let image = capture
            .get("capture")
            .unwrap_or(capture)
            .get("image")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ProviderError::from(
                    ProviderRefusal::new(
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        format!("{} reads no capture image in {capture}", self.id),
                    )
                    .action(EXPORT),
                )
            })?;
        self.engine
            .known(deadline)
            .await
            .map_err(|e| before(&EXPORT, e))?;
        let found = self.engine.image(image, deadline).await.map_err(unread)?;
        let Some(reference) = found
            .as_ref()
            .and_then(|i| capture_reference(&self.owner, &i.config.labels))
        else {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("{} holds no capture {image}", self.id),
            )
            .action(EXPORT)
            .resource(image)
            .into());
        };
        self.engine
            .save(&reference, into, deadline)
            .await
            .map_err(|e| effect(op, &EXPORT, image, e))?;
        Ok(ExportedCapture {
            format: FORMAT.into(),
        })
    }

    pub(crate) async fn import_capture(
        &self,
        op: &OperationContext,
        from: &std::path::Path,
    ) -> Result<ImportedCapture, ProviderError> {
        let deadline = op.deadline;
        self.engine
            .known(deadline)
            .await
            .map_err(|e| before(&IMPORT, e))?;
        let failed = |message: String| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message,
        };
        let loaded = self
            .engine
            .load(from, deadline)
            .await
            .map_err(|e| effect(op, &IMPORT, &from.display().to_string(), e))?;
        let reference = loaded
            .strip_prefix("Loaded image: ")
            .map(str::to_owned)
            .ok_or_else(|| {
                failed(format!(
                    "the engine loaded {loaded:?}, not one tagged image"
                ))
            })?;
        let image = self
            .engine
            .image(&reference, deadline)
            .await
            .map_err(unread)?
            .ok_or_else(|| failed(format!("{reference} is not on the engine after its load")))?;
        if capture_reference(&self.owner, &image.config.labels).as_deref()
            != Some(reference.as_str())
        {
            return Err(failed(format!(
                "the tarball held {reference}, which is not a capture of {}; it was loaded and is left as it is",
                self.id
            )));
        }
        Ok(ImportedCapture { from: image.id })
    }
}

/// Where a restore in place stands on the engine, as each of its steps reads it first.
enum InPlace {
    /// The machine's container carries the attempt's key: the rename is done.
    Done(Box<ContainerInspect>),
    /// The machine's old container stands.
    Old(Box<ContainerInspect>),
    /// No container holds the machine's name: the old one is removed, and the staged one
    /// waits for its rename.
    Between,
}

impl Docker {
    /// The container the attempt `labels` staged as `staged` for `name`, when it is one.
    async fn staged(
        &self,
        name: &str,
        staged: &str,
        labels: &AttemptLabels,
        deadline: Option<Timestamp>,
    ) -> Result<Option<ContainerInspect>, crate::engine::EngineError> {
        let Some(c) = self.engine.inspect(staged, deadline).await? else {
            return Ok(None);
        };
        let l = &c.config.labels;
        let ours = l.get(LABEL_INSTANCE).map(String::as_str) == Some(self.owner.instance())
            && l.get(LABEL_RESOURCE).map(String::as_str) == Some(name)
            && l.get(LABEL_STAGING).map(String::as_str) == Some(staged)
            && l.get(LABEL_ATTEMPT).is_some_and(|v| labels.names(v));
        Ok(ours.then_some(c))
    }

    /// Where the restore in place of `name` under `labels` stands.
    async fn in_place_at(
        &self,
        name: &str,
        labels: &AttemptLabels,
        deadline: Option<Timestamp>,
    ) -> Result<Option<InPlace>, crate::engine::EngineError> {
        Ok(match self.find(name, deadline).await? {
            Found::Ours(c)
                if c.config
                    .labels
                    .get(LABEL_ATTEMPT)
                    .is_some_and(|v| labels.names(v)) =>
            {
                Some(InPlace::Done(c))
            }
            Found::Ours(c) => Some(InPlace::Old(c)),
            Found::Absent => Some(InPlace::Between),
            Found::Foreign => None,
        })
    }

    /// Removes the containers earlier restores in place of `name` staged and left, other
    /// than `keep`: a staged container is never the machine.
    async fn clear_staged(
        &self,
        name: &str,
        keep: &str,
        deadline: Option<Timestamp>,
    ) -> Result<(), crate::engine::EngineError> {
        let filter = self.owner.filter(&[(LABEL_RESOURCE, name)]);
        for row in self.engine.containers(&filter, deadline).await? {
            let Some(staged) = row.labels.get(LABEL_STAGING) else {
                continue;
            };
            let names: Vec<&str> = row
                .names
                .iter()
                .map(|n| n.strip_prefix('/').unwrap_or(n))
                .collect();
            if staged != keep && names.contains(&staged.as_str()) {
                self.engine.remove(&row.id, true, deadline).await?;
            }
        }
        Ok(())
    }

    /// The container the attempt stages for `name` from `image`, with the old container
    /// `old`'s memory, made now or found from before.
    async fn stage(
        &self,
        op: &OperationContext,
        name: &str,
        image: &str,
        old: &ContainerInspect,
    ) -> Result<ContainerInspect, ProviderError> {
        let action = Action::RESTORE;
        let deadline = op.deadline;
        let labels = AttemptLabels::of(&op.attempt, &op.key);
        let staged = self.owner.container(&Owner::staging(name, labels.key()));
        let made = |e| before(&action, e);
        if let Some(c) = self
            .staged(name, &staged, &labels, deadline)
            .await
            .map_err(made)?
        {
            return Ok(c);
        }
        self.clear_staged(name, &staged, deadline)
            .await
            .map_err(made)?;
        // The machine keeps its broker channel: a revert is the same machine, so its grants
        // stand and its next start opens a new socket in the same directory.
        let mut body = json!({
            "Image": image,
            "Labels": self.owner.staged_labels(name, labels.key(), &op.daemon.id.to_string(), &staged),
            "HostConfig": crate::instance::host_config(old.host_config.memory, old.channel()),
        });
        if let Some(command) = &self.command {
            body["Cmd"] = json!(command);
        }
        match self.engine.create(&staged, &body, deadline).await {
            Ok(_) => {}
            // A late landing of this attempt's own create holds the name, or another
            // container does, which the read below tells apart.
            Err(crate::engine::EngineError::Refused { status: 409, .. }) => {}
            Err(e) => return Err(effect(op, &action, name, e)),
        }
        self.staged(name, &staged, &labels, deadline)
            .await
            .map_err(|e| ProviderError::OutcomeUnknown {
                action: action.clone(),
                operation: op.attempt.operation,
                cause: format!("the staged create was answered and the read after it failed: {e}"),
            })?
            .ok_or_else(|| {
                refuse(
                    &action,
                    reason::SW_PROVIDER_RESOURCE_EXISTS,
                    name,
                    format!("the container name {staged} is held by another container"),
                )
            })
    }

    /// The restore of `capture` in place into the stopped machine `name`, read at
    /// Generation `read`.
    async fn restore_in_place(
        &self,
        op: &OperationContext,
        capture: &CaptureId,
        name: &str,
        read: ResourceGeneration,
    ) -> Result<CaptureReceipt, ProviderError> {
        let action = Action::RESTORE;
        self.in_time(op, &action)?;
        let deadline = op.deadline;
        let version = self
            .engine
            .known(deadline)
            .await
            .map_err(|e| before(&action, e))?;
        let labels = AttemptLabels::of(&op.attempt, &op.key);
        let staged = self.owner.container(&Owner::staging(name, labels.key()));
        let absent = || {
            refuse(
                &action,
                reason::SW_PROVIDER_TARGET_ABSENT,
                name,
                format!("{} lists no machine {name}", self.id),
            )
        };
        let at = self
            .in_place_at(name, &labels, deadline)
            .await
            .map_err(|e| before(&action, e))?
            .ok_or_else(absent)?;
        let (renamed, repeated) = match at {
            InPlace::Done(c) => (*c, true),
            InPlace::Old(old) => {
                self.fence(op, &action, name, &old).await?;
                let current = generation(&old);
                if current != read {
                    return Err(refuse(
                        &action,
                        reason::SW_PROVIDER_TARGET_CHANGED,
                        name,
                        format!(
                            "{name} is at Generation {current}, not the {read} the request read"
                        ),
                    ));
                }
                let into = RestoreInto::InPlace {
                    resource: name.to_owned(),
                    generation: read,
                };
                into.admit(&Standing::Listed(old.state.status.machine_state()))
                    .map_err(ProviderError::from)?;
                let image = self.capture_image(deadline, capture, name).await?;
                let staged_c = self.stage(op, name, &image, &old).await?;
                self.own(op, name, &staged_c.id).await?;
                self.engine
                    .remove(&old.id, false, deadline)
                    .await
                    .map_err(|e| effect(op, &action, name, e))?;
                self.renamed(op, name, &staged_c.id).await?;
                (staged_c, false)
            }
            InPlace::Between => {
                self.admit(op, &action, name).await?;
                let staged_c = self
                    .staged(name, &staged, &labels, deadline)
                    .await
                    .map_err(|e| before(&action, e))?
                    .ok_or_else(absent)?;
                self.own(op, name, &staged_c.id).await?;
                self.renamed(op, name, &staged_c.id).await?;
                (staged_c, false)
            }
        };
        // Owner records of containers that are gone count for nothing; they go too.
        let mine = self
            .owner
            .owner_record(name, &op.daemon.id.to_string(), &renamed.id);
        let _ = self.forget_owners(name, Some(&mine), deadline).await;
        let unknown = |cause: String| ProviderError::OutcomeUnknown {
            action: action.clone(),
            operation: op.attempt.operation,
            cause,
        };
        let c = match self.find(name, deadline).await {
            Ok(Found::Ours(c)) => c,
            Ok(_) => {
                return Err(unknown(format!(
                    "{} no longer lists {name} after the restore",
                    self.id
                )));
            }
            Err(e) => {
                return Err(unknown(format!(
                    "the restore was answered and the read after it failed: {e}"
                )));
            }
        };
        Ok(CaptureReceipt {
            action,
            capture: capture.clone(),
            resource: self.resource(name, &c, &version),
            repeated,
            native: json!({"container": c.id, "status": c.state.status.as_str(), "image": c.image, "in_place": true}),
        })
    }

    /// Records this daemon as the owner of the container `id` that becomes `name`, so the
    /// fence by owner holds across the restore (F58).
    async fn own(&self, op: &OperationContext, name: &str, id: &str) -> Result<(), ProviderError> {
        let me = op.daemon.id.to_string();
        self.engine
            .create_volume(
                &self.owner.owner_record(name, &me, id),
                &self.owner.owner_labels(name, &me, id),
                op.deadline,
            )
            .await
            .map_err(|e| effect(op, &Action::RESTORE, name, e))
    }

    /// Renames the staged container `id` to the machine's name.
    async fn renamed(
        &self,
        op: &OperationContext,
        name: &str,
        id: &str,
    ) -> Result<(), ProviderError> {
        self.engine
            .rename(id, &self.owner.container(name), op.deadline)
            .await
            .map_err(|e| effect(op, &Action::RESTORE, name, e))
    }

    /// The lookup of a restore in place of `name`: completed when the machine's container
    /// carries the attempt's key, and absent while the machine stands stopped without it or
    /// its staged container waits for the rename, since each step run again converges.
    /// Unknown while the machine runs or the instance holds neither.
    async fn in_place_lookup(
        &self,
        at: &LookupContext,
        capture: &CaptureId,
        name: &str,
    ) -> Result<Disposition, ProviderError> {
        let version = self.engine.known(None).await.map_err(unread)?;
        let labels = AttemptLabels::of(&at.attempt, &at.key);
        let key = labels.key();
        let staged = self.owner.container(&Owner::staging(name, key));
        let unknown = |native| Disposition::Unknown {
            observation: self.observation(native),
        };
        let standing = self
            .in_place_at(name, &labels, None)
            .await
            .map_err(unread)?;
        let waiting = match standing {
            Some(InPlace::Done(c)) => {
                let receipt = CaptureReceipt {
                    action: Action::RESTORE,
                    capture: capture.clone(),
                    resource: self.resource(name, &c, &version),
                    repeated: true,
                    native: json!({"container": c.id, "status": c.state.status.as_str(), "image": c.image, "in_place": true}),
                };
                return Ok(Disposition::Completed {
                    outcome: receipt.receipt(&self.id),
                    observation: self.observation(json!({"attempt": key, "container": c.id})),
                });
            }
            Some(InPlace::Old(c)) if c.state.status == ContainerStatus::Running => {
                return Ok(unknown(json!({"machine": name, "status": "running"})));
            }
            Some(InPlace::Old(c)) => format!("{name}'s container {} stands stopped", c.id),
            Some(InPlace::Between) => {
                match self
                    .staged(name, &staged, &labels, None)
                    .await
                    .map_err(unread)?
                {
                    Some(c) => format!(
                        "{name} is not listed and {staged} ({}) waits for its rename",
                        c.id
                    ),
                    None => {
                        return Ok(unknown(
                            json!({"machine": name, "listed": false, "staged": null}),
                        ));
                    }
                }
            }
            None => return Ok(unknown(json!({"machine": name, "listed": false}))),
        };
        let revision = self.revision(None).await.map_err(unread)?;
        Ok(Disposition::absent_from_state(
            self.observation(json!({"attempt": key, "machine": name})),
            format!(
                "{revision}: no container of {} carries attempt {key} under {name}; {waiting}, and each step of a restore in place reads the engine first, so run again under the attempt it converges",
                self.id
            ),
        ))
    }

    /// The machine `name` a retire's receipt names: as the instance lists it, or gone.
    async fn retired_machine(
        &self,
        name: &str,
        version: &crate::wire::Version,
        deadline: Option<Timestamp>,
    ) -> Result<sw_compute::Resource, ProviderError> {
        Ok(match self.find(name, deadline).await.map_err(unread)? {
            Found::Ours(c) => self.resource(name, &c, version),
            Found::Foreign | Found::Absent => crate::instance::gone(
                &crate::instance::resource_id(name),
                name,
                ResourceGeneration(0),
                version,
            ),
        })
    }

    /// The retire of `capture`, a capture of `name`: its tag removed, so nothing restores
    /// from it again. A capture already gone answers as retired, since a retire converges; an
    /// image that is not one of this instance's captures is refused before any effect.
    async fn retire_capture(
        &self,
        op: &OperationContext,
        capture: &CaptureId,
        name: &str,
    ) -> Result<CaptureReceipt, ProviderError> {
        let action = Action::RETIRE;
        self.in_time(op, &action)?;
        let deadline = op.deadline;
        let version = self
            .engine
            .known(deadline)
            .await
            .map_err(|e| before(&action, e))?;
        let image = self
            .engine
            .image(&capture.0, deadline)
            .await
            .map_err(|e| before(&action, e))?;
        let repeated = match &image {
            None => true,
            Some(image) => {
                let Some(reference) = capture_reference(&self.owner, &image.config.labels) else {
                    return Err(refuse(
                        &action,
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        name,
                        format!("{} holds no capture {capture} to retire", self.id),
                    ));
                };
                let tagged = image
                    .repo_tags
                    .as_ref()
                    .is_some_and(|tags| tags.contains(&reference));
                if tagged {
                    self.engine
                        .untag(&reference, deadline)
                        .await
                        .map_err(|e| effect(op, &action, name, e))?;
                }
                !tagged
            }
        };
        Ok(CaptureReceipt {
            action,
            capture: capture.clone(),
            resource: self.retired_machine(name, &version, deadline).await?,
            repeated,
            native: json!({"retired": capture.0}),
        })
    }

    /// The lookup of a retire: completed once no image of the instance carries the capture's
    /// tag, and absent while one does, since a retire converges.
    async fn retire_lookup(
        &self,
        capture: &CaptureId,
        name: &str,
    ) -> Result<Disposition, ProviderError> {
        let version = self.engine.known(None).await.map_err(unread)?;
        let image = self.engine.image(&capture.0, None).await.map_err(unread)?;
        let tagged = match &image {
            None => false,
            Some(image) => match capture_reference(&self.owner, &image.config.labels) {
                None => {
                    return Err(refuse(
                        &Action::RETIRE,
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        name,
                        format!("{} holds no capture {capture} to retire", self.id),
                    ));
                }
                Some(reference) => image
                    .repo_tags
                    .as_ref()
                    .is_some_and(|tags| tags.contains(&reference)),
            },
        };
        if tagged {
            let revision = self.revision(None).await.map_err(unread)?;
            return Ok(Disposition::absent_from_state(
                self.observation(json!({"capture": capture.0, "tagged": true})),
                format!(
                    "{revision} still tags the capture {capture}; a retire converges, so run again it removes the tag once"
                ),
            ));
        }
        let receipt = CaptureReceipt {
            action: Action::RETIRE,
            capture: capture.clone(),
            resource: self.retired_machine(name, &version, None).await?,
            repeated: true,
            native: json!({"retired": capture.0}),
        };
        Ok(Disposition::Completed {
            outcome: receipt.receipt(&self.id),
            observation: self.observation(json!({"capture": capture.0, "tagged": false})),
        })
    }
}

/// Reads a capture's tag back from the image the seal names, for an export or an import that
/// names it.
fn capture_reference(owner: &Owner, labels: &crate::wire::Labels) -> Option<String> {
    let (name, key) = owner.capture_of(labels)?;
    Some(format!(
        "{}:{}",
        owner.container(&name),
        Owner::capture_tag(&key)
    ))
}

#[cfg(test)]
mod tests {
    use super::capture_id;

    #[test]
    fn a_capture_is_named_by_its_image_id() {
        assert!(capture_id(&format!("sha256:{}", "a".repeat(64))));
        assert!(!capture_id("busybox:latest"));
        assert!(!capture_id(&format!("sha256:{}", "A".repeat(64))));
    }
}
