//! Which of the runtime's machines an instance manages, and why. The runtime holds ticket
//! machines beside builders, verification clones, restores and retired definitions, so an
//! instance lists a machine only for a reason it can name ([`Provenance`]):
//!
//! - **A published clone.** The runtime's generation-clone record names the publication of
//!   the application base the machine was cloned from and the candidate behind it, and the
//!   clone is `ready`. No configuration names it: the first ticket machine from a published
//!   base was invisible to the daemon until its ID was added by hand (F128).
//! - **A configured import.** The host configuration's `firecracker.imported_machine_ids`
//!   names it: a machine made before the runtime recorded where machines come from.
//!
//! The join is the Go inventory's: the clones' records first, then the observations for
//! state and address. Records that contradict each other refuse the whole read with an
//! [`Inconsistent`] error that names the records, so a machine is never listed or acted on
//! from a half-read runtime.

use std::collections::{BTreeMap, BTreeSet};

use sw_compute::{CloneSource, Provenance};

use crate::runtime_id;
use crate::wire::{
    CloneStage, GENERATION_CLONE, GenerationClone, GenerationCloneExt as _, MachineCapture,
    Observation,
};

/// One machine the instance manages: the runtime's observation of it, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub observation: Observation,
    pub provenance: Provenance,
}

/// Records of the runtime that contradict each other.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Inconsistent {
    /// A clone names a publication but not the machine a published clone is.
    #[error("generation clone {clone} names publication {publication:?} but {problem}")]
    PublishedClone {
        clone: String,
        publication: String,
        problem: &'static str,
    },
    /// Two published clones name one machine.
    #[error("generation clones {first} and {second} both name machine {machine}")]
    DuplicateMachine {
        machine: String,
        first: String,
        second: String,
    },
    /// The observation of a published clone's machine is not the machine its record names.
    #[error(
        "the observation of machine {machine} differs from the machine generation clone {clone} names"
    )]
    Observation { machine: String, clone: String },
    /// Two managed machines carry one name, which is the resource's identity.
    #[error("machines {first} and {second} are both named {name}")]
    DuplicateName {
        name: String,
        first: String,
        second: String,
    },
}

/// What is wrong with a clone that names a publication, if anything.
fn published_problem(clone: &GenerationClone, publication: &str) -> Option<&'static str> {
    let spec = &clone.machine.spec;
    if !runtime_id(publication) {
        Some("the publication is not a runtime ID")
    } else if !clone.candidate_id.as_deref().is_some_and(runtime_id) {
        Some("names no valid candidate")
    } else if !runtime_id(&clone.machine.id) {
        Some("its machine ID is not a runtime ID")
    } else if spec.purpose != GENERATION_CLONE {
        Some("its machine's purpose is not generation-clone")
    } else if spec.generation_id.as_deref().is_some_and(|g| !g.is_empty()) {
        Some("its machine verifies a generation")
    } else {
        None
    }
}

/// The source a published clone names, in the contract's shape.
fn clone_source(clone: &GenerationClone, publication: &str) -> CloneSource {
    CloneSource {
        publication_id: publication.to_owned(),
        candidate_id: clone.candidate_id.clone().unwrap_or_default(),
        generation_id: clone.source.id.clone(),
        seal_id: clone.source.seal_id.clone().unwrap_or_default(),
        bootstrap_image_sha256: clone.source.machine.spec.image_sha256.clone(),
    }
}

/// The machines an instance whose configuration names `configured` manages, from the
/// runtime's `observations` and its generation `clones`, in the observations' order. A
/// retired machine is never listed, nor a published clone still being made. A configured
/// ID that names a published clone lists it once, as the published clone it is.
pub fn members(
    configured: &BTreeSet<String>,
    observations: Vec<Observation>,
    clones: &[GenerationClone],
) -> Result<Vec<Member>, Inconsistent> {
    with_copies(configured, observations, clones, &[])
}

/// The machines an instance manages, as [`members`] lists them, and each ready machine
/// cloned from one of `captures`, the instance's own, whose source machine the instance
/// manages: a fork's copy, or a machine restored from a capture into a new one. A copy
/// inherits its source's provenance, with the capture's generation as the generation it
/// copied, so a copy of a published clone names the same publication.
pub(crate) fn with_copies(
    configured: &BTreeSet<String>,
    observations: Vec<Observation>,
    clones: &[GenerationClone],
    captures: &[MachineCapture],
) -> Result<Vec<Member>, Inconsistent> {
    let mut listed = published_and_configured(configured, &observations, clones)?;
    let generations: BTreeMap<&str, &MachineCapture> = captures
        .iter()
        .filter_map(|c| Some((c.generation_id.as_deref()?, c)))
        .collect();
    // Keep provenance for managed machines even after the source machine itself is retired or
    // deleted, so a new machine restored from its capture still inherits its provenance.
    let mut provenance_by_id: BTreeMap<String, Provenance> = configured
        .iter()
        .map(|id| (id.clone(), Provenance::ConfiguredImport))
        .collect();
    for clone in clones {
        if clone.clone_stage() == CloneStage::Ready
            && let Some(publication) = clone.publication()
        {
            provenance_by_id.insert(
                clone.machine.id.clone(),
                Provenance::PublishedClone(clone_source(clone, publication)),
            );
        }
    }
    for m in &listed {
        provenance_by_id.insert(m.observation.machine.id.clone(), m.provenance.clone());
    }
    let mut listed_ids: BTreeSet<String> = listed
        .iter()
        .map(|m| m.observation.machine.id.clone())
        .collect();
    // A copy of a copy needs its source recorded first; each pass lists one level more.
    loop {
        let mut added = false;
        for clone in clones {
            if clone.publication().is_some()
                || clone.clone_stage() != CloneStage::Ready
                || provenance_by_id.contains_key(&clone.machine.id)
            {
                continue;
            }
            let Some(capture) = generations.get(clone.source.id.as_str()) else {
                continue;
            };
            let Some(source) = provenance_by_id.get(&capture.machine_id) else {
                continue;
            };
            let provenance = match source {
                Provenance::PublishedClone(from) => Provenance::PublishedClone(CloneSource {
                    generation_id: clone.source.id.clone(),
                    seal_id: String::new(),
                    ..from.clone()
                }),
                other => other.clone(),
            };
            provenance_by_id.insert(clone.machine.id.clone(), provenance.clone());
            added = true;
            if listed_ids.contains(&clone.machine.id) {
                continue;
            }
            let Some(observation) = observations
                .iter()
                .find(|o| o.machine.id == clone.machine.id && o.retirement.is_none())
            else {
                continue;
            };
            if observation.machine != clone.machine {
                return Err(Inconsistent::Observation {
                    machine: clone.machine.id.clone(),
                    clone: clone.id.clone(),
                });
            }
            let name = &observation.machine.spec.name;
            if let Some(first) = listed
                .iter()
                .find(|m| &m.observation.machine.spec.name == name)
            {
                return Err(Inconsistent::DuplicateName {
                    name: name.clone(),
                    first: first.observation.machine.id.clone(),
                    second: clone.machine.id.clone(),
                });
            }
            listed_ids.insert(clone.machine.id.clone());
            listed.push(Member {
                observation: observation.clone(),
                provenance,
            });
        }
        if !added {
            break;
        }
    }
    let order: BTreeMap<&str, usize> = observations
        .iter()
        .enumerate()
        .map(|(i, o)| (o.machine.id.as_str(), i))
        .collect();
    listed.sort_by_key(|m| order.get(m.observation.machine.id.as_str()).copied());
    Ok(listed)
}

/// A placeholder resource for a Firecracker machine absent from the runtime.
pub(crate) fn absent_resource(name: &str) -> sw_compute::Resource {
    sw_compute::Resource {
        id: sw_compute::ResourceId(format!("res_firecracker_{name}")),
        name: name.to_owned(),
        external_id: None,
        generation: sw_compute::ResourceGeneration(0),
        state: sw_compute::MachineState::Broken {
            native: "absent".into(),
        },
        platform: sw_compute::Platform {
            os: "linux".into(),
            arch: String::new(),
        },
        memory_mib: None,
        actions: Default::default(),
        idle_since: None,
        provenance: None,
        channel: None,
        address: None,
        metadata: Default::default(),
    }
}

/// Resolves a single active observation against `configured` and `clones` without fetching
/// every observation or capture. Returns `Ok(None)` when the machine is not directly listed as a
/// published clone or configured import (for example a capture-restored copy), letting callers
/// fall back to the full `with_copies` join.
pub(crate) fn single_member(
    configured: &BTreeSet<String>,
    observation: Observation,
    clones: &[GenerationClone],
) -> Result<Option<Member>, Inconsistent> {
    Ok(
        published_and_configured(configured, &[observation], clones)?
            .into_iter()
            .next(),
    )
}

fn published_and_configured(
    configured: &BTreeSet<String>,
    observations: &[Observation],
    clones: &[GenerationClone],
) -> Result<Vec<Member>, Inconsistent> {
    let mut published: BTreeMap<&str, (&GenerationClone, &str)> = BTreeMap::new();
    for clone in clones {
        let Some(publication) = clone.publication() else {
            continue;
        };
        if let Some(problem) = published_problem(clone, publication) {
            return Err(Inconsistent::PublishedClone {
                clone: clone.id.clone(),
                publication: publication.to_owned(),
                problem,
            });
        }
        if let Some((first, _)) = published.insert(&clone.machine.id, (clone, publication)) {
            return Err(Inconsistent::DuplicateMachine {
                machine: clone.machine.id.clone(),
                first: first.id.clone(),
                second: clone.id.clone(),
            });
        }
    }
    let mut listed: Vec<Member> = Vec::new();
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    for observation in observations {
        let observation = observation.clone();
        if observation.retirement.is_some() {
            continue;
        }
        let id = observation.machine.id.as_str();
        let provenance = match published.get(id) {
            Some((clone, publication)) => {
                if observation.machine != clone.machine {
                    return Err(Inconsistent::Observation {
                        machine: id.to_owned(),
                        clone: clone.id.clone(),
                    });
                }
                if clone.clone_stage() != CloneStage::Ready {
                    continue;
                }
                Provenance::PublishedClone(clone_source(clone, publication))
            }
            None if configured.contains(id) => Provenance::ConfiguredImport,
            None => continue,
        };
        let name = observation.machine.spec.name.clone();
        if let Some(first) = names.insert(name.clone(), id.to_owned()) {
            return Err(Inconsistent::DuplicateName {
                name,
                first,
                second: id.to_owned(),
            });
        }
        listed.push(Member {
            observation,
            provenance,
        });
    }
    Ok(listed)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::wire::Observations;

    const PUBLISHED: &str = "face000000000000000000000000006e";
    const CLONE: &str = "face000000000000000000000000000c";
    const IMPORTED: &str = "face0000000000000000000000000078";

    /// The body of an exchange recorded live from the runtime on 10 November 2026.
    fn recorded(text: &str) -> Value {
        let exchange: Value = serde_json::from_str(text).expect("a recorded exchange");
        exchange["response"]["body"].clone()
    }

    fn observed() -> Value {
        recorded(include_str!(
            "../testdata/runtime/observations-published.json"
        ))
    }

    fn clones() -> Value {
        recorded(include_str!("../testdata/runtime/generation-clones.json"))
    }

    fn read(
        configured: &[&str],
        observed: Value,
        clones: Value,
    ) -> Result<Vec<Member>, Inconsistent> {
        let observed: Observations = serde_json::from_value(observed).expect("observations");
        let clones: Vec<GenerationClone> = serde_json::from_value(clones).expect("clones");
        let configured = configured.iter().map(|id| (*id).to_owned()).collect();
        members(&configured, observed.machines, &clones)
    }

    fn names(members: &[Member]) -> Vec<&str> {
        members
            .iter()
            .map(|m| m.observation.machine.spec.name.as_str())
            .collect()
    }

    /// The published clone's record in the recorded read.
    fn published(clones: &mut Value) -> &mut Value {
        clones
            .as_array_mut()
            .and_then(|c| c.iter_mut().find(|c| c["machine"]["id"] == PUBLISHED))
            .expect("the published clone")
    }

    /// The observation of the machine `id` in the recorded read.
    fn observation<'a>(observed: &'a mut Value, id: &str) -> &'a mut Value {
        observed["machines"]
            .as_array_mut()
            .and_then(|m| m.iter_mut().find(|o| o["machine"]["id"] == id))
            .expect("the observation")
    }

    #[test]
    fn a_published_clone_is_managed_without_any_configuration() {
        let members = read(&[], observed(), clones()).expect("consistent");
        assert_eq!(
            names(&members),
            ["int-0006"],
            "never a builder, a verification clone naming only a candidate, an imported seed's clone or a retired machine"
        );
        let source = CloneSource {
            publication_id: "face000000000000000000000000004b".into(),
            candidate_id: "face0000000000000000000000000075".into(),
            generation_id: "face0000000000000000000000000066".into(),
            seal_id: "face0000000000000000000000000030".into(),
            bootstrap_image_sha256:
                "d454485f907b4e60a84f173ca4fae772eb6d53ad6ef2d92d71a080ca252ebc59".into(),
        };
        assert_eq!(members[0].provenance, Provenance::PublishedClone(source));
        let int_9443 = &members[0].observation;
        assert_eq!(
            (int_9443.state.as_str(), int_9443.address.as_deref()),
            ("running", Some("172.31.240.39")),
            "state and address come from the observation"
        );
    }

    #[test]
    fn a_configured_import_is_managed_beside_the_published_clones() {
        let members = read(
            &[IMPORTED, "face0000000000000000000000000028"],
            observed(),
            clones(),
        )
        .expect("consistent");
        assert_eq!(names(&members), ["int-0001", "int-0002", "int-0006"]);
        assert_eq!(members[0].provenance, Provenance::ConfiguredImport);
        assert_eq!(members[1].provenance, Provenance::ConfiguredImport);
        assert!(matches!(
            members[2].provenance,
            Provenance::PublishedClone(_)
        ));
    }

    #[test]
    fn a_configured_id_naming_a_published_clone_lists_it_once_as_published() {
        let members = read(&[PUBLISHED], observed(), clones()).expect("consistent");
        assert_eq!(names(&members), ["int-0006"]);
        assert!(matches!(
            members[0].provenance,
            Provenance::PublishedClone(_)
        ));
    }

    #[test]
    fn a_published_clone_still_being_made_is_not_listed() {
        let mut clones = clones();
        published(&mut clones)["stage"] = json!("identity-reboot");
        assert_eq!(read(&[], observed(), clones), Ok(Vec::new()));
    }

    #[test]
    fn a_retired_published_clone_is_not_listed() {
        let mut observed = observed();
        let retired_machine = observation(&mut observed, PUBLISHED)["machine"].clone();
        observation(&mut observed, PUBLISHED)["retirement"] = json!({
            "machine": retired_machine,
            "request_id": "face000000000000000000000000006c"
        });
        assert_eq!(read(&[], observed, clones()), Ok(Vec::new()));
    }

    #[test]
    fn a_published_clone_that_is_not_one_is_refused_by_name() {
        type Spoil = fn(&mut Value);
        let cases: [(&str, Spoil); 4] = [
            ("names no valid candidate", |c| {
                c["candidate_id"] = json!("");
            }),
            ("the publication is not a runtime ID", |c| {
                c["publication_id"] = json!("int-0006");
            }),
            ("its machine's purpose is not generation-clone", |c| {
                c["machine"]["spec"]["purpose"] = json!("base-verification");
            }),
            ("its machine verifies a generation", |c| {
                c["machine"]["spec"]["generation_id"] = json!("face0000000000000000000000000066");
            }),
        ];
        for (want, spoil) in cases {
            let mut clones = clones();
            spoil(published(&mut clones));
            let refused = read(&[], observed(), clones).expect_err(want);
            assert!(
                matches!(&refused, Inconsistent::PublishedClone { clone, problem, .. } if clone == CLONE && *problem == want),
                "{refused}"
            );
        }
    }

    #[test]
    fn two_published_clones_of_one_machine_are_refused() {
        let mut clones = clones();
        let mut twin = published(&mut clones).clone();
        twin["id"] = json!("11111111111111111111111111111111");
        clones.as_array_mut().expect("clones").push(twin);
        assert_eq!(
            read(&[], observed(), clones),
            Err(Inconsistent::DuplicateMachine {
                machine: PUBLISHED.into(),
                first: CLONE.into(),
                second: "11111111111111111111111111111111".into(),
            })
        );
    }

    #[test]
    fn an_observation_that_is_not_the_clones_machine_is_refused() {
        let mut clones = clones();
        published(&mut clones)["machine"]["spec"]["name"] = json!("int-9444");
        assert_eq!(
            read(&[], observed(), clones),
            Err(Inconsistent::Observation {
                machine: PUBLISHED.into(),
                clone: CLONE.into(),
            })
        );
    }

    #[test]
    fn two_managed_machines_of_one_name_are_refused() {
        let mut observed = observed();
        observation(&mut observed, IMPORTED)["machine"]["spec"]["name"] = json!("int-0006");
        assert_eq!(
            read(&[IMPORTED], observed, clones()),
            Err(Inconsistent::DuplicateName {
                name: "int-0006".into(),
                first: IMPORTED.into(),
                second: PUBLISHED.into(),
            })
        );
    }
}
