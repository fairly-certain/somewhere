//! Registration of the guest reads and runs (rust-r2.md, commit 16): facts, the two
//! diagnoses, the build plan and records, and the build and test runs, over every instance
//! that reaches a running guest. Each read keeps its whole document as evidence and folds
//! into a keyed-latest View whose source is the machine read, so a newer read of a machine
//! replaces its rows; the `facts` and `diagnosis` packets serve them by subject.

use std::sync::Arc;

use jiff::SignedDuration;
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::InstanceId;
use sw_kernel_types::{CapabilityDecl, FoldSpec, PacketDecl, ViewDecl};
use sw_verb::{Complete, Draft, Verb};

use crate::build::{self, Build, Plan, Read, Reads, Records, Runs, Test};
use crate::diagnosis::{self, Network};
use crate::facts::{self, Observe};
use crate::handlers::Instances;
use crate::packet::{ReadPacket, Subject};
use crate::{RegisterError, name};

/// How long one read may run: the inventory read that resolves the machine and up to two
/// guest questions.
const READ_TIMEOUT: SignedDuration = SignedDuration::from_mins(4);

/// A read that keeps its document as evidence and publishes to `view`.
fn read<V: Verb>(verb: V, provider: &str, view: &str) -> Result<CapabilityDecl, RegisterError>
where
    Draft<V>: Complete,
{
    Ok(sw_verb::complete(
        sw_verb::declare(verb, provider).options(|o| {
            o.publishes = vec![view.into(), "operation".into()];
            o.timeout = READ_TIMEOUT;
            o.evidence = true;
            // A read changes nothing, so a cancel may stop it midway.
            o.interruptible = true;
        }),
    )?)
}

/// A run in a machine: an idempotent write under an exclusive Lease on the machine, so
/// one build or test runs at a time and the machine is not stopped under it.
fn run<V: Verb>(
    verb: V,
    instances: &Arc<Instances>,
    provider: &str,
    timeout: SignedDuration,
) -> Result<CapabilityDecl, RegisterError>
where
    Draft<V>: Complete,
{
    Ok(sw_verb::complete(
        sw_verb::declare(verb, provider).options(|o| {
            o.leases = vec![crate::handlers::machine_lease(instances, timeout)];
            o.resource = Some(crate::handlers::machine_resource(instances));
            o.timeout = timeout + SignedDuration::from_mins(5);
            o.evidence = true;
            o.interruptible = true;
        }),
    )?)
}

/// A keyed-latest fold of a read's rows, one source per machine read.
fn reads_view(view: &str, capability: &str) -> Result<ViewDecl, RegisterError> {
    Ok(ViewDecl::new(
        FoldSpec {
            view: view.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        name(capability)?,
        "/rows",
    ))
}

fn packet(name: &str, reads: &[&str], subject: Subject) -> Result<PacketDecl, RegisterError> {
    let packet =
        ReadPacket::new(name, reads, subject).map_err(|e| RegisterError::Packet(e.to_string()))?;
    Ok(PacketDecl(Arc::new(packet)))
}

/// Registers the reads and runs on the host's instance, which names the bulkhead; each
/// handler picks the instance its arguments name.
pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
    host: &InstanceId,
) -> Result<(), RegisterError> {
    let provider = host.as_str();
    composer.capability(read(
        Observe {
            instances: instances.clone(),
        },
        provider,
        facts::READS,
    )?);
    composer.fold(reads_view(facts::READS, facts::FACTS)?);
    composer.packet(packet(
        facts::VIEW,
        &[facts::READS],
        Subject {
            form: "<provider>/<machine>, such as firecracker/int-7961",
            read: facts::read_action,
        },
    )?);
    let daemon = composer.daemon();
    composer.capability(read(
        Network { daemon },
        provider,
        diagnosis::NETWORK_READS,
    )?);
    composer.fold(reads_view(diagnosis::NETWORK_READS, diagnosis::NETWORK)?);
    composer.packet(packet(
        diagnosis::VIEW,
        &[diagnosis::NETWORK_READS],
        Subject {
            form: "network or network:<provider>/<machine>",
            read: diagnosis::read_action,
        },
    )?);
    let reads = |which| Reads {
        instances: instances.clone(),
        read: which,
    };
    composer.capability(read(Plan(reads(Read::Plan)), provider, build::PLAN_VIEW)?);
    composer.fold(reads_view(build::PLAN_VIEW, build::PLAN)?);
    composer.capability(read(
        Records(reads(Read::Records)),
        provider,
        build::RECORD_VIEW,
    )?);
    composer.fold(reads_view(build::RECORD_VIEW, build::RECORDS)?);
    let runs = |test| Runs {
        instances: instances.clone(),
        test,
    };
    composer.capability(run(
        Build(runs(false)),
        instances,
        provider,
        build::RUN_TIMEOUT,
    )?);
    composer.capability(run(
        Test(runs(true)),
        instances,
        provider,
        build::TEST_TIMEOUT,
    )?);
    Ok(())
}
