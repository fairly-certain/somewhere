//! Admission and ask naming for `offload.cleanup.v1`.
//!
//! The kernel's `ChildOnly` check proves only that the parent is some live `offload.run.v1`,
//! and a client may name any such Operation as its parent. So the arguments carry the whole
//! bound: a cleanup deletes only machines named as `offload.run.v1` names the ephemeral
//! sandboxes of the one placement it releases, `<instance>/offload-<placement>` for one shard
//! and `<instance>/offload-<placement>-<shard>` for several. No other machine has such a name,
//! so a cleanup can never delete a machine a person made, whoever sends it.
//!
//! The same arguments name the Decision's resource, so an ask reads the instance, the
//! placement and each machine that will be deleted.

use std::collections::BTreeSet;

use serde_json::Value;
use sw_compute::InstanceId;
use sw_kernel_types::{MachineNames, OperationId, SourceRefused};

use crate::offload::OffloadCleanupArguments;
use crate::offload_machines::{ephemeral_machine_stem, is_offload_ephemeral};
use crate::reason;

/// The machines an ask names in full; a cleanup of more names these and counts the rest,
/// which admission already held to the same placement's names.
const NAMED_IN_ASK: usize = 8;

/// The longest owner a cleanup carries: a daemon ID is far shorter.
const MAX_OWNER_BYTES: usize = 128;

/// The longest piece of a refused argument a refusal quotes.
const QUOTED_BYTES: usize = 96;

/// `value` as a refusal quotes it: whole when short, its head otherwise.
fn quoted(value: &str) -> String {
    if value.len() <= QUOTED_BYTES {
        return format!("{value:?}");
    }
    let mut end = QUOTED_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{:?}...", &value[..end])
}

/// The arguments of a cleanup that may be admitted, or why they may not.
fn checked(arguments: &Value) -> Result<OffloadCleanupArguments, String> {
    let args = serde_json::from_value::<OffloadCleanupArguments>(arguments.clone())
        .map_err(|e| format!("offload cleanup arguments are malformed: {e}"))?;
    if InstanceId::new(args.instance.as_str()).is_err() {
        return Err(format!(
            "offload cleanup instance {} is not a provider instance ID",
            quoted(&args.instance)
        ));
    }
    if let Some(owner) = &args.owner {
        let ok = !owner.is_empty()
            && owner.len() <= MAX_OWNER_BYTES
            && owner.bytes().all(|b| b.is_ascii_graphic());
        if !ok {
            return Err(format!(
                "offload cleanup owner {} is not a daemon ID",
                quoted(owner)
            ));
        }
    }
    if args.placement.parse::<OperationId>().is_err() {
        return Err(format!(
            "offload cleanup placement {} is not the ID of a placement.apply.v1 Operation",
            quoted(&args.placement)
        ));
    }
    if args.machines.is_empty() {
        return Err(format!(
            "offload cleanup names no machine to delete: release placement {} on {} with \
             placement.release.v1",
            args.placement, args.instance
        ));
    }
    let mut seen = BTreeSet::new();
    for machine in &args.machines {
        if !is_offload_ephemeral(machine, &args.instance, &args.placement) {
            let stem = ephemeral_machine_stem(&args.instance, Some(&args.placement));
            return Err(format!(
                "offload cleanup refuses machine {}: it deletes only the ephemeral sandboxes \
                 offload.run.v1 made for placement {} on {}, named {stem} or {stem}-<shard>",
                quoted(machine),
                args.placement,
                args.instance
            ));
        }
        if !seen.insert(machine.as_str()) {
            return Err(format!(
                "offload cleanup names machine {} twice",
                quoted(machine)
            ));
        }
    }
    Ok(args)
}

/// Whether `arguments` are a cleanup admission accepts: what `offload.run.v1` asks of its own
/// cancellation cleanup before it dispatches one.
pub(crate) fn admissible(arguments: &Value) -> bool {
    checked(arguments).is_ok()
}

/// Admission check for `offload.cleanup.v1`: refuses any instance, placement or machine that
/// is not well formed, and any machine that is not an ephemeral sandbox of the placement.
pub(crate) fn validate_cleanup_arguments(arguments: &Value) -> Result<(), SourceRefused> {
    checked(arguments)
        .map(|_| ())
        .map_err(|message| SourceRefused::new(reason::SW_REQUEST_PLACEMENT, message))
}

/// The machines of a cleanup as a person reads them: each name, or the first
/// [`NAMED_IN_ASK`] and a count of the rest.
pub(crate) fn machines_listed(machines: &[String]) -> String {
    let named = machines
        .iter()
        .take(NAMED_IN_ASK)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(",");
    match machines.len().saturating_sub(NAMED_IN_ASK) {
        0 => named,
        more => format!("{named},+{more} more of this placement"),
    }
}

/// What a cleanup tears down, as its Decision's resource and its ask name it:
/// `offload:<instance>/<placement>(delete=<machine>,...)`.
pub(crate) fn cleanup_target(args: &OffloadCleanupArguments) -> String {
    format!(
        "offload:{}/{}(delete={})",
        args.instance,
        args.placement,
        machines_listed(&args.machines)
    )
}

/// Derives the resource `offload.cleanup.v1`'s Decision is asked about, so the ask's subject
/// and summary name the placement and every machine. None for arguments admission refuses.
pub(crate) fn cleanup_resource(arguments: &Value, _machines: &dyn MachineNames) -> Option<String> {
    checked(arguments).ok().map(|args| cleanup_target(&args))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sw_kernel_types::AsWritten;

    use super::*;
    use crate::offload::OffloadRunArguments;
    use crate::offload_plan::target_machines;

    const PLACEMENT: &str = "op_01M6X65KM0E1M3GKF9ERYNRNT9";
    const OTHER_PLACEMENT: &str = "op_01JBQB3C4D5E6F7G8H9J0K1M2N";
    const SINGLE: &str = "exe-eu/offload-01m6x65km0e1m3gkf9erynrnt9";

    fn cleanup(machines: &[&str]) -> Value {
        json!({"instance": "exe-eu", "placement": PLACEMENT, "machines": machines})
    }

    fn refusal(arguments: &Value) -> String {
        let refused = validate_cleanup_arguments(arguments).expect_err("refused");
        assert_eq!(refused.reason, reason::SW_REQUEST_PLACEMENT);
        refused.message
    }

    #[test]
    fn a_cleanup_of_the_names_offload_run_mints_is_admitted() {
        let one = OffloadRunArguments::default();
        let single = target_machines(&one, "exe-eu", Some(PLACEMENT));
        assert_eq!(single, vec![SINGLE.to_owned()]);
        validate_cleanup_arguments(&json!({
            "instance": "exe-eu", "placement": PLACEMENT, "machines": single,
        }))
        .expect("the single-shard name is admitted");

        let three = OffloadRunArguments {
            shards: Some(3),
            ..OffloadRunArguments::default()
        };
        let shards = target_machines(&three, "exe-eu", Some(PLACEMENT));
        assert_eq!(shards.len(), 3);
        validate_cleanup_arguments(&json!({
            "instance": "exe-eu",
            "owner": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9",
            "placement": PLACEMENT,
            "machines": shards,
        }))
        .expect("every shard's name is admitted");
        // A cancelled run cleans up only the shards it made: any subset is admitted.
        validate_cleanup_arguments(&cleanup(&[&format!("{SINGLE}-2")]))
            .expect("one shard's name is admitted");
    }

    #[test]
    fn a_machine_that_is_not_the_placements_ephemeral_sandbox_is_refused() {
        let other_placement = "exe-eu/offload-01jbqb3c4d5e6f7g8h9j0k1m2n";
        for machine in [
            "firecracker/int-1234",
            "boat/ml-lab-base",
            "exe-eu/offload-direct",
            "exe-eu/dev-sandbox",
            // The right name on another instance, and another placement's sandbox here.
            "boat/offload-01m6x65km0e1m3gkf9erynrnt9",
            other_placement,
            // A bare name, the stem alone, a longer name and a name under the right one.
            "offload-01m6x65km0e1m3gkf9erynrnt9",
            "exe-eu/offload-",
            "exe-eu/offload-01m6x65km0e1m3gkf9erynrnt9x",
            "exe-eu/offload-01m6x65km0e1m3gkf9erynrnt9/../../boat/ml-lab-base",
            // Shard indexes that are not canonical decimal.
            "exe-eu/offload-01m6x65km0e1m3gkf9erynrnt9-",
            "exe-eu/offload-01m6x65km0e1m3gkf9erynrnt9-01",
            "exe-eu/offload-01m6x65km0e1m3gkf9erynrnt9-+1",
            "exe-eu/offload-01m6x65km0e1m3gkf9erynrnt9-1-2",
            "exe-eu/offload-01m6x65km0e1m3gkf9erynrnt9-4294967296",
            // Another spelling of the same name.
            "exe-eu/offload-01M6X65KM0E1M3GKF9ERYNRNT9",
            " exe-eu/offload-01m6x65km0e1m3gkf9erynrnt9",
            "",
        ] {
            let message = refusal(&cleanup(&[machine]));
            assert!(
                message.contains("refuses machine") && message.contains(PLACEMENT),
                "{machine:?}: {message}"
            );
        }
        // One foreign machine among valid ones refuses the whole cleanup.
        let message = refusal(&cleanup(&[SINGLE, "firecracker/int-1234"]));
        assert!(message.contains("\"firecracker/int-1234\""), "{message}");
        assert_eq!(
            refusal(&json!({
                "instance": "exe-eu",
                "placement": OTHER_PLACEMENT,
                "machines": [SINGLE],
            })),
            format!(
                "offload cleanup refuses machine {SINGLE:?}: it deletes only the ephemeral \
                 sandboxes offload.run.v1 made for placement {OTHER_PLACEMENT} on exe-eu, named \
                 {other_placement} or {other_placement}-<shard>"
            )
        );
    }

    #[test]
    fn an_instance_placement_or_owner_that_is_not_well_formed_is_refused() {
        for (arguments, expect) in [
            (
                json!({"instance": "", "placement": PLACEMENT, "machines": ["/offload-x"]}),
                "is not a provider instance ID",
            ),
            (
                json!({"instance": "Exe-EU", "placement": PLACEMENT, "machines": [SINGLE]}),
                "is not a provider instance ID",
            ),
            (
                json!({"instance": "exe-eu/offload", "placement": PLACEMENT, "machines": [SINGLE]}),
                "is not a provider instance ID",
            ),
            (
                json!({"instance": "exe-eu", "placement": "", "machines": ["exe-eu/offload-run"]}),
                "is not the ID of a placement.apply.v1 Operation",
            ),
            (
                json!({"instance": "exe-eu", "placement": "run", "machines": ["exe-eu/offload-run"]}),
                "is not the ID of a placement.apply.v1 Operation",
            ),
            (
                json!({
                    "instance": "exe-eu",
                    "placement": "op_01m6x65km0e1m3gkf9erynrnt9",
                    "machines": [SINGLE],
                }),
                "is not the ID of a placement.apply.v1 Operation",
            ),
            (
                json!({
                    "instance": "exe-eu", "owner": "", "placement": PLACEMENT, "machines": [SINGLE],
                }),
                "is not a daemon ID",
            ),
            (
                json!({
                    "instance": "exe-eu",
                    "owner": "dmn one",
                    "placement": PLACEMENT,
                    "machines": [SINGLE],
                }),
                "is not a daemon ID",
            ),
            (cleanup(&[]), "names no machine to delete"),
            (
                json!({"instance": "exe-eu", "placement": PLACEMENT}),
                "arguments are malformed",
            ),
            (
                json!({
                    "instance": "exe-eu",
                    "placement": PLACEMENT,
                    "machines": [SINGLE],
                    "force": true,
                }),
                "arguments are malformed",
            ),
            (
                json!({"instance": "exe-eu", "placement": PLACEMENT, "machines": SINGLE}),
                "arguments are malformed",
            ),
            (cleanup(&[SINGLE, SINGLE]), "twice"),
        ] {
            let message = refusal(&arguments);
            assert!(message.contains(expect), "{arguments}: {message}");
            assert!(!admissible(&arguments), "{arguments}");
            assert_eq!(
                cleanup_resource(&arguments, &AsWritten),
                None,
                "{arguments}"
            );
        }
    }

    #[test]
    fn a_refusal_quotes_a_long_argument_by_its_head() {
        let long = format!("firecracker/{}", "é".repeat(4096));
        let message = refusal(&cleanup(&[&long]));
        assert!(message.len() < 512, "{} bytes", message.len());
        assert!(message.contains("firecracker/"), "{message}");
    }

    #[test]
    fn the_ask_names_the_instance_the_placement_and_every_machine() {
        assert_eq!(
            cleanup_resource(&cleanup(&[SINGLE]), &AsWritten).as_deref(),
            Some(
                "offload:exe-eu/op_01M6X65KM0E1M3GKF9ERYNRNT9\
                 (delete=exe-eu/offload-01m6x65km0e1m3gkf9erynrnt9)"
            )
        );
        let shards: Vec<String> = (0..3).map(|i| format!("{SINGLE}-{i}")).collect();
        let named = cleanup_resource(
            &json!({"instance": "exe-eu", "placement": PLACEMENT, "machines": shards}),
            &AsWritten,
        )
        .expect("a resource");
        for machine in &shards {
            assert!(named.contains(machine.as_str()), "{named}");
        }
        assert!(
            named.starts_with("offload:exe-eu/op_01M6X65KM0E1M3GKF9ERYNRNT9(delete="),
            "{named}"
        );

        // Past the named few the ask counts the rest, each held to the placement's names.
        let many: Vec<String> = (0..20).map(|i| format!("{SINGLE}-{i}")).collect();
        let listed = machines_listed(&many);
        assert!(listed.contains(&format!("{SINGLE}-7")), "{listed}");
        assert!(!listed.contains(&format!("{SINGLE}-8")), "{listed}");
        assert!(listed.ends_with(",+12 more of this placement"), "{listed}");
    }
}
