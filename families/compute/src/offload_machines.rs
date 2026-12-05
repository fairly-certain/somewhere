//! The names of the ephemeral sandboxes `offload.run.v1` makes for one reservation, and
//! the one test of whether a machine is such a sandbox.
//!
//! One shard's sandbox is `<instance>/offload-<placement>`; each of several adds
//! `-<shard>`. The placement is the reserve Operation's ID as a machine name spells it:
//! lower case, without `op_`. Nothing else in Somewhere names a machine this way, so the
//! name alone says a machine is the offload's to delete: `offload.cleanup.v1` admits no
//! other ([`crate::offload_cleanup_admission`]), and a child's report of one is not believed.

use serde_json::{Map, Value};

fn normalize_machine_suffix(raw: Option<&str>) -> String {
    let lower = raw.unwrap_or_default().to_ascii_lowercase();
    let stripped = lower.strip_prefix("op_").unwrap_or(&lower);
    let mut slug = String::with_capacity(stripped.len().min(48));
    let mut prev_hyphen = false;
    for ch in stripped.chars() {
        if slug.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
            prev_hyphen = false;
        } else if !prev_hyphen && !slug.is_empty() {
            slug.push('-');
            prev_hyphen = true;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "run".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// The name every ephemeral sandbox of one reservation starts with:
/// `<instance>/offload-<reserve op, as a machine name spells it>`.
pub(crate) fn ephemeral_machine_stem(instance: &str, reserve_op: Option<&str>) -> String {
    format!(
        "{instance}/offload-{}",
        normalize_machine_suffix(reserve_op)
    )
}

/// Whether `machine` is an ephemeral sandbox `offload.run.v1` names for `placement` on
/// `instance`: the single-shard name, or a shard's with its index in canonical decimal.
pub(crate) fn is_offload_ephemeral(machine: &str, instance: &str, placement: &str) -> bool {
    let stem = ephemeral_machine_stem(instance, Some(placement));
    let Some(rest) = machine.strip_prefix(&stem) else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let Some(index) = rest.strip_prefix('-') else {
        return false;
    };
    let canonical = index == "0" || !index.starts_with('0');
    canonical
        && !index.is_empty()
        && index.bytes().all(|b| b.is_ascii_digit())
        && index.parse::<u32>().is_ok()
}

/// Adds the sandboxes the settled children report as `ephemeral_machine` to `machines`. A
/// report is taken only when it names a sandbox of this reservation: a child's output never
/// makes the offload delete a machine it did not make.
pub(crate) fn add_reported_ephemerals<'a>(
    machines: &mut Vec<String>,
    outputs: impl Iterator<Item = &'a Map<String, Value>>,
    instance: &str,
    reserve_op: &str,
) {
    for output in outputs {
        if let Some(m) = output.get("ephemeral_machine").and_then(Value::as_str)
            && is_offload_ephemeral(m, instance, reserve_op)
            && !machines.iter().any(|x| x == m)
        {
            machines.push(m.to_owned());
        }
    }
}
