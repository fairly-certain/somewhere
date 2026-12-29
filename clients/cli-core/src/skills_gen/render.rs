//! Markdown rendering for generated Agent Skills (`SKILL.md` and `references/<cap>.md`).

use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Value};

use super::Row;
use super::digest::{readable, views_in, yaml_string};
use super::groups::{
    ALLOWED_TOOLS, DEVICE_DIAGNOSTICS_GUIDE, Group, HEADER, MOBILE_SKILL_BODY,
    MOBILE_SKILL_DESCRIPTION, REFERENCES, REVISION, SHARED,
};

const NEVER_DIRECTLY: &str = "Never directly";

impl Row {
    /// Returns true if the capability is run only by the daemon itself.
    pub fn daemon_run(&self) -> bool {
        self.selection.use_when.starts_with(NEVER_DIRECTLY)
    }

    pub(crate) fn daemon_view_read(&self) -> bool {
        self.daemon_run()
            && self.effect == "repeatable_read"
            && !views_in(&self.selection.use_when).is_empty()
    }

    pub(crate) fn fast_read(&self) -> bool {
        matches!(
            self.capability.as_str(),
            sw_names::WORKSPACE_CAPSULE_V1
                | sw_names::WORKSPACE_OUTLINE_V1
                | sw_names::WORKSPACE_READ_V1
                | sw_names::WORKSPACE_SEARCH_V1
                | sw_names::WORKSPACE_LIST_V1
        )
    }
}

pub(crate) fn sort_rows(group: &Group, rows: &mut [Row]) {
    let rank: HashMap<&str, usize> = group
        .order
        .iter()
        .enumerate()
        .map(|(i, id)| (id.as_str(), i))
        .collect();
    rows.sort_by(|a, b| {
        match (
            rank.get(a.capability.as_str()),
            rank.get(b.capability.as_str()),
        ) {
            (Some(ra), Some(rb)) => ra.cmp(rb),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.capability.cmp(&b.capability),
        }
    });
}

fn shared_arguments(callable: &[&Row]) -> BTreeMap<String, String> {
    let mut counts: HashMap<&str, HashMap<&str, usize>> = HashMap::new();
    for r in callable {
        for (name, meaning) in &r.arguments {
            *counts
                .entry(name.as_str())
                .or_default()
                .entry(meaning.as_str())
                .or_insert(0) += 1;
        }
    }
    let mut shared = BTreeMap::new();
    for (name, meanings) in counts {
        let mut best: Option<(&str, usize)> = None;
        for (meaning, n) in meanings {
            if n < SHARED {
                continue;
            }
            let replace = match best {
                None => true,
                Some((bm, bn)) => n > bn || (n == bn && meaning < bm),
            };
            if replace {
                best = Some((meaning, n));
            }
        }
        if let Some((meaning, _)) = best {
            shared.insert(name.to_owned(), meaning.to_owned());
        }
    }
    shared
}

pub(crate) fn render_mobile_skill(generation: i64, describe_digest: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "---\n{HEADER} registry Generation {generation}, describe {describe_digest}, format {REVISION}.\n"
    ));
    out.push_str(&format!(
        "name: sw-mobile\ndescription: {}\n",
        yaml_string(MOBILE_SKILL_DESCRIPTION)
    ));
    out.push_str("allowed-tools:\n  - Bash(sw mobile *)\n");
    out.push_str(&format!(
        "metadata:\n  generated-by: sw skills generate\n  registry-generation: {}\n  describe: {describe_digest}\n  format: {}\n---\n\n",
        yaml_string(&generation.to_string()),
        yaml_string(REVISION)
    ));
    out.push_str(MOBILE_SKILL_BODY);
    out
}

pub(crate) fn render_skill(
    group: &Group,
    rows: &[Row],
    generation: i64,
    describe_digest: &str,
    split: bool,
) -> BTreeMap<String, String> {
    let callable: Vec<&Row> = rows.iter().filter(|r| !r.daemon_run()).collect();
    let shared = shared_arguments(&callable);
    let ids: Vec<&str> = callable.iter().map(|r| r.capability.as_str()).collect();
    let has_fast_reads = callable.iter().any(|r| r.fast_read());
    let daemon_reads: Vec<&Row> = rows.iter().filter(|r| r.daemon_view_read()).collect();

    let mut files = BTreeMap::new();
    let mut out = String::new();
    let description = format!("{} Capabilities: {}.", group.purpose, ids.join(", "));
    out.push_str(&format!(
        "---\n{HEADER} registry Generation {generation}, describe {describe_digest}, format {REVISION}.\n"
    ));
    out.push_str(&format!(
        "name: {}\ndescription: {}\n",
        group.name,
        yaml_string(&description)
    ));
    out.push_str("allowed-tools:\n");
    for tool in ALLOWED_TOOLS {
        out.push_str(&format!("  - {tool}\n"));
    }
    out.push_str(&format!(
        "metadata:\n  generated-by: sw skills generate\n  registry-generation: {}\n  describe: {describe_digest}\n  format: {}\n---\n\n",
        yaml_string(&generation.to_string()),
        yaml_string(REVISION)
    ));
    out.push_str(&format!("# {}\n\n", group.title));
    if !group.bundle.is_empty() {
        out.push_str(&format!(
            "> Provenance: third-party extension bundle {} (active Context registry projection).\n\n",
            yaml_string(&group.bundle)
        ));
    }
    out.push_str(
        "Generated from swd's registry: change a capability's registration, then run `make skills`;\n\
an edit here fails the drift check.\n\n",
    );
    out.push_str(super::groups::how_to_act(&group.name));
    if group.name == "sw-daemon" {
        out.push_str(DEVICE_DIAGNOSTICS_GUIDE);
    }
    out.push_str(
        "When calling capabilities directly, read the View that names your target, such as `sw mcp read machines` for a machine or\n\
`sw mcp read contexts` for workspace contexts. Then call the capability with the target exactly as\n\
the View shows it, and use `kernel.operation.note.v1` when recording a diagnostic or analytical conclusion (skip it for routine create/teardown steps):\n\n\
```sh\nsw mcp read <view> --arg <name>=<value>\n\
sw mcp call <capability> '<arguments>' --key <key>\n\
sw mcp call kernel.operation.note.v1 '{\"operation\":\"<op_ID>\",\"revision\":0,\"text\":\"<conclusion>\"}' --key <key>\n```\n\n\
Name an Intent key so a retry after a lost answer reads the same Operation. A delegated agent run adds\n\
`--delegation <dec_ID>`, its grant's Decision, to every call and read. A long Operation returns as a task;\n\
an ask you cannot answer waits for its person in the decisions queue, `sw mcp read decisions`.\n\n\
A call's result names the Operation it ran: its text begins with the `op_` ID, and its `_meta` carries it\n\
as `dev.fairlycertain.somewhere/operation`. Read it with `sw mcp read operation --arg operation=<op_ID>`, and name it\n\
as the `operation` argument of an Operation Intent such as `kernel.operation.note.v1`, the note that records\n\
your conclusion. Name by ID every Operation and evidence reference the note rests on, its own Operation\n\
included.\n\n",
    );
    if has_fast_reads {
        out.push_str(
            "Stateless fast-path reads (`workspace.capsule.v1`, `workspace.outline.v1`, `workspace.search.v1`,\n\
`workspace.read.v1`, `workspace.list.v1`) are served outside any Operation when policy allows: they take no Lease,\n\
commit nothing to the log, and return `dev.fairlycertain.somewhere/fast: true` in `_meta` with no `op_` ID.\n\
They fall back to a recorded Operation only when policy requires a Decision.\n\n",
        );
    }
    out.push_str(
        "A read's answer is in its result and in the View its guidance names. Read evidence a result links with\n\
`sw mcp evidence <ref> --selector <pointer>`. A value in angle brackets is a placeholder: replace it\n\
before you run the command.\n\n",
    );
    if !daemon_reads.is_empty() {
        out.push_str(
            "## Views swd keeps current\n\n\
swd reads these on its own schedule; read the View rather than call the read:\n\n",
        );
        for r in daemon_reads {
            let cmds: Vec<String> = views_in(&r.selection.use_when)
                .into_iter()
                .map(|c| format!("`{c}`"))
                .collect();
            out.push_str(&format!(
                "- {}: {} ({})\n",
                cmds.join(", "),
                r.summary,
                r.capability
            ));
        }
        out.push('\n');
    }
    if !shared.is_empty() {
        out.push_str("## Arguments these capabilities share\n\n");
        for (name, meaning) in &shared {
            out.push_str(&format!("- `{name}`: {}\n", readable(meaning)));
        }
        out.push('\n');
    }
    out.push_str("## Capabilities\n");
    if split {
        out.push_str("\nEach capability's guidance, arguments and example are in its own file; read the one you call.\n\n");
        for r in callable {
            let rel = format!("{REFERENCES}/{}.md", r.capability);
            out.push_str(&format!(
                "- [`{}`]({rel}): {}\n",
                r.capability,
                readable(&r.summary)
            ));
            let mut ref_doc = format!("# {}\n", r.capability);
            render_section(&mut ref_doc, r, &shared);
            files.insert(format!("{}/{rel}", group.name), ref_doc);
        }
    } else {
        for r in callable {
            out.push_str(&format!("\n### {}\n", r.capability));
            render_section(&mut out, r, &shared);
        }
    }
    files.insert(format!("{}/SKILL.md", group.name), out);
    files
}

fn render_section(out: &mut String, r: &Row, shared: &BTreeMap<String, String>) {
    out.push_str(&format!("\n{}\n\n", readable(&r.summary)));
    let mut facts = vec![format!("Effect: {}", r.effect)];
    if !r.when_busy.is_empty() && r.when_busy != "reject" {
        facts.push(format!("when busy: {}", r.when_busy));
    }
    if !r.compensates.is_empty() {
        facts.push(format!("undone by {}", r.compensates));
    }
    let lf = lease_fact(r);
    if !lf.is_empty() {
        facts.push(lf);
    }
    if r.fast_read() {
        facts.push(
            "stateless fast-path read outside any Operation when policy allows (no Lease, no op_ ID; `_meta` carries `dev.fairlycertain.somewhere/fast: true`; falls back to an Operation when policy requires a Decision)".to_owned(),
        );
    }
    out.push_str(&format!("- {}.\n", facts.join("; ")));
    if !r.selection.use_when.is_empty() {
        out.push_str(&format!(
            "- Use when: {}\n",
            readable(&r.selection.use_when)
        ));
    }
    if !r.selection.avoid_when.is_empty() {
        out.push_str(&format!(
            "- Avoid when: {}\n",
            readable(&r.selection.avoid_when)
        ));
    }
    for p in &r.prerequisites {
        out.push_str(&format!("- Prerequisite, {}", p.name));
        if !p.detail.is_empty() {
            out.push_str(&format!(": {}\n", readable(&p.detail)));
        } else {
            out.push_str(".\n");
        }
    }
    let args = format_arguments(r, shared);
    if !args.is_empty() {
        out.push_str("- Arguments:\n");
        for a in args {
            out.push_str(&format!("  - {a}\n"));
        }
    }
    out.push_str(&format!(
        "\n```sh\nsw mcp call {} '{}' --key <key>\n```\n",
        r.capability,
        shell_quoted(&format_example(r))
    ));
}

fn schema_props_and_required(schema: &Option<Value>) -> (BTreeMap<String, String>, Vec<String>) {
    let mut props = BTreeMap::new();
    let mut required = Vec::new();
    if let Some(Value::Object(obj)) = schema {
        if let Some(Value::Object(p)) = obj.get("properties") {
            for (k, v) in p {
                let kind = v
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                props.insert(k.clone(), kind);
            }
        }
        if let Some(Value::Array(req)) = obj.get("required") {
            for item in req {
                if let Some(s) = item.as_str() {
                    required.push(s.to_owned());
                }
            }
        }
    }
    (props, required)
}

fn lease_fact(r: &Row) -> String {
    if r.leases.is_empty() {
        return String::new();
    }
    let joined = r.leases.join(" and ");
    let (props, required) = schema_props_and_required(&r.schema);
    let opt_in = props.get("exclusive_write").map(String::as_str) == Some("boolean")
        && !required.iter().any(|k| k == "exclusive_write");
    if r.capability == sw_names::WORKSPACE_RUN_V1 || opt_in {
        format!("holds a {joined} Lease only when `exclusive_write: true` (no Lease by default)")
    } else {
        format!("holds a {joined} Lease")
    }
}

fn format_arguments(r: &Row, shared: &BTreeMap<String, String>) -> Vec<String> {
    let (props, required) = schema_props_and_required(&r.schema);
    let mut names: Vec<String> = props.keys().cloned().collect();
    names.sort_by(|a, b| {
        let ra = required.iter().any(|k| k == a);
        let rb = required.iter().any(|k| k == b);
        rb.cmp(&ra).then_with(|| a.cmp(b))
    });
    names
        .into_iter()
        .map(|name| {
            let mut line = format!("`{name}`");
            if let Some(kind) = props.get(&name)
                && !kind.is_empty()
            {
                line.push(' ');
                line.push_str(kind);
            }
            if required.iter().any(|k| k == &name) {
                line.push_str(", required");
            }
            if let Some(meaning) = r.arguments.get(&name)
                && !meaning.is_empty()
                && shared.get(&name) != Some(meaning)
            {
                line.push_str(": ");
                line.push_str(&readable(meaning));
            }
            line
        })
        .collect()
}

pub(crate) fn format_example(r: &Row) -> String {
    let mut args = match &r.example {
        Some(Value::Object(map)) => map.clone(),
        _ => Map::new(),
    };
    let (_, required) = schema_props_and_required(&r.schema);
    for name in required {
        args.entry(name.clone())
            .or_insert_with(|| Value::String(placeholder(&name)));
    }
    serde_json::to_string(&Value::Object(args)).unwrap_or_else(|_| "{}".to_owned())
}

fn placeholder(name: &str) -> String {
    if name == "operation" {
        "<op_ID>".to_owned()
    } else {
        format!("<{name}>")
    }
}

fn shell_quoted(text: &str) -> String {
    text.replace('\'', r"'\''")
}
