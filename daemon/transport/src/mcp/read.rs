//! The View tool, `view.read`: every View this daemon serves read through one tool, so a
//! harness that reaches tools but not resources can take the first of the two steps the
//! instructions name. Its View names are the ones the composition registered, read from the
//! daemon when the tool is listed; the transport holds no list of its own. A call either
//! reads a page of the View, as `resources/read` of `sw://views/<name>` does and recorded
//! on a delegated run's grant the same way, or describes the View: the arguments it takes
//! and the shape of its rows, the second step for a model that needs the schema.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use sw_kernel::{Budget, Refusal};

use super::{META_ERROR, Mcp, Profile, Request, RpcError, text_of, view_text};
use crate::views::{self, Query};

/// The tool's name. A client spells it with its server's prefix, as opencode's
/// `forge_view_read`.
pub(crate) const VIEW_TOOL: &str = "view.read";

/// The `_meta` member naming which of the two answers a call gave.
const META_VIEW: &str = "dev.fairlycertain.somewhere/view";

/// The tool's members that are not the View's own arguments.
const VIEW: &str = "view";
const DESCRIBE: &str = "describe";
const ARGUMENTS: &str = "arguments";

/// The arguments every View takes beside its own: the page continuation and the budget.
const PAGING: [(&str, &str); 3] = [
    ("cursor", "the omissions' continuation of the page before"),
    ("rows", "the most rows to answer"),
    ("bytes", "the most bytes to answer"),
];

/// The registry's filters, which it takes beside the paging arguments.
const REGISTRY: [(&str, &str); 4] = [
    ("terms", "words of the task"),
    ("domain", "a capability domain, such as machine"),
    ("target", "a target, such as apple/int-1"),
    ("capability", "one capability ID, for its Describe View"),
];

/// What one call of the View tool asks, decided once from its arguments.
#[derive(Debug)]
enum ViewCall {
    /// The View's arguments and its rows' shape: the second step.
    Describe(Query),
    /// A page of the View.
    Read(Query),
}

/// What one call answered, named in its result's `_meta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ViewAnswer {
    Described,
    Read,
}

impl ViewAnswer {
    fn as_str(self) -> &'static str {
        match self {
            Self::Described => "described",
            Self::Read => "read",
        }
    }
}

/// What a description says of a View's rows.
#[derive(Debug)]
enum RowShape {
    /// The shape of the first row a one-row read answered.
    Shown(Value),
    /// The View has no rows now.
    Empty,
    /// The read was refused, such as for a missing argument: the refusal's text.
    Unread(String),
}

/// Why a call names no View that can be read.
#[derive(Debug)]
enum Unread {
    /// It names no View: the answer lists them.
    NoView(String),
    /// Its arguments do not read, as a `resources/read` URI would not.
    Malformed(String),
    /// Context selection failed validation (invalid syntax, conflict, or unconfigured).
    Context(RpcError),
}

impl Mcp {
    /// The View tool, listed first: a short description, the Views the daemon serves with
    /// the arguments each requires in brackets, and the View page as its output. The names
    /// are a description rather than an enumeration, so a `sw://` URI a hint names reads
    /// too. Under `Profile::Coding` the tool declares no output schema, as its results carry
    /// no structured content.
    pub(super) async fn view_tool(&self, profile: Profile) -> Result<Value, RpcError> {
        let names: Vec<String> = self
            .views()
            .await?
            .into_iter()
            .map(|(name, form)| match form {
                None => name,
                Some(form) => {
                    let required: Vec<&str> = form
                        .split(" and ")
                        .filter_map(|a| a.split_once('=').map(|(n, _)| n))
                        .collect();
                    format!("{name} ({})", required.join(", "))
                }
            })
            .collect();
        let mut tool = json!({
            "name": VIEW_TOOL,
            "description": "Read a Somewhere View (such as machines or facts) or a retained evidence artifact via sw://evidence/<ref>. describe: true answers a View's arguments and row shape.",
            "inputSchema": {
                "type": "object",
                "required": [VIEW],
                "properties": {
                    VIEW: {"type": "string", "description": format!("One of {}, or a sw://views/<name> or sw://evidence/<ref> URI.", names.join(", "))},
                    ARGUMENTS: {"type": "object", "description": "The View's arguments, such as {\"subject\": \"apple/int-1\"} or {\"selector\": \"/steps\"}."},
                    DESCRIBE: {"type": "boolean"},
                },
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    VIEW: {"type": "string"},
                    "rows": {"type": "array"},
                    ARGUMENTS: {"type": "object"},
                    "row": {"type": "object"},
                },
            },
            "annotations": {"readOnlyHint": true},
        });
        if view_text::omits_structured(profile)
            && let Some(members) = tool.as_object_mut()
        {
            members.remove("outputSchema");
        }
        Ok(tool)
    }

    /// `tools/call` of the View tool: a page of the View, or its description. An unknown
    /// View or a missing argument is a tool error naming the Views and what each takes.
    /// Context validation refusals (`SW_REQUEST_CONTEXT`) surface as JSON-RPC invalid-params
    /// errors matching `tools/call` and `resources/read`.
    pub(super) async fn call_view_tool(&self, r: &Request) -> Result<Value, RpcError> {
        let arguments = r.params.get("arguments").cloned().unwrap_or(Value::Null);
        let call = match self.view_call(&arguments, &r.explicit_context) {
            Ok(call) => call,
            Err(Unread::NoView(text)) => {
                return Ok(view_error(format!("{text} {}", self.which().await), None));
            }
            Err(Unread::Malformed(text)) => return Ok(view_error(text, None)),
            Err(Unread::Context(error)) => return Err(error),
        };
        Ok(match call {
            ViewCall::Read(query) => match self.read_view(r, query).await {
                Ok(page) => self.read_result(&page, r.profile),
                Err(error) => error,
            },
            ViewCall::Describe(query) => self.describe_view(r, query).await,
        })
    }

    /// What `arguments` ask: the View by name or as its `sw://` URI, its arguments under
    /// `arguments` or beside `view`, and whether to describe it. The query is parsed as
    /// `resources/read` parses a URI, so both refuse alike.
    fn view_call(
        &self,
        arguments: &Value,
        explicit_context: &crate::context::ExplicitContext,
    ) -> Result<ViewCall, Unread> {
        let (Some(members), Some(view)) = (
            arguments.as_object(),
            arguments
                .get(VIEW)
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty()),
        ) else {
            return Err(Unread::NoView(format!(
                "{VIEW_TOOL} names its View as view, such as {{\"view\": \"machines\"}}."
            )));
        };
        let describe = members
            .get(DESCRIBE)
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let given = members
            .get(ARGUMENTS)
            .and_then(Value::as_object)
            .into_iter()
            .flatten();
        let beside = members
            .iter()
            .filter(|(name, _)| ![VIEW, DESCRIBE, ARGUMENTS].contains(&name.as_str()));
        let mut pairs: BTreeMap<String, String> = BTreeMap::new();
        for (name, value) in given.chain(beside) {
            if matches!(name.as_str(), "_context" | "context")
                && !matches!(value, Value::String(_) | Value::Null)
            {
                let refusal = Refusal::new(
                    sw_kernel::Code::Failed,
                    crate::context::SW_REQUEST_CONTEXT,
                    format!("{name} must be a string"),
                );
                return Err(Unread::Context(RpcError::invalid_refusal(&refusal)));
            }
            let value = match value {
                Value::String(text) => text.clone(),
                Value::Null => continue,
                other => other.to_string(),
            };
            pairs.insert(name.clone(), value);
        }
        let mut uri = if view.starts_with("sw://") {
            view.to_owned()
        } else if view.starts_with("ev_") {
            format!("sw://evidence/{view}")
        } else {
            format!("sw://views/{view}")
        };
        if !pairs.is_empty() {
            let mut query = form_urlencoded::Serializer::new(String::new());
            query.extend_pairs(&pairs);
            uri.push(if uri.contains('?') { '&' } else { '?' });
            uri.push_str(&query.finish());
        }
        let query = self.parse(&uri, explicit_context).map_err(|e| {
            if e.data
                .as_ref()
                .and_then(|d| d.get("reason"))
                .and_then(Value::as_str)
                == Some(crate::context::SW_REQUEST_CONTEXT.as_str())
            {
                Unread::Context(e)
            } else {
                Unread::Malformed(e.message)
            }
        })?;
        Ok(if describe {
            ViewCall::Describe(query)
        } else {
            ViewCall::Read(query)
        })
    }

    /// A page of the View as the reader may see it, or the tool error its refusal is.
    async fn read_view(&self, r: &Request, query: Query) -> Result<Value, Value> {
        match self.local.as_ref().filter(|_| query.name == "daemon") {
            Some(local) => self
                .daemon_view(local, &r.reader, query)
                .await
                .map_err(|e| view_error(e.message, e.data)),
            None => views::read_with_policy(
                &self.daemon,
                &r.reader,
                query,
                self.local
                    .as_ref()
                    .and_then(crate::server::Transport::readiness),
                self.local
                    .as_ref()
                    .and_then(crate::server::Transport::context_view_policy),
            )
            .await
            .map_err(|refusal| refused(&refusal)),
        }
    }

    /// The View's description: the arguments it requires, those every View takes, and the
    /// shape of its rows as a one-row read shows them, or why there is no row to show.
    async fn describe_view(&self, r: &Request, mut query: Query) -> Value {
        let views = match self.views().await {
            Ok(views) => views,
            Err(error) => return view_error(error.message, error.data),
        };
        let Some((name, form)) = views.into_iter().find(|(n, _)| *n == query.name) else {
            // The kernel's refusal of the read names the nearest View and every View's
            // arguments.
            return match self.read_view(r, query).await {
                Ok(page) => self.read_result(&page, r.profile),
                Err(error) => error,
            };
        };
        let mut takes = Map::new();
        for argument in form.iter().flat_map(|f| f.split(" and ")) {
            if let Some((argument, value)) = argument.split_once('=') {
                let desc = if let Some(inner) = value
                    .strip_prefix("<optional ")
                    .and_then(|s| s.strip_suffix('>'))
                {
                    format!("optional: <{inner}>")
                } else if name == "export" && argument == "format" {
                    format!("optional: {value} (default: atif)")
                } else {
                    format!("required: {value}")
                };
                takes.insert(argument.to_owned(), json!(desc));
            }
        }
        if name == sw_kernel::describe::VIEW {
            for (argument, meaning) in REGISTRY {
                takes.insert(argument.into(), json!(meaning));
            }
        }
        for (argument, meaning) in PAGING {
            takes.insert(argument.into(), json!(meaning));
        }
        query.budget = Budget {
            rows: Some(1),
            bytes: query.budget.bytes,
        };
        let row = match self.read_view(r, query).await {
            Ok(page) => page
                .pointer("/rows/0")
                .map_or(RowShape::Empty, |row| RowShape::Shown(shape(row, 2))),
            Err(error) => RowShape::Unread(
                error
                    .pointer("/content/0/text")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            ),
        };
        let mut text = format!(
            "The {name} View takes {}: read it with {{\"view\": \"{name}\", \"arguments\": {{…}}}}.",
            Value::Object(takes.clone())
        );
        let mut structured = json!({VIEW: name, ARGUMENTS: takes});
        // A row's shape is a member only when there is one, so the answer always meets the
        // tool's output schema, which a client checks.
        match row {
            RowShape::Shown(schema) => {
                text.push_str(&format!(" Its rows look like {schema}."));
                structured["row"] = schema;
            }
            RowShape::Empty => text.push_str(" It has no rows now."),
            RowShape::Unread(why) => {
                text.push_str(" Its rows were not read: ");
                text.push_str(&why);
            }
        }
        self.answer_view(ViewAnswer::Described, text, structured, r.profile)
    }

    /// A page as the tool's result: the View, how many rows and how to read on, then the
    /// page itself; under `Profile::Coding`, a View `view_text` renders reads as its plain
    /// text instead.
    fn read_result(&self, page: &Value, profile: Profile) -> Value {
        let mut meta = Map::new();
        meta.insert(META_VIEW.into(), json!(ViewAnswer::Read.as_str()));
        read_answer(page, profile, self.meta(meta))
    }

    fn answer_view(
        &self,
        answer: ViewAnswer,
        text: String,
        structured: Value,
        profile: Profile,
    ) -> Value {
        let mut meta = Map::new();
        meta.insert(META_VIEW.into(), json!(answer.as_str()));
        view_answer(text, structured, profile, self.meta(meta))
    }
}

/// A page as the View tool's answer, with `meta` as its `_meta`.
pub(super) fn read_answer(page: &Value, profile: Profile, meta: Value) -> Value {
    let rendered = view_text::omits_structured(profile)
        .then(|| view_text::render(page))
        .flatten();
    let text = rendered.unwrap_or_else(|| format!("{}\n{page}", view_text::header(page)));
    view_answer(text, page.clone(), profile, meta)
}

/// A View tool answer: the text, and the structured content unless `profile` omits it, as
/// the coding profile does so that a model pays for the page once.
fn view_answer(text: String, structured: Value, profile: Profile, meta: Value) -> Value {
    let mut out = json!({
        "resultType": "complete",
        "isError": false,
        "structuredContent": structured,
        "content": [{"type": "text", "text": text}],
        "_meta": meta,
    });
    if view_text::omits_structured(profile)
        && let Some(members) = out.as_object_mut()
    {
        members.remove("structuredContent");
    }
    out
}

/// A read the tool could not make, as a tool execution error: text naming the next action
/// and the typed error, if there is one, in `_meta`.
fn view_error(text: String, typed: Option<Value>) -> Value {
    let mut meta = Map::new();
    if let Some(typed) = typed {
        meta.insert(META_ERROR.into(), typed);
    }
    json!({
        "resultType": "complete",
        "isError": true,
        "content": [{"type": "text", "text": text}],
        "_meta": meta,
    })
}

/// A refusal of the read as a tool error: its reason, message and next action, which for an
/// unknown View names the Views there are and what each takes.
fn refused(refusal: &Refusal) -> Value {
    let refusal = crate::errors::complete(refusal);
    view_error(text_of(&refusal), serde_json::to_value(&*refusal).ok())
}

/// A JSON Schema of `value`'s shape: each member's type, objects to `depth` levels.
fn shape(value: &Value, depth: usize) -> Value {
    match value {
        Value::Object(members) if depth > 0 => {
            let properties: Map<String, Value> = members
                .iter()
                .map(|(name, member)| (name.clone(), shape(member, depth - 1)))
                .collect();
            json!({"type": "object", "properties": properties})
        }
        Value::Object(_) => json!({"type": "object"}),
        Value::Array(_) => json!({"type": "array"}),
        Value::String(_) => json!({"type": "string"}),
        Value::Number(n) if n.is_i64() || n.is_u64() => json!({"type": "integer"}),
        Value::Number(_) => json!({"type": "number"}),
        Value::Bool(_) => json!({"type": "boolean"}),
        Value::Null => json!({"type": "null"}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rows_shape_names_each_members_type_to_its_depth() {
        let row =
            json!({"key": "apple/int-1", "current": {"state": "running", "cpus": 2}, "tags": []});
        assert_eq!(
            shape(&row, 1),
            json!({"type": "object", "properties": {
                "key": {"type": "string"},
                "current": {"type": "object"},
                "tags": {"type": "array"},
            }})
        );
        assert_eq!(
            shape(&row, 2)["properties"]["current"]["properties"]["cpus"],
            json!({"type": "integer"})
        );
    }
}
