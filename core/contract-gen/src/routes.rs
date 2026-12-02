//! The route tables (rust-r2.md, "forge-transport" and "forge-federation"): for every
//! operation of a tag in the contract, one method of the tag's trait with its typed path,
//! query, headers, body and responses, and the function that binds the trait into an
//! `axum::Router`. A contract path with no handler then fails to compile. The operations
//! tagged `kernel` are the socket's, behind the peer guard's `Caller`; the ones tagged
//! `peers` are the tailnet listener's, with the connection's remote address, which the
//! federation resolves to a Tailscale identity. The untagged operations are the work VPN
//! gateway's own and are not generated.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value};

/// One generated operation.
struct Op {
    id: String,
    method: String,
    path: String,
    summary: String,
    path_params: Vec<Param>,
    query: Vec<Param>,
    headers: Vec<Param>,
    body: Option<String>,
    responses: Vec<Response>,
}

struct Param {
    name: String,
    rust: String,
    ty: String,
}

/// One declared response.
struct Response {
    status: u16,
    body: ResponseBody,
}

enum ResponseBody {
    Json(String),
    /// A stream: server-sent events or newline-delimited JSON, with its content type.
    Stream(String),
    Empty,
}

/// One generated route table: the operations of one tag, their trait and router, and how a
/// handler learns who called.
pub(crate) struct Table {
    tag: &'static str,
    /// The module's documentation, its `//!` lines.
    doc: &'static str,
    /// The constant listing every route.
    routes: &'static str,
    /// The trait the handlers implement.
    api: &'static str,
    /// The function that binds the trait into a router, and its documentation.
    router: &'static str,
    router_doc: &'static str,
    /// The caller as a handler parameter, its extractor and its argument.
    caller_param: &'static str,
    caller_extract: &'static str,
    caller_arg: &'static str,
    /// The `use` lines of the caller's type, and the `axum::extract` item that reads it.
    caller_uses: &'static [&'static str],
    caller_extractor: &'static str,
}

/// The socket's routes.
pub(crate) const KERNEL: Table = Table {
    tag: "kernel",
    doc: "//! The contract's kernel routes: one `Api` method per operation tagged `kernel`, with its\n\
          //! typed path, query, headers, body and responses, and [`router`], which binds an `Api`\n\
          //! into an `axum::Router` behind the peer guard's [`Caller`].\n",
    routes: "ROUTES",
    api: "Api",
    router: "router",
    router_doc: "/// The routes bound to `api`. The peer guard adds the [`Caller`] before any handler runs.",
    caller_param: "caller: Caller",
    caller_extract: "Extension(caller): Extension<Caller>",
    caller_arg: "caller",
    caller_uses: &["use crate::guard::Caller;"],
    caller_extractor: "Extension",
};

/// The tailnet listener's routes.
pub(crate) const PEERS: Table = Table {
    tag: "peers",
    doc: "//! The contract's peer routes: one `PeerApi` method per operation tagged `peers`, with its\n\
          //! typed path, query, headers, body and responses, and [`peer_router`], which binds a\n\
          //! `PeerApi` into an `axum::Router` for the tailnet listener. A handler is given the\n\
          //! connection's remote address, which the federation resolves to the Tailscale identity\n\
          //! of the node that called; nothing in a request names who called.\n",
    routes: "PEER_ROUTES",
    api: "PeerApi",
    router: "peer_router",
    router_doc: "/// The peer routes bound to `api`, served with each connection's remote address as its\n/// connect info.",
    caller_param: "remote: SocketAddr",
    caller_extract: "ConnectInfo(remote): ConnectInfo<SocketAddr>",
    caller_arg: "remote",
    caller_uses: &["use std::net::SocketAddr;"],
    caller_extractor: "ConnectInfo",
};

/// The routes module's text for `table`, before formatting. `types` is the generated wire
/// module, which every type a route names must be declared in.
pub(crate) fn generate(document: &Value, types: &str, table: &Table) -> Result<String> {
    let paths = document
        .get("paths")
        .and_then(Value::as_object)
        .context("the contract has no paths")?;
    let mut ops = Vec::new();
    for (path, item) in paths {
        let item = item.as_object().context("a path item is an object")?;
        let shared = item.get("parameters").and_then(Value::as_array);
        for (method, op) in item {
            if method == "parameters" {
                continue;
            }
            let tags = op.get("tags").and_then(Value::as_array);
            if !tags.is_some_and(|t| t.iter().any(|t| t == table.tag)) {
                continue;
            }
            ops.push(operation(path, method, op, shared, types)?);
        }
    }
    ensure!(
        !ops.is_empty(),
        "the contract tags no operation {}",
        table.tag
    );
    ops.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(render(&ops, table))
}

fn operation(
    path: &str,
    method: &str,
    op: &Value,
    shared: Option<&Vec<Value>>,
    types: &str,
) -> Result<Op> {
    let id = op
        .get("operationId")
        .and_then(Value::as_str)
        .with_context(|| format!("{method} {path} has no operationId"))?
        .to_owned();
    let mut out = Op {
        id: id.clone(),
        method: method.to_owned(),
        path: path.to_owned(),
        summary: op
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        path_params: Vec::new(),
        query: Vec::new(),
        headers: Vec::new(),
        body: None,
        responses: Vec::new(),
    };
    let own = op.get("parameters").and_then(Value::as_array);
    for parameter in shared
        .into_iter()
        .flatten()
        .chain(own.into_iter().flatten())
    {
        let name = parameter
            .get("name")
            .and_then(Value::as_str)
            .with_context(|| format!("{id}: a parameter has no name"))?;
        let schema = parameter.get("schema").unwrap_or(&Value::Null);
        let place = parameter.get("in").and_then(Value::as_str);
        // A path segment is text the handler parses: the Go daemon reads
        // /v1/operations/{id}/intents with the daemon's ID as its lifetime's name, which the
        // OperationID pattern would refuse before any handler ran.
        let ty = if place == Some("path") {
            "String".to_owned()
        } else {
            rust_type(schema, types).with_context(|| format!("{id}: parameter {name}"))?
        };
        let param = Param {
            name: name.to_owned(),
            rust: snake(name),
            ty,
        };
        match parameter.get("in").and_then(Value::as_str) {
            Some("path") => out.path_params.push(param),
            Some("query") => out.query.push(param),
            Some("header") => out.headers.push(param),
            other => bail!("{id}: parameter {name} is in {other:?}"),
        }
    }
    ensure!(
        out.path_params.len() <= 1,
        "{id}: more than one path parameter, which the generator does not bind yet"
    );
    if let Some(content) = op.pointer("/requestBody/content") {
        let schema = content
            .get("application/json")
            .and_then(|c| c.get("schema"))
            .with_context(|| format!("{id}: a request body that is not JSON"))?;
        out.body = Some(rust_type(schema, types)?);
    }
    let responses = op
        .get("responses")
        .and_then(Value::as_object)
        .with_context(|| format!("{id} has no responses"))?;
    for (status, response) in responses {
        if status == "default" {
            continue;
        }
        let status: u16 = status
            .parse()
            .with_context(|| format!("{id}: status {status}"))?;
        let body = match response.get("content").and_then(Value::as_object) {
            None => ResponseBody::Empty,
            Some(content) => body(content, types).with_context(|| format!("{id} {status}"))?,
        };
        out.responses.push(Response { status, body });
    }
    Ok(out)
}

fn body(content: &Map<String, Value>, types: &str) -> Result<ResponseBody> {
    if let Some(json) = content.get("application/json") {
        let schema = json
            .get("schema")
            .context("a JSON response has no schema")?;
        return Ok(ResponseBody::Json(rust_type(schema, types)?));
    }
    let [(kind, _)] = content.iter().collect::<Vec<_>>()[..] else {
        bail!("a response with several content types");
    };
    match kind.as_str() {
        "text/event-stream" | "application/x-ndjson" | "application/octet-stream" => {
            Ok(ResponseBody::Stream(kind.clone()))
        }
        other => bail!("a response of {other}"),
    }
}

/// The Rust type of a parameter or body schema: a component's wire type, or a plain type.
fn rust_type(schema: &Value, types: &str) -> Result<String> {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        let name = reference
            .strip_prefix("#/components/schemas/")
            .with_context(|| format!("unexpected $ref {reference}"))?;
        let rust = type_name(name);
        let declared = [format!("pub struct {rust}"), format!("pub enum {rust}")];
        ensure!(
            declared
                .iter()
                .any(|d| types.contains(&format!("{d} ")) || types.contains(&format!("{d}("))),
            "{name} has no wire type {rust}"
        );
        return Ok(format!("wire::{rust}"));
    }
    if schema.get("format").and_then(Value::as_str) == Some("date-time") {
        return Ok("::jiff::Timestamp".into());
    }
    Ok(match schema.get("type").and_then(Value::as_str) {
        Some("string") => "String",
        Some("integer") => "i64",
        Some("boolean") => "bool",
        other => bail!("a parameter of type {other:?}"),
    }
    .into())
}

/// typify's name for a component: runs of capitals after the first become lower case, so
/// `OperationID` is `OperationId` and `VPNStatus` is `VpnStatus`.
fn type_name(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::new();
    for (i, &c) in chars.iter().enumerate() {
        let previous_upper = i > 0 && chars[i - 1].is_ascii_uppercase();
        let next_lower = chars.get(i + 1).is_some_and(char::is_ascii_lowercase);
        if c.is_ascii_uppercase() && previous_upper && !next_lower {
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// `submitIntent` and `Sw-Delegation` as Rust names; a keyword such as `ref` is raw.
fn snake(name: &str) -> String {
    let out = snake_case(name);
    if matches!(
        out.as_str(),
        "ref" | "type" | "match" | "move" | "self" | "use" | "where" | "async" | "await"
    ) {
        format!("r#{out}")
    } else {
        out
    }
}

fn snake_case(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c == '-' {
            out.push('_');
        } else if c.is_ascii_uppercase() {
            if i > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn camel(id: &str) -> String {
    let mut chars = id.chars();
    chars
        .next()
        .map(|c| c.to_ascii_uppercase().to_string() + chars.as_str())
        .unwrap_or_default()
}

fn status_name(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "ACCEPTED",
        204 => "NO_CONTENT",
        400 => "BAD_REQUEST",
        404 => "NOT_FOUND",
        409 => "CONFLICT",
        410 => "GONE",
        413 => "PAYLOAD_TOO_LARGE",
        _ => "",
    }
}

/// `items` as one `use` line's list: the item alone, or braced.
fn use_list(items: &[&str]) -> String {
    match items {
        [one] => (*one).to_owned(),
        _ => format!("{{{}}}", items.join(", ")),
    }
}

/// The `use` lines the operations need, so a table never imports what it does not use.
fn uses(ops: &[Op], table: &Table) -> String {
    let mut s = String::from("use std::future::Future;\n");
    for line in table
        .caller_uses
        .iter()
        .filter(|l| l.starts_with("use std::"))
    {
        let _ = writeln!(s, "{line}");
    }
    s.push('\n');
    let _ = writeln!(
        s,
        "use axum::extract::{};",
        use_list(&[table.caller_extractor, "State"])
    );
    let stream = ops.iter().any(|o| {
        o.responses
            .iter()
            .any(|r| matches!(r.body, ResponseBody::Stream(_)))
    });
    let mut http = Vec::new();
    if ops.iter().any(|o| !o.headers.is_empty()) {
        http.push("HeaderMap");
    }
    http.push("StatusCode");
    if stream {
        http.push("header");
    }
    let _ = writeln!(s, "use axum::http::{};", use_list(&http));
    s.push_str("use axum::response::{IntoResponse, Response};\n");
    let methods: BTreeSet<&str> = ops.iter().map(|o| o.method.as_str()).collect();
    let _ = writeln!(
        s,
        "use axum::routing::{};",
        use_list(&methods.into_iter().collect::<Vec<_>>())
    );
    s.push_str("use sw_contract as wire;\n");
    let mut extract = Vec::new();
    if ops.iter().any(|o| o.body.is_some()) {
        extract.push("Json");
    }
    if ops.iter().any(|o| !o.path_params.is_empty()) {
        extract.push("Path");
    }
    if ops.iter().any(|o| !o.query.is_empty()) {
        extract.push("Query");
    }
    let crate_uses: Vec<&str> = table
        .caller_uses
        .iter()
        .copied()
        .filter(|l| l.starts_with("use crate::"))
        .collect();
    if !extract.is_empty() || !crate_uses.is_empty() {
        s.push('\n');
    }
    if !extract.is_empty() {
        let _ = writeln!(s, "use crate::extract::{};", use_list(&extract));
    }
    for line in crate_uses {
        let _ = writeln!(s, "{line}");
    }
    s.push('\n');
    s
}

fn render(ops: &[Op], table: &Table) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "{}\n{}", super::HEADER, table.doc);
    s.push_str(&uses(ops, table));
    let _ = writeln!(
        s,
        "/// Every route: method, path and operation, as the contract lists them.\npub const {}: &[(&str, &str, &str)] = &[",
        table.routes
    );
    for op in ops {
        let _ = writeln!(
            s,
            "    ({:?}, {:?}, {:?}),",
            op.method.to_uppercase(),
            op.path,
            op.id
        );
    }
    s.push_str("];\n\n");
    for op in ops {
        render_types(&mut s, op);
    }
    let _ = writeln!(
        s,
        "/// The handlers the contract's {} routes need. A route with no handler does not compile.\npub trait {}: Clone + Send + Sync + 'static {{",
        table.tag, table.api
    );
    for op in ops {
        let _ = writeln!(
            s,
            "    /// `{}`: {} {}. {}",
            op.id,
            op.method.to_uppercase(),
            op.path,
            op.summary.replace('\n', " ")
        );
        let _ = write!(s, "    fn {}(&self, {}", snake(&op.id), table.caller_param);
        for p in &op.path_params {
            let _ = write!(s, ", {}: {}", p.rust, p.ty);
        }
        if !op.query.is_empty() {
            let _ = write!(s, ", query: {}Query", camel(&op.id));
        }
        for h in &op.headers {
            let _ = write!(s, ", {}: Option<{}>", h.rust, h.ty);
        }
        if let Some(body) = &op.body {
            let _ = write!(s, ", body: {body}");
        }
        let _ = writeln!(
            s,
            ") -> impl Future<Output = {}Response> + Send;\n",
            camel(&op.id)
        );
    }
    s.push_str("}\n\n");
    let _ = writeln!(
        s,
        "{}\npub fn {}<A: {}>(api: A) -> axum::Router {{\n    axum::Router::new()",
        table.router_doc, table.router, table.api
    );
    let mut paths: Vec<&str> = ops
        .iter()
        .map(|o| o.path.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    paths.sort_unstable();
    for path in paths {
        let methods: Vec<String> = ops
            .iter()
            .filter(|o| o.path == path)
            .map(|o| format!("{}({}::<A>)", o.method, snake(&o.id)))
            .collect();
        let _ = writeln!(s, "        .route({path:?}, {})", methods.join("."));
    }
    s.push_str("        .with_state(api)\n}\n\n");
    for op in ops {
        render_handler(&mut s, op, table);
    }
    s
}

fn render_types(s: &mut String, op: &Op) {
    let name = camel(&op.id);
    if !op.query.is_empty() {
        let open_view_query = op.id == "getView";
        let _ = writeln!(
            s,
            "/// `{}`'s query.\n#[derive(Debug, Clone, Default, serde::Deserialize)]",
            op.id
        );
        if !open_view_query {
            s.push_str("#[serde(deny_unknown_fields)]\n");
        }
        let _ = writeln!(s, "pub struct {name}Query {{");
        for q in &op.query {
            if q.rust.trim_start_matches("r#") != q.name {
                let _ = writeln!(s, "    #[serde(rename = {:?})]", q.name);
            }
            let _ = writeln!(s, "    pub {}: Option<{}>,", q.rust, q.ty);
        }
        if open_view_query {
            s.push_str("    /// Extra view-specific query parameters forwarded to the View's own argument parser.\n");
            s.push_str("    #[serde(flatten)]\n");
            s.push_str("    pub extra: std::collections::BTreeMap<String, String>,\n");
        }
        s.push_str("}\n\n");
    }
    let _ = writeln!(
        s,
        "/// What `{}` answers: a declared response, or an error the guard or the daemon gives.\n#[derive(Debug)]\npub enum {name}Response {{",
        op.id
    );
    for r in &op.responses {
        match &r.body {
            ResponseBody::Json(ty) => {
                let _ = writeln!(s, "    Status{}(Box<{ty}>),", r.status);
            }
            ResponseBody::Stream(_) => {
                let _ = writeln!(s, "    Status{}(axum::body::Body),", r.status);
            }
            ResponseBody::Empty => {
                let _ = writeln!(s, "    Status{},", r.status);
            }
        }
    }
    s.push_str("    Error(StatusCode, Box<wire::ErrorResponse>),\n    /// A response the transport wrote itself, when no wire type could be built.\n    Raw(Box<Response>),\n}\n\n");
    let _ = writeln!(
        s,
        "impl IntoResponse for {name}Response {{\n    fn into_response(self) -> Response {{\n        match self {{"
    );
    for r in &op.responses {
        let code = status_name(r.status);
        let status = if code.is_empty() {
            format!(
                "StatusCode::from_u16({}).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)",
                r.status
            )
        } else {
            format!("StatusCode::{code}")
        };
        match &r.body {
            ResponseBody::Json(_) => {
                let _ = writeln!(
                    s,
                    "            Self::Status{}(body) => ({status}, axum::Json(body)).into_response(),",
                    r.status
                );
            }
            ResponseBody::Stream(kind) => {
                let _ = writeln!(
                    s,
                    "            Self::Status{}(body) => ({status}, [(header::CONTENT_TYPE, {kind:?})], body).into_response(),",
                    r.status
                );
            }
            ResponseBody::Empty => {
                let _ = writeln!(
                    s,
                    "            Self::Status{} => {status}.into_response(),",
                    r.status
                );
            }
        }
    }
    s.push_str("            Self::Error(status, body) => (status, axum::Json(*body)).into_response(),\n            Self::Raw(response) => *response,\n        }\n    }\n}\n\n");
}

fn render_handler(s: &mut String, op: &Op, table: &Table) {
    let name = camel(&op.id);
    let _ = write!(
        s,
        "async fn {}<A: {}>(State(api): State<A>, {}",
        snake(&op.id),
        table.api,
        table.caller_extract
    );
    for p in &op.path_params {
        let _ = write!(s, ", Path({}): Path<{}>", p.rust, p.ty);
    }
    if !op.query.is_empty() {
        let _ = write!(s, ", Query(query): Query<{name}Query>");
    }
    if !op.headers.is_empty() {
        s.push_str(", headers: HeaderMap");
    }
    if let Some(body) = &op.body {
        let _ = write!(s, ", Json(body): Json<{body}>");
    }
    let _ = writeln!(s, ") -> {name}Response {{");
    for h in &op.headers {
        let _ = writeln!(
            s,
            "    let {} = headers.get({:?}).and_then(|v| v.to_str().ok()).and_then(|v| serde_json::from_value(serde_json::Value::String(v.to_owned())).ok());",
            h.rust, h.name
        );
    }
    let _ = write!(s, "    api.{}({}", snake(&op.id), table.caller_arg);
    for p in &op.path_params {
        let _ = write!(s, ", {}", p.rust);
    }
    if !op.query.is_empty() {
        s.push_str(", query");
    }
    for h in &op.headers {
        let _ = write!(s, ", {}", h.rust);
    }
    if op.body.is_some() {
        s.push_str(", body");
    }
    s.push_str(").await\n}\n\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_typify_and_rust() {
        assert_eq!(type_name("OperationID"), "OperationId");
        assert_eq!(type_name("VPNStatus"), "VpnStatus");
        assert_eq!(type_name("Intent"), "Intent");
        assert_eq!(snake("submitIntent"), "submit_intent");
        assert_eq!(snake("Sw-Delegation"), "sw_delegation");
        assert_eq!(camel("getView"), "GetView");
        assert_eq!(snake("ref"), "r#ref");
    }
}
