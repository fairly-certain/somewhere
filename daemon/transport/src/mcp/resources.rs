//! `resources/list`, `resources/templates/list` and `resources/read`: each View as
//! `sw://views/<name>` with its arguments as query parameters, and evidence as
//! `sw://evidence/<ref>` with its selector and cursor. A read is the same read
//! `GET /v1/views/{name}` makes, recorded on a delegated run's grant.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use sw_kernel::{Budget, Code, Continuation, OperationId, Refusal};

use super::{Mcp, Request, RpcError, core_error, not_found};
use crate::context::ExplicitContext;
use crate::views;

const VIEWS: &str = "sw://views/";
const EVIDENCE: &str = "sw://evidence/";

/// Percent-decodes a URI's path component.
fn unescape(text: &str) -> Result<String, RpcError> {
    percent_encoding::percent_decode_str(text)
        .decode_utf8()
        .map(std::borrow::Cow::into_owned)
        .map_err(|_| RpcError::invalid(format!("{text:?} is not UTF-8 once decoded")))
}

/// A URI's query as name and value pairs.
fn query(text: &str) -> BTreeMap<String, String> {
    form_urlencoded::parse(text.as_bytes())
        .into_owned()
        .collect()
}

impl Mcp {
    /// The Views this daemon serves, each with the arguments it requires, as the kernel
    /// and the families' packets declare them.
    pub(super) async fn views(&self) -> Result<Vec<(String, Option<String>)>, RpcError> {
        let names = self.daemon.views().await.map_err(|e| core_error(&e))?;
        let arguments = self
            .daemon
            .view_arguments()
            .await
            .map_err(|e| core_error(&e))?;
        Ok(names
            .into_iter()
            .map(|name| {
                let required = arguments.iter().find(|(v, _)| *v == name).map(|(_, args)| {
                    args.iter()
                        .map(|a| format!("{}={}", a.name, a.form))
                        .collect::<Vec<_>>()
                        .join(" and ")
                });
                (name, required)
            })
            .collect())
    }

    /// The Views a refusal names, so a read of one that does not exist says which do.
    pub(super) async fn which(&self) -> String {
        match self.views().await {
            Ok(views) => {
                let plain: Vec<String> = views
                    .iter()
                    .filter(|(_, r)| r.is_none())
                    .map(|(n, _)| n.clone())
                    .collect();
                let taking: Vec<String> = views
                    .iter()
                    .filter_map(|(n, r)| r.as_ref().map(|r| format!("{n} takes {r}")))
                    .collect();
                format!("The Views are {}; {}.", plain.join(", "), taking.join("; "))
            }
            Err(_) => "resources/list names the Views.".into(),
        }
    }

    /// `resources/list`: the Views that take no argument.
    pub(crate) async fn list_resources(&self) -> Result<Value, RpcError> {
        let resources: Vec<Value> = self
            .views()
            .await?
            .into_iter()
            .filter(|(_, required)| required.is_none())
            .map(|(name, _)| {
                json!({
                    "uri": format!("{VIEWS}{name}"), "name": name,
                    "title": format!("The {name} View"), "mimeType": "application/json",
                })
            })
            .collect();
        Ok(json!({
            "resultType": "complete", "resources": resources, "ttlMs": 0,
            "cacheScope": "private", "_meta": self.meta(Map::new()),
        }))
    }

    /// `resources/templates/list`: any View with its arguments, and evidence by reference.
    pub(crate) async fn list_templates(&self) -> Result<Value, RpcError> {
        let required: Vec<String> = self
            .views()
            .await?
            .into_iter()
            .filter_map(|(view, form)| Some(format!("{view} takes {}", form?)))
            .collect();
        Ok(json!({
            "resultType": "complete",
            "resourceTemplates": [
                {
                    "uriTemplate": format!("{VIEWS}{{name}}{{?operation,format,subject,machine,root,depth,type,ref,order,after_seq,before_seq,states,limit,terms,domain,target,capability,cursor,rows,bytes}}"),
                    "name": "view",
                    "description": format!(
                        "A named View within the agent budget. {}. The registry takes terms, domain, target or capability. A cut View names the cursor to read on from in its omissions.",
                        required.join("; ")
                    ),
                    "mimeType": "application/json",
                },
                {
                    "uriTemplate": format!("{EVIDENCE}{{ref}}{{?selector,cursor}}"),
                    "name": "evidence",
                    "description": "One evidence reference at a selector, decided as a transfer to the caller before anything is read.",
                    "mimeType": "application/json",
                },
            ],
            "ttlMs": 0,
            "cacheScope": "private",
            "_meta": self.meta(Map::new()),
        }))
    }

    /// The read a `sw://` URI names, validating any `_context`/`context` parameter against
    /// `explicit_context` and the daemon's configured Context allow-list.
    pub(super) fn parse(
        &self,
        uri: &str,
        explicit_context: &ExplicitContext,
    ) -> Result<views::Query, RpcError> {
        let (rest, text) = uri.split_once('?').unwrap_or((uri, ""));
        let mut arguments = query(text);
        let ctx_arg = arguments.remove("_context");
        let ctx_plain = arguments.remove("context");
        let raw_ctx = match (ctx_arg, ctx_plain) {
            (Some(a), Some(b)) => {
                let ca =
                    crate::context::parse_context(&a).map_err(|r| RpcError::invalid_refusal(&r))?;
                let cb =
                    crate::context::parse_context(&b).map_err(|r| RpcError::invalid_refusal(&r))?;
                if ca != cb {
                    let refusal = Refusal::new(
                        Code::Failed,
                        crate::context::SW_REQUEST_CONTEXT,
                        format!("conflicting context arguments: _context={a:?} and context={b:?}"),
                    );
                    return Err(RpcError::invalid_refusal(&refusal));
                }
                Some(a)
            }
            (Some(raw), None) | (None, Some(raw)) => Some(raw),
            (None, None) => None,
        };
        let allowed = self.allowed_contexts();
        let (context, _) = crate::context::resolve_and_validate_context(
            explicit_context,
            raw_ctx.as_deref(),
            None,
            allowed.as_deref(),
        )
        .map_err(|refusal| RpcError::invalid_refusal(&refusal))?;
        let mut budget = Budget {
            rows: Some(100),
            bytes: Some(8 << 10),
        };
        let mut explicit_bytes = false;
        for (name, into) in [("rows", &mut budget.rows), ("bytes", &mut budget.bytes)] {
            if let Some(value) = arguments.remove(name) {
                let n: usize = value.parse().ok().filter(|n| *n > 0).ok_or_else(|| {
                    RpcError::invalid(format!("{name} is a positive whole number"))
                })?;
                *into = Some(n);
                if name == "bytes" {
                    explicit_bytes = true;
                }
            }
        }
        // The providers View holds a small fixed set of configured provider instances whose
        // economics and tier tables exceed 8 KiB once several profiles are configured; give it
        // a 32 KiB default budget unless the caller named bytes explicitly so agents read all
        // configured providers in one round-trip without pagination.
        if !explicit_bytes && rest.strip_prefix(VIEWS) == Some("providers") {
            budget.bytes = Some(32 << 10);
        }
        let offset = match arguments.remove("cursor") {
            None => 0,
            Some(cursor) => cursor.parse::<Continuation>().map(|c| c.offset).map_err(|_| {
                RpcError::invalid(format!(
                    "the cursor {cursor:?} is not a page continuation: pass the omissions' continuation of the page before, <cursor>+<offset>"
                ))
            })?,
        };
        let operation = match arguments.remove("operation") {
            None => None,
            Some(id) => Some(
                id.parse::<OperationId>()
                    .map_err(|e| RpcError::invalid(format!("operation is an op_ ID: {e}")))?,
            ),
        };
        if let Some(reference) = rest.strip_prefix(EVIDENCE) {
            let reference = unescape(reference)?;
            if reference.is_empty() {
                return Err(RpcError::invalid(
                    "the uri names no evidence reference: sw://evidence/<ev_ID>",
                ));
            }
            arguments.insert("ref".into(), reference);
            return Ok(views::Query {
                name: "evidence".into(),
                operation,
                arguments,
                budget,
                offset,
                context,
            });
        }
        let Some(name) = rest.strip_prefix(VIEWS).filter(|n| !n.is_empty()) else {
            return Err(RpcError::invalid(format!(
                "Resource not found: {uri} names no View. Read sw://views/<name>, such as sw://views/machines."
            )));
        };
        Ok(views::Query {
            name: unescape(name)?,
            operation,
            arguments,
            budget,
            offset,
            context,
        })
    }

    /// `resources/read`: a View or evidence, read as the caller.
    pub(crate) async fn read_resource(&self, r: &Request) -> Result<Value, RpcError> {
        let uri = r
            .params
            .get("uri")
            .and_then(Value::as_str)
            .filter(|u| !u.is_empty())
            .ok_or_else(|| RpcError::invalid("resources/read names its uri"))?;
        let read = match self.parse(uri, &r.explicit_context) {
            Ok(read) => read,
            Err(error) => {
                if error
                    .data
                    .as_ref()
                    .and_then(|d| d.get("reason"))
                    .and_then(Value::as_str)
                    == Some(crate::context::SW_REQUEST_CONTEXT.as_str())
                {
                    return Err(error);
                }
                let which = self.which().await;
                return Err(RpcError::invalid(format!("{} {which}", error.message)));
            }
        };
        let read_daemon = read.name == "daemon";
        let view = match self.local.as_ref().filter(|_| read_daemon) {
            Some(local) => self.daemon_view(local, &r.reader, read).await?,
            None => match views::read_with_policy(
                &self.daemon,
                &r.reader,
                read,
                self.local
                    .as_ref()
                    .and_then(crate::server::Transport::readiness),
                self.local
                    .as_ref()
                    .and_then(crate::server::Transport::context_view_policy),
            )
            .await
            {
                Ok(view) => view,
                Err(refusal) => {
                    // The refusal's hint names the Views there are and what each takes.
                    let mut error = not_found(&refusal);
                    if refusal.reason == sw_kernel::reason::SW_VIEW_UNKNOWN
                        || refusal.code == Code::UnknownCapability
                    {
                        error.message = format!("Resource not found: {uri}. {}", error.message);
                    }
                    return Err(error);
                }
            },
        };
        Ok(json!({
            "resultType": "complete",
            "contents": [{"uri": uri, "mimeType": "application/json", "text": view.to_string()}],
            "ttlMs": 0,
            "cacheScope": "private",
            "_meta": self.meta(Map::new()),
        }))
    }
}

impl Mcp {
    /// The `daemon` View, which the transport serves rather than the kernel, recorded on a
    /// delegated run's grant as any other read is.
    pub(super) async fn daemon_view(
        &self,
        local: &crate::server::Transport,
        reader: &views::Reader,
        read: views::Query,
    ) -> Result<Value, RpcError> {
        views::validate_query_arguments(&self.daemon, &read.name, &read.arguments)
            .await
            .map_err(|refusal| RpcError::refused(&refusal))?;
        let view = match local.daemon_view().await {
            crate::routes::GetViewResponse::Status200(view) => {
                serde_json::to_value(view).map_err(|e| super::internal(e.to_string()))?
            }
            crate::routes::GetViewResponse::Status400(body)
            | crate::routes::GetViewResponse::Status413(body)
            | crate::routes::GetViewResponse::Error(_, body) => {
                return Err(RpcError::new(
                    super::CODE_REFUSED,
                    body.error.message.clone(),
                ));
            }
            crate::routes::GetViewResponse::Raw(_) => {
                return Err(super::internal("the daemon View could not be written"));
            }
        };
        if let Some(delegation) = &reader.delegation {
            let cursor = match view
                .get("cursor")
                .and_then(Value::as_str)
                .and_then(|c| c.parse().ok())
            {
                Some(cursor) => cursor,
                None => crate::stream::now(&self.daemon).await,
            };
            views::record(
                &self.daemon,
                reader,
                delegation,
                &read,
                view.to_string().len(),
                cursor,
            )
            .await
            .map_err(|e| RpcError::refused(&e))?;
        }
        Ok(view)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_is_percent_decoded() {
        let q = query("namespace=nspace20&apps=frontend%2Cmis&x=a+b");
        assert_eq!(q["apps"], "frontend,mis");
        assert_eq!(q["x"], "a b");
        assert_eq!(unescape("op%5F1").unwrap(), "op_1");
    }
}
