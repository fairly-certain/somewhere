//! Status, observations, launch history, boot logs, exit status, and guest identity boots.

use std::collections::BTreeMap;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::Uri;
use axum::response::Response;
use axum::routing::get;
use sw_machined_core::protocol::release_status;
use sw_machined_core::wire::{GuestIdentityBootRecord, LaunchAttempt};
use sw_machined_store::{LAUNCH_HISTORY_PAGE_ITEMS, is_hex_id};

use crate::error::{ServerError, ServerResult};
use crate::routes::{json_ok, require_id_or_404};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/status", get(get_status))
        .route("/v1/observations", get(get_observations))
        .route("/v1/launches", get(get_launches))
        .route("/v1/launches/page", get(get_launches_page))
        .route("/v1/launches/{id}/boot-log", get(get_boot_log))
        .route("/v1/launches/{id}/exit-status", get(get_exit_status))
        .route("/v1/guest-identity-boots", get(get_guest_identity_boots))
}

async fn get_status(State(state): State<AppState>) -> ServerResult<Response> {
    let mut status = release_status();
    status.registry_id = Some(state.store.registry_identity().to_owned());
    json_ok(&status)
}

fn parse_single_param_query(
    raw: Option<&str>,
    allowed: &[&str],
) -> ServerResult<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let Some(raw) = raw.filter(|s| !s.is_empty()) else {
        return Ok(out);
    };
    for pair in raw.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(ServerError::bad_request(
                "invalid-observation-machine",
                "invalid query parameter",
            ));
        };
        if !allowed.contains(&k) || out.contains_key(k) {
            return Err(ServerError::bad_request(
                "invalid-observation-machine",
                "unexpected or duplicate query parameter",
            ));
        }
        let decoded = percent_decode(v).ok_or_else(|| {
            ServerError::bad_request("invalid-observation-machine", "invalid query encoding")
        })?;
        out.insert(k.to_owned(), decoded);
    }
    Ok(out)
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hi = hex_val(bytes[i + 1])?;
                let lo = hex_val(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'%' => return None,
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

async fn get_observations(State(state): State<AppState>, uri: Uri) -> ServerResult<Response> {
    let params = parse_single_param_query(uri.query(), &["machine"])?;
    let machine_filter = match params.get("machine") {
        Some(id) => {
            if !is_hex_id(id) {
                return Err(ServerError::bad_request(
                    "invalid-observation-machine",
                    "machine must be one 32-character lowercase hexadecimal machine ID",
                ));
            }
            Some(id.as_str())
        }
        None => None,
    };
    let result = state.observe_machines(machine_filter)?;
    json_ok(&result)
}

async fn get_launches(
    State(state): State<AppState>,
    Query(query): Query<BTreeMap<String, String>>,
) -> ServerResult<Response> {
    let machine = query.get("machine").map(String::as_str);
    if let Some(m) = machine
        && !m.is_empty()
        && !is_hex_id(m)
    {
        return Err(ServerError::bad_request(
            "invalid-launch-history-machine",
            "machine must be one 32-character lowercase hexadecimal machine ID",
        ));
    }
    let items: Vec<LaunchAttempt> = state
        .store
        .list_launches(machine.filter(|m| !m.is_empty()))?;
    json_ok(&items)
}

async fn get_launches_page(
    State(state): State<AppState>,
    Query(query): Query<BTreeMap<String, String>>,
) -> ServerResult<Response> {
    let cursor = query.get("cursor").map(String::as_str).unwrap_or("");
    let machine = query
        .get("machine")
        .map(String::as_str)
        .filter(|m| !m.is_empty());
    let page = state
        .store
        .launches_page(cursor, machine, LAUNCH_HISTORY_PAGE_ITEMS)?;
    json_ok(&page)
}

async fn get_boot_log(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "launch-not-found", "launch attempt not found")?;
    let attempt = state
        .store
        .get_launch_attempt(&id)?
        .ok_or_else(|| ServerError::not_found("launch-not-found", "launch attempt not found"))?;
    let log = state.drivers.launcher.read_boot_log(&attempt)?;
    json_ok(&log)
}

async fn get_exit_status(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "launch-not-found", "launch attempt not found")?;
    let attempt = state
        .store
        .get_launch_attempt(&id)?
        .ok_or_else(|| ServerError::not_found("launch-not-found", "launch attempt not found"))?;
    let exit = state.drivers.launcher.read_exit_status(&attempt)?;
    json_ok(&exit)
}

async fn get_guest_identity_boots(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<GuestIdentityBootRecord> =
        state.list_table_records("guest_identity_boots", "attempt_id")?;
    json_ok(&items)
}
