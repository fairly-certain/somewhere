//! Real fixture bundles for every matrix surface: a manifest declaring the surface, one Python
//! Bundle Protocol 2 pack that answers it, and an install record, staged as the operator's
//! install leaves them and read back with the host's own `installed::read`.
//!
//! The pack reports what the test must wait on as host requests on its own pipe
//! (`fixture.env` once after hello, `fixture.received` for each surface call), so the tests
//! synchronise on the pack's own frames and never sleep.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_compute::{
    Allocation, Constraints, Factory, Instance, Isolation, Persistence, ProviderKind, Verb,
};
use sw_conformance::bundle_matrix::BundleSurface;
use sw_extensions::installed::{self, Installed};
use sw_extensions::manifest::Manifest;
use sw_kernel_types::{ProviderClass, SchemaDoc};

/// How the pack answers its surface's calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Answer,
    /// Answers after this many milliseconds, without blocking its other calls.
    Slow(u64),
    /// Never answers a surface call.
    Hang,
    /// Never answers its first `n` surface calls, then answers every later one.
    HangFirst(u64),
}

/// The role or provider kind each surface's fixture declares.
pub(crate) fn kind(surface: BundleSurface) -> &'static str {
    match surface {
        BundleSurface::Ticket => "fx-tickets",
        BundleSurface::Code => "fx-git",
        BundleSurface::Registry => "fx-registry",
        BundleSurface::Ingress => "fx-ingress",
        BundleSurface::Network => "fx-net",
        BundleSurface::Compute => "fx-compute",
        BundleSurface::Capability => "fx-capability",
    }
}

/// The bundle ID of each surface's fixture.
pub(crate) fn bundle_id(surface: BundleSurface) -> String {
    format!("fx-{}", surface.name())
}

/// The capability the module-invoke surfaces provide.
pub(crate) fn capability(surface: BundleSurface) -> String {
    format!("fx.{}.read.v1", surface.name())
}

/// The surface call each fixture answers, as its wire method.
pub(crate) fn call_method(surface: BundleSurface) -> &'static str {
    match surface {
        BundleSurface::Ticket => "ticket.resolve",
        BundleSurface::Code => "code.resolve",
        BundleSurface::Registry => "registry.resolve",
        BundleSurface::Ingress => "ingress.inspect",
        BundleSurface::Compute => "inventory.observe",
        BundleSurface::Network | BundleSurface::Capability => "invoke",
    }
}

fn schema(value: &Value) -> String {
    match SchemaDoc::parse(&value.to_string()) {
        Ok(doc) => doc.digest().to_string(),
        Err(e) => panic!("schema {value}: {e}"),
    }
}

/// The compute fixture's provider kind, read back as the daemon reads it.
pub(crate) fn compute_factory() -> Factory {
    Factory {
        kind: ProviderKind::new(kind(BundleSurface::Compute)).expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: [Verb::Inventory].into(),
        constraints: Constraints {
            architectures: vec!["amd64".into(), "arm64".into()],
            isolation: Isolation::Container,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        class: ProviderClass::EvidenceOnly,
        build: Arc::new(|factory, config, _deps| Ok(Instance::new(config.id.clone(), factory))),
    }
}

fn compute_role() -> sw_bundle::Role {
    sw_bundle::Role {
        bundle: bundle_id(BundleSurface::Compute),
        version: "0.1.0".into(),
        publisher: "fx".into(),
        platforms: vec!["any".into()],
        narrowing: Default::default(),
        sockets: Vec::new(),
        ready: Vec::new(),
        economics: false,
        file_transfer: false,
        tty_attach: false,
        sealed: sw_bundle::Sealed {
            pointers: Vec::new(),
            pattern: ".".into(),
        },
        in_flight: 2,
        resources: Default::default(),
        destinations: Vec::new(),
    }
}

fn provided(surface: BundleSurface, object: &str) -> Value {
    json!({
        "capability": capability(surface),
        "summary": format!("Read the {} fixture.", surface.name()),
        "effect": "repeatable_read",
        "concurrency": "none",
        "leases": [],
        "when_busy": "reject",
        "cancellation": ["before_effect", "during_effect"],
        "steerable": [],
        "callers": ["tool"],
        "schema_in": object,
        "schema_out": object,
        "error_schema": object,
        "max_result_bytes": 65536,
        "timeout_seconds": 30,
        "selection": {"use_when": "Conformance fixture."},
        "prerequisites": [],
        "examples": [{"arguments": {}}],
        "presentation": {"form": "schema", "renderer": null}
    })
}

/// The surface's manifest and its schemas document.
pub(crate) fn manifest(surface: BundleSurface) -> (Value, BTreeMap<String, Value>) {
    if surface == BundleSurface::Compute {
        return sw_bundle::role::manifest(&compute_factory(), &compute_role());
    }
    let object = json!({"type": "object"});
    let digest = schema(&object);
    let schemas = BTreeMap::from([(digest.clone(), object)]);
    let mut doc = json!({
        "bundle": bundle_id(surface),
        "version": "0.1.0",
        "publisher": "fx",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["any"],
        "configuration": digest,
        "limits": {"in_flight": 2},
        "provides": [], "requires": [], "optional": [], "secrets": [],
        "network": [], "devices": [], "permissions": [],
        "required_host_features": ["multi_role"],
        // A non-empty host permission makes the bundle Context-isolated.
        "host_permissions": {"views": ["claims"], "capabilities": []},
    });
    let k = kind(surface);
    let evidence = "evidence_only";
    match surface {
        BundleSurface::Ticket => {
            doc["ticket_role"] =
                json!({"kind": k, "verbs": ["read", "resolve"], "class": evidence});
        }
        BundleSurface::Code => {
            doc["code_role"] = json!({"kind": k, "verbs": ["resolve"], "class": evidence});
        }
        BundleSurface::Registry => {
            doc["registry_role"] = json!({"kind": k, "verbs": ["resolve"], "class": evidence});
        }
        BundleSurface::Ingress => {
            doc["ingress_role"] =
                json!({"kind": k, "verbs": ["inspect"], "class": evidence, "scopes": ["tailnet"]});
        }
        BundleSurface::Network => {
            doc["required_host_features"] = json!(["network_role"]);
            doc["network_role"] = json!({
                "kind": k,
                "verbs": ["inspect", "establish", "verify", "release", "lookup"],
                "class": evidence,
                "uses": [],
                "carries": {"protocols": ["tcp"], "dns": ["private"]},
                "owns": ["fx-iface"],
                "offers": []
            });
            doc["provides"] = json!([provided(surface, &digest)]);
        }
        BundleSurface::Capability => {
            doc["required_host_features"] = json!([]);
            doc["provides"] = json!([provided(surface, &digest)]);
        }
        BundleSurface::Compute => unreachable!("built from the provider role above"),
    }
    (doc, schemas)
}

/// What `hello` names beside the protocol, digest and capabilities.
fn hello_extra(surface: BundleSurface) -> Value {
    let k = kind(surface);
    match surface {
        BundleSurface::Ticket => json!({"ticket_role": {"kind": k, "verbs": ["read", "resolve"]}}),
        BundleSurface::Code => json!({"code_role": {"kind": k, "verbs": ["resolve"]}}),
        BundleSurface::Registry => json!({"registry_role": {"kind": k, "verbs": ["resolve"]}}),
        BundleSurface::Ingress => json!({"ingress_role": {"kind": k, "verbs": ["inspect"]}}),
        BundleSurface::Compute => json!({"provider": {"kind": k, "verbs": ["inventory"]}}),
        BundleSurface::Network | BundleSurface::Capability => json!({}),
    }
}

/// The pack: one Python process that serves the surface's call per `mode`, labelling every
/// answer with `label` so a test can tell which Generation answered.
pub(crate) fn script(surface: BundleSurface, digest: &str, label: &str, mode: Mode) -> Vec<u8> {
    let capabilities = match surface {
        BundleSurface::Network | BundleSurface::Capability => json!([capability(surface)]),
        _ => json!([]),
    };
    let (mode_name, delay_ms, hang_first) = match mode {
        Mode::Answer => ("answer", 0, 0),
        Mode::Slow(ms) => ("slow", ms, 0),
        Mode::Hang => ("hang", 0, 0),
        Mode::HangFirst(n) => ("hang_first", 0, n),
    };
    format!(
        r#"#!/usr/bin/env python3
import json, os, sys, threading
DIGEST = {digest:?}
LABEL = {label:?}
KIND = {kind:?}
MODE = {mode_name:?}
DELAY = {delay_ms} / 1000.0
HANG_FIRST = {hang_first}
SEEN = [0]
CAPS = json.loads({caps:?})
EXTRA = json.loads({extra:?})
SURFACE_CALL = {call:?}
LOCK = threading.Lock()
ASKED = [10000000]
def send(obj):
    with LOCK:
        sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
        sys.stdout.flush()
def ask(method, params):
    ASKED[0] += 1
    send({{"jsonrpc": "2.0", "id": ASKED[0], "method": method, "params": params}})
def answer(req_id, method, params):
    url = "https://fixture.invalid/" + LABEL
    if method == "ticket.resolve":
        res = {{"ticket": {{"source": KIND, "id": "FX-1", "canonical_key": KIND + ":FX-1", "web_url": url}}}}
    elif method == "code.resolve":
        res = {{"repository": {{"repository": "fx/repo", "https_url": url, "ssh_url": "git@fixture.invalid:fx/repo", "default_branch": "main", "web_url": url}}}}
    elif method == "registry.resolve":
        res = {{"artifact": {{"name": params.get("name", "fx"), "version": params.get("version", "1"), "digest": "sha256:" + "0" * 64, "url": url}}}}
    elif method == "ingress.inspect":
        res = {{"exposures": [{{"share_id": LABEL, "owner_attempt": "fx", "kind": KIND, "url": url, "scope": "tailnet"}}]}}
    elif method == "inventory.observe":
        res = {{"resources": [{{"id": LABEL, "name": LABEL, "generation": 1, "state": "running", "state_kind": "running", "platform": {{"os": "linux", "arch": "amd64"}}, "memory_mib": 64, "actions": [], "metadata": {{}}}}], "coverage": [{{"scope": "inventory", "status": "checked", "complete": True}}], "not_modified": False}}
    else:
        res = {{"label": LABEL, "context": params.get("context")}}
    send({{"jsonrpc": "2.0", "id": req_id, "result": res}})
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    req_id = msg.get("id")
    if method is None or req_id is None:
        continue
    params = msg.get("params") or {{}}
    if method == "hello":
        res = {{"protocol": 2, "bundle": DIGEST, "capabilities": CAPS}}
        res.update(EXTRA)
        send({{"jsonrpc": "2.0", "id": req_id, "result": res}})
        ask("fixture.env", {{"keys": sorted(os.environ.keys())}})
    elif method == "probe":
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"ready": True}}}})
    elif method == "instance.configure":
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}})
    elif method == SURFACE_CALL:
        SEEN[0] += 1
        ask("fixture.received", {{"method": method, "context": params.get("context")}})
        if MODE == "answer" or (MODE == "hang_first" and SEEN[0] > HANG_FIRST):
            answer(req_id, method, params)
        elif MODE == "slow":
            threading.Timer(DELAY, answer, (req_id, method, params)).start()
    elif method == "cancel":
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}})
    else:
        send({{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32601, "message": "unknown " + method}}}})
"#,
        kind = kind(surface),
        caps = capabilities.to_string(),
        extra = hello_extra(surface).to_string(),
        call = call_method(surface),
    )
    .into_bytes()
}

/// What an install record says beyond the executable's digest.
#[derive(Debug, Clone, Default)]
pub(crate) struct Record {
    /// The signer the record names: every start then checks `bundle.sig` (K4).
    pub(crate) signer: Option<&'static str>,
    /// The text of `bundle.sig`, when one is written.
    pub(crate) signature: Option<&'static str>,
}

/// One staged fixture: the host's own reading of it and its label.
#[derive(Debug, Clone)]
pub(crate) struct Staged {
    pub(crate) installed: Installed,
    pub(crate) label: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Stages `surface`'s fixture under `root/<name>` serving per `mode`, and reads it back.
pub(crate) fn stage(
    root: &Path,
    surface: BundleSurface,
    name: &str,
    mode: Mode,
    record: &Record,
) -> Staged {
    let dir: PathBuf = root.join(name);
    std::fs::create_dir_all(&dir).expect("bundle dir");
    let (doc, schemas) = manifest(surface);
    let manifest_text = serde_json::to_string_pretty(&doc).expect("manifest");
    let schemas_text = serde_json::to_string_pretty(&schemas).expect("schemas");
    let read = Manifest::read(&manifest_text, &schemas)
        .unwrap_or_else(|e| panic!("{} fixture manifest: {e}", surface.name()));
    let exe = script(surface, &read.digest.to_string(), name, mode);
    let exe_name = bundle_id(surface);
    std::fs::write(dir.join(installed::MANIFEST), &manifest_text).expect("manifest.json");
    std::fs::write(dir.join(installed::SCHEMAS), &schemas_text).expect("schemas.json");
    std::fs::write(dir.join(&exe_name), &exe).expect("executable");
    std::fs::set_permissions(dir.join(&exe_name), std::fs::Permissions::from_mode(0o755))
        .expect("chmod");
    let mut install =
        json!({"executable": exe_name, "executable_sha256": sha256_hex(&exe), "trust": "trusted"});
    if let Some(signer) = record.signer {
        install["signer"] = json!(signer);
    }
    std::fs::write(dir.join(installed::INSTALL), install.to_string()).expect("install.json");
    if let Some(sig) = record.signature {
        std::fs::write(dir.join(sw_extensions::signature::SIGNATURE), sig).expect("bundle.sig");
    }
    let installed =
        installed::read(&dir).unwrap_or_else(|e| panic!("{} fixture install: {e}", surface.name()));
    Staged {
        installed,
        label: name.to_owned(),
    }
}

/// Overwrites the staged executable after its install record pinned the original digest.
pub(crate) fn tamper(staged: &Staged) {
    std::fs::write(&staged.installed.executable, b"#!/bin/sh\necho tampered\n").expect("tamper");
}
