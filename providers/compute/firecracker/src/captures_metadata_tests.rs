//! Regression tests for W1-R6/R7 Item 3: Firecracker capture restore (`RestoreInto::New`)
//! persists `metadata`, `reap_action`, and `lease_until` across provider reopen and removes them
//! on `Delete`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use serde_json::{Value, json};
use sw_compute::{
    AllocationRequest, CaptureId, CaptureRequest, Clock, Deps, HttpRequest, HttpResponse,
    InstanceConfig, InstanceId, InventoryQuery, ManualClock, OperationContext, ProcessError,
    ProviderKind, ReapAction, RestoreInto, Spec, UnixHttp,
};
use sw_kernel_types::{
    CapabilityName, DaemonId, DaemonIdentity, EffectFuture, OperationId, RestartCount,
};

#[derive(Debug)]
struct FakeCaptureRuntime {
    machines: Mutex<BTreeMap<String, Value>>,
    clones: Mutex<Vec<Value>>,
    captures: Mutex<Vec<Value>>,
}

impl FakeCaptureRuntime {
    fn with_capture(capture_id: &str, gen_id: &str, src_machine_id: &str) -> Arc<Self> {
        let src_machine = json!({
            "id": src_machine_id,
            "created_at": "2026-11-28T09:00:00Z",
            "architecture": "amd64",
            "guest_user": "dev",
            "spec": {"name": "src-box", "memory_mib": 4096, "cpus": 4}
        });
        let cap = json!({
            "id": capture_id,
            "name": "forge/local/src-box",
            "stage": "ready",
            "machine_id": src_machine_id,
            "generation_id": gen_id,
            "request_id": "11111111111111111111111111111111",
            "created_at": "2026-11-28T09:05:00Z",
            "updated_at": "2026-11-28T09:05:00Z"
        });
        let mut machines = BTreeMap::new();
        machines.insert(
            "src-box".into(),
            json!({"machine": src_machine, "state": "stopped", "desired": "stopped"}),
        );
        Arc::new(Self {
            machines: Mutex::new(machines),
            clones: Mutex::new(Vec::new()),
            captures: Mutex::new(vec![cap]),
        })
    }
}

impl UnixHttp for FakeCaptureRuntime {
    fn request<'a>(
        &'a self,
        req: HttpRequest,
    ) -> EffectFuture<'a, Result<HttpResponse, ProcessError>> {
        let ok = |v: Value| HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: serde_json::to_vec(&v).unwrap(),
        };
        let resp = match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1/status") => ok(json!({
                "protocol": 1,
                "registry_schema": 72,
                "registry_id": "reg01",
                "capabilities": [
                    "machine-observations",
                    "complete-generation-clones",
                    "cold-machine-lifecycle",
                    "paged-launch-history",
                    "machine-captures",
                    "disk-generation-retirement",
                    "broker-channels"
                ]
            })),
            ("GET", "/v1/observations") => {
                let machines: Vec<Value> =
                    self.machines.lock().unwrap().values().cloned().collect();
                ok(json!({
                    "started_at": "2026-11-28T10:00:00Z",
                    "completed_at": "2026-11-28T10:00:00Z",
                    "machines": machines
                }))
            }
            ("GET", "/v1/generation-clones") => ok(json!(self.clones.lock().unwrap().clone())),
            ("GET", "/v1/captures") => ok(json!(self.captures.lock().unwrap().clone())),
            ("POST", "/v1/generation-clones") => {
                let body: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let name = body["name"].as_str().unwrap().to_owned();
                let gen_id = body["generation_id"].as_str().unwrap().to_owned();
                let req_id = body["request_id"].as_str().unwrap().to_owned();
                let machine = json!({
                    "id": "22222222222222222222222222222222",
                    "created_at": "2026-11-28T10:00:00Z",
                    "architecture": "amd64",
                    "guest_user": "dev",
                    "spec": {
                        "name": name,
                        "memory_mib": body["memory_mib"],
                        "cpus": body["cpus"],
                        "purpose": "generation-clone"
                    }
                });
                let clone = json!({
                    "id": "33333333333333333333333333333333",
                    "stage": "ready",
                    "publication_id": "",
                    "candidate_id": "",
                    "source": {
                        "id": gen_id,
                        "machine": {
                            "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            "created_at": "2026-11-28T09:00:00Z",
                            "architecture": "amd64",
                            "spec": {"name": "src-box", "image_sha256": ""}
                        },
                        "layout": {
                            "id": "layout-1",
                            "machine_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            "actor_uid": 1000,
                            "request_id": req_id,
                            "storage": {"layout": 2, "machine_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "volumes": []},
                            "published_at": "2026-11-28T09:00:00Z"
                        },
                        "actor_uid": 1000,
                        "request_id": req_id,
                        "stage": "ready",
                        "snapshots": [],
                        "created_at": "2026-11-28T09:00:00Z",
                        "updated_at": "2026-11-28T09:00:00Z"
                    },
                    "machine": machine,
                    "request": {"request_id": req_id}
                });
                self.clones.lock().unwrap().push(clone.clone());
                self.machines.lock().unwrap().insert(
                    name,
                    json!({"machine": machine, "state": "stopped", "desired": "stopped"}),
                );
                ok(clone)
            }
            ("POST", path) if path.ends_with("/destroy") => {
                let body: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let req_id = body["request_id"].as_str().unwrap().to_owned();
                let target_id = path
                    .strip_prefix("/v1/machines/")
                    .and_then(|rest| rest.strip_suffix("/destroy"))
                    .unwrap_or("");
                let mut machines = self.machines.lock().unwrap();
                let key = machines
                    .iter()
                    .find_map(|(k, v)| {
                        (v["machine"]["id"].as_str() == Some(target_id)).then(|| k.clone())
                    })
                    .expect("destroyed machine exists");
                let removed = machines.remove(&key).unwrap();
                ok(json!({
                    "retirement": {
                        "machine": removed["machine"],
                        "request_id": req_id
                    },
                    "force": false
                }))
            }
            _ => HttpResponse {
                status: 404,
                headers: Vec::new(),
                body: serde_json::to_vec(&json!({"code": "not-found", "message": req.path}))
                    .unwrap(),
            },
        };
        Box::pin(async move { Ok(resp) })
    }
}

fn block<T>(fut: impl std::future::Future<Output = T>) -> T {
    let mut fut = std::pin::pin!(fut);
    match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("unexpected pending future"),
    }
}

#[test]
fn restore_into_new_metadata_survives_provider_reopen_and_clears_on_delete() {
    use std::io::Write;
    let dir = std::env::temp_dir().join(format!("forge-fc-meta-r7-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let socket = dir.join("api.sock");
    let meta_path = dir.join("fc-meta.json");
    let clock = Arc::new(ManualClock::new("2026-11-28T10:00:00Z".parse().unwrap()));
    let cap_id = "cccccccccccccccccccccccccccccccc";
    let gen_id = "gggggggggggggggggggggggggggggggg";
    let src_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let runtime = FakeCaptureRuntime::with_capture(cap_id, gen_id, src_id);

    let fac = crate::factory_with_persist(Arc::new(|path, bytes| {
        let tmp = path.with_extension("json.tmp");
        let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }))
    .expect("factory");
    let config = InstanceConfig {
        id: InstanceId::new("local").unwrap(),
        kind: ProviderKind::new(crate::KIND).unwrap(),
        configuration: json!({
            "socket": socket.display().to_string(),
            "metadata_path": meta_path.display().to_string(),
            "imported_machine_ids": [src_id]
        }),
    };
    let deps = Deps {
        clock: clock.clone(),
        process: None,
        http: Some(runtime.clone()),
        secrets: None,
    };

    // 1. Build first Instance, run RestoreInto::New, verify metadata, then drop the Instance.
    let first = (fac.build)(&fac, &config, &deps).expect("build first instance");
    let op = OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(clock.now(), 7),
            RestartCount::ZERO,
            1,
        ),
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("machine.fork.v1").unwrap(),
        None,
    );
    let lease_until: jiff::Timestamp = "2026-11-28T12:00:00Z".parse().unwrap();
    let req = CaptureRequest::Restore {
        capture: CaptureId(cap_id.to_owned()),
        into: RestoreInto::New {
            name: "forked-box".into(),
            spec: Spec::default(),
            metadata: BTreeMap::from([
                ("sw.context".into(), "acme".into()),
                ("team".into(), "core".into()),
            ]),
            reap_action: Some(ReapAction::Delete),
            lease_until: Some(lease_until),
        },
    };
    let receipt = block(first.captures.as_ref().unwrap().apply(&op, req)).expect("restore");
    let expected_meta = BTreeMap::from([
        ("sw.context".into(), "acme".into()),
        ("team".into(), "core".into()),
        ("sw.reap_action".into(), "delete".into()),
        ("sw.lease_until".into(), "2026-11-28T12:00:00Z".into()),
    ]);
    assert_eq!(receipt.resource.metadata, expected_meta);
    let restored_id = receipt.resource.id.clone();
    let restored_gen = receipt.resource.generation;
    drop(first);

    // 2. Construct a brand-new Instance from the same config: metadata MUST survive reopen!
    let reopened = (fac.build)(&fac, &config, &deps).expect("build reopened instance");
    let inv = block(
        reopened
            .inventory
            .as_ref()
            .unwrap()
            .observe(InventoryQuery {
                names: vec!["forked-box".into()],
                ..InventoryQuery::default()
            }),
    )
    .expect("reopened inventory observe");
    assert_eq!(inv.resources.len(), 1);
    assert_eq!(
        inv.resources[0].metadata, expected_meta,
        "RestoreInto::New metadata must survive Firecracker provider reopen"
    );

    // 3. Delete the machine and reopen again: metadata MUST disappear from disk and memory!
    let del_op = OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(clock.now(), 8),
            RestartCount::ZERO,
            1,
        ),
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("machine.delete.v1").unwrap(),
        None,
    );
    let alloc = reopened.allocator.as_ref().unwrap();
    let del_plan = alloc
        .plan(AllocationRequest::Delete {
            id: restored_id,
            generation: restored_gen,
        })
        .expect("plan delete");
    block(alloc.apply(&del_op, del_plan)).expect("delete restored machine");
    drop(reopened);

    // Re-insert a fresh machine of the same name at runtime and reopen provider: zero stale metadata!
    let fresh_machine = json!({
        "id": "44444444444444444444444444444444",
        "created_at": "2026-11-28T10:30:00Z",
        "architecture": "amd64",
        "guest_user": "dev",
        "spec": {
            "name": "forked-box",
            "memory_mib": 2048,
            "cpus": 2,
            "purpose": "generation-clone"
        }
    });
    runtime.machines.lock().unwrap().insert(
        "forked-box".into(),
        json!({
            "machine": fresh_machine,
            "state": "stopped",
            "desired": "stopped"
        }),
    );
    runtime.clones.lock().unwrap().push(json!({
        "id": "55555555555555555555555555555555",
        "stage": "ready",
        "publication_id": "",
        "candidate_id": "",
        "source": {
            "id": gen_id,
            "machine": {
                "id": src_id,
                "created_at": "2026-11-28T09:00:00Z",
                "architecture": "amd64",
                "spec": {"name": "src-box", "image_sha256": ""}
            },
            "layout": {
                "id": "layout-1",
                "machine_id": src_id,
                "actor_uid": 1000,
                "request_id": "req-1",
                "storage": {"layout": 2, "machine_id": src_id, "volumes": []},
                "published_at": "2026-11-28T09:00:00Z"
            },
            "actor_uid": 1000,
            "request_id": "req-1",
            "stage": "ready",
            "snapshots": [],
            "created_at": "2026-11-28T09:00:00Z",
            "updated_at": "2026-11-28T09:00:00Z"
        },
        "machine": fresh_machine,
        "request": {"request_id": "99999999999999999999999999999999"}
    }));
    let after_delete = (fac.build)(&fac, &config, &deps).expect("build after delete");
    let inv_after = block(
        after_delete
            .inventory
            .as_ref()
            .unwrap()
            .observe(InventoryQuery {
                names: vec!["forked-box".into()],
                ..InventoryQuery::default()
            }),
    )
    .expect("observe after delete");
    assert_eq!(inv_after.resources.len(), 1);
    assert!(
        inv_after.resources[0].metadata.is_empty(),
        "deleted machine metadata must be removed on disk and never reappear after reopen: {:?}",
        inv_after.resources[0].metadata
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reconcile_delete_purges_stale_sidecar_and_machine_id_blocks_name_reuse_leak() {
    use std::io::Write;
    let dir = std::env::temp_dir().join(format!("forge-fc-meta-r8-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let socket = dir.join("api.sock");
    let meta_path = dir.join("fc-meta.json");
    let clock = Arc::new(ManualClock::new("2026-11-28T10:00:00Z".parse().unwrap()));
    let cap_id = "cccccccccccccccccccccccccccccccc";
    let gen_id = "gggggggggggggggggggggggggggggggg";
    let src_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let runtime = FakeCaptureRuntime::with_capture(cap_id, gen_id, src_id);

    let fac = crate::factory_with_persist(Arc::new(|path, bytes| {
        let tmp = path.with_extension("json.tmp");
        let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }))
    .expect("factory");
    let config = InstanceConfig {
        id: InstanceId::new("local").unwrap(),
        kind: ProviderKind::new(crate::KIND).unwrap(),
        configuration: json!({
            "socket": socket.display().to_string(),
            "metadata_path": meta_path.display().to_string(),
            "imported_machine_ids": [src_id]
        }),
    };
    let deps = Deps {
        clock: clock.clone(),
        process: None,
        http: Some(runtime.clone()),
        secrets: None,
    };

    let first = (fac.build)(&fac, &config, &deps).expect("build first");
    let op = OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(clock.now(), 17),
            RestartCount::ZERO,
            1,
        ),
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("machine.fork.v1").unwrap(),
        None,
    );
    let receipt = block(first.captures.as_ref().unwrap().apply(
        &op,
        CaptureRequest::Restore {
            capture: CaptureId(cap_id.to_owned()),
            into: RestoreInto::New {
                name: "crash-box".into(),
                spec: Spec::default(),
                metadata: BTreeMap::from([("sw.context".into(), "acme".into())]),
                reap_action: Some(ReapAction::Delete),
                lease_until: None,
            },
        },
    ))
    .expect("restore crash-box");
    let old_id = receipt.resource.id.clone();
    let old_gen = receipt.resource.generation;
    assert_eq!(
        receipt
            .resource
            .metadata
            .get("sw.context")
            .map(String::as_str),
        Some("acme")
    );
    drop(first);

    // Simulate crash AFTER runtime.destroy and BEFORE forget_machine_metadata:
    // sidecar on disk STILL holds "crash-box" bound to old machine_id (2222...),
    // while a brand-new VM reuses the name "crash-box" with a new machine_id (6666...)!
    assert!(
        std::fs::read_to_string(&meta_path)
            .expect("sidecar exists")
            .contains("crash-box")
    );
    let replacement_machine = json!({
        "id": "66666666666666666666666666666666",
        "created_at": "2026-11-28T10:30:00Z",
        "architecture": "amd64",
        "guest_user": "dev",
        "spec": {
            "name": "crash-box",
            "memory_mib": 2048,
            "cpus": 2,
            "purpose": "generation-clone"
        }
    });
    runtime.machines.lock().unwrap().insert(
        "crash-box".into(),
        json!({
            "machine": replacement_machine,
            "state": "stopped",
            "desired": "stopped"
        }),
    );
    runtime.clones.lock().unwrap().clear();
    runtime.clones.lock().unwrap().push(json!({
        "id": "77777777777777777777777777777777",
        "stage": "ready",
        "publication_id": "",
        "candidate_id": "",
        "source": {
            "id": gen_id,
            "machine": {
                "id": src_id,
                "created_at": "2026-11-28T09:00:00Z",
                "architecture": "amd64",
                "spec": {"name": "src-box", "image_sha256": ""}
            },
            "layout": {
                "id": "layout-1",
                "machine_id": src_id,
                "actor_uid": 1000,
                "request_id": "req-1",
                "storage": {"layout": 2, "machine_id": src_id, "volumes": []},
                "published_at": "2026-11-28T09:00:00Z"
            },
            "actor_uid": 1000,
            "request_id": "req-1",
            "stage": "ready",
            "snapshots": [],
            "created_at": "2026-11-28T09:00:00Z",
            "updated_at": "2026-11-28T09:00:00Z"
        },
        "machine": replacement_machine,
        "request": {"request_id": "88888888888888888888888888888888"}
    }));

    // 1. Even BEFORE reconcile_allocation runs, a new VM reusing "crash-box" with a new
    //    machine.id MUST NOT inherit the dead VM's metadata!
    let reopened = (fac.build)(&fac, &config, &deps).expect("reopen after crash");
    let inv = block(
        reopened
            .inventory
            .as_ref()
            .unwrap()
            .observe(InventoryQuery {
                names: vec!["crash-box".into()],
                ..InventoryQuery::default()
            }),
    )
    .expect("observe replacement");
    assert_eq!(inv.resources.len(), 1);
    assert!(
        inv.resources[0].metadata.is_empty(),
        "replacement VM with new machine_id must NEVER inherit dead VM metadata: {:?}",
        inv.resources[0].metadata
    );

    // 2. reconcile(Delete) for the old generation when replacement exists purges
    //    the stale old-machine_id sidecar from disk!
    let del_op = OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(clock.now(), 18),
            RestartCount::ZERO,
            1,
        ),
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("machine.delete.v1").unwrap(),
        None,
    );
    let lookup = del_op.lookup();
    let disp_replaced = block(reopened.allocator.as_ref().unwrap().reconcile(
        &lookup,
        &AllocationRequest::Delete {
            id: old_id.clone(),
            generation: old_gen,
        },
    ))
    .expect("reconcile replaced");
    assert!(matches!(
        disp_replaced,
        sw_kernel_types::Disposition::Completed { .. }
    ));
    assert!(
        !std::fs::read_to_string(&meta_path)
            .expect("sidecar after replaced reconcile")
            .contains("crash-box"),
        "reconcile(Delete) on replaced generation must purge stale sidecar"
    );

    // 3. Re-seed a stale sidecar, remove the VM completely (`None` branch), and verify
    //    reconcile(Delete) purges it from disk!
    std::fs::write(
        &meta_path,
        r#"{"crash-box":{"machine_id":"22222222222222222222222222222222","metadata":{"sw.context":"acme"}}}"#,
    )
    .expect("re-seed stale sidecar");
    runtime.machines.lock().unwrap().remove("crash-box");
    runtime.clones.lock().unwrap().clear();
    let reopened2 = (fac.build)(&fac, &config, &deps).expect("reopen absent");
    let disp_absent = block(reopened2.allocator.as_ref().unwrap().reconcile(
        &lookup,
        &AllocationRequest::Delete {
            id: old_id,
            generation: old_gen,
        },
    ))
    .expect("reconcile absent");
    assert!(matches!(
        disp_absent,
        sw_kernel_types::Disposition::Completed { .. }
    ));
    assert!(
        !std::fs::read_to_string(&meta_path)
            .expect("sidecar after absent reconcile")
            .contains("crash-box"),
        "reconcile_allocation(Delete) on absent VM must purge stale sidecar from disk"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[path = "captures_metadata_r9_tests.rs"]
mod r9;
