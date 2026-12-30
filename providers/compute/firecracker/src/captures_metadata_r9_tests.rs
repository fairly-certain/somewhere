//! W1-R9 regression tests for strict Firecracker metadata `machine_id` binding and
//! `reconcile_allocation(Create)` / `reconcile_capture(RestoreInto::New)` reconciliation.

use super::*;

#[test]
fn r9_legacy_unbound_sidecar_ignored_and_reconcile_create_restore_checks_machine_id() {
    use std::io::Write;
    let dir = std::env::temp_dir().join(format!("forge-fc-meta-r9-{}", std::process::id()));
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

    // (a) Legacy sidecar lacking `machine_id` MUST NOT be attached to any VM reusing `name`.
    std::fs::write(&meta_path, r#"{"legacy-box":{"sw.context":"stale-acme"}}"#)
        .expect("write legacy sidecar");
    let legacy_vm = json!({
        "id": "22222222222222222222222222222222",
        "created_at": "2026-11-28T10:00:00Z",
        "architecture": "amd64",
        "guest_user": "dev",
        "spec": {"name": "legacy-box", "memory_mib": 2048, "cpus": 2, "purpose": "generation-clone"}
    });
    runtime.machines.lock().unwrap().insert(
        "legacy-box".into(),
        json!({"machine": legacy_vm, "state": "stopped", "desired": "stopped"}),
    );
    runtime.clones.lock().unwrap().push(json!({
        "id": "33333333333333333333333333333333",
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
        "machine": legacy_vm,
        "request": {"request_id": "11111111111111111111111111111111"}
    }));
    let inst_a = (fac.build)(&fac, &config, &deps).expect("build inst_a");
    let inv_a = block(inst_a.inventory.as_ref().unwrap().observe(InventoryQuery {
        names: vec!["legacy-box".into()],
        ..InventoryQuery::default()
    }))
    .expect("observe legacy-box");
    assert_eq!(inv_a.resources.len(), 1);
    assert!(
        inv_a.resources[0].metadata.is_empty(),
        "legacy unbound sidecar (machine_id: None) must never attach to a VM: {:?}",
        inv_a.resources[0].metadata
    );
    drop(inst_a);

    // (b) reconcile_capture(RestoreInto::New) returns Unknown and does NOT overwrite metadata
    //     when find(name) has a different machine.id than found.machine.id!
    let mismatch_op = OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(clock.now(), 21),
            RestartCount::ZERO,
            1,
        ),
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("machine.fork.v1").unwrap(),
        None,
    );
    let mismatch_req_id = crate::instance::request_id(&mismatch_op.attempt);
    let old_clone_vm = json!({
        "id": "44444444444444444444444444444444",
        "created_at": "2026-11-28T10:00:00Z",
        "architecture": "amd64",
        "guest_user": "dev",
        "spec": {"name": "mismatch-box", "memory_mib": 2048, "cpus": 2, "purpose": "generation-clone"}
    });
    let new_replacement_vm = json!({
        "id": "66666666666666666666666666666666",
        "created_at": "2026-11-28T10:15:00Z",
        "architecture": "amd64",
        "guest_user": "dev",
        "spec": {"name": "mismatch-box", "memory_mib": 2048, "cpus": 2, "purpose": "generation-clone"}
    });
    runtime.machines.lock().unwrap().insert(
        "mismatch-box".into(),
        json!({"machine": new_replacement_vm, "state": "stopped", "desired": "stopped"}),
    );
    runtime.clones.lock().unwrap().clear();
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
        "machine": old_clone_vm,
        "request": {"request_id": mismatch_req_id}
    }));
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
        "machine": new_replacement_vm,
        "request": {"request_id": "99999999999999999999999999999999"}
    }));
    std::fs::write(
        &meta_path,
        r#"{"mismatch-box":{"machine_id":"66666666666666666666666666666666","metadata":{"sw.context":"beta"}}}"#,
    )
    .expect("seed replacement metadata");
    let inst_b = (fac.build)(&fac, &config, &deps).expect("build inst_b");
    let disp_b = block(inst_b.captures.as_ref().unwrap().reconcile(
        &mismatch_op.lookup(),
        &CaptureRequest::Restore {
            capture: CaptureId(cap_id.to_owned()),
            into: RestoreInto::New {
                name: "mismatch-box".into(),
                spec: Spec::default(),
                metadata: BTreeMap::from([("sw.context".into(), "stale-old".into())]),
                reap_action: Some(ReapAction::Delete),
                lease_until: None,
            },
        },
    ))
    .expect("reconcile mismatch");
    assert!(
        matches!(disp_b, sw_kernel_types::Disposition::Unknown { .. }),
        "reconcile_capture must return Unknown when find(name) machine_id != found.machine.id: {disp_b:?}"
    );
    let sidecar_b = std::fs::read_to_string(&meta_path).expect("read sidecar_b");
    assert!(
        sidecar_b.contains("beta") && !sidecar_b.contains("stale-old"),
        "mismatched reconcile_capture must NOT overwrite replacement VM metadata: {sidecar_b}"
    );
    drop(inst_b);

    // (c) Crash after clone Ready and before sidecar write: reconcile_allocation(Create)
    //     restores and persists the requested metadata/reap_action/lease_until!
    let _ = std::fs::remove_file(&meta_path);
    let create_op = OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(clock.now(), 22),
            RestartCount::ZERO,
            1,
        ),
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("machine.create.v1").unwrap(),
        None,
    );
    let create_req_id = crate::instance::request_id(&create_op.attempt);
    let alloc_vm = json!({
        "id": "88888888888888888888888888888888",
        "created_at": "2026-11-28T10:20:00Z",
        "architecture": "amd64",
        "guest_user": "dev",
        "spec": {"name": "alloc-crash-box", "memory_mib": 4096, "cpus": 4, "purpose": "generation-clone"}
    });
    runtime.machines.lock().unwrap().insert(
        "alloc-crash-box".into(),
        json!({"machine": alloc_vm, "state": "stopped", "desired": "stopped"}),
    );
    runtime.clones.lock().unwrap().clear();
    runtime.clones.lock().unwrap().push(json!({
        "id": "99999999999999999999999999999998",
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
        "machine": alloc_vm,
        "request": {"request_id": create_req_id}
    }));
    let lease_until: jiff::Timestamp = "2026-11-28T14:00:00Z".parse().unwrap();
    let inst_c = (fac.build)(&fac, &config, &deps).expect("build inst_c");
    let disp_c = block(inst_c.allocator.as_ref().unwrap().reconcile(
        &create_op.lookup(),
        &AllocationRequest::Create {
            name: Some("alloc-crash-box".into()),
            spec: Spec::default(),
            purpose: None,
            metadata: BTreeMap::from([("sw.context".into(), "acme".into())]),
            ttl_seconds: None,
            reap_action: Some(ReapAction::Delete),
            lease_until: Some(lease_until),
        },
    ))
    .expect("reconcile create");
    assert!(
        matches!(disp_c, sw_kernel_types::Disposition::Completed { .. }),
        "reconcile_allocation(Create) must complete: {disp_c:?}"
    );
    let inv_c = block(inst_c.inventory.as_ref().unwrap().observe(InventoryQuery {
        names: vec!["alloc-crash-box".into()],
        ..InventoryQuery::default()
    }))
    .expect("observe alloc-crash-box");
    assert_eq!(inv_c.resources.len(), 1);
    assert_eq!(
        inv_c.resources[0].metadata,
        BTreeMap::from([
            ("sw.context".into(), "acme".into()),
            ("sw.reap_action".into(), "delete".into()),
            ("sw.lease_until".into(), "2026-11-28T14:00:00Z".into()),
        ]),
        "reconcile_allocation(Create) must restore and persist metadata after crash"
    );
    let sidecar_c = std::fs::read_to_string(&meta_path).expect("sidecar persisted by reconcile");
    assert!(sidecar_c.contains("88888888888888888888888888888888") && sidecar_c.contains("acme"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn r10_reconcile_create_and_restore_do_not_overwrite_existing_sidecar() {
    use std::io::Write;
    let dir = std::env::temp_dir().join(format!("forge-fc-meta-r10-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let socket = dir.join("api.sock");
    let meta_path = dir.join("fc-meta.json");
    let clock = Arc::new(ManualClock::new("2026-11-28T10:30:00Z".parse().unwrap()));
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

    // 1. Existing sidecar already bound to `alloc_vm_id` MUST NOT be overwritten by
    //    `reconcile_allocation(Create)` with stale/default metadata or a shifted lease!
    let alloc_vm_id = "11111111111111111111111111111112";
    let alloc_op = OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(clock.now(), 31),
            RestartCount::ZERO,
            1,
        ),
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("machine.create.v1").unwrap(),
        None,
    );
    let alloc_req_id = crate::instance::request_id(&alloc_op.attempt);
    let alloc_vm = json!({
        "id": alloc_vm_id,
        "created_at": "2026-11-28T10:00:00Z",
        "architecture": "amd64",
        "guest_user": "dev",
        "spec": {"name": "keep-create-meta", "memory_mib": 2048, "cpus": 2, "purpose": "generation-clone"}
    });
    runtime.machines.lock().unwrap().insert(
        "keep-create-meta".into(),
        json!({"machine": alloc_vm, "state": "stopped", "desired": "stopped"}),
    );
    runtime.clones.lock().unwrap().push(json!({
        "id": "12121212121212121212121212121212",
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
        "machine": alloc_vm,
        "request": {"request_id": alloc_req_id}
    }));

    // 2. Existing sidecar already bound to `restore_vm_id` MUST NOT be overwritten by
    //    `reconcile_capture(RestoreInto::New)` either!
    let restore_vm_id = "22222222222222222222222222222223";
    let restore_op = OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(clock.now(), 32),
            RestartCount::ZERO,
            1,
        ),
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("machine.fork.v1").unwrap(),
        None,
    );
    let restore_req_id = crate::instance::request_id(&restore_op.attempt);
    let restore_vm = json!({
        "id": restore_vm_id,
        "created_at": "2026-11-28T10:00:00Z",
        "architecture": "amd64",
        "guest_user": "dev",
        "spec": {"name": "keep-restore-meta", "memory_mib": 2048, "cpus": 2, "purpose": "generation-clone"}
    });
    runtime.machines.lock().unwrap().insert(
        "keep-restore-meta".into(),
        json!({"machine": restore_vm, "state": "stopped", "desired": "stopped"}),
    );
    runtime.clones.lock().unwrap().push(json!({
        "id": "23232323232323232323232323232323",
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
        "machine": restore_vm,
        "request": {"request_id": restore_req_id}
    }));

    std::fs::write(
        &meta_path,
        serde_json::to_string(&json!({
            "keep-create-meta": {
                "machine_id": alloc_vm_id,
                "metadata": {
                    "sw.context": "original-acme",
                    "sw.lease_until": "2026-11-28T10:15:00Z",
                    "sw.reap_action": "stop"
                }
            },
            "keep-restore-meta": {
                "machine_id": restore_vm_id,
                "metadata": {
                    "sw.context": "original-beta",
                    "sw.lease_until": "2026-11-28T10:20:00Z",
                    "sw.reap_action": "delete"
                }
            }
        }))
        .unwrap(),
    )
    .expect("seed existing sidecars");

    let inst = (fac.build)(&fac, &config, &deps).expect("build inst");
    let shifted_lease: jiff::Timestamp = "2026-11-28T11:45:00Z".parse().unwrap();

    let disp_alloc = block(inst.allocator.as_ref().unwrap().reconcile(
        &alloc_op.lookup(),
        &AllocationRequest::Create {
            name: Some("keep-create-meta".into()),
            spec: Spec::default(),
            purpose: None,
            metadata: BTreeMap::from([("sw.context".into(), "clobbered".into())]),
            ttl_seconds: None,
            reap_action: Some(ReapAction::Delete),
            lease_until: Some(shifted_lease),
        },
    ))
    .expect("reconcile alloc");
    assert!(matches!(
        disp_alloc,
        sw_kernel_types::Disposition::Completed { .. }
    ));

    let disp_restore = block(inst.captures.as_ref().unwrap().reconcile(
        &restore_op.lookup(),
        &CaptureRequest::Restore {
            capture: CaptureId(cap_id.to_owned()),
            into: RestoreInto::New {
                name: "keep-restore-meta".into(),
                spec: Spec::default(),
                metadata: BTreeMap::from([("sw.context".into(), "clobbered-restore".into())]),
                reap_action: Some(ReapAction::Stop),
                lease_until: Some(shifted_lease),
            },
        },
    ))
    .expect("reconcile restore");
    assert!(matches!(
        disp_restore,
        sw_kernel_types::Disposition::Completed { .. }
    ));

    let inv = block(inst.inventory.as_ref().unwrap().observe(InventoryQuery {
        names: vec!["keep-create-meta".into(), "keep-restore-meta".into()],
        ..InventoryQuery::default()
    }))
    .expect("observe");
    let by_name: BTreeMap<&str, &BTreeMap<String, String>> = inv
        .resources
        .iter()
        .map(|r| (r.name.as_str(), &r.metadata))
        .collect();
    assert_eq!(
        by_name["keep-create-meta"],
        &BTreeMap::from([
            ("sw.context".into(), "original-acme".into()),
            ("sw.lease_until".into(), "2026-11-28T10:15:00Z".into()),
            ("sw.reap_action".into(), "stop".into()),
        ]),
        "reconcile_allocation(Create) must preserve existing sidecar bound to same machine_id"
    );
    assert_eq!(
        by_name["keep-restore-meta"],
        &BTreeMap::from([
            ("sw.context".into(), "original-beta".into()),
            ("sw.lease_until".into(), "2026-11-28T10:20:00Z".into()),
            ("sw.reap_action".into(), "delete".into()),
        ]),
        "reconcile_capture(RestoreInto::New) must preserve existing sidecar bound to same machine_id"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
