//! W1-R7 Item 1 snapshot migration tests:
//! - Mixed legacy unsalted base row + explicit `@ctx:` row partitions cleanly with zero leakage to `default`.
//! - Single-object and `_output_artifact`-spilled shared keys clear `previous` across contexts while preserving single-context `previous`.

use super::*;

#[test]
fn mixed_legacy_base_and_single_ctx_row_partitions_without_leaking_to_default() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("views-mixed-legacy-and-ctx.sqlite");
    let mut kernel = open_kernel(&path, 121, 0);
    let default_ctx = ContextId::default();
    let acme: ContextId = "acme".parse().unwrap();
    let personal: ContextId = "personal".parse().unwrap();

    let op_def = submit_poll(&mut kernel, "poll-def-mix", "src-def", &default_ctx);
    let op_acme = submit_poll(&mut kernel, "poll-acme-mix", "src-acme", &acme);
    let op_personal = submit_poll(&mut kernel, "poll-pers-mix", "src-pers", &personal);

    for (tick, secs) in [(1, 1), (2, 70), (3, 140)] {
        drive_tick(&mut kernel, secs, |id| {
            if id == op_def {
                ("def-cond", format!("def-v{tick}"))
            } else if id == op_acme {
                ("acme-cond", format!("acme-v{tick}"))
            } else {
                ("personal-cond", format!("personal-v{tick}"))
            }
        });
    }
    compact_and_snapshot(&mut kernel, &[op_def, op_acme, op_personal], 150);
    drop(kernel);

    // Construct a mixed store: unsalted base row holding default + acme + personal rows
    // alongside an explicit unsalted `@ctx:acme` row (with runs=9 override) and NO `@ctx:personal`.
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        for base_name in ["conditions", crate::notify::VIEW] {
            let mut base_doc: Value = serde_json::from_str(
                &conn
                    .query_row("SELECT body FROM views WHERE name = ?1", [base_name], |r| {
                        r.get::<_, String>(0)
                    })
                    .unwrap(),
            )
            .unwrap();
            let unsalted = base_doc["fold"]
                .as_str()
                .unwrap()
                .strip_suffix(":ctx-v1")
                .unwrap()
                .to_owned();
            base_doc["fold"] = json!(unsalted);

            let acme_name = format!("{base_name}@ctx:acme");
            let mut acme_doc: Value = serde_json::from_str(
                &conn
                    .query_row(
                        "SELECT body FROM views WHERE name = ?1",
                        [&acme_name],
                        |r| r.get::<_, String>(0),
                    )
                    .unwrap(),
            )
            .unwrap();
            acme_doc["fold"] = json!(unsalted);

            let pers_name = format!("{base_name}@ctx:personal");
            let pers_doc: Value = serde_json::from_str(
                &conn
                    .query_row(
                        "SELECT body FROM views WHERE name = ?1",
                        [&pers_name],
                        |r| r.get::<_, String>(0),
                    )
                    .unwrap(),
            )
            .unwrap();

            for src in [&acme_doc, &pers_doc] {
                if let Some(rows) = src["state"]["rows"].as_object() {
                    let target = base_doc["state"]["rows"].as_object_mut().unwrap();
                    for (k, v) in rows {
                        target.insert(k.clone(), v.clone());
                    }
                }
            }
            if let Some(acme_rows) = acme_doc["state"]["rows"].as_object_mut() {
                for v in acme_rows.values_mut() {
                    v["runs"] = json!(9);
                    v["changes"] = json!(9);
                }
            }

            conn.execute(
                "UPDATE views SET body = ?1 WHERE name = ?2",
                (serde_json::to_string(&base_doc).unwrap(), base_name),
            )
            .unwrap();
            conn.execute(
                "UPDATE views SET body = ?1 WHERE name = ?2",
                (serde_json::to_string(&acme_doc).unwrap(), &acme_name),
            )
            .unwrap();
            conn.execute("DELETE FROM views WHERE name = ?1", [&pers_name])
                .unwrap();
        }
    }

    let reopened = open_kernel(&path, 122, 160);

    // Default MUST see ONLY default rows — zero acme or personal leakage!
    let def_conds = view_rows(&reopened, "conditions", &default_ctx, 160);
    assert_eq!(def_conds.len(), 1, "default leaked rows: {def_conds:?}");
    assert_eq!(def_conds[0]["current"]["key"], json!("def-cond"));
    let def_notifs = view_rows(&reopened, crate::notify::VIEW, &default_ctx, 160);
    assert_eq!(def_notifs.len(), 1, "default notif leaked: {def_notifs:?}");
    assert_eq!(def_notifs[0]["subject"], json!("cond:def-cond"));

    // Personal MUST be partitioned out of the legacy base row!
    let pers_conds = view_rows(&reopened, "conditions", &personal, 160);
    assert_eq!(pers_conds.len(), 1, "personal rows: {pers_conds:?}");
    assert_eq!(pers_conds[0]["current"]["key"], json!("personal-cond"));
    let pers_notifs = view_rows(&reopened, crate::notify::VIEW, &personal, 160);
    assert_eq!(pers_notifs.len(), 1, "personal notifs: {pers_notifs:?}");
    assert_eq!(pers_notifs[0]["subject"], json!("cond:personal-cond"));

    // Acme MUST use the explicit `@ctx:acme` row (runs=9 override)!
    let acme_conds = view_rows(&reopened, "conditions", &acme, 160);
    assert_eq!(acme_conds.len(), 1, "acme rows: {acme_conds:?}");
    assert_eq!(acme_conds[0]["current"]["key"], json!("acme-cond"));
    assert_eq!(acme_conds[0]["runs"], json!(9));
    let acme_notifs = view_rows(&reopened, crate::notify::VIEW, &acme, 160);
    assert_eq!(acme_notifs.len(), 1, "acme notifs: {acme_notifs:?}");
    assert_eq!(acme_notifs[0]["subject"], json!("cond:acme-cond"));
    assert_eq!(acme_notifs[0]["changes"], json!(9));
}

#[test]
fn shared_key_single_object_and_output_artifact_clear_previous_preserving_single_context() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("views-single-obj-artifact.sqlite");
    let mut kernel = open_kernel(&path, 131, 0);
    let acme: ContextId = "acme".parse().unwrap();
    let personal: ContextId = "personal".parse().unwrap();

    let op_acme_shared = submit_poll(&mut kernel, "poll-acme-obj", "src-ao", &acme);
    let op_pers_shared = submit_poll(&mut kernel, "poll-pers-obj", "src-po", &personal);
    let op_acme_solo = submit_poll(&mut kernel, "poll-acme-solo", "src-as", &acme);

    for (tick, secs) in [(1, 1), (2, 70), (3, 140)] {
        for _ in 0..10 {
            let step = kernel.step(t(secs)).unwrap();
            let idle = step.effects.is_empty() && step.published.is_empty();
            for req in step.effects {
                let (row_key, status) = if req.attempt.operation == op_acme_shared {
                    ("shared-obj", format!("acme-secret-v{tick}"))
                } else if req.attempt.operation == op_pers_shared {
                    ("shared-obj", format!("personal-v{tick}"))
                } else {
                    ("solo-obj", format!("solo-v{tick}"))
                };
                // Single-object (not array) at `/rows`, matching `claims_fold::rows_named`!
                let mut output = Map::new();
                output.insert("rows".into(), json!({"key": row_key, "status": status}));
                let done = EffectDone {
                    attempt: req.attempt,
                    outcome: EffectOutcome::Ran(Ok(Receipt {
                        provider: "test".into(),
                        native: json!({}),
                        output,
                        summary: format!("{row_key}={status}"),
                        resource_generation: None,
                    })),
                };
                kernel.effect_done(done, t(secs)).unwrap();
            }
            if idle {
                break;
            }
        }
    }
    compact_and_snapshot(
        &mut kernel,
        &[op_acme_shared, op_pers_shared, op_acme_solo],
        150,
    );
    drop(kernel);

    // Spill surviving `result` entries' outputs into SQLite `artifacts` with `_output_artifact`
    // so both single-object AND `_output_artifact` hydration paths are exercised!
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        let mut stmt = conn
            .prepare("SELECT seq, operation, body FROM entries WHERE kind = 'result'")
            .unwrap();
        let results: Vec<(i64, String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        drop(stmt);
        for (idx, (seq, op_id, body)) in results.into_iter().enumerate() {
            let mut doc: Value = serde_json::from_str(&body).unwrap();
            let original_output = doc["output"].clone();
            let art_ref = format!("ev_spilled_{idx}");
            let art_bytes = serde_json::to_vec(&original_output).unwrap();
            conn.execute(
                "INSERT INTO artifacts (ref, operation, content, format, bytes, body, retained_at, owner) VALUES (?1, ?2, ?3, 'json', ?4, ?5, ?6, ?2)",
                (
                    &art_ref,
                    &op_id,
                    format!("sha256:{idx:064x}"),
                    art_bytes.len() as i64,
                    &art_bytes,
                    "2026-11-28T00:00:00Z",
                ),
            )
            .unwrap();
            doc["output"] = json!({"_output_artifact": art_ref});
            conn.execute(
                "UPDATE entries SET body = ?1 WHERE seq = ?2",
                (serde_json::to_string(&doc).unwrap(), seq),
            )
            .unwrap();
        }
    }

    collapse_to_legacy_unsalted(
        &path,
        Some((
            "shared-obj",
            json!({"key": "shared-obj", "status": "acme-secret-v3"}),
        )),
    );

    let reopened = open_kernel(&path, 132, 160);
    for view in ["conditions", crate::notify::VIEW] {
        // Shared key written by acme & personal MUST have `previous` cleared!
        for ctx in [&acme, &personal] {
            for row in view_rows(&reopened, view, ctx, 160) {
                let is_shared = row["current"]["key"] == json!("shared-obj")
                    || row["subject"] == json!("cond:shared-obj");
                if is_shared {
                    assert!(
                        row.get("previous").is_none() || row["previous"].is_null(),
                        "shared single-object/_output_artifact key must clear previous (view={view}, ctx={ctx}, row={row})"
                    );
                }
            }
        }
        // Single-context key (`solo-obj`) MUST preserve its `previous` value!
        let acme_rows = view_rows(&reopened, view, &acme, 160);
        let solo = acme_rows
            .iter()
            .find(|r| {
                r["current"]["key"] == json!("solo-obj") || r["subject"] == json!("cond:solo-obj")
            })
            .unwrap_or_else(|| panic!("solo-obj missing in {view}: {acme_rows:?}"));
        assert_eq!(
            solo["previous"]["status"],
            json!("solo-v2"),
            "single-context key must preserve previous in {view}: {solo}"
        );
    }
}

fn open_root_pointer_kernel(path: &Path, seed: u64, at: i64) -> Kernel {
    let config = KernelConfig {
        views: vec![ViewDecl::new(
            FoldSpec {
                view: "conditions".into(),
                key: "/key".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            emit_cap(),
            "",
        )],
        notifications: vec![NotificationRule {
            id: "cond-alert".into(),
            source: RuleSource::Capability(emit_cap()),
            key: "cond:{key}".into(),
            rows: "".into(),
            alert_when: Predicate(vec![Clause::Exists(Side::Previous)]),
            keep: vec!["status".into()],
            show: Vec::new(),
            retain: None,
            message: None,
            refetch: None,
        }],
        ..KernelConfig::default()
    };
    let (kernel, _) = Kernel::open(
        path,
        build_registry(),
        allow_all(),
        config,
        Box::new(RngIds::seeded(seed)),
        t(at),
    )
    .unwrap();
    kernel
}

#[test]
fn root_pointer_output_artifact_and_empty_inline_artifacts_clear_shared_previous() {
    for mode in ["output_artifact", "empty_inline_res_artifacts"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("views-root-ptr-{mode}.sqlite"));
        let mut kernel = open_root_pointer_kernel(&path, 141, 0);
        let acme: ContextId = "acme".parse().unwrap();
        let personal: ContextId = "personal".parse().unwrap();

        let op_acme_shared = submit_poll(&mut kernel, "poll-acme-root", "src-ar", &acme);
        let op_pers_shared = submit_poll(&mut kernel, "poll-pers-root", "src-pr", &personal);
        let op_acme_solo = submit_poll(&mut kernel, "poll-acme-solo-root", "src-asr", &acme);

        for (tick, secs) in [(1, 1), (2, 70), (3, 140)] {
            for _ in 0..10 {
                let step = kernel.step(t(secs)).unwrap();
                let idle = step.effects.is_empty() && step.published.is_empty();
                for req in step.effects {
                    let (row_key, status) = if req.attempt.operation == op_acme_shared {
                        ("shared-root", format!("acme-secret-v{tick}"))
                    } else if req.attempt.operation == op_pers_shared {
                        ("shared-root", format!("personal-v{tick}"))
                    } else {
                        ("solo-root", format!("solo-v{tick}"))
                    };
                    let mut output = Map::new();
                    output.insert("key".into(), json!(row_key));
                    output.insert("status".into(), json!(status));
                    let done = EffectDone {
                        attempt: req.attempt,
                        outcome: EffectOutcome::Ran(Ok(Receipt {
                            provider: "test".into(),
                            native: json!({}),
                            output,
                            summary: format!("{row_key}={status}"),
                            resource_generation: None,
                        })),
                    };
                    kernel.effect_done(done, t(secs)).unwrap();
                }
                if idle {
                    break;
                }
            }
        }
        compact_and_snapshot(
            &mut kernel,
            &[op_acme_shared, op_pers_shared, op_acme_solo],
            150,
        );
        drop(kernel);

        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            let mut stmt = conn
                .prepare("SELECT seq, operation, body FROM entries WHERE kind = 'result'")
                .unwrap();
            let results: Vec<(i64, String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            drop(stmt);
            for (idx, (seq, op_id, body)) in results.into_iter().enumerate() {
                let mut doc: Value = serde_json::from_str(&body).unwrap();
                let original_output = doc["output"].clone();
                let art_id = crate::id::EvidenceId::from_parts(t(150), (idx as u128) + 1);
                let art_ref = art_id.to_string();
                let content = format!("sha256:{idx:064x}");
                let art_bytes = serde_json::to_vec(&original_output).unwrap();
                conn.execute(
                    "INSERT INTO artifacts (ref, operation, content, format, bytes, body, retained_at, owner) VALUES (?1, ?2, ?3, 'json', ?4, ?5, ?6, ?2)",
                    (
                        &art_ref,
                        &op_id,
                        &content,
                        art_bytes.len() as i64,
                        &art_bytes,
                        "2026-11-28T00:00:00Z",
                    ),
                )
                .unwrap();
                if mode == "output_artifact" {
                    doc["output"] = json!({"_output_artifact": art_ref});
                } else {
                    doc["output"] = json!({});
                    doc["artifacts"] = json!([{
                        "ref": art_ref,
                        "content": content,
                        "bytes": art_bytes.len()
                    }]);
                }
                conn.execute(
                    "UPDATE entries SET body = ?1 WHERE seq = ?2",
                    (serde_json::to_string(&doc).unwrap(), seq),
                )
                .unwrap();
            }
        }

        collapse_to_legacy_unsalted(
            &path,
            Some((
                "shared-root",
                json!({"key": "shared-root", "status": "acme-secret-v3"}),
            )),
        );

        let reopened = open_root_pointer_kernel(&path, 142, 160);
        for view in ["conditions", crate::notify::VIEW] {
            for ctx in [&acme, &personal] {
                for row in view_rows(&reopened, view, ctx, 160) {
                    let is_shared = row["current"]["key"] == json!("shared-root")
                        || row["subject"] == json!("cond:shared-root");
                    if is_shared {
                        assert!(
                            row.get("previous").is_none() || row["previous"].is_null(),
                            "mode={mode}: root-pointer shared key must clear previous (view={view}, ctx={ctx}, row={row})"
                        );
                    }
                }
            }
            let acme_rows = view_rows(&reopened, view, &acme, 160);
            let solo = acme_rows
                .iter()
                .find(|r| {
                    r["current"]["key"] == json!("solo-root")
                        || r["subject"] == json!("cond:solo-root")
                })
                .unwrap_or_else(|| {
                    panic!("mode={mode}: solo-root missing in {view}: {acme_rows:?}")
                });
            assert_eq!(
                solo["previous"]["status"],
                json!("solo-v2"),
                "mode={mode}: single-context root-pointer key must preserve previous in {view}: {solo}"
            );
        }
    }
}
