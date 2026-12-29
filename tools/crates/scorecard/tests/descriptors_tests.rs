//! Unit and CLI tests for `sw-scorecard descriptor-counts`.

use sw_scorecard::{DescriptorCounts, count_descriptors, read_lines, run_cli};

#[test]
fn counts_callable_rows_and_skips_never_directly() {
    let reg = r#"{
        "registry": 7,
        "rows": [
            {
                "capability": "machine.start.v1",
                "summary": "Start a machine",
                "selection": {"use_when": "When a machine is stopped"},
                "prerequisites": [{"name": "machine"}],
                "example": {"machine": "dev"}
            },
            {
                "capability": "machine.stop.v1",
                "summary": "Stop a machine",
                "selection": {"use_when": "When a machine is running"},
                "example": null
            },
            {
                "capability": "internal.stage.v1",
                "summary": "",
                "selection": {"use_when": "Never directly; dispatched by the daemon."}
            }
        ],
        "operation_intents": [
            {
                "capability": "kernel.operation.note.v1",
                "summary": "Add a note",
                "selection": {"use_when": "When recording context"},
                "prerequisites": []
            }
        ]
    }"#;
    let counts = count_descriptors(reg.as_bytes()).expect("count_descriptors");
    assert_eq!(
        counts,
        DescriptorCounts {
            total: 3,
            without_example: 2,
            without_prerequisites: 2,
        }
    );
}

#[test]
fn fails_on_callable_row_without_summary_or_use_when() {
    let reg = r#"{
        "registry": 1,
        "rows": [
            {
                "capability": "bad.one.v1",
                "summary": "   ",
                "selection": {"use_when": "Sometimes"}
            },
            {
                "capability": "bad.two.v1",
                "summary": "Has summary",
                "selection": {}
            }
        ]
    }"#;
    let err = count_descriptors(reg.as_bytes()).expect_err("expected error");
    let msg = err.to_string();
    assert!(msg.contains("bad.one.v1"), "{msg}");
    assert!(msg.contains("bad.two.v1"), "{msg}");
}

#[test]
fn cli_prints_summary_and_appends_scorecard_lines() {
    let dir = tempfile::tempdir().expect("tempdir");
    let reg_path = dir.path().join("registry.json");
    let out_path = dir.path().join("scorecard.jsonl");
    sw_tools_core::atomic::write_atomic(
        &reg_path,
        br#"{
            "registry": 1,
            "rows": [
                {
                    "capability": "a.v1",
                    "summary": "A",
                    "selection": {"use_when": "Use A"},
                    "prerequisites": [{"name": "p"}],
                    "example": {"x": 1}
                },
                {
                    "capability": "b.v1",
                    "summary": "B",
                    "selection": {"use_when": "Use B"}
                }
            ]
        }"#,
        0o600,
        0o700,
    )
    .expect("write registry");

    let args = vec![
        "descriptor-counts".to_owned(),
        "--registry".to_owned(),
        reg_path.to_string_lossy().into_owned(),
        "--out".to_owned(),
        out_path.to_string_lossy().into_owned(),
        "--commit".to_owned(),
        "deadbeef".to_owned(),
    ];
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_cli(&args, &mut stdout, &mut stderr).expect("run_cli");
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&stderr));
    let printed = String::from_utf8(stdout).expect("utf8");
    assert_eq!(
        printed,
        "quality | descriptors | 2 capabilities, 1 without an example, 1 without prerequisites\n"
    );

    let lines = read_lines(&out_path).expect("read_lines");
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0].metric, "quality.descriptors.without_example");
    assert_eq!(lines[0].value, 1.0);
    assert_eq!(lines[0].n, 2);
    assert_eq!(lines[0].run, "quick");
    assert_eq!(lines[0].unit, "count");
    assert_eq!(lines[0].stat, "value");
    assert_eq!(lines[0].commit, "deadbeef");
    assert_eq!(lines[1].metric, "quality.descriptors.without_prerequisites");
    assert_eq!(lines[1].value, 1.0);
    assert_eq!(lines[1].n, 2);
}
