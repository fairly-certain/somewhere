//! CLI integration tests for `sw-dev-loop`.

use std::path::PathBuf;

use sw_dev_loop::run_cli;
use sw_scorecard::read_lines;

fn mutants_fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("cmd")
        .join("sw-dev-loop")
        .join("testdata")
        .join("mutants")
        .join("outcomes.json")
}

#[test]
fn mutants_command_writes_the_scorecard_and_the_missed_list() {
    let dir = tempfile::tempdir().expect("tempdir");
    let card = dir.path().join("card.jsonl");
    let missed = dir.path().join("missed.txt");
    let fixture = mutants_fixture();

    let args: Vec<String> = vec![
        "mutants",
        "--commit",
        "4025b0d0",
        "--missed",
        missed.to_str().expect("utf8"),
        fixture.to_str().expect("utf8"),
        card.to_str().expect("utf8"),
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(&args, &mut out, &mut err).expect("run_cli");
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));

    let lines = read_lines(&card).expect("read_lines");
    assert_eq!(lines.len(), 5);

    let out_str = String::from_utf8(out).expect("utf8");
    assert!(
        out_str.contains("quality.mutants.kernel.missed@mutants = 2 count"),
        "stdout: {out_str}"
    );
    let missed_text = std::fs::read_to_string(&missed).expect("read missed");
    assert_eq!(
        missed_text.matches('\n').count(),
        2,
        "missed: {missed_text:?}"
    );

    let missing_commit_args: Vec<String> = vec![
        "mutants",
        fixture.to_str().expect("utf8"),
        card.to_str().expect("utf8"),
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let bad_code = run_cli(&missing_commit_args, &mut out2, &mut err2).expect("run_cli");
    assert_eq!(bad_code, 2);
}

#[test]
fn measure_cli_rejects_bad_args() {
    for args in [
        vec![],
        vec!["--runs", "0", "card.jsonl"],
        vec!["a.jsonl", "b.jsonl"],
        vec!["--bogus", "card.jsonl"],
        vec!["--smoke=maybe", "card.jsonl"],
    ] {
        let argv: Vec<String> = args.into_iter().map(str::to_owned).collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_cli(&argv, &mut out, &mut err).expect("run_cli");
        assert_eq!(code, 2, "argv={argv:?}");
    }
}
