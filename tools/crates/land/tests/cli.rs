use sw_land::{SKIP_RATCHET_ENV, run_cli};

#[test]
fn run_cli_refuses_bad_command_lines() {
    let cases: &[&[&str]] = &[
        &[],
        &["push", "k"],
        &["land"],
        &["land", "a", "b"],
        &["check", "--tier", "full", "k"],
        &["check", "--no-harness", "k"],
        &["harness"],
        &["harness", "echo", "hi"],
        &["harness-key", "extra"],
        &["harness-populate", "a", "b"],
    ];
    for args in cases {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_cli(&owned, &mut out, &mut err).expect("run_cli");
        let err_text = String::from_utf8(err).expect("utf8");
        assert_eq!(code, 2, "args={args:?} err={err_text:?}");
        assert!(
            err_text.contains("usage: sw-land"),
            "args={args:?} err={err_text:?}"
        );
    }
}

#[test]
fn skip_ratchet_env_constant_is_stable() {
    assert_eq!(SKIP_RATCHET_ENV, "SOMEWHERE_SKIP_RATCHET");
}
