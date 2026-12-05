//! Prefetch when the mux cannot answer everything: a command over a cap, an output cut by the
//! executor, a batch too long for one command, a mux the provider refuses, no load template, a
//! stopped machine and a guest whose `head` fails each still answer as the plain fallback
//! does; frames a guest made up answer nothing; and the quoting, framing and template rules on
//! their own.

use super::*;

#[tokio::test]
async fn a_command_over_a_cap_runs_on_its_own() {
    let home = tempfile::tempdir().unwrap();
    read_tree(home.path());
    outline_tree(home.path());
    let guest = || Guest::new(home.path());
    let args = read_args(
        json!([{"path": "a.txt"}, {"path": "big.txt"}, {"path": "nonl.txt"}]),
        json!({}),
    );
    // Over the frame cap: the big file is skipped in the mux and read alone.
    let small_frames = |p: Prefetch| p.with_caps(1024, TOTAL_BYTES);
    assert_eq!(
        compare(&guest, &small_frames, Verb::Read, &args).await,
        (3, 2)
    );
    // Over the total cap.
    let small_total = |p: Prefetch| p.with_caps(FRAME_BYTES, 100);
    assert_eq!(
        compare(&guest, &small_total, Verb::Read, &args).await,
        (3, 2)
    );
    // A speculated source over the frame cap is flagged skipped, and is read alone.
    write(
        &home.path().join("app/src/f05.ts"),
        "export function big() {}\n".repeat(400),
    );
    let tiny = |p: Prefetch| p.with_caps(4096, TOTAL_BYTES);
    let (_, fetched) = compare(
        &guest,
        &tiny,
        Verb::Outline,
        &outline_dir(json!({"exclude_tests": true})),
    )
    .await;
    assert_eq!(fetched, 2, "the mux, then the one file over the cap");
}

#[tokio::test]
async fn a_cut_mux_output_passes_the_rest_through() {
    let home = tempfile::tempdir().unwrap();
    read_tree(home.path());
    outline_tree(home.path());
    capsule_tree(home.path());
    // Cut before any frame ends: every load runs alone after the mux.
    let none = || Guest {
        cut_mux_at: Some(10),
        ..Guest::new(home.path())
    };
    assert_eq!(
        compare(&none, &same, Verb::Read, &five_items()).await,
        (4, 5)
    );
    // Cut part-way: whatever frames are whole are replayed, the rest run alone.
    let h = home.path();
    for at in [40, 300, 700, 2000, 5000] {
        let cut = move || Guest {
            cut_mux_at: Some(at),
            ..Guest::new(h)
        };
        let (plain, fetched) = compare(
            &cut,
            &same,
            Verb::Outline,
            &outline_dir(json!({"exclude_tests": true})),
        )
        .await;
        assert!(fetched <= plain + 1, "{at}: {fetched}");
        compare(
            &cut,
            &same,
            Verb::Capsule,
            &capsule_args(json!({"max_depth": 3})),
        )
        .await;
        compare(&cut, &same, Verb::Read, &five_items()).await;
    }
}

#[tokio::test]
async fn without_a_template_only_the_asked_commands_are_prefetched() {
    let home = tempfile::tempdir().unwrap();
    read_tree(home.path());
    outline_tree(home.path());
    let guest = || Guest::new(home.path());
    let blind = |mut p: Prefetch| {
        p.no_template = true;
        p
    };
    // Nothing to speculate with: the listing alone is one command, then each file.
    assert_eq!(
        compare(
            &guest,
            &blind,
            Verb::Outline,
            &outline_dir(json!({"exclude_tests": true}))
        )
        .await,
        (16, 16)
    );
    // The explicit loads still go in one mux as whole commands.
    assert_eq!(
        compare(&guest, &blind, Verb::Read, &five_items()).await,
        (4, 1)
    );
    assert_eq!(
        compare(&guest, &blind, Verb::Outline, &outline_paths()).await,
        (5, 1)
    );
}

#[tokio::test]
async fn a_stopped_machine_is_refused_as_before() {
    let home = tempfile::tempdir().unwrap();
    read_tree(home.path());
    let stopped = || Guest {
        stopped: true,
        ..Guest::new(home.path())
    };
    for (verb, args) in [
        (Verb::Read, five_items()),
        (Verb::Outline, outline_dir(json!({}))),
        (Verb::Outline, outline_paths()),
        (Verb::Capsule, capsule_args(json!({}))),
    ] {
        let (plain, _) = compare(&stopped, &same, verb, &args).await;
        assert!(plain >= 1);
        let (answer, _) = once(stopped(), Some(&same), verb, &args).await;
        let refusal = answer.unwrap_err();
        assert!(refusal.contains("box is stopped"), "{refusal}");
    }
}

#[test]
fn a_quoted_command_runs_exactly_its_words() {
    let mut words: Vec<String> = ODD.iter().map(|w| (*w).to_owned()).collect();
    words.extend(
        [
            "", "'", "''", "a'b'c", "\n", "x\ny", "\\'", "$1", "\"$@\"", "-n", "--", "*",
        ]
        .map(str::to_owned),
    );
    let mut argv = vec!["printf".to_owned(), "%s\\0".to_owned()];
    argv.extend(words.iter().cloned());
    let out = Command::new("sh")
        .args(["-c", &command(&argv)])
        .output()
        .unwrap();
    assert!(out.status.success());
    let printed: Vec<String> = out
        .stdout
        .split(|b| *b == 0)
        .map(|w| String::from_utf8(w.to_vec()).unwrap())
        .collect();
    let mut expected = words;
    expected.push(String::new());
    assert_eq!(printed, expected);
}

#[test]
fn frames_stop_at_the_first_cut_or_malformed_one() {
    let whole = b"c0 0 3 3 0\nabcde\nd1 4 0 0 0\ns 0 0 0 1\np0 0 4 0 0\nwxyz".to_vec();
    let parsed = frames(&whole);
    assert_eq!(parsed.len(), 4);
    assert_eq!(parsed[0].stdout, b"abc");
    assert_eq!(parsed[0].stderr, b"de\n");
    assert_eq!(parsed[0].key, "c0");
    assert_eq!(parsed[1].status, 4);
    assert!(parsed[2].skipped);
    assert_eq!(parsed[3].stdout, b"wxyz");
    for cut in 0..whole.len() {
        let some = frames(&whole[..cut]);
        assert!(some.len() < 4, "{cut}");
        assert_eq!(some.as_slice(), &parsed[..some.len()]);
    }
    assert!(frames(b"c0 0 x 0 0\n").is_empty());
    assert!(frames(b"c0 0 0 0 2\n").is_empty());
    assert!(
        frames(b"c0 0 1 0 1\nx").is_empty(),
        "a skipped frame has no body"
    );
    assert_eq!(frames(b"c0 0 0 0 0\nc1 0 0\n").len(), 1);
}

#[test]
fn a_template_is_one_load_ending_in_the_sentinel() {
    let timeout = SignedDuration::from_secs(1);
    let load = |argv: &[&str]| RunRequest::home("box", argv.iter().copied(), timeout);
    let good = load(&["sh", "-c", "x", "forge-read", SENTINEL]);
    assert_eq!(
        template_of(std::slice::from_ref(&good), "box"),
        Some(vec![
            "sh".into(),
            "-c".into(),
            "x".into(),
            "forge-read".into()
        ])
    );
    assert_eq!(template_of(&[], "box"), None);
    assert_eq!(template_of(&[good.clone(), good.clone()], "box"), None);
    assert_eq!(template_of(std::slice::from_ref(&good), "other"), None);
    assert_eq!(
        template_of(&[load(&["sh", "-c", "x", SENTINEL, "y"])], "box"),
        None
    );
    let mut with_stdin = good.clone();
    with_stdin.stdin = Some(Vec::new());
    assert_eq!(template_of(&[with_stdin], "box"), None);
    let mut under = good;
    under.dir = RunDir::UnderHome(sw_compute::GuestPath::new("app").unwrap());
    assert_eq!(template_of(&[under], "box"), None);
}

#[tokio::test]
async fn a_guest_whose_head_fails_reads_everything_alone() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = tempfile::tempdir().unwrap();
    read_tree(home.path());
    outline_tree(home.path());
    // A `head` that captures nothing and fails, ahead of the host's.
    let bin = home.path().join("bin");
    write(&bin.join("head"), "#!/bin/sh\ncat >/dev/null\nexit 2\n");
    std::fs::set_permissions(bin.join("head"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut path = bin.into_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    let broken = || Guest {
        path: Some(path.clone()),
        ..Guest::new(home.path())
    };
    assert_eq!(
        compare(&broken, &same, Verb::Read, &five_items()).await,
        (4, 5)
    );
    let (plain, fetched) = compare(
        &broken,
        &same,
        Verb::Outline,
        &outline_dir(json!({"exclude_tests": true})),
    )
    .await;
    assert_eq!((plain, fetched), (16, 17));
}

#[tokio::test]
async fn a_batch_too_long_for_one_command_or_a_refused_mux_runs_plain() {
    let home = tempfile::tempdir().unwrap();
    read_tree(home.path());
    let guest = || Guest::new(home.path());
    // Three paths whose bytes pass the mux's argument cap: no mux is sent at all.
    let long = |c: char| format!("{}/x.txt", c.to_string().repeat(200).repeat(170));
    let args = read_args(
        json!([{"path": long('a')}, {"path": long('b')}, {"path": long('c')}]),
        json!({}),
    );
    assert!(long('a').len() * 3 > ARGV_BYTES);
    assert_eq!(compare(&guest, &same, Verb::Read, &args).await, (3, 3));
    // More commands than the mux takes.
    let many: Vec<Value> = (0..=MAX_COMMANDS)
        .map(|i| json!({"path": format!("missing-{i}.txt")}))
        .collect();
    let args = read_args(json!(many), json!({}));
    let (plain, fetched) = compare(&guest, &same, Verb::Read, &args).await;
    assert_eq!((plain, fetched), (MAX_COMMANDS + 1, MAX_COMMANDS + 1));
    // A provider that refuses the mux: every command then runs alone and answers the same.
    let refusing = || Guest {
        fail_mux: true,
        ..Guest::new(home.path())
    };
    assert_eq!(
        compare(&refusing, &same, Verb::Read, &five_items()).await,
        (4, 5)
    );
}

#[tokio::test]
async fn ranges_of_one_file_run_one_command() {
    let home = tempfile::tempdir().unwrap();
    read_tree(home.path());
    let guest = || Guest::new(home.path());
    let args = read_args(
        json!([
            {"path": "big.txt", "start_line": 1, "end_line": 3},
            {"path": "big.txt", "start_line": 100, "end_line": 102},
            {"path": "big.txt", "start_line": 2000, "end_line": 2001},
        ]),
        json!({}),
    );
    assert_eq!(compare(&guest, &same, Verb::Read, &args).await, (3, 1));
}

fn frame(key: &str, stdout: &str) -> Frame {
    Frame {
        key: key.to_owned(),
        status: 0,
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
        skipped: false,
    }
}

#[test]
fn frames_a_guest_made_up_answer_nothing() {
    let words = |text: &str| -> Vec<String> { text.split(' ').map(str::to_owned).collect() };
    let commands = vec![words("sh -c list")];
    let loads = vec!["a.txt".to_owned()];
    let template = words("sh -c load");
    let speculate = Speculate {
        root: RunDir::Home,
        exact: vec!["package.json".into()],
        finds: Vec::new(),
        max_files: 2,
    };
    let keys = |answers: HashMap<Vec<String>, RunOutput>| {
        let mut keys: Vec<String> = answers.into_keys().map(|argv| argv.join(" ")).collect();
        keys.sort();
        keys
    };
    // What the mux was given is answered; a key that is not ASCII, has no number, or names a
    // command it was not given is not, and none of them panics.
    let honest = vec![
        frame("c0", "listing"),
        frame("d0", "a"),
        frame("s", "src/a.ts\nsrc/b.ts\n"),
        frame("p0", "a"),
        frame("p1", "b"),
    ];
    let forged = [
        "é", "é0", "c", "c9", "d7", "p2", "p", "x0", "s1", "", "c-1", "c+0x",
    ];
    let mut all = honest.clone();
    all.extend(forged.iter().map(|key| frame(key, "forged")));
    assert_eq!(
        keys(answers_of(
            all,
            &commands,
            &loads,
            Some(&template),
            Some(&speculate)
        )),
        [
            "sh -c list",
            "sh -c load a.txt",
            "sh -c load src/a.ts",
            "sh -c load src/b.ts"
        ]
    );
    // With no speculation asked for, or no load template, picked paths answer nothing: a
    // guest cannot name the command it answers.
    let picks = vec![frame("s", "true\n"), frame("p0", "")];
    assert!(answers_of(picks.clone(), &[], &[], Some(&template), None).is_empty());
    assert!(answers_of(picks.clone(), &[], &[], None, Some(&speculate)).is_empty());
    assert_eq!(
        keys(answers_of(picks, &[], &loads, None, None)),
        Vec::<String>::new()
    );
    // Picks that leave the root, or more than the speculation may pick, are all dropped, and
    // only the first list of picks counts.
    for bad in ["/etc/passwd\n", "../x\n", "a\nb\nc\nd\n"] {
        let frames = vec![frame("s", bad), frame("p0", "x")];
        assert!(
            answers_of(frames, &[], &[], Some(&template), Some(&speculate)).is_empty(),
            "{bad:?}"
        );
    }
    // A picked name that is not UTF-8 keeps its place: the load after it is still its own.
    let mut raw = frame("s", "");
    raw.stdout = b"one.ts\nbad\xff.ts\nthree.ts\n".to_vec();
    let three = Speculate {
        max_files: 3,
        ..speculate.clone()
    };
    let got = answers_of(
        vec![raw, frame("p0", "1"), frame("p1", "2"), frame("p2", "3")],
        &[],
        &[],
        Some(&template),
        Some(&three),
    );
    assert_eq!(got.len(), 2);
    assert_eq!(got[&words("sh -c load one.ts")].stdout, b"1");
    assert_eq!(got[&words("sh -c load three.ts")].stdout, b"3");
    let twice = vec![
        frame("s", "one.ts\n"),
        frame("s", "two.ts\n"),
        frame("p0", "x"),
    ];
    assert_eq!(
        keys(answers_of(
            twice,
            &[],
            &[],
            Some(&template),
            Some(&speculate)
        )),
        ["sh -c load one.ts"]
    );
}

/// The frames the mux prints for `commands` alone under `sh`, with a frame cap of `cap`.
fn mux_frames(commands: &[&str], cap: u64) -> Vec<Frame> {
    let mut argv: Vec<String> = vec![
        "-c".into(),
        MUX.into(),
        MUX_NAME.into(),
        cap.to_string(),
        TOTAL_BYTES.to_string(),
        commands.len().to_string(),
    ];
    argv.extend(commands.iter().map(|c| (*c).to_owned()));
    argv.extend([String::new(), "0".into()]);
    let out = Command::new("sh").args(&argv).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    frames(&out.stdout)
}

#[test]
fn a_failed_head_on_standard_error_flags_the_frame_skipped() {
    // A `head` that fails only when its output is the captured stderr (a full disk there).
    let bin = tempfile::tempdir().unwrap();
    let real = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v head"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let fake = bin.path().join("head");
    std::fs::write(
        &fake,
        format!(
            "#!/bin/sh\nif [ \"$(cat)\" = err ]; then exit 2; fi\nexec {} \"$@\" </dev/null\n",
            real.trim()
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        bin.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let argv = [
        "-c",
        MUX,
        MUX_NAME,
        "1024",
        "4096",
        "1",
        "echo err >&2; exit 1",
        "",
        "0",
    ];
    let out = Command::new("sh")
        .args(argv)
        .env("PATH", path)
        .output()
        .unwrap();
    let got = frames(&out.stdout);
    assert_eq!(got.len(), 1, "{out:?}");
    assert!(got[0].skipped, "stderr lost to a failed head: {:?}", got[0]);
}

#[test]
fn the_mux_caps_standard_error_as_it_caps_standard_output() {
    let noisy = "i=0; while [ $i -lt 400 ]; do echo 0123456789abcdef >&2; i=$((i+1)); done";
    let got = mux_frames(
        &["echo out; echo err >&2; exit 3", noisy, "echo last"],
        1024,
    );
    assert_eq!(got.len(), 3);
    assert_eq!(
        (
            got[0].status,
            got[0].stdout.as_slice(),
            got[0].stderr.as_slice()
        ),
        (3, &b"out\n"[..], &b"err\n"[..])
    );
    assert!(
        got[1].skipped && got[1].stderr.is_empty(),
        "6800 bytes of stderr pass the 1024-byte frame cap: {:?}",
        got[1]
    );
    assert_eq!(got[2].stdout, b"last\n");
}

#[test]
fn the_mux_removes_its_files_when_told_to_stop() {
    // The mux's own command ends it, as an executor's timeout does: `M` is the mux's process.
    let tmp = tempfile::tempdir().unwrap();
    let argv = [
        "-c",
        r#"M=$$; export M; exec sh -c "$0" "$@""#,
        MUX,
        MUX_NAME,
        "1024",
        "4096",
        "2",
        "echo kept",
        r#"kill -TERM "$M""#,
        "",
        "0",
    ];
    let out = Command::new("sh")
        .args(argv)
        .env("TMPDIR", tmp.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(143), "{out:?}");
    assert_eq!(
        std::fs::read_dir(tmp.path()).unwrap().count(),
        0,
        "the mux's temporary directory is gone"
    );
    // Left to end on its own it removes them too.
    let argv = [
        "-c",
        MUX,
        MUX_NAME,
        "1024",
        "4096",
        "1",
        "echo kept",
        "",
        "0",
    ];
    let out = Command::new("sh")
        .args(argv)
        .env("TMPDIR", tmp.path())
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(frames(&out.stdout).len(), 1);
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}
