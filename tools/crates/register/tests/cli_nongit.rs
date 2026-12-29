use std::fs;

use sw_register::run_cli;

#[test]
fn unknown_subcommand_exits_2_outside_git_repo() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prev = std::env::current_dir().expect("current_dir");
    struct RestoreCwd(std::path::PathBuf);
    impl Drop for RestoreCwd {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }
    let _guard = RestoreCwd(prev);
    let non_git = tmp.path().join("not-a-repo");
    fs::create_dir_all(&non_git).expect("mkdir");
    std::env::set_current_dir(&non_git).expect("set_current_dir");

    let args = vec!["retire".to_owned()];
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(&args, &mut out, &mut err).expect("ok");
    assert_eq!(code, 2);
    let err_s = String::from_utf8(err).expect("utf8");
    assert!(err_s.contains("usage:"), "err={err_s:?}");
    assert!(out.is_empty(), "out={out:?}");
}
