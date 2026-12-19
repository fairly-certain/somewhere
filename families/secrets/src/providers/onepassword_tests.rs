use super::{auth_problem, missing_cli_remediation};

#[test]
fn explicit_auth_modes_cannot_silently_switch_identity() {
    assert!(auth_problem(Some("service-account"), false, false).is_some());
    assert!(auth_problem(Some("service-account"), true, true).is_some());
    assert!(auth_problem(Some("desktop-biometric"), true, false).is_some());
    assert_eq!(auth_problem(Some("service-account"), true, false), None);
    assert_eq!(auth_problem(Some("desktop-biometric"), false, false), None);
    assert_eq!(auth_problem(None, true, false), None);
}

#[test]
fn missing_cli_remediation_matches_platform() {
    assert!(missing_cli_remediation(true).contains("brew install --cask 1password-cli"));
    assert!(!missing_cli_remediation(false).contains("brew install"));
    assert!(missing_cli_remediation(false).contains("package manager"));
}
