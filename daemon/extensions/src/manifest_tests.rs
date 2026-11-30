use super::*;

#[test]
fn capability_ids_are_globally_namespaced() {
    for good in [
        "testconn.http.probe.v1",
        "ext.transport.fetch.v12",
        "a.b-c.v1",
    ] {
        assert!(valid_id(good), "{good}");
    }
    for bad in [
        "probe",
        "probe.v1",
        "Test.http.v1",
        "a.b.v0",
        "a.b.v",
        "a..b.v1",
    ] {
        assert!(!valid_id(bad), "{bad}");
    }
}

#[test]
fn this_host_is_named_as_the_contract_names_platforms() {
    let platform = platform();
    assert!(
        ["linux/amd64", "linux/arm64", "darwin/arm64", "darwin/amd64"].contains(&platform.as_str()),
        "{platform}"
    );
}
