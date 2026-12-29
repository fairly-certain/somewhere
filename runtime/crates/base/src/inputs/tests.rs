use std::collections::BTreeMap;

use super::*;

fn sample_digest(ch: char) -> String {
    ch.to_string().repeat(64)
}

fn sample_id(ch: char) -> String {
    ch.to_string().repeat(32)
}

fn sample_inputs() -> BaseBuildInputs {
    BaseBuildInputs {
        schema: 2,
        gitlab_base_url: "ssh://git@gitlab.example.test:2222".to_owned(),
        repository_manifest: "backends/api backends/api\n".to_owned(),
        provision_sha256: sample_digest('a'),
        delivery: Some(Delivery::Mirror),
        mirror_url: Some("git://172.22.0.1".to_owned()),
        delivery_mode: InputDeliveryMode::Local,
        repositories: vec![Revision {
            path: "backends/api".to_owned(),
            branch: "main".to_owned(),
            commit: "b".repeat(40),
        }],
        pack: None,
    }
}

#[test]
fn build_inputs_validate_and_hash_deterministically() {
    let inputs = sample_inputs();
    assert_eq!(inputs.bundle_count(), 0);
    let d1 = inputs.digest().unwrap();
    let d2 = inputs.digest().unwrap();
    assert_eq!(d1, d2);
    assert!(is_sha256_hex(&d1));

    let mut bad = inputs.clone();
    bad.repositories[0].path = "../escape".to_owned();
    assert!(bad.validate().is_err());

    let mut bad_url = inputs;
    bad_url.gitlab_base_url = "https://gitlab.example.test".to_owned();
    assert!(bad_url.validate().is_err());
}

#[test]
fn manifest_verification_refuses_tampering_and_duplicates() {
    let inputs = sample_inputs();
    let manifest = InputManifest {
        schema: 1,
        files: vec![
            InputFile {
                name: PLAN_NAME.to_owned(),
                bytes: 120,
                sha256: sample_digest('1'),
            },
            InputFile {
                name: PROVISION_NAME.to_owned(),
                bytes: 4096,
                sha256: sample_digest('a'),
            },
        ],
    };
    let bytes = serde_json::to_vec(&manifest).unwrap();
    let digest = sha256_hex(&bytes);
    let verified = verify_input_manifest(&bytes, &digest, &inputs).unwrap();
    assert_eq!(verified.files.len(), 2);

    assert!(verify_input_manifest(&bytes, &sample_digest('f'), &inputs).is_err());

    let mut tampered_inputs = inputs;
    tampered_inputs.provision_sha256 = sample_digest('c');
    assert!(verify_input_manifest(&bytes, &digest, &tampered_inputs).is_err());
}

#[test]
fn external_pack_requires_matching_pack_digest() {
    let mut inputs = sample_inputs();
    inputs.delivery_mode = InputDeliveryMode::ExternalPack;
    assert!(inputs.validate().is_err());
    inputs.pack = Some(ProvisionPack {
        archive_sha256: sample_digest('a'),
        archive_bytes: 1024,
        guest_sha256: sample_digest('d'),
    });
    assert!(inputs.validate().is_ok());
}

#[test]
fn build_and_data_plans_validate_and_refuse_db_collision() {
    let build = BaseBuildPlan {
        schema: 1,
        inputs_sha256: sample_digest('1'),
        target: BuildTarget {
            machine_id: sample_id('1'),
            root_id: sample_id('2'),
            root_guid: "42".to_owned(),
            guest_user: "builder".to_owned(),
            guest_machine_id: sample_id('3'),
            kernel_release: "6.8.0-generic".to_owned(),
            url_host: "builder.local".to_owned(),
            host_alias: "172.22.0.1".to_owned(),
        },
        platform: "linux-amd64".to_owned(),
        companion_sha256: sample_digest('2'),
        guest_settings: BTreeMap::new(),
        network: Some(BuildNetwork {
            mode: "direct".to_owned(),
            socks_port: None,
            registry_address: None,
        }),
        pack: None,
    };
    let build_sha = build.digest().unwrap();
    let data = BaseDataPlan::new(BaseDataInputs {
        schema: 1,
        build_plan_sha256: build_sha,
        build_result_sha256: sample_digest('3'),
        companion_sha256: sample_digest('2'),
        database_host: "10.0.0.5".to_owned(),
        database_port: 5432,
        local_database_host: "127.0.0.1".to_owned(),
        local_database_port: 5432,
        local_database_name: "app".to_owned(),
        remote_database_name: "app".to_owned(),
        selection_policy: DATA_SELECTION_POLICY.to_owned(),
        schema_policy: Some(SCHEMA_DEPENDENCY_POLICY.to_owned()),
        delivery_mode: InputDeliveryMode::Local,
    })
    .unwrap();
    assert!(data.validate().is_ok());
    assert!(
        validate_loopback_database_target("127.0.0.1", "localhost", 5432, 5432, "app", "app")
            .is_err()
    );
}

#[test]
fn refresh_build_planner_reuses_only_matching_observed_outputs() {
    let targets = vec![RefreshTarget {
        name: "api".to_owned(),
        repository: "backends/api".to_owned(),
        libraries: vec![],
        command: "build".to_owned(),
        outputs: vec!["api.jar".to_owned()],
        fingerprint: String::new(),
        action: String::new(),
        reason: String::new(),
        always_select: true,
    }];
    let revs = vec![Revision {
        path: "backends/api".to_owned(),
        branch: "main".to_owned(),
        commit: "a".repeat(40),
    }];
    let mut outputs = BTreeMap::new();
    outputs.insert("api".to_owned(), sample_digest('e'));
    let first = plan_refresh_builds(&targets, &revs, &[], "env-1", &[], &outputs);
    assert_eq!(first[0].action, "build");

    let receipts = vec![BuildReceipt {
        target: "api".to_owned(),
        fingerprint: first[0].fingerprint.clone(),
        outcome: "ok".to_owned(),
        output: sample_digest('e'),
    }];
    let second = plan_refresh_builds(&targets, &revs, &[], "env-1", &receipts, &outputs);
    assert_eq!(second[0].action, "reuse");

    let third = plan_refresh_builds(&targets, &revs, &[], "env-2", &receipts, &outputs);
    assert_eq!(third[0].action, "build");
}
