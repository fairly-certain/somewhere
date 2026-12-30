//! Crate target entries split out to stay comfortably under the file-size ceiling.

use crate::targets::{ALL, BUNDLE_ROWS, EVERY_FILE, Target, empty_target};

pub(crate) fn core_and_family_targets() -> Vec<(&'static str, Target)> {
    vec![
        (
            "sw-kernel",
            Target {
                why: "the power-loss sweep over the kernel's commits",
                sweep: EVERY_FILE,
                kill: &[ALL],
                make: &["rust-boundary"],
                tests: &[&[
                    "-p",
                    "sw-scenario",
                    "--features",
                    "faults",
                    "--test",
                    "storage_loss",
                ]],
                ..empty_target()
            },
        ),
        (
            "sw-kernel-types",
            Target {
                why: "the power-loss sweep over the kernel's commits",
                sweep: EVERY_FILE,
                kill: &[ALL],
                make: &["rust-boundary"],
                tests: &[&[
                    "-p",
                    "sw-scenario",
                    "--features",
                    "faults",
                    "--test",
                    "storage_loss",
                ]],
                ..empty_target()
            },
        ),
        (
            "sw-policy",
            Target {
                why: "the power-loss sweep over the kernel's policy decisions",
                sweep: EVERY_FILE,
                kill: &[ALL],
                make: &["rust-boundary"],
                ..empty_target()
            },
        ),
        (
            "sw-store",
            Target {
                why: "the power-loss sweep over the store",
                sweep: EVERY_FILE,
                kill: &[ALL],
                tests: &[
                    &["-p", "sw-power-loss"],
                    &[
                        "-p",
                        "sw-scenario",
                        "--features",
                        "faults",
                        "--test",
                        "storage_loss",
                    ],
                ],
                ..empty_target()
            },
        ),
        (
            "sw-power-loss",
            Target {
                why: "the power-loss sweep it cuts power for",
                tests: &[&[
                    "-p",
                    "sw-scenario",
                    "--features",
                    "faults",
                    "--test",
                    "storage_loss",
                ]],
                ..empty_target()
            },
        ),
        (
            "sw-digest",
            Target {
                sweep: EVERY_FILE,
                kill: BUNDLE_ROWS,
                ..empty_target()
            },
        ),
        (
            "sw-ident",
            Target {
                make: &["rust-boundary"],
                ..empty_target()
            },
        ),
        (
            "sw-claims",
            Target {
                make: &["rust-boundary"],
                ..empty_target()
            },
        ),
        (
            "sw-conditions",
            Target {
                make: &["rust-boundary"],
                ..empty_target()
            },
        ),
        (
            "sw-family-claims",
            Target {
                gates_run: &["test_forged_rust_optimised_binary"],
                ..empty_target()
            },
        ),
        (
            "sw-family-ingress",
            Target {
                gates_run: &["test_forged_rust_optimised_binary"],
                ..empty_target()
            },
        ),
        (
            "sw-family-network",
            Target {
                gates_run: &["test_forged_rust_optimised_binary"],
                ..empty_target()
            },
        ),
        (
            "sw-family-work",
            Target {
                make: &["rust-boundary"],
                gates_run: &["test_forged_rust_optimised_binary"],
                ..empty_target()
            },
        ),
        (
            "sw-compute",
            Target {
                sweep: EVERY_FILE,
                kill: &[ALL],
                ..empty_target()
            },
        ),
        (
            "sw-compose",
            Target {
                sweep: EVERY_FILE,
                kill: &[ALL],
                ..empty_target()
            },
        ),
        (
            "sw-provider-fake",
            Target {
                why: "the conformance suite over the fake kind and its broken variants",
                sweep: EVERY_FILE,
                tests: &[&[
                    "-p",
                    "sw-provider-fake",
                    "--features",
                    "faults",
                    "--test",
                    "conformance",
                ]],
                ..empty_target()
            },
        ),
        (
            "sw-scenario",
            Target {
                sweep: EVERY_FILE,
                ..empty_target()
            },
        ),
        (
            "sw-family-machines",
            Target {
                sweep: &["S23"],
                kill: &[ALL],
                gates_run: &[
                    "test_forged_serves_the_machines",
                    "test_the_clis_wake",
                    "test_the_clis_provision",
                    "test_a_provision",
                    "test_a_cancel_of_a_provision",
                    "test_a_delete",
                    "test_a_create_killed",
                    "test_the_clis_undo",
                    "test_a_cancelled_create",
                    "test_forge_logs_follows_a_machines_log",
                    "test_forged_rust_optimised_binary",
                ],
                live: &["SOMEWHERE_DOCKER_LIVE=1 make live-docker-export"],
                ..empty_target()
            },
        ),
        (
            "sw-family-pools",
            Target {
                why: "the planted reset that skips the revoke",
                kill: &["pool-reset", "pool-fill"],
                gates_run: &[
                    "test_forged_rust_optimised_binary",
                    "test_forge_daemon_status",
                ],
                tests: &[&["-p", "sw-family-pools", "--features", "planted"]],
                live: &["SOMEWHERE_DOCKER_LIVE=1 make live-docker-pool"],
                ..empty_target()
            },
        ),
        (
            "sw-family-access",
            Target {
                why: "the planted decision that skips the epoch",
                gates_run: &[
                    "test_forged_rust_optimised_binary",
                    "test_forge_daemon_status",
                ],
                tests: &[&[
                    "-p",
                    "sw-family-access",
                    "--features",
                    "planted",
                    "--test",
                    "family",
                ]],
                live: &["SOMEWHERE_DOCKER_LIVE=1 make live-docker-broker"],
                ..empty_target()
            },
        ),
        (
            "sw-family-accounts",
            Target {
                gates_run: &[
                    "test_an_aws_login_request",
                    "test_forged_rust_optimised_binary",
                ],
                ..empty_target()
            },
        ),
        (
            "sw-family-compute",
            Target {
                gates_run: &[
                    "test_forged_rust_optimised_binary",
                    "test_forge_daemon_status",
                ],
                ..empty_target()
            },
        ),
        (
            "sw-family-secrets",
            Target {
                gates_run: &[
                    "test_forged_rust_optimised_binary",
                    "test_forge_daemon_status",
                ],
                ..empty_target()
            },
        ),
        (
            "sw-family-vpn",
            Target {
                gates_run: &[
                    "test_multi_vpn_profile_lifecycle_and_status_through_swd",
                    "test_forged_rust_optimised_binary",
                ],
                ..empty_target()
            },
        ),
        (
            "sw-family-workspace",
            Target {
                gates_run: &[
                    "test_forged_rust_optimised_binary",
                    "test_forge_daemon_status",
                ],
                ..empty_target()
            },
        ),
    ]
}

pub(crate) fn platform_and_tool_targets() -> Vec<(&'static str, Target)> {
    vec![
        (
            "sw-broker",
            Target {
                why: "the planted broker that forwards a guest's credential",
                tests: &[&[
                    "-p",
                    "sw-broker",
                    "--features",
                    "planted",
                    "--test",
                    "broker",
                ]],
                live: &["SOMEWHERE_DOCKER_LIVE=1 make live-docker-broker"],
                ..empty_target()
            },
        ),
        (
            "sw-extensions",
            Target {
                why: "the planted start that skips the executable's digest",
                kill: BUNDLE_ROWS,
                gates_run: &[
                    "test_a_compiled_capabilitys_timeout",
                    "test_a_wedged_compiled_handler",
                    "test_a_draining_module",
                    "test_the_subprocess_host",
                    "test_a_connector_that",
                    "test_a_slow_connector",
                    "test_a_bundle",
                    "test_an_executable_replaced",
                    "test_the_confirm_ask",
                    "test_forged_rust_optimised_binary",
                ],
                make: &["compat-check"],
                tests: &[&[
                    "-p",
                    "sw-extensions",
                    "--features",
                    "planted",
                    "--test",
                    "security",
                    "--test",
                    "provider",
                ]],
                live: &["make live-untrusted"],
                ..empty_target()
            },
        ),
        (
            "sw-bundle",
            Target {
                kill: BUNDLE_ROWS,
                gates_run: &[
                    "test_a_docker_instance_served_by_its_bundle",
                    "test_the_subprocess_host",
                    "test_a_bundle",
                    "test_an_executable_replaced",
                    "test_forged_rust_optimised_binary",
                ],
                live: &["make live-untrusted"],
                ..empty_target()
            },
        ),
        (
            "sw-sdk",
            Target {
                kill: BUNDLE_ROWS,
                make: &["rust-boundary"],
                gates_run: &[
                    "test_a_docker_instance_served_by_its_bundle",
                    "test_the_subprocess_host",
                    "test_a_bundle",
                    "test_an_executable_replaced",
                    "test_forged_rust_optimised_binary",
                ],
                live: &["make live-untrusted"],
                ..empty_target()
            },
        ),
        (
            "sw-provider-docker",
            Target {
                kill: &[ALL],
                gates_run: &[
                    "test_a_docker_instance_served_by_its_bundle",
                    "test_forged_rust_optimised_binary",
                ],
                live: &["SOMEWHERE_DOCKER_LIVE=1 make live-docker"],
                ..empty_target()
            },
        ),
        (
            "sw-core",
            Target {
                why: "the step loop under S8's load with a hung listing",
                kill: BUNDLE_ROWS,
                make: &["rust-boundary"],
                tests: &[&["-p", "sw-core", "--test", "step"]],
                ..empty_target()
            },
        ),
        (
            "swd",
            Target {
                kill: BUNDLE_ROWS,
                ..empty_target()
            },
        ),
        (
            "sw-harness",
            Target {
                why: "the daemon-wiring rows, which forged-rust runs",
                gates: true,
                ..empty_target()
            },
        ),
        (
            "sw-gates",
            Target {
                why: "the cut gates suite against the Rust swd",
                gates: true,
                ..empty_target()
            },
        ),
        ("sw-transport", empty_target()),
        (
            "sw-federation",
            Target {
                gates_run: &[
                    "test_pair",
                    "test_startup_resnapshot_recovery",
                    "test_forge_logs_follows_a_machine_on_the_other_host",
                    "test_a_relay",
                    "test_a_runs_intent",
                    "test_the_workflow_owner",
                    "test_a_hung_peer",
                    "test_forged_rust_optimised_binary",
                ],
                ..empty_target()
            },
        ),
        (
            "sw-provider-apple",
            Target {
                live: &["the Mac gate, on the Mac"],
                ..empty_target()
            },
        ),
        (
            "sw-provider-firecracker",
            Target {
                why: "the published clones the inventory leaves out (F128)",
                tests: &[&[
                    "-p",
                    "sw-provider-firecracker",
                    "--test",
                    "kind",
                    "--",
                    "published_clone_the_runtime_observes",
                ]],
                live: &["SOMEWHERE_FIRECRACKER_LIVE=1 make live-firecracker-kill"],
                ..empty_target()
            },
        ),
        ("sw-provider-hostdir", empty_target()),
        (
            "sw-contract",
            Target {
                make: &[
                    "rust-contract-check",
                    "contract-check",
                    "compat-check",
                    "rust-boundary",
                ],
                gates: true,
                ..empty_target()
            },
        ),
        ("sw-config", empty_target()),
        (
            "sw-contract-gen",
            Target {
                make: &["rust-contract-check"],
                ..empty_target()
            },
        ),
        (
            "sw-contract-guard",
            Target {
                make: &["contract-drift", "rust-contract-check"],
                ..empty_target()
            },
        ),
        (
            "sw-boundary",
            Target {
                make: &["rust-boundary"],
                ..empty_target()
            },
        ),
        (
            "sw-intent-types",
            Target {
                make: &["contract-drift"],
                ..empty_target()
            },
        ),
        ("sw-conform", empty_target()),
        ("sw-golden", empty_target()),
        ("sw-hostfile", empty_target()),
        ("sw-runtime-wire", empty_target()),
        (
            "sw-guest-protocol-derive",
            Target {
                make: &["guestd-rust"],
                ..empty_target()
            },
        ),
        (
            "sw-conformance",
            Target {
                kill: BUNDLE_ROWS,
                ..empty_target()
            },
        ),
        (
            "sw-client-core",
            Target {
                make: &["client-core", "compat-check"],
                ..empty_target()
            },
        ),
        ("sw-client-remote", empty_target()),
        ("sw-federation-iroh", empty_target()),
        ("sw-emu-bridge", empty_target()),
        (
            "sw-guestd",
            Target {
                make: &["guestd-rust"],
                ..empty_target()
            },
        ),
        (
            "sw-guest-protocol",
            Target {
                make: &["guestd-rust"],
                ..empty_target()
            },
        ),
        (
            "sw-names",
            Target {
                make: &["names-check"],
                ..empty_target()
            },
        ),
        (
            "sw-verb",
            Target {
                kill: &[ALL],
                ..empty_target()
            },
        ),
        ("sw-tools-core", empty_target()),
        ("sw-lane", empty_target()),
        ("sw-register", empty_target()),
        ("sw-scorecard", empty_target()),
        ("sw-worktree", empty_target()),
        ("sw-land", empty_target()),
        ("sw-checks", empty_target()),
        ("sw-dev-loop", empty_target()),
        ("sw-eval", empty_target()),
        ("sw-testcloud", empty_target()),
        ("sw-testconn", empty_target()),
        ("boundary-drill", empty_target()),
        ("sw-client-cli-core", empty_target()),
        ("sw-client-cli-workspace", empty_target()),
        ("sw-client-cli-compute", empty_target()),
        ("sw-client-cli-admin", empty_target()),
        ("sw-client-cli-updater", empty_target()),
        ("sw-client-cli", empty_target()),
        ("sw-machined-core", empty_target()),
        ("sw-machined-guest", empty_target()),
        ("sw-machined-store", empty_target()),
        ("sw-machined-base", empty_target()),
        ("sw-machined-drivers", empty_target()),
        ("sw-machined-server", empty_target()),
        ("sw-machined", empty_target()),
    ]
}
