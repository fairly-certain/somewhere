//! Opt-in live Docker, untrusted bundle, and store-floor gate tests.
//!
//! Ported from:
//! - `tools/internal/gates/docker_kill_test.go` (`test_the_docker_kind_survives_a_real_kill_at_every_boundary`)
//! - `tools/internal/gates/docker_fence_test.go` (`test_the_docker_kind_fences_by_owner_across_daemons_live`, `test_a_docker_fork_three_ways_runs_in_each_copy_live`)
//! - `tools/internal/gates/docker_export_test.go` (`test_the_checkpoint_export_restores_in_isolation_and_survives_kills`)
//! - `tools/internal/gates/docker_broker_test.go` (`test_brokered_access_on_the_live_engine`, `test_await_listening_waits_for_a_listener_that_opens_late`)
//! - `tools/internal/gates/docker_pool_test.go` (`test_agent_runs_borrow_and_return_warm_pool_machines_on_the_live_engine`)
//! - `tools/internal/gates/untrusted_test.go` (`test_an_untrusted_bundle_proves_its_isolation`)
//! - `tools/internal/gates/store_floor_test.go` (`test_the_store_holds_its_floor_on_a_real_small_volume`)
//!
//! Every live Docker test returns early unless `SOMEWHERE_DOCKER_LIVE=1`.
//! The untrusted bundle test returns early unless `SOMEWHERE_HOSTILE_BUNDLE` is set.

mod broker;
mod broker_common;
mod common;
mod driver;
mod engine;
mod export;
mod fence;
mod kill;
mod pool;
mod store_floor;
mod untrusted;
