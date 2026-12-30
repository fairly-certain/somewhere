//! Opt-in live Firecracker kill, runtime-kill, track D, and brokered guest gate tests.
//!
//! Ported from:
//! - `tools/internal/gates/firecracker_kill_test.go` (`test_the_firecracker_kind_survives_a_real_kill_at_every_boundary`)
//! - `tools/internal/gates/firecracker_runtime_kill_test.go` (`test_the_firecracker_runtime_survives_its_owners_kills`)
//! - `tools/internal/gates/firecracker_trackd_test.go` (`test_track_d_on_the_firecracker_kind_survives_a_real_kill_at_every_boundary`, `test_brokered_access_on_a_firecracker_guest`)
//!
//! Every test returns early unless `SOMEWHERE_FIRECRACKER_LIVE=1`.

mod common;
mod kill;
mod runtime;
mod runtime_kill;
mod stand_in;
mod trackd;
