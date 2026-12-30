//! Deterministic hot-path baseline micro-benchmark for `sw-machined --help` cold-start latency.
//!
//! Marked `#[ignore]` so normal `cargo test` never flakes or slows down. Run with:
//! `cargo test --release --locked -p sw-machined --test perf_baseline -- --ignored --nocapture`
#![allow(
    clippy::disallowed_methods,
    reason = "micro-benchmark spawns sw-machined --help and measures wall-clock latency"
)]

use std::process::Command;
use std::time::Instant;

fn quantile_ns(samples: &mut [u128], num: usize, den: usize) -> u128 {
    samples.sort_unstable();
    let idx = (samples.len().saturating_sub(1) * num) / den;
    samples[idx]
}

#[test]
#[ignore = "perf baseline benchmark; run explicitly with --ignored --nocapture"]
fn bench_machined_help_cold_start() {
    let bin = env!("CARGO_BIN_EXE_sw-machined");
    for _ in 0..3 {
        let out = Command::new(bin).arg("--help").output().expect("warmup");
        assert!(out.status.success());
    }
    let mut samples = Vec::with_capacity(30);
    for _ in 0..30 {
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): micro-benchmark timing
        let t0 = Instant::now();
        let out = Command::new(bin).arg("--help").output().expect("run");
        let elapsed = t0.elapsed().as_nanos();
        assert!(out.status.success());
        samples.push(elapsed);
    }
    let p50_ms = quantile_ns(&mut samples, 50, 100) as f64 / 1_000_000.0;
    let p95_ms = quantile_ns(&mut samples, 95, 100) as f64 / 1_000_000.0;
    let mean_ms = (samples.iter().sum::<u128>() as f64 / samples.len() as f64) / 1_000_000.0;
    eprintln!(
        "BENCH sw_machined_help_cold_start iters=30 p50_ms={p50_ms:.2} p95_ms={p95_ms:.2} mean_ms={mean_ms:.2}"
    );
}
