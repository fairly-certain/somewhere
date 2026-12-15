//! The Docker kind's bundle executable (provider-kinds-k3.md, "The Docker kind on the SDK"):
//! it serves the kind over host protocol 2 on its standard input and output, and
//! `sw-kind-docker manifest <dir>` writes the bundle's manifest and schemas.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

fn main() -> std::process::ExitCode {
    sw_sdk::run_with_factory::<sw_provider_docker::Docker, _>(
        sw_provider_docker::factory(),
        sw_provider_docker::package(),
    )
}
