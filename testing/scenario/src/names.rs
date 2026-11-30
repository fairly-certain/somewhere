//! The names of the scenario world's own fake capabilities, which no registry row gives:
//! each is written once, here, and read wherever the world registers, dispatches or
//! checks it (development-loop-plan.md, phase 5, the Names bullet).

// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const COMPUTE_ALLOCATE: &str = "compute.allocate.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const WORKLOAD_START: &str = "workload.start.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const WORKFLOW_PREVIEW: &str = "workflow.preview.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const BUILD_FLAKY: &str = "build.flaky.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const VPN_SETUP_ROOT: &str = "vpn.setup.root.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const MACHINE_SIGNAL: &str = "machine.signal.v1";
