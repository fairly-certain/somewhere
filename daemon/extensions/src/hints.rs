//! The next action each of the extensions' reasons names when the site that raised it named
//! none (sw_kernel::next).

use sw_kernel::next::{Hint, hint};

/// The extensions' hints, which the composition root adds to the daemon's.
pub const HINTS: &[Hint] = &[
    hint(
        "SW_EXTENSION_BUSY",
        "Retry the same call with the same key once the module's earlier runs end; the generations View lists them.",
    ),
    hint(
        "SW_EXTENSION_TIMEOUT",
        "Read sw://views/operation?operation=<op_ID> for how far it got; send the call again under a new key once the module is fixed.",
    ),
    hint(
        "SW_EXTENSION_EXITED",
        "Read the modules View for the module's state, and start it again with kernel.module.start.v1.",
    ),
    hint(
        "SW_EXTENSION_PROTOCOL",
        "Read the modules View for the module and the host protocol it was built for; the bundle's author rebuilds it.",
    ),
    hint(
        "SW_EXTENSION_NOT_RUNNING",
        "Start the module with kernel.module.start.v1, then retry the same call with the same key.",
    ),
    hint(
        "SW_EXTENSION_HELLO",
        "Read the modules View for the module's state; its author fixes the bundle's start, then start it with kernel.module.start.v1.",
    ),
    hint(
        "SW_EXTENSION_ISOLATION",
        "Read the modules View: an untrusted module runs only on Linux with bubblewrap (bwrap) and the user's systemd service manager, never on macOS, and every module runs boxed, so install bwrap and start swd from the user's session.",
    ),
    hint(
        "SW_CONFINEMENT_UNSUPPORTED_HOST",
        "Read the modules View: Tier-2 untrusted bundles require Linux bubblewrap (bwrap) and cgroup v2 limits; run this bundle inside a Linux container or VM, or install a trusted signed build with kernel.module.upgrade.v1.",
    ),
    hint(
        "SW_HOST_PERMISSION_DENIED",
        "Read the modules View for the bundle's declared host_permissions; add the required view or capability to the manifest and install it again.",
    ),
    hint(
        "SW_EXTENSION_DIGEST",
        "Read the modules View; the bundle's executable is not the one installed, so install the bundle again with its executable's SHA-256.",
    ),
    hint(
        "SW_EXTENSION_SIGNATURE",
        "Read the modules View for the bundle's signer; its publisher signs it again with sw provider sign, or the operator trusts the signer with sw provider signer add, then installs it again.",
    ),
    hint(
        "SW_MODULE_CLASS_GENERATION",
        "Read the modules View for the installed build's digest and send module.class.v1 again naming that Generation.",
    ),
    hint(
        "SW_MODULE_CLASS_REPORT",
        "Run sw provider conform on the installed build until nothing fails or is skipped, install it again with sw provider install, then send module.class.v1 with its report's digest.",
    ),
    hint(
        "SW_MODULE_CLASS_CHAIN",
        "Send module.class.v1 again naming, in chain, each supervisor that adopts what the kind runs by a stable identity after a restart.",
    ),
    hint(
        "SW_MODULE_CLASS_WRITE",
        "Read the modules View; the bundle's directory beside config.toml must be writable by swd, then send module.class.v1 again.",
    ),
    hint(
        "SW_EXTENSION_GRANT",
        "Read sw://views/access for the module's grants and sw://views/decisions for a refused one; set the account its destination names with accounts.set.v1, then start the module again with kernel.module.start.v1.",
    ),
    hint(
        "SW_INTERACTION_INVALID",
        "Read sw://views/operation?operation=<op_ID>: the module asked in a shape the host does not take, which its author fixes.",
    ),
    hint(
        "SW_MODULE_START_FAILED",
        "Read the modules View for why its start hook failed, then start it again with kernel.module.start.v1.",
    ),
    hint(
        "SW_MANIFEST_CAPABILITY_ID",
        "Read the modules View; the bundle's author names its capabilities as <name>.<verb>.v<n> outside kernel.",
    ),
    hint(
        "SW_MANIFEST_PROVIDER",
        "Read the modules View; the bundle's author fixes its provider role, which sw-kind-<kind> manifest writes from the kind's code.",
    ),
    hint(
        "SW_MANIFEST_EXAMPLE",
        "Read the modules View; the bundle's author fixes the example so its input schema takes it.",
    ),
    hint(
        "SW_MANIFEST_HOST_PROTOCOL",
        "Read the daemon View for the host protocol this build speaks; the bundle's author rebuilds for it.",
    ),
    hint(
        "SW_MANIFEST_INCOMPLETE",
        "Read the modules View; the bundle's author completes the manifest member the message names.",
    ),
    hint(
        "SW_MANIFEST_PLATFORM",
        "Read the modules View for the bundles that run on this platform.",
    ),
    hint(
        "SW_MANIFEST_SECRET",
        "Read the modules View; the bundle's author names each service as a destination, whose credential the broker adds, and ships it again.",
    ),
    hint(
        "SW_MANIFEST_UNTRUSTED",
        "Read the modules View; an untrusted bundle names no socket or device and no limit past config.toml's extensions.untrusted, so its author changes the manifest or the operator raises the ceiling with sw config set.",
    ),
    hint(
        "SW_MANIFEST_SCHEMA",
        "Read the modules View; the bundle's author ships the schema document its manifest names beside it.",
    ),
    hint(
        "SW_MANIFEST_CLAIM_TYPE",
        "Read the modules View; the bundle's author fixes the invalid or conflicting claim_types or named_walks declaration.",
    ),
    hint(
        "SW_MANIFEST_FEATURE_UNSUPPORTED",
        "Read the modules View for the host feature the bundle requires; update Forge to a build that supports it.",
    ),
    hint(
        "SW_MODULE_UPGRADE_FETCH_FAILED",
        "Check bundle_registries and network reachability, read the modules View, then retry the same call with the same key.",
    ),
    hint(
        "SW_MODULE_UPGRADE_DIGEST_MISMATCH",
        "Verify the bundle artifact digest in bundles.lock and the registry, read the modules View, then call kernel.module.upgrade.v1 again.",
    ),
    hint(
        "SW_MODULE_UPGRADE_PROMOTION_REFUSED",
        "Ensure a trusted signer, passing conformance.json, and conformance.sig match the build, or raise manually with module.class.v1.",
    ),
    hint(
        "SW_MODULE_UPGRADE_ROLLED_BACK",
        "Read the modules View for the previous running generation and fault evidence; fix the candidate build before calling kernel.module.upgrade.v1 again.",
    ),
    hint(
        "SW_MODULE_UPGRADE_NO_PREVIOUS",
        "Read the modules View; no .previous generation exists to roll back to, so install or upgrade with kernel.module.upgrade.v1.",
    ),
    hint(
        "SW_MODULE_UPGRADE_GENERATION_CHANGED",
        "Read the modules View for the bundle's active digest, then roll back with that expected_generation or leave the newer generation in place.",
    ),
    hint(
        "SW_MODULE_UPGRADE_DRAIN_TIMEOUT",
        "Wait for in-flight operations to finish in the modules View, or raise drain_timeout_ms and retry the same call with the same key.",
    ),
    hint(
        "SW_BUNDLE_POINTER_INVALID",
        "Read the modules View: the bundle's .current pointer is unreadable or dangling, so swd will not guess a generation; repoint or remove it, or install the bundle again with sw provider install.",
    ),
    hint(
        "SW_EXTENSION_INSTALL",
        "Read the modules View for the malformed install the message names; remove that bundle's directory beside config.toml and install it again with sw provider install.",
    ),
];
