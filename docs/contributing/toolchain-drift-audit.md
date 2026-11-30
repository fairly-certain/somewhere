# Toolchain drift audit

Assess whether the environment's pinned and floating tooling remains supportable without changing the repository or any machine.

## Sources and scope

1. Read the pins and installation mechanisms in `clients/cli/pkg/assets/default-config.yaml`, `clients/cli/pkg/assets/provision/`, `clients/cli/go.mod`, `runtime/go.mod`, `tools/go.mod`, root `Makefile`, `tools/scripts/install.sh`, and the release workflow.
2. When local seed checkouts exist, read their declared requirements such as `.nvmrc`, `package.json` engines, Gradle toolchains, SDKMAN files, and Maven configuration. Do not modify or build those repositories.
3. Check current availability, maintenance status, and compatibility using primary upstream sources. Prefer official release notes, support policies, package registries, and vendor distributions. Include source links and the date checked.
4. Review at least Go, golangci-lint, Rust, Node default and compatibility versions, pnpm, Yarn, agent-browser, Chrome DevTools MCP (`toolchain.chrome_devtools_mcp`), PostgreSQL, Playwright's host/platform assumption, GitHub Actions, and installer URLs that track `master` or `latest`.
5. For Chrome DevTools MCP, check the npm release and upstream release notes, Node engine requirements, Chrome requirements, and the flags used by the Somewhere launcher. Propose a pin change only after checking the update procedure in `docs/agents/agent-tools.md`: verify the MCP handshake, browser navigation, console/network tools, a performance trace, and client registrations in a disposable home. Hosts update with `sw host sync-agent-tools`; existing machines update with `sw machine sync-agent-tools`. Never use floating `@latest` registrations.
6. For the Linux runtime, read `runtime/internal/runtimevmm/releases.json`, `clients/cli/pkg/assets/runtime/image/pins.json`, and the kernel's `pins.json` and `features.json` under `clients/cli/pkg/assets/runtime/kernel/`. Check Firecracker and jailer as a matched static pair against upstream releases. Check host and guest kernel support policy, vendor source, package snapshot age and the required guest features. Distinguish the CLI's catalog from the pinned system service using read-only `sw host runtime status`, `vmm-status` and `artifacts` when accessible. Report unavailable access without bypassing stale login groups. Proposed updates need native KVM, application and snapshot/reboot recovery checks. Retain approved versions while machines or saved states reference them.
7. For the native work VPN gateway's bundled OpenVPN, read the pins in `tools/scripts/build-openvpn.sh`. Check the OpenVPN 2.x and OpenSSL 3.5 long-term support security advisories, and LZO and LZ4 releases. An advisory affecting the TLS client, data channel or management interface is urgent; a non-latest pin alone is not. Proposed updates follow "Bundled OpenVPN" in `docs/proposals/vpn/work-vpn-installable-gateway-plan.md`: verify the release signature against the published key fingerprint, pin the new SHA-256, rebuild with `make openvpn`, and repeat the TLS tunnel check.

## Safety boundary

- This audit is report-only. Do not edit files, install packages, execute remote installer scripts, provision or restart machines, refresh repositories, deploy, commit, or push.
- Never read or print `.env`, credentials, tokens, or secret values.
- Do not recommend a version solely because it is newer. Account for the application constraints and the cost of rolling a change into every machine.
- Distinguish an unsupported or unavailable pin from a merely non-latest pin. Call out uncertainty when an upstream source cannot establish compatibility.

## Report

Return a compact table with: component, current value or mechanism, application constraint, upstream status, recommendation (`keep`, `watch`, `test update`, or `blocking`), and evidence.

Finish with no more than three prioritized follow-ups. For every proposed update, state the focused validation that should be run in a disposable clone before changing `provision.sh`. If everything remains suitable, say so and make no changes.
