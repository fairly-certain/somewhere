# The Rust workspace's gates, the client core and guest agent, the app contract and the
# generated skills. Included by root Makefile; recipes run at the repository root.

.PHONY: contract contract-check contract-drift compat-check registry-export registry-bless registry-check skills skills-check skills-registry names names-check swd-debug rust rust-fmt rust-clippy rust-test rust-test-slow-commits rust-sweep rust-power-loss rust-deny rust-boundary rust-contract-check rust-fuzz client-core guestd-rust

# The app contract: contract/openapi.yaml generates Rust wire types, daemon routes and TS wire types.
contract:
	cargo run --quiet --locked -p sw-contract-gen

contract-drift:
	cargo build --locked --quiet -p sw-contract-guard && "$(TOOLS_CARGO_TARGET_DIR)/debug/sw-contract-guard" "$(CURDIR)" $(CONTRACT_GUARD_ARGS)

contract-check: rust-contract-check contract-drift compat-check
	cargo test --locked --quiet -p sw-kernel --test kernel -- registration_refuses_a_reconcilable_write_without_its_interrupted_history
	cargo test --locked --quiet -p sw-family-machines -p sw-family-vpn --test family -- classes:: recovery::

# Cross-version wire and manifest compatibility gate (N-1 / N / N+1).
compat-check:
	cargo test --locked -p sw-contract --test compat
	cargo test --locked -p sw-extensions --test compat
	cargo test --locked -p sw-client-core --test compat

swd-debug:
	cargo build -p swd --locked --bin swd

CLI_DEBUG := $(TOOLS_CARGO_TARGET_DIR)/debug/somewhere
cli-debug:
	cargo build -p sw-client-cli --locked --bin somewhere

REGISTRY_EXPORT := $(TOOLS_CARGO_TARGET_DIR)/sw-registry.json
REGISTRY_EXPORT_SHA := $(REGISTRY_EXPORT).sha256
REGISTRY_INPUT = $(if $(SKILLS_REGISTRY),$(SKILLS_REGISTRY),$(REGISTRY_EXPORT))

registry-export: swd-debug
	@mkdir -p "$(dir $(REGISTRY_EXPORT))"; \
	tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	$(PRINT_REGISTRY) >"$$tmp/sw-registry.json" || exit 1; \
	if command -v sha256sum >/dev/null 2>&1; then \
		sum="$$(sha256sum "$$tmp/sw-registry.json")" || { echo "registry-export: sha256sum failed" >&2; exit 1; }; \
	else \
		sum="$$(shasum -a 256 "$$tmp/sw-registry.json")" || { echo "registry-export: shasum failed" >&2; exit 1; }; \
	fi; \
	digest="$$(printf '%s\n' "$$sum" | awk 'NR==1 {print $$1}')" || { echo "registry-export: failed to parse checksum" >&2; exit 1; }; \
	printf '%s\n' "$$digest" | grep -Eq '^[0-9a-f]{64}$$' || { echo "registry-export: invalid sha256 digest: $$digest" >&2; exit 1; }; \
	printf '%s\n' "$$digest" >"$$tmp/sw-registry.json.sha256" || exit 1; \
	mv "$$tmp/sw-registry.json" "$(REGISTRY_EXPORT)" && \
	mv "$$tmp/sw-registry.json.sha256" "$(REGISTRY_EXPORT_SHA)"

registry-bless: $(if $(SKILLS_REGISTRY),,registry-export) cli-debug
	"$(CLI_DEBUG)" internal names-generate --registry "$(REGISTRY_INPUT)" --root "$(CURDIR)"
	"$(CLI_DEBUG)" skills generate --registry "$(REGISTRY_INPUT)" --dir "$(CURDIR)/clients/assets/skills"

registry-check: $(if $(SKILLS_REGISTRY),,registry-export) cli-debug
	@tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	"$(CLI_DEBUG)" internal names-generate --registry "$(REGISTRY_INPUT)" --root "$$tmp/root" >/dev/null || exit 1; \
	status=0; for f in $(NAMES_FILES); do \
		diff -u "$$tmp/root/$$f" "$$f" || { echo "$$f differs from swd's registry: run make registry-bless, review and commit it" >&2; status=1; }; \
	done; \
	"$(CLI_DEBUG)" skills generate --registry "$(REGISTRY_INPUT)" --dir "$$tmp/skills" >/dev/null || exit 1; \
	diff -ru "$$tmp/skills" clients/assets/skills || { echo "clients/assets/skills differs from swd's registry: run make registry-bless, review and commit it" >&2; status=1; }; \
	exit $$status

skills: $(if $(SKILLS_REGISTRY),,registry-export) cli-debug
	"$(CLI_DEBUG)" skills generate --registry "$(REGISTRY_INPUT)" --dir "$(CURDIR)/clients/assets/skills"

skills-registry: registry-export
	@test -n "$(OUT)" || { echo "usage: make skills-registry OUT=<path>" >&2; exit 2; }
	@cp "$(REGISTRY_EXPORT)" "$(OUT)"

skills-check: $(if $(SKILLS_REGISTRY),,registry-export) cli-debug
	@tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	"$(CLI_DEBUG)" skills generate --registry "$(REGISTRY_INPUT)" --dir "$$tmp/skills" >/dev/null || exit 1; \
	diff -ru "$$tmp/skills" clients/assets/skills || { echo "clients/assets/skills differs from swd's registry: run make registry-bless, review and commit it" >&2; exit 1; }

NAMES_FILES := core/names/src/generated.rs

names: $(if $(SKILLS_REGISTRY),,registry-export) cli-debug
	"$(CLI_DEBUG)" internal names-generate --registry "$(REGISTRY_INPUT)" --root "$(CURDIR)"

names-check: $(if $(SKILLS_REGISTRY),,registry-export) cli-debug
	@tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	"$(CLI_DEBUG)" internal names-generate --registry "$(REGISTRY_INPUT)" --root "$$tmp/root" >/dev/null || exit 1; \
	status=0; for f in $(NAMES_FILES); do \
		diff -u "$$tmp/root/$$f" "$$f" || { echo "$$f differs from swd's registry: run make registry-bless, review and commit it" >&2; status=1; }; \
	done; exit $$status

rust: rust-fmt rust-clippy rust-test rust-sweep rust-power-loss rust-deny rust-boundary rust-contract-check

rust-fmt:
	cargo fmt --all --check

RUST_WORKSPACE_EXCLUDE := $(if $(filter Darwin,$(shell uname -s)),--exclude sw-guestd,)

RUST_NEXTEST = $(eval RUST_NEXTEST := $(shell NEXTEST_VERSION="$(NEXTEST_VERSION)" tools/scripts/nextest.sh --quiet >/dev/null 2>&1 && echo 1))$(RUST_NEXTEST)
RUST_TEST = $(if $(RUST_NEXTEST),cargo nextest run --locked,cargo test --locked)
RUST_TEST_NOTE = $(if $(RUST_NEXTEST),:,NEXTEST_VERSION="$(NEXTEST_VERSION)" tools/scripts/nextest.sh || echo "$@: falls back to cargo test: no timeout for each test and no flaky check")
RUST_FAULT_PROFILE ?= fast-test
RUST_FAULT_PROFILE_FLAG = $(if $(RUST_NEXTEST),--cargo-profile $(RUST_FAULT_PROFILE),--profile $(RUST_FAULT_PROFILE))

rust-clippy:
	cargo clippy --workspace $(RUST_WORKSPACE_EXCLUDE) --all-targets --locked -- -D warnings
	cargo clippy -p sw-scenario --features faults --all-targets --locked -- -D warnings
	cargo clippy -p swd --features harness --all-targets --locked -- -D warnings
	cargo clippy -p sw-extensions --features planted --all-targets --locked -- -D warnings
	cargo clippy -p sw-family-access -p sw-broker --features planted --all-targets --locked -- -D warnings
	cargo clippy -p sw-family-pools --features planted --all-targets --locked -- -D warnings

rust-test:
	NEXTEST_VERSION="$(NEXTEST_VERSION)" tools/scripts/rust-test.sh --workspace $(RUST_WORKSPACE_EXCLUDE) --locked
	NEXTEST_VERSION="$(NEXTEST_VERSION)" tools/scripts/rust-test.sh -p sw-extensions --features planted --locked --test security --test provider
	NEXTEST_VERSION="$(NEXTEST_VERSION)" tools/scripts/rust-test.sh -p sw-family-access --features planted --locked --test family
	NEXTEST_VERSION="$(NEXTEST_VERSION)" tools/scripts/rust-test.sh -p sw-broker --features planted --locked --test broker
	NEXTEST_VERSION="$(NEXTEST_VERSION)" tools/scripts/rust-test.sh -p sw-family-pools --features planted --locked
	NEXTEST_VERSION="$(NEXTEST_VERSION)" tools/scripts/rust-test.sh -p sw-provider-fake --features faults --locked --test conformance

RUST_SLOW_COMMIT_MS ?= 6
rust-test-slow-commits:
	SOMEWHERE_TEST_COMMIT_DELAY_MS=$(RUST_SLOW_COMMIT_MS) cargo test --workspace $(RUST_WORKSPACE_EXCLUDE) --locked
	SOMEWHERE_TEST_COMMIT_DELAY_MS=$(RUST_SLOW_COMMIT_MS) cargo test -p swd -p sw-store --features swd/harness --locked

rust-sweep:
	@mkdir -p "$(dir $(SCORECARD))"
	@$(RUST_TEST_NOTE)
	reports="$$(mktemp -d)"; trap 'rm -rf "$$reports"' EXIT; \
	export SOMEWHERE_SWEEP_REPORTS="$$reports" SOMEWHERE_SCORECARD="$(SCORECARD)" SOMEWHERE_SCORECARD_COMMIT="$(SCORECARD_COMMIT)" && \
	{ $(RUST_TEST) $(RUST_FAULT_PROFILE_FLAG) -p sw-scenario --features faults --test sweep $(if $(RUST_NEXTEST),,--) sweep; files=$$?; } && \
	$(RUST_TEST) $(RUST_FAULT_PROFILE_FLAG) -p sw-scenario --features faults --test sweep \
		$(if $(RUST_NEXTEST),--run-ignored only --no-capture sweep_total,-- --ignored --exact sweep_total --nocapture) && \
	exit $$files
	SOMEWHERE_SCORECARD="$(SCORECARD)" SOMEWHERE_SCORECARD_COMMIT="$(SCORECARD_COMMIT)" SOMEWHERE_SCORECARD_RUN=quick \
		cargo test --profile "$(RUST_FAULT_PROFILE)" -p sw-core --locked --test step -- --nocapture
	SOMEWHERE_SCORECARD="$(SCORECARD)" SOMEWHERE_SCORECARD_COMMIT="$(SCORECARD_COMMIT)" \
		cargo test --profile "$(RUST_FAULT_PROFILE)" -p sw-provider-firecracker --locked --test kind -- published_clone_the_runtime_observes

rust-store-fixture:
	@test -n "$(CUT)" || { echo "CUT names the cut, such as CUT=m6"; exit 2; }
	SOMEWHERE_STORE_FIXTURE="$(CUT)" cargo test -p sw-scenario --locked --test store_history -- --ignored write_store_fixture

rust-power-loss:
	@mkdir -p "$(dir $(SCORECARD))"
	@$(RUST_TEST_NOTE)
	$(RUST_TEST) $(RUST_FAULT_PROFILE_FLAG) -p sw-power-loss
	SOMEWHERE_SCORECARD="$(SCORECARD)" SOMEWHERE_SCORECARD_COMMIT="$(SCORECARD_COMMIT)" \
		$(RUST_TEST) $(RUST_FAULT_PROFILE_FLAG) -p sw-scenario --features faults --test storage_loss $(if $(RUST_NEXTEST),--success-output immediate,-- --nocapture)

rust-deny:
	@cargo deny --version 2>/dev/null | grep -qx 'cargo-deny $(CARGO_DENY_VERSION)' || \
		cargo install --locked cargo-deny@$(CARGO_DENY_VERSION)
	cargo deny --locked check

rust-contract-check:
	cargo run --quiet --locked -p sw-contract-gen -- --check

rust-boundary:
	cargo test -p sw-boundary --locked

RUST_FUZZTIME ?= 30
rust-fuzz:
	@set -e; cd fuzz; targets="$$(cargo +nightly fuzz list)"; \
	test -n "$$targets" || { echo "cargo-fuzz listed no targets" >&2; exit 1; }; \
	status=0; \
	for target in $$targets; do \
		mkdir -p "corpus/$$target"; \
		seeds="$$(../tools/scripts/lib/rust-fuzz-seeds.sh --root .. "$$target")"; \
		cargo +nightly fuzz run "$$target" "corpus/$$target" "../$$seeds" \
			-- -max_total_time=$(RUST_FUZZTIME) || status=1; \
	done; exit $$status

client-core:
	cargo fmt --check -p sw-client-core && \
		cargo clippy -p sw-client-core --all-targets --locked -- -D warnings && \
		cargo test -p sw-client-core --locked

GUESTD_RUST := target/x86_64-unknown-linux-musl/dist/sw-guestd
guestd-rust:
	cargo fmt --check -p sw-guestd && \
		cargo clippy -p sw-guestd --all-targets --locked -- -D warnings && \
		cargo test -p sw-guestd --locked && \
		$(DIST_CARGO_ENV) RUSTC_WRAPPER= cargo build -p sw-guestd --locked --profile dist --target x86_64-unknown-linux-musl
	SOMEWHERE_GUESTD_BINARY="$(abspath $(GUESTD_RUST))" cargo test --locked -p sw-machined-guest --test external_agent
	SOMEWHERE_GUESTD_BINARY="$(abspath $(GUESTD_RUST))" cargo test --locked -p sw-client-cli-updater --test guestd_verify
