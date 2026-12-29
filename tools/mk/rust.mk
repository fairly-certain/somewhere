# The Rust workspace's gates, the client core and guest agent, the app contract and the
# generated skills. Included by root Makefile; recipes run at the repository root.

.PHONY: contract contract-check compat-check skills skills-check skills-registry names names-check swd-debug rust rust-fmt rust-clippy rust-test rust-test-slow-commits rust-sweep rust-power-loss rust-deny rust-boundary rust-contract-check rust-fuzz client-core guestd-rust

# The app contract: contract/openapi.yaml generates clients/cli/pkg/contract's types and the
# gateway's strict HTTP server.
contract:
	cd clients/cli/pkg/contract && $(GO) generate ./...
	$(GO) -C clients/cli test ./pkg/cli -run TestContractSamples -update-samples -count=1

contract-check:
	@tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	cp clients/cli/pkg/contract/contract.gen.go clients/cli/pkg/contract/server.gen.go "$$tmp/"; \
	(cd clients/cli/pkg/contract && $(GO) generate ./...) || exit 1; \
	for f in contract.gen.go server.gen.go; do \
		cmp -s "$$tmp/$$f" clients/cli/pkg/contract/$$f || { echo "clients/cli/pkg/contract/$$f was stale; it is now regenerated, review and commit it" >&2; exit 1; }; \
	done
	$(GO) -C clients/cli test ./pkg/cli -run TestContractSamples -count=1
	cargo test --locked --quiet -p sw-kernel --test kernel -- registration_refuses_a_reconcilable_write_without_its_interrupted_history
	cargo test --locked --quiet -p sw-family-machines -p sw-family-vpn --test family -- classes:: recovery::

# Cross-version wire and manifest compatibility gate (N-1 / N / N+1).
compat-check:
	cargo test --locked -p sw-contract --test compat
	cargo test --locked -p sw-extensions --test compat
	cargo test --locked -p sw-client-core --test compat
	$(GO) -C clients/cli test -count=1 -run '^TestCompat' ./pkg/contract/contracttest/

swd-debug:
	cargo build -p swd --locked --bin swd

CLI_DEBUG := $(TOOLS_CARGO_TARGET_DIR)/debug/somewhere
cli-debug:
	cargo build -p sw-client-cli --locked --bin somewhere

skills: swd-debug cli-debug
	@tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	$(PRINT_REGISTRY) >"$$tmp/registry.json" || exit 1; \
	"$(CLI_DEBUG)" skills generate --registry "$$tmp/registry.json" --dir "$(CURDIR)/clients/cli/pkg/assets/skills"

skills-registry: swd-debug
	@test -n "$(OUT)" || { echo "usage: make skills-registry OUT=<path>" >&2; exit 2; }
	@tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	$(PRINT_REGISTRY) >"$(OUT)"

skills-check: $(if $(SKILLS_REGISTRY),,swd-debug) cli-debug
	@tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	reg="$(SKILLS_REGISTRY)"; \
	if [ -z "$$reg" ]; then $(PRINT_REGISTRY) >"$$tmp/registry.json" || exit 1; reg="$$tmp/registry.json"; fi; \
	"$(CLI_DEBUG)" skills generate --registry "$$reg" --dir "$$tmp/skills" >/dev/null || exit 1; \
	diff -ru "$$tmp/skills" clients/cli/pkg/assets/skills || { echo "clients/cli/pkg/assets/skills differs from swd's registry: run make skills, review and commit it" >&2; exit 1; }

NAMES_FILES := core/names/src/generated.rs clients/cli/pkg/capability/names.gen.go

names: swd-debug cli-debug
	@tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	$(PRINT_REGISTRY) >"$$tmp/registry.json" || exit 1; \
	"$(CLI_DEBUG)" internal names-generate --registry "$$tmp/registry.json" --root "$(CURDIR)"

names-check: $(if $(SKILLS_REGISTRY),,swd-debug) cli-debug
	@tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	reg="$(SKILLS_REGISTRY)"; \
	if [ -z "$$reg" ]; then $(PRINT_REGISTRY) >"$$tmp/registry.json" || exit 1; reg="$$tmp/registry.json"; fi; \
	"$(CLI_DEBUG)" internal names-generate --registry "$$reg" --root "$$tmp/root" >/dev/null || exit 1; \
	status=0; for f in $(NAMES_FILES); do \
		diff -u "$$tmp/root/$$f" "$$f" || { echo "$$f differs from swd's registry: run make names, review and commit it" >&2; status=1; }; \
	done; exit $$status

rust: rust-fmt rust-clippy rust-test rust-sweep rust-power-loss rust-deny rust-boundary rust-contract-check

rust-fmt:
	cargo fmt --all --check

RUST_WORKSPACE_EXCLUDE := $(if $(filter Darwin,$(shell uname -s)),--exclude sw-guestd,)

RUST_NEXTEST = $(eval RUST_NEXTEST := $(shell NEXTEST_VERSION="$(NEXTEST_VERSION)" tools/scripts/nextest.sh --quiet >/dev/null 2>&1 && echo 1))$(RUST_NEXTEST)
RUST_TEST = $(if $(RUST_NEXTEST),cargo nextest run --locked,cargo test --locked)
RUST_TEST_NOTE = $(if $(RUST_NEXTEST),:,NEXTEST_VERSION="$(NEXTEST_VERSION)" tools/scripts/nextest.sh || echo "$@: falls back to cargo test: no timeout for each test and no flaky check")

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
	{ $(RUST_TEST) -p sw-scenario --features faults --test sweep $(if $(RUST_NEXTEST),,--) sweep; files=$$?; } && \
	$(RUST_TEST) -p sw-scenario --features faults --test sweep \
		$(if $(RUST_NEXTEST),--run-ignored only --no-capture sweep_total,-- --ignored --exact sweep_total --nocapture) && \
	exit $$files
	SOMEWHERE_SCORECARD="$(SCORECARD)" SOMEWHERE_SCORECARD_COMMIT="$(SCORECARD_COMMIT)" SOMEWHERE_SCORECARD_RUN=quick \
		cargo test -p sw-core --locked --test step -- --nocapture
	SOMEWHERE_SCORECARD="$(SCORECARD)" SOMEWHERE_SCORECARD_COMMIT="$(SCORECARD_COMMIT)" \
		cargo test -p sw-provider-firecracker --locked --test kind -- published_clone_the_runtime_observes

rust-store-fixture:
	@test -n "$(CUT)" || { echo "CUT names the cut, such as CUT=m6"; exit 2; }
	SOMEWHERE_STORE_FIXTURE="$(CUT)" cargo test -p sw-scenario --locked --test store_history -- --ignored write_store_fixture

rust-power-loss:
	@mkdir -p "$(dir $(SCORECARD))"
	cargo test -p sw-power-loss --locked
	SOMEWHERE_SCORECARD="$(SCORECARD)" SOMEWHERE_SCORECARD_COMMIT="$(SCORECARD_COMMIT)" \
		cargo test -p sw-scenario --locked --features faults --test storage_loss -- --nocapture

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
	SOMEWHERE_GUESTD_BINARY="$(abspath $(GUESTD_RUST))" $(GO) -C runtime test -count=1 -run '^TestExternalAgent' ./internal/guestcontrol/
	SOMEWHERE_GUESTD_BINARY="$(abspath $(GUESTD_RUST))" $(GO) -C clients/cli test -count=1 -run '^TestVerify' ./pkg/version/ ./pkg/updater/
