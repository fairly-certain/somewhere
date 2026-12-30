# The cut gates against the Rust swd, the Docker kind's bundle, and the K3 provider
# evaluation. Included by root Makefile; recipes run at the repository root.

.PHONY: docker-bundle conform-mock provider-eval swd-rust swd-rust-gates

GATES_STORES := target/gates-stores

swd-rust:
	rm -rf "$(GATES_STORES)" && mkdir -p "$(GATES_STORES)"
	cargo run --quiet --locked -p sw-land -- harness -- $(MAKE) -C "$(CURDIR)" --no-print-directory swd-rust-gates

SOMEWHERE_GATES_RUN ?=
# The statechart check below reads these two gates' journals even for a scoped run.
GATES_JOURNAL_TESTS := test_the_clis_provision_runs_as_a_composite test_a_cancelled_create_stops_the_machine_it_booted_and_its_undo_deletes_it
GATES_DOLLAR := $$
GATES_RUN_TOKENS = $(strip $(subst ^,,$(subst $(GATES_DOLLAR), ,$(subst |, ,$(value SOMEWHERE_GATES_RUN)))))
swd-rust-gates:
ifneq ($(strip $(value SOMEWHERE_GATES_RUN)),)
	@if [ -z "$(GATES_RUN_TOKENS)" ]; then \
		printf "swd-rust-gates: SOMEWHERE_GATES_RUN='%s' produced no test filter tokens (Rust gate names are snake_case, e.g. test_an_aws_login_request)\n" '$(subst ','\'',$(value SOMEWHERE_GATES_RUN))' >&2; \
		exit 2; \
	fi
	@listed="$$(cargo test --locked -p sw-gates -- --list $(GATES_RUN_TOKENS))" || exit $$?; \
	if ! printf '%s\n' "$$listed" | grep -q ': test$$'; then \
		printf "swd-rust-gates: SOMEWHERE_GATES_RUN='%s' matched no Rust sw-gates tests (Rust gate names are snake_case, e.g. test_an_aws_login_request)\n" '$(subst ','\'',$(value SOMEWHERE_GATES_RUN))' >&2; \
		exit 2; \
	fi
endif
	SOMEWHERE_GATES_STORES="$(abspath $(GATES_STORES))" SOMEWHERE_GATES_REQUIRED=1 cargo test --locked -p sw-gates$(if $(GATES_RUN_TOKENS), -- $(GATES_RUN_TOKENS) $(GATES_JOURNAL_TESTS))
	SOMEWHERE_GATES_STORES="$(abspath $(GATES_STORES))" SOMEWHERE_GATES_REQUIRED=1 \
		cargo test -p sw-scenario --locked --test statechart -- the_gates_journals --nocapture
	SOMEWHERE_GATES_REQUIRED=1 \
		cargo test -p sw-client-core --locked --test client_fixtures -- against_the_harness
	SOMEWHERE_GATES_REQUIRED=1 \
		cargo test -p swd --locked --features harness --test harness -- check_store

DOCKER_BUNDLE_DIR ?= $(HOME)/.config/somewhere/bundles/docker
docker-bundle:
	$(DIST_CARGO_ENV) RUSTC_WRAPPER= cargo build -p sw-provider-docker --locked --profile dist --config .cargo/dist.toml --bin sw-kind-docker
	mkdir -p "$(DOCKER_BUNDLE_DIR)"
	install -m 0700 target/dist/sw-kind-docker "$(DOCKER_BUNDLE_DIR)/sw-kind-docker"
	"$(DOCKER_BUNDLE_DIR)/sw-kind-docker" manifest "$(DOCKER_BUNDLE_DIR)"
	sum="$$( (sha256sum "$(DOCKER_BUNDLE_DIR)/sw-kind-docker" 2>/dev/null || shasum -a 256 "$(DOCKER_BUNDLE_DIR)/sw-kind-docker") | cut -d' ' -f1)"; \
		printf '{"executable": "sw-kind-docker", "executable_sha256": "%s", "trust": "trusted"}\n' "$$sum" >"$(DOCKER_BUNDLE_DIR)/install.json"

# The fake kind is an in-process library. The Fly fixture runs sw-conform and its
# broker against a loopback HTTPS API, including provider process restarts.
conform-mock:
	cargo test --locked -p sw-provider-fake --features faults --test conformance
	cargo build --locked -p sw-conform -p sw-broker --bins
	SOMEWHERE_CONFORM="$(abspath $(or $(CARGO_TARGET_DIR),target))/debug/sw-conform" \
		SOMEWHERE_BROKER="$(abspath $(or $(CARGO_TARGET_DIR),target))/debug/sw-broker" \
		bun providers/compute/fly-machines/test/conform.ts

RUNS ?= 3
PROVIDER_EVAL_BIN := target/provider-eval/bin
provider-eval:
	env -u RUSTFLAGS -u CARGO_BUILD_BUILD_DIR cargo build -p sw-conform -p sw-broker --locked --release --bin sw-conform --bin sw-broker
	mkdir -p $(PROVIDER_EVAL_BIN)
	cargo build --locked -p sw-client-cli --bin somewhere
	install -m 0755 "$(TOOLS_CARGO_TARGET_DIR)/debug/somewhere" "$(abspath $(PROVIDER_EVAL_BIN))/somewhere"
	ln -sf somewhere "$(abspath $(PROVIDER_EVAL_BIN))/sw"
	cargo build --locked --quiet -p sw-testcloud --bin sw-testcloud
	install -m 0755 "$(TOOLS_CARGO_TARGET_DIR)/debug/sw-testcloud" "$(abspath $(PROVIDER_EVAL_BIN))/sw-testcloud"
	install -m 0755 target/release/sw-conform $(PROVIDER_EVAL_BIN)/sw-conform
	install -m 0755 target/release/sw-broker $(PROVIDER_EVAL_BIN)/sw-broker
	SOMEWHERE_BIN="$(abspath $(PROVIDER_EVAL_BIN))/somewhere" SOMEWHERE_TESTCLOUD="$(abspath $(PROVIDER_EVAL_BIN))/sw-testcloud" \
		SOMEWHERE_SDK="$(CURDIR)" sdk/rust/eval/run.sh $(RUNS)
