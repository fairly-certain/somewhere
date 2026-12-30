# The live gates on this host's Docker engine and Firecracker runtime, with their locks and
# records. Included by root Makefile; recipes run at the repository root.

.PHONY: live-untrusted live-docker live-docker-kill live-docker-export live-docker-broker live-docker-pool live-firecracker-kill live-firecracker-runtime-kill live-firecracker-trackd live-firecracker-broker live-firecracker-all live-store-floor

DOCKER_LIVE_LOCK = $${TMPDIR:-/tmp}/sw-docker-live-gate.lock
live-docker:
	@[ "$$SOMEWHERE_DOCKER_LIVE" = 1 ] || { echo "live-docker needs SOMEWHERE_DOCKER_LIVE=1 and this host's Docker engine" >&2; exit 2; }
	flock "$(DOCKER_LIVE_LOCK)" cargo test -p sw-provider-docker --locked --test live

DOCKER_KILL_RECORD := target/live-docker-kill/record.md
DOCKER_KILL_PASSES := target/live-docker-kill/passes
live-docker-kill: live-docker
	@[ "$$SOMEWHERE_DOCKER_LIVE" = 1 ] || { echo "live-docker-kill needs SOMEWHERE_DOCKER_LIVE=1 and this host's Docker engine" >&2; exit 2; }
	cargo build -p swd --locked --features harness --bin swd-harness
	cargo build -p sw-provider-docker --locked --bin sw-kind-docker
	mkdir -p "$(dir $(DOCKER_KILL_RECORD))" && find "$(dir $(DOCKER_KILL_RECORD))" -maxdepth 1 -type f -delete
	SOMEWHERE_SWD_HARNESS="$(abspath $(SWD_HARNESS))" SOMEWHERE_DOCKER_BUNDLE="$(abspath $(DOCKER_BUNDLE))" SOMEWHERE_SCORECARD="$(abspath $(dir $(DOCKER_KILL_RECORD)))/scorecard.jsonl" SOMEWHERE_SCORECARD_COMMIT="$(SCORECARD_COMMIT)" SOMEWHERE_DOCKER_KILL_RECORD="$(abspath $(DOCKER_KILL_RECORD))" SOMEWHERE_DOCKER_KILL_PASSES="$(abspath $(DOCKER_KILL_PASSES))" SOMEWHERE_DOCKER_FENCE_RECORD="$(abspath $(dir $(DOCKER_KILL_RECORD)))/fence.md" SOMEWHERE_DOCKER_FORK_RECORD="$(abspath $(dir $(DOCKER_KILL_RECORD)))/fork.md" \
		SOMEWHERE_GATES_REQUIRED=1 cargo test --locked -p sw-gates --test live_docker_gates -- test_the_docker_kind_survives_a_real_kill_at_every_boundary test_the_docker_kind_fences_by_owner_across_daemons_live test_a_docker_fork_three_ways_runs_in_each_copy_live --nocapture; \
		status=$$?; cat "$(DOCKER_KILL_RECORD)" "$(dir $(DOCKER_KILL_RECORD))fence.md" "$(dir $(DOCKER_KILL_RECORD))fork.md" 2>/dev/null; echo "record: $(abspath $(DOCKER_KILL_RECORD))"; exit $$status

DOCKER_EXPORT_RECORD := target/live-docker-export/record.md
live-docker-export:
	@[ "$$SOMEWHERE_DOCKER_LIVE" = 1 ] || { echo "live-docker-export needs SOMEWHERE_DOCKER_LIVE=1 and this host's Docker engine" >&2; exit 2; }
	cargo build -p swd --locked --features harness --bin swd-harness
	cargo build -p sw-provider-docker --locked --bin sw-kind-docker
	rm -rf "$(dir $(DOCKER_EXPORT_RECORD))" && mkdir -p "$(dir $(DOCKER_EXPORT_RECORD))"
	SOMEWHERE_SWD_HARNESS="$(abspath $(SWD_HARNESS))" SOMEWHERE_DOCKER_BUNDLE="$(abspath $(DOCKER_BUNDLE))" SOMEWHERE_SCORECARD="$(abspath $(dir $(DOCKER_EXPORT_RECORD)))/scorecard.jsonl" SOMEWHERE_SCORECARD_COMMIT="$(SCORECARD_COMMIT)" SOMEWHERE_DOCKER_EXPORT_RECORD="$(abspath $(DOCKER_EXPORT_RECORD))" \
		SOMEWHERE_GATES_REQUIRED=1 cargo test --locked -p sw-gates --test live_docker_gates -- test_the_checkpoint_export_restores_in_isolation_and_survives_kills --nocapture; \
		status=$$?; cat "$(DOCKER_EXPORT_RECORD)" 2>/dev/null; echo "record: $(abspath $(DOCKER_EXPORT_RECORD))"; exit $$status

DOCKER_BROKER_RECORD := target/live-docker-broker/record.md
GUESTD_STATIC := target/x86_64-unknown-linux-musl/dist/sw-guestd
live-docker-broker:
	@[ "$$SOMEWHERE_DOCKER_LIVE" = 1 ] || { echo "live-docker-broker needs SOMEWHERE_DOCKER_LIVE=1 and this host's Docker engine" >&2; exit 2; }
	cargo build -p swd --locked --features harness --bin swd-harness
	cargo build -p sw-provider-docker --locked --bin sw-kind-docker
	cargo build -p sw-broker --locked --bin sw-broker
	$(DIST_CARGO_ENV) RUSTC_WRAPPER= cargo build -p sw-guestd --locked --profile dist --target x86_64-unknown-linux-musl
	rm -rf "$(dir $(DOCKER_BROKER_RECORD))" && mkdir -p "$(dir $(DOCKER_BROKER_RECORD))"
	SOMEWHERE_SWD_HARNESS="$(abspath $(SWD_HARNESS))" SOMEWHERE_DOCKER_BUNDLE="$(abspath $(DOCKER_BUNDLE))" SOMEWHERE_GUESTD_STATIC="$(abspath $(GUESTD_STATIC))" SOMEWHERE_DOCKER_BROKER_RECORD="$(abspath $(DOCKER_BROKER_RECORD))" \
		SOMEWHERE_GATES_REQUIRED=1 cargo test --locked -p sw-gates --test live_docker_gates -- test_brokered_access_on_the_live_engine --nocapture; \
		status=$$?; cat "$(DOCKER_BROKER_RECORD)" 2>/dev/null; echo "record: $(abspath $(DOCKER_BROKER_RECORD))"; exit $$status

DOCKER_POOL_RECORD := target/live-docker-pool/record.md
live-docker-pool:
	@[ "$$SOMEWHERE_DOCKER_LIVE" = 1 ] || { echo "live-docker-pool needs SOMEWHERE_DOCKER_LIVE=1 and this host's Docker engine" >&2; exit 2; }
	cargo build -p swd --locked --features harness --bin swd-harness
	cargo build -p sw-provider-docker --locked --bin sw-kind-docker
	cargo build -p sw-broker --locked --bin sw-broker
	$(DIST_CARGO_ENV) RUSTC_WRAPPER= cargo build -p sw-guestd --locked --profile dist --target x86_64-unknown-linux-musl
	rm -rf "$(dir $(DOCKER_POOL_RECORD))" && mkdir -p "$(dir $(DOCKER_POOL_RECORD))"
	SOMEWHERE_SWD_HARNESS="$(abspath $(SWD_HARNESS))" SOMEWHERE_DOCKER_BUNDLE="$(abspath $(DOCKER_BUNDLE))" SOMEWHERE_GUESTD_STATIC="$(abspath $(GUESTD_STATIC))" SOMEWHERE_DOCKER_POOL_RECORD="$(abspath $(DOCKER_POOL_RECORD))" \
		SOMEWHERE_GATES_REQUIRED=1 cargo test --locked -p sw-gates --test live_docker_gates -- test_agent_runs_borrow_and_return_warm_pool_machines_on_the_live_engine --nocapture; \
		status=$$?; cat "$(DOCKER_POOL_RECORD)" 2>/dev/null; echo "record: $(abspath $(DOCKER_POOL_RECORD))"; exit $$status

HOSTILE_BUNDLE := target/debug/examples/sw-kind-hostile
UNTRUSTED_CLI := target/live-untrusted/somewhere
live-untrusted:
	cargo build -p swd --locked --features harness --bin swd-harness
	cargo build -p sw-sdk --locked --example sw-kind-hostile
	mkdir -p "$(dir $(UNTRUSTED_CLI))"
	cargo build --locked -p sw-client-cli --bin somewhere
	install -m 0755 "$(TOOLS_CARGO_TARGET_DIR)/debug/somewhere" "$(abspath $(UNTRUSTED_CLI))"
	SOMEWHERE_SWD_HARNESS="$(abspath $(SWD_HARNESS))" SOMEWHERE_HOSTILE_BUNDLE="$(abspath $(HOSTILE_BUNDLE))" SOMEWHERE_CLI="$(abspath $(UNTRUSTED_CLI))" \
		SOMEWHERE_GATES_REQUIRED=1 cargo test --locked -p sw-gates --test live_docker_gates -- test_an_untrusted_bundle_proves_its_isolation --nocapture

STORE_FLOOR_RECORD := target/live-store-floor/record.md
live-store-floor:
	@[ "$$SOMEWHERE_DOCKER_LIVE" = 1 ] || { echo "live-store-floor needs SOMEWHERE_DOCKER_LIVE=1 and this host's Docker engine" >&2; exit 2; }
	cargo build -p swd --locked --features harness --bin swd-harness
	rm -rf "$(dir $(STORE_FLOOR_RECORD))" && mkdir -p "$(dir $(STORE_FLOOR_RECORD))"
	SOMEWHERE_SWD_HARNESS="$(abspath $(SWD_HARNESS))" SOMEWHERE_STORE_FLOOR_RECORD="$(abspath $(STORE_FLOOR_RECORD))" \
		SOMEWHERE_GATES_REQUIRED=1 cargo test --locked -p sw-gates --test live_docker_gates -- test_the_store_holds_its_floor_on_a_real_small_volume --nocapture; \
		status=$$?; cat "$(STORE_FLOOR_RECORD)" 2>/dev/null; echo "record: $(abspath $(STORE_FLOOR_RECORD))"; exit $$status

FIRECRACKER_KILL_RECORD := target/live-firecracker-kill/record.md
FIRECRACKER_KILL_PASSES := target/live-firecracker-kill/passes
live-firecracker-kill:
	@[ "$$SOMEWHERE_FIRECRACKER_LIVE" = 1 ] || { echo "live-firecracker-kill needs SOMEWHERE_FIRECRACKER_LIVE=1 and this host's Firecracker runtime" >&2; exit 2; }
	cargo build -p swd --locked --features harness --bin swd-harness
	mkdir -p "$(dir $(FIRECRACKER_KILL_RECORD))" && find "$(dir $(FIRECRACKER_KILL_RECORD))" -maxdepth 1 -type f -delete
	SOMEWHERE_SWD_HARNESS="$(abspath $(SWD_HARNESS))" SOMEWHERE_SCORECARD="$(abspath $(dir $(FIRECRACKER_KILL_RECORD)))/scorecard.jsonl" SOMEWHERE_SCORECARD_COMMIT="$(SCORECARD_COMMIT)" SOMEWHERE_FIRECRACKER_KILL_RECORD="$(abspath $(FIRECRACKER_KILL_RECORD))" SOMEWHERE_FIRECRACKER_KILL_PASSES="$(abspath $(FIRECRACKER_KILL_PASSES))" \
		SOMEWHERE_GATES_REQUIRED=1 cargo test --locked -p sw-gates --test live_firecracker_gates -- test_the_firecracker_kind_survives_a_real_kill_at_every_boundary --nocapture; \
		status=$$?; cat "$(FIRECRACKER_KILL_RECORD)" 2>/dev/null; echo "record: $(abspath $(FIRECRACKER_KILL_RECORD))"; exit $$status

FIRECRACKER_RUNTIME_KILL_RECORD := target/live-firecracker-runtime-kill/record.md
live-firecracker-runtime-kill:
	@[ "$$SOMEWHERE_FIRECRACKER_LIVE" = 1 ] || { echo "live-firecracker-runtime-kill needs SOMEWHERE_FIRECRACKER_LIVE=1 and this host's Firecracker runtime" >&2; exit 2; }
	cargo build -p swd --locked --features harness --bin swd-harness
	rm -rf "$(dir $(FIRECRACKER_RUNTIME_KILL_RECORD))" && mkdir -p "$(dir $(FIRECRACKER_RUNTIME_KILL_RECORD))"
	SOMEWHERE_SWD_HARNESS="$(abspath $(SWD_HARNESS))" SOMEWHERE_FIRECRACKER_RUNTIME_KILL_RECORD="$(abspath $(FIRECRACKER_RUNTIME_KILL_RECORD))" \
		SOMEWHERE_GATES_REQUIRED=1 cargo test --locked -p sw-gates --test live_firecracker_gates -- test_the_firecracker_runtime_survives_its_owners_kills --nocapture; \
		status=$$?; cat "$(FIRECRACKER_RUNTIME_KILL_RECORD)" 2>/dev/null; echo "record: $(abspath $(FIRECRACKER_RUNTIME_KILL_RECORD))"; exit $$status

FIRECRACKER_TRACKD_RECORD := target/live-firecracker-trackd/record.md
FIRECRACKER_TRACKD_PASSES := target/live-firecracker-trackd/passes
live-firecracker-trackd:
	@[ "$$SOMEWHERE_FIRECRACKER_LIVE" = 1 ] || { echo "live-firecracker-trackd needs SOMEWHERE_FIRECRACKER_LIVE=1 and this host's Firecracker runtime" >&2; exit 2; }
	cargo build -p swd --locked --features harness --bin swd-harness
	mkdir -p "$(dir $(FIRECRACKER_TRACKD_RECORD))" && find "$(dir $(FIRECRACKER_TRACKD_RECORD))" -maxdepth 1 -type f -delete
	SOMEWHERE_SWD_HARNESS="$(abspath $(SWD_HARNESS))" SOMEWHERE_SCORECARD="$(abspath $(dir $(FIRECRACKER_TRACKD_RECORD)))/scorecard.jsonl" SOMEWHERE_SCORECARD_COMMIT="$(SCORECARD_COMMIT)" SOMEWHERE_FIRECRACKER_TRACKD_RECORD="$(abspath $(FIRECRACKER_TRACKD_RECORD))" SOMEWHERE_FIRECRACKER_KILL_PASSES="$(abspath $(FIRECRACKER_TRACKD_PASSES))" \
		SOMEWHERE_GATES_REQUIRED=1 cargo test --locked -p sw-gates --test live_firecracker_gates -- test_track_d_on_the_firecracker_kind_survives_a_real_kill_at_every_boundary --nocapture; \
		status=$$?; cat "$(FIRECRACKER_TRACKD_RECORD)" 2>/dev/null; echo "record: $(abspath $(FIRECRACKER_TRACKD_RECORD))"; exit $$status

FIRECRACKER_BROKER_RECORD := target/live-firecracker-broker/record.md
live-firecracker-broker:
	@[ "$$SOMEWHERE_FIRECRACKER_LIVE" = 1 ] || { echo "live-firecracker-broker needs SOMEWHERE_FIRECRACKER_LIVE=1 and this host's Firecracker runtime" >&2; exit 2; }
	cargo build -p swd --locked --features harness --bin swd-harness
	cargo build -p sw-broker --locked --bin sw-broker
	$(DIST_CARGO_ENV) RUSTC_WRAPPER= cargo build -p sw-guestd --locked --profile dist --target x86_64-unknown-linux-musl
	rm -rf "$(dir $(FIRECRACKER_BROKER_RECORD))" && mkdir -p "$(dir $(FIRECRACKER_BROKER_RECORD))"
	SOMEWHERE_SWD_HARNESS="$(abspath $(SWD_HARNESS))" SOMEWHERE_GUESTD_STATIC="$(abspath $(GUESTD_STATIC))" SOMEWHERE_FIRECRACKER_BROKER_RECORD="$(abspath $(FIRECRACKER_BROKER_RECORD))" \
		SOMEWHERE_GATES_REQUIRED=1 cargo test --locked -p sw-gates --test live_firecracker_gates -- test_brokered_access_on_a_firecracker_guest --nocapture; \
		status=$$?; cat "$(FIRECRACKER_BROKER_RECORD)" 2>/dev/null; echo "record: $(abspath $(FIRECRACKER_BROKER_RECORD))"; exit $$status

FIRECRACKER_ALL := target/live-firecracker-all
FIRECRACKER_ALL_MAKE := $(MAKE)
live-firecracker-all:
	@[ "$$SOMEWHERE_FIRECRACKER_LIVE" = 1 ] || { echo "live-firecracker-all needs SOMEWHERE_FIRECRACKER_LIVE=1 and this host's Firecracker runtime" >&2; exit 2; }
	cargo build -p swd --locked --features harness --bin swd-harness
	cargo build -p sw-broker --locked --bin sw-broker
	$(DIST_CARGO_ENV) RUSTC_WRAPPER= cargo build -p sw-guestd --locked --profile dist --target x86_64-unknown-linux-musl
	cargo test --locked -p sw-gates --test live_firecracker_gates --no-run
	rm -rf "$(FIRECRACKER_ALL)" && mkdir -p "$(FIRECRACKER_ALL)"
	@trap '' INT; \
	for gate in kill trackd broker; do \
		$(FIRECRACKER_ALL_MAKE) --no-print-directory live-firecracker-$$gate >"$(FIRECRACKER_ALL)/$$gate.log" 2>&1 & eval "pid_$$gate=$$!"; \
	done; \
	echo "live-firecracker-all: kill, trackd and broker started at once; logs in $(abspath $(FIRECRACKER_ALL))"; \
	failed=""; summary=""; \
	for gate in kill trackd broker; do \
		eval "wait \$$pid_$$gate"; status=$$?; \
		record="$(CURDIR)/target/live-firecracker-$$gate/record.md"; \
		echo "==== live-firecracker-$$gate: make exited $$status ===="; \
		cat "$$record" 2>/dev/null || tail -n 40 "$(FIRECRACKER_ALL)/$$gate.log"; \
		summary="$$summary  live-firecracker-$$gate: make exited $$status, record $$record, log $(abspath $(FIRECRACKER_ALL))/$$gate.log\n"; \
		[ "$$status" = 0 ] || failed="$$failed $$gate"; \
	done; \
	printf "live-firecracker-all:\n$$summary"; \
	[ -z "$$failed" ] || { echo "live-firecracker-all: failed:$$failed" >&2; exit 1; }
