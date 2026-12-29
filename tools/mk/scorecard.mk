# The P7 measurements, the agent evaluation, the statecharts, the scorecard checks, the
# descriptor counts and the development loop's measures. Included by root Makefile; recipes run at the repository root.

.PHONY: descriptor-counts scorecard-local p7 p7-quick p7-run eval-quick eval-tier0 eval-suite statecharts scorecard-check scorecard-ratchet dev-loop-measures mutants-kernel mutants-diff

# The daemon P7 measures. CI's quick run takes the gates profile, optimised without LTO; the
# full run and a quick run elsewhere keep release (docs/contributing/gates.md).
P7_PROFILE ?= release
P7_HARNESS = target/$(P7_PROFILE)/swd-harness

p7:
	@$(MAKE) --no-print-directory p7-run P7_FLAG=-p7 P7_KIND=full P7_TIMEOUT=90m P7_RUNS=1

p7-quick:
	@$(MAKE) --no-print-directory p7-run P7_FLAG=-p7quick P7_KIND=quick P7_TIMEOUT=20m P7_RUNS=3

P7_STORES ?= $(HOME)/.cache
p7-run: swd-debug
	cargo build -p swd --locked --profile $(P7_PROFILE) --features harness --bin swd-harness
	@mkdir -p "$(dir $(SCORECARD))"; rm -f "$(SCORECARD)"; log="$$(mktemp)"; tmp="$$(mktemp -d)"; \
	stores="$$(mkdir -p "$(P7_STORES)" && mktemp -d "$(P7_STORES)/fp7.XXXXXX")" || exit 1; trap 'rm -rf "$$tmp" "$$log" "$$stores"' EXIT; \
	[ $${#stores} -le 52 ] || { echo "p7-$(P7_KIND): $$stores is longer than 52 bytes, too long for the daemons' socket paths under it; set P7_STORES to a shorter folder on a disk" >&2; exit 2; }; \
	echo "p7-$(P7_KIND): the test daemons' stores are under $$stores"; \
	$(PRINT_REGISTRY) >"$$tmp/registry.json" || exit 1; \
	export SOMEWHERE_SCORECARD="$(abspath $(SCORECARD))" SOMEWHERE_SCORECARD_COMMIT="$(SCORECARD_COMMIT)" SOMEWHERE_SKILLS_REGISTRY="$$tmp/registry.json" \
		SOMEWHERE_SWD_HARNESS="$(abspath $(P7_HARNESS))" SOMEWHERE_GATES_REQUIRED=1 TMPDIR="$$stores"; \
	worst=0; failed() { echo "p7-$(P7_KIND): $$1 failed with status $$2; the run goes on to the next step" >&2; [ "$$2" -le $$worst ] || worst=$$2; }; \
	run=1; while :; do \
		attempt=; [ "$(P7_RUNS)" -eq 1 ] || { attempt=$$run; echo "p7-$(P7_KIND): run $$run of up to $(P7_RUNS)"; }; \
		SOMEWHERE_SCORECARD_ATTEMPT="$$attempt" $(GO) -C tools test -p 1 -count=1 -timeout $(P7_TIMEOUT) -run 'TestP7' -v ./internal/gates/ -args $(P7_FLAG) >"$$log" 2>&1; status=$$?; \
		grep -E '(P7|quality|kernel) \||^(--- |ok |FAIL)' "$$log"; [ $$status -eq 0 ] || { cat "$$log"; failed "the P7 measurements" $$status; break; }; \
		[ $$run -lt $(P7_RUNS) ] || break; \
		cargo run --quiet --locked -p sw-scorecard -- retry --thresholds "$(abspath $(SCORECARD_THRESHOLDS))" "$(abspath $(SCORECARD))"; status=$$?; \
		[ $$status -ne 0 ] || break; [ $$status -eq 1 ] || { failed "the retry check" $$status; break; }; \
		run=$$((run + 1)); \
	done; \
	{ { [ "$(P7_KIND)" != quick ] || $(GO) -C tools test -count=1 -run 'TestQuality' -v ./internal/scorecard/; } && \
		{ [ "$(P7_KIND)" != full ] || (SOMEWHERE_SCORECARD_RUN=full cargo test -p sw-core --locked --test step -- --nocapture); }; } >"$$log" 2>&1; status=$$?; \
	grep -E '(P7|quality|kernel) \||^(--- |ok |FAIL)' "$$log"; [ $$status -eq 0 ] || { cat "$$log"; failed "the $(if $(filter quick,$(P7_KIND)),descriptor counts,step loop's p99)" $$status; }; \
	cargo run --quiet --locked -p sw-scorecard -- check --thresholds "$(abspath $(SCORECARD_THRESHOLDS))" --commit "$(SCORECARD_COMMIT)" --complete "$(P7_KIND)" "$(abspath $(SCORECARD))" || failed "the scorecard check" $$?; \
	exit $$worst

EVAL_STATE ?= $(CURDIR)/tools/bin/eval-state

eval-quick:
	cargo build -p swd --locked --features harness --bin swd-harness
	@GO="$(GO)" SOMEWHERE_SWD_HARNESS="$(abspath $(SWD_HARNESS))" SCORECARD="$(abspath $(SCORECARD))" \
		SCORECARD_COMMIT="$(SCORECARD_COMMIT)" EVAL_STATE="$(abspath $(EVAL_STATE))" \
		SOMEWHERE_EVAL_HOOK="$(SOMEWHERE_EVAL_HOOK)" SOMEWHERE_EVAL_FRESH="$(SOMEWHERE_EVAL_FRESH)" \
		./tools/scripts/eval-quick.sh

eval-tier0:
	@test -n "$(MACHINE)" || { echo "usage: make eval-tier0 MACHINE=<target> [REPO=<repo>|ROOT=<root>]" >&2; exit 2; }
	evals/scripts/tier0-workspace-bench.sh --machine "$(MACHINE)" $(if $(REPO),--repo "$(REPO)",) $(if $(ROOT),--root "$(ROOT)",)

eval-suite:
	evals/scripts/run-suite.sh $(if $(TIER),--tier "$(TIER)",--tier 1) $(if $(MACHINE),--machine "$(MACHINE)",) $(if $(REPO),--repo "$(REPO)",) $(if $(ROOT),--root "$(ROOT)",)

statecharts:
	./tools/scripts/statecharts.sh

scorecard-check:
	cargo run --quiet --locked -p sw-scorecard -- check --thresholds "$(abspath $(SCORECARD_THRESHOLDS))" --commit "$(SCORECARD_COMMIT)" "$(abspath $(SCORECARD))"

scorecard-ratchet:
	cargo run --quiet --locked -p sw-scorecard -- ratchet --thresholds "$(abspath $(SCORECARD_THRESHOLDS))" "$(abspath $(SCORECARD))"

DEV_LOOP_SCORECARD ?= $(CURDIR)/tools/bin/dev-loop-scorecard.jsonl
DEV_LOOP_HISTORY ?= $(CURDIR)/tools/bin/dev-loop-history.jsonl
DEV_LOOP_SMOKE ?= 1
DEV_LOOP_RUNS ?= 3
DEV_LOOP_SUITES ?= 1
DEV_LOOP_SUITE_RUNS ?= 2
DEV_LOOP_LANDS ?= $(shell git rev-parse --path-format=absolute --git-common-dir 2>/dev/null)/forge/lands.jsonl
dev-loop-measures:
	@mkdir -p "$(dir $(DEV_LOOP_SCORECARD))" "$(dir $(DEV_LOOP_HISTORY))"; rm -f "$(DEV_LOOP_SCORECARD)"; \
	cargo build --locked --quiet -p sw-dev-loop --bin sw-dev-loop || exit $$?; \
	dev_loop_bin="$(TOOLS_CARGO_TARGET_DIR)/debug/sw-dev-loop"; \
	tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; suites=; \
	if [ "$(DEV_LOOP_SUITES)" != 0 ]; then \
		NEXTEST_VERSION="$(NEXTEST_VERSION)" tools/scripts/nextest.sh --quiet || { echo "dev-loop-measures: the suite times need cargo-nextest; install it, or set DEV_LOOP_SUITES=0" >&2; exit 2; }; \
		junit="$${CARGO_TARGET_DIR:-$(abspath target)}/nextest/targeted/junit.xml"; run=1; \
		while [ $$run -le $(DEV_LOOP_SUITE_RUNS) ]; do \
			echo "dev-loop-measures: suite times, run $$run of $(DEV_LOOP_SUITE_RUNS)"; \
			rm -f "$$junit"; \
			(cargo nextest run --locked --workspace $(RUST_WORKSPACE_EXCLUDE) --profile targeted) >"$$tmp/rust.log" 2>&1 || \
				{ echo "dev-loop-measures: the Rust suites failed in run $$run:" >&2; tail -n 40 "$$tmp/rust.log" >&2; exit 1; }; \
			cp "$$junit" "$$tmp/rust-$$run.xml" || exit 1; \
			: >"$$tmp/go-$$run.json"; \
			for mod in $(GO_MODULES); do \
				$(GO) -C "$$mod" test -json -count=1 ./... >>"$$tmp/go-$$run.json" 2>"$$tmp/go.log" || \
					{ echo "dev-loop-measures: the Go suites failed in run $$run:" >&2; grep '"Action":"fail"' "$$tmp/go-$$run.json" >&2; \
					  grep '"Action":"output"' "$$tmp/go-$$run.json" | grep -E -- '--- FAIL|_test.go:[0-9]+' | head -n 20 >&2; tail -n 20 "$$tmp/go.log" >&2; exit 1; }; \
			done; \
			suites="$$suites --rust-junit $$tmp/rust-$$run.xml --go-json $$tmp/go-$$run.json"; run=$$((run + 1)); \
		done; \
	fi; \
	"$$dev_loop_bin" --commit "$(SCORECARD_COMMIT)" --runs "$(DEV_LOOP_RUNS)" \
		$(if $(filter 0,$(DEV_LOOP_SMOKE)),--smoke=false) $(if $(wildcard $(DEV_LOOP_LANDS)),--lands "$(DEV_LOOP_LANDS)") $(if $(wildcard $(DEV_LOOP_HISTORY)),--history "$(DEV_LOOP_HISTORY)") \
		--thresholds "$(SCORECARD_THRESHOLDS)" $$suites "$(DEV_LOOP_SCORECARD)" || exit $$?; \
	cargo run --quiet --locked -p sw-scorecard -- check --thresholds "$(abspath $(SCORECARD_THRESHOLDS))" --commit "$(SCORECARD_COMMIT)" \
		$(if $(filter 0,$(DEV_LOOP_SMOKE) $(DEV_LOOP_SUITES)),,--complete dev-loop) "$(abspath $(DEV_LOOP_SCORECARD))"; status=$$?; \
	cat "$(DEV_LOOP_SCORECARD)" >>"$(DEV_LOOP_HISTORY)"; exit $$status

MUTANTS_JOBS ?= 4
MUTANTS_JOBSERVER_TASKS ?= 8
MUTANTS_DIR ?= $(abspath target/mutants)
MUTANTS_ARGS ?=
MUTANTS_SCORECARD ?= $(CURDIR)/tools/bin/mutants-scorecard.jsonl
MUTANTS_HISTORY ?= $(CURDIR)/tools/bin/mutants-history.jsonl
MUTANTS_MISSED ?= $(CURDIR)/tools/bin/mutants-kernel-missed.txt
MUTANTS_RUSTFLAGS ?= $(if $(filter Linux-x86_64,$(shell uname -s)-$(shell uname -m)),-C link-arg=-fuse-ld=mold)
mutants-kernel:
	@cargo mutants --version 2>/dev/null | grep -qx 'cargo-mutants $(MUTANTS_VERSION)' || \
		cargo install --locked cargo-mutants --version $(MUTANTS_VERSION)
	@cargo mutants --version | grep -qx 'cargo-mutants $(MUTANTS_VERSION)' || \
		{ echo "mutants-kernel: cargo-mutants is not $(MUTANTS_VERSION): cargo install --locked cargo-mutants --version $(MUTANTS_VERSION)" >&2; exit 2; }
	@NEXTEST_VERSION="$(NEXTEST_VERSION)" tools/scripts/nextest.sh --quiet || { echo "mutants-kernel: .config/mutants.toml runs the tests under cargo-nextest" >&2; exit 2; }
	@[ -z "$(MUTANTS_RUSTFLAGS)" ] || command -v ld.mold >/dev/null 2>&1 || \
		{ echo "mutants-kernel: the copies link with mold, as .cargo/config.toml does, and no ld.mold is on PATH: install it with \`sudo apt install mold\`" >&2; exit 2; }
	@mkdir -p tools/bin; rm -f "$(MUTANTS_SCORECARD)" "$(MUTANTS_MISSED)"; \
	rm -rf "$(MUTANTS_DIR)/mutants.out" "$(MUTANTS_DIR)/mutants.out.old" "$(MUTANTS_DIR)/tmp"; mkdir -p "$(MUTANTS_DIR)/tmp" || exit 1; \
	cargo build --locked --quiet -p sw-dev-loop --bin sw-dev-loop || exit $$?; \
	dev_loop_bin="$(TOOLS_CARGO_TARGET_DIR)/debug/sw-dev-loop"; \
	echo "mutants-kernel: cargo-mutants $(MUTANTS_VERSION), $(MUTANTS_JOBS) jobs, into $(MUTANTS_DIR)$(if $(MUTANTS_ARGS), with $(MUTANTS_ARGS): a trial)"; \
	($(if $(MUTANTS_RUSTFLAGS),RUSTFLAGS="$${RUSTFLAGS:+$$RUSTFLAGS }$(MUTANTS_RUSTFLAGS)") TMPDIR="$(MUTANTS_DIR)/tmp" nice -n 10 cargo mutants --config .config/mutants.toml -p sw-kernel \
		--jobs $(MUTANTS_JOBS) --jobserver-tasks $(MUTANTS_JOBSERVER_TASKS) --output "$(MUTANTS_DIR)" --colors never $(MUTANTS_ARGS)); status=$$?; \
	rm -rf "$(MUTANTS_DIR)/tmp"; \
	case $$status in 0|2|3) ;; *) echo "mutants-kernel: cargo-mutants exited $$status: no report (4 is a failing baseline)" >&2; exit $$status ;; esac; \
	"$$dev_loop_bin" mutants --commit "$(SCORECARD_COMMIT)" $(if $(MUTANTS_ARGS),--trial) --missed "$(MUTANTS_MISSED)" \
		"$(MUTANTS_DIR)/mutants.out/outcomes.json" "$(MUTANTS_SCORECARD)" || exit $$?; \
	cargo run --quiet --locked -p sw-scorecard -- check --thresholds "$(abspath $(SCORECARD_THRESHOLDS))" --commit "$(SCORECARD_COMMIT)" \
		$(if $(MUTANTS_ARGS),,--complete mutants) "$(abspath $(MUTANTS_SCORECARD))"; status=$$?; \
	cat "$(MUTANTS_SCORECARD)" >>"$(MUTANTS_HISTORY)"; exit $$status

MUTANTS_DIFF_BASE ?= main
MUTANTS_DIFF ?= $(MUTANTS_DIR)/kernel.diff
mutants-diff:
	@base="$$(git merge-base HEAD $(MUTANTS_DIFF_BASE))" || { echo "mutants-diff: no merge base with $(MUTANTS_DIFF_BASE)" >&2; exit 2; }; \
	short="$$(git rev-parse --short "$$base")"; \
	mkdir -p "$(dir $(MUTANTS_DIFF))" && git diff --no-ext-diff --no-color "$$base" -- core/kernel >"$(MUTANTS_DIFF)" || exit 2; \
	if [ ! -s "$(MUTANTS_DIFF)" ]; then echo "mutants-diff: no change under core/kernel since $$short, the merge base with $(MUTANTS_DIFF_BASE): nothing to mutate"; exit 0; fi; \
	list="$$(cargo mutants --config .config/mutants.toml -p sw-kernel --in-diff "$(MUTANTS_DIFF)" --list --colors never)" || exit $$?; \
	if [ -z "$$list" ]; then echo "mutants-diff: the change under core/kernel since $$short reaches no mutant: nothing to mutate"; exit 0; fi; \
	echo "mutants-diff: $$(printf '%s\n' "$$list" | wc -l) mutant(s) in the lines changed under core/kernel since $$short"; \
	$(MAKE) --no-print-directory mutants-kernel MUTANTS_ARGS="--in-diff $(MUTANTS_DIFF)" \
		MUTANTS_SCORECARD="$(CURDIR)/tools/bin/mutants-diff-scorecard.jsonl" MUTANTS_MISSED="$(CURDIR)/tools/bin/mutants-diff-missed.txt"

descriptor-counts: swd-debug
	@mkdir -p "$(dir $(abspath $(SCORECARD)))"; tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	$(PRINT_REGISTRY) >"$$tmp/registry.json" || exit 1; \
	SOMEWHERE_SCORECARD="$(abspath $(SCORECARD))" SOMEWHERE_SCORECARD_COMMIT="$(SCORECARD_COMMIT)" SOMEWHERE_SKILLS_REGISTRY="$$tmp/registry.json" \
		$(GO) -C tools test -count=1 -run '^TestQualityDescriptorCoverage$$' -v ./internal/scorecard/ >"$$tmp/log" 2>&1; status=$$?; \
	grep -E 'quality \||^(--- |ok |FAIL)' "$$tmp/log"; [ $$status -eq 0 ] || { cat "$$tmp/log"; exit $$status; }

LOCAL_SCORECARD ?= $(CURDIR)/tools/bin/scorecard-local.jsonl
scorecard-local:
	rm -f "$(LOCAL_SCORECARD)"
	$(MAKE) --no-print-directory eval-quick SCORECARD="$(LOCAL_SCORECARD)"
	$(MAKE) --no-print-directory descriptor-counts SCORECARD="$(LOCAL_SCORECARD)"
	$(MAKE) --no-print-directory scorecard-check SCORECARD="$(LOCAL_SCORECARD)"
