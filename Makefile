GO ?= go
# Release/dist builds always unset Ohm's RUSTFLAGS/CARGO_BUILD_BUILD_DIR overrides so Cargo
# reads .cargo/dist.toml verbatim, even when invoked recursively or from an Ohm shell.
DIST_CARGO_ENV := env -u RUSTUP_TOOLCHAIN -u RUSTFLAGS -u CARGO_BUILD_BUILD_DIR
# Auto-wire Ohm's shared build directory and bundled wild linker on Linux x86_64 ONLY for
# pure local development goals. Stock Rust, empty goals, dist/release/live/mutants/pre-push,
# mixed invocations, and dev-install DEV_PROFILE=dist are left untouched.
OHM_DEV_GOALS := rust rust-fmt rust-clippy rust-test rust-test-slow-commits rust-sweep \
	rust-power-loss rust-deny rust-boundary rust-contract-check client-core swd-debug \
	skills skills-check skills-registry names names-check contract-check compat-check \
	check smoke targeted dev-install conform-mock worktree-add worktree-remove \
	worktree-list worktree-prune sccache-setup sccache-unset sccache-setup-check \
	lane-show finding-new log-new registers-generate registers-lint registers-check \
	scorecard-check scorecard-ratchet eval-quick
ifeq ($(RUSTUP_TOOLCHAIN),ohm)
ifneq ($(strip $(MAKECMDGOALS)),)
ifneq ($(DEV_PROFILE),dist)
ifeq ($(filter-out $(OHM_DEV_GOALS),$(MAKECMDGOALS)),)
export CARGO_BUILD_BUILD_DIR ?= $(HOME)/.cache/ohm-build-dir
ifeq ($(shell uname -s)-$(shell uname -m),Linux-x86_64)
export RUSTFLAGS :=
endif
endif
endif
endif
endif
export GOPRIVATE ?= github.com/fairly-certain/*
GO_MODULES := clients/cli runtime tools
GOLANGCI_LINT_VERSION ?= v2.15.0
GITLEAKS_VERSION ?= v8.30.1
ACTIONLINT_VERSION ?= v1.7.12
ZIZMOR_VERSION ?= 1.16.0
HADOLINT_VERSION ?= v2.14.0
TYPOS_VERSION ?= 1.38.1
LYCHEE_VERSION ?= 0.24.2
DEADCODE_VERSION ?= v0.53.0
AST_GREP_VERSION ?= 0.51.1
LYCHEE_ARGS := --offline --include-fragments --no-progress --exclude-path '^skills/' --exclude-path docs/reviews --exclude-path '^\.claude/'
GOVULNCHECK_VERSION ?= v1.7.0
CARGO_DENY_VERSION ?= 0.20.2
# sccache, the rustc wrapper of every Cargo build once make sccache-setup has run; optional.
SCCACHE_VERSION ?= 0.19.0
NEXTEST_VERSION ?= 0.9.152
# cargo-mutants for the weekly mutants report (mutants-kernel); not needed elsewhere.
MUTANTS_VERSION ?= 27.1.0
BINARY ?= clients/cli/bin/somewhere
SHIM_BINARY ?= clients/cli/bin/sw
MACHINED_BINARY ?= runtime/bin/sw-machined
# The toolchain's own gofmt: a gofmt on PATH from another Go release formats
# some literals differently and would pass code this toolchain rejects. It and SHELL_FILES
# are worked out once, at their first use, not when make starts: every make, smoke's
# included, would otherwise run go env and find first.
GOFMT = $(eval GOFMT := $(shell $(GO) env GOROOT)/bin/gofmt)$(GOFMT)
VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
MODULE_CLI := github.com/fairly-certain/somewhere/clients/cli
MODULE_RUNTIME := github.com/fairly-certain/somewhere/runtime
LDFLAGS := -X $(MODULE_CLI)/pkg/version.Version=$(VERSION) -X $(MODULE_CLI)/pkg/version.Commit=$(COMMIT) -X $(MODULE_CLI)/pkg/version.BuildDate=$(BUILD_DATE)
RUNTIME_LDFLAGS := -X $(MODULE_RUNTIME)/internal/version.Version=$(VERSION) -X $(MODULE_RUNTIME)/internal/version.Commit=$(COMMIT) -X $(MODULE_RUNTIME)/internal/version.BuildDate=$(BUILD_DATE)
# forged's version: a release's VERSION, else dev-<commit time in UTC>-<commit> from
# tools/scripts/build-version.sh, the stamp the app's bundled forged carries, so forge daemon
# install and the app order a local forged by its commit.
DAEMON_VERSION ?= $(if $(filter dev,$(VERSION)),$(shell tools/scripts/build-version.sh 2>/dev/null || echo dev),$(VERSION))
SHELL_FILES = $(eval SHELL_FILES := $(shell find tools/scripts clients/cli/pkg/assets/host clients/cli/pkg/assets/provision clients/cli/pkg/assets/skills runtime/internal/workvpn -type f -name '*.sh' | LC_ALL=C sort))$(SHELL_FILES)

# Shared by more than one of the files under tools/mk/.
TOOLS_CARGO_TARGET_DIR = $(or $(CARGO_TARGET_DIR),target)
SWD_DEBUG := target/debug/swd
SKILLS_CATALOGUE := clients/cli/pkg/skills/generate/catalogue.yaml
PRINT_REGISTRY = $(SWD_DEBUG) --print-registry --config $(SKILLS_CATALOGUE) --store "$$tmp/swd.db" --socket "$$tmp/swd.sock"

SWD_HARNESS := target/debug/swd-harness

# The Docker kind runs only as its provider bundle's process (K2): the gates install this
# build of sw-kind-docker in each home that configures a docker instance.
DOCKER_BUNDLE := target/debug/sw-kind-docker

SCORECARD ?= $(CURDIR)/tools/bin/scorecard.jsonl
SCORECARD_THRESHOLDS ?= $(CURDIR)/tools/testdata/scorecard/thresholds.json
SCORECARD_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null)

# The targets by area, under tools/mk/. The path is the Makefile's own, so make -f from another
# directory finds them; recipes still run in the directory make runs in.
TOOLS_MK := $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST))))/tools/mk
include $(TOOLS_MK)/go.mk
include $(TOOLS_MK)/lint.mk
include $(TOOLS_MK)/rust.mk
include $(TOOLS_MK)/gates.mk
include $(TOOLS_MK)/live.mk
include $(TOOLS_MK)/scorecard.mk
include $(TOOLS_MK)/loop.mk

.PHONY: check smoke targeted pre-push clean

# The check tiers (quality-loop.md, Q2, "The check tiers"). smoke is the few-minute check for
# every change: it compiles every crate and Go package, then formats, lints and tests only the
# crates and packages the change touches, with their direct dependants' unit tests. targeted is
# the check for a finished feature: smoke, then the crash-sweep files, extra tests and gates
# the change reaches, from the map in tools/internal/checktier/targets.go, and eval-quick and
# descriptor-counts, checked as scorecard-local checks them, when the change reaches what they
# measure; a path the map cannot place runs the whole sweep. Neither runs a live gate: targeted prints the live gate commands
# for the owner to approve. The change is what differs from the merge base with origin/main,
# committed or not; BASE=HEAD measures the working tree alone. Each prints what it chose and
# why first; PLAN=1 prints only that. The steps run by groups: the cheap checks, then the Rust
# and Go halves at once, then the make targets; a critical step's failure stops the rest, any
# other failure is collected (docs/contributing/gates.md, "Order, failures and output").
# forge-checks runs as its own binary, exec'd in place of the recipe's shell, not under go run,
# so a SIGTERM that make passes to its child reaches it and it ends the running steps.
LOCAL ?=
SOMEWHERE_IN_REMOTE_SANDBOX ?=
CHECKS_FLAGS = $(if $(BASE),--base $(BASE)) $(if $(PLAN),--plan) --golangci-lint $(GOLANGCI_LINT_VERSION) --typos $(TYPOS_VERSION) --ast-grep $(AST_GREP_VERSION)
REMOTE_CHECKS_CMD = $(strip SOMEWHERE_IN_REMOTE_SANDBOX=1 make $@ $(if $(BASE),BASE=$(BASE)) $(if $(PLAN),PLAN=$(PLAN)))
# Remote-aware execution for check, smoke and targeted: unless LOCAL=1 or
# SOMEWHERE_IN_REMOTE_SANDBOX=1 is set, route through the worktree's bound remote sandbox
# (<git_dir>/sw-remote-dev.env), REMOTE=auto (via sw offload advise with 500ms safe
# local fallback), or an explicit REMOTE target.
MAYBE_REMOTE_EXEC = \
	if [ "$(LOCAL)" != "1" ] && [ "$(SOMEWHERE_IN_REMOTE_SANDBOX)" != "1" ]; then \
		git_dir="$$(git rev-parse --git-dir 2>/dev/null || true)"; \
		env_file="$${git_dir:+$$git_dir/sw-remote-dev.env}"; \
		if [ "$(REMOTE)" = "auto" ]; then \
			rc=0; \
			bash tools/scripts/lib/remote-auto.sh --target "$@" --cmd "$(REMOTE_CHECKS_CMD)" --env-file "$$env_file" || rc=$$?; \
			if [ "$$rc" -ne 10 ]; then \
				exit "$$rc"; \
			fi; \
		elif [ -n "$(REMOTE)" ] || { [ -n "$$env_file" ] && [ -f "$$env_file" ]; }; then \
			target=""; \
			target_flag=""; \
			if [ -n "$$env_file" ] && [ -f "$$env_file" ]; then \
				target=$$(awk '{ sub(/\r$$/, "") } /^[[:space:]]*$$/ || /^[[:space:]]*\043/ { next } /^(REMOTE_DEV_TARGET|REMOTE_DEV_REPO_DIR|REMOTE_DEV_BASE_SHA|WORKTREE_PATH)=(\047[^\047\044\140\\]*\047|\042[^\042\044\140\\]*\042|[A-Za-z0-9._\/+-]*)$$/ { if (index($$0, "REMOTE_DEV_TARGET=") == 1) { v = substr($$0, 19); gsub(/^\047|\047$$|^\042|\042$$/, "", v); t = v } next } { bad = 1; exit 1 } END { if (bad) exit 1; if (t != "" && t !~ /^[A-Za-z0-9._\/-]+$$/) exit 1; printf "%s", t }' "$$env_file" 2>/dev/null) || { echo "remote-dev: invalid state file $$env_file" >&2; exit 1; }; \
			fi; \
			case "$(REMOTE)" in \
				*/*) target="$(REMOTE)"; target_flag="--target" ;; \
				"") ;; \
				*) target="$${target:-$(REMOTE)}" ;; \
			esac; \
			echo "[exec: remote $${target:-bound}]"; \
			if [ -n "$$target_flag" ]; then \
				exec bash tools/scripts/remote-dev.sh run --target "$$target" -- "$(REMOTE_CHECKS_CMD)"; \
			fi; \
			exec bash tools/scripts/remote-dev.sh run -- "$(REMOTE_CHECKS_CMD)"; \
		else \
			echo "[exec: local]"; \
		fi; \
	else \
		echo "[exec: local]"; \
	fi
# check is the fast inner-loop tier: compile and unit-test only the changed crates and Go
# packages, skipping ast-grep, lint, spelling and reverse dependants.
check:
	@$(MAYBE_REMOTE_EXEC); \
	cargo build --locked --quiet -p sw-checks --bin sw-checks || exit $$?; \
	exec "$(TOOLS_CARGO_TARGET_DIR)/debug/sw-checks" check $(CHECKS_FLAGS)

smoke targeted:
	@$(MAYBE_REMOTE_EXEC); \
	cargo build --locked --quiet -p sw-checks --bin sw-checks || exit $$?; \
	exec "$(TOOLS_CARGO_TARGET_DIR)/debug/sw-checks" $@ $(CHECKS_FLAGS)

# pre-push is the full local gate, a superset of CI's deterministic Linux checks. Beyond its
# own list it runs what CI's client-core, guestd-rust, database-rollback, scorecard and lint
# jobs run: client-core, guestd-rust and database-rollback (Linux only: a musl build, and a
# PostgreSQL server unpacked with apt), statecharts, drift-static and scorecard-local. It leaves
# out p7-quick, whose latencies fail on a busy host (F170, F172, F174): CI's scorecard job
# waits for a quiet host first. pre-push runs only at a cut, so its swd-rust gates the
# shipped dist swd, not the gates profile a land and targeted use; SOMEWHERE_HARNESS_PROFILE in
# the environment overrides it (docs/contributing/gates.md, "The harness cache").
pre-push: export SOMEWHERE_HARNESS_PROFILE ?= dist
PRE_PUSH_LINUX := $(if $(filter Linux,$(shell uname -s)),guestd-rust)
pre-push: fmt tidy-check ast-grep contract-check compat-check skills-check names-check rust swd-rust client-core $(PRE_PUSH_LINUX) test-race test-installer vet lint workflow-lint workflow-audit image-lint spellcheck doc-links dead-code shell-syntax shellcheck secret-scan vulncheck drift-static statecharts scorecard-local registers-check build-all cli-smoke

clean:
	rm -rf clients/cli/bin clients/cli/dist clients/cli/coverage.out runtime/bin runtime/dist runtime/coverage.out tools/bin tools/dist tools/coverage.out dist
