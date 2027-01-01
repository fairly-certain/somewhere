# Parallel agents: the Git hooks, the lane worktrees, the local merge queue and the
# registers. Included by root Makefile; recipes run at the repository root.

.PHONY: worktree-add worktree-remove worktree-list worktree-prune lane-show lane-grant land land-check finding-new log-new registers-generate registers-lint registers-check hooks

hooks:
	@common="$$(git rev-parse --path-format=absolute --git-common-dir)" || exit $$?; \
	git config core.hooksPath "$$(dirname "$$common")/tools/scripts/git-hooks" && \
	echo "core.hooksPath is $$(git config core.hooksPath)"
	@echo "hooks installed: pre-commit checks the staged snapshot; pre-push checks the pushed commits"

.PHONY: sccache-setup sccache-setup-check sccache-unset
CARGO ?= cargo
LANE ?=
NAME ?=
REMOTE ?=
FORCE ?=
DRY_RUN ?=
TARGET_BUDGET_GB ?= 25
PRIMARY_TARGET_BUDGET_GB ?= 60
TOTAL_TARGET_BUDGET_GB ?= 80
INCREMENTAL_DAYS ?= 3
GO_CACHE_BUDGET_GB ?= 15
GO_MOD_CACHE_BUDGET_GB ?= 15
DOCKER_VOLUMES ?=
worktree-add:
	$(CARGO) run --quiet --locked -p sw-worktree -- add --lane "$(LANE)" --name "$(NAME)"$(if $(REMOTE), --remote)
	@if [ -n "$(REMOTE)" ]; then \
		common="$$(git rev-parse --path-format=absolute --git-common-dir)" || exit $$?; \
		primary="$$(dirname "$$common")"; \
		wt="$$primary/.claude/worktrees/$(LANE)-$(NAME)"; \
		rc=0; \
		(cd "$$wt" && bash "$$primary/tools/scripts/remote-dev.sh" up --provider "$(REMOTE)") || rc=$$?; \
		if [ "$$rc" -ne 0 ]; then \
			echo "worktree-add: remote-dev.sh up failed (exit $$rc); rolling back worktree $(LANE)-$(NAME)" >&2; \
			$(CARGO) run --quiet --locked -p sw-worktree -- remove "$(LANE)-$(NAME)" || true; \
			exit "$$rc"; \
		fi; \
	fi
worktree-remove:
	$(if $(filter-out 1,$(FORCE)),$(error FORCE must be 1 or unset; it is "$(FORCE)"))
	@case "$(NAME)" in \
		""|*[!A-Za-z0-9._-]*) ;; \
		*) \
			common="$$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"; \
			if [ -n "$$common" ]; then \
				wt="$$(dirname "$$common")/.claude/worktrees/$(NAME)"; \
				if [ -d "$$wt" ] && [ ! -L "$$wt" ]; then \
					git_dir="$$(git -C "$$wt" rev-parse --absolute-git-dir 2>/dev/null || true)"; \
					if [ -n "$$git_dir" ] && [ -f "$$git_dir/sw-remote-dev.env" ]; then \
						(cd "$$wt" && bash "$$(dirname "$$common")/tools/scripts/remote-dev.sh" down) || true; \
					fi; \
				fi; \
			fi ;; \
	esac
	$(CARGO) run --quiet --locked -p sw-worktree -- remove $(if $(filter 1,$(FORCE)),--force) "$(NAME)"
worktree-list:
	$(CARGO) run --quiet --locked -p sw-worktree -- list
worktree-prune:
	$(if $(filter-out 1,$(DRY_RUN)),$(error DRY_RUN must be 1 or unset; it is "$(DRY_RUN)"))
	$(if $(filter-out 0,$(DOCKER_VOLUMES)),$(error DOCKER_VOLUMES must be 0 or unset; it is "$(DOCKER_VOLUMES)"))
	$(CARGO) run --quiet --locked -p sw-worktree -- prune --target-budget-gb "$(TARGET_BUDGET_GB)" --primary-target-budget-gb "$(PRIMARY_TARGET_BUDGET_GB)" --total-target-budget-gb "$(TOTAL_TARGET_BUDGET_GB)" --incremental-days "$(INCREMENTAL_DAYS)" --go-cache-budget-gb "$(GO_CACHE_BUDGET_GB)" --go-mod-cache-budget-gb "$(GO_MOD_CACHE_BUDGET_GB)" $(if $(filter 0,$(DOCKER_VOLUMES)),--docker-volumes=false) $(if $(filter 1,$(DRY_RUN)),--dry-run)
sccache-setup sccache-unset:
	$(if $(filter-out 1,$(DRY_RUN)),$(error DRY_RUN must be 1 or unset; it is "$(DRY_RUN)"))
	$(CARGO) run --quiet --locked -p sw-worktree -- $@ $(if $(filter 1,$(DRY_RUN)),--dry-run)
sccache-setup-check:
	$(CARGO) run --quiet --locked -p sw-worktree -- sccache-check

PATHS ?=
lane-show:
	$(CARGO) run --quiet --locked -p sw-lane -- show $(PATHS)

OWNER ?=
NEED ?=
HEAD ?=
lane-grant: export SOMEWHERE_LANE_GRANT_BRANCH = $(value BRANCH)
lane-grant: export SOMEWHERE_LANE_GRANT_PATHS = $(value PATHS)
lane-grant: export SOMEWHERE_LANE_GRANT_OWNER = $(value OWNER)
lane-grant: export SOMEWHERE_LANE_GRANT_REFUSAL = $(value NEED)
lane-grant: export SOMEWHERE_LANE_GRANT_HEAD = $(value HEAD)
lane-grant:
	@common="$$(git rev-parse --path-format=absolute --git-common-dir)" || exit $$?; \
	tool="$$(GO="$(GO)" bash tools/scripts/lib/check-tool.sh "$$common" sw-lane)" || exit $$?; \
	exec "$$tool" grant -C "$$(dirname "$$common")"

BRANCH ?=
TIER ?= smoke
land land-check:
	@common="$$(git rev-parse --path-format=absolute --git-common-dir)" || exit $$?; \
	primary="$$(dirname "$$common")"; mkdir -p "$$common/somewhere/bin" || exit $$?; \
	tool="$$(GO="$(GO)" bash "$$primary/tools/scripts/lib/check-tool.sh" "$$common" sw-land)" || exit $$?; \
	exec "$$tool" $(if $(filter land,$@),land,check) --tier "$(TIER)" "$(BRANCH)"

SECTION ?=
SLICE ?=
finding-new:
	$(CARGO) run --quiet --locked -p sw-register -- new-finding --section "$(SECTION)"
log-new:
	$(CARGO) run --quiet --locked -p sw-register -- new-log --slice "$(SLICE)"
registers-generate:
	$(CARGO) run --quiet --locked -p sw-register -- generate
registers-lint:
	$(CARGO) run --quiet --locked -p sw-register -- lint $(if $(BASE),--base $(BASE))
registers-check:
	$(CARGO) run --quiet --locked -p sw-register -- check

.PHONY: remote-stress remote-targeted provider-matrix provider-roundtrip provider-qualify remote-dev-up remote-dev-run remote-dev-status remote-dev-down
PROVIDER ?= boat-dev
POOL ?=
RUNS ?= 200
SHARDS ?= 10
CMD ?=
MODE ?= bench
BENCH_MODE ?= generic
PROVIDERS ?=
OUT ?=
BASELINE ?=
PROJECT_DIR ?=
PREFIX ?=
EVAL_CMD ?=
CHECK_TIMEOUT ?= 120
SW_QUALIFY_BIN ?=
REMOTE_TARGET_FLAGS = $(if $(POOL),--pool "$(POOL)",--provider "$(PROVIDER)")

# `sw provider conform` takes a bundle directory, not a configured instance name.
PROVIDER_MATRIX_COMMA := ,
PROVIDER_MATRIX_EMPTY :=
PROVIDER_MATRIX_SPACE := $(PROVIDER_MATRIX_EMPTY) $(PROVIDER_MATRIX_EMPTY)
define provider_matrix_conform_bundle
$(strip $(if $(wildcard $(1)/conform.yaml),$(1),$(if $(wildcard providers/compute/$(1)/conform.yaml),providers/compute/$(1),$(error provider-matrix: MODE=conform expects a bundle directory containing conform.yaml, got '$(1)'))))
endef
ifeq ($(strip $(MODE)),conform)
  ifeq ($(strip $(PROVIDERS)),)
    PROVIDER_MATRIX_CONFORM_BUNDLES := $(patsubst %/conform.yaml,%,$(wildcard providers/compute/*/conform.yaml))
  else
    PROVIDER_MATRIX_CONFORM_BUNDLES := $(foreach p,$(subst $(PROVIDER_MATRIX_COMMA),$(PROVIDER_MATRIX_SPACE),$(strip $(PROVIDERS))),$(call provider_matrix_conform_bundle,$(strip $(p))))
  endif
  ifeq ($(strip $(PROVIDER_MATRIX_CONFORM_BUNDLES)),)
    $(error provider-matrix: MODE=conform found no provider bundles with conform.yaml)
  endif
  PROVIDER_MATRIX_TARGETS := $(subst $(PROVIDER_MATRIX_SPACE),$(PROVIDER_MATRIX_COMMA),$(strip $(PROVIDER_MATRIX_CONFORM_BUNDLES)))
else
  PROVIDER_MATRIX_TARGETS := $(PROVIDERS)
endif
remote-stress:
	@test -n "$(CMD)" || { echo "remote-stress: set CMD='...'"; exit 2; }
	bash tools/scripts/remote-fanout.sh $(REMOTE_TARGET_FLAGS) --preset stress --runs "$(RUNS)" --shards "$(SHARDS)" --cmd "$(CMD)"
remote-targeted:
	bash tools/scripts/remote-fanout.sh $(REMOTE_TARGET_FLAGS) --preset targeted
provider-matrix:
	bash tools/scripts/provider-matrix.sh --mode "$(MODE)" --bench-mode "$(BENCH_MODE)" $(if $(PROVIDER_MATRIX_TARGETS),--providers "$(PROVIDER_MATRIX_TARGETS)")
provider-roundtrip:
	bash tools/scripts/provider-roundtrip.sh $(if $(PROVIDERS),--providers "$(PROVIDERS)")
provider-qualify:
	@set -eu; \
	bin="$(SW_QUALIFY_BIN)"; \
	if [ -z "$$bin" ]; then \
	  if command -v sw-qualify >/dev/null 2>&1; then \
	    bin="$$(command -v sw-qualify)"; \
	  elif [ -x "../somewhere-providers/bin/sw-qualify" ]; then \
	    bin="../somewhere-providers/bin/sw-qualify"; \
	  elif [ -d "../somewhere-providers" ]; then \
	    echo "provider-qualify: building sw-qualify via make -C ../somewhere-providers build-qualify" >&2; \
	    make -C ../somewhere-providers build-qualify; \
	    bin="../somewhere-providers/bin/sw-qualify"; \
	  else \
	    echo "provider-qualify: sw-qualify not found; build it with 'make -C ../somewhere-providers build-qualify' or set SW_QUALIFY_BIN" >&2; \
	    exit 1; \
	  fi; \
	fi; \
	if [ ! -x "$$bin" ]; then \
	  echo "provider-qualify: sw-qualify binary is not executable: $$bin (build with 'make -C ../somewhere-providers build-qualify')" >&2; \
	  exit 1; \
	fi; \
	set -- --provider "$(PROVIDER)" --tier "$(TIER)"; \
	if [ -n "$(OUT)" ]; then set -- "$$@" --out "$(OUT)"; fi; \
	if [ -n "$(BASELINE)" ]; then set -- "$$@" --baseline "$(BASELINE)"; fi; \
	if [ -n "$(PROJECT_DIR)" ]; then set -- "$$@" --project-dir "$(PROJECT_DIR)"; fi; \
	if [ -n "$(EVAL_CMD)" ]; then set -- "$$@" --eval-cmd "$(EVAL_CMD)"; fi; \
	if [ -n "$(CHECK_TIMEOUT)" ]; then set -- "$$@" --check-timeout "$(CHECK_TIMEOUT)"; fi; \
	if [ -n "$(PREFIX)" ]; then set -- "$$@" --prefix "$(PREFIX)"; fi; \
	if [ "$(DRY_RUN)" = "1" ]; then set -- "$$@" --dry-run; fi; \
	exec "$$bin" "$$@"
remote-dev-up:
	bash tools/scripts/remote-dev.sh up --provider "$(PROVIDER)" $(if $(NAME),--name "$(NAME)")
remote-dev-run:
	@test -n "$(CMD)" || { echo "remote-dev-run: set CMD='...'"; exit 2; }
	bash tools/scripts/remote-dev.sh run -- "$(CMD)"
remote-dev-status:
	bash tools/scripts/remote-dev.sh status
remote-dev-down:
	bash tools/scripts/remote-dev.sh down
