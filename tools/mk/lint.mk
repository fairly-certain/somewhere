# The workflow, shell, image, spelling, link, structural, dead-code and secret checks, and the
# boundary, drift and configuration-reference checks. Included by root Makefile; recipes run at the repository root.

.PHONY: ast-grep lint-planted go-boundary config-reference path-deps drift-static workflow-lint workflow-audit image-lint spellcheck doc-links dead-code shell-syntax shellcheck secret-scan

# Whole-tree checks that smoke never selects, run by the pre-push hook beside tidy-check,
# dead-code, skills-check, names-check, doc-links, workflow-lint, secret-scan and rust-boundary.
# go-boundary: every Go package is classified and imports only what its class allows.
go-boundary:
	$(GO) -C runtime test -count=1 ./internal/boundary/...

# config-reference: docs/cli/config.md's table matches the configuration's field metadata.
config-reference:
	cargo test --locked -p sw-client-cli-core reference_markdown_matches_docs_cli_config_byte_for_byte

# path-deps: every Cargo path dependency and file:// git source stays inside this checkout, so
# a manifest never builds against a sibling checkout's current contents. --self-test proves the
# check fires before the tree is read.
path-deps:
	python3 tools/scripts/check-path-deps.py --self-test
	python3 tools/scripts/check-path-deps.py

# drift-static: the provisioning and documentation drift audit as CI's lint job runs it, with
# the Go checks left to the test targets.
drift-static:
	SOMEWHERE_AUDIT_SKIP_GO_CHECKS=1 ./tools/scripts/env-drift-audit/check-static.sh

TOOLS_BIN := $(CURDIR)/tools/bin
# Include host OS, arch, and Go toolchain version in cached lint binary names so a Go
# upgrade or shared checkout migration never runs a stale or wrong-arch binary (critical
# for deadcode's Go stdlib/AST analysis). Evaluated lazily once on first use.
GO_TOOL_ID = $(eval GO_TOOL_ID := $(shell $(GO) env GOOS GOARCH GOVERSION | tr '\n' '-' | sed 's/-$$//'))$(GO_TOOL_ID)
ACTIONLINT_BIN = $(TOOLS_BIN)/actionlint-$(ACTIONLINT_VERSION)-$(GO_TOOL_ID)
GITLEAKS_BIN = $(TOOLS_BIN)/gitleaks-$(GITLEAKS_VERSION)-$(GO_TOOL_ID)
DEADCODE_BIN = $(TOOLS_BIN)/deadcode-$(DEADCODE_VERSION)-$(GO_TOOL_ID)

# Install a pinned Go tool binary into tools/bin/<name>-<version>-<goos>-<goarch>-<goversion>
# if missing. Uses a per-call temp GOBIN and atomic mv so parallel make invocations never collide.
define ensure_go_tool
	@if [ ! -x "$(1)" ]; then \
		mkdir -p "$(TOOLS_BIN)" || exit 1; \
		tmp="$$(mktemp -d "$(TOOLS_BIN)/.install.XXXXXX")" || exit 1; \
		GOBIN="$$tmp" $(GO) -C runtime install "$(2)" || { rm -rf "$$tmp"; exit 1; }; \
		mv -f "$$tmp/$(3)" "$(1)" || { rm -rf "$$tmp"; exit 1; }; \
		rm -rf "$$tmp"; \
	fi
endef

workflow-lint:
	$(call ensure_go_tool,$(ACTIONLINT_BIN),github.com/rhysd/actionlint/cmd/actionlint@$(ACTIONLINT_VERSION),actionlint)
	"$(ACTIONLINT_BIN)" -config-file "$(CURDIR)/.github/actionlint.yaml" "$(CURDIR)"/.github/workflows/*.yml

shell-syntax:
	@for file in $(SHELL_FILES); do bash -n "$$file"; done

shellcheck:
	@if command -v shellcheck >/dev/null 2>&1 && shellcheck --version 2>/dev/null | grep -Eq 'version: 0\.(1[1-9]|[2-9][0-9])\.'; then \
		shellcheck -x -e SC1091 $(SHELL_FILES); \
	elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then \
		docker run --rm -v "$(CURDIR):/src:ro" -w /src koalaman/shellcheck-alpine:v0.11.0 shellcheck -x -e SC1091 $(SHELL_FILES); \
	elif command -v shellcheck >/dev/null 2>&1; then \
		shellcheck -x -e SC1091 $(SHELL_FILES); \
	else \
		echo "shellcheck needs shellcheck (brew install shellcheck) or a running Docker daemon" >&2; exit 1; \
	fi

.PHONY: public-hygiene
public-hygiene:
	python3 tools/scripts/public-hygiene.py

secret-scan:
	$(call ensure_go_tool,$(GITLEAKS_BIN),github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION),gitleaks)
	"$(GITLEAKS_BIN)" detect --source "$(CURDIR)" --redact --no-banner

# Security audit of the workflows: expression injection into shell, token persistence, broad permissions.
# --offline skips the checks that call the GitHub API, so it needs no token.
workflow-audit:
	uvx zizmor@$(ZIZMOR_VERSION) --offline --min-severity low .github/workflows

# The Apple recipe retains its existing policy. The Linux bootstrap recipe uses
# hadolint defaults, with its dated-archive rationale beside the install steps.
image-lint:
	@if command -v hadolint >/dev/null 2>&1; then \
		hadolint --config guest/images/apple-base/.hadolint.yaml guest/images/apple-base/Containerfile && \
		hadolint clients/assets/runtime/image/Containerfile clients/assets/runtime/kernel/Containerfile; \
	elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then \
		docker run --rm -i -v "$(CURDIR)/guest/images/apple-base/.hadolint.yaml:/.hadolint.yaml:ro" hadolint/hadolint:$(HADOLINT_VERSION) < guest/images/apple-base/Containerfile && \
		docker run --rm -i hadolint/hadolint:$(HADOLINT_VERSION) < clients/assets/runtime/image/Containerfile && \
		docker run --rm -i hadolint/hadolint:$(HADOLINT_VERSION) < clients/assets/runtime/kernel/Containerfile; \
	else \
		echo "image-lint needs hadolint (brew install hadolint) or a running Docker daemon" >&2; exit 1; \
	fi

# Spelling in code, comments and docs; allow-lists and exclusions are in _typos.toml.
spellcheck:
	uvx typos@$(TYPOS_VERSION) --format brief

# Relative links and anchors in the Markdown docs, checked offline. Dated records,
# installed JS dependencies and local agent worktrees are excluded.
LYCHEE_ARGS += --exclude-path '(^|/)node_modules/' --exclude-path '^\.t3/'
doc-links:
	@if command -v lychee >/dev/null 2>&1; then \
		lychee $(LYCHEE_ARGS) '**/*.md'; \
	elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then \
		docker run --rm -v "$(CURDIR):/input:ro" -w /input lycheeverse/lychee:$(LYCHEE_VERSION) $(LYCHEE_ARGS) '**/*.md'; \
	else \
		echo "doc-links needs lychee (brew install lychee) or a running Docker daemon" >&2; exit 1; \
	fi

# The structural rules under lint/ast-grep (development-loop-plan.md, phase 2), run from the
# repository root. A suppression that matches nothing fails, so a mark is removed with its site.
# tools/scripts/ast-grep.sh refuses an ast-grep missing or older than AST_GREP_VERSION and names the
# install command. Smoke runs it on every change: the whole tree takes about 0.1 s.
AST_GREP ?= ast-grep
ast-grep:
	AST_GREP_VERSION="$(AST_GREP_VERSION)" AST_GREP="$(AST_GREP)" tools/scripts/ast-grep.sh .

# The planted proofs that the Rust bans fire (development-loop-plan.md, phase 2): a scratch
# crate calls each path clippy.toml bans, and planted test files meet the Rust rules under
# lint/ast-grep. targeted runs it when lint/planted, clippy.toml or a Rust rule changes.
lint-planted:
	./lint/planted/check.sh

# Functions no entry point or test can reach. deadcode exits 0 whatever it finds, so fail on any output.
# Evaluate against GOOS=linux GOARCH=amd64 (matching CI) so running on macOS does not hide
# Linux-only entry points under runtime/internal/machined and report false positives.
dead-code:
	$(call ensure_go_tool,$(DEADCODE_BIN),golang.org/x/tools/cmd/deadcode@$(DEADCODE_VERSION),deadcode)
	@for mod in $(GO_MODULES); do \
		out="$$(cd "$$mod" && GOOS=linux GOARCH=amd64 "$(DEADCODE_BIN)" -test ./...)" || exit 1; \
		if [ -n "$$out" ]; then printf '=== %s ===\n%s\n' "$$mod" "$$out"; echo "unreachable functions: remove them, or call them from a test that checks real behavior" >&2; exit 1; fi; \
	done
