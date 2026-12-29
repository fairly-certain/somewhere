# The Go build, test, vet, lint, fuzz, vulncheck and cross-compile targets, and install.
# Included by root Makefile; recipes run at the repository root.

.PHONY: fmt tidy-check fuzz test test-race test-installer test-host-role vet lint vulncheck build build-machined build-all build-cross swd-dist guestd-dist vpn-build openvpn quick cli-smoke install install-local dev-install go-test-times

fmt:
	@for mod in $(GO_MODULES); do \
		out="$$($(GOFMT) -l "$$mod")"; \
		if [ -n "$$out" ]; then printf '%s\n' "$$out"; exit 1; fi; \
	done

tidy-check:
	@for mod in $(GO_MODULES); do \
		$(GO) -C "$$mod" mod tidy -diff || exit 1; \
	done

test:
	@for mod in $(GO_MODULES); do \
		$(GO) -C "$$mod" test ./... || exit 1; \
	done

# go-test-times: the table of each package's test time without the race detector, which
# smoke's importer budget reads (tools/internal/checktier/gotimes.json, ImporterBudgetSeconds).
LOADAVG = $$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null || sysctl -n vm.loadavg 2>/dev/null | tr -d '{}' | xargs)
go-test-times:
	@mkdir -p tools/bin && cargo build --locked --quiet -p sw-checks --bin sw-checks || exit $$?; \
	checks_bin="$(TOOLS_CARGO_TARGET_DIR)/debug/sw-checks"; \
	start="$(LOADAVG)"; status=0; \
	: >tools/bin/go-test-times.jsonl; \
	for mod in $(GO_MODULES); do \
		$(GO) -C "$$mod" test -count=1 -json ./... >>tools/bin/go-test-times.jsonl || status=$$?; \
	done; \
	slow="$$("$$checks_bin" go-test-times --slow 5 <tools/bin/go-test-times.jsonl)" || exit $$?; \
	: >tools/bin/go-test-times-again.jsonl; \
	if [ -n "$$slow" ]; then \
		echo "go-test-times: again: $$slow"; \
		for mod in $(GO_MODULES); do \
			mod_pkgs=""; \
			for p in $$slow; do \
				case "$$p" in \
					$$mod/*) mod_pkgs="$$mod_pkgs ./$${p#$$mod/}" ;; \
				esac; \
			done; \
			if [ -n "$$mod_pkgs" ]; then \
				$(GO) -C "$$mod" test -count=1 -json $$mod_pkgs >>tools/bin/go-test-times-again.jsonl || status=$$?; \
			fi; \
		done; \
	fi; \
	"$$checks_bin" go-test-times --commit "$$(git rev-parse --short HEAD)" --load "start $$start, end $(LOADAVG)" \
		--out tools/internal/checktier/gotimes.json tools/bin/go-test-times.jsonl tools/bin/go-test-times-again.jsonl || exit $$?; \
	if [ $$status -ne 0 ]; then echo "go-test-times: go test failed; the table is written, see tools/bin/go-test-times*.jsonl" >&2; exit $$status; fi

# Go's default of 10 minutes leaves no margin: under -race on a busy host internal/machined
# took 686 s on its own. The same 20 minutes as CI's race step (F176, F180).
test-race:
	@for mod in $(GO_MODULES); do \
		$(GO) -C "$$mod" test -race -timeout 20m ./... || exit 1; \
	done

test-installer:
	python3 tools/scripts/agent_tools_test.py
	python3 tools/scripts/kernel_features_test.py
	python3 tools/scripts/eval_opencode_hook_test.py
	python3 tools/scripts/eval_vibe_hook_test.py
	./tools/scripts/install_test.sh
	./tools/scripts/codesign_contract_test.sh
	./tools/scripts/git-hooks/pre-commit_test.sh
	./tools/scripts/git-hooks/pre-push_test.sh
	./tools/scripts/lib/portable_test.sh
	./tools/scripts/lib/remote-auto_test.sh
	./tools/scripts/ast-grep_test.sh
	./tools/scripts/rust-test_test.sh
	./tools/scripts/runtime-d-install_test.sh
	$(MAKE) test-host-role

test-host-role:
	GO='$(GO)' ./tools/scripts/role-marker-test.sh

# Fuzz every Fuzz* target for FUZZTIME each; FUZZ narrows by name regex.
fuzz:
	FUZZTIME=$(or $(FUZZTIME),10s) FUZZ='$(or $(FUZZ),^Fuzz)' ./tools/scripts/fuzz.sh

vet:
	@for mod in $(GO_MODULES); do \
		$(GO) -C "$$mod" vet ./... || exit 1; \
	done

lint:
	@for mod in $(GO_MODULES); do \
		$(GO) -C "$$mod" run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run --config "$(CURDIR)/.golangci.yml" ./... || exit 1; \
	done

vulncheck:
	@for mod in $(GO_MODULES); do \
		$(GO) -C "$$mod" run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./... || exit 1; \
	done

CLI_PROFILE ?= gates
CLI_TARGET_DIR = $(if $(filter dev,$(CLI_PROFILE)),debug,$(CLI_PROFILE))

build:
	mkdir -p "$(dir $(BINARY))" "$(dir $(SHIM_BINARY))"
	SOMEWHERE_VERSION="$(VERSION)" SOMEWHERE_COMMIT="$(COMMIT)" SOMEWHERE_BUILD_DATE="$(BUILD_DATE)" \
		cargo build --locked --profile $(CLI_PROFILE) -p sw-client-cli --bin somewhere
	install -m 0755 "$(TOOLS_CARGO_TARGET_DIR)/$(CLI_TARGET_DIR)/somewhere" "$(abspath $(BINARY))"
	install -m 0755 "$(TOOLS_CARGO_TARGET_DIR)/$(CLI_TARGET_DIR)/somewhere" "$(abspath $(SHIM_BINARY))"

build-machined:
	mkdir -p "$(dir $(MACHINED_BINARY))"
	SOMEWHERE_VERSION="$(VERSION)" SOMEWHERE_COMMIT="$(COMMIT)" SOMEWHERE_BUILD_DATE="$(BUILD_DATE)" \
		cargo build --locked --profile $(CLI_PROFILE) -p sw-machined --bin sw-machined
	install -m 0755 "$(TOOLS_CARGO_TARGET_DIR)/$(CLI_TARGET_DIR)/sw-machined" "$(abspath $(MACHINED_BINARY))"

# SOMEWHERE_CODESIGN_IDENTITY (a codesigning identity from `security find-identity -v -p codesigning`)
# signs the macOS build with a stable identity, so macOS keeps its Local Network permission across
# updates and `Plugged-In Agent.app`'s release Team ID check accepts `swd` on `seat.sock`.
# When undefined, it is lazily auto-detected at first use via `detect-codesign-identity.sh` (matching
# `GOFMT` and `SHELL_FILES`); pass `SOMEWHERE_CODESIGN_IDENTITY=` explicitly to force ad-hoc builds.
ifeq ($(origin SOMEWHERE_CODESIGN_IDENTITY),undefined)
SOMEWHERE_CODESIGN_IDENTITY = $(eval SOMEWHERE_CODESIGN_IDENTITY := $(shell bash ./tools/scripts/detect-codesign-identity.sh))$(SOMEWHERE_CODESIGN_IDENTITY)
endif

build-all: build-cross
	$(MAKE) swd-dist
	@if [ "$$($(GO) env GOOS)" = linux ]; then $(MAKE) guestd-dist; fi

build-cross:
	mkdir -p dist/darwin-arm64 dist/linux-arm64 dist/linux-amd64
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) -C clients/cli build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/darwin-arm64/somewhere" ./cmd/somewhere
	@if [ -n "$(SOMEWHERE_CODESIGN_IDENTITY)" ]; then codesign --force --sign "$(SOMEWHERE_CODESIGN_IDENTITY)" --identifier dev.fairlycertain.somewhere.somewhere dist/darwin-arm64/somewhere && codesign --verify --strict dist/darwin-arm64/somewhere; fi
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) -C clients/cli build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/darwin-arm64/sw" ./cmd/sw
	@if [ -n "$(SOMEWHERE_CODESIGN_IDENTITY)" ]; then codesign --force --sign "$(SOMEWHERE_CODESIGN_IDENTITY)" --identifier dev.fairlycertain.somewhere.sw dist/darwin-arm64/sw && codesign --verify --strict dist/darwin-arm64/sw; fi
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) -C clients/cli build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/linux-arm64/somewhere" ./cmd/somewhere
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) -C clients/cli build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/linux-arm64/sw" ./cmd/sw
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) -C clients/cli build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/linux-amd64/somewhere" ./cmd/somewhere
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) -C clients/cli build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/linux-amd64/sw" ./cmd/sw
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) -C runtime build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/darwin-arm64/sw-machined" ./cmd/sw-machined
	@if [ -n "$(SOMEWHERE_CODESIGN_IDENTITY)" ]; then codesign --force --sign "$(SOMEWHERE_CODESIGN_IDENTITY)" --identifier dev.fairlycertain.somewhere.sw-machined dist/darwin-arm64/sw-machined && codesign --verify --strict dist/darwin-arm64/sw-machined; fi
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) -C runtime build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/darwin-arm64/sw-netd" ./cmd/sw-netd
	@if [ -n "$(SOMEWHERE_CODESIGN_IDENTITY)" ]; then codesign --force --sign "$(SOMEWHERE_CODESIGN_IDENTITY)" --identifier dev.fairlycertain.somewhere.sw-netd dist/darwin-arm64/sw-netd && codesign --verify --strict dist/darwin-arm64/sw-netd; fi
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) -C runtime build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/linux-arm64/sw-netd" ./cmd/sw-netd
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) -C runtime build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/linux-amd64/sw-netd" ./cmd/sw-netd
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) -C runtime build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/darwin-arm64/sw-vpnd" ./cmd/sw-vpnd
	@if [ -n "$(SOMEWHERE_CODESIGN_IDENTITY)" ]; then codesign --force --sign "$(SOMEWHERE_CODESIGN_IDENTITY)" --identifier dev.fairlycertain.somewhere.sw-vpnd dist/darwin-arm64/sw-vpnd && codesign --verify --strict dist/darwin-arm64/sw-vpnd; fi
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) -C runtime build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/linux-arm64/sw-vpnd" ./cmd/sw-vpnd
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) -C runtime build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/linux-amd64/sw-vpnd" ./cmd/sw-vpnd
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) -C runtime build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/linux-arm64/sw-machined" ./cmd/sw-machined
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) -C runtime build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/dist/linux-amd64/sw-machined" ./cmd/sw-machined
	SOMEWHERE_VERSION="$(VERSION)" SOMEWHERE_COMMIT="$(COMMIT)" SOMEWHERE_BUILD_DATE="$(BUILD_DATE)" \
		cargo build --locked --profile $(CLI_PROFILE) -p sw-client-cli --bin somewhere -p sw-machined --bin sw-machined
	mkdir -p dist/$(HOST_PLATFORM)
	install -m 0755 "$(TOOLS_CARGO_TARGET_DIR)/$(CLI_TARGET_DIR)/somewhere" "dist/$(HOST_PLATFORM)/somewhere"
	install -m 0755 "$(TOOLS_CARGO_TARGET_DIR)/$(CLI_TARGET_DIR)/somewhere" "dist/$(HOST_PLATFORM)/sw"
	install -m 0755 "$(TOOLS_CARGO_TARGET_DIR)/$(CLI_TARGET_DIR)/sw-machined" "dist/$(HOST_PLATFORM)/sw-machined"
	@if [ "$$($(GO) env GOOS)" = darwin ] && [ -n "$(SOMEWHERE_CODESIGN_IDENTITY)" ]; then \
		codesign --force --sign "$(SOMEWHERE_CODESIGN_IDENTITY)" --identifier dev.fairlycertain.somewhere.somewhere dist/darwin-arm64/somewhere && codesign --verify --strict dist/darwin-arm64/somewhere && \
		codesign --force --sign "$(SOMEWHERE_CODESIGN_IDENTITY)" --identifier dev.fairlycertain.somewhere.sw dist/darwin-arm64/sw && codesign --verify --strict dist/darwin-arm64/sw && \
		codesign --force --sign "$(SOMEWHERE_CODESIGN_IDENTITY)" --identifier dev.fairlycertain.somewhere.sw-machined dist/darwin-arm64/sw-machined && codesign --verify --strict dist/darwin-arm64/sw-machined; \
	fi

HOST_PLATFORM = $$($(GO) env GOOS)-$$($(GO) env GOARCH)
swd-dist:
	SOMEWHERE_VERSION="$(DAEMON_VERSION)" SOMEWHERE_COMMIT="$$(git rev-parse --short HEAD)" \
		SOMEWHERE_BUILD_DATE="$$(git show -s --format=%cI HEAD)" \
		$(DIST_CARGO_ENV) RUSTC_WRAPPER= cargo build -p swd --locked --profile dist --config .cargo/dist.toml --bin swd
	$(DIST_CARGO_ENV) RUSTC_WRAPPER= cargo build -p sw-broker --locked --profile dist --config .cargo/dist.toml --bin sw-broker
	$(DIST_CARGO_ENV) RUSTC_WRAPPER= cargo build -p sw-conform --locked --profile dist --config .cargo/dist.toml --bin sw-conform
	mkdir -p dist/$(HOST_PLATFORM)
	install -m 0755 target/dist/swd dist/$(HOST_PLATFORM)/swd
	install -m 0755 target/dist/sw-broker dist/$(HOST_PLATFORM)/sw-broker
	install -m 0755 target/dist/sw-conform dist/$(HOST_PLATFORM)/sw-conform
	@if [ "$$($(GO) env GOOS)" = linux ]; then \
		$(DIST_CARGO_ENV) RUSTC_WRAPPER= cargo build -p sw-provider-docker --locked --profile dist --config .cargo/dist.toml --bin sw-kind-docker && \
		install -m 0755 target/dist/sw-kind-docker dist/$(HOST_PLATFORM)/sw-kind-docker; \
	fi
	@if [ "$$($(GO) env GOOS)" = darwin ] && [ -n "$(SOMEWHERE_CODESIGN_IDENTITY)" ]; then \
		for member in swd sw-broker sw-conform; do \
			codesign --force --sign "$(SOMEWHERE_CODESIGN_IDENTITY)" --identifier "dev.fairlycertain.somewhere.$${member}" "dist/darwin-arm64/$${member}" && \
			codesign --verify --strict "dist/darwin-arm64/$${member}" || exit 1; \
		done; \
	fi

GUESTD_ARCH := $(if $(filter arm64 aarch64,$(shell uname -m)),arm64,amd64)
GUESTD_TARGET := $(if $(filter arm64 aarch64,$(shell uname -m)),aarch64-unknown-linux-musl,x86_64-unknown-linux-musl)
guestd-dist:
	SOMEWHERE_VERSION="$(VERSION)" SOMEWHERE_COMMIT="$(COMMIT)" SOMEWHERE_BUILD_DATE="$(BUILD_DATE)" \
		$(DIST_CARGO_ENV) RUSTC_WRAPPER= cargo build -p sw-guestd --locked --profile dist --target $(GUESTD_TARGET) --bin sw-guestd
	mkdir -p dist/linux-$(GUESTD_ARCH)
	install -m 0755 target/$(GUESTD_TARGET)/dist/sw-guestd dist/linux-$(GUESTD_ARCH)/sw-guestd

# Slice-one gateway build. Release packaging stays with the existing Forge artifacts.
vpn-build: build
	mkdir -p runtime/bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) -C runtime build -trimpath -ldflags '$(LDFLAGS)' -o "$(CURDIR)/runtime/bin/sw-vpnd-linux-amd64" ./cmd/sw-vpnd

# OpenVPN for the multi-VPN daemon, with OpenSSL, LZO and LZ4 linked in. Pins live in the script.
openvpn:
	./tools/scripts/build-openvpn.sh dist/openvpn
	@if [ "$$($(GO) env GOOS)" = darwin ] && [ -x dist/openvpn/openvpn ]; then \
		mkdir -p dist/darwin-arm64 && \
		install -m 0755 dist/openvpn/openvpn dist/darwin-arm64/sw-openvpn && \
		if [ -n "$(SOMEWHERE_CODESIGN_IDENTITY)" ]; then \
			codesign --force --sign "$(SOMEWHERE_CODESIGN_IDENTITY)" --identifier dev.fairlycertain.somewhere.sw-openvpn dist/darwin-arm64/sw-openvpn && \
			codesign --verify --strict dist/darwin-arm64/sw-openvpn; \
		fi; \
	fi

# A manual feedback check, not a replacement for pre-push or release gates.
quick: fmt vet
	$(GO) -C clients/cli test -timeout=60s -p=2 -parallel=2 ./pkg/config ./pkg/output ./pkg/clierror ./pkg/role
	$(MAKE) cli-smoke

# The CLI's black-box check: the built binary with a temporary home and configuration.
cli-smoke: build
	python3 tools/scripts/smoke_test.py ./$(BINARY)
	python3 tools/scripts/smoke_test.py ./$(SHIM_BINARY)

install:
	./tools/scripts/install.sh

# install-local installs this checkout's build as dev-<stamp>-<commit>, with guest
# companions, through somewhere update --from. A dirty tree is refused so the install
# name matches the code it contains.
install-local:
	@git diff --quiet HEAD -- . || { echo "install-local: commit or stash your changes first" >&2; exit 1; }
	$(MAKE) build-all
	./dist/$$($(GO) env GOOS)-$$($(GO) env GOARCH)/somewhere update --from dist
	@if [ "$$($(GO) env GOOS)" = darwin ]; then \
		dir="$$(dirname "$$(command -v somewhere)")" && \
		install -m 0755 dist/darwin-arm64/sw-netd "$$dir/sw-netd" && \
		install -m 0755 dist/darwin-arm64/sw-vpnd "$$dir/sw-vpnd" && \
		if [ -x dist/openvpn/openvpn ]; then install -m 0755 dist/openvpn/openvpn "$$dir/sw-openvpn"; fi; \
	fi

# Default to `gates` (optimised, no debug_assertions, no LTO) for fast local links and
# realistic runtime performance. Pass DEV_PROFILE=dev for unoptimised debugging builds.
DEV_PROFILE ?= gates
DEV_TARGET_DIR = $(if $(filter dev,$(DEV_PROFILE)),debug,$(DEV_PROFILE))
dev-install: build-cross
ifeq ($(DEV_PROFILE),dist)
	$(MAKE) swd-dist
	@if [ "$$($(GO) env GOOS)" = linux ]; then $(MAKE) guestd-dist; fi
else
	SOMEWHERE_VERSION="$(DAEMON_VERSION)" SOMEWHERE_COMMIT="$(COMMIT)" \
		SOMEWHERE_BUILD_DATE="$(BUILD_DATE)" \
		cargo build -p swd -p sw-broker -p sw-conform --locked --profile $(DEV_PROFILE) --bin swd --bin sw-broker --bin sw-conform
	mkdir -p dist/$(HOST_PLATFORM)
	install -m 0755 target/$(DEV_TARGET_DIR)/swd dist/$(HOST_PLATFORM)/swd
	install -m 0755 target/$(DEV_TARGET_DIR)/sw-broker dist/$(HOST_PLATFORM)/sw-broker
	install -m 0755 target/$(DEV_TARGET_DIR)/sw-conform dist/$(HOST_PLATFORM)/sw-conform
	@if [ "$$($(GO) env GOOS)" = linux ]; then \
		cargo build -p sw-provider-docker --locked --profile $(DEV_PROFILE) --bin sw-kind-docker && \
		install -m 0755 target/$(DEV_TARGET_DIR)/sw-kind-docker dist/$(HOST_PLATFORM)/sw-kind-docker; \
	fi
	@if [ "$$($(GO) env GOOS)" = darwin ] && [ -n "$(SOMEWHERE_CODESIGN_IDENTITY)" ]; then \
		for member in swd sw-broker sw-conform; do \
			codesign --force --sign "$(SOMEWHERE_CODESIGN_IDENTITY)" --identifier "dev.fairlycertain.somewhere.$${member}" "dist/darwin-arm64/$${member}" && \
			codesign --verify --strict "dist/darwin-arm64/$${member}" || exit 1; \
		done; \
	fi
	@if [ "$$($(GO) env GOOS)" = linux ]; then \
		(SOMEWHERE_VERSION="$(DAEMON_VERSION)" SOMEWHERE_COMMIT="$(COMMIT)" SOMEWHERE_BUILD_DATE="$(BUILD_DATE)" \
			cargo build -p sw-guestd --locked --profile $(DEV_PROFILE) --target $(GUESTD_TARGET) --bin sw-guestd) && \
		install -m 0755 target/$(GUESTD_TARGET)/$(DEV_TARGET_DIR)/sw-guestd dist/linux-$(GUESTD_ARCH)/sw-guestd; \
	fi
endif
	@if [ "$$($(GO) env GOOS)" = darwin ] && [ -x dist/openvpn/openvpn ]; then \
		mkdir -p dist/darwin-arm64 && \
		install -m 0755 dist/openvpn/openvpn dist/darwin-arm64/sw-openvpn; \
	fi
	rm -f dist/release-manifest.json dist/release-manifest.sig
	./dist/$(HOST_PLATFORM)/somewhere update --from dist --apply-daemon
	@if [ "$$($(GO) env GOOS)" = darwin ]; then \
		src=""; \
		if [ -x dist/darwin-arm64/sw-openvpn ]; then src=dist/darwin-arm64/sw-openvpn; \
		elif [ -x dist/openvpn/openvpn ]; then src=dist/openvpn/openvpn; fi; \
		if [ -n "$$src" ]; then \
			sw_bin="$$(command -v somewhere 2>/dev/null || true)"; \
			dir="$$(if [ -n "$$sw_bin" ]; then dirname "$$sw_bin"; else printf '%s' "$${HOME}/.local/bin"; fi)"; \
			if [ -d "$$dir" ]; then install -m 0755 "$$src" "$$dir/sw-openvpn"; fi; \
		fi; \
	fi
