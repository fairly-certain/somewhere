package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// DefaultAppleBaseImageTag is the minimal, org-neutral, systemd-bootable Ubuntu 24.04
// image tag built and registered by `sw provider add apple --build-base`.
const DefaultAppleBaseImageTag = "local/sw-apple-base:24.04"

const defaultAppleContainerBinaryPath = "/usr/local/bin/container"

// minimalAppleBaseContainerfile builds a fast (~25s), org-neutral, systemd-bootable
// Ubuntu 24.04 image with verified mise v2026.11.9 + Node 26.8.1 and macOS gid 20
// staff alignment required by Apple `container machine`.
const minimalAppleBaseContainerfile = `FROM ubuntu:24.04

ENV container=container \
    DEBIAN_FRONTEND=noninteractive \
    MISE_DATA_DIR=/opt/somewhere/mise \
    PATH=/opt/somewhere/mise/shims:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      dbus systemd systemd-sysv sudo ca-certificates curl git libatomic1 \
      tar gzip xz-utils python3 ripgrep jq procps psmisc openssh-client && \
    rm -rf /var/lib/apt/lists/*

# Pin and verify mise for both Apple-container architectures, then install Node 26.8.1.
RUN case "$(dpkg --print-architecture)" in \
      amd64) mise_arch=x64; mise_sha=23ba592fcbc61f057e2b82c1eafd085832712ba0c759b714ca16cd06babca378 ;; \
      arm64) mise_arch=arm64; mise_sha=cf2900bfb4279f8d8f8a19d5c27bf1bde826b3e742182f3f67511c588498c786 ;; \
      *) exit 1 ;; \
    esac && \
    curl -4 --retry 3 --connect-timeout 10 --fail --location --silent --show-error \
      "https://github.com/jdx/mise/releases/download/v2026.11.9/mise-v2026.11.9-linux-${mise_arch}.tar.gz" -o /tmp/mise.tar.gz && \
    echo "$mise_sha  /tmp/mise.tar.gz" | sha256sum --check - && \
    tar -xzf /tmp/mise.tar.gz -C /tmp && \
    install -m 755 /tmp/mise/bin/mise /usr/local/bin/mise && \
    rm -rf /tmp/mise /tmp/mise.tar.gz && \
    MISE_GLOBAL_CONFIG_FILE=/etc/mise/config.toml mise use --global node@26.8.1 && \
    MISE_GLOBAL_CONFIG_FILE=/etc/mise/config.toml mise settings add idiomatic_version_file_enable_tools node && \
    eval "$(mise env --shell bash)" && \
    mise reshim && \
    for tool in node npm npx corepack; do \
      ln -s "/opt/somewhere/mise/shims/$tool" "/usr/local/bin/$tool"; \
    done && \
    printf 'export MISE_DATA_DIR=/opt/somewhere/mise\nexport PATH="/opt/somewhere/mise/shims:$PATH"\n' >/etc/profile.d/somewhere-toolchain.sh

# Apple creates the Mac user with gid 20, which Ubuntu calls dialout. Match macOS, where 20 is
# staff: move dialout (udev assigns it by name) and renumber staff, whose only file is /var/local.
RUN groupmod -g 997 dialout && \
    groupmod -g 20 staff && \
    chgrp staff /var/local

# Apple container machines boot the image's init system and create the matching Mac user.
RUN : >/etc/machine-id && : >/var/lib/dbus/machine-id && \
    systemctl set-default multi-user.target && \
    systemctl mask \
      dev-hugepages.mount sys-fs-fuse-connections.mount \
      systemd-update-utmp.service systemd-tmpfiles-setup.service \
      console-getty.service

CMD ["/sbin/init"]
`

type appleBaseBuildHooks struct {
	statPath func(string) (os.FileInfo, error)
	lookPath func(string) (string, error)
	run      func(context.Context, runner.Command) (runner.Result, error)
}

var defaultAppleBaseHooks = appleBaseBuildHooks{
	statPath: os.Stat,
	lookPath: exec.LookPath,
	run: func(ctx context.Context, cmd runner.Command) (runner.Result, error) {
		return (runner.ExecRunner{}).Run(ctx, cmd)
	},
}

// appleBaseBuildHooksOverride allows unit tests to inject deterministic container binary
// lookup and command execution without invoking host container daemons.
var appleBaseBuildHooksOverride *appleBaseBuildHooks

func activeAppleBaseBuildHooks() appleBaseBuildHooks {
	if appleBaseBuildHooksOverride != nil {
		return *appleBaseBuildHooksOverride
	}
	return defaultAppleBaseHooks
}

func resolveAppleContainerBinary(hooks appleBaseBuildHooks) (string, error) {
	statFn := hooks.statPath
	if statFn == nil {
		statFn = os.Stat
	}
	if info, err := statFn(defaultAppleContainerBinaryPath); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
		return defaultAppleContainerBinaryPath, nil
	}
	lookFn := hooks.lookPath
	if lookFn == nil {
		lookFn = exec.LookPath
	}
	path, err := lookFn("container")
	if err != nil || strings.TrimSpace(path) == "" {
		base := clierror.New(
			"SW_APPLE_CONTAINER_UNAVAILABLE",
			fmt.Sprintf("Apple container CLI not found at %s or on PATH", defaultAppleContainerBinaryPath),
		).WithHint("Install Apple containerization on macOS before running `sw provider add apple --build-base`.")
		if err != nil {
			return "", base.WithCause(err)
		}
		return "", base
	}
	return path, nil
}

func validateAppleBuildImageTag(tag string) error {
	trimmed := strings.TrimSpace(tag)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") || strings.ContainsAny(trimmed, " \t\r\n") {
		return clierror.New(
			"SW_ARGUMENTS_INVALID",
			fmt.Sprintf("--image %q is not a valid OCI image tag", tag),
		)
	}
	if strings.Contains(trimmed, "@sha256:") {
		return clierror.New(
			"SW_ARGUMENTS_INVALID",
			fmt.Sprintf("--image %q cannot specify a precomputed @sha256 digest with --build-base; pass name:tag such as %s", trimmed, DefaultAppleBaseImageTag),
		)
	}
	lastSlash := strings.LastIndexByte(trimmed, '/')
	lastColon := strings.LastIndexByte(trimmed, ':')
	if lastColon <= lastSlash || lastColon == len(trimmed)-1 || trimmed[lastColon+1:] == "latest" {
		return clierror.New(
			"SW_ARGUMENTS_INVALID",
			fmt.Sprintf("--image %q must carry an explicit version tag (not :latest), such as %s", trimmed, DefaultAppleBaseImageTag),
		)
	}
	return nil
}

func buildAppleBaseImage(ctx context.Context, errOut io.Writer, tag string) error {
	return buildAppleBaseImageWithHooks(ctx, errOut, tag, activeAppleBaseBuildHooks())
}

func buildAppleBaseImageWithHooks(ctx context.Context, errOut io.Writer, tag string, hooks appleBaseBuildHooks) error {
	if err := validateAppleBuildImageTag(tag); err != nil {
		return err
	}
	containerBin, err := resolveAppleContainerBinary(hooks)
	if err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp("", "sw-apple-base-*")
	if err != nil {
		return fmt.Errorf("create temp build context for %s: %w", tag, err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	containerfilePath := filepath.Join(tmpDir, "Containerfile")
	if err := atomicfile.Write(containerfilePath, []byte(minimalAppleBaseContainerfile), 0o600, 0o750); err != nil {
		return fmt.Errorf("write Apple base Containerfile in %s: %w", tmpDir, err)
	}

	runFn := hooks.run
	if runFn == nil {
		runFn = defaultAppleBaseHooks.run
	}
	if _, err := runFn(ctx, runner.Command{
		Name:   containerBin,
		Args:   []string{"build", "-t", tag, tmpDir},
		Stdout: errOut,
		Stderr: errOut,
	}); err != nil {
		return clierror.New(
			"SW_APPLE_BASE_BUILD_FAILED",
			fmt.Sprintf("container build -t %s failed", tag),
		).WithCause(err)
	}
	return nil
}

func renderProviderAddHuman(out io.Writer, res providerAddResult, showAppleBaseHint bool) error {
	var err error
	switch {
	case res.ImageBuilt && res.Added && res.DaemonReloaded:
		_, err = fmt.Fprintf(out, "Built Apple base image %s, registered instance %s (kind %s) in %s, and signaled swd to reload.\n", res.Image, res.Instance, res.Kind, res.ConfigPath)
	case res.ImageBuilt && res.Added:
		_, err = fmt.Fprintf(out, "Built Apple base image %s and registered instance %s (kind %s) in %s; swd will serve it on next start.\n", res.Image, res.Instance, res.Kind, res.ConfigPath)
	case res.ImageBuilt:
		_, err = fmt.Fprintf(out, "Built Apple base image %s; instance %s (kind %s) in %s already uses %s.\n", res.Image, res.Instance, res.Kind, res.ConfigPath, res.Image)
	case res.Added && res.DaemonReloaded:
		_, err = fmt.Fprintf(out, "Registered instance %s (kind %s) in %s and signaled swd to reload.\n", res.Instance, res.Kind, res.ConfigPath)
	case res.Added:
		_, err = fmt.Fprintf(out, "Registered instance %s (kind %s) in %s; swd will serve it on next start.\n", res.Instance, res.Kind, res.ConfigPath)
	default:
		_, err = fmt.Fprintf(out, "Instance %s (kind %s) is already registered in %s; kept its existing configuration.\n", res.Instance, res.Kind, res.ConfigPath)
	}
	if err != nil || !showAppleBaseHint {
		return err
	}
	_, err = fmt.Fprintf(
		out,
		"Hint: Apple container machines require a systemd-bootable base image (bare ubuntu:24.04 lacks /sbin/init and exits 127); run `sw provider add apple --build-base` to build and configure %s.\n",
		DefaultAppleBaseImageTag,
	)
	return err
}
