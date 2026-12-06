package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type fakeExecFileInfo struct {
	name string
	mode os.FileMode
	dir  bool
}

func (f fakeExecFileInfo) Name() string       { return f.name }
func (f fakeExecFileInfo) Size() int64        { return 128 }
func (f fakeExecFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeExecFileInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (f fakeExecFileInfo) IsDir() bool        { return f.dir }
func (f fakeExecFileInfo) Sys() any           { return nil }

func TestProviderAddBuildBaseRefusesNonAppleKinds(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	absentSocket := filepath.Join(t.TempDir(), "absent.sock")

	buildCalled := false
	override := appleBaseBuildHooks{
		statPath: func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		lookPath: func(string) (string, error) { return "/opt/bin/container", nil },
		run: func(context.Context, runner.Command) (runner.Result, error) {
			buildCalled = true
			return runner.Result{}, nil
		},
	}
	appleBaseBuildHooksOverride = &override
	t.Cleanup(func() { appleBaseBuildHooksOverride = nil })

	for _, kind := range []string{"docker", "firecracker", "boat"} {
		_, _, err := runProviderAddCLI(t, absentSocket, kind, "--build-base")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_ARGUMENTS_INVALID" {
			t.Fatalf("sw provider add %s --build-base = %v, want SW_ARGUMENTS_INVALID", kind, err)
		}
	}
	if buildCalled {
		t.Fatal("apple base builder must not run for non-apple kinds")
	}
}

func TestProviderAddAppleWithoutImagePrintsBuildBaseHintAndUpgradesInPlace(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	absentSocket := filepath.Join(t.TempDir(), "absent.sock")

	// 1) Bare `sw provider add apple` prints the --build-base hint.
	stdout, _, err := runProviderAddCLI(t, absentSocket, "apple")
	if err != nil {
		t.Fatalf("sw provider add apple: %v", err)
	}
	for _, want := range []string{"sw provider add apple --build-base", DefaultAppleBaseImageTag, "systemd"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("expected %q in bare apple output, got:\n%s", want, stdout)
		}
	}

	// 2) Running `sw provider add apple --build-base` afterward builds DefaultAppleBaseImageTag
	// via /usr/local/bin/container, verifies the minimal org-neutral Containerfile, removes
	// the temp build dir, and updates local's configuration.image in config.toml.
	var (
		capturedCmd           runner.Command
		capturedBuildDir      string
		capturedContainerfile string
	)
	override := appleBaseBuildHooks{
		statPath: func(p string) (os.FileInfo, error) {
			if p == defaultAppleContainerBinaryPath {
				return fakeExecFileInfo{name: "container", mode: 0o755}, nil
			}
			return nil, os.ErrNotExist
		},
		lookPath: func(string) (string, error) {
			t.Fatal("lookPath should not be called when /usr/local/bin/container is executable")
			return "", nil
		},
		run: func(_ context.Context, cmd runner.Command) (runner.Result, error) {
			capturedCmd = cmd
			if len(cmd.Args) == 4 {
				capturedBuildDir = cmd.Args[3]
				raw, readErr := os.ReadFile(filepath.Join(capturedBuildDir, "Containerfile"))
				if readErr != nil {
					t.Fatalf("read temp Containerfile: %v", readErr)
				}
				capturedContainerfile = string(raw)
			}
			return runner.Result{}, nil
		},
	}
	appleBaseBuildHooksOverride = &override
	t.Cleanup(func() { appleBaseBuildHooksOverride = nil })

	stdout, _, err = runProviderAddCLI(t, absentSocket, "apple", "--build-base")
	if err != nil {
		t.Fatalf("sw provider add apple --build-base: %v", err)
	}
	if strings.Contains(stdout, "Hint:") {
		t.Fatalf("--build-base should not print missing-image hint, got:\n%s", stdout)
	}
	if capturedCmd.Name != defaultAppleContainerBinaryPath {
		t.Fatalf("container binary = %q, want %q", capturedCmd.Name, defaultAppleContainerBinaryPath)
	}
	if len(capturedCmd.Args) != 4 || capturedCmd.Args[0] != "build" || capturedCmd.Args[1] != "-t" || capturedCmd.Args[2] != DefaultAppleBaseImageTag {
		t.Fatalf("unexpected container build args: %v", capturedCmd.Args)
	}
	if _, statErr := os.Stat(capturedBuildDir); !os.IsNotExist(statErr) {
		t.Fatalf("temp build directory %s was not cleaned up: %v", capturedBuildDir, statErr)
	}

	// Verify minimal, org-neutral systemd + Node 26 Containerfile contents.
	for _, mustHave := range []string{
		"FROM ubuntu:24.04",
		"dbus systemd systemd-sysv sudo ca-certificates curl git",
		"tar gzip xz-utils python3 ripgrep jq procps psmisc openssh-client",
		"v2026.11.9",
		"23ba592fcbc61f057e2b82c1eafd085832712ba0c759b714ca16cd06babca378",
		"cf2900bfb4279f8d8f8a19d5c27bf1bde826b3e742182f3f67511c588498c786",
		"mise use --global node@26.8.1",
		"for tool in node npm npx corepack; do",
		"groupmod -g 997 dialout",
		"groupmod -g 20 staff",
		"chgrp staff /var/local",
		": >/etc/machine-id",
		"systemctl set-default multi-user.target",
		"dev-hugepages.mount sys-fs-fuse-connections.mount",
		`CMD ["/sbin/init"]`,
	} {
		if !strings.Contains(capturedContainerfile, mustHave) {
			t.Errorf("minimal Apple Containerfile missing %q:\n%s", mustHave, capturedContainerfile)
		}
	}
	for _, mustOmit := range []string{
		"sdkman",
		"postgresql",
		"memcached",
		"@openai/codex",
		"@anthropic-ai/claude-code",
		"pi-coding-agent",
	} {
		if strings.Contains(strings.ToLower(capturedContainerfile), strings.ToLower(mustOmit)) {
			t.Errorf("minimal Apple Containerfile must stay org-neutral and fast, found %q:\n%s", mustOmit, capturedContainerfile)
		}
	}

	cfgPath := filepath.Join(home, ".config", "somewhere", "config.toml")
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read %s: %v", cfgPath, err)
	}
	var parsed struct {
		Instances []struct {
			ID            string            `toml:"id"`
			Kind          string            `toml:"kind"`
			Configuration map[string]string `toml:"configuration"`
		} `toml:"instances"`
	}
	if _, err := toml.Decode(string(rawCfg), &parsed); err != nil {
		t.Fatalf("decode config.toml: %v\n%s", err, rawCfg)
	}
	if len(parsed.Instances) != 1 || parsed.Instances[0].ID != "local" || parsed.Instances[0].Kind != "apple" || parsed.Instances[0].Configuration["image"] != DefaultAppleBaseImageTag {
		t.Fatalf("unexpected instances in config.toml: %+v\n%s", parsed.Instances, rawCfg)
	}
}

func TestProviderAddAppleBuildBasePathFallbackCustomImageAndErrorHandling(t *testing.T) {
	t.Run("falls back to PATH container and honors explicit --image", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		absentSocket := filepath.Join(t.TempDir(), "absent.sock")

		var gotBin, gotTag string
		override := appleBaseBuildHooks{
			statPath: func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
			lookPath: func(name string) (string, error) {
				if name == "container" {
					return "/opt/homebrew/bin/container", nil
				}
				return "", os.ErrNotExist
			},
			run: func(_ context.Context, cmd runner.Command) (runner.Result, error) {
				gotBin = cmd.Name
				gotTag = cmd.Args[2]
				return runner.Result{}, nil
			},
		}
		appleBaseBuildHooksOverride = &override
		t.Cleanup(func() { appleBaseBuildHooksOverride = nil })

		customTag := "local/custom-apple-base:2026.12"
		stdout, _, err := runProviderAddCLI(t, absentSocket, "apple", "--build-base", "--image", customTag, "-o", "json")
		if err != nil {
			t.Fatalf("sw provider add apple --build-base --image %s: %v", customTag, err)
		}
		if gotBin != "/opt/homebrew/bin/container" || gotTag != customTag {
			t.Fatalf("builder ran (%q, %q), want (/opt/homebrew/bin/container, %q)", gotBin, gotTag, customTag)
		}
		var res providerAddResult
		if err := json.Unmarshal([]byte(stdout), &res); err != nil {
			t.Fatalf("decode json: %v\n%s", err, stdout)
		}
		if res.Instance != "local" || res.Kind != "apple" || res.Image != customTag || !res.ImageBuilt || !res.Added {
			t.Fatalf("unexpected json result: %+v", res)
		}
	})

	t.Run("refuses invalid --image tags and missing or failing container CLI without writing config", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		absentSocket := filepath.Join(t.TempDir(), "absent.sock")
		cfgPath := filepath.Join(home, ".config", "somewhere", "config.toml")

		// Invalid image tags fail with SW_ARGUMENTS_INVALID before lookup/build.
		for _, badTag := range []string{"ubuntu:latest", "-bad:1", "ubuntu@sha256:" + strings.Repeat("a", 64), "untagged"} {
			_, _, err := runProviderAddCLI(t, absentSocket, "apple", "--build-base", "--image", badTag)
			var typed *clierror.Error
			if !errors.As(err, &typed) || typed.Code != "SW_ARGUMENTS_INVALID" {
				t.Fatalf("tag %q returned %v, want SW_ARGUMENTS_INVALID", badTag, err)
			}
		}

		// Missing container CLI returns SW_APPLE_CONTAINER_UNAVAILABLE.
		missingHooks := appleBaseBuildHooks{
			statPath: func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
			lookPath: func(string) (string, error) { return "", errors.New("not found") },
		}
		appleBaseBuildHooksOverride = &missingHooks
		_, _, err := runProviderAddCLI(t, absentSocket, "apple", "--build-base")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_APPLE_CONTAINER_UNAVAILABLE" {
			t.Fatalf("missing container CLI returned %v, want SW_APPLE_CONTAINER_UNAVAILABLE", err)
		}

		// Failing container build returns SW_APPLE_BASE_BUILD_FAILED and leaves config untouched.
		failingHooks := appleBaseBuildHooks{
			statPath: func(string) (os.FileInfo, error) { return fakeExecFileInfo{name: "container", mode: 0o755}, nil },
			run: func(context.Context, runner.Command) (runner.Result, error) {
				return runner.Result{}, errors.New("exit status 1")
			},
		}
		appleBaseBuildHooksOverride = &failingHooks
		t.Cleanup(func() { appleBaseBuildHooksOverride = nil })

		_, _, err = runProviderAddCLI(t, absentSocket, "apple", "--build-base")
		if !errors.As(err, &typed) || typed.Code != "SW_APPLE_BASE_BUILD_FAILED" {
			t.Fatalf("failing container build returned %v, want SW_APPLE_BASE_BUILD_FAILED", err)
		}
		if _, statErr := os.Stat(cfgPath); !os.IsNotExist(statErr) {
			t.Fatalf("config.toml must not be created when container build fails")
		}
	})
}
