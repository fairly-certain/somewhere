package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
)

type scriptedDevPushRunner struct {
	real       runner.ExecRunner
	calls      []runner.Command
	stdins     map[int][]byte
	onSSH      func(callIdx int, cmd runner.Command, stdin []byte) (runner.Result, error)
	onSSHCtx   func(ctx context.Context, callIdx int, cmd runner.Command, stdin []byte) (runner.Result, error)
	sshSeen    int
	sshScripts []string
}

func (r *scriptedDevPushRunner) Run(ctx context.Context, cmd runner.Command) (runner.Result, error) {
	if r.stdins == nil {
		r.stdins = make(map[int][]byte)
	}
	var in []byte
	if cmd.Stdin != nil {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(cmd.Stdin)
		in = buf.Bytes()
		cmd.Stdin = bytes.NewReader(in)
	}
	idx := len(r.calls)
	r.calls = append(r.calls, cmd)
	r.stdins[idx] = in
	if cmd.Name == "ssh" {
		r.sshSeen++
		if len(cmd.Args) > 0 {
			r.sshScripts = append(r.sshScripts, cmd.Args[len(cmd.Args)-1])
		}
		if r.onSSHCtx != nil {
			return r.onSSHCtx(ctx, r.sshSeen, cmd, in)
		}
		if r.onSSH != nil {
			return r.onSSH(r.sshSeen, cmd, in)
		}
		return runner.Result{}, nil
	}
	return r.real.Run(ctx, cmd)
}

func (r *scriptedDevPushRunner) Replace(cmd runner.Command) error {
	return r.real.Replace(cmd)
}

func runDevCLI(t *testing.T, r runner.Runner, svc UpdateService, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	root := NewRootCommand(Dependencies{
		Out:       &stdout,
		ErrOut:    &stderr,
		DevRunner: r,
		Updater:   svc,
	})
	root.SetArgs(args)
	err := root.Execute()
	return stdout.String(), stderr.String(), err
}

func testDevPushManifest(t *testing.T) ([]byte, string) {
	t.Helper()
	manifest := updater.ReleaseManifest{
		SchemaVersion: updater.ManifestSchemaVersion,
		Version:       "dev-20261227T120000Z-abc1234",
		Channel:       updater.ChannelLocal,
		Commit:        "abc1234",
		BuildDate:     "2026-12-27T12:00:00Z",
		Protocols:     updater.DefaultProtocols(),
		Platforms: map[string]updater.PlatformRelease{
			"linux-amd64": {
				Components: map[string]updater.ComponentRelease{
					"somewhere": {Binary: "somewhere", BinarySHA256: strings.Repeat("a", 64), Size: 10},
				},
			},
		},
	}
	canonical, err := updater.EncodeReleaseManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	_, wantDigest, _, err := updater.CanonicalizeManifest(canonical)
	if err != nil {
		t.Fatal(err)
	}
	return canonical, wantDigest
}

func TestDevPushValidationRejectsBadComponentsAndTargets(t *testing.T) {
	t.Parallel()
	r := &scriptedDevPushRunner{}
	for _, tc := range []struct {
		name    string
		args    []string
		wantSub string
	}{
		{"empty components", []string{"dev", "push", "maybe", "--components", ""}, "SW_USAGE"},
		{"empty component token", []string{"dev", "push", "maybe", "--components", "core,"}, "SW_USAGE"},
		{"unknown component", []string{"dev", "push", "maybe", "--components", "core,bogus"}, "SW_USAGE"},
		{"desktop rejected", []string{"dev", "push", "maybe", "--components", "desktop"}, "somewhere-desktop"},
		{"core,desktop rejected", []string{"dev", "push", "maybe", "--components", "core,desktop"}, "somewhere-desktop"},
		{"standalone bundles rejected", []string{"dev", "push", "maybe", "--components", "bundles"}, "core,bundles"},
		{"leading dash peer", []string{"dev", "push", "--", "-oProxyCommand=id"}, "SW_USAGE"},
		{"leading dash ssh-target", []string{"dev", "push", "maybe", "--ssh-target=-oProxyCommand=id"}, "SW_USAGE"},
		{"shell metachar ssh-target", []string{"dev", "push", "maybe", "--ssh-target", "maybe;id"}, "SW_USAGE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := runDevCLI(t, r, nil, tc.args...)
			if err == nil {
				t.Fatalf("expected error for %v", tc.args)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantSub)
			}
		})
	}
	if r.sshSeen != 0 {
		t.Fatalf("validation must never invoke ssh, got %d calls", r.sshSeen)
	}
}

func TestRemoteStageScriptReferencesRealPackagesAndPaths(t *testing.T) {
	t.Parallel()
	script := buildRemoteStageScript("/tmp/sw-dev-push.Ab12Cd", []string{"core", "bundles"}, "dev-1", "abc12345", "2026-12-27T12:00:00Z", true)
	for _, want := range []string{
		"./cmd/somewhere",
		"./cmd/sw",
		"./cmd/sw-netd",
		"./cmd/sw-vpnd",
		"./cmd/sw-machined",
		"cargo build -p swd -p sw-broker -p sw-conform",
		"sw-guestd",
		"providers/compute/docker",
		"cargo build -p sw-provider-docker",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("remote stage script missing %q:\n%s", want, script)
		}
	}
	for _, bad := range []string{"./cmd/forge", "providers/docker"} {
		if strings.Contains(script, bad) {
			t.Fatalf("remote stage script must not reference %q:\n%s", bad, script)
		}
	}

	repoRoot := filepath.Clean(filepath.Join("..", "..", "..", ".."))
	out, err := exec.Command("go", "-C", filepath.Join(repoRoot, "clients", "cli"), "list", "./cmd/somewhere", "./cmd/sw").CombinedOutput()
	if err != nil {
		t.Fatalf("go list clients/cli packages failed: %v\n%s", err, string(out))
	}
	for _, dir := range []string{
		filepath.Join(repoRoot, "providers", "compute", "docker"),
		filepath.Join(repoRoot, "guest", "sw-guestd"),
		filepath.Join(repoRoot, "daemon", "swd"),
	} {
		info, statErr := os.Stat(dir)
		if statErr != nil || !info.IsDir() {
			t.Fatalf("expected repo directory %s to exist, err=%v", dir, statErr)
		}
	}
}

func TestDevPushDryRunDoesNotInvokeSSHOrCreateKey(t *testing.T) {
	repo, _ := initDevTestRepo(t)
	t.Chdir(repo)
	keyPath := filepath.Join(t.TempDir(), "missing-key")
	r := &scriptedDevPushRunner{}

	out, _, err := runDevCLI(t, r, nil, "dev", "push", "maybe", "--components", "core,bundles", "--key", keyPath, "--dry-run", "--output", "json")
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if r.sshSeen != 0 {
		t.Fatalf("dry-run must not invoke ssh, got %d", r.sshSeen)
	}
	if _, statErr := os.Stat(keyPath); !os.IsNotExist(statErr) {
		t.Fatalf("dry-run must not create signing key, stat err=%v", statErr)
	}
	var res devPushResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if !res.DryRun || res.SSHTarget != "maybe" || len(res.Components) != 2 || res.Components[0] != "core" || res.Components[1] != "bundles" {
		t.Fatalf("unexpected dry-run result: %+v", res)
	}
	if !strings.Contains(res.SignerFingerprint, "would generate") {
		t.Fatalf("expected would-generate signer note, got %q", res.SignerFingerprint)
	}
}

func TestDevPushEndToEndCleanDirtyAndSignerHint(t *testing.T) {
	repo, headSHA := initDevTestRepo(t)
	t.Chdir(repo)
	if err := os.WriteFile(filepath.Join(repo, "untracked.txt"), []byte("dirty content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "keys", "dev-signing-key")
	signer, fp, err := updater.LoadOrCreateDevSigningKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	canonical, wantDigest := testDevPushManifest(t)

	t.Run("clean HEAD uses full SHA git archive, atomic mktemp, signs locally, confirms cleanup", func(t *testing.T) {
		var applyScript string
		var uploadedSig []byte
		r := &scriptedDevPushRunner{
			onSSH: func(callIdx int, cmd runner.Command, stdin []byte) (runner.Result, error) {
				switch callIdx {
				case 1:
					if cmd.Args[len(cmd.Args)-1] != "mktemp -d /tmp/sw-dev-push.XXXXXX" {
						t.Fatalf("unexpected call 1 script: %q", cmd.Args[len(cmd.Args)-1])
					}
					return runner.Result{Stdout: []byte("/tmp/sw-dev-push.Ab12Cd\n")}, nil
				case 2:
					if !bytes.Contains(stdin, []byte("README.md")) {
						t.Fatalf("clean tar missing README.md")
					}
					if bytes.Contains(stdin, []byte("untracked.txt")) {
						t.Fatalf("clean HEAD tar must not include untracked.txt")
					}
					script := cmd.Args[len(cmd.Args)-1]
					if !strings.Contains(script, "tmp='/tmp/sw-dev-push.Ab12Cd'") {
						t.Fatalf("remote build script missing validated tmp dir:\n%s", script)
					}
					return runner.Result{Stdout: canonical}, nil
				case 3:
					applyScript = cmd.Args[len(cmd.Args)-1]
					uploadedSig = stdin
					return runner.Result{Stdout: []byte("installed\n" + devPushCleanedSentinel + "\n")}, nil
				default:
					t.Fatalf("unexpected extra ssh call %d: %v", callIdx, cmd.Args)
					return runner.Result{}, nil
				}
			},
		}
		out, _, err := runDevCLI(t, r, nil, "dev", "push", "maybe", "--key", keyPath, "--output", "json")
		if err != nil {
			t.Fatalf("push failed: %v", err)
		}
		if r.sshSeen != 3 {
			t.Fatalf("expected 3 ssh calls (mktemp, build, apply with confirmed cleanup), got %d", r.sshSeen)
		}
		parsedSig, err := updater.ParseSSHSig(uploadedSig, updater.DevReleaseNamespace)
		if err != nil {
			t.Fatalf("uploaded signature invalid: %v", err)
		}
		if err := parsedSig.Verify(canonical, signer.PublicKey()); err != nil {
			t.Fatalf("uploaded signature verification failed: %v", err)
		}
		for _, want := range []string{
			"cleanup() { rm -rf -- \"$tmp\" && printf '%s\\n' 'SW_DEV_PUSH_CLEANED=1'; }",
			"sw update --from \"$tmp/stage\" --expect-manifest-digest '" + wantDigest + "' --wait-for-drain --apply-daemon",
			`export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"`,
		} {
			if !strings.Contains(applyScript, want) {
				t.Fatalf("apply script missing %q:\n%s", want, applyScript)
			}
		}
		sawExactArchive := false
		for _, c := range r.calls {
			if c.Name == "git" && len(c.Args) >= 3 && c.Args[0] == "archive" && c.Args[2] == headSHA {
				sawExactArchive = true
			}
		}
		if !sawExactArchive {
			t.Fatalf("expected clean push to run git archive with exact commit SHA %s", headSHA)
		}
		var res devPushResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatal(err)
		}
		if res.ManifestDigest != wantDigest || res.SignerFingerprint != fp || res.Dirty {
			t.Fatalf("unexpected push result: %+v", res)
		}
	})

	t.Run("dirty mode ignores showUntrackedFiles=no and surfaces allow_dev_signers hint", func(t *testing.T) {
		if out, cfgErr := exec.Command("git", "-C", repo, "config", "status.showUntrackedFiles", "no").CombinedOutput(); cfgErr != nil {
			t.Fatalf("git config failed: %v\n%s", cfgErr, string(out))
		}
		t.Cleanup(func() {
			_ = exec.Command("git", "-C", repo, "config", "--unset", "status.showUntrackedFiles").Run()
		})
		r := &scriptedDevPushRunner{
			onSSH: func(callIdx int, _ runner.Command, stdin []byte) (runner.Result, error) {
				switch callIdx {
				case 1:
					return runner.Result{Stdout: []byte("/tmp/sw-dev-push.Xy98Zw\n")}, nil
				case 2:
					if !bytes.Contains(stdin, []byte("untracked.txt")) {
						t.Fatalf("dirty tar missing untracked.txt even with showUntrackedFiles=no")
					}
					return runner.Result{Stdout: canonical}, nil
				case 3:
					return runner.Result{
						Stdout:   []byte(devPushCleanedSentinel + "\n"),
						Stderr:   []byte("SW_UPDATE_DEV_SIGNER_NOT_ALLOWED: rejected"),
						ExitCode: 1,
					}, errors.New("exit status 1")
				default:
					t.Fatalf("unexpected extra ssh call %d", callIdx)
					return runner.Result{}, nil
				}
			},
		}
		_, _, err := runDevCLI(t, r, nil, "dev", "push", "maybe", "--dirty", "--no-wait-for-drain", "--key", keyPath)
		if err == nil {
			t.Fatal("expected rejection error")
		}
		if !strings.Contains(err.Error(), "SW_UPDATE_DEV_SIGNER_NOT_ALLOWED") {
			t.Fatalf("unexpected error: %v", err)
		}
		wantTOML := `allow_dev_signers = ["` + fp + `"]`
		if !strings.Contains(fullErrorText(err), wantTOML) {
			t.Fatalf("expected hint containing %s, got %q", wantTOML, fullErrorText(err))
		}
		sawLSFiles := false
		for _, c := range r.calls {
			if c.Name == "git" && len(c.Args) >= 1 && c.Args[0] == "ls-files" {
				sawLSFiles = true
			}
		}
		if !sawLSFiles {
			t.Fatal("expected --dirty push to run git ls-files")
		}
	})
}

func TestDevPushCleanupRunsOnBuildAndApplyFailure(t *testing.T) {
	repo, _ := initDevTestRepo(t)
	t.Chdir(repo)
	keyPath := filepath.Join(t.TempDir(), "keys", "dev-signing-key")
	if _, _, err := updater.LoadOrCreateDevSigningKey(keyPath); err != nil {
		t.Fatal(err)
	}
	canonical, _ := testDevPushManifest(t)

	t.Run("build failure triggers bounded cleanup", func(t *testing.T) {
		var cleanupHasDeadline bool
		r := &scriptedDevPushRunner{
			onSSHCtx: func(ctx context.Context, callIdx int, _ runner.Command, _ []byte) (runner.Result, error) {
				switch callIdx {
				case 1:
					return runner.Result{Stdout: []byte("/tmp/sw-dev-push.Build1\n")}, nil
				case 2:
					return runner.Result{Stderr: []byte("boom"), ExitCode: 2}, errors.New("exit status 2")
				case 3:
					_, cleanupHasDeadline = ctx.Deadline()
					return runner.Result{}, nil
				default:
					t.Fatalf("unexpected ssh call %d", callIdx)
					return runner.Result{}, nil
				}
			},
		}
		_, _, err := runDevCLI(t, r, nil, "dev", "push", "maybe", "--key", keyPath)
		if err == nil || !strings.Contains(err.Error(), "SW_DEV_PUSH_BUILD_FAILED") {
			t.Fatalf("expected build failure, got %v", err)
		}
		if r.sshSeen != 3 || r.sshScripts[2] != "rm -rf -- '/tmp/sw-dev-push.Build1'" {
			t.Fatalf("expected cleanup ssh call, got seen=%d scripts=%v", r.sshSeen, r.sshScripts)
		}
		if !cleanupHasDeadline {
			t.Fatal("expected cleanup context to have a bounded deadline")
		}
	})

	t.Run("apply failure without sentinel triggers bounded cleanup and surfaces cleanup errors", func(t *testing.T) {
		var cleanupHasDeadline bool
		r := &scriptedDevPushRunner{
			onSSHCtx: func(ctx context.Context, callIdx int, _ runner.Command, _ []byte) (runner.Result, error) {
				switch callIdx {
				case 1:
					return runner.Result{Stdout: []byte("/tmp/sw-dev-push.Apply1\n")}, nil
				case 2:
					return runner.Result{Stdout: canonical}, nil
				case 3:
					return runner.Result{Stderr: []byte("connection reset"), ExitCode: 255}, errors.New("exit status 255")
				case 4:
					_, cleanupHasDeadline = ctx.Deadline()
					return runner.Result{Stderr: []byte("permission denied"), ExitCode: 1}, errors.New("exit status 1")
				default:
					t.Fatalf("unexpected ssh call %d", callIdx)
					return runner.Result{}, nil
				}
			},
		}
		_, stderr, err := runDevCLI(t, r, nil, "dev", "push", "maybe", "--key", keyPath)
		if err == nil || !strings.Contains(err.Error(), "SW_DEV_PUSH_APPLY_FAILED") || !strings.Contains(err.Error(), "SW_DEV_PUSH_CLEANUP_FAILED") {
			t.Fatalf("expected both apply and cleanup errors, got %v", err)
		}
		if !strings.Contains(stderr, "failed to remove remote temp dir /tmp/sw-dev-push.Apply1") {
			t.Fatalf("expected cleanup warning on stderr, got %q", stderr)
		}
		if r.sshSeen != 4 || r.sshScripts[3] != "rm -rf -- '/tmp/sw-dev-push.Apply1'" {
			t.Fatalf("expected cleanup ssh call, got seen=%d scripts=%v", r.sshSeen, r.sshScripts)
		}
		if !cleanupHasDeadline {
			t.Fatal("expected cleanup context to have a bounded deadline")
		}
	})
}

func fullErrorText(err error) string {
	var b strings.Builder
	b.WriteString(err.Error())
	type hinter interface{ ErrorHint() string }
	var h hinter
	if errors.As(err, &h) {
		b.WriteString("\n")
		b.WriteString(h.ErrorHint())
	}
	return b.String()
}

func TestDevResetLocalAndRemote(t *testing.T) {
	t.Run("local reads return_channel from dev-override.json", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		overridePath := filepath.Join(updater.InstallRoot(home), updater.DevOverrideFilename)
		if err := os.MkdirAll(filepath.Dir(overridePath), 0o755); err != nil {
			t.Fatal(err)
		}
		lease, _ := json.Marshal(updater.DevOverride{
			SchemaVersion: 1,
			Active:        true,
			Version:       "dev-20261227T120000Z-abc1234",
			Commit:        "abc1234",
			InstalledAt:   "2026-12-27T12:00:00Z",
			ReturnChannel: updater.ChannelBeta,
		})
		if err := os.WriteFile(overridePath, lease, 0o644); err != nil {
			t.Fatal(err)
		}
		svc := &stagedUpdater{result: updater.Result{Version: "v1.4.0-beta.2", ClearedDevOverride: true}}
		out, _, err := runDevCLI(t, &scriptedDevPushRunner{}, svc, "dev", "reset", "--output", "json")
		if err != nil {
			t.Fatalf("local reset failed: %v", err)
		}
		if svc.opts.Channel != updater.ChannelBeta || !svc.opts.ApplyDaemon || !svc.opts.WaitForDrain {
			t.Fatalf("unexpected updater opts: %+v", svc.opts)
		}
		var res devResetResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatal(err)
		}
		if res.Scope != "local" || res.Channel != updater.ChannelBeta || !res.ClearedDev {
			t.Fatalf("unexpected reset result: %+v", res)
		}
	})

	t.Run("local handles single-quoted TOML updates.channel", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		cfgDir := filepath.Join(home, ".config", "somewhere")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "config.toml")
		if err := os.WriteFile(cfgPath, []byte("[updates]\nchannel = 'beta'\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		svc := &stagedUpdater{result: updater.Result{Version: "v1.4.0-beta.3", ClearedDevOverride: false}}
		out, _, err := runDevCLI(t, &scriptedDevPushRunner{}, svc, "--config", cfgPath, "dev", "reset", "--output", "json")
		if err != nil {
			t.Fatalf("local reset with single-quoted TOML failed: %v", err)
		}
		var res devResetResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatal(err)
		}
		if res.Channel != updater.ChannelBeta || svc.opts.Channel != updater.ChannelBeta {
			t.Fatalf("expected beta from single-quoted TOML, res=%+v opts=%+v", res, svc.opts)
		}
	})

	t.Run("remote invokes sw dev reset -o json without sed and decodes structured result", func(t *testing.T) {
		r := &scriptedDevPushRunner{}
		if _, _, err := runDevCLI(t, r, nil, "dev", "reset", "--", "-oProxyCommand=id"); err == nil {
			t.Fatal("expected leading-dash peer rejection")
		}
		if r.sshSeen != 0 {
			t.Fatal("must not call ssh on invalid peer")
		}

		// Dry run without explicit channel must NOT leak caller's local channel.
		home := t.TempDir()
		t.Setenv("HOME", home)
		cfgDir := filepath.Join(home, ".config", "somewhere")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "config.toml")
		if err := os.WriteFile(cfgPath, []byte("[updates]\nchannel = 'beta'\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		dryOut, _, err := runDevCLI(t, r, nil, "--config", cfgPath, "dev", "reset", "maybe", "--dry-run", "--output", "json")
		if err != nil {
			t.Fatalf("remote dry-run failed: %v", err)
		}
		var dryRes devResetResult
		if err := json.Unmarshal([]byte(dryOut), &dryRes); err != nil {
			t.Fatal(err)
		}
		if dryRes.Channel != remoteAutoChannelLabel {
			t.Fatalf("remote dry-run leaked local channel: got %q, want %q", dryRes.Channel, remoteAutoChannelLabel)
		}

		var gotScript string
		r.onSSH = func(_ int, cmd runner.Command, _ []byte) (runner.Result, error) {
			gotScript = cmd.Args[len(cmd.Args)-1]
			payload, _ := json.Marshal(devResetResult{
				Scope:      "local",
				Channel:    "canary",
				Version:    "v1.5.0-canary.1",
				ClearedDev: true,
			})
			return runner.Result{Stdout: append(payload, '\n')}, nil
		}
		out, _, err := runDevCLI(t, r, nil, "dev", "reset", "maybe", "--channel", "canary", "--no-wait-for-drain", "--output", "json")
		if err != nil {
			t.Fatalf("remote reset failed: %v", err)
		}
		if strings.Contains(gotScript, "sed") {
			t.Fatalf("remote reset script must not use sed:\n%s", gotScript)
		}
		if !strings.Contains(gotScript, "sw dev reset -o json --channel 'canary' --no-wait-for-drain") {
			t.Fatalf("unexpected remote reset script:\n%s", gotScript)
		}
		var res devResetResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatal(err)
		}
		if res.Scope != "remote" || res.Channel != "canary" || res.Version != "v1.5.0-canary.1" || !res.ClearedDev || res.Peer != "maybe" || res.SSHTarget != "maybe" {
			t.Fatalf("unexpected remote reset result: %+v", res)
		}
	})
}
