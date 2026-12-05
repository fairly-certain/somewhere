package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

func TestInitOnboardingGuidanceWhenDaemonOrProviderMissing(t *testing.T) {
	t.Run("missing daemon guides sw daemon install instead of dead-end sw up", func(t *testing.T) {
		var out bytes.Buffer
		renderInitResult(&out, "sw", initResult{
			ManifestPath:    "/tmp/repo/somewhere.toml",
			LineCount:       4,
			Runtime:         detectedRuntime{Kind: "docker", Available: true, Detail: "Docker socket /var/run/docker.sock"},
			DaemonInstalled: false,
		})
		text := out.String()
		if !strings.Contains(text, "sw daemon install") {
			t.Fatalf("expected sw daemon install guidance when swd missing:\n%s", text)
		}
		if strings.Contains(text, "Next: sw up --plan | sw up") {
			t.Fatalf("must not print dead-end 'Next: sw up' when swd is missing:\n%s", text)
		}
	})

	t.Run("running daemon with no configured provider guides provider setup", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		f.views["providers"] = []map[string]any{}

		projDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(projDir, "go.mod"), []byte("module example.com/init-test\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		hooks := initPlatformHooks{
			goos:      func() string { return "linux" },
			homeDir:   func() (string, error) { return t.TempDir(), nil },
			lookupEnv: func(string) (string, bool) { return "", false },
			statPath:  os.Stat,
			lstatPath: os.Lstat,
			dialUnix:  func(string) error { return nil },
			lookPath:  func(string) (string, error) { return "", os.ErrNotExist },
			selfExe:   func() (string, error) { return "/usr/local/bin/somewhere", nil },
		}
		res, err := executeInit(hooks, initRequest{
			Dir:          projDir,
			MCP:          false,
			DaemonSocket: f.socket,
		})
		if err != nil {
			t.Fatalf("executeInit failed: %v", err)
		}
		if !res.DaemonInstalled || !res.DaemonRunning || res.ProviderConfigured {
			t.Fatalf("expected installed=true running=true providerConfigured=false, got %+v", res)
		}
		res.Runtime = detectedRuntime{Kind: "docker", Available: true, Detail: "Docker socket"}
		var out bytes.Buffer
		renderInitResult(&out, "sw", res)
		if !strings.Contains(out.String(), "sw provider add docker") || !strings.Contains(out.String(), "sw daemon install") {
			t.Fatalf("expected provider/daemon setup guidance when provider unconfigured:\n%s", out.String())
		}
	})

	t.Run("running daemon with healthy local provider prints sw up next steps", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok"}},
		}
		projDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(projDir, "go.mod"), []byte("module example.com/init-ready\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		hooks := initPlatformHooks{
			goos:      func() string { return "linux" },
			homeDir:   func() (string, error) { return t.TempDir(), nil },
			lookupEnv: func(string) (string, bool) { return "", false },
			statPath:  os.Stat,
			lstatPath: os.Lstat,
			dialUnix:  func(string) error { return nil },
			lookPath:  func(string) (string, error) { return "", os.ErrNotExist },
			selfExe:   func() (string, error) { return "/usr/local/bin/somewhere", nil },
		}
		res, err := executeInit(hooks, initRequest{
			Dir:          projDir,
			MCP:          false,
			DaemonSocket: f.socket,
		})
		if err != nil {
			t.Fatalf("executeInit failed: %v", err)
		}
		if !res.DaemonInstalled || !res.DaemonRunning || !res.ProviderConfigured {
			t.Fatalf("expected daemon+provider ready, got %+v", res)
		}
		res.Runtime = detectedRuntime{Kind: "docker", Available: true, Detail: "Docker socket"}
		var out bytes.Buffer
		renderInitResult(&out, "sw", res)
		if !strings.Contains(out.String(), "Next: sw up --plan | sw up | sw doctor") {
			t.Fatalf("expected direct sw up guidance when ready:\n%s", out.String())
		}
	})
}

func TestDaemonInstallHeadlessFallbackWhenNoSystemdUserBus(t *testing.T) {
	h := newDaemonHome(t, "v0.40.0")
	h.runner.Replies["systemctl --user daemon-reload"] = runner.KeyedReply{
		Result: runner.Result{
			Stderr:   []byte("Failed to connect to bus: No medium found\n"),
			ExitCode: 1,
		},
		Err: errors.New("exit status 1"),
	}

	_, err := h.setup.install(t.Context(), "")
	if err == nil {
		t.Fatal("expected error when systemd user bus is unavailable")
	}
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != "SW_DAEMON_NO_SYSTEMD_BUS" {
		t.Fatalf("expected SW_DAEMON_NO_SYSTEMD_BUS, got %v", err)
	}
	if !strings.Contains(typed.Hint, "--foreground") {
		t.Fatalf("headless fallback hint must name --foreground command, got: %q", typed.Hint)
	}
	if !strings.Contains(typed.Hint, "loginctl enable-linger") {
		t.Fatalf("headless fallback hint should mention loginctl enable-linger, got: %q", typed.Hint)
	}
	// Binary symlink and approvals should already be in place so running swd --foreground works immediately.
	if _, statErr := os.Lstat(h.setup.link()); statErr != nil {
		t.Fatalf("expected swd symlink installed before systemd fallback: %v", statErr)
	}
	if _, statErr := os.Stat(h.setup.approvalsPath()); statErr != nil {
		t.Fatalf("expected saved approvals written before systemd fallback: %v", statErr)
	}
}

func TestCompositeOperationSurfacesActualChildApprovalID(t *testing.T) {
	shortenAskPendingGraceForTest(t)
	t.Run("parent wait entry resolves actual asking child Operation from decisions View", func(t *testing.T) {
		f := newFakeForged(t)
		const childID = "op_01JBQ8M7A4C6E8G0J274N6Q8C1"
		const childAttempt = "attempt-child-1"
		var parentID string
		f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
			switch {
			case r.URL.Path == "/v1/views/decisions":
				f.mu.Lock()
				for id := range f.ops {
					parentID = id
				}
				// Read parentID under the lock: the events handler writes it concurrently.
				parent := parentID
				f.mu.Unlock()
				f.write(w, http.StatusOK, map[string]any{
					"view": "decisions",
					"rows": []decisionRow{
						{
							Operation: childID,
							TreeRoot:  parent,
							Action:    capability.MachineProvisionV1,
							AnswerKey: childAttempt,
						},
					},
				})
			case r.URL.Path == "/v1/operations/"+childID:
				f.write(w, http.StatusOK, contract.Operation{
					ID:         childID,
					Capability: capability.MachineProvisionV1,
					State:      contract.OperationStateWaiting,
				})
			case strings.HasSuffix(r.URL.Path, "/events"):
				// Simulate composite parent emitting its own wait entry BEFORE the 250ms decisions poll.
				f.mu.Lock()
				for id := range f.ops {
					parentID = id
				}
				// Read parentID under the lock: the decisions handler writes it concurrently.
				parent := parentID
				f.mu.Unlock()
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = fmt.Fprintf(w, "id: 1\nevent: admitted\ndata: {\"kind\":\"admitted\",\"intent\":\"wait\",\"subjects\":[{\"subject\":\"attempt:%s/parent-wait\"}]}\n\n", parent)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			default:
				return false
			}
			return true
		}

		t.Setenv("SOMEWHERE_NON_INTERACTIVE", "1")
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		cmd := &cobra.Command{}
		cmd.SetContext(ctx)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		access := newDaemonAccess(f.socket, f.intents, io.Discard)
		_, err := submitAndFollowUp(cmd, &globalOptions{}, access, capability.MachineCreateV1, "", false, map[string]any{"machine": "docker/workspace"})
		f.mu.Lock()
		parent := parentID
		f.mu.Unlock()
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_APPROVAL_REQUIRED" {
			t.Fatalf("expected SW_APPROVAL_REQUIRED, got %v", err)
		}
		if typed.Operation != childID {
			t.Fatalf("SW_APPROVAL_REQUIRED Operation = %q, want child %q (not parent %q)", typed.Operation, childID, parent)
		}
		wantCmd := fmt.Sprintf("sw operation answer %s --attempt %s --once", childID, childAttempt)
		if !strings.Contains(typed.Hint, wantCmd) {
			t.Fatalf("hint must name child operation answer command %q, got: %q", wantCmd, typed.Hint)
		}
		if parent != "" && strings.Contains(typed.Hint, parent) {
			t.Fatalf("hint must NOT name parent operation ID %q, got: %q", parent, typed.Hint)
		}
	})

	t.Run("wait entry naming child in attempt:<childID>/<attempt> surfaces child inline", func(t *testing.T) {
		var w waitEntry
		raw := json.RawMessage(`{"kind":"admitted","intent":"wait","subjects":[{"subject":"attempt:op_01CHILD/attempt-7"}]}`)
		targetOp, attempt, ok := w.readTarget(raw, "op_01PARENT")
		if !ok || targetOp != "op_01CHILD" || attempt != "attempt-7" {
			t.Fatalf("readTarget = (%q, %q, %v), want (op_01CHILD, attempt-7, true)", targetOp, attempt, ok)
		}
	})
}

func TestDownDestroyStoppedWorkspaceNotMislabeledDirty(t *testing.T) {
	t.Run("observed stopped machine returns SW_DOWN_WORKSPACE_STOPPED", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		f.enableCapability(capability.WorkspaceGitObserveV1)
		f.views["machines"] = []map[string]any{
			{"source": "boat", "current": map[string]any{
				"host": "local", "machine": "boat/stopped-app", "provider_instance": "boat", "observed": "stopped",
				"fleet": map[string]any{"name": "stopped-app", "provider": "boat", "state": "stopped"},
			}},
		}
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{"instance": "boat", "kind": "boat", "health": "ok"}},
		}
		_, _, err := f.run(nil, "down", "stopped-app", "--destroy", "--yes")
		if errorCode(err) != "SW_DOWN_WORKSPACE_STOPPED" {
			t.Fatalf("got %v (code=%q), want SW_DOWN_WORKSPACE_STOPPED", err, errorCode(err))
		}
		if strings.Contains(err.Error(), "SW_DOWN_DIRTY_WORKSPACE") {
			t.Fatalf("stopped workspace must not be mislabeled dirty: %v", err)
		}
	})

	t.Run("workspace.git.observe.v1 failing with SW_MACHINE_NOT_RUNNING returns SW_DOWN_WORKSPACE_STOPPED", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		f.enableCapability(capability.WorkspaceGitObserveV1)
		f.views["machines"] = []map[string]any{
			{"source": "boat", "current": map[string]any{
				"host": "local", "machine": "boat/stale-running", "provider_instance": "boat", "observed": "running",
				"fleet": map[string]any{"name": "stale-running", "provider": "boat", "state": "running"},
			}},
		}
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{"instance": "boat", "kind": "boat", "health": "ok"}},
		}
		f.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
			if in.Capability == capability.WorkspaceGitObserveV1 {
				return contract.OperationStateFailed, map[string]any{
					"error": map[string]any{
						"code":    "failed",
						"reason":  "SW_MACHINE_NOT_RUNNING",
						"message": "boat/stale-running is stopped",
					},
				}
			}
			return contract.OperationStateSucceeded, map[string]any{}
		}
		_, _, err := f.run(nil, "down", "stale-running", "--destroy", "--yes")
		if errorCode(err) != "SW_DOWN_WORKSPACE_STOPPED" {
			t.Fatalf("got %v (code=%q), want SW_DOWN_WORKSPACE_STOPPED", err, errorCode(err))
		}
	})
}
