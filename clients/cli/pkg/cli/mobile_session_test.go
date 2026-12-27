package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func init() {
	commandClasses["mobile session open"] = classDaemon
	commandClasses["mobile session list"] = classDaemon
	commandClasses["mobile session revoke"] = classDaemon
}

func TestMobileSessionCommands(t *testing.T) {
	f, st := boundAndroid(t)
	target := st.Sessions[1].Target
	f.ready = `{"serial":"emulator-5554","boot_id":"boot-99","state":"ready","controller":"agent","checked_at":"2026-12-27T14:00:00Z","transport_ok":true,"boot_ok":true,"input_probe_ok":true,"foreground_activity":"com.demo/.Main","screen_sha256":"","bridge_running":true,"routes":[]}`

	var openReq map[string]any
	var revokeReq map[string]any
	var revokePath string
	revokeCleanupOK := true

	prevExtra := f.extraHandler
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == mobileSessionsPath && r.Method == http.MethodPost {
			if err := json.NewDecoder(r.Body).Decode(&openReq); err != nil {
				t.Fatalf("decode open request: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id":  "mob-sess-1",
				"socket_path": "/tmp/sw-mob-1000/m-1-1.sock",
				"lease_id":    "lease-1",
				"fence":       1,
				"boot_id":     "boot-99",
				"expires_at":  "2026-12-27T14:15:00Z",
			})
			return true
		}
		if r.URL.Path == mobileSessionsPath && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sessions": []map[string]any{{
					"session_id":  "mob-sess-1",
					"device_id":   "emu-test",
					"serial":      "emulator-5554",
					"boot_id":     "boot-99",
					"lease_id":    "lease-1",
					"fence":       1,
					"phase":       "active",
					"socket_path": "/tmp/sw-mob-1000/m-1-1.sock",
					"expires_at":  "2026-12-27T14:15:00Z",
					"in_flight":   0,
				}},
				"pending_cleanups": map[string]string{},
				"fence_counts":     map[string]int{"device": 1},
				"total_fences":     1,
			})
			return true
		}
		if strings.HasPrefix(r.URL.Path, mobileSessionsPath+"/") && strings.HasSuffix(r.URL.Path, "/revoke") && r.Method == http.MethodPost {
			revokePath = r.URL.Path
			if err := json.NewDecoder(r.Body).Decode(&revokeReq); err != nil {
				t.Fatalf("decode revoke request: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			resp := map[string]any{
				"session_id":        "mob-sess-1",
				"revoked":           true,
				"cleanup_ok":        revokeCleanupOK,
				"lease_released":    revokeCleanupOK,
				"aborted_in_flight": 1,
			}
			if !revokeCleanupOK {
				resp["error"] = "guest revoke timed out"
			}
			_ = json.NewEncoder(w).Encode(resp)
			return true
		}
		if prevExtra != nil {
			return prevExtra(w, r)
		}
		return false
	}

	// Open requires --target when multiple Android sandboxes are bound.
	f.rejected(t, "select a single bound Android sandbox", "session", "open")
	// Reject invalid capability and invalid TTL before contacting swd.
	f.rejected(t, "unknown capability", "session", "open", "--target", target, "--caps", "observe,bogus")
	f.rejected(t, "--ttl must be between 1s and 24h", "session", "open", "--target", target, "--ttl", "0s")

	// Open with explicit target, capabilities, and allowlists.
	out := f.run(
		t, "session", "open",
		"--target", target,
		"--device-id", "emu-test",
		"--caps", "observe,control,app_lifecycle",
		"--allow-package", "com.example.app",
		"--allow-open-prefix", "https://staging.example.test/",
		"--ttl", "10m",
	)
	var opened mobileManagedOpenResult
	if err := json.Unmarshal([]byte(out), &opened); err != nil {
		t.Fatalf("unmarshal open output: %v (%s)", err, out)
	}
	if opened.SessionID != "mob-sess-1" || opened.Fence != 1 || opened.BootID != "boot-99" {
		t.Fatalf("unexpected open result: %+v", opened)
	}
	if !strings.Contains(opened.CradleCommand, "--allow-control --sw-session-socket") {
		t.Fatalf("expected --allow-control in cradle command, got %q", opened.CradleCommand)
	}
	if openReq["guest"] != target || openReq["serial"] != "emulator-5554" || openReq["boot_id"] != "boot-99" || openReq["ttl_seconds"] != float64(600) {
		t.Fatalf("unexpected POST /v1/mobile/sessions payload: %+v", openReq)
	}

	// List sessions.
	listOut := f.run(t, "session", "list")
	var snap mobileManagedSessionsSnapshot
	if err := json.Unmarshal([]byte(listOut), &snap); err != nil {
		t.Fatalf("unmarshal list output: %v (%s)", err, listOut)
	}
	if len(snap.Sessions) != 1 || snap.Sessions[0].SessionID != "mob-sess-1" {
		t.Fatalf("unexpected sessions snapshot: %+v", snap)
	}

	// Revoke session succeeds.
	revOut := f.run(t, "session", "revoke", "mob-sess-1", "--reason", "operator done")
	if revokePath != "/v1/mobile/sessions/mob-sess-1/revoke" || revokeReq["reason"] != "operator done" {
		t.Fatalf("unexpected revoke request: path=%q body=%+v", revokePath, revokeReq)
	}
	var outcome mobileManagedRevokeOutcome
	if err := json.Unmarshal([]byte(revOut), &outcome); err != nil {
		t.Fatalf("unmarshal revoke output: %v (%s)", err, revOut)
	}
	if !outcome.CleanupOK || !outcome.LeaseReleased {
		t.Fatalf("expected clean revoke outcome: %+v", outcome)
	}

	// Incomplete cleanup returns non-zero error.
	revokeCleanupOK = false
	f.rejected(t, "guest revoke timed out", "session", "revoke", "mob-sess-1")
	f.rejected(t, "invalid session ID", "session", "revoke", "../bad")
}

type localADBFakeRunner struct {
	state       string
	stateExit   int
	stateStderr string
	stateErr    error
	bootID      string
	bootExit    int
	procBootID  string
	procExit    int
	calls       []runner.Command
}

func (l *localADBFakeRunner) Run(_ context.Context, cmd runner.Command) (runner.Result, error) {
	l.calls = append(l.calls, cmd)
	if len(cmd.Args) >= 3 && cmd.Args[2] == "get-state" {
		return runner.Result{
			Stdout:   []byte(l.state + "\n"),
			Stderr:   []byte(l.stateStderr),
			ExitCode: l.stateExit,
		}, l.stateErr
	}
	if len(cmd.Args) >= 5 && cmd.Args[4] == "sys.boot_id" {
		return runner.Result{
			Stdout:   []byte(l.bootID + "\n"),
			ExitCode: l.bootExit,
		}, nil
	}
	if len(cmd.Args) >= 5 && cmd.Args[4] == "/proc/sys/kernel/random/boot_id" {
		return runner.Result{
			Stdout:   []byte(l.procBootID + "\n"),
			ExitCode: l.procExit,
		}, nil
	}
	return runner.Result{ExitCode: 1, Stderr: []byte("unexpected command")}, nil
}

func (l *localADBFakeRunner) Replace(runner.Command) error { return nil }

func TestMobileSessionOpenLocal(t *testing.T) {
	// Run completely outside a Git repo to prove --local needs no repo or Boat binding.
	t.Chdir(t.TempDir())
	f := setupDevExecFakeForged(t)

	var openReq map[string]any
	denyIsolation := false
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == mobileSessionsPath && r.Method == http.MethodPost {
			if err := json.NewDecoder(r.Body).Decode(&openReq); err != nil {
				t.Fatalf("decode open request: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			if denyIsolation {
				msg := "local physical device 'ZY22GN7GPB' denies mutating capabilities without allow_physical=true"
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":      false,
					"reason":  "SW_MOBILE_ISOLATION_DENIED",
					"message": msg,
					"error": map[string]any{
						"code":    "decision-denied",
						"reason":  "SW_MOBILE_ISOLATION_DENIED",
						"message": msg,
						"hint":    "Keep observe-only (--caps observe) on personal phones, or pass --allow-physical for a dedicated managed test handset.",
					},
				})
				return true
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id":  "mob-local-1",
				"socket_path": "/tmp/sw-mob-1000/m-local-1.sock",
				"lease_id":    "lease-local-1",
				"fence":       1,
				"boot_id":     openReq["boot_id"],
				"expires_at":  "2026-12-27T14:15:00Z",
			})
			return true
		}
		return false
	}

	adb := &localADBFakeRunner{state: "device", bootID: "boot-local-42"}
	run := func(args ...string) (string, string, error) {
		return runCLIWithFake(t, f, adb, append([]string{"mobile", "--non-interactive", "-o", "json", "session", "open"}, args...)...)
	}

	// Conflicting and empty --local flags rejected with SW_USAGE before guest selection or probing adb/daemon.
	if _, _, err := run("--local="); err == nil || cliErrorCode(err) != "SW_USAGE" {
		t.Fatalf("expected SW_USAGE for empty --local, got %v", err)
	}
	if _, _, err := run("--local=", "--target", "boat/emu-1"); err == nil || cliErrorCode(err) != "SW_USAGE" || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected SW_USAGE --local/--target conflict for empty --local, got %v", err)
	}
	if _, _, err := run("--local", "emulator-5554", "--target", "boat/emu-1"); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected --local/--target conflict, got %v", err)
	}
	if _, _, err := run("--allow-physical"); err == nil || !strings.Contains(err.Error(), "--allow-physical requires --local") {
		t.Fatalf("expected --allow-physical without --local error, got %v", err)
	}
	if _, _, err := run("--local", "emulator-5554", "--device-id", "custom-alias"); err == nil || !strings.Contains(err.Error(), "local:emulator-5554") {
		t.Fatalf("expected non-canonical --device-id error, got %v", err)
	}

	// Local emulator open works outside a Git repo with default device_id/target/name and omits "guest".
	out, stderr, err := run("--local", "emulator-5554")
	if err != nil {
		t.Fatalf("local emulator open failed: %v out=%s stderr=%s", err, out, stderr)
	}
	var opened mobileManagedOpenResult
	if err := json.Unmarshal([]byte(out), &opened); err != nil {
		t.Fatalf("unmarshal local open output: %v (%s)", err, out)
	}
	if opened.DeviceID != "local:emulator-5554" || opened.Target != "local/emulator-5554" || opened.TargetKind != "local" || opened.BootID != "boot-local-42" {
		t.Fatalf("unexpected local open result: %+v", opened)
	}
	if _, hasGuest := openReq["guest"]; hasGuest {
		t.Fatalf("expected local open request to omit guest, got %+v", openReq)
	}
	if openReq["target_kind"] != "local" || openReq["allow_physical"] != false || openReq["serial"] != "emulator-5554" {
		t.Fatalf("unexpected local open request body: %+v", openReq)
	}
	if !strings.Contains(opened.CradleCommand, "cradle mcp --sw-session-socket") || strings.Contains(opened.CradleCommand, "--allow-control") {
		t.Fatalf("expected observe-only cradle command, got %q", opened.CradleCommand)
	}

	// Physical device denial surfaces typed SW_MOBILE_ISOLATION_DENIED and actionable hint via ErrorResponse.
	denyIsolation = true
	if _, _, err := run("--local", "ZY22GN7GPB", "--caps", "observe,control"); err == nil || cliErrorCode(err) != "SW_MOBILE_ISOLATION_DENIED" {
		t.Fatalf("expected typed SW_MOBILE_ISOLATION_DENIED error, got code=%q err=%v", cliErrorCode(err), err)
	} else {
		var typed *clierror.Error
		if !errors.As(err, &typed) || !strings.Contains(typed.Hint, "--allow-physical") {
			t.Fatalf("expected actionable --allow-physical hint on SW_MOBILE_ISOLATION_DENIED, got %+v", err)
		}
	}
	if openReq["allow_physical"] != false {
		t.Fatalf("expected allow_physical=false, got %+v", openReq)
	}

	// Passing --allow-physical forwards allow_physical=true.
	denyIsolation = false
	out, stderr, err = run("--local", "ZY22GN7GPB", "--caps", "observe,control", "--allow-physical")
	if err != nil {
		t.Fatalf("physical open with --allow-physical failed: %v out=%s stderr=%s", err, out, stderr)
	}
	if openReq["allow_physical"] != true || openReq["device_id"] != "local:ZY22GN7GPB" {
		t.Fatalf("unexpected physical open request body: %+v", openReq)
	}

	// Fallback to /proc/sys/kernel/random/boot_id when sys.boot_id is empty.
	adb.bootID = ""
	adb.procBootID = "proc-boot-77"
	out, stderr, err = run("--local", "emulator-5554")
	if err != nil {
		t.Fatalf("local open with proc boot_id fallback failed: %v out=%s stderr=%s", err, out, stderr)
	}
	if openReq["boot_id"] != "proc-boot-77" {
		t.Fatalf("expected fallback boot_id=proc-boot-77, got %+v", openReq)
	}

	// Offline/invalid/stderr adb probe failures fail closed with typed SW_MOBILE_NOT_READY and adb devices hint.
	adb.state = "offline"
	if _, _, err := run("--local", "emulator-5554"); err == nil || cliErrorCode(err) != "SW_MOBILE_NOT_READY" {
		t.Fatalf("expected SW_MOBILE_NOT_READY for offline device, got %v", err)
	} else {
		var typed *clierror.Error
		if !errors.As(err, &typed) || !strings.Contains(typed.Hint, "adb devices") {
			t.Fatalf("expected 'adb devices' hint on SW_MOBILE_NOT_READY, got %+v", err)
		}
	}
	adb.state = "device"
	adb.procBootID = "bad boot!"
	if _, _, err := run("--local", "emulator-5554"); err == nil || cliErrorCode(err) != "SW_MOBILE_NOT_READY" {
		t.Fatalf("expected SW_MOBILE_NOT_READY for invalid boot_id, got %v", err)
	}
	adb.stateExit = 1
	adb.stateStderr = "error: device unauthorized"
	adb.stateErr = errors.New("exit status 1")
	if _, _, err := run("--local", "emulator-5554"); err == nil || cliErrorCode(err) != "SW_MOBILE_NOT_READY" || !strings.Contains(err.Error(), "device unauthorized") {
		t.Fatalf("expected SW_MOBILE_NOT_READY preserving stderr, got code=%q err=%v", cliErrorCode(err), err)
	}
}

func TestMobileSessionQuietOutputReturnsBareIdentifiers(t *testing.T) {
	t.Chdir(t.TempDir())
	f := setupDevExecFakeForged(t)
	const wantSocket = "/tmp/sw-mob-1000/m-quiet-1.sock"
	const wantSession = "mob-quiet-1"
	const wantSession2 = "mob-quiet-2"
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == mobileSessionsPath && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id":  wantSession,
				"socket_path": wantSocket,
				"lease_id":    "lease-q1",
				"fence":       1,
				"boot_id":     "boot-q1",
				"expires_at":  "2026-12-27T14:15:00Z",
			})
			return true
		case r.URL.Path == mobileSessionsPath && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sessions": []map[string]any{
					{"session_id": wantSession, "device_id": "local:emulator-5554", "serial": "emulator-5554", "boot_id": "boot-q1", "lease_id": "lease-q1", "fence": 1, "phase": "active", "socket_path": wantSocket, "expires_at": "2026-12-27T14:15:00Z"},
					{"session_id": wantSession2, "device_id": "local:emulator-5556", "serial": "emulator-5556", "boot_id": "boot-q2", "lease_id": "lease-q2", "fence": 2, "phase": "active", "socket_path": "/tmp/sw-mob-1000/m-quiet-2.sock", "expires_at": "2026-12-27T14:15:00Z"},
				},
				"pending_cleanups": map[string]string{},
				"fence_counts":     map[string]int{"device": 2},
				"total_fences":     2,
			})
			return true
		case strings.HasPrefix(r.URL.Path, mobileSessionsPath+"/") && strings.HasSuffix(r.URL.Path, "/revoke") && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id":        wantSession,
				"revoked":           true,
				"cleanup_ok":        true,
				"lease_released":    true,
				"aborted_in_flight": 0,
			})
			return true
		default:
			return false
		}
	}

	adb := &localADBFakeRunner{state: "device", bootID: "boot-q1"}
	openOut, stderr, err := runCLIWithFake(t, f, adb, "mobile", "--non-interactive", "-o", "quiet", "session", "open", "--local", "emulator-5554")
	if err != nil {
		t.Fatalf("open -o quiet failed: %v stderr=%s", err, stderr)
	}
	if openOut != wantSocket+"\n" {
		t.Fatalf("open -o quiet = %q, want %q", openOut, wantSocket+"\n")
	}

	listOut, stderr, err := runCLIWithFake(t, f, adb, "mobile", "--non-interactive", "-o", "quiet", "session", "list")
	if err != nil {
		t.Fatalf("list -o quiet failed: %v stderr=%s", err, stderr)
	}
	wantList := wantSession + "\n" + wantSession2 + "\n"
	if listOut != wantList {
		t.Fatalf("list -o quiet = %q, want %q", listOut, wantList)
	}

	revokeOut, stderr, err := runCLIWithFake(t, f, adb, "mobile", "--non-interactive", "-o", "quiet", "session", "revoke", wantSession)
	if err != nil {
		t.Fatalf("revoke -o quiet failed: %v stderr=%s", err, stderr)
	}
	if revokeOut != "" {
		t.Fatalf("revoke -o quiet = %q, want empty output", revokeOut)
	}
}
