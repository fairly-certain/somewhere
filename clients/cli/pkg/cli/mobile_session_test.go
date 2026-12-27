package cli

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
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
