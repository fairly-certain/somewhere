package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// Register the mobile commands in the host CLI classification test.
func init() {
	commandClasses["mobile liveness"] = classDaemon
	commandClasses["mobile recover"] = classDaemon
	commandClasses["mobile revoke"] = classDaemon
	commandClasses["mobile route add"] = classDaemon
	commandClasses["mobile route remove"] = classDaemon
}

func boundAndroid(t *testing.T) (*mobileFake, mobileResult) {
	t.Helper()
	root, _ := initDevTestRepo(t)
	t.Chdir(root)
	f := mobileDaemon(t)
	var result mobileResult
	if err := json.Unmarshal([]byte(f.run(t, "up", "--provider", "boat", "--count", "2")), &result); err != nil {
		t.Fatal(err)
	}
	return f, result
}

func (f *mobileFake) rejected(t *testing.T, want string, args ...string) {
	t.Helper()
	out, _, err := runCLIWithFake(t, f.fakeForged, &devHybridRunner{}, append([]string{"mobile", "--non-interactive"}, args...)...)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("%v: want %q, got %v (%s)", args, want, err, out)
	}
}

func TestMobileResilienceCommands(t *testing.T) {
	f, st := boundAndroid(t)
	target := st.Sessions[1].Target
	checkArgs := func(args ...any) {
		t.Helper()
		sent := f.sent[len(f.sent)-1].Arguments
		if sent["machine"] != target || !slices.Equal(sent["argv"].([]any), append([]any{mobileHelper}, args...)) {
			t.Fatalf("bad helper arguments: %+v", sent)
		}
	}
	f.ready = `{"serial":"emulator-5554","boot_id":"boot-1","state":"ready","controller":"human","checked_at":"2026-12-13T04:05:06Z","transport_ok":true,"boot_ok":true,"input_probe_ok":false,"foreground_activity":"com.demo/.Main","screen_sha256":"","bridge_running":true,"routes":[]}`
	out := f.run(t, "liveness")
	var res mobileAndroidResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || len(res.Sessions) != 2 || res.Sessions[1].Target != target || *res.Sessions[1].InputProbeOK || !*res.Sessions[1].BridgeRunning {
		t.Fatalf("liveness: %s %v", out, err)
	}
	checkArgs("liveness")
	if out = f.run(t, "liveness", "--target", target, "-o", "yaml"); !strings.Contains(out, "input_probe_ok: false") || strings.Contains(out, st.Sessions[0].Target) {
		t.Fatalf("yaml: %s", out)
	}
	if out = f.run(t, "liveness", "--target", target, "-o", "table"); !strings.Contains(out, "com.demo/.Main") || !strings.Contains(out, "INPUT PROBE OK") {
		t.Fatalf("table: %s", out)
	}
	f.ready = `{"serial":"emulator-5554","boot_id":"boot-1","bridge_running":true,"bridge_restarted":true,"routes":[{"remote_port":8081,"local_port":8888,"owner":"demo","boot_id":"boot-1","updated_at":"2026-12-13T02:00:00Z","active":true,"status":"restored"}]}`
	if out = f.run(t, "recover", "--target", target); !strings.Contains(out, "restored") {
		t.Fatalf("recover: %s", out)
	}
	checkArgs("recover", "boot-1")
	f.ready = strings.Replace(f.ready, "restored", "ok", 1)
	f.ready = strings.Replace(f.ready, `"local_port":8888`, `"local_port":8888,"relay_port":31000`, 1)
	out = f.run(t, "route", "add", "8081", "8888", "--target", target, "-o", "table")
	if !strings.Contains(out, "relay tcp:31000") {
		t.Fatalf("route add table missing relay_port: %s", out)
	}
	checkArgs("route-add", "8081", "8888", "boot-1", target)
	f.ready = strings.NewReplacer(`"active":true`, `"active":false`, `"status":"ok"`, `"status":"removed"`, `"relay_port":31000`, `"relay_port":31000,"aborted_streams":2`).Replace(f.ready)
	out = f.run(t, "route", "remove", "8081", "--target", target, "-o", "table")
	if !strings.Contains(out, "aborted_streams=2") {
		t.Fatalf("route remove table missing aborted_streams: %s", out)
	}
	checkArgs("route-remove", "8081", "boot-1")
	f.ready = `{"serial":"emulator-5554","boot_id":"boot-1","routes":[],"aborted_viewers":2,"aborted_streams":3,"controller":"agent"}`
	out = f.run(t, "revoke", "--target", target)
	var revokeRes mobileAndroidResult
	if err := json.Unmarshal([]byte(out), &revokeRes); err != nil || revokeRes.Action != "revoke" || len(revokeRes.Sessions) != 1 || revokeRes.Sessions[0].AbortedViewers == nil || *revokeRes.Sessions[0].AbortedViewers != 2 || revokeRes.Sessions[0].AbortedStreams == nil || *revokeRes.Sessions[0].AbortedStreams != 3 || revokeRes.Sessions[0].Controller != "agent" {
		t.Fatalf("revoke json: %s %v", out, err)
	}
	checkArgs("revoke", "boot-1")
	out = f.run(t, "revoke", "--target", target, "-o", "table")
	if !strings.Contains(out, "ABORTED VIEWERS") || !strings.Contains(out, "ABORTED STREAMS") || !strings.Contains(out, "CONTROLLER") || !strings.Contains(out, "agent") {
		t.Fatalf("revoke table: %s", out)
	}
	f.ready = `{"serial":"emulator-5554","boot_id":"boot-2","bridge_running":true,"bridge_restarted":true,"routes":[{"remote_port":8081,"local_port":8888,"owner":"demo","boot_id":"boot-2","updated_at":"2026-12-13T02:00:00Z","active":true,"status":"restored"}]}`
	f.rejected(t, "boot changed", "recover", "--target", target)
	checkArgs("recover", "boot-1")
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		return map[string]any{"machine": opArgsMap(op)["machine"], "status": 1, "stderr": "route conflict: tcp:8081 already maps to tcp:9999"}, true
	}
	f.rejected(t, "route conflict", "route", "add", "8081", "8888", "--target", target)
	if got, err := loadMobileManifest(st.StateFile, st.Worktree); err != nil || got.Sessions[1].Emulators[0].BootID != "boot-1" {
		t.Fatalf("unexpected rebind %+v: %v", got, err)
	}
}

func TestMobileResilienceFences(t *testing.T) {
	f, st := boundAndroid(t)
	target := st.Sessions[1].Target
	before := len(f.sent)
	f.rejected(t, "--target", "route", "add", "1", "2")
	f.rejected(t, "--target", "route", "remove", "1")
	f.rejected(t, "--target", "liveness", "--target", "boat/other")
	for _, bad := range []string{"0", "65536", "1.5", "tcp:12"} {
		f.rejected(t, "TCP port", "route", "add", "42", bad, "--target", target)
		f.rejected(t, "TCP port", "route", "remove", bad, "--target", target)
	}
	f.generation++
	for _, args := range [][]string{{"liveness"}, {"recover"}, {"route", "add", "42", "42"}, {"route", "remove", "42"}, {"down"}} {
		f.rejected(t, "generation", append(args, "--target", target)...)
	}
	f.generation--
	st.Sessions[1].ResourceID = "other"
	if err := st.save(st.StateFile); err != nil {
		t.Fatal(err)
	}
	f.rejected(t, "identity", "down", "--target", target)
	f.rejected(t, "identity", "recover", "--target", target)
	if len(f.sent) != before {
		t.Fatal("operation sent after invalid selection or binding")
	}
	if got, err := loadMobileManifest(st.StateFile, st.Worktree); err != nil || len(got.Sessions) != 2 {
		t.Fatalf("lost binding: %+v %v", got, err)
	}
}

func TestMobileReconcileDown(t *testing.T) {
	f, st := boundAndroid(t)
	first, second := st.Sessions[0].Target, st.Sessions[1].Target
	before := len(f.sent)
	original := f.extraHandler
	var fault string
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/views/machines" {
			switch fault {
			case "stale":
				f.write(w, http.StatusOK, map[string]any{"cursor": f.authority + ":1:1", "coverage": []any{map[string]any{"source": "boat", "status": "unavailable", "freshness": "stale"}}, "rows": []any{}})
				return true
			case "transient":
				f.refuse(w, http.StatusServiceUnavailable, contract.ErrorCodeFailed, "SW_VIEW_UNAVAILABLE", "SW_RESOURCE_UNKNOWN in upstream response", nil)
				return true
			case "absent":
				f.refuse(w, http.StatusNotFound, contract.ErrorCodeFailed, "SW_MACHINE_NOT_FOUND", "already gone", nil)
				return true
			}
		}
		return original(w, r)
	}
	for _, fault = range []string{"stale", "transient"} {
		f.rejected(t, "", "down", "--target", first)
		got, err := loadMobileManifest(st.StateFile, st.Worktree)
		if err != nil || len(got.Sessions) != 2 {
			t.Fatalf("%s: lost binding: %+v %v", fault, got, err)
		}
	}
	fault = ""
	f.created = f.created[1:]
	out := f.run(t, "down", "--target", first)
	var res mobileResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || !slices.Equal(res.AlreadyAbsent, []string{first}) {
		t.Fatalf("absent: %s %v", out, err)
	}
	if got, err := loadMobileManifest(st.StateFile, st.Worktree); err != nil || len(got.Sessions) != 1 || got.Sessions[0].Target != second {
		t.Fatalf("wrong binding: %+v %v", got, err)
	}
	fault = "absent"
	if out = f.run(t, "down", "-o", "table"); !strings.Contains(out, "already absent") || !strings.Contains(out, second) {
		t.Fatalf("table: %s", out)
	}
	f.run(t, "down")
	if _, err := os.Stat(filepath.Join(st.Worktree, ".git", mobileStateFile)); !errors.Is(err, os.ErrNotExist) || len(f.sent) != before {
		t.Fatalf("down did not reconcile locally: %v", err)
	}
}

func TestMobileCreateJournal(t *testing.T) {
	root, _ := initDevTestRepo(t)
	t.Chdir(root)
	file := filepath.Join(root, ".git", mobileStateFile)
	f := mobileDaemon(t)
	var before mobileSession
	handler := f.extraHandler
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/intents" && before.Target == "" {
			st, err := loadMobileManifest(file, root)
			if err != nil || len(st.Sessions) != 1 {
				t.Errorf("no journal before submit: %+v %v", st, err)
			} else {
				before = st.Sessions[0]
			}
		}
		return handler(w, r)
	}
	settle := f.flatResult
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		st, err := loadMobileManifest(file, root)
		if err != nil || len(st.Sessions) != 1 || !st.Sessions[0].Pending {
			t.Errorf("missing pending entry during %s: %+v %v", op.Capability, st, err)
		} else if op.Capability == capability.MachineCreateV1 {
			if st.Sessions[0].CreateOperationID != op.ID || st.Sessions[0].ResourceID != "" {
				t.Errorf("operation not recorded before follow: %+v", st)
			}
		} else if st.Sessions[0].ResourceID == "" {
			t.Errorf("no identity during prepare: %+v", st)
		}
		return settle(op)
	}
	f.run(t, "up", "--provider", "boat")
	sent := f.sent[0]
	if !before.Pending || before.ResourceID != "" || before.CreateOperationID != "" || before.Target != sent.Arguments["machine"] ||
		before.CreateIntentKey != "mobile-create-"+sha256HexBytes([]byte(before.Target)) || sent.Key != before.CreateIntentKey || !intentKeyPattern.MatchString(sent.Key) {
		t.Fatalf("journal before submit: %+v, intent %+v", before, sent)
	}
	st, err := loadMobileManifest(file, root)
	if err != nil || len(st.Sessions) != 1 || st.Sessions[0].Pending || st.Sessions[0].CreateIntentKey != sent.Key ||
		st.Sessions[0].CreateOperationID != f.keys[sent.Key] || st.Sessions[0].Emulators[0].BootID == "" {
		t.Fatalf("completed journal: %+v %v", st, err)
	}
}

func TestMobileInterruptedCreate(t *testing.T) {
	root, _ := initDevTestRepo(t)
	t.Chdir(root)
	file := filepath.Join(root, ".git", mobileStateFile)
	f := mobileDaemon(t)
	handler := f.extraHandler
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/views/machines" {
			f.refuse(w, http.StatusServiceUnavailable, contract.ErrorCodeFailed, "SW_VIEW_UNAVAILABLE", "interrupted", nil)
			return true
		}
		return handler(w, r)
	}
	f.rejected(t, "cannot verify", "up", "--provider", "boat")
	f.extraHandler = handler
	st, err := loadMobileManifest(file, root)
	if err != nil || len(st.Sessions) != 1 || len(f.sent) != 1 {
		t.Fatalf("lost interrupted create: %+v %v", st, err)
	}
	s := st.Sessions[0]
	if !s.Pending || s.ResourceID != "" || s.CreateOperationID == "" || s.CreateIntentKey != f.sent[0].Key {
		t.Fatalf("interrupted session: %+v", s)
	}
	f.rejected(t, "mobile down", "up", "--provider", "boat")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for format, marker := range map[string]string{"json": `"pending": true`, "yaml": "pending: true", "table": "pending=true create_intent_key=" + s.CreateIntentKey + " create_op=" + s.CreateOperationID} {
		out := f.run(t, "status", "-o", format)
		if !strings.Contains(out, marker) || !strings.Contains(out, s.CreateOperationID) || !strings.Contains(out, "sw mobile down --target "+s.Target) {
			t.Errorf("%s status: %s", format, out)
		}
	}
	if after, err := os.ReadFile(file); err != nil || string(after) != string(before) || len(f.sent) != 1 {
		t.Fatalf("status changed pending state: %s %v", after, err)
	}
	// Simulate losing the submit reply. Reconciliation must find the
	// operation by key and never submit a second create.
	st.Sessions[0].CreateOperationID = ""
	if err := st.save(file); err != nil {
		t.Fatal(err)
	}
	f.ops[s.CreateOperationID].State = contract.OperationStateRunning
	f.rejected(t, "unresolved", "down")
	f.ops[s.CreateOperationID].State = contract.OperationStateSucceeded
	var down mobileResult
	out := f.run(t, "down")
	if err := json.Unmarshal([]byte(out), &down); err != nil || len(down.Sessions) != 1 || len(down.AlreadyAbsent) != 0 ||
		down.Sessions[0].ResourceID != "resource-"+f.created[0] || down.Sessions[0].ExternalID != "id-"+f.created[0] ||
		down.Sessions[0].CreateOperationID != s.CreateOperationID || down.Sessions[0].Generation != f.generation {
		t.Fatalf("reconciled identity: %s %v", out, err)
	}
	if len(f.sent) != 2 || f.sent[1].Capability != capability.MachineDeleteV1 || f.sent[1].Arguments["machine"] != s.Target {
		t.Fatalf("operations: %+v", f.sent)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal retained: %v", err)
	}
}

func TestMobilePendingAbsenceRequiresCoverage(t *testing.T) {
	root, _ := initDevTestRepo(t)
	t.Chdir(root)
	file := filepath.Join(root, ".git", mobileStateFile)
	f := mobileDaemon(t)
	st, err := (mobileUpFlags{provider: "boat", prefix: "demo", count: 1, buildAPK: mobileDefaultAPK}).plan(root)
	if err != nil {
		t.Fatal(err)
	}
	s := &st.Sessions[0]
	s.Pending, s.CreateIntentKey = true, mobileCreateKey(s.Target)
	if err := st.save(file); err != nil {
		t.Fatal(err)
	}
	handler := f.extraHandler
	for _, fault := range []string{"stale", "missing", "incomplete", "unknown"} {
		f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/v1/views/machines" {
				return handler(w, r)
			}
			var coverage []any
			switch fault {
			case "stale":
				coverage = []any{map[string]any{"source": "boat", "status": "checked", "freshness": "stale"}}
			case "incomplete":
				coverage = []any{map[string]any{"source": "other", "status": "checked", "freshness": "current"}}
			case "unknown":
				f.refuse(w, http.StatusNotFound, contract.ErrorCodeFailed, "SW_MACHINE_NOT_FOUND", "no inventory", nil)
				return true
			}
			f.write(w, http.StatusOK, map[string]any{"cursor": f.authority + ":1:1", "coverage": coverage, "rows": []any{}})
			return true
		}
		f.rejected(t, "cannot confirm", "down")
		if got, err := loadMobileManifest(file, root); err != nil || len(got.Sessions) != 1 || !got.Sessions[0].Pending || got.Sessions[0].CreateIntentKey != s.CreateIntentKey {
			t.Fatalf("%s: lost pending session: %+v %v", fault, got, err)
		}
	}
	f.extraHandler = handler
	var down mobileResult
	out := f.run(t, "down")
	if err := json.Unmarshal([]byte(out), &down); err != nil || !slices.Equal(down.AlreadyAbsent, []string{s.Target}) || len(f.sent) != 0 {
		t.Fatalf("absent: %s %v", out, err)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal retained: %v", err)
	}
}

func TestMobilePendingReplacement(t *testing.T) {
	f, st := boundAndroid(t)
	original := st.Sessions[0]
	s := &st.Sessions[0]
	s.Pending, s.ResourceID, s.ExternalID, s.Generation = true, "", "", 0
	if err := st.save(st.StateFile); err != nil {
		t.Fatal(err)
	}
	before := len(f.sent)
	handler := f.extraHandler
	reads := 0
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/views/machines" {
			reads++
			if reads == 2 {
				f.generation++
			}
		}
		return handler(w, r)
	}
	// Replace the VM after the first observation but before delete.
	f.rejected(t, "generation", "down", "--target", s.Target)
	f.rejected(t, "generation", "status", "--refresh", "--target", s.Target)
	f.rejected(t, "generation", "down", "--target", s.Target)
	got, err := loadMobileManifest(st.StateFile, st.Worktree)
	if err != nil || len(got.Sessions) != 2 || !got.Sessions[0].Pending || got.Sessions[0].Generation != original.Generation ||
		got.Sessions[0].ResourceID != original.ResourceID || got.Sessions[0].ExternalID != original.ExternalID || len(f.sent) != before {
		t.Fatalf("lost or replaced the verified binding: %+v %v", got, err)
	}
}

func TestMobileDownRetriesArchivingDelete(t *testing.T) {
	prev := deleteArchivingRetryDelay
	deleteArchivingRetryDelay = 0
	t.Cleanup(func() { deleteArchivingRetryDelay = prev })

	f, st := boundAndroid(t)
	s := st.Sessions[0]
	handler := f.extraHandler
	attempts := 0
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/intents" && r.Method == http.MethodPost {
			var body struct {
				Capability string         `json:"capability"`
				Arguments  map[string]any `json:"arguments"`
			}
			raw, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			if json.Unmarshal(raw, &body) == nil && body.Capability == capability.MachineDeleteV1 {
				attempts++
				if gen, ok := body.Arguments["resource_generation"].(float64); !ok || int64(gen) != s.Generation {
					t.Errorf("attempt %d missing pinned resource_generation %d: %#v", attempts, s.Generation, body.Arguments)
				}
				if attempts <= 2 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"id":         fmt.Sprintf("op_arch_%d", attempts),
						"capability": capability.MachineDeleteV1,
						"state":      "failed",
						"result": map[string]any{
							"error": map[string]any{
								"code":    "capability-unsupported",
								"reason":  "SW_PROVIDER_ACTION_UNSUPPORTED",
								"message": "SW_PROVIDER_ACTION_UNSUPPORTED (delete): " + s.Target + " is archiving, and a delete starts from a stopped or broken machine",
							},
						},
					})
					return true
				}
			}
		}
		return handler(w, r)
	}
	out := f.run(t, "down", "--target", s.Target)
	if attempts != 3 {
		t.Fatalf("expected 3 delete attempts (2 archiving retries + 1 success), got %d; out=%s", attempts, out)
	}
	got, err := loadMobileManifest(st.StateFile, st.Worktree)
	if err != nil || len(got.Sessions) != 1 || got.Sessions[0].Target == s.Target {
		t.Fatalf("expected %s removed from manifest after retry: %+v %v", s.Target, got, err)
	}
}

func TestMobileDownDoesNotRetryNonArchivingUnsupported(t *testing.T) {
	prev := deleteArchivingRetryDelay
	deleteArchivingRetryDelay = 0
	t.Cleanup(func() { deleteArchivingRetryDelay = prev })

	f, st := boundAndroid(t)
	s := st.Sessions[0]
	handler := f.extraHandler
	attempts := 0
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/intents" && r.Method == http.MethodPost {
			var body struct {
				Capability string `json:"capability"`
			}
			raw, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			if json.Unmarshal(raw, &body) == nil && body.Capability == capability.MachineDeleteV1 {
				attempts++
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":         "op_unsup_1",
					"capability": capability.MachineDeleteV1,
					"state":      "failed",
					"result": map[string]any{
						"error": map[string]any{
							"code":    "capability-unsupported",
							"reason":  "SW_PROVIDER_ACTION_UNSUPPORTED",
							"message": "SW_PROVIDER_ACTION_UNSUPPORTED (delete): provider does not support delete",
						},
					},
				})
				return true
			}
		}
		return handler(w, r)
	}
	f.rejected(t, "does not support delete", "down", "--target", s.Target)
	if attempts != 1 {
		t.Fatalf("expected 1 delete attempt without retry, got %d", attempts)
	}
}
