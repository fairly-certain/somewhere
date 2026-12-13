package cli

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// Register the mobile commands in the host CLI classification test.
func init() {
	commandClasses["mobile liveness"] = classDaemon
	commandClasses["mobile recover"] = classDaemon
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
	f.run(t, "route", "add", "8081", "8888", "--target", target)
	checkArgs("route-add", "8081", "8888", "boot-1", target)
	f.ready = strings.NewReplacer(`"active":true`, `"active":false`, `"status":"ok"`, `"status":"removed"`).Replace(f.ready)
	f.run(t, "route", "remove", "8081", "--target", target)
	checkArgs("route-remove", "8081", "boot-1")
	f.ready = strings.ReplaceAll(f.ready, "boot-1", "boot-2")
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
