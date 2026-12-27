package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

const mobileFixture = `[{"id":"emu-5554","platform":"android","serial":"emulator-5554","boot_id":"boot-1","state":"ready","headless":true,"controller":"agent","adb_port":5555,"stream_port":null,"app_package":"com.example.app","apk_sha256":"HASH","js_revision":"js1","updated_at":"2026-12-13T02:00:00Z"}]`

func TestMobileDryPlans(t *testing.T) {
	root, _ := initDevTestRepo(t)
	t.Chdir(root)
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		cmd := NewRootCommand(Dependencies{DevRunner: &devHybridRunner{}, Out: &out, ErrOut: &out, DaemonSocket: filepath.Join(root, "absent.sock")})
		cmd.SetArgs(append(append([]string{"mobile", "--non-interactive", "-o", "json"}, args...), "--dry-run"))
		err := cmd.Execute()
		return out.String(), err
	}
	stdout, err := run("up", "--branches", "main,feature/new", "--name-prefix", "demo", "--provider", "gcp-android", "--repo-dir", "/workspace/app", "--build-cmd", "./gradlew assembleDebug")
	var plan mobileResult
	if err != nil || json.Unmarshal([]byte(stdout), &plan) != nil || !plan.DryRun || len(plan.Sessions) != 2 || !plan.Build {
		t.Fatalf("plan %s %v", stdout, err)
	}
	if plan.Sessions[0].Target == plan.Sessions[1].Target || !strings.HasPrefix(plan.Sessions[0].Target, "gcp-android/demo-") || plan.Sessions[1].Branch != "feature/new" || plan.Sessions[1].RepoDir != "/workspace/app" {
		t.Fatalf("plan %+v", plan)
	}
	if _, err = os.Stat(filepath.Join(root, ".git", mobileStateFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry run wrote state: %v", err)
	}
	for _, args := range [][]string{{"up", "--count", "0"}, {"up", "--count", "11"}, {"up", "--branches", "a,b", "--count", "1"}, {"up", "--branch", "../oops"}, {"up", "--branches", "a,"}, {"up", "--name-prefix", "offload-test"}, {"up", "--repo-dir", "/../../tmp"}, {"up", "--branch", "a", "--branches", "a,b"}, {"up", "--apk", "test.apk", "--build-cmd", "false"}} {
		if out, err := run(args...); err == nil {
			t.Errorf("%v unexpectedly passed: %s", args, out)
		}
	}
	for _, p := range []string{"daytona", "modal-warm", "vercel", "e2b", "direct-host"} {
		if _, err := run("up", "--provider", p); err == nil || !strings.Contains(err.Error(), "KVM") {
			t.Errorf("provider %s: %v", p, err)
		}
	}
	stdout, err = run("up", "--provider", "local", "--branch", "main", "--count", "10", "-o", "yaml")
	if err != nil || strings.Count(stdout, "branch: main") != 10 {
		t.Fatalf("yaml %s %v", stdout, err)
	}
	stdout, err = run("snapshot", "--instance", "boat-snap", "--base-instance", "boat")
	var snap mobileSnapshot
	if err != nil || json.Unmarshal([]byte(stdout), &snap) != nil || snap.Instance != "boat-snap" || snap.BaseInstance != "boat" || !snap.DryRun || len(snap.Steps) < 5 {
		t.Fatalf("snapshot: %s %v", stdout, err)
	}
}

type mobileFake struct {
	*fakeForged
	created                    []string
	generation                 int64
	state, digest, body, ready string
}

func mobileDaemon(t *testing.T) *mobileFake {
	t.Helper()
	f := &mobileFake{fakeForged: setupDevExecFakeForged(t), generation: 5, state: "running", body: "test APK"}
	f.digest = sha256HexBytes([]byte(f.body))
	f.ready = strings.ReplaceAll(mobileFixture, "HASH", f.digest)
	f.capabilities = append(f.capabilities, capability.MachineStopV1, capability.MachineCheckpointV1, capability.MachineCheckpointReadV1)
	props := f.document["properties"].(map[string]any)
	for k, v := range map[string]string{"stream": "boolean", "no_credentials": "boolean", "resource_generation": "integer", "checkpoint": "string"} {
		props[k] = map[string]any{"type": v}
	}
	schema, err := kernel.DigestOf(f.document)
	if err != nil {
		t.Fatal(err)
	}
	f.schema = string(schema)
	eof := make(chan struct{}, 1)
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/v1/terminal/") {
			if r.Method == http.MethodPost {
				var input contract.TerminalInput
				if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
					t.Error(err)
				}
				if input.Kind == contract.TerminalInputKindEOF {
					eof <- struct{}{}
				}
				w.WriteHeader(http.StatusNoContent)
			} else {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				select {
				case <-eof:
				case <-r.Context().Done():
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"kind": "exit", "status": 0})
			}
			return true
		}
		var row any
		switch r.URL.Path {
		case "/v1/views/providers":
			row = map[string]any{"instance": "boat", "kind": "boat", "health": "ok", "economics": map[string]string{"billing_model": "included_pool"}}
		case "/v1/views/machines":
			rows := make([]any, 0, len(f.created))
			for _, name := range f.created {
				rows = append(rows, map[string]any{"current": map[string]any{
					"machine": "boat/" + name, "provider_instance": "boat", "external_id": "id-" + name, "observed": f.state,
					"resource": map[string]any{"id": "resource-" + name, "generation": f.generation}, "fleet": map[string]any{"name": name, "provider": "boat"},
				}})
			}
			coverage := []any{map[string]any{"source": "boat", "status": "checked", "freshness": "current"}}
			f.write(w, http.StatusOK, map[string]any{"cursor": f.authority + ":1:1", "coverage": coverage, "rows": rows})
			return true
		default:
			return false
		}
		f.write(w, http.StatusOK, map[string]any{"cursor": f.authority + ":1:1", "coverage": []any{}, "rows": []any{map[string]any{"current": row}}})
		return true
	}
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		args := opArgsMap(op)
		switch op.Capability {
		case capability.MachineCreateV1:
			if args["no_credentials"] != true {
				t.Error("create must not forward credentials")
			}
			if target, _ := args["machine"].(string); target != "" {
				_, bare := splitTargetProvider(target)
				f.created = append(f.created, bare)
			}
		case capability.MachineExecV1:
			argv := args["argv"].([]any)
			out := ""
			switch {
			case argv[0] == mobileHelper:
				out = f.ready
			case len(argv) > 3 && argv[3] == "forge-cp" && len(argv) == 5:
				out = f.digest + "\n" + base64.StdEncoding.EncodeToString([]byte(f.body))
			case len(argv) > 4 && argv[2] == "pipefail":
				out = f.digest
			}
			return map[string]any{"machine": args["machine"], "status": 0, "stdout": out}, true
		case capability.MachineStopV1:
			f.state = "stopped"
			f.generation++
		case capability.MachineCheckpointReadV1:
			return map[string]any{"checkpoint": map[string]any{"capture": "android-snap"}}, true
		case capability.MachineDeleteV1:
			if args["resource_generation"] != float64(f.generation) {
				t.Errorf("delete without generation fence: %v", args)
			}
		}
		return nil, false
	}
	return f
}

func (f *mobileFake) run(t *testing.T, args ...string) string {
	t.Helper()
	out, stderr, err := runCLIWithFake(t, f.fakeForged, &devHybridRunner{}, append([]string{"mobile", "--non-interactive", "-o", "json"}, args...)...)
	if err != nil {
		t.Fatalf("%v: %v out=%s stderr=%s", args, err, out, stderr)
	}
	return out
}

func TestMobileLifecycle(t *testing.T) {
	root, _ := initDevTestRepo(t)
	t.Chdir(root)
	f := mobileDaemon(t)
	apk := filepath.Join(t.TempDir(), "input.apk")
	if err := os.WriteFile(apk, []byte(f.body), 0o600); err != nil {
		t.Fatal(err)
	}
	out := f.run(t, "up", "--provider", "boat", "--count", "2", "--apk", apk)
	file := filepath.Join(root, ".git", mobileStateFile)
	st, err := loadMobileManifest(file, root)
	if err != nil || len(st.Sessions) != 2 || !strings.Contains(out, f.digest) {
		t.Fatalf("saved %+v: %v out=%s", st, err, out)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v %v", info, err)
	}
	if _, err := loadMobileManifest(file, t.TempDir()); err == nil {
		t.Fatal("accepted a different worktree")
	}
	first, second := st.Sessions[0], st.Sessions[1]
	if first.SourceSHA == "" || first.Emulators[0].APKHash != f.digest || first.Generation != 5 {
		t.Fatalf("session: %+v", first)
	}
	f.ready = strings.Replace(f.ready, `"stream_port":null`, `"stream_port":27183`, 1)
	if out = f.run(t, "status", "--refresh"); !strings.Contains(out, "boot-1") || !strings.Contains(out, "27183") {
		t.Fatalf("refresh: %s", out)
	}
	dest := t.TempDir()
	out = f.run(t, "pull-apk", "--target", first.Target, "--dest", dest)
	contents, err := os.ReadFile(filepath.Join(dest, "app.apk"))
	if err != nil || string(contents) != f.body || !strings.Contains(out, f.digest) {
		t.Fatalf("pull: %v %q %s", err, contents, out)
	}
	f.body = "corrupt"
	if _, _, err := runCLIWithFake(t, f.fakeForged, nil, "mobile", "pull-apk", "--target", first.Target, "--dest", dest); err == nil || !strings.Contains(err.Error(), "CHECKSUM") {
		t.Fatalf("corrupted transfer: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "app.apk")); !bytes.Equal(b, contents) {
		t.Error("bad download replaced previous APK")
	}
	f.run(t, "down", "--target", first.Target, "--dry-run")
	before := len(f.sent)
	for _, args := range [][]string{{"down", "--target", "boat/non-mobile"}, {"pull-apk"}, {"up", "--provider", "boat"}} {
		if _, _, err := runCLIWithFake(t, f.fakeForged, nil, append([]string{"mobile"}, args...)...); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	f.generation++
	if _, _, err := runCLIWithFake(t, f.fakeForged, nil, "mobile", "down"); err == nil || !strings.Contains(err.Error(), "generation") {
		t.Fatalf("replacement: %v", err)
	}
	if len(f.sent) != before {
		t.Fatal("unsafe operation sent")
	}
	f.generation--
	f.run(t, "down", "--target", first.Target)
	st, err = loadMobileManifest(file, root)
	if err != nil || len(st.Sessions) != 1 || st.Sessions[0].Target != second.Target {
		t.Fatalf("partial down %+v %v", st, err)
	}
	f.run(t, "down")
	if _, err = os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("down state: %v", err)
	}
	f.run(t, "down")
}

func TestMobileBuildBranchAndFailureCleanup(t *testing.T) {
	root, _ := initDevTestRepo(t)
	t.Chdir(root)
	if err := exec.Command("git", "branch", "feature").Run(); err != nil {
		t.Fatal(err)
	}
	f := mobileDaemon(t)
	out := f.run(t, "up", "--provider", "boat", "--branch", "feature", "--build-cmd", "./gradlew assembleDebug")
	if !strings.Contains(out, f.digest) {
		t.Fatalf("build %s", out)
	}
	f.run(t, "down")
	// A later branch export can fail after the first guest is ready.
	if _, _, err := runCLIWithFake(t, f.fakeForged, nil, "mobile", "up", "--provider", "boat", "--branches", "feature,missing"); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing second branch: %v", err)
	}
	if f.sent[len(f.sent)-1].Capability != capability.MachineDeleteV1 {
		t.Fatal("failed group left the first machine behind")
	}
	f.ready = strings.ReplaceAll(f.ready, f.digest, strings.Repeat("0", 64))
	if _, _, err := runCLIWithFake(t, f.fakeForged, nil, "mobile", "up", "--provider", "boat", "--build-cmd", "build"); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("bad installed hash: %v", err)
	}
	if f.sent[len(f.sent)-1].Capability != capability.MachineDeleteV1 {
		t.Fatal("no rollback after failed install")
	}
	if _, err := os.Stat(filepath.Join(root, ".git", mobileStateFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rollback: %v", err)
	}
}

func TestMobileSnapshot(t *testing.T) {
	f := mobileDaemon(t)
	out := f.run(t, "snapshot", "--instance", "boat-android", "--base-instance", "boat")
	var res mobileSnapshot
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.NewSnapshot != "android-snap" || !res.TempDestroyed {
		t.Fatalf("snapshot %s %v", out, err)
	}
	var ops []string
	for _, intent := range f.sent {
		ops = append(ops, intent.Capability)
	}
	if !slices.Equal(ops, []string{capability.MachineCreateV1, capability.MachineExecV1, capability.MachineExecV1, capability.MachineExecV1, capability.MachineStopV1, capability.MachineCheckpointV1, capability.MachineCheckpointReadV1, capability.MachineDeleteV1}) {
		t.Fatalf("ops %v", ops)
	}
}

func TestMobileSnapshotWithBridge(t *testing.T) {
	f := mobileDaemon(t)
	bridge := filepath.Join(t.TempDir(), "sw-emu-bridge")
	if err := os.WriteFile(bridge, []byte("test guest executable"), 0o700); err != nil {
		t.Fatal(err)
	}
	out := f.run(t, "snapshot", "--bridge", bridge)
	if !strings.Contains(out, "sw-emu-bridge") || len(f.sent) != 9 {
		t.Fatalf("expected one additional bridge upload: %s (%d operations)", out, len(f.sent))
	}
}

func TestMobileSnapshotWaitsThroughArchiving(t *testing.T) {
	prevPoll := mobileWaitObservedPoll
	mobileWaitObservedPoll = time.Millisecond
	t.Cleanup(func() { mobileWaitObservedPoll = prevPoll })

	f := mobileDaemon(t)
	baseHandler := f.extraHandler
	postStopPolls := 0
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/views/machines" && f.state == "stopped" {
			postStopPolls++
			if postStopPolls <= 8 {
				f.state = "archiving"
				handled := baseHandler(w, r)
				f.state = "stopped"
				return handled
			}
		}
		return baseHandler(w, r)
	}
	out := f.run(t, "snapshot", "--instance", "boat-android", "--base-instance", "boat")
	var res mobileSnapshot
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.NewSnapshot != "android-snap" || !res.TempDestroyed {
		t.Fatalf("snapshot after archiving %s %v", out, err)
	}
	if postStopPolls < 9 {
		t.Fatalf("expected at least 9 post-stop machine polls (8 archiving + 1 stopped), got %d", postStopPolls)
	}
}

func TestAndroidProvisionScriptIdempotentWrapper(t *testing.T) {
	src, err := assets.ProvisionBundle.ReadFile("provision/guest/sw-android-provision.sh")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	for _, want := range []string{
		"if [[ -x /opt/sw-android/bin/agent-device-real ]]; then",
		"if [[ ! -x /opt/sw-android/bin/agent-device-real ]] || ! grep -q 'sw-android-emu.sh agent-device' /opt/sw-android/bin/agent-device 2>/dev/null; then",
		"if ((sdk_ready == 0)); then",
		"if [[ ! -f $config ]]; then",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("sw-android-provision.sh missing idempotency guard %q", want)
		}
	}
	// Run syntax check on the embedded script directly.
	scriptPath := filepath.Join(t.TempDir(), "sw-android-provision.sh")
	if err := os.WriteFile(scriptPath, src, 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("bash", "-n", scriptPath).CombinedOutput(); err != nil {
		t.Fatalf("bash -n sw-android-provision.sh: %v\n%s", err, out)
	}
}

func TestMobileEmulatorContract(t *testing.T) {
	var rows []mobileEmulator
	if err := json.Unmarshal([]byte(mobileFixture), &rows); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(rows)
	var a, b any
	if err != nil || json.Unmarshal(got, &a) != nil || json.Unmarshal([]byte(mobileFixture), &b) != nil || !reflect.DeepEqual(a, b) {
		t.Fatalf("contract changed: %s %v", got, err)
	}
}

func TestMobileWorkloads(t *testing.T) {
	m, err := loadWorkloadManifest("../../../../docs/machines/examples/android-workloads.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(m.Workloads["android-emu"].Tags, "android-emu") || !strings.Contains(m.Workloads["android-debug-apk"].Command, "x86_64") {
		t.Fatalf("missing emulator or debug profile: %+v", m.Workloads)
	}
}

func TestMobileGuest(t *testing.T) {
	for _, name := range []string{"bash", "jq", "timeout", "flock", "sha256sum", "unzip"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(name + " unavailable")
		}
	}
	home := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sw-android-provision.sh", "sw-android-emu.sh"} {
		src, err := assets.ProvisionBundle.ReadFile("provision/guest/" + name)
		if err != nil {
			t.Fatal(err)
		}
		// Redirect both absolute system paths. Never use host KVM, ADB or runtime state.
		script := strings.NewReplacer("/dev/kvm", home+"/missing-kvm", "/run/somewhere", home+"/missing-run",
			"/usr/local/bin/sw-emu-bridge", executable).Replace(string(src))
		if err = os.WriteFile(filepath.Join(home, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write("adb", `#!/bin/bash
[[ $1 == -s && $2 == emulator-5554 ]] || exit 4
shift 2
case "$*" in
 get-state) [[ $STAGE != booting ]] && echo device ;;
 "emu avd name") echo sw-android-15 ;;
 "shell getprop sys.boot_id") echo "$BOOT" ;;
 "shell getprop sys.boot_completed") if [[ $STAGE == ready ]]; then echo 1; else echo 0; fi ;;
 "shell pm path "*) echo package:/data/app/base.apk ;;
 "shell sha256sum "*) echo "$SHA  /data/app/base.apk" ;;
 "install -r "*) echo Success ;;
 *) exit 5 ;;
esac
`)
	write("aapt", `#!/bin/bash
echo "package: name='com.example.app'"
`)
	apk := testAndroidAPK(t)
	write("test.apk", string(apk))
	digest := sha256HexBytes(apk)
	run := func(stage, boot string, args ...string) ([]byte, error) {
		cmd := exec.Command("bash", append([]string{filepath.Join(home, args[0])}, args[1:]...)...)
		cmd.Env = []string{"PATH=" + home + ":" + os.Getenv("PATH"), "HOME=" + home, "ANDROID_HOME=" + home, "XDG_RUNTIME_DIR=" + home, "STAGE=" + stage, "BOOT=" + boot, "SHA=" + digest}
		return cmd.Output()
	}
	for _, name := range []string{"sw-android-provision.sh", "sw-android-emu.sh"} {
		var exit *exec.ExitError
		if _, err := run("", "", name, "start"); !errors.As(err, &exit) || !strings.Contains(string(exit.Stderr), "KVM") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	probe := func(stage, boot string, args ...string) mobileEmulator {
		t.Helper()
		out, err := run(stage, boot, append([]string{"sw-android-emu.sh"}, args...)...)
		var rows []mobileEmulator
		if err != nil || json.Unmarshal(out, &rows) != nil || len(rows) != 1 {
			t.Fatalf("%s %v: %s %v", stage, args, out, err)
		}
		data, err := os.ReadFile(filepath.Join(home, "somewhere-emulators.json"))
		if err != nil || !bytes.Equal(out, data) {
			t.Fatalf("atomic file: %s %v", data, err)
		}
		return rows[0]
	}
	if got := probe("adb_ready", "boot1", "status"); got.State != "adb_ready" {
		t.Fatalf("early adb: %+v", got)
	}
	write(".local/state/sw-android/pid", strconv.Itoa(os.Getpid()))
	if got := probe("booting", "", "status"); got.State != "booting" || got.BootID != "" {
		t.Fatalf("starting: %+v", got)
	}
	if err := os.Remove(filepath.Join(home, ".local/state/sw-android/pid")); err != nil {
		t.Fatal(err)
	}
	if got := probe("ready", "boot1", "install", "~/test.apk", digest, "boot1", "js1"); got.APKHash != digest || got.JSRevision != "js1" || got.AppPackage != "com.example.app" {
		t.Fatalf("install: %+v", got)
	}
	if got := probe("ready", "boot1", "status"); got.APKHash != digest || got.StreamPort != nil {
		t.Fatalf("lost app: %+v", got)
	}
	if _, err := run("ready", "boot1", "sw-android-emu.sh", "fence-check"); err != nil {
		t.Fatal(err)
	}
	const dir = ".local/state/sw-android/"
	write(dir+"control-fence.json", `{"controller":"human","boot_id":"boot1"}`)
	write(dir+"bridge.pid", strconv.Itoa(os.Getpid()))
	for _, address := range []string{"127.0.0.1:27183", "0.0.0.0:27183"} {
		write(dir+"bridge.ready", address)
		if got := probe("ready", "boot1", "status"); got.Controller != "human" || got.StreamPort == nil || *got.StreamPort != 27183 {
			t.Fatalf("missing active takeover: %+v", got)
		}
	}
	for _, args := range [][]string{{"fence-check"}, {"install", "~/test.apk", digest, "boot1"}, {"agent-device", "tap", "1", "1"}} {
		var exit *exec.ExitError
		if _, err := run("ready", "boot1", append([]string{"sw-android-emu.sh"}, args...)...); !errors.As(err, &exit) || !bytes.Contains(exit.Stderr, []byte("human control")) {
			t.Fatalf("missing fence for %v: %v", args, err)
		}
	}
	for _, name := range []string{"bridge.pid", "bridge.ready", "control-fence.json"} {
		if err := os.Remove(filepath.Join(home, dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if got := probe("ready", "boot2", "status"); got.APKHash != "" || got.JSRevision != "" {
		t.Fatalf("stale app: %+v", got)
	}
	if _, err := run("ready", "boot2", "sw-android-emu.sh", "install", "~/test.apk", strings.Repeat("0", 64)); err == nil {
		t.Fatal("bad sha accepted")
	}
	if got := probe("booting", "", "stop"); got.State != "stopped" {
		t.Fatalf("stop: %+v", got)
	}
}
