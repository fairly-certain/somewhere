package cli

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
)

const androidState = ".local/state/sw-android/"

type androidGuest struct {
	t              *testing.T
	home           string
	boot           string
	fault          string
	recoverTimeout string
}

func newAndroidGuest(t *testing.T) *androidGuest {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("Linux guest uses /proc and GNU coreutils")
	}
	for _, name := range []string{"bash", "jq", "flock", "timeout", "sha256sum"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(name + " unavailable")
		}
	}
	g := &androidGuest{t: t, home: t.TempDir(), boot: "boot-1", recoverTimeout: "2"}
	script, err := assets.ProvisionBundle.ReadFile("provision/guest/sw-android-emu.sh")
	if err != nil {
		t.Fatal(err)
	}
	g.write("helper", strings.NewReplacer("/run/somewhere", g.home+"/missing-run", "/usr/local/bin/sw-emu-bridge", g.home+"/sw-emu-bridge", "/dev/kvm", g.home+"/missing-kvm").Replace(string(script)))
	g.write("emulator", "#!/bin/bash\nexit 9\n")
	g.write("mappings", "")
	g.write("calls", "")
	g.write("aapt", "#!/bin/bash\necho \"package: name='com.demo'\"\n")
	g.write("adb", `#!/bin/bash
set -eu
if [[ $* != "reconnect offline" ]]; then
    [[ $1 == -s && $2 == emulator-5554 ]]
    shift 2
fi
if flock -n "$HOME/.local/state/sw-android/lock" true; then exit 90; fi
echo "$*" >>"$HOME/calls"
case "$*" in
    get-state)
        if [[ $FAULT == offline || -e $HOME/dropped ]]; then echo offline; else echo device; fi ;;
    "reconnect offline") touch "$HOME/reconnecting" ;;
    wait-for-device)
        [[ -f $HOME/reconnecting ]] || exit 7
        if [[ $FAULT == offline ]]; then exec sleep 10; fi
        if [[ $FAULT == replaced ]]; then touch "$HOME/rebooted"; fi
        rm -f "$HOME/dropped" ;;
    "install -r "*) sha256sum <"$3" >"$HOME/installed" ;;
    "shell pm path com.demo") echo package:/data/app/base.apk ;;
    "shell sha256sum /data/app/base.apk") cat "$HOME/installed" ;;
    "emu avd name") if [[ $FAULT == foreign ]]; then echo other; else echo sw-android-15; fi ;;
    "shell getprop sys.boot_id") if [[ -e $HOME/rebooted ]]; then echo boot-2; else echo "$BOOT"; fi ;;
    "shell getprop sys.boot_completed") echo 1 ;;
    "shell pm path android") [[ $FAULT != early ]] && echo "package:/system/framework/framework-res.apk" ;;
    "shell dumpsys input") [[ $FAULT != input ]] && echo "INPUT MANAGER (dumpsys input)" ;;
    "shell dumpsys activity activities") [[ $FAULT != fallback ]] && echo '  topResumedActivity=ActivityRecord{abcd u0 com.example/.MainActivity t42}' ;;
    "shell dumpsys window") echo 'mCurrentFocus=Window{f01 u0 com.demo/com.demo.Login}' ;;
    "exec-out screencap -p") printf '\211PNG\r\n\032\n\0'; [[ $FAULT != screen ]] ;;
    "reverse --list")
        if [[ $FAULT == reboot ]]; then touch "$HOME/rebooted"; fi
        [[ $FAULT != list ]] && cat "$HOME/mappings" ;;
    "reverse --no-rebind "*)
        [[ $FAULT != race ]] || exit 8
        if grep -Fq " $3 " "$HOME/mappings"; then exit 7; fi
        echo "host $3 $4" >>"$HOME/mappings"
        echo "$3" ;;
    "reverse --remove "*) sed -i "\\| $3 |d" "$HOME/mappings" ;;
    "emu kill") echo OK ;;
    *) exit 5 ;;
esac
`)
	return g
}

func (g *androidGuest) write(name, data string) {
	g.t.Helper()
	if err := os.WriteFile(filepath.Join(g.home, name), []byte(data), 0o700); err != nil {
		g.t.Fatal(err)
	}
}

func (g *androidGuest) read(name string) string {
	g.t.Helper()
	data, err := os.ReadFile(filepath.Join(g.home, name))
	if err != nil {
		g.t.Fatal(err)
	}
	return string(data)
}

func (g *androidGuest) run(wantError string, args ...string) []byte {
	g.t.Helper()
	cmd := exec.Command("bash", append([]string{filepath.Join(g.home, "helper")}, args...)...)
	cmd.Env = []string{"HOME=" + g.home, "ANDROID_HOME=" + g.home, "XDG_RUNTIME_DIR=" + g.home, "PATH=" + g.home + ":" + os.Getenv("PATH"), "BOOT=" + g.boot, "FAULT=" + g.fault}
	cmd.Env = append(cmd.Env, "SW_ANDROID_RECOVER_TIMEOUT_SECONDS="+g.recoverTimeout)
	out, err := cmd.Output()
	var exit *exec.ExitError
	if wantError != "" {
		if !errors.As(err, &exit) || !bytes.Contains(exit.Stderr, []byte(wantError)) {
			g.t.Fatalf("%v: expected %q, got %v (%s)", args, wantError, err, out)
		}
	} else if errors.As(err, &exit) {
		if data, readErr := os.ReadFile(filepath.Join(g.home, androidState+"bridge.log")); readErr == nil {
			g.t.Logf("bridge: %s", data)
		}
		g.t.Fatalf("%v: %s (%v)", args, exit.Stderr, err)
	} else if err != nil {
		g.t.Fatal(err)
	}
	return out
}

func (g *androidGuest) report(args ...string) mobileAndroidReport {
	g.t.Helper()
	out := g.run("", args...)
	var r mobileAndroidReport
	if err := json.Unmarshal(out, &r); err != nil || r.Serial != "emulator-5554" || r.Routes == nil {
		g.t.Fatalf("%s: %v", out, err)
	}
	return r
}

func TestMobileAndroidLiveness(t *testing.T) {
	g := newAndroidGuest(t)
	before := g.run("", "status")
	g.write(androidState+"control-fence.json", `{"controller":"human","boot_id":"boot-1"}`)
	r := g.report("liveness")
	if r.CheckedAt.IsZero() || r.Controller != "human" || r.BootID != g.boot || r.State != "ready" || !*r.TransportOK || !*r.BootOK || !*r.InputProbeOK || *r.BridgeRunning || *r.ForegroundActivity != "com.example/.MainActivity" || *r.ScreenSHA256 != sha256HexBytes([]byte("\x89PNG\r\n\x1a\n\x00")) {
		t.Fatalf("liveness: %+v", r)
	}
	for _, args := range [][]string{{"route-add", "1", "2"}, {"route-remove", "1"}, {"recover"}, {"stop"}} {
		g.run("human control", args...)
	}
	for _, fault := range []string{"early", "input", "screen", "fallback", "offline", "foreign"} {
		g.fault = fault
		r = g.report("liveness")
		transport := fault != "offline" && fault != "foreign"
		boot := transport && fault != "early"
		if *r.TransportOK != transport || *r.BootOK != boot || *r.InputProbeOK != (transport && fault != "input") || (*r.ScreenSHA256 != "") != (boot && fault != "screen") || (fault == "fallback" && *r.ForegroundActivity != "com.demo/com.demo.Login") {
			t.Fatalf("%s: %+v", fault, r)
		}
	}
	if string(before) != g.read("somewhere-emulators.json") || strings.Contains(g.read("calls"), "shell input ") {
		t.Fatal("probe changed state or injected input")
	}
}

func TestMobileAndroidRouteOwnership(t *testing.T) {
	g := newAndroidGuest(t)
	for _, bad := range []string{"0", "-1", "65536", "1.5", "tcp:12", "1+1"} {
		g.run("TCP port", "route-add", bad, "42")
		g.run("TCP port", "route-add", "42", bad)
		g.run("TCP port", "route-remove", bad)
	}
	g.write("mappings", "host tcp:1 tcp:9999\n")
	g.run("conflict", "route-add", "1", "65535")
	g.run("conflict", "route-add", "1", "9999")
	g.run("not owned", "route-remove", "1")
	g.run("boot changed", "route-add", "2", "3", "old")
	g.fault = "early"
	g.run("not ready", "route-add", "2", "3")
	g.fault = "list"
	g.run("cannot list", "route-add", "2", "3")
	if calls := g.read("calls"); strings.Contains(calls, "--no-rebind") || strings.Contains(calls, "--remove") {
		t.Fatalf("unexpected mutation: %s", calls)
	}
	g.fault = ""
	args := []string{"route-add", "65535", "1", g.boot, "demo"}
	g.report(args...)
	r := g.report(args...)
	if len(r.Routes) != 1 || !r.Routes[0].Active || r.Routes[0].Owner != "demo" || r.Routes[0].UpdatedAt.IsZero() || r.Routes[0].BootID != g.boot || strings.Count(g.read("calls"), "--no-rebind") != 1 {
		t.Fatalf("repeated declaration: %+v", r)
	}
	file := filepath.Join(g.home, androidState+"routes.json")
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("unsafe state: %v %v", info, err)
	}
	g.run("conflict", "route-add", "65535", "1", g.boot, "another")
	g.run("boot changed", "route-remove", "65535", "old")
	g.boot = "boot-2"
	g.run("boot changed", "recover", "boot-1")
	g.run("boot changed", "recover")
	g.run("boot changed", "route-remove", "65535")
	g.boot = "boot-1"
	g.write("mappings", "host tcp:65535 tcp:9\n")
	g.run("conflict", "route-remove", "65535")
	r = g.report("liveness")
	if r.Routes[0].Active || !strings.Contains(r.Routes[0].Conflict, "tcp:9") {
		t.Fatalf("missing conflict: %+v", r)
	}
	g.write("mappings", "host tcp:65535 tcp:1\n")
	r = g.report("route-remove", "65535")
	if r.Routes[0].Active || g.read("mappings") != "" || strings.TrimSpace(g.read(androidState+"routes.json")) != "[]" {
		t.Fatalf("remove: %+v", r)
	}
}

func TestMobileAndroidRebootDuringRecovery(t *testing.T) {
	g := newAndroidGuest(t)
	g.report("route-add", "8081", "8081")
	g.write("mappings", "")
	g.write("calls", "")
	g.fault = "reboot"
	g.run("boot changed", "recover", g.boot)
	if strings.Contains(g.read("calls"), "--no-rebind") || g.read("mappings") != "" {
		t.Fatal("restored a route onto a replacement boot")
	}
}

func TestMobileAndroidReconnect(t *testing.T) {
	for _, tt := range []struct{ fault, expected, wantError string }{
		{"", "boot-1", ""},
		{"replaced", "boot-1", "boot changed"},
		{"replaced", "boot-2", "boot changed since reverse routes were recorded"},
		{"foreign", "boot-1", "foreign device"},
		{"offline", "boot-1", "ADB transport did not recover"},
	} {
		t.Run(tt.fault+"-"+tt.expected, func(t *testing.T) {
			g := newAndroidGuest(t)
			g.report("route-add", "8081", "8888", g.boot, "demo")
			g.write("mappings", "")
			g.write("calls", "")
			g.write("dropped", "")
			g.run("device not ready", "recover", tt.expected)
			if strings.Contains(g.read("calls"), "reconnect") {
				t.Fatal("attempted reconnect without a live emulator PID")
			}
			g.write(androidState+"pid", strconv.Itoa(os.Getpid()))
			g.fault = tt.fault
			if tt.fault == "offline" {
				g.recoverTimeout = "0.3"
			}
			if tt.wantError == "" {
				r := g.report("recover", tt.expected)
				if r.BootID != g.boot || len(r.Routes) != 1 || r.Routes[0].Status != "restored" || g.read("mappings") != "host tcp:8081 tcp:8888\n" {
					t.Fatalf("recovery: %+v", r)
				}
			} else {
				g.run(tt.wantError, "recover", tt.expected)
				if strings.Contains(g.read("calls"), "--no-rebind") || g.read("mappings") != "" {
					t.Fatal("restored a route without re-verifying the device")
				}
			}
			if !strings.Contains(g.read("calls"), "reconnect offline\nwait-for-device") {
				t.Fatalf("missing reconnect: %s", g.read("calls"))
			}
		})
	}
}

func testAndroidAPK(t *testing.T, abis ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	files := []string{"AndroidManifest.xml", "classes.dex"}
	for _, abi := range abis {
		files = append(files, "lib/"+abi+"/libdemo.so")
	}
	for _, name := range files {
		f, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte("payload")); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestMobileAndroidInstallPreflight(t *testing.T) {
	if _, err := exec.LookPath("unzip"); err != nil {
		t.Skip("unzip unavailable")
	}
	pure := testAndroidAPK(t)
	for _, tt := range []struct {
		name      string
		apk       []byte
		wantError string
	}{
		{"java", pure, ""},
		{"x86_64", testAndroidAPK(t, "x86_64"), ""},
		{"universal", testAndroidAPK(t, "arm64-v8a", "x86_64"), ""},
		{"arm64", testAndroidAPK(t, "arm64-v8a"), "arm64-v8a. x86_64 is required for sw-android-15"},
		{"multiple", testAndroidAPK(t, "x86", "arm64-v8a"), "arm64-v8a, x86. x86_64 is required"},
		{"truncated", pure[:len(pure)-8], "corrupt or unreadable APK"},
		{"crc", bytes.Replace(pure, []byte("payload"), []byte("damaged"), 1), "corrupt or unreadable APK"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := newAndroidGuest(t)
			g.write("input.apk", string(tt.apk))
			digest := sha256HexBytes(tt.apk)
			out := g.run(tt.wantError, "install", "~/input.apk", digest, g.boot)
			if installed := strings.Contains(g.read("calls"), "install -r "); installed != (tt.wantError == "") {
				t.Fatalf("unexpected install calls: %s", g.read("calls"))
			}
			if tt.wantError == "" && !bytes.Contains(out, []byte(digest)) {
				t.Fatalf("missing digest: %s", out)
			}
		})
	}
}

func TestMobileAndroidRecovery(t *testing.T) {
	g := newAndroidGuest(t)
	for _, port := range []string{"1111", "2222", "3333"} {
		g.report("route-add", port, "8081")
	}
	g.write("mappings", "host tcp:2222 tcp:8081\nhost tcp:3333 tcp:7777\nhost tcp:4444 tcp:8081\n")
	g.fault = "list"
	r := g.report("recover")
	for _, route := range r.Routes {
		if route.Active || route.Status != "blocked" || route.Reason == "" {
			t.Fatalf("unknown mapping: %+v", route)
		}
	}
	g.fault = "race"
	if r = g.report("recover"); r.Routes[0].Status != "blocked" || r.Routes[0].Reason == "" {
		t.Fatalf("no-rebind failure: %+v", r)
	}
	g.fault = ""
	// Keep the real /proc executable identity check. The mock launcher
	// publishes readiness and execs a short-lived stand-in for the bridge.
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(sleep, filepath.Join(g.home, "sw-emu-bridge")); err != nil {
		t.Fatal(err)
	}
	g.write("nohup", `#!/bin/bash
[[ $6 == --ready-file ]] || exit 5
echo 0.0.0.0:27183 >"$7"
exec sleep 20
`)
	r = g.report("recover", g.boot)
	if !*r.BridgeRunning || !*r.BridgeRestarted || len(r.Routes) != 3 || r.Routes[0].Status != "restored" || r.Routes[1].Status != "ok" || r.Routes[2].Status != "blocked" || r.Routes[2].Conflict == "" {
		t.Fatalf("recovery: %+v", r)
	}
	if e, err := decodeMobile(g.read("somewhere-emulators.json"), "demo", "status", "android"); err != nil || e.StreamPort == nil || *e.StreamPort != 27183 {
		t.Fatalf("publication: %+v %v", e, err)
	}
	if r = g.report("recover"); *r.BridgeRestarted || r.Routes[0].Status != "ok" {
		t.Fatalf("repeat recovery: %+v", r)
	}
	g.run("", "stop")
	if got := g.read("mappings"); got != "host tcp:3333 tcp:7777\nhost tcp:4444 tcp:8081\n" {
		t.Fatalf("stop changed foreign mappings: %s", got)
	}
	if _, err := os.Stat(filepath.Join(g.home, androidState+"routes.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("route state retained: %v", err)
	}
}
