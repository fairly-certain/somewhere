package cli

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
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

func TestMobileAndroidStaleFenceRecovery(t *testing.T) {
	// Spawn and reap a child so its PID is guaranteed dead (not reused within this test).
	dead := exec.Command("true")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	deadPID := dead.Process.Pid

	t.Run("dead-pid-auto-recovers", func(t *testing.T) {
		g := newAndroidGuest(t)
		if err := os.MkdirAll(filepath.Join(g.home, androidState), 0o700); err != nil {
			t.Fatal(err)
		}
		fence := filepath.Join(g.home, androidState+"control-fence.json")
		g.write(androidState+"control-fence.json", fmt.Sprintf(`{"controller":"human","boot_id":"boot-1","pid":%d}`, deadPID))
		r := g.report("liveness")
		if r.Controller != "agent" {
			t.Fatalf("expected agent after stale fence recovery, got %+v", r)
		}
		if _, err := os.Stat(fence); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale fence retained: %v", err)
		}
		// Also verify fence-check itself prunes a dead-PID fence and logs a warning.
		g.write(androidState+"control-fence.json", fmt.Sprintf(`{"controller":"human","boot_id":"boot-1","pid":%d}`, deadPID))
		cmd := exec.Command("bash", filepath.Join(g.home, "helper"), "fence-check")
		cmd.Env = []string{"HOME=" + g.home, "ANDROID_HOME=" + g.home, "XDG_RUNTIME_DIR=" + g.home, "PATH=" + g.home + ":" + os.Getenv("PATH"), "BOOT=" + g.boot, "FAULT="}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("fence-check failed for dead pid %d: %v (%s)", deadPID, err, stderr.String())
		}
		if !strings.Contains(stderr.String(), "warning") || !strings.Contains(stderr.String(), strconv.Itoa(deadPID)) {
			t.Fatalf("expected stale fence warning on stderr, got %q", stderr.String())
		}
	})

	t.Run("missing-pid-fails-closed", func(t *testing.T) {
		g := newAndroidGuest(t)
		if err := os.MkdirAll(filepath.Join(g.home, androidState), 0o700); err != nil {
			t.Fatal(err)
		}
		g.write(androidState+"control-fence.json", `{"controller":"human","boot_id":"boot-1"}`)
		g.run("human control active", "fence-check")
		r := g.report("liveness")
		if r.Controller != "human" {
			t.Fatalf("expected human controller, got %+v", r)
		}
	})

	t.Run("live-pid-fails-closed", func(t *testing.T) {
		g := newAndroidGuest(t)
		if err := os.MkdirAll(filepath.Join(g.home, androidState), 0o700); err != nil {
			t.Fatal(err)
		}
		g.write(androidState+"control-fence.json", fmt.Sprintf(`{"controller":"human","boot_id":"boot-1","pid":%d}`, os.Getpid()))
		g.run("human control active", "fence-check")
		r := g.report("liveness")
		if r.Controller != "human" {
			t.Fatalf("expected human controller for live pid, got %+v", r)
		}
	})

	t.Run("symlink-fails-closed", func(t *testing.T) {
		g := newAndroidGuest(t)
		target := filepath.Join(g.home, "real-fence.json")
		g.write("real-fence.json", fmt.Sprintf(`{"controller":"human","boot_id":"boot-1","pid":%d}`, deadPID))
		if err := os.MkdirAll(filepath.Join(g.home, androidState), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(g.home, androidState+"control-fence.json")); err != nil {
			t.Fatal(err)
		}
		g.run("human control active", "fence-check")
	})
}

const mockBridgeSrc = `package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

type route struct {
	RemotePort    int    ` + "`json:\"remote_port\"`" + `
	LocalPort     int    ` + "`json:\"local_port\"`" + `
	RelayPort     int    ` + "`json:\"relay_port\"`" + `
	BootID        string ` + "`json:\"boot_id\"`" + `
	Owner         string ` + "`json:\"owner\"`" + `
	ActiveStreams int    ` + "`json:\"active_streams\"`" + `
}

type state struct {
	NextRelay int     ` + "`json:\"next_relay\"`" + `
	Viewers   int     ` + "`json:\"viewers\"`" + `
	Routes    []route ` + "`json:\"routes\"`" + `
}

func main() {
	if len(os.Args) >= 4 && os.Args[1] == "ctl" {
		conn, err := net.Dial("unix", os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "%s\n", os.Args[3])
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(line)
		var resp struct{ OK bool ` + "`json:\"ok\"`" + ` }
		if err := json.Unmarshal([]byte(line), &resp); err != nil || !resp.OK {
			os.Exit(1)
		}
		return
	}
	var readyFile, ctrlSock, listenAddr string
	for i := 1; i+1 < len(os.Args); i++ {
		switch os.Args[i] {
		case "--ready-file":
			readyFile = os.Args[i+1]
		case "--control-socket":
			ctrlSock = os.Args[i+1]
		case "--listen":
			listenAddr = os.Args[i+1]
		case "--serial", "--dir", "--state-file":
			i++
		}
	}
	if listenAddr == "" {
		listenAddr = "0.0.0.0:27183"
	}
	if readyFile == "" {
		fmt.Fprintln(os.Stderr, "missing --ready-file")
		os.Exit(2)
	}
	if ctrlSock == "" {
		home := os.Getenv("HOME")
		if home == "" {
			var err error
			home, err = os.UserHomeDir()
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
		}
		ctrlSock = filepath.Join(home, ".local", "state", "sw-android", "bridge.ctrl.sock")
	}
	if err := os.MkdirAll(filepath.Dir(ctrlSock), 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if b, err := json.Marshal(os.Args[1:]); err == nil {
		_ = os.WriteFile(filepath.Join(filepath.Dir(ctrlSock), "mock-bridge-argv.json"), b, 0o600)
	}
	statePath := filepath.Join(filepath.Dir(ctrlSock), "mock-bridge-state.json")
	var mu sync.Mutex
	load := func() state {
		var s state
		if b, err := os.ReadFile(statePath); err == nil {
			_ = json.Unmarshal(b, &s)
		}
		if s.NextRelay == 0 {
			s.NextRelay = 31000
		}
		if s.Routes == nil {
			s.Routes = []route{}
		}
		return s
	}
	save := func(s state) {
		b, _ := json.Marshal(s)
		_ = os.WriteFile(statePath, b, 0o600)
	}
	_ = os.Remove(ctrlSock)
	ln, err := net.Listen("unix", ctrlSock)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer ln.Close()
	if err := os.WriteFile(readyFile, []byte(listenAddr+"\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		_ = ln.Close()
		os.Exit(0)
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			line, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil {
				return
			}
			var req struct {
				Cmd        string ` + "`json:\"cmd\"`" + `
				RemotePort int    ` + "`json:\"remote_port\"`" + `
				LocalPort  int    ` + "`json:\"local_port\"`" + `
				BootID     string ` + "`json:\"boot_id\"`" + `
				Owner      string ` + "`json:\"owner\"`" + `
			}
			if err := json.Unmarshal([]byte(line), &req); err != nil {
				_ = json.NewEncoder(conn).Encode(map[string]any{"ok": false, "error": err.Error()})
				return
			}
			mu.Lock()
			defer mu.Unlock()
			s := load()
			switch req.Cmd {
			case "route_add":
				relay := s.NextRelay
				s.NextRelay++
				out := []route{}
				for _, r := range s.Routes {
					if r.RemotePort != req.RemotePort {
						out = append(out, r)
					}
				}
				out = append(out, route{RemotePort: req.RemotePort, LocalPort: req.LocalPort, RelayPort: relay, BootID: req.BootID, Owner: req.Owner, ActiveStreams: 2})
				s.Routes = out
				save(s)
				_ = json.NewEncoder(conn).Encode(map[string]any{"ok": true, "remote_port": req.RemotePort, "local_port": req.LocalPort, "relay_port": relay})
			case "route_revoke":
				aborted := 0
				out := []route{}
				for _, r := range s.Routes {
					if r.RemotePort == req.RemotePort {
						aborted += r.ActiveStreams
					} else {
						out = append(out, r)
					}
				}
				s.Routes = out
				save(s)
				_ = json.NewEncoder(conn).Encode(map[string]any{"ok": true, "remote_port": req.RemotePort, "aborted_streams": aborted})
			case "route_revoke_all":
				aborted := 0
				for _, r := range s.Routes {
					aborted += r.ActiveStreams
				}
				s.Routes = []route{}
				save(s)
				_ = json.NewEncoder(conn).Encode(map[string]any{"ok": true, "aborted_streams": aborted})
			case "route_list":
				if fault, err := os.ReadFile(filepath.Join(filepath.Dir(ctrlSock), "mock-bridge-fault")); err == nil && strings.TrimSpace(string(fault)) == "route_list_fail" {
					_ = json.NewEncoder(conn).Encode(map[string]any{"ok": false, "error": "injected route_list failure"})
					return
				}
				_ = json.NewEncoder(conn).Encode(map[string]any{"ok": true, "routes": s.Routes})
			case "revoke_viewers":
				aborted := s.Viewers
				s.Viewers = 0
				save(s)
				if fault, err := os.ReadFile(filepath.Join(filepath.Dir(ctrlSock), "mock-bridge-fault")); err != nil || strings.TrimSpace(string(fault)) != "keep_fence" {
					_ = os.Remove(filepath.Join(filepath.Dir(ctrlSock), "control-fence.json"))
				}
				_ = json.NewEncoder(conn).Encode(map[string]any{"ok": true, "aborted_streams": aborted})
			default:
				_ = json.NewEncoder(conn).Encode(map[string]any{"ok": false, "error": "unknown cmd"})
			}
		}(c)
	}
}
`

func TestMobileAndroidBridgeControlAndRevoke(t *testing.T) {
	g := newAndroidGuest(t)
	src := filepath.Join(g.home, "mock_bridge.go")
	bin := filepath.Join(g.home, "sw-emu-bridge")
	g.write("mock_bridge.go", mockBridgeSrc)
	build := exec.Command("go", "build", "-o", bin, src)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build mock bridge: %v\n%s", err, out)
	}

	// Start the mock bridge via recover so start_bridge launches it without --control-socket.
	r := g.report("recover", g.boot)
	t.Cleanup(func() {
		pidBytes, err := os.ReadFile(filepath.Join(g.home, androidState+"bridge.pid"))
		if err != nil {
			return
		}
		if pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes))); err == nil {
			if proc, err := os.FindProcess(pid); err == nil {
				_ = proc.Kill()
			}
		}
	})
	if r.BridgeRunning == nil || !*r.BridgeRunning || r.BridgeRestarted == nil || !*r.BridgeRestarted {
		t.Fatalf("expected bridge started by recover: %+v", r)
	}
	pidStr := strings.TrimSpace(g.read(androidState + "bridge.pid"))
	if cmdline, err := os.ReadFile("/proc/" + pidStr + "/cmdline"); err == nil && strings.Contains(string(cmdline), "--control-socket") {
		t.Fatalf("start_bridge unexpectedly passed --control-socket: %q", cmdline)
	}
	ctrlSock := filepath.Join(g.home, androidState+"bridge.ctrl.sock")
	if info, err := os.Stat(ctrlSock); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected control socket %s: %v %v", ctrlSock, info, err)
	}

	// route-add allocates relay_port and binds adb reverse to it.
	r = g.report("route-add", "8081", "8888", g.boot, "demo")
	if len(r.Routes) != 1 || r.Routes[0].RelayPort != 31000 || !r.Routes[0].Active || r.Routes[0].Status != "ok" {
		t.Fatalf("route-add with relay: %+v", r)
	}
	if got := g.read("mappings"); got != "host tcp:8081 tcp:31000\n" {
		t.Fatalf("expected relay mapping, got %q", got)
	}

	// Idempotent repeat route-add keeps the same relay_port without re-allocating.
	r = g.report("route-add", "8081", "8888", g.boot, "demo")
	if len(r.Routes) != 1 || r.Routes[0].RelayPort != 31000 {
		t.Fatalf("repeat route-add changed relay: %+v", r)
	}

	// liveness verifies relay_port against route_list.
	r = g.report("liveness")
	if len(r.Routes) != 1 || r.Routes[0].Status != "ok" || !r.Routes[0].Active {
		t.Fatalf("liveness with relay: %+v", r)
	}

	// Simulate relay vanishing on the bridge -> liveness reports blocked/relay missing.
	bridgeStateFile := filepath.Join(g.home, androidState+"mock-bridge-state.json")
	g.write(androidState+"mock-bridge-state.json", `{"next_relay":31001,"viewers":3,"routes":[]}`)
	r = g.report("liveness")
	if len(r.Routes) != 1 || r.Routes[0].Active || r.Routes[0].Status != "blocked" || r.Routes[0].Reason != "relay missing" {
		t.Fatalf("expected relay missing: %+v", r)
	}

	// recover re-allocates a new relay_port, rebinds adb reverse, and persists routes.json.
	r = g.report("recover", g.boot)
	if len(r.Routes) != 1 || r.Routes[0].Status != "restored" || r.Routes[0].RelayPort != 31001 {
		t.Fatalf("expected relay restored at 31001: %+v", r)
	}
	if got := g.read("mappings"); got != "host tcp:8081 tcp:31001\n" {
		t.Fatalf("expected updated relay mapping, got %q", got)
	}
	if !strings.Contains(g.read(androidState+"routes.json"), `"relay_port":31001`) {
		t.Fatalf("routes.json missing updated relay_port: %s", g.read(androidState+"routes.json"))
	}

	// route-remove revokes the relay, aborts active streams, and reports aborted_streams.
	r = g.report("route-remove", "8081", g.boot)
	if len(r.Routes) != 1 || r.Routes[0].Active || r.Routes[0].Status != "removed" || r.Routes[0].AbortedStreams == nil || *r.Routes[0].AbortedStreams != 2 {
		t.Fatalf("route-remove aborted_streams: %+v", r)
	}
	if got := g.read("mappings"); got != "" {
		t.Fatalf("expected mapping removed, got %q", got)
	}

	// Add another route, install a live human control fence, and seed viewers.
	r = g.report("route-add", "9090", "9999", g.boot, "demo")
	if len(r.Routes) != 1 || r.Routes[0].RelayPort != 31002 {
		t.Fatalf("second route-add: %+v", r)
	}
	g.write(androidState+"mock-bridge-state.json", `{"next_relay":31003,"viewers":3,"routes":[{"remote_port":9090,"local_port":9999,"relay_port":31002,"boot_id":"boot-1","owner":"demo","active_streams":4}]}`)
	g.write(androidState+"control-fence.json", fmt.Sprintf(`{"controller":"human","boot_id":"boot-1","pid":%d}`, os.Getpid()))
	// Double-check the fence blocks normal commands before revoke.
	g.run("human control active", "fence-check")

	// Ensure the seeded bridge state file is present before revoke.
	if _, err := os.Stat(bridgeStateFile); err != nil {
		t.Fatal(err)
	}

	// Seed installed app metadata before revoke and verify revoke preserves it.
	apkDigest := sha256HexBytes([]byte("demo-apk"))
	g.write("installed", apkDigest+"  /data/app/base.apk\n")
	g.write("somewhere-emulators.json", fmt.Sprintf(`[{"id":"emu-5554","platform":"android","serial":"emulator-5554","boot_id":"%s","state":"ready","headless":true,"controller":"agent","adb_port":5555,"stream_port":27183,"app_package":"com.demo","apk_sha256":"%s","js_revision":"js-rev-42","updated_at":"2026-01-01T00:00:00Z"}]`+"\n", g.boot, apkDigest))

	// revoke bypasses fence_check, aborts viewers + streams, clears routes.json to [], and returns controller.
	r = g.report("revoke", g.boot)
	if r.AbortedViewers == nil || *r.AbortedViewers != 3 || r.AbortedStreams == nil || *r.AbortedStreams != 4 || r.Controller != "agent" || len(r.Routes) != 0 {
		t.Fatalf("revoke report: %+v", r)
	}
	if got := strings.TrimSpace(g.read(androidState + "routes.json")); got != "[]" {
		t.Fatalf("expected routes.json cleared to [], got %q", got)
	}
	if got := g.read("mappings"); got != "" {
		t.Fatalf("expected mappings cleared by revoke, got %q", got)
	}
	var published []struct {
		AppPackage string `json:"app_package"`
		APKSHA256  string `json:"apk_sha256"`
		JSRevision string `json:"js_revision"`
	}
	if err := json.Unmarshal([]byte(g.read("somewhere-emulators.json")), &published); err != nil || len(published) != 1 {
		t.Fatalf("decode somewhere-emulators.json after revoke: %v (%s)", err, g.read("somewhere-emulators.json"))
	}
	if published[0].AppPackage != "com.demo" || published[0].APKSHA256 != apkDigest || published[0].JSRevision != "js-rev-42" {
		t.Fatalf("revoke erased app metadata: %+v", published[0])
	}
}

func TestMobileAndroidRouteListErr(t *testing.T) {
	g := newAndroidGuest(t)
	src := filepath.Join(g.home, "mock_bridge.go")
	bin := filepath.Join(g.home, "sw-emu-bridge")
	g.write("mock_bridge.go", mockBridgeSrc)
	build := exec.Command("go", "build", "-o", bin, src)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build mock bridge: %v\n%s", err, out)
	}
	g.report("recover", g.boot)
	t.Cleanup(func() {
		pidBytes, err := os.ReadFile(filepath.Join(g.home, androidState+"bridge.pid"))
		if err != nil {
			return
		}
		if pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes))); err == nil {
			if proc, err := os.FindProcess(pid); err == nil {
				_ = proc.Kill()
			}
		}
	})
	r := g.report("route-add", "8081", "8888", g.boot, "demo")
	if len(r.Routes) != 1 || r.Routes[0].RelayPort != 31000 {
		t.Fatalf("route-add: %+v", r)
	}
	g.write("calls", "")
	g.write(androidState+"mock-bridge-fault", "route_list_fail\n")

	r = g.report("liveness")
	if len(r.Routes) != 1 || r.Routes[0].Active || r.Routes[0].Status != "blocked" || r.Routes[0].Reason != "relay status unavailable" {
		t.Fatalf("liveness with failed route_list: %+v", r)
	}

	r = g.report("recover", g.boot)
	if len(r.Routes) != 1 || r.Routes[0].Active || r.Routes[0].Status != "blocked" || r.Routes[0].Reason != "relay status unavailable" {
		t.Fatalf("recover with failed route_list: %+v", r)
	}
	if got := g.read("mappings"); got != "host tcp:8081 tcp:31000\n" {
		t.Fatalf("recover destroyed working mapping on route_list failure: %q", got)
	}
	if strings.Contains(g.read("calls"), "reverse --remove") {
		t.Fatalf("unexpected reverse --remove on route_list failure: %s", g.read("calls"))
	}
}

func TestMobileAndroidPartialRecover(t *testing.T) {
	g := newAndroidGuest(t)
	src := filepath.Join(g.home, "mock_bridge.go")
	bin := filepath.Join(g.home, "sw-emu-bridge")
	g.write("mock_bridge.go", mockBridgeSrc)
	build := exec.Command("go", "build", "-o", bin, src)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build mock bridge: %v\n%s", err, out)
	}
	g.report("recover", g.boot)
	t.Cleanup(func() {
		pidBytes, err := os.ReadFile(filepath.Join(g.home, androidState+"bridge.pid"))
		if err != nil {
			return
		}
		if pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes))); err == nil {
			if proc, err := os.FindProcess(pid); err == nil {
				_ = proc.Kill()
			}
		}
	})
	g.report("route-add", "8081", "8888", g.boot, "demo")
	g.report("route-add", "9090", "9999", g.boot, "demo")
	// Drop both relays from bridge state so recover must replace both.
	g.write(androidState+"mock-bridge-state.json", `{"next_relay":31002,"viewers":0,"routes":[]}`)

	// Wrap adb so that right after route #1 (tcp:8081) is rebound, the device reboots
	// and route #2 (tcp:9090) fails mid-recover.
	adbPath := filepath.Join(g.home, "adb")
	adbOrig := filepath.Join(g.home, "adb.orig")
	if err := os.Rename(adbPath, adbOrig); err != nil {
		t.Fatal(err)
	}
	g.write("adb", `#!/bin/bash
"$HOME/adb.orig" "$@"
rc=$?
if [[ $rc -eq 0 && $* == *"reverse --no-rebind tcp:8081 "* ]]; then
    touch "$HOME/rebooted"
fi
exit $rc
`)

	g.run("boot changed", "recover", g.boot)
	var saved []struct {
		RemotePort int `json:"remote_port"`
		RelayPort  int `json:"relay_port"`
	}
	if err := json.Unmarshal([]byte(g.read(androidState+"routes.json")), &saved); err != nil {
		t.Fatalf("decode routes.json: %v", err)
	}
	byPort := map[int]int{}
	for _, s := range saved {
		byPort[s.RemotePort] = s.RelayPort
	}
	if byPort[8081] != 31002 {
		t.Fatalf("expected route 8081 new relay_port 31002 persisted before route 9090 failed, got %+v", saved)
	}
	if byPort[9090] != 31001 {
		t.Fatalf("expected route 9090 to retain original relay_port 31001, got %+v", saved)
	}
}

func TestMobileAndroidDeadRelayBlockedWithoutBridge(t *testing.T) {
	g := newAndroidGuest(t)
	if err := os.MkdirAll(filepath.Join(g.home, androidState), 0o700); err != nil {
		t.Fatal(err)
	}
	g.write(androidState+"routes.json", `[{"remote_port":8081,"local_port":8888,"relay_port":31000,"boot_id":"boot-1","owner":"demo","updated_at":"2026-01-01T00:00:00Z"}]`+"\n")
	g.write("mappings", "host tcp:8081 tcp:31000\n")

	r := g.report("liveness")
	if len(r.Routes) != 1 || r.Routes[0].Active || r.Routes[0].Status != "blocked" || r.Routes[0].Reason != "bridge unavailable" {
		t.Fatalf("expected blocked/bridge unavailable with no bridge running, got %+v", r)
	}
	// recover with no bridge binary installed falls back to direct local_port and clears relay_port.
	r = g.report("recover", g.boot)
	if len(r.Routes) != 1 || !r.Routes[0].Active || r.Routes[0].Status != "restored" || r.Routes[0].RelayPort != 0 {
		t.Fatalf("expected fallback to direct route on recover without bridge, got %+v", r)
	}
	if got := g.read("mappings"); got != "host tcp:8081 tcp:8888\n" {
		t.Fatalf("expected direct mapping after fallback, got %q", got)
	}
	if strings.Contains(g.read(androidState+"routes.json"), "relay_port") {
		t.Fatalf("expected relay_port cleared from routes.json, got %s", g.read(androidState+"routes.json"))
	}
}

func buildMockBridge(t *testing.T, g *androidGuest) {
	t.Helper()
	src := filepath.Join(g.home, "mock_bridge.go")
	bin := filepath.Join(g.home, "sw-emu-bridge")
	g.write("mock_bridge.go", mockBridgeSrc)
	build := exec.Command("go", "build", "-o", bin, src)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build mock bridge: %v\n%s", err, out)
	}
}

func TestMobileAndroidRouteAddErr(t *testing.T) {
	// Case A: bridge unavailable with an existing relay_port fails closed on repeat route-add.
	g := newAndroidGuest(t)
	if err := os.MkdirAll(filepath.Join(g.home, androidState), 0o700); err != nil {
		t.Fatal(err)
	}
	g.write(androidState+"routes.json", `[{"remote_port":8081,"local_port":8888,"relay_port":31000,"boot_id":"boot-1","owner":"demo","updated_at":"2026-01-01T00:00:00Z"}]`+"\n")
	g.write("mappings", "host tcp:8081 tcp:31000\n")
	g.run("bridge unavailable for relay route", "route-add", "8081", "8888", g.boot, "demo")
	if got := g.read("mappings"); got != "host tcp:8081 tcp:31000\n" {
		t.Fatalf("expected mapping preserved, got %q", got)
	}

	// Case B: transient route_list failure on repeat route-add fails closed and preserves mapping.
	g2 := newAndroidGuest(t)
	buildMockBridge(t, g2)
	g2.report("recover", g2.boot)
	t.Cleanup(func() {
		pidBytes, err := os.ReadFile(filepath.Join(g2.home, androidState+"bridge.pid"))
		if err != nil {
			return
		}
		if pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes))); err == nil {
			if proc, err := os.FindProcess(pid); err == nil {
				_ = proc.Kill()
			}
		}
	})
	g2.report("route-add", "8081", "8888", g2.boot, "demo")
	g2.write("calls", "")
	g2.write(androidState+"mock-bridge-fault", "route_list_fail\n")
	g2.run("cannot query bridge relay status", "route-add", "8081", "8888", g2.boot, "demo")
	if got := g2.read("mappings"); got != "host tcp:8081 tcp:31000\n" {
		t.Fatalf("repeat route-add destroyed working mapping on route_list error: %q", got)
	}
	if strings.Contains(g2.read("calls"), "reverse --remove") {
		t.Fatalf("repeat route-add must not remove mapping on route_list error: %s", g2.read("calls"))
	}
}

func TestMobileAndroidRevokeAdbErr(t *testing.T) {
	g := newAndroidGuest(t)
	buildMockBridge(t, g)
	g.report("recover", g.boot)
	t.Cleanup(func() {
		pidBytes, err := os.ReadFile(filepath.Join(g.home, androidState+"bridge.pid"))
		if err != nil {
			return
		}
		if pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes))); err == nil {
			if proc, err := os.FindProcess(pid); err == nil {
				_ = proc.Kill()
			}
		}
	})
	g.report("route-add", "8081", "8888", g.boot, "demo")
	bridgePID := strings.TrimSpace(g.read(androidState + "bridge.pid"))
	g.write(androidState+"control-fence.json", fmt.Sprintf(`{"controller":"human","boot_id":"boot-1","pid":%s}`, bridgePID))
	// Publish controller=human first so we prove revoke flips it back to agent.
	g.run("", "status")
	var pre []struct {
		Controller string `json:"controller"`
	}
	if err := json.Unmarshal([]byte(g.read("somewhere-emulators.json")), &pre); err != nil || len(pre) != 1 || pre[0].Controller != "human" {
		t.Fatalf("expected seeded controller=human, got %s (%v)", g.read("somewhere-emulators.json"), err)
	}
	// Leave fence removal to sw-android-emu.sh (matching real sw-emu-bridge blocked on $dir/lock).
	g.write(androidState+"mock-bridge-fault", "keep_fence\n")
	g.write(androidState+"mock-bridge-state.json", `{"next_relay":31001,"viewers":2,"routes":[{"remote_port":8081,"local_port":8888,"relay_port":31000,"boot_id":"boot-1","owner":"demo","active_streams":3}]}`)

	// Inject adb reverse --list failure during revoke.
	g.fault = "list"
	g.run("cannot list reverse mappings", "revoke", g.boot)

	// Even though ADB failed, bridge streams & fence must be revoked and published controller must be "agent".
	if _, err := os.Stat(filepath.Join(g.home, androidState+"control-fence.json")); !os.IsNotExist(err) {
		t.Fatalf("expected helper to remove bridge-owned control-fence.json despite ADB failure: %v", err)
	}
	var bState struct {
		Viewers int               `json:"viewers"`
		Routes  []json.RawMessage `json:"routes"`
	}
	if err := json.Unmarshal([]byte(g.read(androidState+"mock-bridge-state.json")), &bState); err != nil {
		t.Fatalf("decode bridge state: %v", err)
	}
	if bState.Viewers != 0 || len(bState.Routes) != 0 {
		t.Fatalf("expected bridge viewers & routes revoked despite ADB failure, got %+v", bState)
	}
	var emus []struct {
		Controller string `json:"controller"`
	}
	if err := json.Unmarshal([]byte(g.read("somewhere-emulators.json")), &emus); err != nil || len(emus) != 1 || emus[0].Controller != "agent" {
		t.Fatalf("expected published controller=agent despite ADB failure, got %s (%v)", g.read("somewhere-emulators.json"), err)
	}
}

func (g *androidGuest) runWithEnv(wantError string, extraEnv []string, args ...string) []byte {
	g.t.Helper()
	cmd := exec.Command("bash", append([]string{filepath.Join(g.home, "helper")}, args...)...)
	cmd.Env = []string{"HOME=" + g.home, "ANDROID_HOME=" + g.home, "XDG_RUNTIME_DIR=" + g.home, "PATH=" + g.home + ":" + os.Getenv("PATH"), "BOOT=" + g.boot, "FAULT=" + g.fault}
	cmd.Env = append(cmd.Env, "SW_ANDROID_RECOVER_TIMEOUT_SECONDS="+g.recoverTimeout)
	cmd.Env = append(cmd.Env, extraEnv...)
	out, err := cmd.Output()
	var exit *exec.ExitError
	if wantError != "" {
		if !errors.As(err, &exit) || !bytes.Contains(exit.Stderr, []byte(wantError)) {
			var stderr []byte
			if exit != nil {
				stderr = exit.Stderr
			}
			g.t.Fatalf("%v (env=%v): expected %q, got %v (stdout=%q stderr=%q)", args, extraEnv, wantError, err, out, stderr)
		}
	} else if errors.As(err, &exit) {
		g.t.Fatalf("%v (env=%v): %s (%v)", args, extraEnv, exit.Stderr, err)
	} else if err != nil {
		g.t.Fatal(err)
	}
	return out
}

func TestMobileAndroidCapacityAndRAMGate(t *testing.T) {
	g := newAndroidGuest(t)
	meminfo := filepath.Join(g.home, "meminfo")
	g.write("meminfo", "MemTotal:       16777216 kB\nMemAvailable:    4194304 kB\n") // 4096 MiB
	env := []string{"SW_ANDROID_MEMINFO_FILE=" + meminfo}

	type capacityReport struct {
		AvailableMiB        int    `json:"available_mib"`
		PendingReservedMiB  int    `json:"pending_reserved_mib"`
		ReserveMiB          int    `json:"reserve_mib"`
		PerEmuMiB           int    `json:"per_emu_mib"`
		Requested           int    `json:"requested"`
		MaxFit              int    `json:"max_fit"`
		Fits                bool   `json:"fits"`
		QuickBootFileBacked bool   `json:"quick_boot_file_backed"`
		Slot                int    `json:"slot"`
		Serial              string `json:"serial"`
		Port                int    `json:"port"`
		ADBPort             int    `json:"adb_port"`
		BridgePort          int    `json:"bridge_port"`
	}

	// fits=true and quick_boot_file_backed=false before ram.img exists.
	out := g.runWithEnv("", env, "capacity", "--count", "3", "--ram-mib", "1024", "--reserve-mib", "768")
	var capRep capacityReport
	if err := json.Unmarshal(out, &capRep); err != nil {
		t.Fatalf("decode capacity: %v (%s)", err, out)
	}
	if capRep.AvailableMiB != 4096 || capRep.PendingReservedMiB != 0 || capRep.ReserveMiB != 768 || capRep.PerEmuMiB != 1024 ||
		capRep.Requested != 3 || capRep.MaxFit != 3 || !capRep.Fits || capRep.QuickBootFileBacked ||
		capRep.Slot != 0 || capRep.Serial != "emulator-5554" || capRep.Port != 5554 || capRep.ADBPort != 5555 || capRep.BridgePort != 27183 {
		t.Fatalf("unexpected capacity report: %+v", capRep)
	}
	// capacity is read-only and must not create state dir or lock file.
	if _, err := os.Stat(filepath.Join(g.home, androidState+"lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("capacity unexpectedly created lock file: %v", err)
	}

	// fits=false when requesting more than max_fit.
	out = g.runWithEnv("", env, "capacity", "--count", "4", "--ram-mib", "1024", "--reserve-mib", "768")
	if err := json.Unmarshal(out, &capRep); err != nil || capRep.Fits || capRep.MaxFit != 3 {
		t.Fatalf("expected fits=false max_fit=3, got %+v err=%v", capRep, err)
	}

	// Empty (0-byte) ram.img is NOT reported as quick_boot_file_backed; non-empty ram.img is.
	avdHome := filepath.Join(g.home, "avds")
	ramImg := filepath.Join(avdHome, "sw-android-15.avd", "snapshots", "default_boot", "ram.img")
	if err := os.MkdirAll(filepath.Dir(ramImg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ramImg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	envWithAVD := append(slices.Clone(env), "ANDROID_AVD_HOME="+avdHome)
	out = g.runWithEnv("", envWithAVD, "capacity", "--count", "1")
	if err := json.Unmarshal(out, &capRep); err != nil || capRep.QuickBootFileBacked {
		t.Fatalf("expected empty ram.img quick_boot_file_backed=false, got %+v err=%v", capRep, err)
	}
	if err := os.WriteFile(ramImg, []byte("snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	out = g.runWithEnv("", envWithAVD, "capacity", "--count", "1")
	if err := json.Unmarshal(out, &capRep); err != nil || !capRep.QuickBootFileBacked {
		t.Fatalf("expected quick_boot_file_backed=true, got %+v err=%v", capRep, err)
	}
	// status also publishes quick_boot_file_backed in emulators.json.
	statusOut := g.runWithEnv("", envWithAVD, "status")
	var statusRows []struct {
		QuickBootFileBacked bool `json:"quick_boot_file_backed"`
	}
	if err := json.Unmarshal(statusOut, &statusRows); err != nil || len(statusRows) != 1 || !statusRows[0].QuickBootFileBacked {
		t.Fatalf("expected status quick_boot_file_backed=true, got %s err=%v", statusOut, err)
	}

	// Invalid integer/bound/flag inputs fail loudly.
	g.runWithEnv("positive integer", env, "capacity", "--count", "0")
	g.runWithEnv("between 1 and 1048576 MiB", env, "capacity", "--ram-mib", "abc")
	g.runWithEnv("between 1 and 1048576 MiB", env, "capacity", "--reserve-mib", "0")
	g.runWithEnv("between 1 and 1048576 MiB", env, "capacity", "--ram-mib", "1048577")
	g.runWithEnv("between 1 and 1048576 MiB", env, "capacity", "--reserve-mib", "1048577")
	g.runWithEnv("SW_ANDROID_RESERVE_MIB", append(slices.Clone(env), "SW_ANDROID_RESERVE_MIB=0"), "capacity")
	g.runWithEnv("SW_ANDROID_EMU_RAM_MIB", append(slices.Clone(env), "SW_ANDROID_EMU_RAM_MIB=-5"), "capacity")

	// start refuses before touching /dev/kvm or emulator when MemAvailable < guest + reserve.
	g.write("adb", "#!/bin/bash\necho offline\n")
	g.write("meminfo", "MemAvailable:    1024000 kB\n") // 1000 MiB < 1024 + 768 = 1792 MiB
	g.write("emulator", "#!/bin/bash\ntouch \"$HOME/emu-called\"\nexit 9\n")
	g.runWithEnv("insufficient host RAM: available 1000 MiB (pending reserved 0 MiB, effective 1000 MiB) < required 1792 MiB (guest 1024 MiB + reserve 768 MiB)", env, "start")
	if _, err := os.Stat(filepath.Join(g.home, "emu-called")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("start invoked emulator despite insufficient RAM")
	}

	// SW_ANDROID_SKIP_RAM_CHECK=1 bypasses the RAM gate and reaches the /dev/kvm check
	// (newAndroidGuest rewrites /dev/kvm to <home>/missing-kvm in the test copy).
	g.runWithEnv("missing-kvm required; enable nested KVM", append(slices.Clone(env), "SW_ANDROID_SKIP_RAM_CHECK=1"), "start")

	// Verify disposable mode passes -read-only (and -memory only when explicitly set) while default omits -read-only.
	rawScript, err := assets.ProvisionBundle.ReadFile("provision/guest/sw-android-emu.sh")
	if err != nil {
		t.Fatal(err)
	}
	// Replace /dev/kvm with /dev/null (a real writable character device) to capture emulator argv.
	if info, statErr := os.Stat("/dev/null"); statErr == nil && info.Mode()&os.ModeCharDevice != 0 {
		g.write("helper-kvm", strings.NewReplacer("/run/somewhere", g.home+"/missing-run", "/usr/local/bin/sw-emu-bridge", g.home+"/sw-emu-bridge", "/dev/kvm", "/dev/null").Replace(string(rawScript)))
		g.write("emulator", `#!/bin/bash
if [[ ${1:-} == -accel-check ]]; then exit 0; fi
printf '%s\n' "$*" >"$HOME/emu-args"
sleep 0.2
`)
		g.write("adb", `#!/bin/bash
set -eu
[[ $1 == -s && $2 == emulator-5554 ]]
shift 2
if flock -n "$HOME/.local/state/sw-android/lock" true; then exit 90; fi
case "$*" in
    get-state)
        if [[ -f $HOME/.local/state/sw-android/pid ]]; then
            for _ in {1..50}; do
                [[ -f $HOME/emu-args ]] && break
                sleep 0.02
            done
        fi
        if [[ -f $HOME/emu-args ]]; then echo device; else echo offline; fi ;;
    "emu avd name") echo sw-android-15 ;;
    "shell getprop sys.boot_id") echo "$BOOT" ;;
    "shell getprop sys.boot_completed") echo 1 ;;
    "shell pm path android") echo "package:/system/framework/framework-res.apk" ;;
    *) exit 5 ;;
esac
`)
		g.write("meminfo", "MemAvailable:    8388608 kB\n")
		runKVM := func(extraEnv ...string) string {
			g.t.Helper()
			_ = os.Remove(filepath.Join(g.home, "emu-args"))
			_ = os.Remove(filepath.Join(g.home, androidState+"pid"))
			cmd := exec.Command("bash", filepath.Join(g.home, "helper-kvm"), "start")
			cmd.Env = []string{"HOME=" + g.home, "ANDROID_HOME=" + g.home, "XDG_RUNTIME_DIR=" + g.home, "PATH=" + g.home + ":" + os.Getenv("PATH"), "BOOT=" + g.boot, "FAULT="}
			cmd.Env = append(cmd.Env, extraEnv...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("helper-kvm start (%v): %v\n%s", extraEnv, err, out)
			}
			return strings.TrimSpace(g.read("emu-args"))
		}
		defaultArgs := runKVM("SW_ANDROID_MEMINFO_FILE=" + meminfo)
		if strings.Contains(defaultArgs, "-read-only") || strings.Contains(defaultArgs, "-memory") {
			t.Fatalf("default start must omit -read-only and -memory, got %q", defaultArgs)
		}
		dispNoMemArgs := runKVM("SW_ANDROID_MEMINFO_FILE="+meminfo, "SW_ANDROID_DISPOSABLE=1")
		if !strings.Contains(dispNoMemArgs, "-read-only") || !strings.Contains(dispNoMemArgs, "-memory 1024") {
			t.Fatalf("disposable start must pass -read-only and -memory 1024, got %q", dispNoMemArgs)
		}
		dispArgs := runKVM("SW_ANDROID_MEMINFO_FILE="+meminfo, "SW_ANDROID_DISPOSABLE=1", "SW_ANDROID_EMU_RAM_MIB=1536")
		if !strings.Contains(dispArgs, "-read-only") || !strings.Contains(dispArgs, "-memory 1536") {
			t.Fatalf("disposable start missing -read-only or -memory 1536, got %q", dispArgs)
		}
	}
}

func TestMobileAndroidSlotIsolation(t *testing.T) {
	g := newAndroidGuest(t)
	// Multi-slot mock adb verifies each slot gets its own serial and per-slot lock.
	g.write("adb", `#!/bin/bash
set -eu
[[ $1 == -s ]]
serial=$2
shift 2
case "$serial" in
    emulator-5554) lock="$HOME/.local/state/sw-android/lock" ;;
    emulator-5556) lock="$HOME/.local/state/sw-android/slot-1/lock" ;;
    emulator-5586) lock="$HOME/.local/state/sw-android/slot-16/lock" ;;
    *) exit 91 ;;
esac
if flock -n "$lock" true; then exit 90; fi
case "$*" in
    get-state) echo device ;;
    "emu avd name") echo sw-android-15 ;;
    "shell getprop sys.boot_id") echo "$BOOT" ;;
    "shell getprop sys.boot_completed") echo 1 ;;
    "shell pm path android") echo "package:/system/framework/framework-res.apk" ;;
    "shell pm path com.slot0") [[ $serial == emulator-5554 ]] && echo "package:/data/app/slot0.apk" ;;
    "shell sha256sum /data/app/slot0.apk") [[ $serial == emulator-5554 ]] && echo "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  /data/app/slot0.apk" ;;
    "reverse --list") touch "$HOME/map-$serial"; cat "$HOME/map-$serial" ;;
    "reverse --no-rebind "*) echo "host $3 $4" >>"$HOME/map-$serial"; echo "$3" ;;
    "reverse --remove "*) sed -i "\\| $3 |d" "$HOME/map-$serial" ;;
    *) exit 5 ;;
esac
`)

	// Reject invalid slot values.
	for _, bad := range []string{"-1", "64", "01", "abc"} {
		g.runWithEnv("SW_ANDROID_SLOT must be an integer between 0 and 63", []string{"SW_ANDROID_SLOT=" + bad}, "capacity")
	}

	// Verify slot 0, slot 1, and slot 16 port/bridge mapping via capacity.
	for _, tt := range []struct {
		slot       string
		serial     string
		port       int
		adbPort    int
		bridgePort int
	}{
		{"0", "emulator-5554", 5554, 5555, 27183},
		{"1", "emulator-5556", 5556, 5557, 27184},
		{"16", "emulator-5586", 5586, 5587, 27199},
	} {
		g.write("meminfo", "MemAvailable:    8388608 kB\n")
		out := g.runWithEnv("", []string{"SW_ANDROID_SLOT=" + tt.slot, "SW_ANDROID_MEMINFO_FILE=" + filepath.Join(g.home, "meminfo")}, "capacity")
		var rep struct {
			Serial     string `json:"serial"`
			Port       int    `json:"port"`
			ADBPort    int    `json:"adb_port"`
			BridgePort int    `json:"bridge_port"`
		}
		if err := json.Unmarshal(out, &rep); err != nil {
			t.Fatalf("slot %s capacity decode: %v", tt.slot, err)
		}
		if rep.Serial != tt.serial || rep.Port != tt.port || rep.ADBPort != tt.adbPort || rep.BridgePort != tt.bridgePort {
			t.Fatalf("slot %s capacity mismatch: %+v", tt.slot, rep)
		}
	}

	// Seed slot 0 with app metadata and a human control fence, then verify slot 1 and slot 16 remain isolated.
	g.write("somewhere-emulators.json", `[{"id":"emu-5554","platform":"android","serial":"emulator-5554","boot_id":"boot-1","state":"ready","headless":true,"controller":"agent","adb_port":5555,"stream_port":null,"app_package":"com.slot0","apk_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","js_revision":"r0","quick_boot_file_backed":false,"updated_at":"2026-01-01T00:00:00Z"}]`+"\n")
	if err := os.MkdirAll(filepath.Join(g.home, androidState), 0o700); err != nil {
		t.Fatal(err)
	}
	g.write(androidState+"control-fence.json", fmt.Sprintf(`{"controller":"human","boot_id":"boot-1","pid":%d}`, os.Getpid()))
	// Discover each non-zero slot's nonce-bound boot_id first, then bind its route to that exact boot_id.
	var s1Pre, s16Pre []mobileEmulator
	if err := json.Unmarshal(g.runWithEnv("", []string{"SW_ANDROID_SLOT=1"}, "status"), &s1Pre); err != nil || len(s1Pre) != 1 {
		t.Fatalf("slot 1 initial status: %v", err)
	}
	if err := json.Unmarshal(g.runWithEnv("", []string{"SW_ANDROID_SLOT=16"}, "status"), &s16Pre); err != nil || len(s16Pre) != 1 {
		t.Fatalf("slot 16 initial status: %v", err)
	}
	g.runWithEnv("", []string{"SW_ANDROID_SLOT=1"}, "route-add", "8081", "9001", s1Pre[0].BootID, "slot1")
	g.runWithEnv("", []string{"SW_ANDROID_SLOT=16"}, "route-add", "8081", "9016", s16Pre[0].BootID, "slot16")
	g.runWithEnv("human control active", []string{"SW_ANDROID_SLOT=0"}, "fence-check")
	g.runWithEnv("", []string{"SW_ANDROID_SLOT=1"}, "fence-check")
	g.runWithEnv("", []string{"SW_ANDROID_SLOT=16"}, "fence-check")

	// Slot 1 and slot 16 have distinct routes.json and did not inherit slot 0's app metadata even with same boot_id.
	if !strings.Contains(g.read(androidState+"slot-1/routes.json"), `"owner":"slot1"`) ||
		!strings.Contains(g.read(androidState+"slot-16/routes.json"), `"owner":"slot16"`) {
		t.Fatal("missing per-slot routes.json")
	}
	if _, err := os.Stat(filepath.Join(g.home, androidState+"routes.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("slot 1/16 leaked into slot 0 routes.json: %v", err)
	}
	g.runWithEnv("", []string{"SW_ANDROID_SLOT=0"}, "status")
	out1 := g.runWithEnv("", []string{"SW_ANDROID_SLOT=1"}, "status")
	out16 := g.runWithEnv("", []string{"SW_ANDROID_SLOT=16"}, "status")

	// Each slot keeps its own single-row emulators.json file (compatible with sw-emu-bridge and decodeMobile).
	var slot0Rows, slot1Rows, slot16Rows []mobileEmulator
	if err := json.Unmarshal([]byte(g.read("somewhere-emulators.json")), &slot0Rows); err != nil || len(slot0Rows) != 1 {
		t.Fatalf("slot 0 emulators.json must stay 1-row, got %s err=%v", g.read("somewhere-emulators.json"), err)
	}
	if err := json.Unmarshal(out1, &slot1Rows); err != nil || len(slot1Rows) != 1 {
		t.Fatalf("slot 1 emulators.json must be 1-row, got %s err=%v", out1, err)
	}
	// Slot-aware decoder accepts real slot-1 output; legacy slot-0 decodeMobile rejects it.
	if decoded, err := decodeMobileSlot(string(out1), "demo", "status", "android", 1); err != nil || decoded.ADBPort != 5557 {
		t.Fatalf("decodeMobileSlot(1) failed: %+v err=%v", decoded, err)
	}
	if _, err := decodeMobile(string(out1), "demo", "status", "android"); err == nil {
		t.Fatal("decodeMobile(slot 0) unexpectedly accepted slot 1 output")
	}
	if err := json.Unmarshal(out16, &slot16Rows); err != nil || len(slot16Rows) != 1 {
		t.Fatalf("slot 16 emulators.json must be 1-row, got %s err=%v", out16, err)
	}
	if slot0Rows[0].ID != "emu-5554" || slot0Rows[0].ADBPort != 5555 || slot0Rows[0].AppPackage != "com.slot0" || slot0Rows[0].BootID != "boot-1" {
		t.Fatalf("slot 0 entry corrupted: %+v", slot0Rows[0])
	}
	if slot1Rows[0].ID != "emu-5556" || slot1Rows[0].ADBPort != 5557 || slot1Rows[0].AppPackage != "" || slot1Rows[0].Controller != "agent" || !strings.HasPrefix(slot1Rows[0].BootID, "boot-1.s1-") {
		t.Fatalf("slot 1 inherited slot 0 state or missing launch nonce: %+v", slot1Rows[0])
	}
	if slot16Rows[0].ID != "emu-5586" || slot16Rows[0].ADBPort != 5587 || slot16Rows[0].AppPackage != "" || slot16Rows[0].Controller != "agent" || !strings.HasPrefix(slot16Rows[0].BootID, "boot-1.s16-") {
		t.Fatalf("slot 16 inherited slot 0 state or missing launch nonce: %+v", slot16Rows[0])
	}
	if slot1Rows[0].BootID == slot16Rows[0].BootID {
		t.Fatalf("slots 1 and 16 collided on boot_id: %s", slot1Rows[0].BootID)
	}
	// Aggregate pool-status lists all 3 slots sorted by adb_port.
	poolOut := g.runWithEnv("", nil, "pool-status")
	var poolRows []mobileEmulator
	if err := json.Unmarshal(poolOut, &poolRows); err != nil || len(poolRows) != 3 {
		t.Fatalf("expected 3 entries from pool-status, got %s err=%v", poolOut, err)
	}
	if poolRows[0].ID != "emu-5554" || poolRows[1].ID != "emu-5556" || poolRows[2].ID != "emu-5586" {
		t.Fatalf("pool-status ordering mismatch: %+v", poolRows)
	}
}

func TestMobileAndroidConcurrentRAMAdmission(t *testing.T) {
	g := newAndroidGuest(t)
	rawScript, err := assets.ProvisionBundle.ReadFile("provision/guest/sw-android-emu.sh")
	if err != nil {
		t.Fatal(err)
	}
	info, statErr := os.Stat("/dev/null")
	if statErr != nil || info.Mode()&os.ModeCharDevice == 0 {
		t.Skip("/dev/null unavailable as char device")
	}
	g.write("helper-kvm", strings.NewReplacer("/run/somewhere", g.home+"/missing-run", "/usr/local/bin/sw-emu-bridge", g.home+"/sw-emu-bridge", "/dev/kvm", "/dev/null").Replace(string(rawScript)))
	// Exactly enough RAM for 1 emulator (768 reserve + 1024 guest = 1792 MiB).
	meminfo := filepath.Join(g.home, "meminfo")
	g.write("meminfo", "MemAvailable:    1835008 kB\n") // 1792 MiB
	g.write("emulator", `#!/bin/bash
if [[ ${1:-} == -accel-check ]]; then exit 0; fi
touch "$HOME/emu-started-$2"
sleep 0.2
`)
	g.write("adb", `#!/bin/bash
set -eu
[[ $1 == -s ]]
serial=$2
shift 2
case "$*" in
    get-state)
        if [[ $serial == emulator-5554 && ! -f $HOME/release-slot0 ]]; then
            echo offline
        elif [[ $serial == emulator-5556 && ! -f $HOME/emu-started-5556 ]]; then
            echo offline
        else
            echo device
        fi ;;
    "emu avd name") echo sw-android-15 ;;
    "shell getprop sys.boot_id") echo boot-shared ;;
    "shell getprop sys.boot_completed") echo 1 ;;
    "shell pm path android") echo "package:/system/framework/framework-res.apk" ;;
    *) exit 5 ;;
esac
`)
	// Launch slot 0 in background; it acquires admission and waits for release-slot0.
	slot0Done := make(chan error, 1)
	cmd0 := exec.Command("bash", filepath.Join(g.home, "helper-kvm"), "start")
	cmd0.Env = []string{"HOME=" + g.home, "ANDROID_HOME=" + g.home, "XDG_RUNTIME_DIR=" + g.home, "PATH=" + g.home + ":" + os.Getenv("PATH"), "SW_ANDROID_SLOT=0", "SW_ANDROID_MEMINFO_FILE=" + meminfo}
	var slot0Out, slot0Err bytes.Buffer
	cmd0.Stdout = &slot0Out
	cmd0.Stderr = &slot0Err
	if err := cmd0.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { slot0Done <- cmd0.Wait() }()

	// Wait until slot 0 writes its reservation file (after passing admission).
	resFile := filepath.Join(g.home, androidState+"reservations", "slot-0.json")
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(resFile); err == nil {
			break
		}
		if err := exec.Command("sleep", "0.02").Run(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(resFile); err != nil {
		g.write("release-slot0", "")
		waitErr := <-slot0Done
		t.Fatalf("slot 0 never created reservation file: waitErr=%v stdout=%q stderr=%q", waitErr, slot0Out.String(), slot0Err.String())
	}

	// While slot 0 holds its reservation, capacity subtracts pending_reserved_mib.
	capOut := g.runWithEnv("", []string{"SW_ANDROID_MEMINFO_FILE=" + meminfo}, "capacity", "--count", "1")
	var capRep struct {
		AvailableMiB       int  `json:"available_mib"`
		PendingReservedMiB int  `json:"pending_reserved_mib"`
		MaxFit             int  `json:"max_fit"`
		Fits               bool `json:"fits"`
	}
	if err := json.Unmarshal(capOut, &capRep); err != nil || capRep.AvailableMiB != 1792 || capRep.PendingReservedMiB != 1024 || capRep.MaxFit != 0 || capRep.Fits {
		g.write("release-slot0", "")
		waitErr := <-slot0Done
		t.Fatalf("capacity did not subtract live reservation: %s err=%v waitErr=%v", capOut, err, waitErr)
	}

	// Slot 1 start MUST fail admission while slot 0 holds its reservation.
	cmd1 := exec.Command("bash", filepath.Join(g.home, "helper-kvm"), "start")
	cmd1.Env = []string{"HOME=" + g.home, "ANDROID_HOME=" + g.home, "XDG_RUNTIME_DIR=" + g.home, "PATH=" + g.home + ":" + os.Getenv("PATH"), "SW_ANDROID_SLOT=1", "SW_ANDROID_MEMINFO_FILE=" + meminfo}
	out1, err1 := cmd1.CombinedOutput()
	if err1 == nil || !bytes.Contains(out1, []byte("pending reserved 1024 MiB")) {
		g.write("release-slot0", "")
		waitErr := <-slot0Done
		t.Fatalf("expected slot 1 refused by pending reservation, err=%v waitErr=%v out=%q", err1, waitErr, out1)
	}

	// Release slot 0 and verify it finishes cleanly and removes its reservation file.
	g.write("release-slot0", "")
	if err := <-slot0Done; err != nil {
		t.Fatalf("slot 0 start failed: %v (stderr=%q)", err, slot0Err.String())
	}
	if _, err := os.Stat(resFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("slot 0 reservation file leaked after ready: %v", err)
	}
}

func TestMobileAndroidNonZeroSlotBridgeArgs(t *testing.T) {
	g := newAndroidGuest(t)
	buildMockBridge(t, g)
	g.write("adb", `#!/bin/bash
set -eu
[[ $1 == -s ]]
serial=$2
shift 2
case "$*" in
    get-state) echo device ;;
    "emu avd name") echo sw-android-15 ;;
    "shell getprop sys.boot_id") echo boot-1 ;;
    "shell getprop sys.boot_completed") echo 1 ;;
    "shell pm path android") echo "package:/system/framework/framework-res.apk" ;;
    "reverse --list") true ;;
    *) exit 5 ;;
esac
`)
	// Seed slot 0 with a single-row emulators.json file and confirm slot 1 leaves it untouched.
	slot0JSON := `[{"id":"emu-5554","platform":"android","serial":"emulator-5554","boot_id":"boot-0","state":"ready","headless":true,"controller":"agent","adb_port":5555,"stream_port":null,"app_package":"com.slot0","apk_sha256":"","js_revision":"","quick_boot_file_backed":false,"updated_at":"2026-01-01T00:00:00Z"}]` + "\n"
	g.write("somewhere-emulators.json", slot0JSON)

	out := g.runWithEnv("", []string{"SW_ANDROID_SLOT=1"}, "recover")
	t.Cleanup(func() {
		pidBytes, err := os.ReadFile(filepath.Join(g.home, androidState+"slot-1", "bridge.pid"))
		if err != nil {
			return
		}
		if pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes))); err == nil {
			if proc, err := os.FindProcess(pid); err == nil {
				_ = proc.Kill()
			}
		}
	})
	var rep mobileAndroidReport
	if err := json.Unmarshal(out, &rep); err != nil || rep.Serial != "emulator-5556" || rep.BridgeRunning == nil || !*rep.BridgeRunning {
		t.Fatalf("slot 1 recover: %s err=%v", out, err)
	}
	var argv []string
	if err := json.Unmarshal([]byte(g.read(androidState+"slot-1/mock-bridge-argv.json")), &argv); err != nil {
		t.Fatalf("read mock-bridge-argv: %v", err)
	}
	joined := strings.Join(argv, " ")
	slot1Dir := filepath.Join(g.home, androidState+"slot-1")
	for _, want := range []string{
		"--serial emulator-5556",
		"--dir " + slot1Dir,
		"--listen 0.0.0.0:27184",
		"--state-file " + filepath.Join(slot1Dir, "emulators.json"),
		"--ready-file " + filepath.Join(slot1Dir, "bridge.ready"),
		"--control-socket " + filepath.Join(slot1Dir, "bridge.ctrl.sock"),
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("slot 1 bridge argv missing %q: got %q", want, joined)
		}
	}
	if got := g.read("somewhere-emulators.json"); got != slot0JSON {
		t.Fatalf("slot 1 modified slot 0 emulators.json: %q", got)
	}
	var slot1Rows []mobileEmulator
	if err := json.Unmarshal([]byte(g.read(androidState+"slot-1/emulators.json")), &slot1Rows); err != nil || len(slot1Rows) != 1 || slot1Rows[0].StreamPort == nil || *slot1Rows[0].StreamPort != 27184 {
		t.Fatalf("slot 1 emulators.json invalid: %s err=%v", g.read(androidState+"slot-1/emulators.json"), err)
	}
}

func TestMobileAndroidDisposableDistinctBootID(t *testing.T) {
	g := newAndroidGuest(t)
	rawScript, err := assets.ProvisionBundle.ReadFile("provision/guest/sw-android-emu.sh")
	if err != nil {
		t.Fatal(err)
	}
	info, statErr := os.Stat("/dev/null")
	if statErr != nil || info.Mode()&os.ModeCharDevice == 0 {
		t.Skip("/dev/null unavailable as char device")
	}
	g.write("helper-kvm", strings.NewReplacer("/run/somewhere", g.home+"/missing-run", "/usr/local/bin/sw-emu-bridge", g.home+"/sw-emu-bridge", "/dev/kvm", "/dev/null").Replace(string(rawScript)))
	meminfo := filepath.Join(g.home, "meminfo")
	g.write("meminfo", "MemAvailable:    8388608 kB\n")
	g.write("emulator", `#!/bin/bash
if [[ ${1:-} == -accel-check ]]; then exit 0; fi
port=
while (($# > 0)); do
    if [[ $1 == -port && $# -ge 2 ]]; then port=$2; shift 2; continue; fi
    shift
done
if [[ -n $port ]]; then rm -f "$HOME/stopped-emulator-$port"; fi
sleep 0.2
`)
	// Both slots and repeated boots return identical raw kernel sys.boot_id.
	g.write("adb", `#!/bin/bash
set -eu
[[ $1 == -s ]]
shift 2
case "$*" in
    get-state) echo device ;;
    "emu avd name") echo sw-android-15 ;;
    "shell getprop sys.boot_id") echo boot-snap ;;
    "shell getprop sys.boot_completed") echo 1 ;;
    "shell pm path android") echo "package:/system/framework/framework-res.apk" ;;
    "emu kill") echo OK ;;
    *) exit 5 ;;
esac
`)
	extractBoot := func(out []byte) string {
		t.Helper()
		var rows []mobileEmulator
		if err := json.Unmarshal(out, &rows); err != nil || len(rows) != 1 {
			t.Fatalf("decode rows: %s err=%v", out, err)
		}
		return rows[0].BootID
	}
	envBase := []string{"SW_ANDROID_MEMINFO_FILE=" + meminfo}
	// Non-disposable slot 0 keeps raw boot_id.
	rawBoot := extractBoot(g.runWithEnv("", envBase, "status"))
	if rawBoot != "boot-snap" {
		t.Fatalf("slot 0 non-disposable boot_id=%q, want boot-snap", rawBoot)
	}
	// Disposable slot 0 and slot 1 get distinct launch-nonce-bound boot_ids.
	g.write("adb", `#!/bin/bash
set -eu
[[ $1 == -s ]]
serial=$2
shift 2
case "$*" in
    get-state)
        if [[ -f $HOME/stopped-$serial ]]; then echo offline; else echo device; fi ;;
    "emu avd name") echo sw-android-15 ;;
    "shell getprop sys.boot_id") echo boot-snap ;;
    "shell getprop sys.boot_completed") echo 1 ;;
    "shell pm path android") echo "package:/system/framework/framework-res.apk" ;;
    "emu kill") echo OK ;;
    *) exit 5 ;;
esac
`)
	runKVM := func(extraEnv []string, args ...string) []byte {
		g.t.Helper()
		cmd := exec.Command("bash", append([]string{filepath.Join(g.home, "helper-kvm")}, args...)...)
		cmd.Env = []string{"HOME=" + g.home, "ANDROID_HOME=" + g.home, "XDG_RUNTIME_DIR=" + g.home, "PATH=" + g.home + ":" + os.Getenv("PATH")}
		cmd.Env = append(cmd.Env, extraEnv...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			g.t.Fatalf("helper-kvm %v (%v): %v\n%s", args, extraEnv, err, out)
		}
		return out
	}
	g.write("stopped-emulator-5554", "")
	b0a := extractBoot(runKVM(append(slices.Clone(envBase), "SW_ANDROID_DISPOSABLE=1"), "start"))
	if !strings.HasPrefix(b0a, "boot-snap.s0-") {
		t.Fatalf("expected disposable slot 0 nonce boot_id, got %q", b0a)
	}
	// Subsequent status without SW_ANDROID_DISPOSABLE keeps the active nonce boot_id.
	if again := extractBoot(runKVM(envBase, "status")); again != b0a {
		t.Fatalf("status lost active launch nonce: got %q want %q", again, b0a)
	}
	g.write("stopped-emulator-5556", "")
	b1 := extractBoot(runKVM(append(slices.Clone(envBase), "SW_ANDROID_SLOT=1", "SW_ANDROID_DISPOSABLE=1"), "start"))
	if !strings.HasPrefix(b1, "boot-snap.s1-") || b1 == b0a {
		t.Fatalf("expected distinct slot 1 nonce boot_id, got %q (slot0=%q)", b1, b0a)
	}
	// Stopping and relaunching disposable slot 0 generates a brand-new nonce.
	runKVM(envBase, "stop")
	g.write("stopped-emulator-5554", "")
	b0b := extractBoot(runKVM(append(slices.Clone(envBase), "SW_ANDROID_DISPOSABLE=1"), "start"))
	if !strings.HasPrefix(b0b, "boot-snap.s0-") || b0b == b0a || b0b == b1 {
		t.Fatalf("expected fresh nonce on relaunch, got %q (prev=%q slot1=%q)", b0b, b0a, b1)
	}
}

func TestMobileAndroidMalformedInventoryFailsClosed(t *testing.T) {
	g := newAndroidGuest(t)
	if err := os.MkdirAll(filepath.Join(g.home, androidState), 0o700); err != nil {
		t.Fatal(err)
	}
	g.write(androidState+"pool-inventory.json", "{corrupt")
	g.runWithEnv("invalid pool inventory file", nil, "pool-status")
	g.runWithEnv("invalid pool inventory file", nil, "status")
	if got := g.read(androidState + "pool-inventory.json"); got != "{corrupt" {
		t.Fatalf("malformed pool-inventory.json was overwritten: %q", got)
	}

	_ = os.Remove(filepath.Join(g.home, androidState+"pool-inventory.json"))
	if err := os.MkdirAll(filepath.Join(g.home, androidState+"slot-1"), 0o700); err != nil {
		t.Fatal(err)
	}
	g.write(androidState+"slot-1/emulators.json", "not-json")
	g.runWithEnv("invalid state file", []string{"SW_ANDROID_SLOT=1"}, "status")
	if got := g.read(androidState + "slot-1/emulators.json"); got != "not-json" {
		t.Fatalf("malformed slot-1/emulators.json was overwritten: %q", got)
	}
	// Also verify restore_app fails closed when device is ready with malformed slot-1/emulators.json.
	g.write("adb", `#!/bin/bash
set -eu
[[ $1 == -s && $2 == emulator-5556 ]]
shift 2
case "$*" in
    get-state) echo device ;;
    "emu avd name") echo sw-android-15 ;;
    "shell getprop sys.boot_id") echo boot-1 ;;
    "shell getprop sys.boot_completed") echo 1 ;;
    "shell pm path android") echo "package:/system/framework/framework-res.apk" ;;
    *) exit 5 ;;
esac
`)
	g.runWithEnv("invalid state file", []string{"SW_ANDROID_SLOT=1"}, "status")
	if got := g.read(androidState + "slot-1/emulators.json"); got != "not-json" {
		t.Fatalf("malformed slot-1/emulators.json was overwritten when ready: %q", got)
	}
}

func TestMobileAndroidAVDRAMSizeConfig(t *testing.T) {
	g := newAndroidGuest(t)
	meminfo := filepath.Join(g.home, "meminfo")
	g.write("meminfo", "MemAvailable:    8388608 kB\n")
	avdHome := filepath.Join(g.home, "avds")
	config := filepath.Join(avdHome, "sw-android-15.avd", "config.ini")
	if err := os.MkdirAll(filepath.Dir(config), 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{"SW_ANDROID_MEMINFO_FILE=" + meminfo, "ANDROID_AVD_HOME=" + avdHome}

	for _, tt := range []struct {
		raw     string
		wantMiB int
		wantErr string
	}{
		{"hw.ramSize=2048\n", 2048, ""},
		{"hw.ramSize = 2048M\n", 2048, ""},
		{"hw.ramSize = 2G\n", 2048, ""},
		{"hw.ramSize=bogus\n", 0, "invalid hw.ramSize"},
	} {
		if err := os.WriteFile(config, []byte(tt.raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if tt.wantErr != "" {
			g.runWithEnv(tt.wantErr, env, "capacity")
			continue
		}
		out := g.runWithEnv("", env, "capacity")
		var rep struct {
			PerEmuMiB int `json:"per_emu_mib"`
		}
		if err := json.Unmarshal(out, &rep); err != nil || rep.PerEmuMiB != tt.wantMiB {
			t.Fatalf("config %q: got %s err=%v, want %d", tt.raw, out, err, tt.wantMiB)
		}
	}

	// Explicit SW_ANDROID_EMU_RAM_MIB overrides config.ini.
	if err := os.WriteFile(config, []byte("hw.ramSize=2048\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := g.runWithEnv("", append(slices.Clone(env), "SW_ANDROID_EMU_RAM_MIB=1536"), "capacity")
	var rep struct {
		PerEmuMiB int `json:"per_emu_mib"`
	}
	if err := json.Unmarshal(out, &rep); err != nil || rep.PerEmuMiB != 1536 {
		t.Fatalf("override failed: got %s err=%v", out, err)
	}

	// Non-zero slot passes -memory from hw.ramSize even when SW_ANDROID_EMU_RAM_MIB is unset.
	info, statErr := os.Stat("/dev/null")
	if statErr == nil && info.Mode()&os.ModeCharDevice != 0 {
		rawScript, err := assets.ProvisionBundle.ReadFile("provision/guest/sw-android-emu.sh")
		if err != nil {
			t.Fatal(err)
		}
		g.write("helper-kvm", strings.NewReplacer("/run/somewhere", g.home+"/missing-run", "/usr/local/bin/sw-emu-bridge", g.home+"/sw-emu-bridge", "/dev/kvm", "/dev/null").Replace(string(rawScript)))
		g.write("emulator", "#!/bin/bash\nif [[ ${1:-} == -accel-check ]]; then exit 0; fi\nprintf '%s\\n' \"$*\" >\"$HOME/emu-args-s1\"\nsleep 0.2\n")
		g.write("adb", `#!/bin/bash
set -eu
[[ $1 == -s && $2 == emulator-5556 ]]
shift 2
case "$*" in
    get-state)
        if [[ -f $HOME/.local/state/sw-android/slot-1/pid ]]; then
            for _ in {1..50}; do [[ -f $HOME/emu-args-s1 ]] && break; sleep 0.02; done
        fi
        if [[ -f $HOME/emu-args-s1 ]]; then echo device; else echo offline; fi ;;
    "emu avd name") echo sw-android-15 ;;
    "shell getprop sys.boot_id") echo boot-1 ;;
    "shell getprop sys.boot_completed") echo 1 ;;
    "shell pm path android") echo "package:/system/framework/framework-res.apk" ;;
    *) exit 5 ;;
esac
`)
		cmd := exec.Command("bash", filepath.Join(g.home, "helper-kvm"), "start")
		cmd.Env = []string{"HOME=" + g.home, "ANDROID_HOME=" + g.home, "XDG_RUNTIME_DIR=" + g.home, "PATH=" + g.home + ":" + os.Getenv("PATH"), "SW_ANDROID_SLOT=1", "SW_ANDROID_MEMINFO_FILE=" + meminfo, "ANDROID_AVD_HOME=" + avdHome}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("slot 1 start failed: %v (%s)", err, out)
		}
		args := strings.TrimSpace(g.read("emu-args-s1"))
		if !strings.Contains(args, "-memory 2048") || !strings.Contains(args, "-port 5556") {
			t.Fatalf("slot 1 start missing -memory 2048 or -port 5556: %q", args)
		}
	}

	// (a) Malformed hw.ramSize still allows stop, status, and pool-status (lazy RAM config parsing).
	if err := os.WriteFile(config, []byte("hw.ramSize=bogus\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.write("adb", `#!/bin/bash
set -eu
[[ $1 == -s && $2 == emulator-5554 ]]
shift 2
case "$*" in
    get-state) echo offline ;;
    *) exit 5 ;;
esac
`)
	g.runWithEnv("", env, "pool-status")
	g.runWithEnv("", env, "status")
	g.runWithEnv("", env, "stop")
	g.runWithEnv("invalid hw.ramSize", env, "start")
}

func TestMobileAndroidFailedStartCleanupAndModeConflict(t *testing.T) {
	info, statErr := os.Stat("/dev/null")
	if statErr != nil || info.Mode()&os.ModeCharDevice == 0 {
		t.Skip("/dev/null unavailable as char device")
	}
	g := newAndroidGuest(t)
	rawScript, err := assets.ProvisionBundle.ReadFile("provision/guest/sw-android-emu.sh")
	if err != nil {
		t.Fatal(err)
	}
	g.write("helper-kvm", strings.NewReplacer("/run/somewhere", g.home+"/missing-run", "/usr/local/bin/sw-emu-bridge", g.home+"/sw-emu-bridge", "/dev/kvm", "/dev/null").Replace(string(rawScript)))
	meminfo := filepath.Join(g.home, "meminfo")
	g.write("meminfo", "MemAvailable:    8388608 kB\n")
	if err := os.MkdirAll(filepath.Join(g.home, androidState), 0o700); err != nil {
		t.Fatal(err)
	}
	runKVM := func(wantErr string, extraEnv []string, args ...string) []byte {
		g.t.Helper()
		cmd := exec.Command("bash", append([]string{filepath.Join(g.home, "helper-kvm")}, args...)...)
		cmd.Env = []string{"HOME=" + g.home, "ANDROID_HOME=" + g.home, "XDG_RUNTIME_DIR=" + g.home, "PATH=" + g.home + ":" + os.Getenv("PATH"), "SW_ANDROID_MEMINFO_FILE=" + meminfo}
		cmd.Env = append(cmd.Env, extraEnv...)
		out, err := cmd.Output()
		var exit *exec.ExitError
		if wantErr != "" {
			if !errors.As(err, &exit) || !bytes.Contains(exit.Stderr, []byte(wantErr)) {
				var stderr []byte
				if exit != nil {
					stderr = exit.Stderr
				}
				g.t.Fatalf("helper-kvm %v: expected %q, got %v (stdout=%q stderr=%q)", args, wantErr, err, out, stderr)
			}
			return out
		}
		if errors.As(err, &exit) {
			g.t.Fatalf("helper-kvm %v: %s (%v)", args, exit.Stderr, err)
		} else if err != nil {
			g.t.Fatal(err)
		}
		return out
	}

	// (b1) Pre-existing corrupt pool-inventory.json fails before launching emulator or creating reservations.
	g.write("emulator", "#!/bin/bash\nif [[ ${1:-} == -accel-check ]]; then exit 0; fi\necho $$ >\"$HOME/spawned-pid\"\nexec sleep 30\n")
	g.write("adb", "#!/bin/bash\necho offline\n")
	g.write(androidState+"pool-inventory.json", "{corrupt")
	runKVM("invalid pool inventory file", nil, "start")
	if _, err := os.Stat(filepath.Join(g.home, "spawned-pid")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("start spawned emulator despite pre-existing corrupt pool-inventory.json")
	}
	if _, err := os.Stat(filepath.Join(g.home, androidState+"reservations", "slot-0.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("start left reservation behind on pre-existing corrupt pool-inventory.json")
	}

	// (b2) Corrupting pool-inventory.json mid-boot after spawn terminates the emulator and cleans up all files.
	_ = os.Remove(filepath.Join(g.home, androidState+"pool-inventory.json"))
	g.write("adb", `#!/bin/bash
set -eu
[[ $1 == -s && $2 == emulator-5554 ]]
shift 2
case "$*" in
    get-state)
        if [[ -f $HOME/spawned-pid ]]; then
            printf '{corrupt' >"$HOME/.local/state/sw-android/pool-inventory.json"
            echo device
        else
            echo offline
        fi ;;
    "emu avd name") echo sw-android-15 ;;
    "shell getprop sys.boot_id") echo boot-mid ;;
    "shell getprop sys.boot_completed") echo 1 ;;
    "shell pm path android") echo "package:/system/framework/framework-res.apk" ;;
    *) exit 5 ;;
esac
`)
	runKVM("invalid pool inventory file", []string{"SW_ANDROID_DISPOSABLE=1"}, "start")
	pidText := strings.TrimSpace(g.read("spawned-pid"))
	if pid, err := strconv.Atoi(pidText); err == nil {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
			t.Fatalf("failed start left orphan emulator pid %d running", pid)
		}
	}
	for _, rel := range []string{"pid", "launch-nonce", "launch-mode", "reservations/slot-0.json"} {
		if _, err := os.Stat(filepath.Join(g.home, androidState+rel)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed start left %s behind: %v", rel, err)
		}
	}

	// (c) Mode conflict fails closed without mutating boot_id, and fresh writable relaunch clears stale launch-nonce.
	_ = os.Remove(filepath.Join(g.home, androidState+"pool-inventory.json"))
	_ = os.Remove(filepath.Join(g.home, "spawned-pid"))
	g.write("adb", `#!/bin/bash
set -eu
[[ $1 == -s && $2 == emulator-5554 ]]
shift 2
case "$*" in
    get-state) echo device ;;
    "emu avd name") echo sw-android-15 ;;
    "shell getprop sys.boot_id") echo boot-live ;;
    "shell getprop sys.boot_completed") echo 1 ;;
    "shell pm path android") echo "package:/system/framework/framework-res.apk" ;;
    *) exit 5 ;;
esac
`)
	runKVM("", nil, "start") // already running writable (no launch-mode file)
	runKVM("emulator already running in writable mode; stop it first", []string{"SW_ANDROID_DISPOSABLE=1"}, "start")
	if _, err := os.Stat(filepath.Join(g.home, androidState+"launch-nonce")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected disposable start created launch-nonce on running writable slot 0")
	}

	// Fresh writable relaunch clears any stale launch-nonce left by a crashed disposable run.
	g.write(androidState+"launch-nonce", "stale0123456789abcdef")
	g.write(androidState+"launch-mode", "disposable")
	g.write("emulator", "#!/bin/bash\nif [[ ${1:-} == -accel-check ]]; then exit 0; fi\ntouch \"$HOME/relaunched\"\nsleep 0.2\n")
	g.write("adb", `#!/bin/bash
set -eu
[[ $1 == -s && $2 == emulator-5554 ]]
shift 2
case "$*" in
    get-state)
        if [[ -f $HOME/relaunched ]]; then echo device; else echo offline; fi ;;
    "emu avd name") echo sw-android-15 ;;
    "shell getprop sys.boot_id") echo boot-fresh ;;
    "shell getprop sys.boot_completed") echo 1 ;;
    "shell pm path android") echo "package:/system/framework/framework-res.apk" ;;
    *) exit 5 ;;
esac
`)
	out := runKVM("", nil, "start")
	var rows []mobileEmulator
	if err := json.Unmarshal(out, &rows); err != nil || len(rows) != 1 || rows[0].BootID != "boot-fresh" {
		t.Fatalf("writable relaunch inherited stale nonce: %s err=%v", out, err)
	}
	if _, err := os.Stat(filepath.Join(g.home, androidState+"launch-nonce")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("writable relaunch did not remove stale launch-nonce")
	}
	if got := strings.TrimSpace(g.read(androidState + "launch-mode")); got != "writable" {
		t.Fatalf("expected launch-mode=writable, got %q", got)
	}
}
