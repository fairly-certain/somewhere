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
	var readyFile, ctrlSock string
	for i := 1; i+1 < len(os.Args); i++ {
		switch os.Args[i] {
		case "--ready-file":
			readyFile = os.Args[i+1]
		case "--control-socket":
			ctrlSock = os.Args[i+1]
		}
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
	if err := os.WriteFile(readyFile, []byte("0.0.0.0:27183\n"), 0o600); err != nil {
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
