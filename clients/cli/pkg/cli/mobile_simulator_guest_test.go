package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
)

func TestMobileIOSGuest(t *testing.T) {
	home := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		path := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script, err := assets.ProvisionBundle.ReadFile("provision/guest/sw-ios-sim.sh")
	if err != nil {
		t.Fatal(err)
	}
	// Isolate both the state file and optional host tools.
	script = bytes.ReplaceAll(script, []byte("/run/somewhere"), []byte(home+"/missing-run"))
	script = bytes.ReplaceAll(script, []byte(":/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin"), nil)
	write("xcrun", `#!/bin/bash
set -eu
[[ $1 == simctl ]]
shift
echo "$*" >>"$HOME/calls"
case "$*" in
    "list -j") echo '{"devicetypes":[{"name":"iPhone 9","identifier":"old"},{"name":"iPhone 17","identifier":"new"},{"name":"iPad 19","identifier":"wrong"}],"runtimes":[{"identifier":"sim.iOS-26","version":"26.5","isAvailable":true},{"identifier":"sim.iOS-27","version":"27.0","isAvailable":true},{"identifier":"sim.iOS-28","version":"28","isAvailable":false}],"devices":{}}' ;;
    "create sw-ios-sim new sim.iOS-27") echo "$ID"; echo Shutdown >"$HOME/device" ;;
    "list devices -j") jq -n --arg id "$ID" --arg s "$(<"$HOME/device")" --arg stamp "$(<"$HOME/stamp")" '{devices:{ios:[{name:"sw-ios-sim",udid:$id,state:$s,lastBootedAt:$stamp,isAvailable:true}]}}' ;;
    "boot $ID") echo Booted >"$HOME/device" ;;
    "bootstatus $ID") ;;
    "install $ID $HOME/Test.app")
        # A concurrent bridge must not be able to grant input mid-install.
        if flock -n "$HOME/.local/state/sw-ios/lock" true; then exit 6; fi
        cp -R "$HOME/Test.app" "$HOME/installed.app" ;;
    "get_app_container $ID com.example.demo app") echo "$HOME/installed.app" ;;
    "shutdown $ID") echo Shutdown >"$HOME/device" ;;
    *) exit 9 ;;
esac
`)
	write("stamp", "day1")
	write("plutil", `#!/bin/bash
[[ $2 == CFBundleIdentifier && $6 == "$HOME/Test.app/Info.plist" ]] || exit 1
echo com.example.demo
`)
	write("Test.app/Info.plist", "fixture")
	write("agent-device", `#!/bin/bash
echo "$*" > "$HOME/action"
`)
	run := func(args ...string) ([]byte, error) {
		cmd := exec.Command("/bin/bash", append([]string{"-s", "--"}, args...)...)
		cmd.Env = []string{"PATH=" + home + ":/usr/bin:/bin", "HOME=" + home, "XDG_RUNTIME_DIR=" + home, "ID=" + simUDID, "SW_IOS_SESSION=test"}
		cmd.Dir = home
		cmd.Stdin = bytes.NewReader(script)
		return cmd.Output()
	}
	probe := func(args ...string) mobileEmulator {
		t.Helper()
		out, err := run(args...)
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Fatalf("%v: %s %v", args, exit.Stderr, err)
		}
		var rows []mobileEmulator
		if err != nil || json.Unmarshal(out, &rows) != nil || len(rows) != 1 {
			t.Fatalf("output %s %v", out, err)
		}
		data, err := os.ReadFile(filepath.Join(home, "emulators.json"))
		if err != nil || !bytes.Equal(out, data) || !bytes.Contains(data, []byte(`"adb_port": null`)) || !validIOSBinding(rows[0]) {
			t.Fatalf("state: %s %v", data, err)
		}
		return rows[0]
	}
	first := probe("start")
	if first.State != "ready" || first.Serial != simUDID || first.StreamPort != nil || first.Platform != "ios" {
		t.Fatalf("start: %+v", first)
	}
	if got := probe("start"); got.BootID != first.BootID {
		t.Fatalf("not idempotent: %+v", got)
	}
	// Reproduce the portable .app digest independently of the helper.
	sha, err := hex.DecodeString(sha256HexBytes([]byte("fixture")))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256HexBytes(append([]byte("./Info.plist\x00file\x00"), sha...))
	for _, args := range [][]string{{"install", "~/Test.app", strings.Repeat("0", 64)}, {"install", "~/Test.app", digest, "stale"}, {"stop", simUDID, "stale"}} {
		if _, err := run(args...); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	got := probe("install", "~/Test.app", digest, first.BootID, "js1")
	if got.AppPackage != "com.example.demo" || got.APKHash != digest || got.JSRevision != "js1" {
		t.Fatalf("install: %+v", got)
	}
	if got := probe("status"); got.APKHash != digest {
		t.Fatalf("lost app: %+v", got)
	}
	const dir = ".local/state/sw-ios/"
	write(dir+"control-fence.json", `{"controller":"human","boot_id":"`+first.BootID+`"}`)
	if got := probe("status"); got.Controller != "human" {
		t.Fatalf("takeover: %+v", got)
	}
	for _, args := range [][]string{{"start"}, {"stop"}, {"fence-check"}, {"agent-device", "home"}, {"install", "~/Test.app", digest}} {
		var exit *exec.ExitError
		if _, err := run(args...); !errors.As(err, &exit) || !bytes.Contains(exit.Stderr, []byte("human control")) {
			t.Fatalf("unfenced %v: %v", args, err)
		}
	}
	if err := os.Remove(filepath.Join(home, dir, "control-fence.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := run("fence-check"); err != nil {
		t.Fatal(err)
	}
	if _, err := run("agent-device", "home"); err != nil {
		t.Fatal(err)
	}
	write("installed.app/Info.plist", "changed")
	if got := probe("status"); got.APKHash != "" || got.JSRevision != "" {
		t.Fatalf("stale app: %+v", got)
	}
	if got := probe("stop", simUDID, first.BootID); got.State != "stopped" || got.BootID != "" || got.StreamPort != nil {
		t.Fatalf("stop: %+v", got)
	}
	write("sw-emu-bridge", "#!/bin/bash\nexit 1\n")
	if _, err := run("start"); err == nil {
		t.Fatal("failed bridge reported ready")
	}
	if got := probe("status"); got.State != "stopped" {
		t.Fatalf("left boot running after bridge failure: %+v", got)
	}
	write("sw-emu-bridge", `#!/bin/bash
[[ $1 == --platform && $2 == ios && $4 == "$ID" && $6 == "$HOME/emulators.json" && $8 == "$HOME/.local/state/sw-ios" ]] || exit 8
echo 127.0.0.1:27183 >"${10}"
for _ in {1..100}; do sleep .1; done
`)
	second := probe("start")
	if second.BootID == first.BootID || second.StreamPort == nil || *second.StreamPort != 27183 {
		t.Fatalf("restart: %+v", second)
	}
	probe("stop")
	probe("start")
	write("stamp", "day2")
	if got := probe("status"); got.BootID != "" || got.State != "degraded" || got.StreamPort != nil {
		t.Fatalf("external reboot: %+v", got)
	}
	write("device", "Shutdown")
	probe("stop")
}
