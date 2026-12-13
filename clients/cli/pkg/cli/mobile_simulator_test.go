package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const simUDID = "01234567-89AB-CDEF-0123-456789ABCDEF"
const simFixture = `[{"id":"sw-ios-sim","platform":"ios","serial":"01234567-89AB-CDEF-0123-456789ABCDEF","boot_id":"boot1","state":"ready","headless":true,"controller":"agent","adb_port":null,"stream_port":27183,"updated_at":"2026-12-13T04:00:00Z"}]`

func TestMobileIOSDryPlans(t *testing.T) {
	root, _ := initDevTestRepo(t)
	t.Chdir(root)
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		cmd := NewRootCommand(Dependencies{DevRunner: &devHybridRunner{}, Out: &out, ErrOut: &out, DaemonSocket: filepath.Join(root, "absent.sock")})
		cmd.SetArgs(append([]string{"mobile", "up", "--non-interactive", "-o", "json", "--dry-run"}, args...))
		err := cmd.Execute()
		return out.String(), err
	}
	for _, provider := range []string{"", "apple", "michels-macbook-pro"} {
		args := []string{"--platform", "ios"}
		if provider != "" {
			args = append(args, "--provider", provider)
		}
		out, err := run(args...)
		var plan mobileResult
		if err != nil || json.Unmarshal([]byte(out), &plan) != nil || len(plan.Sessions) != 1 || !plan.DryRun {
			t.Fatalf("plan %s: %v", out, err)
		}
		s := plan.Sessions[0]
		if !strings.Contains(out, `"adb_port": null`) && !strings.Contains(out, `"adb_port":null`) {
			t.Fatalf("missing null ADB port: %s", out)
		}
		if s.Platform != "ios" || s.Provider != orDefault(provider, "local") || s.Emulators[0].Platform != "ios" || s.Emulators[0].ADBPort != 0 || s.APKPath != "" || s.Emulators[0].Serial != "" {
			t.Fatalf("plan %+v", s)
		}
	}
	for _, name := range []string{"daytona", "boat-android", "gcp", "direct", "vercel", "e2b", "modal", "firecracker", "docker"} {
		if _, err := run("--platform", "ios", "--provider", name); err == nil || !strings.Contains(err.Error(), "SW_MOBILE_IOS_HOST") {
			t.Errorf("accepted %s: %v", name, err)
		}
	}
	for _, args := range [][]string{{"--platform", "bad"}, {"--platform", "ios", "--count", "2"}, {"--platform", "ios", "--apk", "app.apk"}, {"--provider", "apple"}, {"--platform", "android", "--provider", "apple-dev"}} {
		if out, err := run(args...); err == nil {
			t.Errorf("accepted %v: %s", args, out)
		}
	}
}

func TestMobileIOSContract(t *testing.T) {
	if _, err := decodeMobile(simFixture, "local", "start", "ios"); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{{"ios", "android"}, {simUDID, "emulator-5554"}, {"boot1", ""}, {"boot1", "bad boot"}, {"null", "5555"}, {"27183", "5555"}, {"ready", "adb_ready"}, {"true", "false"}} {
		if _, err := decodeMobile(strings.Replace(simFixture, change[0], change[1], 1), "local", "start", "ios"); err == nil {
			t.Errorf("accepted %v", change)
		}
	}
}

func TestMobileIOSHostLifecycle(t *testing.T) {
	for _, remote := range []bool{false, true} {
		root, _ := initDevTestRepo(t)
		t.Chdir(root)
		f := mobileDaemon(t)
		provider := "local"
		kind := "apple"
		if remote {
			provider = "test-mac"
		}
		owner := "dmn_mac"
		f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
			var rows []any
			switch r.URL.Path {
			case "/v1/views/providers":
				row := map[string]any{"instance": "local", "kind": kind, "health": "ok", "economics": map[string]string{"billing_model": "local_free"}}
				if remote {
					rows = append(rows, map[string]any{"current": map[string]any{"instance": "local", "kind": "firecracker", "health": "ok"}}, map[string]any{"owner": owner, "source": owner + "/providers", "current": row, "owner_freshness": "current"})
				} else {
					rows = append(rows, map[string]any{"current": row})
				}
			case "/v1/views/peers":
				rows = append(rows, map[string]any{"daemon": owner, "display_name": "test-mac.local"})
			default:
				return false
			}
			f.write(w, http.StatusOK, map[string]any{"cursor": f.authority + ":1:1", "coverage": []any{}, "rows": rows})
			return true
		}
		var actions []string
		ready := simFixture
		r := &devHybridRunner{onForge: func(c runner.Command) (runner.Result, error) {
			script, err := io.ReadAll(c.Stdin)
			if err != nil || !bytes.Contains(script, []byte("xcrun simctl")) {
				t.Fatalf("missing simulator helper: %v", err)
			}
			args := strings.Join(c.Args, " ")
			if remote && (c.Name != "ssh" || !strings.Contains(args, "StrictHostKeyChecking=yes") || !slices.Contains(c.Args, provider)) {
				t.Fatalf("wrong peer: %+v", c)
			}
			if !remote && c.Name != "/bin/bash" {
				t.Fatalf("wrong local command: %+v", c)
			}
			for _, action := range []string{"start", "status", "stop"} {
				if strings.Contains(args, action) {
					actions = append(actions, action)
					if action == "stop" {
						if !strings.Contains(args, simUDID) || !strings.Contains(args, "boot1") {
							t.Fatalf("unbound stop: %s", args)
						}
						return runner.Result{Stdout: []byte(strings.NewReplacer("ready", "stopped", "boot1", "", "27183", "null", "agent", "idle").Replace(simFixture))}, nil
					}
					return runner.Result{Stdout: []byte(ready)}, nil
				}
			}
			t.Fatalf("unexpected command: %s", args)
			return runner.Result{}, nil
		}}
		run := func(args ...string) error {
			out, _, err := runCLIWithFake(t, f.fakeForged, r, append([]string{"mobile", "--non-interactive", "-o", "json"}, args...)...)
			if err == nil && args[0] == "down" && !strings.Contains(out, "stopped") {
				t.Fatalf("missing shutdown confirmation: %s", out)
			}
			return err
		}
		kind = "firecracker"
		if err := run("up", "--platform", "ios", "--provider", provider); err == nil || !strings.Contains(err.Error(), "SW_MOBILE_IOS_HOST") {
			t.Fatalf("non-Apple: %v", err)
		}
		kind = "apple"
		if !remote {
			if err := run("up", "--provider", "local"); err == nil || !strings.Contains(err.Error(), "SW_MOBILE_KVM") {
				t.Fatalf("Android on Apple: %v", err)
			}
		}
		if err := run("up", "--platform", "ios", "--provider", provider); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(root, ".git", mobileStateFile)
		st, err := loadMobileManifest(file, root)
		if err != nil || len(st.Sessions) != 1 || st.Sessions[0].Platform != "ios" || st.Sessions[0].Emulators[0].Serial != simUDID {
			t.Fatalf("binding: %+v %v", st, err)
		}
		if err := run("status", "--refresh"); err != nil {
			t.Fatal(err)
		}
		ready = strings.Replace(simFixture, "boot1", "boot2", 1)
		if err := run("status", "--refresh"); err == nil || !strings.Contains(err.Error(), "boot changed") {
			t.Fatalf("stale boot: %v", err)
		}
		if remote {
			owner = "dmn_other"
			if err := run("down"); err == nil || !strings.Contains(err.Error(), "owner changed") {
				t.Fatalf("stale owner: %v", err)
			}
			owner = "dmn_mac"
		}
		if err := run("down"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(file); !os.IsNotExist(err) || len(f.sent) != 0 || !slices.Equal(actions, []string{"start", "status", "status", "stop"}) {
			t.Fatalf("unexpected lifecycle: %v %v %v", err, f.sent, actions)
		}
	}
}
