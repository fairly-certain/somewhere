package helper

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
)

func TestConfigRefusesUnsafeValues(t *testing.T) {
	good := Config{OpenVPN: "/usr/local/sbin/openvpn", Profile: "/etc/forge/client.conf", Routes: []string{"10.101.134.75/32", "10.54.0.0/16"}, ClientUID: 501, Socket: DefaultSocket, Management: "/var/run/sw-vpn-management.sock"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"relative profile":   func(c *Config) { c.Profile = "client.conf" },
		"root client":        func(c *Config) { c.ClientUID = 0 },
		"shared socket":      func(c *Config) { c.Management = c.Socket },
		"no routes":          func(c *Config) { c.Routes = nil },
		"unmasked prefix":    func(c *Config) { c.Routes = []string{"10.54.98.209/16"} },
		"IPv6 prefix":        func(c *Config) { c.Routes = []string{"fd00::/64"} },
		"default route":      func(c *Config) { c.Routes = []string{"0.0.0.0/0"} },
		"prefix too general": func(c *Config) { c.Routes = []string{"0.0.0.0/4"} },
	} {
		c := good
		c.Routes = slices.Clone(good.Routes)
		change(&c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestRootOwnedRefusesUserFiles(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	path := filepath.Join(t.TempDir(), "helper.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "owned by root") {
		t.Fatalf("LoadConfig on a user's file: %v", err)
	}
	if err := rootOwned("/bin/sh"); err != nil {
		t.Fatalf("/bin/sh: %v", err)
	}
}

type fakeRoutes struct {
	mu       sync.Mutex
	commands []string
}

func (f *fakeRoutes) Run(_ context.Context, c runner.Command) (runner.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, c.Name+" "+strings.Join(c.Args, " "))
	return runner.Result{}, nil
}

func (f *fakeRoutes) Replace(runner.Command) error { return errors.New("unused") }

// links is the fake system's interfaces: utun10 belongs to another VPN.
type links struct {
	mu   sync.Mutex
	byID map[string]Link
}

func (l *links) lookup(name string) (Link, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	link, ok := l.byID[name]
	if !ok {
		return Link{}, errors.New("no such interface")
	}
	return link, nil
}

func (l *links) set(name string, link Link) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.byID[name] = link
}

// startHelper runs a helper whose OpenVPN is a shell loop that records its arguments.
func startHelper(t *testing.T, clientUID int) (string, *fakeRoutes, *links, string) {
	t.Helper()
	// Unix socket paths are limited to 104 bytes on macOS, too short for t.TempDir.
	dir, err := os.MkdirTemp("/tmp", "fvh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	argsFile := filepath.Join(dir, "args")
	routes := &fakeRoutes{}
	system := &links{byID: map[string]Link{"utun10": {Index: 30, HasAddress: true}}}
	server := &Server{
		Config: Config{OpenVPN: "/usr/local/sbin/openvpn", Profile: "/etc/forge/client.conf", Routes: []string{"10.101.134.75/32", "10.54.0.0/16"}, ClientUID: clientUID, Socket: filepath.Join(dir, "helper.sock"), Management: filepath.Join(dir, "management.sock")},
		Run:    routes,
		Lookup: system.lookup,
		Command: func(_ string, args ...string) *exec.Cmd {
			// Publish only complete arguments: readers wait for this file to appear.
			script := `printf '%s\n' "$@" > "` + argsFile + `.tmp"
 mv "` + argsFile + `.tmp" "` + argsFile + `"
 trap 'exit 0' TERM; while :; do sleep 0.05; done`
			return exec.Command("/bin/sh", append([]string{"-c", script, "openvpn"}, args...)...)
		},
		Log: os.Stderr,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	wait.Until(t, 5*time.Second, func() bool { _, err := os.Stat(server.Config.Socket); return err == nil }, "the helper's socket did not appear")
	return server.Config.Socket, routes, system, argsFile
}

func TestHelperRunsOpenVPNOnAFreeTunnelAndRoutesOnlyItsPrefixes(t *testing.T) {
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("running as root")
	}
	socket, routes, system, argsFile := startHelper(t, uid)
	ctx := context.Background()

	if state, err := Call(ctx, socket, CommandStatus); err != nil || state.Running {
		t.Fatalf("status = %+v, %v", state, err)
	}
	if _, err := Call(ctx, socket, CommandRoutes); err == nil {
		t.Fatal("routes accepted with OpenVPN stopped")
	}
	state, err := Call(ctx, socket, CommandStart)
	if err != nil || !state.Running || state.Tunnel != "utun11" || !strings.HasSuffix(state.Management, "management.sock") {
		t.Fatalf("start = %+v, %v", state, err)
	}
	if _, err := Call(ctx, socket, CommandStart); err == nil {
		t.Fatal("a second start was accepted")
	}
	var args []byte
	wait.Until(t, 5*time.Second, func() bool { args, err = os.ReadFile(argsFile); return err == nil && len(args) > 0 }, "the fake OpenVPN wrote no arguments")
	got := strings.Join(strings.Fields(string(args)), " ")
	for _, want := range []string{"--config /etc/forge/client.conf", "--dev tun --dev-node utun11", "--route-noexec", "--route-nopull", "--script-security 1", "--management-hold", "--management-query-passwords"} {
		if !strings.Contains(got, want) {
			t.Errorf("OpenVPN arguments lack %q: %s", want, got)
		}
	}

	// The tunnel exists but has no address until the client answers OpenVPN's code query.
	system.set("utun11", Link{Index: 31})
	if _, err := Call(ctx, socket, CommandRoutes); err == nil || !strings.Contains(err.Error(), "no address") {
		t.Fatalf("routes before connecting: %v", err)
	}
	system.set("utun11", Link{Index: 31, HasAddress: true})
	if state, err = Call(ctx, socket, CommandRoutes); err != nil || state.Index != 31 || strings.Join(state.Routes, ",") != "10.101.134.75/32,10.54.0.0/16,0.0.0.0/0" {
		t.Fatalf("routes = %+v, %v", state, err)
	}
	routes.mu.Lock()
	added := slices.DeleteFunc(slices.Clone(routes.commands), func(c string) bool { return !strings.Contains(c, " add ") })
	routes.mu.Unlock()
	if strings.Join(added, "\n") != "/sbin/route -n add -net 10.101.134.75/32 -interface utun11 -ifscope utun11\n/sbin/route -n add -net 10.54.0.0/16 -interface utun11 -ifscope utun11\n/sbin/route -n add -net 0.0.0.0/0 -interface utun11 -ifscope utun11" {
		t.Fatalf("route commands:\n%s", strings.Join(added, "\n"))
	}

	if state, err = Call(ctx, socket, CommandStop); err != nil || state.Running || state.Tunnel != "" || len(state.Routes) != 0 || state.Exit == "" {
		t.Fatalf("stop = %+v, %v", state, err)
	}
	if _, err := Call(ctx, socket, "shell"); err == nil {
		t.Fatal("an unknown command was accepted")
	}
}

func TestHelperIgnoresOtherUsers(t *testing.T) {
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("running as root")
	}
	socket, _, _, _ := startHelper(t, uid+1)
	if _, err := Call(context.Background(), socket, CommandStatus); err == nil || !strings.Contains(err.Error(), "closed the connection") {
		t.Fatalf("another user's call: %v", err)
	}
}

func TestHelperFlushDNSRunsFixedSystemCommands(t *testing.T) {
	socket, cmds, _, _ := startHelper(t, os.Getuid())
	if _, err := Call(context.Background(), socket, CommandFlushDNS); err != nil {
		t.Fatalf("flush-dns failed: %v", err)
	}
	cmds.mu.Lock()
	got := strings.Join(cmds.commands, "\n")
	cmds.mu.Unlock()
	if runtime.GOOS == "darwin" {
		want := "/usr/bin/dscacheutil -flushcache\n/usr/bin/killall -HUP mDNSResponder"
		if got != want {
			t.Fatalf("darwin flush-dns commands:\n%s\nwant:\n%s", got, want)
		}
	} else if runtime.GOOS == "linux" && got != "resolvectl flush-caches" {
		t.Fatalf("linux flush-dns commands: %q, want %q", got, "resolvectl flush-caches")
	}
}
