package cli

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// startingMachine is a running remote machine whose address appears on the nth lookup.
func startingMachine(t *testing.T, appearsOn int64, preview map[string]any) (*fakeForged, *atomic.Int64) {
	t.Helper()
	previous := machineURLPoll
	machineURLPoll = time.Millisecond
	t.Cleanup(func() { machineURLPoll = previous })
	f := newFakeForged(t)
	f.rows = []viewMachine{{
		Source: "boat", Host: "maybe", Machine: "boat/web", ProviderInstance: "boat", Observed: "running",
		Fleet: dashboard.FleetMachine{Name: "web", Provider: "boat", State: "running"},
	}}
	f.coverage = []contract.CoverageEntry{{Source: "boat", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent}}
	var lookups atomic.Int64
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/preview/url" {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		if lookups.Add(1) < appearsOn {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"error":{"code":"failed","reason":"SW_MACHINE_NOT_RUNNING","message":"boat/web is starting"}}`))
			return true
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"preview": preview})
		return true
	}
	return f, &lookups
}

func TestMachineURLWaitHoldsUntilTheAddressExists(t *testing.T) {
	f, lookups := startingMachine(t, 4, map[string]any{"machine": "boat/web", "provider": "boat", "port": 30000, "url": "https://web.example.test"})
	if _, _, err := f.run(t, "machine", "url", "web"); cliErrorCode(err) != "SW_MACHINE_NOT_RUNNING" {
		t.Fatalf("without --wait the first failure is final: %v", err)
	}
	stdout, _, err := f.run(t, "machine", "url", "web", "--wait", "1m")
	if err != nil || stdout != "https://web.example.test\n" || lookups.Load() != 4 {
		t.Fatalf("stdout=%q lookups=%d err=%v", stdout, lookups.Load(), err)
	}
}

func TestMachineURLWaitGivesUpAndSaysWhatWasMissing(t *testing.T) {
	f, _ := startingMachine(t, 1<<40, nil)
	_, _, err := f.run(t, "machine", "url", "web", "--wait", "50ms")
	if cliErrorCode(err) != "SW_MACHINE_URL_WAIT_TIMEOUT" || !strings.Contains(err.Error(), "boat/web is starting") {
		t.Fatalf("err=%v", err)
	}
	if _, _, err := f.run(t, "machine", "url", "web", "--wait", "-1s"); cliErrorCode(err) != "SW_MACHINE_URL_WAIT_INVALID" {
		t.Fatalf("err=%v", err)
	}
}

// The edge swaps the token for a cookie with a redirect whether or not anything listens, and
// only then says 502. With --port the wait must last until the service itself answers.
func TestMachineURLWaitWithAPortHoldsUntilTheServiceAnswers(t *testing.T) {
	var asked atomic.Int64
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("_token") == "secret" {
			http.SetCookie(w, &http.Cookie{Name: "_port_auth", Value: "ok", Path: "/"})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		if cookie, err := r.Cookie("_port_auth"); err != nil || cookie.Value != "ok" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if asked.Add(1) < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(edge.Close)
	f, _ := startingMachine(t, 1, map[string]any{
		"machine": "boat/web", "provider": "boat", "port": 3000, "url": edge.URL, "launch_url": edge.URL + "/?_token=secret", "token_protected": true,
	})
	stdout, stderr, err := f.run(t, "machine", "url", "web", "--port", "3000", "--wait", "1m")
	if err != nil || strings.TrimSpace(stdout) != edge.URL || asked.Load() != 3 {
		t.Fatalf("stdout=%q asked=%d err=%v", stdout, asked.Load(), err)
	}
	if strings.Contains(stdout+stderr, "secret") {
		t.Fatalf("the token was printed: %q %q", stdout, stderr)
	}

	edge.Close()
	_, stderr, err = f.run(t, "machine", "url", "web", "--port", "3000", "--wait", "50ms")
	if cliErrorCode(err) != "SW_MACHINE_URL_WAIT_TIMEOUT" || !strings.Contains(err.Error(), "nothing answers on port 3000") {
		t.Fatalf("err=%v", err)
	}
	if strings.Contains(stderr+err.Error(), "secret") {
		t.Fatalf("the token was printed: %q %v", stderr, err)
	}
}

// A service that is not HTTP still counts as something answering.
func TestMachineURLWaitAcceptsAServiceThatIsNotHTTP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_, _ = conn.Write([]byte("SSH-2.0-test\r\n"))
			_, _ = conn.Read(make([]byte, 1024))
			_ = conn.Close()
		}
	}()
	address := url.URL{Scheme: "http", Host: listener.Addr().String()}
	port := listener.Addr().(*net.TCPAddr).Port
	f, _ := startingMachine(t, 1, map[string]any{"machine": "boat/web", "provider": "boat", "port": port, "url": address.String()})
	if _, _, err := f.run(t, "machine", "url", "web", "--port", strconv.Itoa(port), "--wait", "10s"); err != nil {
		t.Fatal(err)
	}
}

// An address that only opens through sw forward is asked from inside the guest, where a database
// or an SSH server must count as up as well as a web server.
func TestGuestPortAnswersForAnyServiceAndNotForAShutPort(t *testing.T) {
	listen := func(serve func(net.Conn)) string {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				serve(conn)
			}
		}()
		return strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	}
	banner := listen(func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-test\r\n")); _ = c.Close() })
	hangsUp := listen(func(c net.Conn) { _ = c.Close() })
	web := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(web.Close)
	shut := httptest.NewServer(http.NotFoundHandler())
	shutPort := urlPort(t, shut.URL)
	shut.Close()

	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is not on this host")
	}
	for _, tools := range [][]string{{"curl"}, {"bash"}, {"python3"}} {
		t.Run(tools[0], func(t *testing.T) {
			bin := t.TempDir()
			if err := os.Symlink(shPath, filepath.Join(bin, "sh")); err != nil {
				t.Fatal(err)
			}
			for _, tool := range tools {
				path := findStandaloneTool(t, shPath, tool)
				if path == "" {
					t.Skip(tool + " is not available standalone on this host")
				}
				if err := os.Symlink(path, filepath.Join(bin, tool)); err != nil {
					t.Fatal(err)
				}
			}
			for name, c := range map[string]struct {
				port string
				up   bool
			}{"banner": {banner, true}, "hangs up": {hangsUp, true}, "web": {urlPort(t, web.URL), true}, "shut": {shutPort, false}} {
				probe := exec.Command(filepath.Join(bin, "sh"), "-c", guestPortAnswersScript, "sw-url-wait", c.port) // #nosec G204 -- the script under test.
				probe.Env = []string{"PATH=" + bin}
				if out, err := probe.CombinedOutput(); (err == nil) != c.up {
					t.Errorf("%s: up=%t, want %t (%v %s)", name, err == nil, c.up, err, out)
				}
			}
		})
	}
}

// findStandaloneTool locates an executable on PATH that can run with PATH
// restricted to only sh and itself, skipping wrapper shims (such as pyenv
// shims that invoke `#!/usr/bin/env bash` or another shim manager).
func findStandaloneTool(t *testing.T, shPath, tool string) string {
	t.Helper()
	seen := map[string]bool{}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, tool)
		if seen[cand] {
			continue
		}
		seen[cand] = true
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			continue
		}
		if tool != "python3" {
			return cand
		}
		probeDir := t.TempDir()
		if err := os.Symlink(shPath, filepath.Join(probeDir, "sh")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(cand, filepath.Join(probeDir, tool)); err != nil {
			t.Fatal(err)
		}
		check := exec.Command(filepath.Join(probeDir, tool), "-c", "import socket") // #nosec G204 -- probing PATH candidates in test.
		check.Env = []string{"PATH=" + probeDir}
		if check.Run() == nil {
			return cand
		}
	}
	return ""
}

func urlPort(t *testing.T, address string) string {
	t.Helper()
	parsed, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Port()
}
