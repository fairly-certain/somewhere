package cli

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// launchdClock is the clock of the waits on launchd: After fires at once and moves Now by
// what it was asked, so a wait that would take a minute takes no time and the test never
// sleeps.
type launchdClock struct {
	mu    sync.Mutex
	now   time.Time
	waits []time.Duration
}

func (c *launchdClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *launchdClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	c.waits = append(c.waits, d)
	fired := make(chan time.Time, 1)
	fired <- c.now
	return fired
}

func (c *launchdClock) waited() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.waits)
}

// newClockedLaunchd is a macOS home whose launchctl keeps the agent's state and whose waits
// run on a launchdClock, with the agent installed once.
func newClockedLaunchd(t *testing.T) (*daemonHome, *fakeLaunchctl, *launchdClock, string) {
	t.Helper()
	h := newLaunchdHome(t, "v1.5.0")
	plist := filepath.Join(h.setup.home, "Library", "LaunchAgents", DaemonAgentLabel+".plist")
	launchctl := &fakeLaunchctl{Keyed: h.runner, plist: plist}
	clock := &launchdClock{now: time.Date(2026, 11, 25, 21, 0, 0, 0, time.UTC)}
	h.setup.run, h.setup.now, h.setup.after = launchctl, clock.Now, clock.After
	// The production poll: the clock is fake, so a minute's wait at the harness's 10ms
	// poll would only spin 6,000 times through the same answers.
	h.setup.wait, h.setup.poll = time.Minute, 250*time.Millisecond
	if _, err := h.setup.install(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	launchctl.sequence()
	return h, launchctl, clock, plist
}

func readFingerprint(t *testing.T, h *daemonHome) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(h.setup.stateDir(), "launchd-agent.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

func TestLaunchdAgentRecordsItsFingerprintAndLeavesAnUnchangedAgentAlone(t *testing.T) {
	h, launchctl, _, plist := newClockedLaunchd(t)
	recorded := readFingerprint(t, h)
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(recorded) {
		t.Fatalf("fingerprint %q", recorded)
	}
	content, err := os.ReadFile(plist)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "<key>ProcessType</key>\n\t<string>Interactive</string>") {
		t.Fatalf("launchd plist must declare Interactive ProcessType to avoid utility QoS clamping:\n%s", content)
	}
	if got := (launchdAgent{h.setup}).fingerprint(content); got != recorded {
		t.Fatalf("recorded %s, current %s", recorded, got)
	}
	if info, err := os.Stat(filepath.Join(h.setup.stateDir(), "launchd-agent.sha256")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info, err)
	}
	if _, err := h.setup.install(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if steps := launchctl.sequence(); slices.Contains(steps, "bootout") || slices.Contains(steps, "bootstrap") {
		t.Fatalf("an unchanged agent was reloaded: %v", steps)
	}
	if readFingerprint(t, h) != recorded {
		t.Fatal("the fingerprint changed with nothing")
	}

	// The fingerprint follows the build the program path resolves to.
	build, err := os.Readlink(h.setup.link())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(build, []byte("a different forged build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := (launchdAgent{h.setup}).fingerprint(content); got == recorded {
		t.Fatal("replacing the forged build did not change the fingerprint")
	}
}

func TestLaunchdAgentThatDriftedIsBootedOutWaitedForAndBootstrappedAgain(t *testing.T) {
	cases := map[string]struct {
		tamper   func(t *testing.T, h *daemonHome, launchctl *fakeLaunchctl)
		reloaded bool
	}{
		"the forged build changed behind the plist": {func(t *testing.T, h *daemonHome, _ *fakeLaunchctl) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(h.setup.stateDir(), "launchd-agent.sha256"), []byte(strings.Repeat("0", 64)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, true},
		"launchd runs another program": {func(_ *testing.T, _ *daemonHome, launchctl *fakeLaunchctl) {
			launchctl.printOut = "program = /Users/old/.local/bin/forged-previous\nstate = running\n"
		}, true},
		"launchd lists the job's program as its first argument": {func(_ *testing.T, _ *daemonHome, launchctl *fakeLaunchctl) {
			launchctl.printOut = "arguments = {\n\t/stale/forged\n\t--tailnet\n}\nstate = running\n"
		}, true},
		"launchd refused the build with EX_CONFIG": {func(_ *testing.T, _ *daemonHome, launchctl *fakeLaunchctl) {
			launchctl.printOut = "state = not running\n\tlast exit code = 78: EX_CONFIG\n"
		}, true},
		"launchd reports a launch constraint violation": {func(_ *testing.T, _ *daemonHome, launchctl *fakeLaunchctl) {
			launchctl.printOut = "state = not running\n\tspawn failed: Launch Constraint Violation\n"
		}, true},
		"an ordinary crash is KeepAlive's to restart": {func(_ *testing.T, _ *daemonHome, launchctl *fakeLaunchctl) {
			launchctl.printOut = "state = running\n\tlast exit code = 1\n"
		}, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h, launchctl, clock, _ := newClockedLaunchd(t)
			c.tamper(t, h, launchctl)
			launchctl.linger = 2
			result, err := h.setup.install(t.Context(), "")
			if err != nil {
				t.Fatalf("%v; steps %v", err, launchctl.sequence())
			}
			steps := launchctl.sequence()
			bootout := slices.Index(steps, "bootout")
			if !c.reloaded {
				if bootout >= 0 || result.GaveWay {
					t.Fatalf("an agent without drift was reloaded: %v", steps)
				}
				return
			}
			want := []string{"bootout", "print: loaded", "print: loaded", "print: not found", "bootstrap"}
			if bootout < 0 || !slices.Equal(steps[bootout:], want) {
				t.Fatalf("steps %v, want %v after the first check", steps, want)
			}
			if clock.waited() == 0 {
				t.Fatal("the wait for launchd to let go did not run on the injected clock")
			}
			current, _ := os.ReadFile(result.Units[0])
			if got := readFingerprint(t, h); got != (launchdAgent{h.setup}).fingerprint(current) {
				t.Fatalf("the fingerprint was not recorded again: %s", got)
			}
		})
	}
}

func TestLaunchdAgentWithoutAFingerprintGetsOneWithoutBeingReloaded(t *testing.T) {
	h, launchctl, _, _ := newClockedLaunchd(t)
	path := filepath.Join(h.setup.stateDir(), "launchd-agent.sha256")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := h.setup.install(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if steps := launchctl.sequence(); slices.Contains(steps, "bootout") || slices.Contains(steps, "bootstrap") {
		t.Fatalf("an agent loaded before fingerprints existed was reloaded: %v", steps)
	}
	if readFingerprint(t, h) == "" {
		t.Fatal("no fingerprint recorded")
	}
}

func TestLaunchdAgentThatLaunchdNeverLetsGoIsReportedOnTheInjectedClock(t *testing.T) {
	h, launchctl, clock, _ := newClockedLaunchd(t)
	launchctl.printOut = "state = not running\n\tlast exit code = 78\n"
	launchctl.mu.Lock()
	launchctl.linger = 1 << 30
	launchctl.mu.Unlock()
	_, err := h.setup.install(t.Context(), "")
	if reason(err) != "SW_DAEMON_INSTALL_FAILED" || !strings.Contains(err.Error(), "still holds") {
		t.Fatalf("%v", err)
	}
	if steps := launchctl.sequence(); slices.Contains(steps, "bootstrap") {
		t.Fatalf("bootstrapped over a job still loaded: %v", steps)
	}
	// A minute of polls at the default poll, none of them real.
	if got := clock.waited(); got < 2 {
		t.Fatalf("waited %d times", got)
	}
}

func TestDaemonUninstallRemovesTheFingerprint(t *testing.T) {
	h, _, _, _ := newClockedLaunchd(t)
	path := filepath.Join(h.setup.stateDir(), "launchd-agent.sha256")
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if _, err := h.setup.uninstall(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the fingerprint outlived the agent: %v", err)
	}
}

// plistStringValues extracts top-level <key>/<string> pairs from a launchd plist, failing
// the test if the XML is not well formed.
func plistStringValues(t *testing.T, data []byte) map[string]string {
	t.Helper()
	decoder := xml.NewDecoder(bytes.NewReader(data))
	values := map[string]string{}
	depth := 0
	var key, text string
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return values
		}
		if err != nil {
			t.Fatalf("the plist is not well formed XML: %v\n%s", err, data)
		}
		switch token := token.(type) {
		case xml.StartElement:
			text = ""
			if token.Name.Local == "dict" {
				depth++
			}
		case xml.CharData:
			text += string(token)
		case xml.EndElement:
			switch token.Name.Local {
			case "dict":
				depth--
			case "key":
				if depth == 1 {
					key = text
				}
			case "string":
				if depth == 1 && key != "" {
					values[key] = text
					key = ""
				}
			}
		}
	}
}

// Finding F203: launchd must capture forged's stdout and stderr separately from swd.log
// (under ~/Library/Logs/forged-launchd.log) so errors are not double-written, rotation does
// not leave launchd appending to swd.log.1, and errors survive store-volume failure (F51).
// Upgrading from an older plist that targeted swd.log must reload the agent.
func TestLaunchdPlistRoutesOutputSeparatelyFromForgedLog(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Alice & Bob")
	s := daemonSetup{
		home:   home,
		goos:   "darwin",
		uid:    501,
		socket: filepath.Join(home, ".local", "state", "somewhere", "sw-api.sock"),
	}
	agent := launchdAgent{s}
	raw, err := agent.plist()
	if err != nil {
		t.Fatal(err)
	}
	wantLog := filepath.Join(home, "Library", "Logs", "forged-launchd.log")
	if got := agent.serviceLogPath(); got != wantLog {
		t.Fatalf("serviceLogPath = %q, want %q", got, wantLog)
	}
	values := plistStringValues(t, raw)
	for _, k := range []string{"StandardOutPath", "StandardErrorPath"} {
		got := values[k]
		if got != wantLog {
			t.Errorf("%s = %q, want %q", k, got, wantLog)
		}
		if got == s.logPath() {
			t.Errorf("%s must not equal swd.log (%q)", k, s.logPath())
		}
		if strings.HasPrefix(got, s.stateDir()+string(filepath.Separator)) {
			t.Errorf("%s (%q) must live outside the store's state directory (%q)", k, got, s.stateDir())
		}
		if strings.Contains(got, "swd.log") {
			t.Errorf("%s (%q) must not reference swd.log", k, got)
		}
	}
	if !strings.Contains(string(raw), "Alice &amp; Bob") {
		t.Fatalf("XML escaping did not escape the home directory in the plist:\n%s", raw)
	}

	// Upgrading an installed agent whose on-disk plist still points StandardOutPath and
	// StandardErrorPath at swd.log boots it out, rewrites the plist, creates ~/Library/Logs,
	// and bootstraps the updated agent.
	h, launchctl, _, plistPath := newClockedLaunchd(t)
	legacy, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatal(err)
	}
	serviceLog := (launchdAgent{h.setup}).serviceLogPath()
	oldPlist := strings.ReplaceAll(string(legacy), serviceLog, h.setup.logPath())
	if !strings.Contains(oldPlist, h.setup.logPath()) {
		t.Fatalf("failed to construct legacy plist:\n%s", oldPlist)
	}
	if err := os.WriteFile(plistPath, []byte(oldPlist), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Dir(serviceLog)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.setup.install(t.Context(), ""); err != nil {
		t.Fatalf("upgrade from legacy plist failed: %v", err)
	}
	steps := launchctl.sequence()
	if !slices.Contains(steps, "bootout") || !slices.Contains(steps, "bootstrap") {
		t.Fatalf("legacy plist targeting swd.log was not reloaded: %v", steps)
	}
	updated, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatal(err)
	}
	updatedValues := plistStringValues(t, updated)
	if updatedValues["StandardOutPath"] != serviceLog || updatedValues["StandardErrorPath"] != serviceLog {
		t.Fatalf("reloaded plist still has wrong output paths: %+v", updatedValues)
	}
	if info, err := os.Stat(filepath.Dir(serviceLog)); err != nil || !info.IsDir() {
		t.Fatalf("launchd log directory %s was not created on upgrade: %v", filepath.Dir(serviceLog), err)
	}
}
