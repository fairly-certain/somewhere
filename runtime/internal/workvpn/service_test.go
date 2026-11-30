package workvpn

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
)

func validConfig() Config {
	return Config{Username: "developer", Routes: []string{"10.101.134.75/32", "8.8.8.8/32"}, DNSServer: "8.8.8.8", DNSDomains: []string{"tools.example.test"}}
}

func TestCodeBelongsToOneCurrentRequestAndIsNeverInStatus(t *testing.T) {
	s := newService(validConfig())
	server, client := net.Pipe()
	defer func() { _ = server.Close(); _ = client.Close() }()
	s.management = server
	s.event(">PASSWORD:Need 'Auth' username/password")
	first := s.snapshot()
	s.event(">PASSWORD:Need 'Auth' username/password")
	second := s.snapshot()
	if first.AttemptID == "" || first.AttemptID == second.AttemptID {
		t.Fatal("new authentication request did not invalidate the old request")
	}
	if err := s.submit(Request{AttemptID: first.AttemptID, Code: "123456"}); err == nil {
		t.Fatal("stale authentication request accepted")
	}
	written := make(chan error, 1)
	go func() { written <- s.submit(Request{AttemptID: second.AttemptID, Code: "654321"}) }()
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	username, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	password, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if username != "username \"Auth\" \"developer\"\n" || password != "password \"Auth\" \"654321\"\n" {
		t.Fatal("management authentication commands do not match the required protocol")
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if err := s.submit(Request{AttemptID: second.AttemptID, Code: "654321"}); err == nil {
		t.Fatal("authentication request accepted twice")
	}
	s.event(">PASSWORD:Verification Failed: 'Auth' ['654321']")
	status := s.snapshot()
	data, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if status.State != "authentication-failed" || status.AttemptID != "" || strings.Contains(string(data), "654321") {
		t.Fatal("failed authentication retained an old request or leaked authentication material")
	}
}

func TestUnknownCertificatePromptAndConnectionStateAreDistinct(t *testing.T) {
	s := newService(validConfig())
	s.event(">PASSWORD:Need 'Private Key' password")
	if s.snapshot().State != "manual-renewal-required" {
		t.Fatal("private key passphrase was mistaken for an OTP request")
	}
	s.event(">STATE:123,CONNECTED,SUCCESS,10.99.0.1,203.0.113.1,1194")
	status := s.snapshot()
	if status.State != "connected" || status.WorkAccess != "not-verified" {
		t.Fatal("connected tunnel incorrectly claims verified application access")
	}
}

func TestWorkInventoryExcludesManagementAndRequiresDNSRoute(t *testing.T) {
	for _, route := range []string{"0.0.0.0/0", "10.0.0.0/8", "100.64.0.0/10", "172.31.254.0/28", "169.254.169.254/32", "192.168.122.0/24", "::/0"} {
		t.Run(route, func(t *testing.T) {
			c := validConfig()
			c.Routes = append(c.Routes, route)
			if err := c.Validate(); err == nil {
				t.Fatal("protected network accepted as a work route")
			}
		})
	}
	c := validConfig()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.DNSServer = "10.100.5.230"
	if err := c.Validate(); err == nil {
		t.Fatal("DNS upstream outside the explicit tunnel routes was accepted")
	}
}

func trialBundle() Bundle {
	return Bundle{Config: validConfig(), Files: map[string][]byte{
		"config.conf": []byte("remote vpn.example.test 1194 udp\nca ca.crt\ncert cert.crt\nkey key.key\ntls-auth ta.key 1\nremote-cert-tls server\nredirect-gateway def1\nroute 10.0.0.0 255.0.0.0\nauth-user-pass saved.txt\n"),
		"ca.crt":      []byte("test CA"), "cert.crt": []byte("test certificate"), "key.key": []byte("test private key placeholder"), "ta.key": []byte("test TLS auth placeholder"),
	}}
}

func TestProfileImportReplacesBroadRoutesAndRejectsExecutableHooks(t *testing.T) {
	b := trialBundle()
	profile, err := b.OpenVPNConfig()
	if err != nil {
		t.Fatal(err)
	}
	for _, unsafe := range []string{"redirect-gateway", "route 10.0.0.0 ", "saved.txt"} {
		if strings.Contains(profile, unsafe) {
			t.Fatalf("unsafe imported setting survived: %s", unsafe)
		}
	}
	if !strings.Contains(profile, "route 10.101.134.75 255.255.255.255 vpn_gateway") || !strings.Contains(profile, "route-nopull\n") {
		t.Fatal("explicit split routing was not installed")
	}
	for _, directive := range []string{"up /tmp/script", "plugin /tmp/plugin", "remote-cert-tls client"} {
		modified := trialBundle()
		modified.Files["config.conf"] = append(modified.Files["config.conf"], []byte(directive+"\n")...)
		if _, err := modified.OpenVPNConfig(); err == nil {
			t.Fatal("unsafe profile directive was accepted")
		}
	}
}

// TestEventsSendTheStatusAtOnceThenEachChange runs in a synctest bubble, so the
// stream's ticker moves on a fake clock.
func TestEventsSendTheStatusAtOnceThenEachChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newService(Config{})
		ctx, cancel := context.WithCancel(context.Background())
		recorder := httptest.NewRecorder()
		finished := make(chan struct{})
		go func() {
			s.events(ctx, recorder)
			close(finished)
		}()
		// The first status goes at once, before the stream waits on its ticker.
		synctest.Wait()
		s.mu.Lock()
		s.status.State, s.status.AttemptID = "needs-code", "a1"
		s.mu.Unlock()
		// The change goes at the next tick, and the ticks after it send nothing more.
		wait.Advance(900 * time.Millisecond)
		synctest.Wait()
		cancel()
		<-finished
		lines := strings.Split(strings.TrimSpace(recorder.Body.String()), "\n")
		if len(lines) != 2 || !strings.Contains(lines[0], `"state":"disconnected"`) || !strings.Contains(lines[1], `"attempt_id":"a1"`) {
			t.Fatalf("events:\n%s", recorder.Body.String())
		}
	})
}

// fakeEngine hands the service one end of a pipe and plays OpenVPN on the other.
type fakeEngine struct {
	openErr   error
	openvpn   chan net.Conn
	connected func() error
}

func (e *fakeEngine) Open(ctx context.Context) (net.Conn, <-chan struct{}, error) {
	if e.openErr != nil {
		return nil, nil, e.openErr
	}
	service, openvpn := net.Pipe()
	exited := make(chan struct{})
	go func() { <-ctx.Done(); _ = openvpn.Close(); close(exited) }()
	e.openvpn <- openvpn
	return service, exited, nil
}

func (e *fakeEngine) Connected(context.Context) error { return e.connected() }

func waitState(t *testing.T, s *Service, state string) Status {
	t.Helper()
	var status Status
	if !wait.For(2*time.Second, func() bool { status = s.Snapshot(); return status.State == state }) {
		t.Fatalf("state %q, want %q (problem %q)", status.State, state, status.Problem)
	}
	return status
}

func TestEngineRoutesBeforeTheServiceReportsConnected(t *testing.T) {
	routed := make(chan struct{}, 1)
	engine := &fakeEngine{openvpn: make(chan net.Conn, 1), connected: func() error { routed <- struct{}{}; return nil }}
	s := NewService(validConfig(), engine, t.TempDir()+"/intent.json")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s.start(ctx); err != nil {
		t.Fatal(err)
	}
	openvpn := <-engine.openvpn
	reader := bufio.NewReader(openvpn)
	for _, want := range []string{"state on\n", "hold release\n"} {
		if line, err := reader.ReadString('\n'); err != nil || line != want {
			t.Fatalf("read %q, %v; want %q", line, err, want)
		}
	}
	// A second hold, as after a restart, is released too.
	go func() { _, _ = io.WriteString(openvpn, ">HOLD:Waiting for hold release:0\n") }()
	if line, err := reader.ReadString('\n'); err != nil || line != "hold release\n" {
		t.Fatalf("read %q, %v after a second hold", line, err)
	}
	go func() { _, _ = io.WriteString(openvpn, ">STATE:1,CONNECTED,SUCCESS,10.99.0.2,203.0.113.1\n") }()
	<-routed
	waitState(t, s, "connected")
}

func TestEngineFailuresEndTheSessionWithAProblem(t *testing.T) {
	failing := &fakeEngine{openErr: errors.New("helper refused")}
	s := NewService(validConfig(), failing, t.TempDir()+"/intent.json")
	if err := s.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if status := waitState(t, s, "disconnected"); status.Problem != "vpn-start-failed" || !status.Desired {
		t.Fatalf("problem %q, desired %v after a failed start", status.Problem, status.Desired)
	}

	unrouted := &fakeEngine{openvpn: make(chan net.Conn, 1), connected: func() error { return errors.New("no routes") }}
	s = NewService(validConfig(), unrouted, t.TempDir()+"/intent.json")
	if err := s.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	openvpn := <-unrouted.openvpn
	go func() { _, _ = io.Copy(io.Discard, openvpn) }()
	_, _ = io.WriteString(openvpn, ">STATE:1,CONNECTED,SUCCESS,10.99.0.2,203.0.113.1\n")
	if status := waitState(t, s, "manual-renewal-required"); status.Problem != "tunnel-routes-failed" {
		t.Fatalf("problem %q after the routes failed", status.Problem)
	}
}

func TestRestartAsksOpenVPNForANewSessionOnlyWhileItRuns(t *testing.T) {
	s := newService(validConfig())
	if err := s.Restart(); err == nil {
		t.Fatal("restarted with no OpenVPN")
	}
	server, client := net.Pipe()
	defer func() { _ = server.Close(); _ = client.Close() }()
	s.management, s.status.Desired = server, true
	go func() { _ = s.Restart() }()
	if line, err := bufio.NewReader(client).ReadString('\n'); err != nil || line != "signal SIGUSR1\n" {
		t.Fatalf("read %q, %v", line, err)
	}
}

// Turning the gateway off stops OpenVPN, reports off, refuses a connect and keeps it off
// across a restart of the service; turning it on clears off and starts OpenVPN again.
func TestOffStopsTheTunnelAndKeepsItOffUntilOn(t *testing.T) {
	engine := &fakeEngine{openvpn: make(chan net.Conn, 4), connected: func() error { return nil }}
	intent := t.TempDir() + "/intent.json"
	s := NewService(validConfig(), engine, intent)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := s.handle(ctx, Request{Protocol: Protocol, Action: "connect"}); err != nil {
		t.Fatal(err)
	}
	openvpn := <-engine.openvpn
	go func() { _, _ = io.Copy(io.Discard, openvpn) }()
	status, err := s.handle(ctx, Request{Protocol: Protocol, Action: "off"})
	if err != nil || !status.Off() || status.Desired || !s.Off() {
		t.Fatalf("off: %+v %v", status, err)
	}
	if status, err := s.handle(ctx, Request{Protocol: Protocol, Action: "connect"}); err == nil || !status.Off() || !strings.Contains(err.Error(), "sw vpn on") {
		t.Fatalf("a connect while off: %+v %v", status, err)
	}
	if data, err := os.ReadFile(intent); err != nil || string(data) != `{"connect":false,"off":true}` {
		t.Fatalf("intent %s %v", data, err)
	}

	// A restarted gateway reads the intent and stays off.
	restarted := NewService(validConfig(), engine, intent)
	// macOS caps a socket path near 104 bytes, which a test's own folder can pass.
	dir, err := os.MkdirTemp("", "vpn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	listener, err := net.Listen("unix", dir+"/control.sock")
	if err != nil {
		t.Fatal(err)
	}
	served, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- restarted.ServeControl(served, listener, nil) }()
	if waitState(t, restarted, StateOff); len(engine.openvpn) != 0 {
		t.Fatal("a gateway turned off started OpenVPN after a restart")
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	status, err = s.handle(ctx, Request{Protocol: Protocol, Action: "on"})
	if err != nil || status.Off() || !status.Desired || s.Off() {
		t.Fatalf("on: %+v %v", status, err)
	}
	openvpn = <-engine.openvpn
	go func() { _, _ = io.Copy(io.Discard, openvpn) }()
	if data, err := os.ReadFile(intent); err != nil || string(data) != `{"connect":true}` {
		t.Fatalf("intent after on %s %v", data, err)
	}
}
