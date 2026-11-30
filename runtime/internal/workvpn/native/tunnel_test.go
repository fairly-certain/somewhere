package native

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
)

// fakeOpenVPN plays OpenVPN's side of the management socket from a script: lines
// starting with ">" are sent, and the others are lines it waits to receive.
func fakeOpenVPN(t *testing.T, script []string) (string, <-chan []string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "fmt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "management.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	received := make(chan []string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		var got []string
		defer func() { received <- got }()
		for _, line := range script {
			if strings.HasPrefix(line, ">") {
				if _, err := fmt.Fprintln(conn, line); err != nil {
					return
				}
				continue
			}
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			text, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			got = append(got, strings.TrimSuffix(text, "\n"))
		}
		// Keep the connection until the client sends its last line or closes.
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if text, err := reader.ReadString('\n'); err == nil {
			got = append(got, strings.TrimSuffix(text, "\n"))
		}
	}()
	return path, received
}

type fakeHelper struct {
	mu       sync.Mutex
	commands []string
	state    helper.State
}

func (f *fakeHelper) call(_ context.Context, command string) (helper.State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, command)
	if command == helper.CommandRoutes {
		f.state.Routes = []string{"10.101.134.75/32"}
	}
	return f.state, nil
}

func (f *fakeHelper) calls() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.commands, ",")
}

// controlledService runs the work VPN service with the helper engine on a control
// socket, as Serve does, and returns the socket.
func controlledService(t *testing.T, fake *fakeHelper, tunnel *Tunnel) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "fnc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(context.Background())
	listener, err := listenControl(ctx, filepath.Join(dir, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	engine := HelperEngine{Helper: fake.call, Tunnel: tunnel}
	gateway := workvpn.Config{Username: "native-test", Routes: []string{"10.101.134.75/32", "10.0.0.2/32"}, DNSServer: "10.0.0.2", DNSDomains: []string{"work.test"}}
	service := workvpn.NewService(gateway, engine, filepath.Join(dir, "intent.json"))
	done := make(chan error, 1)
	go func() { done <- service.ServeControl(ctx, listener, nil) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return filepath.Join(dir, "control.sock")
}

func control(t *testing.T, socket, action string, extra ...string) workvpn.Status {
	t.Helper()
	request := workvpn.Request{Protocol: workvpn.Protocol, Action: action}
	if len(extra) == 2 {
		request.AttemptID, request.Code = extra[0], extra[1]
	}
	response, err := workvpn.CallAt(context.Background(), socket, request)
	if err != nil || response.Error != "" {
		t.Fatalf("%s: %v %s", action, err, response.Error)
	}
	return response.Status
}

func awaitState(t *testing.T, socket, state string) workvpn.Status {
	t.Helper()
	var status workvpn.Status
	if !wait.For(5*time.Second, func() bool { status = control(t, socket, "status"); return status.State == state }) {
		t.Fatalf("state %q (problem %q), want %q", status.State, status.Problem, state)
	}
	return status
}

func TestTheControlSocketConnectsTheHelpersTunnelWithACode(t *testing.T) {
	path, received := fakeOpenVPN(t, []string{
		">INFO:OpenVPN Management Interface Version 6",
		">HOLD:Waiting for hold release:0",
		"state on",
		"hold release",
		// The service also answers the hold it was sent on connecting.
		"hold release",
		">PASSWORD:Need 'Auth' username/password",
		`username "Auth" "native-test"`,
		`password "Auth" "123456"`,
		">STATE:1793484766,CONNECTED,SUCCESS,10.250.0.1,,,,",
	})
	fake := &fakeHelper{state: helper.State{Running: true, Tunnel: "utun10", Management: path}}
	tunnel := &Tunnel{}
	socket := controlledService(t, fake, tunnel)

	// No saved intent starts the VPN at once, as on the cloud gateway.
	needs := awaitState(t, socket, "needs-code")
	if _, err := tunnel.Dial(context.Background(), "tcp", "10.101.134.75:443"); err == nil {
		t.Fatal("a dial left before the tunnel connected")
	}
	control(t, socket, "code", needs.AttemptID, "123456")
	awaitState(t, socket, "connected")
	if tunnel.Name() != "utun10" {
		t.Fatalf("tunnel %q after connecting", tunnel.Name())
	}

	status := control(t, socket, "disconnect")
	if status.State != "disconnected" || status.Desired {
		t.Fatalf("after disconnect: %+v", status)
	}
	got := <-received
	if last := got[len(got)-1]; last != "signal SIGTERM" {
		t.Fatalf("on disconnect, OpenVPN got %q; all: %q", last, got)
	}
	if calls := fake.calls(); calls != "start,routes,stop" {
		t.Fatalf("helper calls: %s", calls)
	}
	if tunnel.Name() != "" {
		t.Fatalf("tunnel %q after disconnecting", tunnel.Name())
	}
}

func TestASecondGatewayCannotTakeTheControlSocket(t *testing.T) {
	socket := controlledService(t, &fakeHelper{state: helper.State{Management: "/nonexistent"}}, &Tunnel{})
	if _, err := listenControl(context.Background(), socket); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("err = %v", err)
	}
}

func TestTunnelClearsInterfaceNameWhenOpenVPNNeedsCodeAgain(t *testing.T) {
	path, _ := fakeOpenVPN(t, []string{
		">INFO:OpenVPN Management Interface Version 6",
		"state on",
		"hold release",
		">PASSWORD:Need 'Auth' username/password",
		`username "Auth" "native-test"`,
		`password "Auth" "123456"`,
		">STATE:1793484766,CONNECTED,SUCCESS,10.250.0.1,,,,",
		"signal SIGUSR1",
		">STATE:1793484800,RECONNECTING,SIGUSR1,,,,,",
		">PASSWORD:Need 'Auth' username/password",
	})
	fake := &fakeHelper{state: helper.State{Running: true, Tunnel: "utun10", Management: path}}
	tunnel := &Tunnel{}
	dir, err := os.MkdirTemp("/tmp", "fnr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(context.Background())
	socket := filepath.Join(dir, "control.sock")
	listener, err := listenControl(ctx, socket)
	if err != nil {
		t.Fatal(err)
	}
	engine := HelperEngine{Helper: fake.call, Tunnel: tunnel}
	gateway := workvpn.Config{Username: "native-test", Routes: []string{"10.101.134.75/32", "10.0.0.2/32"}, DNSServer: "10.0.0.2", DNSDomains: []string{"work.test"}}
	service := workvpn.NewService(gateway, engine, filepath.Join(dir, "intent.json"))
	done := make(chan error, 1)
	go func() { done <- service.ServeControl(ctx, listener, nil) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})

	needs := awaitState(t, socket, "needs-code")
	control(t, socket, "code", needs.AttemptID, "123456")
	awaitState(t, socket, "connected")
	if tunnel.Name() != "utun10" {
		t.Fatalf("tunnel %q after connecting", tunnel.Name())
	}

	if err := service.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if tunnel.Name() != "" {
		t.Fatalf("tunnel %q not cleared immediately after Restart", tunnel.Name())
	}
	awaitState(t, socket, "needs-code")
	if _, err := tunnel.Dial(context.Background(), "udp", "8.8.8.8:53"); err == nil || !strings.Contains(err.Error(), "not connected") {
		t.Fatalf("dial while needs-code: %v, want not connected", err)
	}
}
