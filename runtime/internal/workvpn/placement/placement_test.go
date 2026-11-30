package placement

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/gcp"
)

func TestParseDefaultsToRemote(t *testing.T) {
	for value, want := range map[string]Name{"": Remote, "remote": Remote, "local": Local, "native": Native} {
		if got, err := Parse(value); err != nil || got != want {
			t.Errorf("Parse(%q) = %q, %v", value, got, err)
		}
	}
	if _, err := Parse("cloud"); err == nil {
		t.Error("an unknown placement was accepted")
	}
}

// fakeSSH answers sw-vpnd commands the way the gateway does.
type fakeSSH struct {
	commands []string
	stdin    []string
}

func (f *fakeSSH) Run(_ context.Context, c runner.Command) (runner.Result, error) {
	f.commands = append(f.commands, c.Name+" "+strings.Join(c.Args, " "))
	if c.Stdin != nil {
		data, _ := io.ReadAll(c.Stdin)
		f.stdin = append(f.stdin, string(data))
	}
	// Args are ssh, root@target, the daemon, then its subcommand.
	switch c.Args[3] {
	case "request":
		return runner.Result{Stdout: []byte(`{"status":{"protocol":1,"state":"connected","work_access":"not-verified"}}`)}, nil
	case "health":
		return runner.Result{Stdout: []byte(`{"problems":[]}`)}, nil
	case "rules":
		return runner.Result{Stdout: []byte(`{"proxy_domains":["corp.example.com"],"dns_address":"100.64.0.1"}`)}, nil
	case "events":
		_, _ = io.WriteString(c.Stdout, "{\"state\":\"connected\"}\n")
		return runner.Result{}, nil
	}
	return runner.Result{}, errors.New("unexpected command")
}

func (f *fakeSSH) Replace(runner.Command) error { return errors.New("unused") }

func TestRemoteGatewaySpeaksToTheDaemonOverTailscaleSSH(t *testing.T) {
	ssh := &fakeSSH{}
	gateway := RemoteGateway{Target: "sw-work-vpn.example.ts.net", Runner: ssh}
	ctx := context.Background()

	response, err := gateway.Control(ctx, workvpn.Request{Protocol: workvpn.Protocol, Action: "code", AttemptID: "a1", Code: "123456"})
	if err != nil || response.Status.State != "connected" {
		t.Fatalf("control = %+v, %v", response, err)
	}
	if strings.Contains(strings.Join(ssh.commands, " "), "123456") || !strings.Contains(ssh.stdin[0], `"code":"123456"`) {
		t.Fatalf("the code must travel on stdin only: %q", ssh.commands)
	}
	if health := gateway.Health(ctx); health == nil || len(health.Problems) != 0 {
		t.Fatalf("health = %+v", health)
	}
	if rules, err := gateway.Rules(ctx, "add", "example.test"); err != nil || rules.DNSAddress != "100.64.0.1" {
		t.Fatalf("rules = %+v, %v", rules, err)
	}
	var events bytes.Buffer
	if err := gateway.Events(ctx, &events); err != nil || !strings.Contains(events.String(), "connected") {
		t.Fatalf("events = %q, %v", events.String(), err)
	}
	want := []string{
		"tailscale ssh root@sw-work-vpn.example.ts.net /usr/local/sbin/sw-vpnd request",
		"tailscale ssh root@sw-work-vpn.example.ts.net /usr/local/sbin/sw-vpnd health",
		"tailscale ssh root@sw-work-vpn.example.ts.net /usr/local/sbin/sw-vpnd rules add example.test",
		"tailscale ssh root@sw-work-vpn.example.ts.net /usr/local/sbin/sw-vpnd events",
	}
	if strings.Join(ssh.commands, "\n") != strings.Join(want, "\n") {
		t.Fatalf("commands:\n%s", strings.Join(ssh.commands, "\n"))
	}
}

func TestRemoteStatusKeepsTheExistingReport(t *testing.T) {
	status := RemoteStatus(gcp.Status{Project: "forge-work-vpn", Zone: "europe-west2-a", State: "disk-retained", VPN: "not-checked",
		Disk: &gcp.Disk{Name: "forge-work-vpn-boot", ID: "7022539709742980486"}})
	want := "project: forge-work-vpn\nzone: europe-west2-a\ninfrastructure: disk-retained\nvpn: not-checked\nretained disk: forge-work-vpn-boot (id=7022539709742980486)"
	if got := strings.Join(status.Report, "\n"); got != want {
		t.Fatalf("report:\n%s", got)
	}
	if status.Infrastructure.State != "disk-retained" || status.VPN != nil {
		t.Fatalf("status = %+v", status)
	}
}

func TestNativeEnsureStartsAGatewayThatDoesNotAnswer(t *testing.T) {
	started := false
	g := NativeGateway{Socket: filepath.Join(t.TempDir(), "control.sock"), Start: func(context.Context) error { started = true; return errors.New("not installed") }}
	if err := g.Ensure(context.Background()); err == nil || err.Error() != "not installed" || !started {
		t.Fatalf("err = %v, started %v", err, started)
	}
	if err := (NativeGateway{Socket: g.Socket}).Ensure(context.Background()); !errors.Is(err, workvpn.ErrGatewayUnreachable) {
		t.Fatalf("without Start: %v", err)
	}
	if err := (RemoteGateway{}).Ensure(context.Background()); err != nil {
		t.Fatalf("remote: %v", err)
	}
}
