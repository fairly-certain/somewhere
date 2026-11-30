package native

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func routeGet(iface string) runner.FakeResult {
	return runner.FakeResult{Result: runner.Result{Stdout: []byte("   route to: 10.0.0.1\n  interface: " + iface + "\n      flags: <UP,DONE>\n")}}
}

func TestConflictsNameOtherTunnelsButNotTheGatewaysOwn(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("reads the macOS routing table")
	}
	// utun97 and utun98 do not exist, so neither carries a tailnet address.
	fake := &runner.Fake{Responses: []runner.FakeResult{routeGet("utun97"), routeGet("utun98"), routeGet("utun10"), routeGet("en0")}}
	problems := Conflicts(context.Background(), fake, []string{"10.101.134.75/32", "10.0.0.0/16", "192.0.2.0/24"}, "utun10")
	text := strings.Join(problems, "\n")
	if len(problems) != 2 || !strings.Contains(text, "utun97 carries all") || !strings.Contains(text, "utun98 routes work addresses 10.101.134.75/32") {
		t.Fatalf("problems:\n%s", text)
	}
	if calls, _ := fake.Snapshot(); len(calls) != 4 || calls[0].Args[2] != "default" || calls[2].Args[2] != "10.0.0.0" {
		t.Fatalf("calls: %+v", calls)
	}

	quiet := &runner.Fake{Responses: []runner.FakeResult{routeGet("en0"), routeGet("utun10")}}
	if problems := Conflicts(context.Background(), quiet, []string{"10.0.0.0/16"}, "utun10"); len(problems) != 0 {
		t.Fatalf("own tunnel reported: %v", problems)
	}
}
