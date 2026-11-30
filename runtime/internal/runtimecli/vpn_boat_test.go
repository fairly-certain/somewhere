package runtimecli

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const testAuthKey = "tskey-auth-kTEST1234CNTRL-abcdefghijklmnop"

func TestBoatKeyTravelsOnlyOnStdin(t *testing.T) {
	fake := &runner.Fake{Responses: []runner.FakeResult{{Result: runner.Result{Stdout: []byte(testAuthKey + "\n")}}}}
	client := boatClient{run: fake}
	key, err := client.authKey(context.Background())
	if err != nil || string(key) != testAuthKey {
		t.Fatalf("authKey = %q, %v", key, err)
	}
	if _, err := client.ssh(context.Background(), "bx_example1", strings.NewReader(string(key)+"\n"), boatGuestPath, "enrol", "boat-example1"); err != nil {
		t.Fatal(err)
	}
	if err := client.storeKey(context.Background(), testAuthKey); err != nil {
		t.Fatal(err)
	}
	calls, _ := fake.Snapshot()
	if len(calls) != 3 {
		t.Fatalf("got %d calls", len(calls))
	}
	for _, call := range calls {
		if strings.Contains(strings.Join(call.Args, " "), "tskey") {
			t.Fatalf("auth key in arguments: %s %v", call.Name, call.Args)
		}
	}
	if got := calls[1].Args; got[len(got)-1] != "sudo /usr/local/sbin/forge-boat-vpn enrol boat-example1" {
		t.Fatalf("remote command = %q", got[len(got)-1])
	}
	for _, i := range []int{1, 2} {
		data, _ := io.ReadAll(calls[i].Stdin)
		if !strings.Contains(string(data), testAuthKey) {
			t.Fatalf("call %d did not carry the key on stdin", i)
		}
	}
}

func TestBoatRejectsMalformedKeys(t *testing.T) {
	client := boatClient{run: &runner.Fake{}}
	for _, key := range []string{"", "tskey-api-abcdefghijkl", "tskey-auth-abc def ghijklmn", "tskey-auth-abcdefghijkl\n-w x"} {
		if client.storeKey(context.Background(), key) == nil {
			t.Errorf("accepted %q", key)
		}
	}
}
