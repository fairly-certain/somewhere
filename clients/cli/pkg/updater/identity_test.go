package updater

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

// TestHostBinaryIdentityOutcomes pins the code and message of every outcome of
// the two checks that run a host binary before activating it: the downloaded
// release (smokeTest) and a local build (localIdentity).
func TestHostBinaryIdentityOutcomes(t *testing.T) {
	good := version.Info{Product: version.Product, Command: version.Command, Version: "v1.2.3", OS: "linux", Arch: "amd64", Commit: "abc1234"}
	identity := func(change func(*version.Info)) runner.KeyedReply {
		info := good
		change(&info)
		data, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		return runner.Stdout(string(data))
	}
	cases := []struct {
		name  string
		reply runner.KeyedReply
		smoke string // code: message, or "" for success
		local string
	}{
		{"valid", identity(func(*version.Info) {}), "", ""},
		{"does not run", runner.KeyedReply{Err: errors.New("exec format error")},
			"SW_UPDATE_SMOKE_FAILED: downloaded host binary did not run",
			"SW_UPDATE_SMOKE_FAILED: the local host binary did not run"},
		{"invalid JSON", runner.Stdout("not json"),
			"SW_UPDATE_IDENTITY_INVALID: downloaded host binary returned invalid identity",
			"SW_UPDATE_IDENTITY_INVALID: the local host binary returned invalid identity"},
		{"other product", identity(func(info *version.Info) { info.Product = "other" }),
			"SW_UPDATE_IDENTITY_MISMATCH: downloaded host binary identity does not match the selected release",
			"SW_UPDATE_IDENTITY_MISMATCH: the local host binary is not a Forge build for this host"},
		{"other command", identity(func(info *version.Info) { info.Command = "other" }),
			"SW_UPDATE_IDENTITY_MISMATCH: downloaded host binary identity does not match the selected release",
			"SW_UPDATE_IDENTITY_MISMATCH: the local host binary is not a Forge build for this host"},
		{"other OS", identity(func(info *version.Info) { info.OS = "darwin" }),
			"SW_UPDATE_IDENTITY_MISMATCH: downloaded host binary identity does not match the selected release",
			"SW_UPDATE_IDENTITY_MISMATCH: the local host binary is not a Forge build for this host"},
		{"other arch", identity(func(info *version.Info) { info.Arch = "arm64" }),
			"SW_UPDATE_IDENTITY_MISMATCH: downloaded host binary identity does not match the selected release",
			"SW_UPDATE_IDENTITY_MISMATCH: the local host binary is not a Forge build for this host"},
		// Only the downloaded release must carry the selected version.
		{"other version", identity(func(info *version.Info) { info.Version = "v9.9.9" }),
			"SW_UPDATE_IDENTITY_MISMATCH: downloaded host binary identity does not match the selected release", ""},
	}
	outcome := func(err error) string {
		if err == nil {
			return ""
		}
		var coded *clierror.Error
		if !errors.As(err, &coded) {
			return "uncoded: " + err.Error()
		}
		return coded.Code + ": " + coded.Message
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			commandRunner := &runner.Keyed{Replies: map[string]runner.KeyedReply{"/tmp/forge version --output json": test.reply}}
			manager := &Manager{Runner: commandRunner, HostOS: "linux", HostArch: "amd64"}
			if got := outcome(manager.smokeTest(context.Background(), "/tmp/forge", "v1.2.3")); got != test.smoke {
				t.Errorf("smokeTest: got %q, want %q", got, test.smoke)
			}
			info, err := manager.localIdentity(context.Background(), "/tmp/forge")
			if got := outcome(err); got != test.local {
				t.Errorf("localIdentity: got %q, want %q", got, test.local)
			}
			if err == nil && info.Commit != good.Commit {
				t.Errorf("localIdentity lost the build identity: %+v", info)
			}
		})
	}
}
