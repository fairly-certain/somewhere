package cli

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
)

func TestHostArtifactsServeRoutesThroughForged(t *testing.T) {
	f := startExecFakeDaemon(t)
	options := &globalOptions{format: output.JSON, config: config.Config{Firecracker: config.Firecracker{HostAddress: "172.31.240.1"}}}
	run := func(args ...string) artifactServeResult {
		t.Helper()
		var stdout bytes.Buffer
		command := newHostArtifacts(options, daemonPaths{socket: f.socket, intents: f.intents})
		command.SilenceUsage, command.SilenceErrors = true, true
		command.SetOut(&stdout)
		command.SetArgs(append([]string{"serve"}, args...))
		if err := command.Execute(); err != nil {
			t.Fatal(err)
		}
		var result artifactServeResult
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatal(err, stdout.String())
		}
		return result
	}
	result := run()
	if result.Unit != artifactCacheUnit || result.Listen != "172.31.240.1:9419" || result.Network != "172.31.240.0/24" {
		t.Fatalf("result=%+v", result)
	}
	result = run("--remove")
	if !result.Removed {
		t.Fatalf("expected removed=true: %+v", result)
	}
	if len(f.hostOps) != 2 || f.hostOps[0].Capability != capability.ArtifactsServeV1 || f.hostOps[1].Arguments["remove"] != true {
		t.Fatalf("hostOps=%+v", f.hostOps)
	}
}
