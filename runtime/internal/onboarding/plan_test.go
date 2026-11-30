package onboarding

import (
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"testing"
)

func reply(text string) runner.FakeResult {
	return runner.FakeResult{Result: runner.Result{Stdout: []byte(text)}}
}
func TestCheckpointRejectsUnknownSteps(t *testing.T) {
	if err := Record(t.TempDir(), "../unsafe"); err == nil {
		t.Fatal("unknown setup step accepted")
	}
}
