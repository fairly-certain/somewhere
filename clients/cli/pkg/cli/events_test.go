package cli

import (
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

func TestOnlyStreamingCommandsAcceptJSONL(t *testing.T) {
	plain := &cobra.Command{Use: "version"}
	streaming := &cobra.Command{Use: "provision", Annotations: map[string]string{streamsAnnotation: "true"}}
	if requireStreaming(plain, output.JSONL) == nil {
		t.Fatal("a command that does not stream accepted -o jsonl")
	}
	if requireStreaming(streaming, output.JSONL) != nil || requireStreaming(plain, output.JSON) != nil {
		t.Fatal("a valid output format was refused")
	}
	root := NewRootCommand(Dependencies{})
	for _, path := range [][]string{{"machine", "create"}, {"machine", "provision"}, {"machine", "refresh"}} {
		command, _, err := root.Find(path)
		if err != nil || command.Annotations[streamsAnnotation] != "true" {
			t.Errorf("%v does not stream: %v", path, err)
		}
	}
}
