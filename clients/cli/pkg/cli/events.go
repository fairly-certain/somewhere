package cli

import (
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// streamsAnnotation marks a command that accepts -o jsonl: one that prints an
// Operation's journal entries as they arrive, or, for the commands not yet moved to the
// kernel, its own stream, such as forge qa watch and forge vpn events.
const streamsAnnotation = "forge.streams-events"

// requireStreaming refuses -o jsonl on commands that do not stream, so a caller never
// waits for events that will not come.
func requireStreaming(cmd *cobra.Command, format output.Format) error {
	if format == output.JSONL && cmd.Annotations[streamsAnnotation] != "true" {
		return clierror.New("SW_OUTPUT_INVALID", cmd.CommandPath()+" does not stream events").
			WithSuggestions("--output json")
	}
	return nil
}
