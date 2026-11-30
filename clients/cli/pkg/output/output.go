// Package output renders stable Forge command results.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"gopkg.in/yaml.v3"
)

// Format identifies an output contract.
type Format string

const (
	Table Format = "table"
	JSON  Format = "json"
	YAML  Format = "yaml"
	Quiet Format = "quiet"
	// JSONL streams one JSON event per line; only commands that stream accept it.
	JSONL Format = "jsonl"
)

// Parse validates a user-provided format.
func Parse(value string) (Format, error) {
	format := Format(strings.ToLower(strings.TrimSpace(value)))
	if format == "" {
		format = Table
	}
	switch format {
	case Table, JSON, YAML, Quiet, JSONL:
		return format, nil
	default:
		return "", clierror.New("SW_OUTPUT_INVALID", fmt.Sprintf("unsupported output format %q", value)).
			WithSuggestions("--output table", "--output json", "--output yaml", "--output quiet")
	}
}

// Encode writes structured JSON, YAML, or compact one-line JSON for quiet mode.
// Human tables remain owned by commands.
func Encode(w io.Writer, format Format, value any) error {
	switch format {
	case JSON:
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return encoder.Encode(value)
	case YAML:
		encoder := yaml.NewEncoder(w)
		encoder.SetIndent(2)
		if err := encoder.Encode(value); err != nil {
			_ = encoder.Close()
			return err
		}
		return encoder.Close()
	case Quiet:
		return json.NewEncoder(w).Encode(value)
	default:
		return clierror.New("SW_OUTPUT_RENDERER_REQUIRED", fmt.Sprintf("%s output requires a command renderer", format))
	}
}
