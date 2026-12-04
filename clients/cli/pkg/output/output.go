// Package output renders stable Forge command results.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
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
		var node yaml.Node
		if err := node.Encode(value); err != nil {
			return err
		}
		QuoteYAML11Scalars(&node)
		encoder := yaml.NewEncoder(w)
		encoder.SetIndent(2)
		if err := encoder.Encode(&node); err != nil {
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

var (
	yaml11SexagesimalPattern = regexp.MustCompile(`^[+-]?[0-9]+(:[0-5]?[0-9])+(\.[0-9]*)?$`)
	yaml11LegacyOctalPattern = regexp.MustCompile(`^[+-]?0[0-7]+$`)
)

// NeedsYAML11Quote reports whether s is a string scalar that YAML 1.1 parsers (such as
// PyYAML or Ruby Psych) would coerce to a boolean, null, or number if emitted unquoted.
func NeedsYAML11Quote(s string) bool {
	switch strings.ToLower(s) {
	case "y", "yes", "n", "no", "true", "false", "on", "off", "null", "~":
		return true
	}
	return yaml11SexagesimalPattern.MatchString(s) || yaml11LegacyOctalPattern.MatchString(s)
}

// QuoteYAML11Scalars walks a yaml.Node tree and applies DoubleQuotedStyle to string
// scalars that YAML 1.1 parsers would otherwise coerce to non-strings.
func QuoteYAML11Scalars(node *yaml.Node) {
	if node == nil {
		return
	}
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" && NeedsYAML11Quote(node.Value) {
		node.Style = yaml.DoubleQuotedStyle
	}
	for _, child := range node.Content {
		QuoteYAML11Scalars(child)
	}
}
