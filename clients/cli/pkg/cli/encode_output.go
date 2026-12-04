package cli

import (
	"encoding/json"
	"io"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"gopkg.in/yaml.v3"
)

// encodeOutput writes structured output with exact JSON/YAML parity.
// For YAML, value is marshaled through JSON first so json tags (e.g. plan_id,
// contract_version, can_sleep), omitempty rules, and MarshalJSON methods govern
// YAML keys identically to -o json.
func encodeOutput(w io.Writer, format output.Format, value any) error {
	if format == output.YAML {
		return encodeYAMLFromJSON(w, value)
	}
	return output.Encode(w, format, value)
}

func encodeYAMLFromJSON(w io.Writer, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return err
	}
	clearYAMLFlowStyle(&doc)
	enc := yaml.NewEncoder(w)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		_ = enc.Close()
		return err
	}
	return enc.Close()
}

func clearYAMLFlowStyle(node *yaml.Node) {
	if node == nil {
		return
	}
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" && output.NeedsYAML11Quote(node.Value) {
		node.Style = yaml.DoubleQuotedStyle
	} else {
		node.Style = 0
	}
	for _, child := range node.Content {
		clearYAMLFlowStyle(child)
	}
}
