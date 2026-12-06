package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"gopkg.in/yaml.v3"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
)

// A bundle that names destinations needs a statement in the user's policy.yaml beside
// config.toml: swd grants each destination at the module's start as its own access.grant.v1
// under a daemon principal, and the policy must allow that grant for the bundle.

// bundleGrantRuleID is the id of the statement that allows swd's grants for bundle.
func bundleGrantRuleID(bundle string) string {
	return "daemon-grants-" + bundle
}

// bundleGrantRuleText is the statement, one line, for a person to copy into policy.yaml.
func bundleGrantRuleText(bundle string) string {
	return fmt.Sprintf("{id: %s, when: {principal: 'dmn_*', action: %s, resources: ['access:bundle:%s@*']}, effect: allow}", bundleGrantRuleID(bundle), capability.AccessGrantV1, bundle)
}

// allowBundleDestinations adds the bundle's grant statement to the policy file at path, and
// answers whether it added one. A missing or empty file becomes a user layer holding only
// the statement. An existing file keeps its statements, other keys and comments, and its
// mode; a file that already holds a statement of the same id is left untouched.
func allowBundleDestinations(path, bundle string) (bool, error) {
	mode := os.FileMode(0o600)
	var doc yaml.Node
	text, err := os.ReadFile(path) // #nosec G304 -- the user's own policy file beside config.toml.
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return false, fmt.Errorf("read %s: %w", path, err)
	default:
		info, err := os.Stat(path)
		if err != nil {
			return false, fmt.Errorf("stat %s: %w", path, err)
		}
		mode = info.Mode().Perm()
		if err := yaml.Unmarshal(text, &doc); err != nil {
			return false, fmt.Errorf("parse %s: %w", path, err)
		}
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode}
	}
	if len(doc.Content) == 0 {
		doc.Content = []*yaml.Node{mappingNode(
			scalarNode("layer"), scalarNode("user"),
			scalarNode("version"), &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "1"},
		)}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return false, fmt.Errorf("%s is not a policy layer: its top level is not a mapping", path)
	}
	statements := mappingValue(root, "statements")
	switch {
	case statements == nil:
		statements = &yaml.Node{Kind: yaml.SequenceNode}
		root.Content = append(root.Content, scalarNode("statements"), statements)
	case statements.Kind == yaml.ScalarNode && statements.Tag == "!!null":
		*statements = yaml.Node{Kind: yaml.SequenceNode}
	case statements.Kind != yaml.SequenceNode:
		return false, fmt.Errorf("%s: statements is not a list", path)
	}
	id := bundleGrantRuleID(bundle)
	for _, statement := range statements.Content {
		if statement.Kind != yaml.MappingNode {
			continue
		}
		if value := mappingValue(statement, "id"); value != nil && value.Value == id {
			return false, nil
		}
	}
	statements.Style &^= yaml.FlowStyle
	statements.Content = append(statements.Content, mappingNode(
		scalarNode("id"), scalarNode(id),
		scalarNode("when"), mappingNode(
			scalarNode("principal"), scalarNode("dmn_*"),
			scalarNode("action"), scalarNode(capability.AccessGrantV1),
			scalarNode("resources"), &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{scalarNode("access:bundle:" + bundle + "@*")}},
		),
		scalarNode("effect"), scalarNode("allow"),
	))
	var buf bytes.Buffer
	encoder := yaml.NewEncoder(&buf)
	encoder.SetIndent(2)
	if err := encoder.Encode(&doc); err != nil {
		return false, fmt.Errorf("encode %s: %w", path, err)
	}
	if err := encoder.Close(); err != nil {
		return false, fmt.Errorf("encode %s: %w", path, err)
	}
	if err := atomicfile.Write(path, buf.Bytes(), mode, 0o750); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}

func scalarNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func mappingNode(pairs ...*yaml.Node) *yaml.Node {
	return &yaml.Node{Kind: yaml.MappingNode, Content: pairs}
}

// mappingValue is the value of key in a mapping node, or nil.
func mappingValue(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}
