package kernel

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// LayerName names a policy layer. The rule-file layers are default, organisation, user and
// workspace; module and saved appear in a trace only, since modules supply facts and saved
// approvals are patterns, not statements. ceiling names a delegation ceiling file, which has
// the rule-file shape and is read only by the ceiling check.
type LayerName string

// The layers, in kernel.md's order.
const (
	LayerDefault      LayerName = "default"
	LayerOrganisation LayerName = "organisation"
	LayerUser         LayerName = "user"
	LayerWorkspace    LayerName = "workspace"
	LayerModule       LayerName = "module"
	LayerSaved        LayerName = "saved"
	LayerCeiling      LayerName = "ceiling"
)

// Reply is how a person may answer an ask.
type Reply string

// The replies.
const (
	ReplyOnce   Reply = "once"
	ReplyAlways Reply = "always"
	ReplyReject Reply = "reject"
)

// savedFile is one saved approval as the saved-approvals file writes it: the
// SavedPattern's members.
type savedFile struct {
	Scope     LayerName `yaml:"scope"`
	Principal string    `yaml:"principal"`
	Action    string    `yaml:"action"`
	Resources []string  `yaml:"resources"`
	Context   string    `yaml:"context"`
}

// ParseSaved reads a saved-approvals file read from source: a list of patterns, each
// with its scope, principal, action and resources, not statements. Its digest is the
// saved part of the policy Generation an Operation pins. It refuses unknown keys, a scope
// that is not a rule-file layer a person saves for, a pattern with no action or principal,
// and any YAML tag other than the core ones. An empty file is no approvals.
func ParseSaved(source string, data []byte) (Saved, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return Saved{}, policyRefusal("%s: %v", source, err)
	}
	if err := coreTagsOnly(&root); err != nil {
		return Saved{}, policyRefusal("%s: %v", source, err)
	}
	saved := Saved{Source: source, Patterns: []SavedPattern{}}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var file []savedFile
	if err := decoder.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return Saved{}, policyRefusal("%s: %v", source, err)
	}
	for i, p := range file {
		switch p.Scope {
		case LayerDefault, LayerOrganisation, LayerUser, LayerWorkspace:
		default:
			return Saved{}, policyRefusal("%s: approval %d: scope %q is not default, organisation, user or workspace", source, i+1, p.Scope)
		}
		if p.Action == "" || p.Principal == "" {
			return Saved{}, policyRefusal("%s: approval %d names no action or principal", source, i+1)
		}
		if p.Context != "" && !validSavedContext(p.Context) {
			return Saved{}, policyRefusal("%s: approval %d: context %q must be \"*\" or a valid context id", source, i+1, p.Context)
		}
		saved.Patterns = append(saved.Patterns, SavedPattern{Action: p.Action, Principal: p.Principal, Resources: p.Resources, Scope: p.Scope, Context: p.Context})
	}
	return saved, nil
}

func validSavedContext(raw string) bool {
	if raw == "*" {
		return true
	}
	if len(raw) == 0 || len(raw) > 63 {
		return false
	}
	isAlnum := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
	}
	if !isAlnum(raw[0]) || !isAlnum(raw[len(raw)-1]) {
		return false
	}
	for i := range len(raw) {
		if !isAlnum(raw[i]) && raw[i] != '-' {
			return false
		}
	}
	return true
}

func coreTagsOnly(node *yaml.Node) error {
	switch node.Tag {
	case "", "!!map", "!!seq", "!!str", "!!int", "!!float", "!!bool", "!!null":
	default:
		return fmt.Errorf("line %d: tag %s is not allowed; a statement cannot refer to a file or code", node.Line, node.Tag)
	}
	for _, child := range node.Content {
		if err := coreTagsOnly(child); err != nil {
			return err
		}
	}
	return nil
}

func policyRefusal(format string, args ...any) *Error {
	return refuse(CodeFailed, "SW_POLICY_FILE", format, args...)
}
