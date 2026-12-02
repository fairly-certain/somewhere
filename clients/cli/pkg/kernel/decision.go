package kernel

import (
	"strings"
)

// SavedPattern is a saved approval: what an "always" reply stored, for a scope of user (the
// account) or workspace. It covers a question when its action and principal globs match and
// every one of the question's resources matches one of its resource globs; a pattern with no
// resources covers only questions with none. A principal written login:<glob> covers the
// person a proxy carried by their tailnet login, as a selector's does (policy.go).
type SavedPattern struct {
	Action    string    `json:"action"`
	Principal string    `json:"principal"`
	Resources []string  `json:"resources,omitempty"`
	Scope     LayerName `json:"scope"`
	Context   string    `json:"context,omitempty"`
}

// String is the pattern as a person reads it: "machine.delete.* for agent:claude/* on
// apple/int-9299".
func (p SavedPattern) String() string {
	text := p.Action + " for " + p.Principal
	if len(p.Resources) > 0 {
		text += " on " + strings.Join(p.Resources, ", ")
	}
	if p.Context != "" && p.Context != "default" {
		text += " in " + p.Context
	}
	return text
}

// Saved is the saved approvals file: its patterns and where it was read.
type Saved struct {
	Source   string
	Patterns []SavedPattern
}
