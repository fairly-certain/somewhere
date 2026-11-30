package eval

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills"
)

// surface is a Surface that answers from a script of its own and records what it was
// asked.
type surface struct {
	calls []string
	keys  []string
	reads []string
	lost  int
	notes []string
}

func (*surface) Name() string { return "test" }

func (s *surface) Call(_ context.Context, capability string, arguments json.RawMessage, key string) (map[string]any, error) {
	s.calls, s.keys = append(s.calls, capability), append(s.keys, key)
	switch {
	case capability == "missing.v1":
		return nil, ErrNotOnSurface
	case s.lost > 0:
		s.lost--
		return nil, ErrUnreachable
	case capability == CapabilityNote:
		s.notes = append(s.notes, string(arguments))
	}
	return map[string]any{
		"_meta": map[string]any{metaOperation: "op_1"},
		"content": []any{
			map[string]any{"type": "text", "text": "op_1 succeeded: done"},
			map[string]any{"type": "resource_link", "uri": "sw://views/operation?operation=op_1"},
			map[string]any{"type": "resource_link", "uri": "sw://evidence/ev_1"},
		},
	}, nil
}

func (s *surface) Read(_ context.Context, uri string) ([]byte, error) {
	s.reads = append(s.reads, uri)
	if strings.HasPrefix(uri, "sw://views/none") {
		return nil, ErrNotOnSurface
	}
	return []byte(`{}`), nil
}

// The scripted agent retries a lost call with the same key, goes on without a step the
// surface has no tool for, reads the last call's evidence links but not its link to the
// Operation, and writes its note on the
// last call's Operation with the evidence and Operation it cites.
func TestTheScriptedAgentRetriesSkipsAndCites(t *testing.T) {
	s := &surface{lost: 2}
	skipped, err := Script(t.Context(), s, []Step{
		{Call: "facts.observe.v1", Arguments: map[string]any{"machine": "apple/int-1"}},
		{Call: "missing.v1"},
		{Read: "sw://views/none"},
		{Evidence: true},
		{Note: "Rests on {{evidence}} from {{operation}}."},
	}, "run")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.keys[:3], []string{"run-1", "run-1", "run-1"}) {
		t.Errorf("a lost call was retried under keys %v", s.keys)
	}
	if !slices.Equal(skipped, []string{"missing.v1", "read sw://views/none"}) {
		t.Errorf("skipped %v", skipped)
	}
	if !slices.Contains(s.reads, "sw://evidence/ev_1") || slices.Contains(s.reads, "sw://views/operation?operation=op_1") {
		t.Errorf("the evidence links, and only they, were not read: %v", s.reads)
	}
	if len(s.notes) != 1 || !strings.Contains(s.notes[0], `"operation":"op_1"`) || !strings.Contains(s.notes[0], "Rests on sw://evidence/ev_1 from op_1.") {
		t.Errorf("the note %v", s.notes)
	}
	if _, err := Script(t.Context(), &surface{}, []Step{{Note: "first"}}, "run"); err == nil {
		t.Error("a note with no call before it was written")
	}
}

// On the skills surface a capability is a tool only when a generated skill documents it
// and allows forge mcp call, and a View or evidence read is forge mcp read or forge mcp
// evidence, which the skills allow.
func TestTheSkillsSurfaceOffersWhatTheGeneratedSkillsDocument(t *testing.T) {
	set, err := skills.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	var ran [][]string
	s := &SkillsSurface{Skills: set, Delegation: "dec_1", Forge: func(_ context.Context, args []string) ([]byte, error) {
		ran = append(ran, args)
		return []byte(`{"isError":false}`), nil
	}}
	if _, err := s.Call(t.Context(), "diagnosis.network.v1", json.RawMessage(`{}`), "k"); err != nil {
		t.Fatal(err)
	}
	if len(ran) != 1 || !slices.Equal(ran[0], []string{"mcp", "call", "diagnosis.network.v1", "{}", "--key", "k", "--delegation", "dec_1"}) {
		t.Errorf("ran %v", ran)
	}
	if _, err := s.Call(t.Context(), "weather.v1", json.RawMessage(`{}`), "k"); !errors.Is(err, ErrNotOnSurface) {
		t.Errorf("an undocumented capability: %v", err)
	}
	for uri, want := range map[string][]string{
		"sw://views/diagnosis?profile=network&machine=apple%2Fint-1": {"mcp", "read", "diagnosis", "--arg", "machine=apple/int-1", "--arg", "profile=network", "--delegation", "dec_1"},
		"sw://evidence/ev_1?selector=%2Frecords":                     {"mcp", "evidence", "ev_1", "--selector", "/records", "--delegation", "dec_1"},
	} {
		ran = nil
		if _, err := s.Read(t.Context(), uri); err != nil || len(ran) != 1 || !slices.Equal(ran[0], want) {
			t.Errorf("%s ran %v: %v", uri, ran, err)
		}
	}
	if _, err := s.Read(t.Context(), "https://example.test"); !errors.Is(err, ErrNotOnSurface) {
		t.Errorf("a read no skill allows: %v", err)
	}
}
