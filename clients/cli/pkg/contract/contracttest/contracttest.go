// Package contracttest checks JSON against contract/openapi.yaml, strictly: a property
// the contract does not declare is an error, so drift fails in Go tests, not in an app.
package contracttest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

// Dir is the repository's contract directory.
func Dir() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "../../../../../contract")
}

// flowComma finds an unquoted description with a comma inside a { } mapping, where
// YAML reads the comma as the end of the field.
var flowComma = regexp.MustCompile(`\{[^}]*description: [^"'][^}]*,[^}]*\}`)

// Schemas loads the contract with undeclared properties forbidden.
func Schemas(t *testing.T) map[string]*openapi3.Schema {
	t.Helper()
	path := filepath.Join(Dir(), "openapi.yaml")
	if text, err := os.ReadFile(path); err == nil {
		for number, line := range strings.Split(string(text), "\n") {
			if flowComma.MatchString(line) {
				t.Fatalf("openapi.yaml:%d: quote this description: in { } a comma ends the field\n%s", number+1, line)
			}
		}
	}
	doc, err := openapi3.NewLoader().LoadFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatalf("contract is invalid: %v", err)
	}
	schemas := map[string]*openapi3.Schema{}
	seen := map[*openapi3.Schema]bool{}
	for name, ref := range doc.Components.Schemas {
		forbidUndeclared(ref.Value, seen)
		schemas[name] = ref.Value
	}
	return schemas
}

// forbidUndeclared closes every object schema reachable from s, nested inline objects
// included, unless it states additionalProperties itself.
func forbidUndeclared(s *openapi3.Schema, seen map[*openapi3.Schema]bool) {
	if s == nil || seen[s] {
		return
	}
	seen[s] = true
	if s.Type.Is(openapi3.TypeObject) && s.AdditionalProperties.Schema == nil && s.AdditionalProperties.Has == nil {
		no := false
		s.AdditionalProperties.Has = &no
	}
	refs := []*openapi3.SchemaRef{s.Items, s.Not, s.AdditionalProperties.Schema}
	for _, property := range s.Properties {
		refs = append(refs, property)
	}
	refs = append(append(append(refs, s.AllOf...), s.AnyOf...), s.OneOf...)
	for _, ref := range refs {
		if ref != nil {
			forbidUndeclared(ref.Value, seen)
		}
	}
}

// Check fails the test unless data is a valid instance of the named schema.
func Check(t *testing.T, schemas map[string]*openapi3.Schema, name string, data []byte) {
	t.Helper()
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatalf("%s: not JSON: %v", name, err)
	}
	schema, ok := schemas[name]
	if !ok {
		t.Fatalf("no schema %s", name)
	}
	if err := schema.VisitJSON(value); err != nil {
		t.Fatalf("does not match %s: %v\n%s", name, err, data)
	}
}

// Sample reads contract/samples/name.json.
func Sample(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(Dir(), "samples", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}
