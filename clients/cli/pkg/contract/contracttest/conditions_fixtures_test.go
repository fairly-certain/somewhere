package contracttest

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type conditionFixture struct {
	Scope     string `json:"scope"`
	Condition struct {
		Type      string         `json:"type"`
		Arguments map[string]any `json:"arguments"`
		Digest    string         `json:"digest"`
		Scope     string         `json:"scope"`
	} `json:"condition"`
	Holds    string `json:"holds"`
	Observer struct {
		Daemon    string `json:"daemon"`
		Operation string `json:"operation"`
		Kind      string `json:"kind"`
		Instance  string `json:"instance"`
	} `json:"observer"`
	ObservedGeneration uint64    `json:"observed_generation"`
	At                 time.Time `json:"at"`
	StaleAt            time.Time `json:"stale_at"`
	Evidence           []struct {
		Kind     string `json:"kind"`
		Selector string `json:"selector"`
		Summary  string `json:"summary"`
	} `json:"evidence"`
	Access struct {
		Principal   string `json:"principal"`
		Destination string `json:"destination"`
	} `json:"access"`
}

type offerClauseFixture struct {
	Type      string            `json:"type" yaml:"type"`
	Arguments map[string]string `json:"arguments" yaml:"arguments"`
}

type offerFixture struct {
	Offer       string               `json:"offer"`
	Instance    string               `json:"instance"`
	Scope       string               `json:"scope"`
	Uses        []string             `json:"uses"`
	Inputs      map[string]string    `json:"inputs"`
	Requires    []offerClauseFixture `json:"requires"`
	Establishes []offerClauseFixture `json:"establishes"`
	Carries     struct {
		Protocols []string `json:"protocols"`
		DNS       []string `json:"dns"`
	} `json:"carries"`
	Owns           []string `json:"owns"`
	TouchesUnowned []string `json:"touches_unowned"`
	Effects        []string `json:"effects"`
}

type planThreePathsFixture struct {
	Scope   string    `yaml:"scope"`
	Now     time.Time `yaml:"now"`
	Request struct {
		Subject      string               `yaml:"subject"`
		Scope        string               `yaml:"scope"`
		Requirements []offerClauseFixture `yaml:"requirements"`
	} `yaml:"request"`
	Cases []struct {
		Name                  string   `yaml:"name"`
		Without               []string `yaml:"without"`
		Preferences           []string `yaml:"preferences"`
		Offers                []string `yaml:"offers"`
		ExpectedStatus        string   `yaml:"expected_status"`
		ExpectedOffer         string   `yaml:"expected_offer"`
		ExpectedNeedsApproval bool     `yaml:"expected_needs_approval"`
		ExpectedExcluded      []struct {
			Offer  string `yaml:"offer"`
			Reason string `yaml:"reason"`
		} `yaml:"expected_excluded"`
	} `yaml:"cases"`
}

func decodeStrictJSON(t *testing.T, path string, target any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		t.Fatalf("strict decode %s: %v", path, err)
	}
}

// TestTrackF0FixturesDecodeStrictly verifies that every Track F0 condition, offer, recipe
// schema, and three-paths plan fixture decodes strictly with zero unknown fields in Go.
func TestTrackF0FixturesDecodeStrictly(t *testing.T) {
	dir := fixturesDir()

	var cond conditionFixture
	decodeStrictJSON(t, filepath.Join(dir, "condition-reach.json"), &cond)
	if cond.Condition.Type != "reach.v1" || cond.Scope != "default" || cond.Holds != "true" {
		t.Fatalf("unexpected condition fixture: %+v", cond)
	}

	for _, name := range []string{"offer-ssh-forward.json", "offer-tailscale-guest.json"} {
		var offer offerFixture
		decodeStrictJSON(t, filepath.Join(dir, name), &offer)
		if offer.Offer == "" || offer.Scope != "default" || len(offer.Establishes) == 0 {
			t.Fatalf("unexpected offer fixture %s: %+v", name, offer)
		}
	}

	rawSchema, err := os.ReadFile(filepath.Join(dir, "recipe-schema.json"))
	if err != nil {
		t.Fatalf("read recipe-schema.json: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(rawSchema, &schema); err != nil {
		t.Fatalf("parse recipe-schema.json: %v", err)
	}
	if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" || schema["type"] != "object" {
		t.Fatalf("unexpected recipe-schema.json root: %v", schema)
	}

	rawPlan, err := os.ReadFile(filepath.Join(dir, "plan-three-paths.yaml"))
	if err != nil {
		t.Fatalf("read plan-three-paths.yaml: %v", err)
	}
	var plans planThreePathsFixture
	dec := yaml.NewDecoder(bytes.NewReader(rawPlan))
	dec.KnownFields(true)
	if err := dec.Decode(&plans); err != nil {
		t.Fatalf("strict decode plan-three-paths.yaml: %v", err)
	}
	if len(plans.Cases) != 4 || len(plans.Request.Requirements) != 3 {
		t.Fatalf("unexpected plan-three-paths.yaml: %+v", plans)
	}
}
