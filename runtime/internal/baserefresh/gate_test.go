package baserefresh

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

func TestCampaignFlagSelectsANamedGate(t *testing.T) {
	for value, want := range map[string]machined.BaseVerificationGate{"": "", CampaignLocal: machined.LocalGate, CampaignFull: machined.CompleteCampaignGate} {
		got, err := ParseCampaign(value)
		if err != nil || got != want {
			t.Fatal("--campaign", value, "selected", got, err)
		}
	}
	if _, err := ParseCampaign("both"); err == nil || !strings.Contains(err.Error(), "local or full") {
		t.Fatal("an unknown --campaign value was accepted or not explained", err)
	}
	if selectGate("") != machined.LocalGate || selectGate(machined.CompleteCampaignGate) != machined.CompleteCampaignGate {
		t.Fatal("a new operation without --campaign does not default to the local gate")
	}
}

func TestGateFixesTheClonesAndBootsVerificationRuns(t *testing.T) {
	for _, tc := range []struct {
		gate   machined.BaseVerificationGate
		clones int
		phases []string
	}{
		{machined.LocalGate, 1, []string{"write"}},
		{machined.CompleteCampaignGate, 2, []string{"write", "persist"}},
		{"", 2, []string{"write", "persist"}},
	} {
		if !tc.gate.Valid() || tc.gate.Clones() != tc.clones || !slices.Equal(tc.gate.Phases(), tc.phases) {
			t.Fatal("gate", tc.gate, "runs", tc.gate.Clones(), "clones with phases", tc.gate.Phases())
		}
	}
	if machined.BaseVerificationGate("two-of-three-v1").Valid() {
		t.Fatal("an unknown gate is valid")
	}
}

func TestNewOperationRecordsItsGateAndARetainedOperationKeepsIt(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("ordinary host account required")
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "workflow")
	w, err := openWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	var asked []machined.BaseVerificationGate
	create := func(id string) func(context.Context, machined.BaseVerificationGate) (intent, error) {
		return func(_ context.Context, gate machined.BaseVerificationGate) (intent, error) {
			asked = append(asked, gate)
			value := fixtureIntent(t, directory, id)
			value.Gate = selectGate(gate)
			return value, nil
		}
	}
	if err := w.selectOperation(t.Context(), Options{}, create(strings.Repeat("1", 32))); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "" || w.intent.gate() != machined.LocalGate || w.result(false).Gate != string(machined.LocalGate) {
		t.Fatal("a new operation without --campaign did not record the local gate", asked, w.intent.Gate)
	}
	var stored intent
	if err := readJSON(w.operation, "intent.json", 0o400, &stored); err != nil || stored.Gate != machined.LocalGate {
		t.Fatal("the frozen intent lost its gate", stored.Gate, err)
	}
	for _, same := range []machined.BaseVerificationGate{"", machined.LocalGate} {
		if err := w.selectOperation(t.Context(), Options{Resume: true, Gate: same}, create(strings.Repeat("2", 32))); err != nil {
			t.Fatal("resuming with the retained gate was refused", same, err)
		}
	}
	err = w.selectOperation(t.Context(), Options{Resume: true, Gate: machined.CompleteCampaignGate}, create(strings.Repeat("2", 32)))
	if err == nil || !strings.Contains(err.Error(), string(machined.LocalGate)) || !strings.Contains(err.Error(), string(machined.CompleteCampaignGate)) || len(asked) != 1 {
		t.Fatal("a retained operation switched gate or did not name both", err)
	}
	if err := w.selectOperation(t.Context(), Options{NewOperation: true, Gate: machined.CompleteCampaignGate}, create(strings.Repeat("3", 32))); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || asked[1] != machined.CompleteCampaignGate || w.intent.gate() != machined.CompleteCampaignGate {
		t.Fatal("--campaign full did not reach the new operation", asked, w.intent.Gate)
	}
}

func TestOperationRetainedBeforeGatesKeepsTheCompleteCampaign(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("ordinary host account required")
	}
	directory := t.TempDir()
	legacy := fixtureIntent(t, directory, strings.Repeat("4", 32))
	raw, err := json.Marshal(legacy)
	if err != nil || strings.Contains(string(raw), `"gate"`) {
		t.Fatal("an intent without a gate changed its frozen bytes and digest", string(raw), err)
	}
	w, err := openWorkspace(filepath.Join(directory, "workflow"))
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	if err := w.create(legacy); err != nil {
		t.Fatal(err)
	}
	if w.intent.gate() != machined.CompleteCampaignGate {
		t.Fatal("an operation retained before gates lost its complete campaign", w.intent.gate())
	}
	refuse := func(context.Context, machined.BaseVerificationGate) (intent, error) {
		t.Fatal("a retained operation was replaced")
		return intent{}, nil
	}
	if err := w.selectOperation(t.Context(), Options{Resume: true, Gate: machined.CompleteCampaignGate}, refuse); err != nil {
		t.Fatal("--campaign full refused the retained complete campaign", err)
	}
	if err := w.selectOperation(t.Context(), Options{Resume: true, Gate: machined.LocalGate}, refuse); err == nil {
		t.Fatal("a retained complete campaign switched to the local gate")
	}
	bad := fixtureIntent(t, directory, strings.Repeat("5", 32))
	bad.Gate = "two-of-three-v1"
	if err := w.create(bad); err == nil {
		t.Fatal("an unknown gate was frozen into an intent")
	}
}

func TestCodeOnlyRefreshRefusesACampaign(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "refresh")
	service := Service{directory: path, policy: "reuse", create: func(context.Context, machined.BaseVerificationGate) (intent, error) {
		t.Fatal("a code-only refresh with --campaign created an operation")
		return intent{}, nil
	}}
	if _, err := service.Run(t.Context(), Options{DryRun: true, Gate: machined.CompleteCampaignGate}); err == nil || !strings.Contains(err.Error(), "--refresh-db") {
		t.Fatal("a code-only refresh accepted --campaign", err)
	}
}
