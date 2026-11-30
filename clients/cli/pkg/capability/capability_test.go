package capability_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

func schema(t *testing.T, document string) (kernel.Digest, json.RawMessage) {
	t.Helper()
	digest, err := kernel.DigestOf(json.RawMessage(document))
	if err != nil {
		t.Fatal(err)
	}
	return digest, json.RawMessage(document)
}

// manifest is the test connector's manifest with every schema it names.
func manifest(t *testing.T) (capability.Manifest, capability.Schemas) {
	t.Helper()
	in, inDoc := schema(t, `{"type":"object","additionalProperties":false,"required":["url"],"properties":{"url":{"type":"string","enum":["http://status.internal/"]},"expect_status":{"type":"integer","minimum":100,"maximum":599}}}`)
	out, outDoc := schema(t, `{"type":"object","properties":{"status":{"type":"integer"}}}`)
	config, configDoc := schema(t, `{"type":"object","properties":{}}`)
	errorDigest, errorDoc := capability.ErrorSchema()
	m := capability.Manifest{
		Bundle: "forge-test-connector", Version: "0.1.0", Publisher: "forge",
		HostProtocol: capability.ProtocolRange{Min: 1, Max: 1}, Platforms: []string{capability.AnyPlatform}, Host: capability.HostCompiled,
		Requires: []capability.Requirement{}, Optional: []capability.Requirement{}, Configuration: config,
		Permissions: []string{}, Network: []string{"http://status.internal/"}, Secrets: []string{}, Devices: []string{},
		Provides: []capability.Provided{{
			Capability: "testconn.http.probe.v1", Summary: "Fetch one permitted URL.", SchemaIn: in, SchemaOut: out, Error: errorDigest,
			MaxResult: 4096, Effect: kernel.RepeatableRead, WhenBusy: kernel.WhenBusyQueue, Steerable: []string{"expect_status"},
			Cancellation: []string{capability.PhaseBeforeEffect, capability.PhaseWaiting, capability.PhaseDuringEffect}, Concurrency: capability.ConcurrencyNone,
			Leases: []capability.LeaseSpec{}, Callers: []string{"model", "tool"}, Presentation: capability.Presentation{Form: "schema"},
			Prerequisites: []kernel.Prerequisite{},
			Examples:      []kernel.Example{{Arguments: map[string]any{"url": "http://status.internal/", "expect_status": 200}, Result: map[string]any{"status": 200}}},
		}},
	}
	return m, capability.Schemas{Own: map[kernel.Digest]json.RawMessage{in: inDoc, out: outDoc, config: configDoc, errorDigest: errorDoc}}
}

func reason(err error) string {
	var refused *kernel.Error
	if errors.As(err, &refused) {
		return refused.Reason
	}
	return ""
}

// Each refusal names what is wrong before anything is built, and a valid manifest has a
// stable digest that any change to what it declares moves.
func TestValidationRefusesAManifestBeforeAnythingIsBuilt(t *testing.T) {
	m, schemas := manifest(t)
	check := capability.Check{Schemas: schemas, Platform: "linux/amd64"}
	if err := check.Validate(m); err != nil {
		t.Fatal(err)
	}
	first, err := m.Digest()
	if err != nil || !first.Valid() || m.Ref() != "forge-test-connector@0.1.0" {
		t.Fatalf("digest %s %v", first, err)
	}
	for _, tc := range []struct {
		name   string
		change func(*capability.Manifest)
		reason string
	}{
		{"no publisher", func(m *capability.Manifest) { m.Publisher = "" }, capability.ReasonIncomplete},
		{"no grants", func(m *capability.Manifest) { m.Secrets = nil }, capability.ReasonIncomplete},
		{"no summary", func(m *capability.Manifest) { m.Provides[0].Summary = "" }, capability.ReasonIncomplete},
		{"unversioned ID", func(m *capability.Manifest) { m.Provides[0].Capability = "testconn.http.probe" }, capability.ReasonCapabilityID},
		{"uppercase ID", func(m *capability.Manifest) { m.Provides[0].Capability = "TestConn.probe.v1" }, capability.ReasonCapabilityID},
		{"one segment", func(m *capability.Manifest) { m.Provides[0].Capability = "probe.v1" }, capability.ReasonCapabilityID},
		{"kernel namespace", func(m *capability.Manifest) { m.Provides[0].Capability = "kernel.operation.cancel.v2" }, capability.ReasonCapabilityID},
		{"run namespace", func(m *capability.Manifest) { m.Provides[0].Capability = "run.claude-1.probe.v1" }, capability.ReasonCapabilityID},
		{"protocol too new", func(m *capability.Manifest) { m.HostProtocol = capability.ProtocolRange{Min: 2, Max: 3} }, capability.ReasonProtocol},
		{"other platform", func(m *capability.Manifest) { m.Platforms = []string{"darwin/arm64"} }, capability.ReasonPlatform},
		{"unregistered schema", func(m *capability.Manifest) {
			m.Provides[0].SchemaOut = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
		}, capability.ReasonSchema},
		{"example refused", func(m *capability.Manifest) {
			m.Provides[0].Examples = []kernel.Example{{Arguments: map[string]any{"url": "http://elsewhere/"}, Result: map[string]any{}}}
		}, capability.ReasonExample},
		{"write interrupted", func(m *capability.Manifest) { m.Provides[0].Effect = kernel.IdempotentWrite }, capability.ReasonIncomplete},
		{"leases without lease scope", func(m *capability.Manifest) {
			m.Provides[0].Leases = []capability.LeaseSpec{{Kind: kernel.LeaseResource, Mode: kernel.ModeExclusiveWrite}}
		}, capability.ReasonIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed, schemas := manifest(t)
			tc.change(&changed)
			if got := reason(capability.Check{Schemas: schemas, Platform: "linux/amd64"}.Validate(changed)); got != tc.reason {
				t.Fatalf("want %s, got %q", tc.reason, got)
			}
			if digest, _ := changed.Digest(); digest == first {
				t.Fatal("a changed manifest kept its digest")
			}
		})
	}
	// A schema document that is not the one its digest names is refused too.
	m, schemas = manifest(t)
	schemas.Own[m.Provides[0].SchemaIn] = json.RawMessage(`{"type":"object"}`)
	if got := reason(capability.Check{Schemas: schemas, Platform: "linux/amd64"}.Validate(m)); got != capability.ReasonSchema {
		t.Fatalf("a substituted schema: %q", got)
	}
	// A schema with a reference is refused: validation never fetches anything.
	ref, refDoc := schema(t, `{"type":"object","properties":{"url":{"$ref":"https://example.com/url.json"}}}`)
	m, schemas = manifest(t)
	m.Provides[0].SchemaIn, schemas.Own[ref] = ref, refDoc
	m.Provides[0].Examples = []kernel.Example{}
	if got := reason(capability.Check{Schemas: schemas, Platform: "linux/amd64"}.Validate(m)); got != capability.ReasonSchema {
		t.Fatalf("a remote reference: %q", got)
	}
}

// A binding resolves to the instance named, the only one, or the configured default; two
// with no default is a typed refusal naming both, whatever order they were configured in.
func TestAnAmbiguousBindingIsRefusedNeverFirstWins(t *testing.T) {
	const id = "testconn.http.probe.v1"
	vpn := capability.Binding{Instance: "testconn/vpn", Bundle: "forge-test-connector", Capabilities: []string{id}}
	local := capability.Binding{Instance: "testconn/local", Bundle: "forge-test-connector", Capabilities: []string{id}}
	if b, err := capability.Resolve(id, "", []capability.Binding{vpn}); err != nil || b.Instance != vpn.Instance {
		t.Fatalf("one instance: %v", err)
	}
	for _, order := range [][]capability.Binding{{vpn, local}, {local, vpn}} {
		_, err := capability.Resolve(id, "", order)
		var refused *kernel.Error
		if !errors.As(err, &refused) || refused.Reason != capability.ReasonAmbiguous || len(refused.Module.Candidates) != 2 || refused.Module.Candidates[0] != "testconn/local" {
			t.Fatalf("ambiguous: %v", err)
		}
		if b, err := capability.Resolve(id, "testconn/vpn", order); err != nil || b.Instance != "testconn/vpn" {
			t.Fatalf("named: %v", err)
		}
	}
	local.Default = true
	if b, err := capability.Resolve(id, "", []capability.Binding{vpn, local}); err != nil || b.Instance != "testconn/local" {
		t.Fatalf("default: %v", err)
	}
	if _, err := capability.Resolve(id, "testconn/other", []capability.Binding{vpn, local}); reason(err) != "SW_CAPABILITY_UNSUPPORTED" {
		t.Fatalf("an instance that does not serve it: %v", err)
	}
}
