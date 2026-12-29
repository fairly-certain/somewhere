// Package testconn is the read-only test connector (capabilities.md, "Module lifecycle":
// prove the external host with a read-only, credential-free test connector): a real
// subprocess that speaks the extension host protocol and provides
// testconn.http.probe.v1, an HTTP GET of a URL its manifest permits, the expected status
// compared, the body bounded, and nothing written, and testconn.http.confirm.v1, the same
// GET after the person confirms it through an ask, which proves the host's asks: the
// Operation waits on the interaction, the answer resumes the fetch, and an Operation
// cancelled or expired first answers the ask so the process finishes with nothing
// fetched. cmd/forge-testconn is its executable,
// with its manifest and schemas as files beside it; this package generates them, so the
// files are checked against the code.
//
// It is the trusted test bundle for scenario S6 and for the isolation proof. Its Mode
// selects a fault for those proofs; the executable only ever serves.
package testconn

import (
	"encoding/json"

	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/capability"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
)

// The connector's bundle, capabilities and permitted destination.
const (
	Bundle  = "forge-test-connector"
	Version = "0.4.0"
	// ast-grep-ignore: no-capability-literal-go -- home(names): the test connector bundle's own capability, known to forged only at run time
	Probe = "testconn.http.probe.v1"
	// ast-grep-ignore: no-capability-literal-go -- home(names): the test connector bundle's own capability, known to forged only at run time
	Confirm   = "testconn.http.confirm.v1"
	Permitted = "http://status.internal.example.com/"
)

// ConfirmTimeout is the confirmed probe's timeout_seconds, which bounds the person's
// answer as well as the fetch, and AskExpiry how long its ask gives the person.
const (
	ConfirmTimeout = 600
	AskExpiry      = 300
)

// Executable is the connector's executable name, cmd/forge-testconn.
const Executable = "forge-testconn"

// MaxResult is the probe's max_result_bytes: the body beyond it is an artifact.
const MaxResult = 4096

// Options shape a generated manifest: what the bundle requires, the secrets it names, which
// forged refuses since K3, and its probe's timeout. The executable's manifest is
// Manifest(Options{}).
type Options struct {
	Requires       []string
	Secrets        []string
	TimeoutSeconds int
	InFlight       int
}

func document(v any) (kernel.Digest, json.RawMessage) {
	text, _ := json.Marshal(v)
	digest, _ := kernel.DigestOf(json.RawMessage(text))
	return digest, text
}

func object(required []string, properties map[string]any) map[string]any {
	return map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "additionalProperties": false,
		"required": required, "properties": properties,
	}
}

// Manifest is the connector's manifest under o and the schema documents it names.
func Manifest(o Options) (capability.Manifest, map[kernel.Digest]json.RawMessage) {
	schemas := map[kernel.Digest]json.RawMessage{}
	add := func(v any) kernel.Digest {
		digest, text := document(v)
		schemas[digest] = text
		return digest
	}
	errorDigest, errorDocument := capability.ErrorSchema()
	schemas[errorDigest] = errorDocument
	in := add(object([]string{"url"}, map[string]any{
		"url":           map[string]any{"type": "string", "title": "URL", "enum": []string{Permitted}, "description": "One of the bundle's permitted destinations."},
		"expect_status": map[string]any{"type": "integer", "title": "Expected status", "minimum": 100, "maximum": 599, "default": 200},
		"instance":      map[string]any{"type": "string", "title": "Instance"},
	}))
	out := add(object([]string{"status", "matched", "elapsed_ms", "body"}, map[string]any{
		"status": map[string]any{"type": "integer", "title": "Status"}, "matched": map[string]any{"type": "boolean", "title": "Matched"},
		"elapsed_ms": map[string]any{"type": "integer", "title": "Elapsed (ms)"},
		"body": map[string]any{
			"type": "object", "title": "Body", "required": []string{"head", "omitted_bytes"}, "additionalProperties": false,
			"properties": map[string]any{
				"head": map[string]any{"type": "string"}, "tail": map[string]any{"type": "string"},
				"omitted_bytes": map[string]any{"type": "integer", "minimum": 0}, "artifact": map[string]any{"type": "string"},
			},
		},
	}))
	timeout, confirmTimeout := o.TimeoutSeconds, o.TimeoutSeconds
	if timeout == 0 {
		timeout, confirmTimeout = 10, ConfirmTimeout
	}
	example := kernel.Example{
		Arguments: map[string]any{"url": Permitted, "expect_status": 200},
		Result:    map[string]any{"status": 200, "matched": true, "elapsed_ms": 84, "body": map[string]any{"head": "<!doctype html>", "omitted_bytes": 0}},
	}
	cancellation := []string{capability.PhaseBeforeEffect, capability.PhaseWaiting, capability.PhaseDuringEffect}
	m := capability.Manifest{
		Bundle: Bundle, Version: Version, Publisher: capability.Publisher,
		HostProtocol: capability.ProtocolRange{Min: 1, Max: capability.HostProtocol}, Platforms: []string{capability.AnyPlatform},
		Host: capability.HostSubprocess, Requires: []capability.Requirement{}, Optional: []capability.Requirement{},
		Configuration: add(object([]string{}, map[string]any{})),
		Permissions:   []string{}, Network: []string{Permitted}, Secrets: []string{}, Devices: []string{},
		Provides: []capability.Provided{{
			Capability: Probe, Summary: "Fetch one permitted URL and report its status code, timing and body. Read-only, no credentials.",
			SchemaIn: in, SchemaOut: out, Error: errorDigest, MaxResult: MaxResult,
			Effect: kernel.RepeatableRead, WhenBusy: kernel.WhenBusyReject, Cancellation: cancellation,
			Concurrency: capability.ConcurrencyNone, TimeoutSeconds: timeout, Leases: []capability.LeaseSpec{}, Callers: []string{"model", "tool"},
			Presentation: capability.Presentation{Form: "schema"},
			Selection: kernel.Selection{
				UseWhen:   "You need to know whether a permitted internal endpoint answers, and what it answered.",
				AvoidWhen: "You need namespace versions; use qa.namespace.inspect.v1.",
			},
			Prerequisites: []kernel.Prerequisite{{Name: "work VPN connected", Holds: true, Detail: "The only permitted destination is inside the VPN."}},
			Examples:      []kernel.Example{example},
		}, {
			Capability: Confirm, Summary: "Ask the person to confirm, then fetch one permitted URL and report its status code, timing and body. Read-only, no credentials.",
			SchemaIn: in, SchemaOut: out, Error: errorDigest, MaxResult: MaxResult,
			Effect: kernel.RepeatableRead, WhenBusy: kernel.WhenBusyReject, Cancellation: cancellation,
			Concurrency: capability.ConcurrencyNone, TimeoutSeconds: confirmTimeout, Leases: []capability.LeaseSpec{}, Callers: []string{"tool"},
			Presentation: capability.Presentation{Form: "schema"},
			Selection: kernel.Selection{
				UseWhen:   "You are proving the extension host's asks: it waits for the person's confirmation before it fetches.",
				AvoidWhen: "You only need the fetch; use testconn.http.probe.v1, which asks nobody.",
			},
			Prerequisites: []kernel.Prerequisite{{Name: "work VPN connected", Holds: true, Detail: "The only permitted destination is inside the VPN."}},
			Examples:      []kernel.Example{example},
		}},
	}
	for _, id := range o.Requires {
		m.Requires = append(m.Requires, capability.Requirement{Capability: id})
	}
	if o.Secrets != nil {
		m.Secrets = o.Secrets
	}
	if o.InFlight > 0 {
		m.Limits = &capability.Limits{InFlight: o.InFlight}
	}
	return m, schemas
}
