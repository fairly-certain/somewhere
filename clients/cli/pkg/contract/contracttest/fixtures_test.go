package contracttest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/getkin/kin-openapi/openapi3"
)

// The kernel design fixtures are the M0 input for the kernel types. Each fixture member is
// validated strictly against its contract schema and decoded into the generated Go type
// with unknown fields refused, then re-encoded with no field lost.
//
// Fixture annotations: an object key that starts with an underscore, such as _note,
// _route or _trace, explains the fixture to a reader and is not wire data. The test
// strips those keys at every depth before validating or decoding.
func fixturesDir() string {
	return filepath.Join(Dir(), "../docs/proposals/forge/core-platform/fixtures")
}

// member is one instance inside a fixture file. Pointer is an RFC 6901 pointer; a *
// segment means every element of an array. An empty pointer is the whole document.
type member struct {
	pointer string
	schema  string
}

// kernelFixtures maps every JSON fixture to the instances it holds. When a file's root is
// not itself an instance, every top-level member must be listed, so nothing is skipped.
var kernelFixtures = map[string][]member{
	"intent-start-machine.json":            {{"", "Intent"}},
	"intent-delegated-agent.json":          {{"", "Intent"}},
	"operation-start-accepted.json":        {{"", "Operation"}},
	"operation-provision-composite.json":   {{"", "Operation"}},
	"operation-waiting-event.json":         {{"", "Operation"}},
	"operation-faulted-restart-limit.json": {{"", "Operation"}, {"/result/error", "ErrorDetail"}},
	"operation-outcome-unknown.json":       {{"", "Operation"}, {"/result/error", "ErrorDetail"}},
	"operation-interaction-vpn-code.json": {
		{"/operation", "Operation"},
		{"/answer_intent", "Intent"},
		{"/stale_answer_error", "ErrorDetail"},
	},
	"operation-undo-compensation.json": {
		{"/original", "Operation"},
		{"/undo_intent", "Intent"},
		{"/compensation", "Operation"},
		{"/refusal_without_compensation", "ErrorResponse"},
	},
	"operation-steer-provision.json": {
		{"/steer_intent", "Intent"},
		{"/journal/*", "Entry"},
		{"/when_busy_refusal", "ErrorResponse"},
	},
	"operation-workspace-leases.json": {
		{"/journal/*", "Entry"},
		{"/test_result", "WorkspaceRunResult"},
		{"/step_result", "WorkspaceStepResult"},
		{"/lease_declarations/workspace.edit.v1/*", "LeaseDeclaration"},
		{"/lease_declarations/test.run.v1/*", "LeaseDeclaration"},
	},
	"operation-recurring-pipelines.json": {
		{"/operation", "Operation"},
		{"/operation/result/coverage/*", "CoverageEntry"},
		{"/notifications", "View"},
		{"/notifications/rules/*", "NotificationRule"},
		{"/notifications/rows/*", "NotificationRow"},
	},
	"delegation-proxy.json": {
		{"/credential", "ProxyCredential"},
		{"/intent", "Intent"},
		{"/issued", "Operation"},
		{"/admitted", "Operation"},
		{"/refusals/audience", "ErrorResponse"},
		{"/refusals/issuer", "ErrorResponse"},
		{"/refusals/expired", "ErrorResponse"},
	},
	"delegation-proxy-person.json": {
		{"/credential", "ProxyCredential"},
		{"/decision", "Decision"},
		{"/run_credential", "ProxyCredential"},
	},
	"operation-remote-child.json": {
		{"/parent", "Operation"},
		{"/journal/*", "Entry"},
		{"/child", "Operation"},
	},
	"placement-plan.json": {
		{"/providers", "View"},
		{"/providers/rows/*", "CatalogueRow"},
		{"/providers/rows/*/current", "ProviderRow"},
		{"/requirements", "PlacementRequirements"},
		{"/plan", "PlacementPlan"},
		{"/apply", "Intent"},
		{"/admitted", "Operation"},
		{"/admitted/arguments", "PlacementApply"},
		{"/ledger", "PlacementLedger"},
		{"/refusals/lease_held", "ErrorResponse"},
		{"/refusals/stale", "ErrorResponse"},
		{"/refusals/expired", "ErrorResponse"},
	},
	"bundle-lifecycle.json": {
		{"/manifest", "BundleManifest"},
		{"/registry_before", "View"},
		{"/registry_after", "View"},
		{"/registry_after/rows/*", "CapabilityDescriptor"},
		{"/invocation/intent", "Intent"},
		{"/invocation/accepted", "Operation"},
		{"/invocation/paused", "Operation"},
		{"/invocation/settled", "Operation"},
		{"/upgrade/in_flight", "Operation"},
		{"/upgrade/after", "Operation"},
		{"/module_rows/*", "ModuleRow"},
		{"/modules", "View"},
		{"/modules/rows/*", "ModuleRow"},
		{"/refusals/collision", "ErrorDetail"},
		{"/refusals/ambiguous_binding", "ErrorResponse"},
		{"/refusals/drained", "ErrorResponse"},
		{"/refusals/retained", "ErrorDetail"},
	},
	"host-subprocess.json": {
		{"/manifest", "BundleManifest"},
		{"/registry", "View"},
		{"/registry/rows/*", "CapabilityDescriptor"},
		{"/invocation/intent", "Intent"},
		{"/invocation/accepted", "Operation"},
		{"/invocation/paused", "Operation"},
		{"/invocation/settled", "Operation"},
		{"/isolation/killed", "Operation"},
		{"/isolation/timed_out", "Operation"},
		{"/isolation/flooded", "Operation"},
		{"/isolation/exited_in_hello", "Operation"},
		{"/module_rows/*", "ModuleRow"},
		{"/modules", "View"},
		{"/modules/rows/*", "ModuleRow"},
		{"/refusals/exited", "ErrorDetail"},
		{"/refusals/timeout", "ErrorDetail"},
		{"/refusals/protocol", "ErrorDetail"},
		{"/refusals/untrusted", "ErrorDetail"},
		// ask/exchange is host protocol frames, which the contract does not describe.
		{"/ask/waiting", "Operation"},
		{"/ask/decisions", "View"},
		{"/ask/answer", "Intent"},
		{"/ask/settled", "Operation"},
		{"/ask/cancelled", "Operation"},
		{"/ask/expired", "Operation"},
	},
	"lease-workspace-writer.json":        {{"", "Lease"}},
	"decision-ask-and-saved.json":        {{"", "Decision"}},
	"decision-access-grant-ask.json":     {{"", "Decision"}},
	"decision-access-grant-ceiling.json": {{"", "Decision"}},
	"decision-gateway-ask.json":          {{"", "Decision"}},
	"error-intent-conflict.json":         {{"", "ErrorResponse"}},
	"error-stale-generation.json":        {{"", "ErrorResponse"}},
	"error-duplicate-identity.json":      {{"", "ErrorResponse"}},
	"view-machines.json":                 {{"", "View"}},
	"view-daemon.json":                   {{"", "View"}},
	"view-resume.json":                   {{"", "View"}, {"/pinned", "Generations"}},
	"view-decisions.json":                {{"", "View"}},
	"view-generations.json":              {{"", "View"}},
	"view-registry.json":                 {{"", "View"}, {"/rows/*", "CapabilityDescriptor"}},
	"view-evidence-packet.json": {
		{"", "View"},
		{"/rows/*/observations/*", "Observation"},
		{"/rows/*/coverage/*", "CoverageEntry"},
		{"/rows/*/evidence", "EvidenceRef"},
	},
	"envelope-extension-invoke.json": {
		{"/descriptor", "CapabilityDescriptor"},
		{"/schema_document", "SchemaDocument"},
		{"/intent", "Intent"},
		{"/result_view", "View"},
		{"/refusals/unknown_capability", "ErrorResponse"},
		{"/refusals/capability_unsupported", "ErrorResponse"},
		{"/refusals/schema_changed", "ErrorResponse"},
	},
}

// journalFixtures hold one Entry per line.
var journalFixtures = []string{"journal-start-machine.jsonl"}

// notDecoded are fixtures with no contract schema. The YAML files are kernel inputs read
// by the policy evaluator and the scenario runner, and client fixtures the Rust client
// core's tests replay; the trace is the evaluator's own output beside a Decision, not a
// wire type.
var notDecoded = map[string]string{
	"README.md":                  "documentation",
	"policy-rules.yaml":          "policy evaluator input",
	"client-s1.yaml":             "client fixture for the Rust client core",
	"decision-trace.json":        "policy evaluator output; no contract schema",
	"condition-reach.json":       "Track F0 condition row fixture; decoded strictly by conditions_fixtures_test.go",
	"offer-ssh-forward.json":     "Track F0 offer fixture; decoded strictly by conditions_fixtures_test.go",
	"offer-tailscale-guest.json": "Track F0 offer fixture; decoded strictly by conditions_fixtures_test.go",
	"recipe-schema.json":         "Track F0 recipe JSON Schema; checked by conditions_fixtures_test.go",
	"plan-three-paths.yaml":      "Track F0 planner cases fixture; decoded strictly by conditions_fixtures_test.go",
}

// goTypes gives the generated Go type for each schema a fixture member uses.
var goTypes = map[string]func() any{
	"Intent":                func() any { return new(contract.Intent) },
	"Operation":             func() any { return new(contract.Operation) },
	"Entry":                 func() any { return new(contract.Entry) },
	"Lease":                 func() any { return new(contract.Lease) },
	"Generations":           func() any { return new(contract.Generations) },
	"Decision":              func() any { return new(contract.Decision) },
	"View":                  func() any { return new(contract.View) },
	"ErrorResponse":         func() any { return new(contract.ErrorResponse) },
	"ErrorDetail":           func() any { return new(contract.ErrorDetail) },
	"CapabilityDescriptor":  func() any { return new(contract.CapabilityDescriptor) },
	"SchemaDocument":        func() any { return new(contract.SchemaDocument) },
	"NotificationRule":      func() any { return new(contract.NotificationRule) },
	"NotificationRow":       func() any { return new(contract.NotificationRow) },
	"CoverageEntry":         func() any { return new(contract.CoverageEntry) },
	"Observation":           func() any { return new(contract.Observation) },
	"EvidenceRef":           func() any { return new(contract.EvidenceRef) },
	"LeaseDeclaration":      func() any { return new(contract.LeaseDeclaration) },
	"WorkspaceRunResult":    func() any { return new(contract.WorkspaceRunResult) },
	"WorkspaceStepResult":   func() any { return new(contract.WorkspaceStepResult) },
	"ProxyCredential":       func() any { return new(contract.ProxyCredential) },
	"CatalogueRow":          func() any { return new(contract.CatalogueRow) },
	"ProviderRow":           func() any { return new(contract.ProviderRow) },
	"PlacementRequirements": func() any { return new(contract.PlacementRequirements) },
	"PlacementPlan":         func() any { return new(contract.PlacementPlan) },
	"PlacementApply":        func() any { return new(contract.PlacementApply) },
	"PlacementLedger":       func() any { return new(contract.PlacementLedger) },
	"BundleManifest":        func() any { return new(contract.BundleManifest) },
	"ModuleRow":             func() any { return new(contract.ModuleRow) },
}

func TestEveryKernelFixtureIsMapped(t *testing.T) {
	files, err := os.ReadDir(fixturesDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no fixtures found")
	}
	for _, file := range files {
		name := file.Name()
		_, mapped := kernelFixtures[name]
		_, skipped := notDecoded[name]
		// Every scenario file is scenario runner input, not a contract instance.
		skipped = skipped || (strings.HasPrefix(name, "scenario-") && strings.HasSuffix(name, ".yaml"))
		journal := false
		for _, j := range journalFixtures {
			journal = journal || j == name
		}
		if !mapped && !skipped && !journal {
			t.Errorf("%s: add it to kernelFixtures, journalFixtures or notDecoded", name)
		}
	}
}

func TestKernelFixturesMatchTheContractAndDecodeInGo(t *testing.T) {
	schemas := Schemas(t)
	for file, members := range kernelFixtures {
		t.Run(file, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(fixturesDir(), file))
			if err != nil {
				t.Fatal(err)
			}
			var doc any
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatalf("not JSON: %v", err)
			}
			doc = stripAnnotations(doc)
			requireEveryTopLevelMember(t, doc, members)
			for _, m := range members {
				values := resolve(doc, m.pointer)
				if len(values) == 0 {
					t.Fatalf("%s: nothing at %q", m.schema, m.pointer)
				}
				for i, value := range values {
					t.Run(m.pointer+"#"+strconv.Itoa(i)+"/"+m.schema, func(t *testing.T) {
						checkInstance(t, schemas, m.schema, value)
					})
				}
			}
		})
	}
	for _, file := range journalFixtures {
		t.Run(file, func(t *testing.T) {
			f, err := os.Open(filepath.Join(fixturesDir(), file))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			lines := bufio.NewScanner(f)
			lines.Buffer(make([]byte, 0, 64*1024), 1024*1024)
			n := 0
			for lines.Scan() {
				if strings.TrimSpace(lines.Text()) == "" {
					continue
				}
				n++
				var value any
				if err := json.Unmarshal(lines.Bytes(), &value); err != nil {
					t.Fatalf("line %d: not JSON: %v", n, err)
				}
				t.Run("line"+strconv.Itoa(n), func(t *testing.T) {
					checkInstance(t, schemas, "Entry", stripAnnotations(value))
				})
			}
			if err := lines.Err(); err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				t.Fatal("no entries")
			}
		})
	}
}

// checkInstance validates value against the named schema, decodes it into the generated
// Go type refusing unknown fields, and checks that re-encoding loses nothing. Go omits a
// nil optional, so a null member is treated as absent on both sides, and Go trims trailing
// zeros from fractional seconds, so timestamps compare as instants.
func checkInstance(t *testing.T, schemas map[string]*openapi3.Schema, schema string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	Check(t, schemas, schema, data)
	newType, ok := goTypes[schema]
	if !ok {
		t.Fatalf("no Go type for %s", schema)
	}
	typed := newType()
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(typed); err != nil {
		t.Fatalf("Go cannot decode it as %s: %v\n%s", schema, err, data)
	}
	out, err := json.Marshal(typed)
	if err != nil {
		t.Fatal(err)
	}
	var back any
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatal(err)
	}
	if want, got := canonical(value), canonical(back); !reflect.DeepEqual(want, got) {
		wantJSON, _ := json.MarshalIndent(want, "", "  ")
		gotJSON, _ := json.MarshalIndent(got, "", "  ")
		t.Fatalf("%s lost or changed a field in Go\nfixture:\n%s\nGo:\n%s", schema, wantJSON, gotJSON)
	}
}

// requireEveryTopLevelMember fails when a fixture's root is a container of instances and
// one of its members has no schema in the table.
func requireEveryTopLevelMember(t *testing.T, doc any, members []member) {
	t.Helper()
	listed := map[string]bool{}
	for _, m := range members {
		if m.pointer == "" {
			return
		}
		listed[strings.SplitN(strings.TrimPrefix(m.pointer, "/"), "/", 2)[0]] = true
	}
	object, ok := doc.(map[string]any)
	if !ok {
		t.Fatal("a fixture of several instances must be a JSON object")
	}
	var missing []string
	for key, value := range object {
		if listed[key] {
			continue
		}
		// A group such as refusals is covered when each of its members is listed.
		if group, ok := value.(map[string]any); ok && everyKeyListed(key, group, members) {
			continue
		}
		missing = append(missing, key)
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("top-level members with no schema: %v", missing)
	}
}

func everyKeyListed(prefix string, group map[string]any, members []member) bool {
	for key := range group {
		found := false
		for _, m := range members {
			found = found || m.pointer == "/"+prefix+"/"+key
		}
		if !found {
			return false
		}
	}
	return true
}

// resolve follows an RFC 6901 pointer, expanding * over array elements.
func resolve(doc any, pointer string) []any {
	if pointer == "" {
		return []any{doc}
	}
	current := []any{doc}
	for _, raw := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		token := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		var next []any
		for _, value := range current {
			switch v := value.(type) {
			case map[string]any:
				if child, ok := v[token]; ok {
					next = append(next, child)
				}
			case []any:
				if token == "*" {
					next = append(next, v...)
				} else if i, err := strconv.Atoi(token); err == nil && i >= 0 && i < len(v) {
					next = append(next, v[i])
				}
			}
		}
		current = next
	}
	return current
}

func stripAnnotations(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, child := range v {
			if !strings.HasPrefix(key, "_") {
				out[key] = stripAnnotations(child)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = stripAnnotations(child)
		}
		return out
	}
	return value
}

// canonical drops null members and writes every RFC 3339 timestamp in one form.
func canonical(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, child := range v {
			if child != nil {
				out[key] = canonical(child)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = canonical(child)
		}
		return out
	case string:
		if instant, err := time.Parse(time.RFC3339Nano, v); err == nil {
			return instant.UTC().Format(time.RFC3339Nano)
		}
	}
	return value
}
