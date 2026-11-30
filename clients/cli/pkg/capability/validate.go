package capability

import (
	"encoding/json"
	"fmt"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// The refusals a manifest meets, each the reason of a failed kernel.Error.
const (
	ReasonIncomplete   = "SW_MANIFEST_INCOMPLETE"
	ReasonCapabilityID = "SW_MANIFEST_CAPABILITY_ID"
	ReasonProtocol     = "SW_MANIFEST_HOST_PROTOCOL"
	ReasonPlatform     = "SW_MANIFEST_PLATFORM"
	ReasonSchema       = "SW_MANIFEST_SCHEMA"
	ReasonExample      = "SW_MANIFEST_EXAMPLE"
)

// SchemaLimits bound a schema document and the validation of a value against it, as the
// SchemaDocument's limits say: no document over MaxBytes or deeper than MaxDepth, and no
// reference, local or remote, so validation never fetches anything.
var SchemaLimits = struct {
	MaxBytes int
	MaxDepth int
}{MaxBytes: 64 << 10, MaxDepth: 16}

var (
	capabilityID = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z][a-z0-9-]*)+\.v[1-9][0-9]*$`)
	bundleID     = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
)

// reserved are the namespaces no loaded bundle may provide: the kernel's own, which ship
// in the compiled built-in bundle, and an agent run's.
var reserved = []string{"kernel.", "run."}

// ValidID reports whether id is a globally namespaced capability ID.
func ValidID(id string) bool { return capabilityID.MatchString(id) }

// Check is what a manifest is validated against: the schema documents its digests name,
// the platform this daemon runs on, GOOS/GOARCH (this host when empty), and whether it is
// the compiled built-in bundle, which alone may provide the kernel's capabilities.
type Check struct {
	Schemas  Schemas
	Platform string
	Builtin  bool
}

// Validate refuses a manifest that is incomplete, names a capability outside the global
// namespace grammar, was built for a host protocol range or platforms that exclude this
// build, names a schema digest no source holds, or declares an example its input schema
// refuses. Nothing is constructed before it passes.
func (c Check) Validate(m Manifest) error {
	if err := c.bundle(m); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, p := range m.Provides {
		if seen[p.Capability] {
			return refuse(ReasonIncomplete, "%s provides %s twice", m.Ref(), p.Capability)
		}
		seen[p.Capability] = true
		if err := c.provided(m, p); err != nil {
			return err
		}
	}
	for _, r := range slices.Concat(m.Requires, m.Optional) {
		switch {
		case !ValidID(r.Capability):
			return refuse(ReasonCapabilityID, "%s requires %q, which is not a capability ID such as domain.name.v1", m.Ref(), r.Capability)
		case seen[r.Capability]:
			return refuse(ReasonIncomplete, "%s both provides and requires %s", m.Ref(), r.Capability)
		}
	}
	if _, err := c.document(m.Ref(), "configuration", m.Configuration); err != nil {
		return err
	}
	return nil
}

func (c Check) bundle(m Manifest) error {
	platform := c.Platform
	if platform == "" {
		platform = runtime.GOOS + "/" + runtime.GOARCH
	}
	switch {
	case !bundleID.MatchString(m.Bundle):
		return refuse(ReasonIncomplete, "a bundle ID is lowercase letters, digits and hyphens, not %q", m.Bundle)
	case m.Version == "" || strings.ContainsAny(m.Version, "@ "):
		return refuse(ReasonIncomplete, "bundle %s names no version, or one with @ or a space", m.Bundle)
	case m.Publisher == "":
		return refuse(ReasonIncomplete, "%s names no publisher", m.Ref())
	case m.HostProtocol.Min < 1 || m.HostProtocol.Max < m.HostProtocol.Min:
		return refuse(ReasonIncomplete, "%s names no host protocol range", m.Ref())
	case HostProtocol < m.HostProtocol.Min || HostProtocol > m.HostProtocol.Max:
		return refuse(ReasonProtocol, "%s was built for host protocol %d to %d; this build speaks %d", m.Ref(), m.HostProtocol.Min, m.HostProtocol.Max, HostProtocol)
	case len(m.Platforms) == 0:
		return refuse(ReasonIncomplete, "%s names no platform", m.Ref())
	case !slices.Contains(m.Platforms, AnyPlatform) && !slices.Contains(m.Platforms, platform):
		return refuse(ReasonPlatform, "%s runs on %s, not %s", m.Ref(), strings.Join(m.Platforms, ", "), platform)
	case m.Host != HostCompiled && m.Host != HostSubprocess && m.Host != HostComponent:
		return refuse(ReasonIncomplete, "%s names host %q; it is compiled, subprocess or component", m.Ref(), m.Host)
	case len(m.Provides) == 0:
		return refuse(ReasonIncomplete, "%s provides no capability", m.Ref())
	case m.Permissions == nil || m.Network == nil || m.Secrets == nil || m.Devices == nil || m.Requires == nil || m.Optional == nil:
		return refuse(ReasonIncomplete, "%s leaves out its requirements or grants; an empty list says none", m.Ref())
	}
	return nil
}

func (c Check) provided(m Manifest, p Provided) error {
	id := p.Capability
	if !ValidID(id) {
		return refuse(ReasonCapabilityID, "%s provides %q, which is not a capability ID such as domain.name.v1", m.Ref(), id)
	}
	if !c.Builtin && slices.ContainsFunc(reserved, func(prefix string) bool { return strings.HasPrefix(id, prefix) }) {
		return refuse(ReasonCapabilityID, "%s provides %s, in a namespace only the kernel or an agent run registers", m.Ref(), id)
	}
	incomplete := func(format string, args ...any) error {
		return refuse(ReasonIncomplete, "%s's %s "+format, append([]any{m.Ref(), id}, args...)...)
	}
	switch {
	case p.Summary == "":
		return incomplete("has no summary")
	case p.MaxResult < 1:
		return incomplete("declares no max_result_bytes")
	case p.RestartLimit < 0 || p.RestartLimit > kernel.DefaultRestartLimit:
		return incomplete("declares restart_limit %d; it is 1 to %d, or 0 for the default", p.RestartLimit, kernel.DefaultRestartLimit)
	case p.TimeoutSeconds < 0:
		return incomplete("declares a negative timeout")
	case p.Presentation.Form != "schema":
		return incomplete("declares presentation form %q; it is schema", p.Presentation.Form)
	case p.Callers == nil || p.Leases == nil || p.Prerequisites == nil || p.Examples == nil:
		return incomplete("leaves out callers, leases, prerequisites or examples; an empty list says none")
	case len(p.Examples) > MaxExamples:
		return incomplete("declares %d examples; at most %d", len(p.Examples), MaxExamples)
	}
	switch p.Effect {
	case kernel.RepeatableRead, kernel.IdempotentWrite, kernel.ReconcilableWrite, kernel.NonReplayable:
	default:
		return incomplete("declares effect class %q", p.Effect)
	}
	switch p.WhenBusy {
	case kernel.WhenBusySteer, kernel.WhenBusyQueue:
		if len(p.Steerable) == 0 {
			return incomplete("declares when_busy %s and no steerable argument", p.WhenBusy)
		}
	case kernel.WhenBusyReject:
		if len(p.Steerable) > 0 {
			return incomplete("rejects a steer and names steerable arguments")
		}
	default:
		return incomplete("declares when_busy %q; it is steer, queue or reject", p.WhenBusy)
	}
	for _, caller := range p.Callers {
		if caller != "model" && caller != "tool" {
			return incomplete("names caller %q; it is model or tool", caller)
		}
	}
	if !slices.Contains(p.Cancellation, PhaseBeforeEffect) {
		return incomplete("must honour a cancel before its effect")
	}
	for _, phase := range p.Cancellation {
		switch {
		case phase == PhaseDuringEffect && p.Effect != kernel.RepeatableRead:
			return incomplete("is a %s and cannot be interrupted during its effect", p.Effect)
		case phase != PhaseBeforeEffect && phase != PhaseWaiting && phase != PhaseDuringEffect:
			return incomplete("names cancellation phase %q", phase)
		}
	}
	switch {
	case p.Concurrency == ConcurrencyLease && len(p.Leases) == 0:
		return incomplete("is serialised by its Leases and declares none")
	case p.Concurrency == ConcurrencyNone && len(p.Leases) > 0:
		return incomplete("declares Leases and concurrency none")
	case p.Concurrency != ConcurrencyLease && p.Concurrency != ConcurrencyNone:
		return incomplete("declares concurrency %q; it is lease or none", p.Concurrency)
	}
	for _, lease := range p.Leases {
		switch lease.Kind {
		case kernel.LeaseWorkspace, kernel.LeaseDevice, kernel.LeaseWorkflow, kernel.LeaseResource:
		default:
			return incomplete("takes a Lease of kind %q", lease.Kind)
		}
		switch lease.Mode {
		case kernel.ModeExclusiveWrite, kernel.ModeCompatibleRead, kernel.ModeOwner:
		default:
			return incomplete("takes a Lease in mode %q", lease.Mode)
		}
	}
	if p.Compensates != "" && !ValidID(p.Compensates) {
		return refuse(ReasonCapabilityID, "%s's %s compensates %q, which is not a capability ID", m.Ref(), id, p.Compensates)
	}
	in, err := c.document(m.Ref(), id+" input", p.SchemaIn)
	if err != nil {
		return err
	}
	for _, digest := range []kernel.Digest{p.SchemaOut, p.Error} {
		if _, err := c.document(m.Ref(), id+" output or error", digest); err != nil {
			return err
		}
	}
	for i, example := range p.Examples {
		text, err := json.Marshal(example)
		if err != nil {
			return refuse(ReasonExample, "%s's %s example %d is not JSON: %v", m.Ref(), id, i+1, err)
		}
		if len(text) > p.MaxResult {
			return refuse(ReasonExample, "%s's %s example %d is %d bytes, over its max_result_bytes %d", m.Ref(), id, i+1, len(text), p.MaxResult)
		}
		var arguments any = map[string]any{}
		if example.Arguments != nil {
			arguments = toJSON(example.Arguments)
		}
		if err := in.VisitJSON(arguments, openapi3.MultiErrors()); err != nil {
			return refuse(ReasonExample, "%s's %s example %d does not validate against its input schema: %v", m.Ref(), id, i+1, err)
		}
	}
	return nil
}

// document resolves a schema digest to a compiled schema within the limits.
func (c Check) document(bundle, what string, digest kernel.Digest) (*openapi3.Schema, error) {
	if !digest.Valid() {
		return nil, refuse(ReasonIncomplete, "%s's %s schema is not a digest: %q", bundle, what, digest)
	}
	document, ok := c.Schemas.Lookup(digest)
	if !ok {
		return nil, refuse(ReasonSchema, "%s's %s schema %s is not registered", bundle, what, digest)
	}
	schema, err := CompileSchema(digest, document)
	if err != nil {
		return nil, refuse(ReasonSchema, "%s's %s schema: %v", bundle, what, err)
	}
	return schema, nil
}

// CompileSchema checks a schema document against its digest and the limits and compiles
// it for validation.
func CompileSchema(digest kernel.Digest, document json.RawMessage) (*openapi3.Schema, error) {
	if len(document) > SchemaLimits.MaxBytes {
		return nil, fmt.Errorf("%s is %d bytes, over %d", digest, len(document), SchemaLimits.MaxBytes)
	}
	actual, err := kernel.DigestOf(document)
	if err != nil {
		return nil, err
	}
	if actual != digest {
		return nil, fmt.Errorf("the document named %s has digest %s", digest, actual)
	}
	var tree any
	if err := json.Unmarshal(document, &tree); err != nil {
		return nil, err
	}
	if err := bounded(tree, 0); err != nil {
		return nil, fmt.Errorf("%s: %w", digest, err)
	}
	var schema openapi3.Schema
	if err := json.Unmarshal(document, &schema); err != nil {
		return nil, err
	}
	if !schema.Type.Is(openapi3.TypeObject) {
		return nil, fmt.Errorf("%s is not an object schema", digest)
	}
	return &schema, nil
}

// bounded refuses a schema tree deeper than the limit or holding a reference.
func bounded(v any, depth int) error {
	if depth > SchemaLimits.MaxDepth {
		return fmt.Errorf("deeper than %d", SchemaLimits.MaxDepth)
	}
	switch value := v.(type) {
	case map[string]any:
		for key, member := range value {
			if key == "$ref" || key == "$dynamicRef" {
				return fmt.Errorf("holds a reference; a schema is self-contained")
			}
			if err := bounded(member, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, member := range value {
			if err := bounded(member, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// toJSON is a value as encoding/json decodes it, so the validator sees float64 numbers.
func toJSON(v any) any {
	text, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	if json.Unmarshal(text, &out) != nil {
		return v
	}
	return out
}

func refuse(reason, format string, args ...any) *kernel.Error {
	return &kernel.Error{Code: kernel.CodeFailed, Reason: reason, Message: fmt.Sprintf(format, args...)}
}
