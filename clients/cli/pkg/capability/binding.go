package capability

import (
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// ReasonAmbiguous is the reason of an ambiguous binding.
const ReasonAmbiguous = "SW_BINDING_AMBIGUOUS"

// Binding is one configured instance (capabilities.md, "Fixed core and extension
// boundaries"): a bundle bound to an account, workspace, host or device under an instance
// ID, serving the capabilities its bundle provides. Default makes it the instance an
// Intent that names none resolves to when several serve the capability.
type Binding struct {
	Instance     string   `json:"instance"`
	Bundle       string   `json:"bundle"`
	Capabilities []string `json:"capabilities"`
	Default      bool     `json:"default,omitempty"`
}

// Resolve binds capability to one instance: the one named, else the only one serving it,
// else the one configured as the default. A named instance that does not serve it, or no
// instance at all, is capability-unsupported; several with no single default is an
// ambiguous binding that names every candidate. Order never decides.
func Resolve(capability, named string, bindings []Binding) (Binding, error) {
	var candidates []Binding
	for _, b := range bindings {
		if slices.Contains(b.Capabilities, capability) {
			candidates = append(candidates, b)
		}
	}
	if named != "" {
		for _, b := range candidates {
			if b.Instance == named {
				return b, nil
			}
		}
		return Binding{}, &kernel.Error{
			Code: kernel.CodeCapabilityUnsupported, Reason: "SW_CAPABILITY_UNSUPPORTED",
			Message: "instance " + named + " does not serve " + capability,
			Module:  &kernel.ModuleRefusal{Capability: capability, Candidates: instances(candidates)},
		}
	}
	switch len(candidates) {
	case 0:
		return Binding{}, &kernel.Error{
			Code: kernel.CodeCapabilityUnsupported, Reason: "SW_CAPABILITY_UNSUPPORTED",
			Message: "no configured instance serves " + capability,
			Module:  &kernel.ModuleRefusal{Capability: capability},
		}
	case 1:
		return candidates[0], nil
	}
	var defaults []Binding
	for _, b := range candidates {
		if b.Default {
			defaults = append(defaults, b)
		}
	}
	if len(defaults) == 1 {
		return defaults[0], nil
	}
	names := instances(candidates)
	return Binding{}, &kernel.Error{
		Code: kernel.CodeFailed, Reason: ReasonAmbiguous,
		Message: capability + " is served by " + strings.Join(names, ", ") + " and none is the default",
		Hint:    "Name the instance in the arguments, or configure one of them as the default.",
		Module:  &kernel.ModuleRefusal{Capability: capability, Candidates: names},
	}
}

func instances(bindings []Binding) []string {
	out := make([]string, 0, len(bindings))
	for _, b := range bindings {
		out = append(out, b.Instance)
	}
	slices.Sort(out)
	return out
}
