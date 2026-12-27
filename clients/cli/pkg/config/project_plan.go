package config

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// SwPlanVersion is the canonical version string for compiled execution plans.
const SwPlanVersion = "sw.plan" + ".v1"

// PlanVPNRequirement carries `[requires].vpn` (`true` or a named VPN profile) on
// `sw.plan.v1` and supports both JSON encoding and decoding identically to Rust.
type PlanVPNRequirement struct {
	Enabled bool   `json:"-"`
	Profile string `json:"-"`
}

// MarshalJSON encodes a boolean `true` or a profile name string identically to Rust.
func (v PlanVPNRequirement) MarshalJSON() ([]byte, error) {
	if v.Profile != "" {
		return json.Marshal(v.Profile)
	}
	return json.Marshal(v.Enabled)
}

// UnmarshalJSON decodes either a boolean or a VPN profile name string.
func (v *PlanVPNRequirement) UnmarshalJSON(data []byte) error {
	var b bool
	if err := json.Unmarshal(data, &b); err == nil {
		v.Enabled = b
		v.Profile = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		v.Enabled = s != ""
		v.Profile = s
		return nil
	}
	return clierror.New("SW_CONFIG_VALIDATION_FAILED", "plan trust vpn must be a boolean or profile string")
}

// PlanTrust carries digest-keyed `[requires]` / `.env.ts` approval metadata.
type PlanTrust struct {
	ProjectRoot     string              `json:"project_root"`
	Context         string              `json:"context"`
	Digest          string              `json:"digest"`
	Destinations    []string            `json:"destinations,omitempty"`
	Secrets         []string            `json:"secrets,omitempty"`
	VPN             *PlanVPNRequirement `json:"vpn,omitempty"`
	Network         []string            `json:"network,omitempty"`
	Providers       []string            `json:"providers,omitempty"`
	Bundles         []string            `json:"bundles,omitempty"`
	BlueprintDigest string              `json:"blueprint_digest,omitempty"`
}

// StepCleanup describes the reverse-topological cleanup child for a plan step.
type StepCleanup struct {
	Capability  string         `json:"capability"`
	EffectClass string         `json:"effect_class,omitempty"`
	Arguments   map[string]any `json:"arguments"`
}

// PlanStep is one node in a canonical `sw.plan.v1` DAG.
type PlanStep struct {
	ID          string            `json:"id"`
	Capability  string            `json:"capability"`
	EffectClass string            `json:"effect_class"`
	After       []string          `json:"after"`
	Arguments   map[string]any    `json:"arguments"`
	Bindings    map[string]any    `json:"bindings,omitempty"`
	Cleanup     *StepCleanup      `json:"cleanup,omitempty"`
	Meta        map[string]string `json:"-"`
}

// SwPlanV1 is the canonical `sw.plan.v1` JSON IR accepted by `plan.apply.v1`.
type SwPlanV1 struct {
	Version string     `json:"version"`
	PlanID  string     `json:"plan_id"`
	Mode    string     `json:"mode,omitempty"`
	Trust   *PlanTrust `json:"trust,omitempty"`
	Steps   []PlanStep `json:"steps"`
}

// CompileProjectPlan deterministically compiles a validated ProjectManifest into a
// canonical `sw.plan.v1` execution DAG targeting targetMachine in contextID, matching
// Rust `families/work/src/plan_apply/compile.rs` and `ServiceReadyInput` 1:1.
func CompileProjectPlan(manifest ProjectManifest, projectRoot, targetMachine, contextID, blueprintDigest string) (SwPlanV1, error) {
	if err := manifest.Validate(); err != nil {
		return SwPlanV1{}, err
	}
	target := strings.TrimSpace(targetMachine)
	if target == "" {
		return SwPlanV1{}, clierror.New("SW_CONFIG_VALIDATION_FAILED", "target machine must be non-empty when compiling a project plan")
	}
	ctxName := strings.TrimSpace(contextID)
	if ctxName == "" {
		ctxName = "default"
	}
	root := strings.TrimSpace(projectRoot)
	if root == "" {
		root = manifest.Root
	}

	var trust *PlanTrust
	effectiveReq := EffectiveRequires(manifest)
	if RequiresTrustApproval(effectiveReq, blueprintDigest) {
		digest, err := ComputeProjectTrustDigest(root, ctxName, effectiveReq, blueprintDigest)
		if err != nil {
			return SwPlanV1{}, err
		}
		var planVPN *PlanVPNRequirement
		if effectiveReq.VPN != nil {
			planVPN = &PlanVPNRequirement{Enabled: effectiveReq.VPN.Enabled, Profile: effectiveReq.VPN.Profile}
		}
		trust = &PlanTrust{
			ProjectRoot:     root,
			Context:         ctxName,
			Digest:          digest,
			Destinations:    effectiveReq.Destinations,
			Secrets:         effectiveReq.Secrets,
			VPN:             planVPN,
			Network:         effectiveReq.Network,
			Providers:       effectiveReq.Providers,
			Bundles:         effectiveReq.Bundles,
			BlueprintDigest: strings.TrimSpace(blueprintDigest),
		}
	}

	steps := make([]PlanStep, 0, len(manifest.Workspace.Setup)+len(manifest.Services)*2+len(manifest.Bindings))
	lastSetup := ""
	for i, argv := range manifest.Workspace.Setup {
		stepID := fmt.Sprintf("setup-%d", i+1)
		args := map[string]any{"machine": target}
		finalArgv := append([]string(nil), argv...)
		if manifest.Workspace.Workdir != "" {
			if strings.HasPrefix(manifest.Workspace.Workdir, "/") {
				finalArgv = append([]string{"sh", "-c", `cd "$1" && shift && exec "$@"`, "sw-setup", manifest.Workspace.Workdir}, argv...)
			} else {
				args["dir"] = manifest.Workspace.Workdir
			}
		}
		args["argv"] = finalArgv
		after := []string{}
		if lastSetup != "" {
			after = []string{lastSetup}
		}
		steps = append(steps, PlanStep{
			ID:          stepID,
			Capability:  capability.MachineExecV1,
			EffectClass: "non_replayable",
			After:       after,
			Arguments:   args,
		})
		lastSetup = stepID
	}

	order, err := TopologicalServiceOrder(manifest.Services)
	if err != nil {
		return SwPlanV1{}, err
	}
	serviceGates := make(map[string]string, len(order))
	for _, name := range order {
		svc := manifest.Services[name]
		ensureID := "svc-" + name + "-ensure"
		after := []string{}
		if len(svc.Needs) == 0 {
			if lastSetup != "" {
				after = append(after, lastSetup)
			}
		} else {
			for _, dep := range svc.Needs {
				if gate := serviceGates[dep]; gate != "" {
					after = append(after, gate)
				}
			}
			sort.Strings(after)
			after = slices.Compact(after)
		}

		mergedEnv := mergeEnvMaps(manifest.Workspace.Env, svc.Env)
		cwd := svc.Cwd
		if cwd == "" {
			cwd = manifest.Workspace.Workdir
		}

		var probeArgv []string
		if svc.Ready != nil {
			probeArgv, err = readyProbeArgv(svc.Ready, svc.Ports)
			if err != nil {
				return SwPlanV1{}, err
			}
		}

		argv := serviceEnsureArgv(svc)
		ensureArgs := map[string]any{
			"machine": target,
			"slot":    name,
			"argv":    argv,
		}
		if cwd != "" {
			ensureArgs["cwd"] = cwd
		}
		if len(mergedEnv) > 0 {
			ensureArgs["env"] = mergedEnv
		}
		if len(svc.Ports) > 0 {
			ensureArgs["port"] = svc.Ports[0]
		}
		if svc.MemoryCeilingMiB != nil {
			const bytesPerMiB = uint64(1024 * 1024)
			if *svc.MemoryCeilingMiB > math.MaxUint64/bytesPerMiB {
				ensureArgs["memory_max_bytes"] = uint64(math.MaxUint64)
			} else {
				ensureArgs["memory_max_bytes"] = *svc.MemoryCeilingMiB * bytesPerMiB
			}
		}
		if len(probeArgv) > 0 {
			ensureArgs["ready_argv"] = probeArgv
		}
		steps = append(steps, PlanStep{
			ID:          ensureID,
			Capability:  capability.MachineServiceEnsureV1,
			EffectClass: "reconcilable_write",
			After:       after,
			Arguments:   ensureArgs,
			Cleanup: &StepCleanup{
				Capability:  capability.MachineServiceStopV1,
				EffectClass: "reconcilable_write",
				Arguments: map[string]any{
					"machine": target,
					"slot":    name,
				},
			},
		})
		gate := ensureID
		if svc.Ready != nil {
			readyID := "svc-" + name + "-ready"
			// ServiceReadyInput uses #[serde(deny_unknown_fields)] and accepts only
			// machine, slot, argv, and optional timeout_seconds (inheriting cwd/env from ensure).
			readyArgs := map[string]any{
				"machine": target,
				"slot":    name,
				"argv":    probeArgv,
			}
			if svc.Ready.TimeoutSeconds != nil && *svc.Ready.TimeoutSeconds > 0 {
				readyArgs["timeout_seconds"] = *svc.Ready.TimeoutSeconds
			}
			steps = append(steps, PlanStep{
				ID:          readyID,
				Capability:  capability.MachineServiceReadyV1,
				EffectClass: "repeatable_read",
				After:       []string{ensureID},
				Arguments:   readyArgs,
			})
			gate = readyID
		}
		serviceGates[name] = gate
	}

	manifestForSlug := manifest
	if manifestForSlug.Root == "" {
		manifestForSlug.Root = root
	}
	defaultConsumer := strings.TrimSpace(manifest.Workspace.Name)
	if defaultConsumer == "" {
		defaultConsumer = manifestForSlug.PlanSlug()
	}
	bindingNames := make([]string, 0, len(manifest.Bindings))
	for name := range manifest.Bindings {
		bindingNames = append(bindingNames, name)
	}
	sort.Strings(bindingNames)
	for _, name := range bindingNames {
		b := manifest.Bindings[name]
		after := []string{}
		if gate := serviceGates[b.Service]; gate != "" {
			after = append(after, gate)
		} else if lastSetup != "" {
			after = append(after, lastSetup)
		}
		consumerScope := strings.TrimSpace(b.Consumer)
		if consumerScope == "" {
			consumerScope = defaultConsumer
		}
		mode := b.Mode
		if mode == "" {
			mode = "follow"
		}
		bindArgs := map[string]any{
			"machine":        b.Machine,
			"service":        b.Service,
			"consumer_scope": consumerScope,
			"mode":           mode,
			"tap":            b.Tap,
		}
		if b.Port > 0 {
			bindArgs["port"] = b.Port
		}
		if b.ListenPort > 0 {
			bindArgs["listen_port"] = b.ListenPort
		}
		if b.FixtureRef != "" {
			bindArgs["fixture_ref"] = b.FixtureRef
		}
		if b.TTLSeconds > 0 {
			bindArgs["ttl_seconds"] = b.TTLSeconds
		}
		steps = append(steps, PlanStep{
			ID:          "bind-" + name,
			Capability:  capability.IngressBindV1,
			EffectClass: "idempotent_write",
			After:       after,
			Arguments:   bindArgs,
		})
	}
	return SwPlanV1{
		Version: SwPlanVersion,
		PlanID:  "project:" + manifestForSlug.PlanSlug(),
		Mode:    "apply",
		Trust:   trust,
		Steps:   steps,
	}, nil
}

func mergeEnvMaps(base, override map[string]string) map[string]string {
	if len(base) == 0 && len(override) == 0 {
		return nil
	}
	out := make(map[string]string, len(base)+len(override))
	maps.Copy(out, base)
	maps.Copy(out, override)
	return out
}

func serviceEnsureArgv(svc ProjectService) []string {
	if len(svc.Cmd) > 0 {
		return append([]string(nil), svc.Cmd...)
	}
	if svc.Uses != "" {
		return []string{"sw-preset", svc.Uses}
	}
	return nil
}

func readyProbeArgv(ready *ServiceReady, ports []uint16) ([]string, error) {
	if len(ready.Cmd) > 0 {
		return append([]string(nil), ready.Cmd...), nil
	}
	if ready.HTTP == "" {
		return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", "service ready probe must declare http or cmd")
	}
	targetURL := ready.HTTP
	if strings.HasPrefix(targetURL, "/") {
		if len(ports) == 0 {
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("service ready.http relative path %q requires a declared service port", targetURL))
		}
		targetURL = fmt.Sprintf("http://127.0.0.1:%d%s", ports[0], targetURL)
	}
	return []string{"curl", "-fsS", "--max-time", "5", targetURL}, nil
}
