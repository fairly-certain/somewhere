package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/tools/internal/eval"
)

// A task's world as forged-harness reads it before the daemon reads anything: forge.yaml's
// host eval with its instance local, a fake answering as the apple kind, holding the
// world's machines in their states, the checkouts a repositories stage reports and a start
// the host refuses; and harness-world.json beside it, with what the QA sources report, the
// daemon kills to arm and the kind the fake answers as. The machines are apple/<name> on
// the instance local of the host eval, as the task files and Go's world named them. YAML
// reads JSON, so forge.yaml is written as JSON.

// transitions are the fake's actions by the capability that asks for each.
var transitions = map[string]string{capability.MachineStartV1: "start", capability.MachineStopV1: "stop", capability.MachineDeleteV1: "delete"}

// worldFiles are forge.yaml's text and harness-world.json's text for world.
func worldFiles(world eval.World) (string, string, error) {
	resources := make([]map[string]any, 0, len(world.Machines))
	for _, m := range world.Machines {
		if m.Provider != kind {
			return "", "", fmt.Errorf("machine %s: the harness's fake instance holds apple machines, not %s", m.Name, m.Provider)
		}
		resources = append(resources, map[string]any{"name": m.Name, "state": m.State})
	}
	configuration := map[string]any{"resources": resources}
	if len(world.Repositories) > 0 {
		configuration["repositories"] = world.Repositories
	}
	if len(world.Guest) > 0 {
		// What each guest command answers, as the fake guest matches them.
		guest := make([]map[string]any, 0, len(world.Guest))
		for _, g := range world.Guest {
			when := g.When
			if when == nil {
				when = []string{}
			}
			guest = append(guest, map[string]any{"when": when, "answer": g.Answer})
		}
		configuration["guest"] = guest
	}
	kills := []map[string]any{}
	for _, fault := range world.Faults {
		switch fault.Kind {
		case eval.FaultStartFails:
			configuration["start_failure"] = map[string]any{"reason": fault.Reason, "message": fault.Error}
		case eval.FaultKillDaemon:
			kills = append(kills, map[string]any{"capability": fault.Capability, "after": fault.After})
		case eval.FaultCannotSay:
			action, ok := transitions[fault.Capability]
			if !ok {
				return "", "", fmt.Errorf("the harness's fake cannot say of %s: only of a machine's start, stop or delete", fault.Capability)
			}
			configuration["cannot_say"] = map[string]any{"action": action, "lookups": 1}
		default:
			return "", "", fmt.Errorf("the harness takes no fault %s", fault.Kind)
		}
	}
	config, err := json.Marshal(map[string]any{
		"fleet":     map[string]any{"local_name": host},
		"instances": []map[string]any{{"id": instance, "kind": kind, "configuration": configuration}},
	})
	if err != nil {
		return "", "", err
	}
	// The evaluation's world has no work VPN, as the baselines were measured without one:
	// its tools would only add to every MCP agent's tools/list.
	harnessWorld := map[string]any{"kills": kills, "without_vpn": true, "fake_as": kind, "fixture_owner": true}
	if world.QA != nil || len(world.Pipelines) > 0 {
		harnessWorld["qa"] = qaReports(world)
	}
	text, err := json.Marshal(harnessWorld)
	if err != nil {
		return "", "", err
	}
	return string(config) + "\n", string(text), nil
}

// qaReports is the QA world as the harness's fake sources report it: the status service's
// environments and services, Jenkins' deployments, GitLab's publications and pipelines.
func qaReports(world eval.World) map[string]any {
	out := map[string]any{}
	if len(world.Pipelines) > 0 {
		out["pipelines"] = world.Pipelines
	}
	qa := world.QA
	if qa == nil {
		return out
	}
	environments := []map[string]any{}
	services := []map[string]any{}
	for _, env := range slices.Sorted(maps.Keys(qa.Services)) {
		namespaces := slices.Sorted(maps.Keys(qa.Services[env]))
		environments = append(environments, map[string]any{"environment": env, "namespaces": namespaces})
		for _, ns := range namespaces {
			for _, s := range qa.Services[env][ns] {
				row := map[string]any{"environment": env, "namespace": ns}
				maps.Copy(row, s)
				services = append(services, row)
			}
		}
	}
	out["status"] = map[string]any{"environments": environments, "services": services}
	out["deployments"] = qa.Deployments
	publications := []map[string]any{}
	for _, app := range slices.Sorted(maps.Keys(qa.Versions)) {
		for _, tag := range qa.Versions[app] {
			row := map[string]any{"application": app}
			for _, name := range []string{"branch", "version", "pipeline", "published_at", "url"} {
				if v, ok := tag[name]; ok {
					row[name] = v
				}
			}
			if v, ok := tag["revision"]; ok {
				row["commit"] = v
			}
			publications = append(publications, row)
		}
	}
	out["publications"] = publications
	return out
}

func queryEscape(text string) string { return url.QueryEscape(text) }
