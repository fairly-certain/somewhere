package cli

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type runtimeObservationDocument struct {
	Machines []runtimeObservedMachine `json:"machines"`
}

type runtimeObservedMachine struct {
	Machine struct {
		ID           string `json:"id"`
		Architecture string `json:"architecture"`
		GuestUser    string `json:"guest_user"`
		CreatedAt    string `json:"created_at"`
		Spec         struct {
			Purpose string `json:"purpose"`
			Name    string `json:"name"`
		} `json:"spec"`
	} `json:"machine"`
	State            string `json:"state"`
	Address          string `json:"address"`
	AttemptStartedAt string `json:"attempt_started_at"`
	JournalUpdatedAt string `json:"journal_updated_at"`
}

type runtimeMachineEntry struct {
	Record dashboard.MachineRecord
	Since  *time.Time
}

// observeRuntimeMachines reads local Firecracker runtime-internal machines
// (such as base builders, verification clones, bootstrap canaries, and
// in-progress clones) that swd's managed inventory intentionally excludes.
// Replaced in tests.
var observeRuntimeMachines = readLocalRuntimeMachines

func readLocalRuntimeMachines(ctx context.Context, options *globalOptions) []runtimeMachineEntry {
	if runtime.GOOS != "linux" {
		return nil
	}
	binary := findSwMachined(options)
	if binary == "" {
		return nil
	}
	obsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var args []string
	if options != nil && options.configPath != "" {
		args = append(args, "--config", options.configPath)
	}
	args = append(args, "host", "runtime", "observations", "-o", "json")
	res, err := (runner.ExecRunner{}).Run(obsCtx, runner.Command{
		Name: binary,
		Args: args,
	})
	if err != nil || res.ExitCode != 0 {
		return nil
	}
	return parseRuntimeObservations(string(res.Stdout), localHostName(options.config))
}

func findSwMachined(options *globalOptions) string {
	if options != nil && options.config.Firecracker.Base.Companion != "" && fileExists(options.config.Firecracker.Base.Companion) {
		return options.config.Firecracker.Base.Companion
	}
	if exe, err := os.Executable(); err == nil {
		if sibling := filepath.Join(filepath.Dir(exe), "sw-machined"); fileExists(sibling) {
			return sibling
		}
	}
	if found, err := exec.LookPath("sw-machined"); err == nil {
		return found
	}
	return ""
}

func parseRuntimeObservations(raw, host string) []runtimeMachineEntry {
	var doc runtimeObservationDocument
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil
	}
	entries := make([]runtimeMachineEntry, 0, len(doc.Machines))
	for _, obs := range doc.Machines {
		if obs.Machine.ID == "" || obs.Machine.Spec.Name == "" {
			continue
		}
		purpose := obs.Machine.Spec.Purpose
		if purpose == "" {
			purpose = "runtime"
		}
		state := obs.State
		if state == "" {
			state = "defined"
		}
		since := parseRuntimeTimestamp(obs.AttemptStartedAt, obs.JournalUpdatedAt, obs.Machine.CreatedAt)
		if state != "running" {
			since = parseRuntimeTimestamp(obs.JournalUpdatedAt, obs.Machine.CreatedAt)
		}
		entries = append(entries, runtimeMachineEntry{
			Record: dashboard.MachineRecord{
				ID:        obs.Machine.ID,
				Name:      obs.Machine.Spec.Name,
				Provider:  "firecracker",
				State:     state,
				Arch:      obs.Machine.Architecture,
				Username:  obs.Machine.GuestUser,
				Address:   obs.Address,
				Purpose:   purpose,
				Host:      host,
				Unmanaged: true,
			},
			Since: since,
		})
	}
	return entries
}

func parseRuntimeTimestamp(candidates ...string) *time.Time {
	for _, raw := range candidates {
		if raw == "" {
			continue
		}
		if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			return &parsed
		}
	}
	return nil
}
