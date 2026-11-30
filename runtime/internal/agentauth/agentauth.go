// Package agentauth delivers static coding-agent credentials to guests over
// private process streams. Rotating OAuth logins are never copied: a refresh on
// one machine would invalidate every other copy, the host's included.
package agentauth

import (
	"context"
	_ "embed"
	"encoding/json"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

//go:embed stores.json
var storesJSON string

//go:embed credentials.py
var program string

// The seed guard travels inside the base-check request frame, so it stays a separate small program.
//
//go:embed seedcheck.py
var seedProgram string

type store struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Kind string `json:"kind"`
}

// TokenFile is the guest path, relative to its home, of the static agent token
// file Forge pushes. Guests load it from ~/.stackrc.
const TokenFile = ".config/somewhere/agent-tokens.env" // #nosec G101 -- A file path, not a credential.

func stores() []store {
	var entries []store
	// This is an embedded build artifact, not user configuration.
	if err := json.Unmarshal([]byte(storesJSON), &entries); err != nil {
		panic("invalid embedded agent credential catalog")
	}
	return entries
}

// Agents lists the supported login stores in display order.
func Agents() []string {
	var names []string
	for _, entry := range stores() {
		names = append(names, entry.Name)
	}
	return names
}

// Paths lists private guest stores and SQLite sidecars for seed and destruction checks.
func Paths(home string) []string {
	paths := []string{path.Join(home, TokenFile)}
	for _, entry := range stores() {
		file := path.Join(home, entry.Path)
		paths = append(paths, file)
		if entry.Kind == "sqlite" {
			for _, suffix := range []string{"-wal", "-shm", "-journal"} {
				paths = append(paths, file+suffix)
			}
		}
	}
	return paths
}

// Result contains public metadata only, never a login value or fingerprint.
type Result struct {
	Machine string `json:"machine,omitempty" yaml:"machine,omitempty"`
	Agent   string `json:"agent" yaml:"agent"`
	State   string `json:"state" yaml:"state"`
	Message string `json:"message" yaml:"message"`
}

// Transfer holds private login data. Its unexported fields cannot enter structured output.
type Transfer struct {
	data    []byte
	results []Result
}

// Read snapshots the selected host logins without changing their stores.
// An empty selection uses every supported agent and reports absent stores as skipped.
func Read(ctx context.Context, r runner.Runner, home string, agents []string) (Transfer, error) {
	for _, name := range agents {
		if !slices.Contains(Agents(), name) {
			return Transfer{}, clierror.New("SW_AUTH_AGENT_INVALID", "agent must be one of: "+strings.Join(Agents(), ", "))
		}
	}
	selection, _ := json.Marshal(agents)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	result, err := r.Run(ctx, command("export", home, string(selection)))
	if err != nil {
		return Transfer{}, clierror.New("SW_AUTH_SOURCE_FAILED", "cannot read host agent logins; check Python 3 and the selected credential stores")
	}
	var snapshot struct {
		Credentials json.RawMessage `json:"credentials"`
		Results     []Result        `json:"results"`
	}
	if err := json.Unmarshal(result.Stdout, &snapshot); err != nil || len(snapshot.Results) == 0 {
		return Transfer{}, clierror.New("SW_AUTH_SOURCE_FAILED", "host credential reader returned an invalid result")
	}
	for _, item := range snapshot.Results {
		if item.State == "failed" {
			return Transfer{}, clierror.New("SW_AUTH_SOURCE_FAILED", item.Agent+": "+item.Message)
		}
		if len(agents) > 0 && item.State != "ready" {
			return Transfer{}, clierror.New("SW_AUTH_SOURCE_MISSING", item.Agent+": "+item.Message)
		}
	}
	if string(snapshot.Credentials) == "{}" {
		return Transfer{}, clierror.New("SW_AUTH_SOURCE_MISSING", "no static agent credentials on the host").
			WithHint("Run forge auth setup claude, or log in inside a machine with forge auth login <machine> <agent>")
	}
	return Transfer{data: snapshot.Credentials, results: snapshot.Results}, nil
}

// Has reports whether the host supplied a static credential for agent.
func (t Transfer) Has(agent string) bool {
	return slices.ContainsFunc(t.results, func(item Result) bool { return item.Agent == agent && item.State == "ready" })
}

// Plan reports source availability for a target without touching the guest.
func (t Transfer) Plan(machine string, skipped string) []Result {
	results := slices.Clone(t.results)
	for i := range results {
		results[i].Machine = machine
		name := machine[strings.LastIndex(machine, "/")+1:]
		results[i].Message = strings.ReplaceAll(results[i].Message, "<machine>", name)
		if skipped != "" {
			results[i].State, results[i].Message = "skipped", skipped
		} else if results[i].State == "ready" {
			results[i].State, results[i].Message = "would-sync", "static host credential available; guest unchanged"
		}
	}
	return results
}

// InstallCommand sends credential values only on stdin to the guest importer.
func (t Transfer) InstallCommand() runner.Command {
	c := command("import", "", "")
	c.Stdin = strings.NewReader(string(t.data))
	return c
}

// Results validates the guest's public acknowledgement and retains skipped host stores.
func (t Transfer) Results(machine string, data []byte) ([]Result, error) {
	var installed []Result
	if err := json.Unmarshal(data, &installed); err != nil {
		return nil, clierror.New("SW_AUTH_SYNC_FAILED", "guest did not acknowledge credential synchronization")
	}
	results := t.Plan(machine, "")
	failed := false
	for i := range results {
		if results[i].State != "would-sync" {
			continue
		}
		index := slices.IndexFunc(installed, func(item Result) bool { return item.Agent == results[i].Agent })
		if index < 0 {
			results[i].State, results[i].Message = "failed", "guest acknowledgement missing"
		} else {
			results[i] = installed[index]
			results[i].Machine = machine
		}
		if !slices.Contains([]string{"synced", "unchanged", "shared", "kept"}, results[i].State) {
			failed = true
		}
	}
	if failed {
		return results, clierror.New("SW_AUTH_SYNC_FAILED", "some agent logins could not be synchronized; see per-agent results")
	}
	return results, nil
}

// StatusCommand reports each guest login by kind (token, api-key, login, missing), never by value.
func StatusCommand() runner.Command { return command("status", "", "") }

// ParseStatus validates a guest's status report.
func ParseStatus(machine string, data []byte) ([]Result, error) {
	var results []Result
	if err := json.Unmarshal(data, &results); err != nil || len(results) == 0 {
		return nil, clierror.New("SW_AUTH_STATUS_FAILED", "guest returned an invalid login status")
	}
	for i := range results {
		results[i].Machine = machine
	}
	return results, nil
}

// SeedCheckCommand checks file stores and credential rows, allowing a non-secret OMP database.
func SeedCheckCommand(home string, files []string) runner.Command {
	encoded, _ := json.Marshal(files)
	return runner.Command{Name: "python3", Args: []string{"-c", seedProgram, "forge-seed-clean", storesJSON, home, string(encoded)}}
}

func command(action, home, selection string) runner.Command {
	return runner.Command{Name: "python3", Args: []string{"-c", program, action, storesJSON, home, selection}}
}
