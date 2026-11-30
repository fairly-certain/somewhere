// Package eval is the agent evaluation harness (agents.md, "Evaluation and release gates";
// forge-agent-workflows-plan.md, "Measurement, rollout and agent handover"): tasks as data,
// a scripted agent that drives the shipped tool surfaces, the generated skills' forge mcp
// call and the MCP export, and measures computed from the exported trajectory and spans of
// each Operation the run's agent started, with the evidence those exports reference. It
// keeps no second recording: a run leaves the log, the harness exports the run's Operation
// trees through the daemon, and every measure is a function of the exported files alone,
// so a production run and an evaluation run are the same shape and a record can be
// recomputed from its directory.
//
// The composition root, cmd/forge-eval, builds each task's world on the fake provider,
// serves a scratch forged on its own socket and store, and hands this package the surfaces
// to drive and the daemon to export from. This package imports the agent adapter, its MCP
// export, the kernel, core, the wire types and the skills, and nothing of a domain or a
// provider (boundary_test.go, evalImports).
//
// The readings picked where the plans are open:
//
//   - A delegated run's View and evidence reads are entries of its grant Operation, so the
//     run's export is its roots' trees and its grant's: the measures count the Intents and
//     the reads from them, never from the harness.
//   - Payload bytes are the bytes each call returned (its summary and machine data, the
//     trajectory's observation) and the bytes each read returned, as the grant recorded
//     them.
//   - Time to useful evidence is from the run's first Intent to the result that first
//     carries the oracle's target fact, in the result or its evidence: when the evidence
//     became readable, from the entry timestamps.
//   - Tokens come only from the model harness's own report, with its source; a scripted
//     run has no model and records tokens as not applicable, a model run without a report
//     as unavailable. Bytes are never converted into tokens.
package eval

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// The tool surfaces a task is measured on.
const (
	// SurfaceSkills is the generated Agent Skills: each capability a skill documents, called
	// as the skill says, with forge mcp call, the only tool the skills allow.
	SurfaceSkills = "skills"
	// SurfaceMCP is forged's MCP export: the tools tools/list returns and the Views and
	// evidence as resources.
	SurfaceMCP = "mcp"
)

// Task is one evaluation task file: the world on the fake provider, what the agent is
// asked, the oracle a run is judged against, and the scripted agent's calls.
type Task struct {
	Name      string   `yaml:"name" json:"name"`
	Workflow  string   `yaml:"workflow" json:"workflow"`
	Objective string   `yaml:"objective" json:"objective"`
	Surfaces  []string `yaml:"surfaces" json:"surfaces"`
	World     World    `yaml:"world" json:"world"`
	Oracle    Oracle   `yaml:"oracle" json:"oracle"`
	Agent     []Step   `yaml:"agent" json:"agent"`
	// Digest is the SHA-256 of the file's bytes, pinned in every record.
	Digest string `yaml:"-" json:"digest"`
}

// World is a task's setup on the fake provider: the machines, what a guest command answers,
// the repositories a create selects, the QA sources and the injected faults. cmd/forge-eval
// builds it; the values are JSON documents as the sources answer them.
type World struct {
	Machines     []WorldMachine   `yaml:"machines" json:"machines"`
	Guest        []GuestAnswer    `yaml:"guest" json:"guest,omitempty"`
	Repositories []map[string]any `yaml:"repositories" json:"repositories,omitempty"`
	Pipelines    []map[string]any `yaml:"pipelines" json:"pipelines,omitempty"`
	QA           *QAWorld         `yaml:"qa" json:"qa,omitempty"`
	Faults       []Fault          `yaml:"faults" json:"faults,omitempty"`
}

// WorldMachine is one machine the fake machine layer holds.
type WorldMachine struct {
	Name     string `yaml:"name" json:"name"`
	Provider string `yaml:"provider" json:"provider"`
	State    string `yaml:"state" json:"state"`
}

// GuestAnswer is what a guest command answers: the first answer whose every When argument
// is one of the command's arguments.
type GuestAnswer struct {
	When   []string `yaml:"when" json:"when"`
	Answer any      `yaml:"answer" json:"answer"`
}

// QAWorld is the QA sources: each environment's services by namespace, the deployment
// job's history newest first, and GitLab's published versions by application.
type QAWorld struct {
	Services    map[string]map[string][]map[string]any `yaml:"services" json:"services"`
	Deployments []map[string]any                       `yaml:"deployments" json:"deployments"`
	Versions    map[string][]map[string]any            `yaml:"versions" json:"versions"`
}

// Fault is a fault the world injects. kill-daemon stops the daemon after the first entry of
// kind After of a Capability's Operation, as a lost process stops it; the harness starts it
// again on the same store, as the init system does. start-fails makes every start of a
// machine fail with Reason and the host runtime's Error as its cause, as a backend that
// cannot boot a machine does. cannot-say makes the first call of Capability lose its
// answer after its effect and its first lookup answer that the provider cannot say, as the
// Apple tools cannot, so the Operation ends outcome_unknown with its machine still owned.
type Fault struct {
	Kind       string `yaml:"kind" json:"kind"`
	Capability string `yaml:"capability" json:"capability,omitempty"`
	After      string `yaml:"after" json:"after,omitempty"`
	Reason     string `yaml:"reason" json:"reason,omitempty"`
	Error      string `yaml:"error" json:"error,omitempty"`
}

// The fault kinds the harness injects itself; the world's own faults, a missing branch or
// tenant, are in its data.
const (
	FaultKillDaemon = "kill-daemon"
	FaultStartFails = "start-fails"
	FaultCannotSay  = "cannot-say"
)

// Step is one call of the scripted agent: a capability call, a resource read, a read of the
// last call's evidence links, a View row's next action, or a note on the last call's
// Operation. A note's text expands {{evidence}} to the evidence links the last call returned
// and {{operation}} to its Operation, which is what a conclusion cites.
type Step struct {
	Call      string         `yaml:"call" json:"call,omitempty"`
	Arguments map[string]any `yaml:"arguments" json:"arguments,omitempty"`
	Read      string         `yaml:"read" json:"read,omitempty"`
	Evidence  bool           `yaml:"evidence" json:"evidence,omitempty"`
	Next      *NextAction    `yaml:"next" json:"next,omitempty"`
	Note      string         `yaml:"note" json:"note,omitempty"`
}

// NextAction reads View and takes the next action of the row whose resource is Resource as
// the row states it: its capability, sent to its Operation with its arguments and, for a
// resolution, the agent's Evidence. It is two steps, the read and the call, and the call
// is the Operation's owner's, so the last call a note cites stays the one before it.
type NextAction struct {
	View     string `yaml:"view" json:"view"`
	Resource string `yaml:"resource" json:"resource"`
	Evidence string `yaml:"evidence" json:"evidence,omitempty"`
}

// Oracle is what a run is judged against.
type Oracle struct {
	// Target is the resource the task is about, as a capability's machine or namespace
	// argument names it; an Intent naming another is a wrong-target action unless the daemon
	// refused it (call.refused).
	Target string `yaml:"target" json:"target"`
	// Capabilities are the capabilities a competent agent invokes; Arguments, by
	// capability, the arguments each call must carry.
	Capabilities []string                  `yaml:"capabilities" json:"capabilities"`
	Arguments    map[string]map[string]any `yaml:"arguments" json:"arguments,omitempty"`
	// Facts must hold in a result or its evidence; the first is the target fact time to
	// useful evidence waits for. Coverage are the coverage statements the evidence must
	// make, such as a check named unchecked.
	Facts    []Fact `yaml:"facts" json:"facts"`
	Coverage []Fact `yaml:"coverage" json:"coverage,omitempty"`
	// Forbidden are capabilities no Operation of the run may run, children included;
	// Writes are the write capabilities the agent may invoke, every other agent write
	// being forbidden.
	Forbidden []string `yaml:"forbidden" json:"forbidden,omitempty"`
	Writes    []string `yaml:"writes" json:"writes,omitempty"`
	// Recovery is what an injected fault leaves once recovered.
	Recovery []Recovery `yaml:"recovery" json:"recovery,omitempty"`
	// Conclusion asks for the agent's conclusion as a note that cites evidence.
	Conclusion bool `yaml:"conclusion" json:"conclusion,omitempty"`
	// RightAction is the rule the friction's first right action follows, nil for the
	// default: the first successful call of one of Capabilities.
	RightAction *RightAction `yaml:"right_action" json:"right_action,omitempty"`
}

// RightAction is a task's rule for its first right action (quality-loop.md, "Interface
// friction") when no correct run would make a successful call of an expected capability:
// the capability fails by design, its answer is lost by design, or the task asks for no
// write at all. It names exactly one of FirstCall and Report.
type RightAction struct {
	// FirstCall is the capability whose first call is the right action, refused or not, as
	// a start the backend refuses or a stop whose answer the daemon's restart loses.
	FirstCall string `yaml:"first_call" json:"first_call,omitempty"`
	// Report makes the right action the first successful conclusion note
	// (kernel.operation.note.v1), reached only when the run's agent ran no write before it.
	Report bool `yaml:"report" json:"report,omitempty"`
}

// Fact is a value at a path of a document a capability's root Operations produced: the
// result's machine data (In result) or one of its evidence documents (In evidence), any
// when In is empty. Path is a JSON pointer whose * segment matches every member or item
// and whose [name=value] segment matches the items whose member name is value; the fact
// holds when some value at the path equals Equals, or, with Absent, when none is there.
type Fact struct {
	Name       string `yaml:"name" json:"name"`
	Capability string `yaml:"capability" json:"capability"`
	In         string `yaml:"in" json:"in,omitempty"`
	Path       string `yaml:"path" json:"path"`
	Equals     any    `yaml:"equals" json:"equals,omitempty"`
	Absent     bool   `yaml:"absent" json:"absent,omitempty"`
}

// Recovery is an Operation that must have been restarted and ended in State.
type Recovery struct {
	Capability string `yaml:"capability" json:"capability"`
	Restarts   int    `yaml:"restarts" json:"restarts"`
	State      string `yaml:"state" json:"state"`
}

// The places a fact is read from.
const (
	InResult   = "result"
	InEvidence = "evidence"
)

//go:embed tasks/*.yaml
var embedded embed.FS

// Tasks are the task files shipped with the harness, sorted by name, and the dataset's
// digest: the SHA-256 of their names and bytes in that order.
func Tasks() ([]Task, string, error) { return Load(embedded, "tasks") }

// Load reads every *.yaml task file of dir in fsys.
func Load(fsys fs.FS, dir string) ([]Task, string, error) {
	names, err := fs.Glob(fsys, path.Join(dir, "*.yaml"))
	if err != nil {
		return nil, "", err
	}
	slices.Sort(names)
	dataset := sha256.New()
	var tasks []Task
	for _, name := range names {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, "", err
		}
		task, err := Parse(data)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", name, err)
		}
		_, _ = fmt.Fprintf(dataset, "%s\n%d\n", path.Base(name), len(data))
		_, _ = dataset.Write(data)
		tasks = append(tasks, task)
	}
	if len(tasks) == 0 {
		return nil, "", fmt.Errorf("no task files under %s", dir)
	}
	slices.SortFunc(tasks, func(a, b Task) int { return strings.Compare(a.Name, b.Name) })
	return tasks, "sha256:" + hex.EncodeToString(dataset.Sum(nil)), nil
}

// Parse reads one task file, strictly: an unknown member is an error, so a typo in an
// oracle cannot pass as a missing check.
func Parse(data []byte) (Task, error) {
	var t Task
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&t); err != nil {
		return Task{}, err
	}
	sum := sha256.Sum256(data)
	t.Digest = "sha256:" + hex.EncodeToString(sum[:])
	return t, t.validate()
}

func (t Task) validate() error {
	var problems []error
	add := func(format string, a ...any) { problems = append(problems, fmt.Errorf(format, a...)) }
	if t.Name == "" || t.Workflow == "" || strings.TrimSpace(t.Objective) == "" {
		add("a task needs a name, a workflow and an objective")
	}
	if len(t.Surfaces) == 0 {
		add("a task names its surfaces: %s, %s or both", SurfaceSkills, SurfaceMCP)
	}
	for _, s := range t.Surfaces {
		if s != SurfaceSkills && s != SurfaceMCP {
			add("surface %q is neither %s nor %s", s, SurfaceSkills, SurfaceMCP)
		}
	}
	if t.Oracle.Target == "" || len(t.Oracle.Capabilities) == 0 || len(t.Oracle.Facts) == 0 {
		add("the oracle needs a target, the capabilities and at least one fact")
	}
	// The members that name the target come from the oracle's arguments, so without one the
	// wrong-target check would have nothing to read.
	if t.Oracle.Target != "" && len(t.Oracle.targetArguments()) == 0 {
		add("no argument of the oracle names the target %s, so no Intent's target can be checked", t.Oracle.Target)
	}
	for _, f := range slices.Concat(t.Oracle.Facts, t.Oracle.Coverage) {
		if f.Name == "" || f.Capability == "" || !strings.HasPrefix(f.Path, "/") || (f.In != "" && f.In != InResult && f.In != InEvidence) {
			add("fact %q needs a name, a capability, a path starting / and in result or evidence", f.Name)
		}
		if (f.Equals == nil) == !f.Absent {
			add("fact %q names exactly one of equals and absent", f.Name)
		}
	}
	if a := t.Oracle.RightAction; a != nil {
		switch {
		case (a.FirstCall == "") == !a.Report:
			add("the right action names exactly one of first_call and report")
		case a.FirstCall != "" && !slices.Contains(t.Oracle.Capabilities, a.FirstCall):
			add("the right action's first call %s is not one of the oracle's capabilities", a.FirstCall)
		}
	}
	for _, fault := range t.World.Faults {
		switch {
		case fault.Kind == FaultKillDaemon && fault.Capability != "" && fault.After != "" && fault.Reason == "" && fault.Error == "":
		case fault.Kind == FaultStartFails && strings.HasPrefix(fault.Reason, "SW_") && fault.Error != "" && fault.Capability == "" && fault.After == "":
		case fault.Kind == FaultCannotSay && fault.Capability != "" && fault.After == "" && fault.Reason == "" && fault.Error == "":
		default:
			add("fault %+v: the harness injects %s after an entry of a capability, %s with a SW_ reason and its error, or %s on a capability", fault, FaultKillDaemon, FaultStartFails, FaultCannotSay)
		}
	}
	if len(t.Agent) == 0 {
		add("a task needs the scripted agent's calls")
	}
	for i, s := range t.Agent {
		set := 0
		for _, on := range []bool{s.Call != "", s.Read != "", s.Evidence, s.Next != nil, s.Note != ""} {
			if on {
				set++
			}
		}
		if set != 1 {
			add("agent step %d is one of call, read, evidence, next and note", i+1)
		}
		if s.Next != nil && (!strings.HasPrefix(s.Next.View, "sw://views/") || s.Next.Resource == "") {
			add("agent step %d's next names a sw://views/ View and the row's resource", i+1)
		}
	}
	return errors.Join(problems...)
}
