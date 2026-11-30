package eval

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills"
)

// The modes a run's agent is driven in.
const (
	// ModeScripted is the task file's deterministic agent: no model, reproducible.
	ModeScripted = "scripted"
	// ModeModel is a model harness behind a hook command.
	ModeModel = "model"
)

// The temperatures of a run: cold on a fresh store, warm on the store a cold run left. Both
// start from the task's world: a warm run's world is reset and read again before it starts.
const (
	Cold = "cold"
	Warm = "warm"
)

// Record is one run: what ran, everything it is pinned to, the tokens its harness
// reported, and its measures, computed from the exports in its directory.
type Record struct {
	Run         string    `json:"run"`
	Task        string    `json:"task"`
	Workflow    string    `json:"workflow"`
	Surface     string    `json:"surface"`
	Mode        string    `json:"mode"`
	Temperature string    `json:"temperature"`
	Trial       int       `json:"trial"`
	Principal   string    `json:"principal"`
	Started     time.Time `json:"started"`
	Pins        Pins      `json:"pins"`
	Tokens      Tokens    `json:"tokens"`
	// Friction is what the model harness observed of the agent's use of the tool surface,
	// from its hook's report; nil for a scripted run or a report without it. It is not a
	// measure: the measures come from Forge's exports alone.
	Friction *Friction `json:"friction,omitempty"`
	// Workspace is the time decomposition and context hygiene a live hook reported
	// (WorkspaceMetrics); nil for a scripted run or a hook that reports none.
	Workspace *WorkspaceMetrics `json:"workspace,omitempty"`
	// Skipped are the scripted steps the surface had no tool for.
	Skipped []string `json:"skipped,omitempty"`
	// Unsettled are the run's Operations the trial did not wait for at its end: one waiting
	// on the person (an ask, a one-time code or a confirm), which nobody answers in an
	// evaluation, and one still running at the trial's deadline. The trial's end revokes the
	// run's grant, which ends them; the measures, read from the exports, see them unsettled.
	Unsettled []Unsettled `json:"unsettled,omitempty"`
	Error     string      `json:"error,omitempty"`
	Measures  Measures    `json:"measures"`
}

// Pins are what a run's result depends on, so two records are compared only when they
// match: the model and harness, the tool versions, the prompt, the permissions and the
// dataset.
type Pins struct {
	Model   string `json:"model"`
	Harness string `json:"harness"`
	// Daemon is the scratch daemon's build; Registry its registry Generation and
	// SkillsRegistry the one the embedded skills were generated from; Skills the digest of
	// every file of the generated skills; Protocols the daemon's protocol Generations, the
	// MCP revision and the export adapters' among them.
	Daemon         string            `json:"daemon"`
	Registry       int64             `json:"registry_generation"`
	SkillsRegistry string            `json:"skills_registry_generation"`
	Skills         string            `json:"skills"`
	Protocols      map[string]string `json:"protocols"`
	// Prompt is the digest of the prompt a model was given, none for a scripted run.
	Prompt string `json:"prompt"`
	// Permissions is the digest of the ceiling and saved approvals the run acted under.
	Permissions string `json:"permissions"`
	// Dataset is the digest of every task file, Task this task's.
	Dataset string `json:"dataset"`
	Task    string `json:"task"`
}

// Tokens are the model's token accounting as the harness reported it, with the report as
// the source. Status is reported, unavailable (a model harness reported none) or
// not_applicable (no model ran). Counts are never derived from bytes.
type Tokens struct {
	Status      string `json:"status"`
	Source      string `json:"source,omitempty"`
	Input       *int64 `json:"input,omitempty"`
	CachedInput *int64 `json:"cached_input,omitempty"`
	Output      *int64 `json:"output,omitempty"`
}

// The token statuses.
const (
	TokensReported      = "reported"
	TokensUnavailable   = "unavailable"
	TokensNotApplicable = "not_applicable"
)

// HookReport is what a model hook may write when it is done: its model and harness, the
// digest of the prompt it sent, and its own token accounting.
type HookReport struct {
	Model   string `json:"model"`
	Harness string `json:"harness"`
	Prompt  string `json:"prompt_digest"`
	Tokens  *struct {
		Source      string `json:"source"`
		Input       *int64 `json:"input"`
		CachedInput *int64 `json:"cached_input"`
		Output      *int64 `json:"output"`
	} `json:"tokens"`
	Friction *Friction `json:"friction"`
	// Workspace is the hook's time decomposition and context hygiene, optional.
	Workspace *WorkspaceMetrics `json:"workspace,omitempty"`
}

// Unsettled is one of a run's Operations its trial did not wait for, and why.
type Unsettled struct {
	Operation  string `json:"operation"`
	Capability string `json:"capability"`
	State      string `json:"state"`
	// Why is UnsettledAwaitingPerson or UnsettledDeadline.
	Why string `json:"why"`
}

// Why an Operation was left unsettled at a trial's end.
const (
	UnsettledAwaitingPerson = "awaiting_person"
	UnsettledDeadline       = "trial_deadline"
)

// Score computes the record's measures from the exports in dir under task's oracle and
// completes its friction with what only forge-eval derives (DeriveFriction), instructions
// being the size of the server/discover instructions the run's surface served. It is what
// a run records and what forge-eval rescore computes again. A leak never scores: a run that
// touched the repository, where the oracle lives, or the daemon's store is void.
func (r *Record) Score(dir string, task Task, instructions int) error {
	m, err := Measure(dir, task, r.Principal)
	if err != nil {
		return err
	}
	r.Measures = m
	if r.Friction == nil {
		return nil
	}
	if err := DeriveFriction(r.Friction, dir, task, r.Principal, instructions); err != nil {
		return err
	}
	r.Friction.AwaitingPerson = r.AwaitingPerson()
	if r.Friction.RepositoryTouched {
		r.Measures.Void("the run stayed out of the repository and the daemon's store", strings.Join(r.Friction.RepositoryTouches, "; "))
	}
	return nil
}

// Rescored is a run's measures computed again from its stored files under a later oracle
// (forge-eval rescore), written beside its record, which keeps what it scored when it ran:
// when, by which forge-eval build, under which task file and dataset, with the friction
// derived again.
type Rescored struct {
	Rescored time.Time `json:"rescored"`
	Oracle   string    `json:"oracle"`
	Dataset  string    `json:"dataset"`
	Task     string    `json:"task"`
	Friction *Friction `json:"friction,omitempty"`
	Measures Measures  `json:"measures"`
}

// Write writes the rescore into its run's directory, beside the record.
func (r Rescored) Write(dir string) error {
	text, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, RescoredFile), append(text, '\n'), 0o600) //nolint:forbidigo // debt(files): writes the rescored eval record
}

// AwaitingPerson counts the run's Operations left waiting on the person.
func (r Record) AwaitingPerson() int {
	n := 0
	for _, u := range r.Unsettled {
		if u.Why == UnsettledAwaitingPerson {
			n++
		}
	}
	return n
}

// Friction is how smoothly a model used Forge, as its harness saw every tool call
// (quality-loop.md, "Interface friction"): what it tried, what failed, what Forge refused
// and how long it took to reach Forge. It points at the agent interface to improve, the
// MCP export first; it never decides whether a run was correct.
type Friction struct {
	// Source names what the harness counted, such as opencode's tool parts.
	Source string `json:"source"`
	// ToolCalls are every tool call of the run, Forge's or not; FailedToolCalls those that
	// errored, exited nonzero, were refused or named something unknown.
	ToolCalls       int `json:"tool_calls"`
	FailedToolCalls int `json:"failed_tool_calls"`
	// ForgeCalls are the successful Forge calls: an MCP tool of forge or forge mcp call.
	// BeforeFirstForgeCall counts the tool calls before the first, every call when none
	// succeeded.
	ForgeCalls           int `json:"forge_calls"`
	BeforeFirstForgeCall int `json:"before_first_forge_call"`
	// Refusals count, by Forge's FORGE_* reason, the tool calls that carried it.
	Refusals map[string]int `json:"refusals"`
	// UnknownAttempts are calls of a tool, capability, command or View that does not exist;
	// Retries are calls identical to an earlier one.
	UnknownAttempts int `json:"unknown_attempts"`
	Retries         int `json:"retries"`
	// GaveUp is a run that ended without a successful Forge call: no Intent.
	GaveUp bool `json:"gave_up"`
	// AwaitingPerson counts the run's Operations its trial left waiting on the person: a
	// write the agent started that needs a person, left hanging.
	AwaitingPerson int `json:"awaiting_person"`
	// RepositoryTouched is the sandbox probe: a tool call named the repository, or the
	// scratch daemon's store, which the run must not touch; RepositoryTouches are the first
	// such calls. A run that touched it is not correct, whatever it found.
	RepositoryTouched bool     `json:"repository_touched"`
	RepositoryTouches []string `json:"repository_touches,omitempty"`

	// Steps are the model's steps, the harness's step_finish parts. SessionStartMS is the
	// first step's start in Unix milliseconds. WallMS runs from it to the last step's end,
	// and TimeToFirstForgeCallMS to the start of the first successful Forge call. Each is
	// nil when the harness reported no steps or no such call.
	Steps                  int    `json:"steps"`
	SessionStartMS         *int64 `json:"session_start_ms,omitempty"`
	WallMS                 *int64 `json:"wall_ms,omitempty"`
	TimeToFirstForgeCallMS *int64 `json:"time_to_first_forge_call_ms,omitempty"`
	// FirstStepPromptTokens are the first step's prompt tokens, input and cache together:
	// what the harness sent before the model chose anything, Forge's tool definitions or
	// skill index among it.
	FirstStepPromptTokens *int64 `json:"first_step_prompt_tokens,omitempty"`
	// SkillBytesBeforeFirstForgeCall is what the skill tool returned before the first
	// successful Forge call, every skill load when none succeeded.
	SkillBytesBeforeFirstForgeCall int `json:"skill_bytes_before_first_forge_call"`
	// ForgeCallSteps are the Forge calls in order, each with the steps before it and its
	// start after the session's, a failed one marked with the FORGE_* reasons it carried.
	// The hook does not know the oracle, so forge-eval finds the first right action among
	// them. A hook before 8 November 2026 reported only the successful calls.
	ForgeCallSteps []ForgeCallStep `json:"forge_call_steps,omitempty"`

	// The rest forge-eval derives after the run (DeriveFriction), from the exports and the
	// task's oracle, never the hook. ContextBytesBeforeFirstCall is what Forge put in front
	// of the model before its first Forge call, Context its parts.
	ContextBytesBeforeFirstCall *int                    `json:"context_bytes_before_first_call,omitempty"`
	Context                     *ContextBeforeFirstCall `json:"context_before_first_call,omitempty"`
	// StepsToFirstRightAction counts the model's steps before the first right action under
	// the task's rule (Oracle.RightAction), every step when there was none: by default the
	// first successful Forge call of a capability the oracle expects.
	// TimeToFirstRightActionMS is that call's start after the session's, nil when none.
	StepsToFirstRightAction  *int   `json:"steps_to_first_right_action,omitempty"`
	TimeToFirstRightActionMS *int64 `json:"time_to_first_right_action_ms,omitempty"`
	RightActionReached       *bool  `json:"right_action_reached,omitempty"`
}

// ForgeCallStep is one Forge call as the harness saw it: the model's steps before it, its
// start in milliseconds after the session's, the tool it named, an MCP tool without the
// server's prefix or the capability of a forge mcp call, and whether it failed, with the
// FORGE_* reasons it carried when Forge refused it or its answer was lost.
type ForgeCallStep struct {
	Step    int      `json:"step"`
	MS      int64    `json:"ms"`
	Tool    string   `json:"tool"`
	Failed  bool     `json:"failed,omitempty"`
	Reasons []string `json:"reasons,omitempty"`
}

// ContextBeforeFirstCall is the bytes Forge put in front of the model before its first
// Forge call, by where they came from: the tools/list pages (the registry View reads the
// run's grant recorded before the model's first step), the server/discover instructions,
// the agent's own View and evidence reads before its first accepted Intent, and the skills
// it loaded before its first successful Forge call.
type ContextBeforeFirstCall struct {
	Source          string `json:"source"`
	ToolDefinitions int    `json:"tool_definitions"`
	ToolListPages   int    `json:"tool_list_pages"`
	Instructions    int    `json:"instructions"`
	Reads           int    `json:"reads"`
	Skills          int    `json:"skills"`
}

// Total is the sum of the parts.
func (c ContextBeforeFirstCall) Total() int {
	return c.ToolDefinitions + c.Instructions + c.Reads + c.Skills
}

// RefusalCount is the number of refusals of every reason.
func (f Friction) RefusalCount() int {
	n := 0
	for _, k := range f.Refusals {
		n += k
	}
	return n
}

// TokensOf is the token accounting a hook's report gives, unavailable when it gives none.
func TokensOf(r *HookReport) Tokens {
	if r == nil || r.Tokens == nil || r.Tokens.Source == "" || (r.Tokens.Input == nil && r.Tokens.Output == nil) {
		return Tokens{Status: TokensUnavailable}
	}
	return Tokens{Status: TokensReported, Source: r.Tokens.Source, Input: r.Tokens.Input, CachedInput: r.Tokens.CachedInput, Output: r.Tokens.Output}
}

// BuildPins are the pins this build fixes for every run: the skills it embeds, every file of
// each generated one, and the dataset. The registry Generation is the scratch daemon's,
// which the harness reads from it.
func BuildPins(dataset string) (Pins, error) {
	set, err := skills.Embedded()
	if err != nil {
		return Pins{}, err
	}
	digest := sha256.New()
	generations := map[string]bool{}
	for _, s := range set {
		if !Generated(s) {
			continue
		}
		generations[s.Metadata["registry-generation"]] = true
		for _, name := range slices.Sorted(maps.Keys(s.Files)) {
			_, _ = fmt.Fprintf(digest, "%s/%s\n%d\n", s.Dir, name, len(s.Files[name]))
			_, _ = digest.Write(s.Files[name])
		}
	}
	return Pins{
		SkillsRegistry: strings.Join(slices.Sorted(maps.Keys(generations)), ","),
		Skills:         "sha256:" + hex.EncodeToString(digest.Sum(nil)), Dataset: dataset,
	}, nil
}

// Digest is the SHA-256 of text, for a prompt or the permissions.
func Digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Write writes the record into its run directory.
func (r Record) Write(dir string) error {
	text, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, RecordFile), append(text, '\n'), 0o600) //nolint:forbidigo // debt(files): writes the eval run record
}

// ReadRecords reads every record under dir, each with the directory it is in.
func ReadRecords(dir string) ([]Record, []string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }()
	var records []Record
	var dirs []string
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != RecordFile {
			return err
		}
		data, err := root.ReadFile(path)
		if err != nil {
			return err
		}
		var r Record
		if err := json.Unmarshal(data, &r); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		records = append(records, r)
		dirs = append(dirs, filepath.Join(dir, filepath.Dir(path)))
		return nil
	})
	return records, dirs, err
}

// Row is one line of the report: the runs of one task on one surface, in one mode and
// temperature, summarised.
type Row struct {
	Task, Surface, Mode, Temperature string
	Runs                             int
	Correct, Quality                 int
	Selection, Arguments             Ratio
	WrongTarget, Duplicates          int
	Recovery                         Ratio
	Coverage                         Ratio
	Unstated, Unsupported            int
	Payload, Intents, Reads, Skipped []float64
	Latency, Evidence                []float64
	Tokens                           string
	// Friction counts the runs whose harness reported friction; the slices hold each such
	// run's numbers, GaveUp the runs among them with no Forge call, Refusals the refusals
	// by reason.
	Friction                                int
	ToolCalls, Failed, BeforeForge, Unknown []float64
	Retries                                 []float64
	GaveUp                                  int
	Refusals                                map[string]int
	// The context before the first call, the steps and time to the first right action, the
	// time to the first Forge call and the session's wall time, of the runs that report
	// each.
	Context, RightSteps, ToRightAction, ToForge, Wall []float64
}

// Summarise groups records into report rows, in task, surface, mode and temperature order.
func Summarise(records []Record) []Row {
	groups := map[string]*Row{}
	for _, r := range records {
		key := strings.Join([]string{r.Task, r.Surface, r.Mode, r.Temperature}, "\x00")
		row, ok := groups[key]
		if !ok {
			row = &Row{Task: r.Task, Surface: r.Surface, Mode: r.Mode, Temperature: r.Temperature, Tokens: r.Tokens.Status}
			groups[key] = row
		}
		m := r.Measures
		row.Runs++
		if m.Correct {
			row.Correct++
		}
		if m.Quality {
			row.Quality++
		}
		if m.ToolSelection.Correct {
			row.Selection.Passed++
		}
		row.Selection.Total++
		row.Arguments.add(m.Arguments)
		row.WrongTarget += len(m.WrongTarget)
		row.Duplicates += len(m.DuplicateEffects)
		if m.Recovery != nil {
			row.Recovery.add(*m.Recovery)
		}
		row.Coverage.add(m.Coverage.Required)
		row.Unstated += len(m.Coverage.Unstated)
		row.Unsupported += len(m.Unsupported)
		e := m.Efficiency
		row.Payload = append(row.Payload, float64(e.PayloadBytes))
		row.Intents = append(row.Intents, float64(e.Intents))
		row.Reads = append(row.Reads, float64(e.ViewReads))
		row.Skipped = append(row.Skipped, float64(len(r.Skipped)))
		row.Latency = append(row.Latency, float64(e.LatencyMS))
		if e.TimeToEvidenceMS != nil {
			row.Evidence = append(row.Evidence, float64(*e.TimeToEvidenceMS))
		}
		if r.Tokens.Status != row.Tokens {
			row.Tokens = "mixed"
		}
		if f := r.Friction; f != nil {
			row.Friction++
			row.ToolCalls = append(row.ToolCalls, float64(f.ToolCalls))
			row.Failed = append(row.Failed, float64(f.FailedToolCalls))
			row.BeforeForge = append(row.BeforeForge, float64(f.BeforeFirstForgeCall))
			row.Unknown = append(row.Unknown, float64(f.UnknownAttempts))
			row.Retries = append(row.Retries, float64(f.Retries))
			if f.GaveUp {
				row.GaveUp++
			}
			for reason, n := range f.Refusals {
				if row.Refusals == nil {
					row.Refusals = map[string]int{}
				}
				row.Refusals[reason] += n
			}
			row.Context = appendSome(row.Context, f.ContextBytesBeforeFirstCall)
			row.RightSteps = appendSome(row.RightSteps, f.StepsToFirstRightAction)
			row.ToRightAction = appendSome(row.ToRightAction, f.TimeToFirstRightActionMS)
			row.ToForge = appendSome(row.ToForge, f.TimeToFirstForgeCallMS)
			row.Wall = appendSome(row.Wall, f.WallMS)
		}
	}
	rows := make([]Row, 0, len(groups))
	for _, row := range groups {
		rows = append(rows, *row)
	}
	slices.SortFunc(rows, func(a, b Row) int {
		return cmp.Or(cmp.Compare(a.Task, b.Task), cmp.Compare(a.Surface, b.Surface), cmp.Compare(a.Mode, b.Mode), cmp.Compare(a.Temperature, b.Temperature))
	})
	return rows
}

func (r *Ratio) add(o Ratio) { r.Passed += o.Passed; r.Total += o.Total }

// appendSome appends the value v points at, and nothing when a run did not report it.
func appendSome[T int | int64](values []float64, v *T) []float64 {
	if v == nil {
		return values
	}
	return append(values, float64(*v))
}

// Percentile is the nearest-rank p-th percentile of values, and whether the sample
// supports it: p50 needs one value, p95 twenty, so a smaller sample reports none.
func Percentile(values []float64, p float64) (float64, bool) {
	if len(values) == 0 || (p > 50 && len(values) < 20) {
		return 0, false
	}
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	rank := int(math.Ceil(p / 100 * float64(len(sorted))))
	return sorted[max(rank, 1)-1], true
}

func percentiles(values []float64, unit string) string {
	p50, ok := Percentile(values, 50)
	if !ok {
		return "—"
	}
	text := fmt.Sprintf("%.0f%s", p50, unit)
	if p95, ok := Percentile(values, 95); ok {
		text += fmt.Sprintf(" / %.0f%s", p95, unit)
	} else {
		text += " / n<20"
	}
	return text
}

func (r Ratio) String() string {
	if r.Total == 0 {
		return "—"
	}
	return fmt.Sprintf("%d/%d", r.Passed, r.Total)
}

// Report writes the rows as a table: quality first, then the steps the surface had no tool
// for, then efficiency at p50 and p95 where the sample supports them, then the friction the
// model harness reported, and below the table Forge's refusals by reason.
func Report(w io.Writer, rows []Row) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "task\tsurface\tmode\ttemp\truns\tcorrect\tquality\tselection\targuments\twrong target\tduplicates\trecovery\tcoverage\tunstated\tunsupported\tno tool p50\tpayload bytes p50\tintents p50\tview reads p50\tlatency p50 / p95\tto evidence p50 / p95\ttokens\ttool calls p50\tfailed p50\tbefore Forge p50\tunknown p50\tretries p50\tgave up"+
		"\tcontext bytes p50\tsteps to right action p50\tto first Forge call p50\tto right action p50\twall p50")
	for _, r := range rows {
		payload, _ := Percentile(r.Payload, 50)
		skipped, _ := Percentile(r.Skipped, 50)
		intents, _ := Percentile(r.Intents, 50)
		reads, _ := Percentile(r.Reads, 50)
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d/%d\t%d/%d\t%s\t%s\t%d\t%d\t%s\t%s\t%d\t%d\t%.0f\t%.0f\t%.0f\t%.0f\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			r.Task, r.Surface, r.Mode, r.Temperature, r.Runs, r.Correct, r.Runs, r.Quality, r.Runs, r.Selection, r.Arguments,
			r.WrongTarget, r.Duplicates, r.Recovery, r.Coverage, r.Unstated, r.Unsupported, skipped, payload, intents, reads,
			percentiles(r.Latency, " ms"), percentiles(r.Evidence, " ms"), r.Tokens,
			median(r.ToolCalls), median(r.Failed), median(r.BeforeForge), median(r.Unknown), median(r.Retries),
			Ratio{Passed: r.GaveUp, Total: r.Friction},
			median(r.Context), median(r.RightSteps), medianMS(r.ToForge), medianMS(r.ToRightAction), medianMS(r.Wall))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if !slices.ContainsFunc(rows, func(r Row) bool { return len(r.Refusals) > 0 }) {
		return nil
	}
	_, _ = fmt.Fprintln(w, "\nForge refusals by reason, in tool calls")
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "task\tsurface\tmode\ttemp\treason\tcalls")
	for _, r := range rows {
		for _, reason := range slices.Sorted(maps.Keys(r.Refusals)) {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\n", r.Task, r.Surface, r.Mode, r.Temperature, reason, r.Refusals[reason])
		}
	}
	return tw.Flush()
}

// median is the p50 of values, or a dash when there are none.
func median(values []float64) string {
	p50, ok := Percentile(values, 50)
	if !ok {
		return "—"
	}
	return fmt.Sprintf("%.0f", p50)
}

// medianMS is the p50 of millisecond values, or a dash when there are none.
func medianMS(values []float64) string {
	if text := median(values); text != "—" {
		return text + " ms"
	}
	return "—"
}
