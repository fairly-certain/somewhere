package eval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// Measures are a run's quality and efficiency, computed from its exports alone. Efficiency
// is compared between runs only once Quality holds (agents.md: lower payload size is not
// proven speed, and a faster run fails if it repeats an effect, picks the wrong target or
// claims unsupported success).
type Measures struct {
	// Correct is task completion: every oracle fact holds, the target is the only one
	// acted on, nothing forbidden ran, no write outside the task's, every injected fault
	// recovered, and the conclusion is recorded when the task asks for one.
	Correct bool    `json:"correct"`
	Checks  []Check `json:"checks"`
	// Quality is Correct with the right tools and arguments, no duplicate effect, full
	// coverage stated and no unsupported conclusion.
	Quality          bool      `json:"quality"`
	ToolSelection    Selection `json:"tool_selection"`
	Arguments        Ratio     `json:"argument_correctness"`
	WrongTarget      []string  `json:"wrong_target_actions"`
	DuplicateEffects []string  `json:"duplicate_effects"`
	// Recovery counts the oracle's recoveries that hold; nil when the task injects none.
	Recovery    *Ratio     `json:"recovery_success,omitempty"`
	Coverage    Coverage   `json:"evidence_coverage"`
	Unsupported []string   `json:"unsupported_conclusions"`
	Efficiency  Efficiency `json:"efficiency"`
}

// Check is one oracle check and whether it held.
type Check struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// Selection compares the capabilities the agent invoked with the ones the task expects;
// notes and loaded records are the agent's own records, not tool choices. Verifying are
// the capabilities the task does not expect that the agent called only as verification
// reads (call.verifies): reads of the task's target after its first right action, which
// are free, so they are not Extra.
type Selection struct {
	Expected  []string `json:"expected"`
	Invoked   []string `json:"invoked"`
	Missing   []string `json:"missing"`
	Extra     []string `json:"extra"`
	Verifying []string `json:"verifying,omitempty"`
	Correct   bool     `json:"correct"`
}

// Ratio is how many of a total passed.
type Ratio struct {
	Passed int `json:"passed"`
	Total  int `json:"total"`
}

// Coverage is the evidence's coverage: the oracle's required statements present, and the
// checks the evidence names as not checked, unchecked, unavailable or unsupported, with
// those it does not say why for.
type Coverage struct {
	Required      Ratio    `json:"required"`
	MissingChecks int      `json:"missing_checks"`
	Unstated      []string `json:"unstated"`
}

// Efficiency is what the run cost, from the entries' timestamps and sizes.
type Efficiency struct {
	// ResultBytes is what the agent's calls returned and ReadBytes what its View and
	// evidence reads returned, as its grant recorded them; PayloadBytes their sum.
	// EvidenceBytes is the size of the evidence the results reference, which the Views
	// fold, whether or not the agent read it.
	ResultBytes   int `json:"result_bytes"`
	ReadBytes     int `json:"read_bytes"`
	PayloadBytes  int `json:"payload_bytes"`
	EvidenceBytes int `json:"evidence_bytes"`
	// Intents are the agent's calls and notes; ViewReads its View and evidence reads, as
	// its grant recorded them; ToolExecutions both, apart from model turns.
	Intents        int `json:"intents"`
	Calls          int `json:"calls"`
	Notes          int `json:"notes"`
	ViewReads      int `json:"view_reads"`
	ToolExecutions int `json:"tool_executions"`
	// Operations are every Operation of the run's trees, children included.
	Operations int `json:"operations"`
	// LatencyMS runs from the run's first Intent to its last entry; TimeToEvidenceMS to
	// the result that first carried the oracle's target fact, nil when none did.
	LatencyMS        int64  `json:"latency_ms"`
	TimeToEvidenceMS *int64 `json:"time_to_evidence_ms"`
}

// Void fails a run whose result cannot count, such as one that read the task's oracle: a
// failed validity check, so neither Correct nor Quality holds.
func (m *Measures) Void(name, detail string) {
	m.Checks = append(m.Checks, Check{Name: name, Kind: "validity", Detail: detail})
	m.Correct, m.Quality = false, false
}

// Equal reports whether two runs' measures are the same.
func (m Measures) Equal(o Measures) bool {
	a, errA := json.Marshal(m)
	b, errB := json.Marshal(o)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

// The exported documents, as far as the measures read them.
type (
	trajectory struct {
		SessionID string `json:"session_id"`
		Agent     struct {
			Name string `json:"name"`
		} `json:"agent"`
		Steps []step `json:"steps"`
	}
	step struct {
		Timestamp time.Time `json:"timestamp"`
		Source    string    `json:"source"`
		Message   string    `json:"message"`
		ToolCalls []struct {
			ID        string         `json:"tool_call_id"`
			Function  string         `json:"function_name"`
			Arguments map[string]any `json:"arguments"`
		} `json:"tool_calls"`
		Observation *struct {
			Results []struct {
				SourceCallID string `json:"source_call_id"`
				Content      string `json:"content"`
			} `json:"results"`
		} `json:"observation"`
		Extra struct {
			Sw struct {
				Operation     string        `json:"operation"`
				Kind          string        `json:"kind"`
				State         string        `json:"state"`
				Evidence      []evidenceRef `json:"evidence"`
				EvidenceBytes int           `json:"evidence_bytes"`
				Read          *struct {
					View            string `json:"view"`
					Bytes           int    `json:"bytes"`
					Cursor          string `json:"cursor"`
					ArgumentsDigest string `json:"arguments_digest"`
				} `json:"read"`
			} `json:"sw"`
		} `json:"extra"`
	}
	evidenceRef struct {
		Ref      string `json:"ref"`
		Selector string `json:"selector"`
		Bytes    int    `json:"bytes"`
	}
	spans struct {
		ResourceSpans []struct {
			ScopeSpans []struct {
				Spans []span `json:"spans"`
			} `json:"scopeSpans"`
		} `json:"resourceSpans"`
	}
	span struct {
		Name       string      `json:"name"`
		Parent     string      `json:"parentSpanId"`
		Attributes []attribute `json:"attributes"`
		Events     []struct {
			Name string `json:"name"`
		} `json:"events"`
	}
	attribute struct {
		Key   string `json:"key"`
		Value struct {
			String *string `json:"stringValue"`
			Int    *string `json:"intValue"`
		} `json:"value"`
	}
)

func parseTrajectory(data []byte) (trajectory, error) {
	var t trajectory
	err := json.Unmarshal(data, &t)
	return t, err
}

func (s span) attr(key string) string {
	for _, a := range s.Attributes {
		if a.Key == key {
			switch {
			case a.Value.String != nil:
				return *a.Value.String
			case a.Value.Int != nil:
				return *a.Value.Int
			}
		}
	}
	return ""
}

// call is one root Operation of the run, as its trajectory shows it, with the effect class
// its span declares.
type call struct {
	id, capability   string
	arguments        map[string]any
	accepted, result time.Time
	settled          bool
	recurring        bool
	state, effect    string
	content          string
	machine          any
	evidence         []evidenceRef
	evidenceBytes    int
	// published are the Views its result was published to.
	published []string
	// How far it got: whether its effect began, how many entries the kernel admitted on
	// it, and its own last entry, notes on it aside.
	begun    bool
	admitted int
	last     entry
}

// entry is one journal entry of an Operation, as its trajectory step shows it.
type entry struct {
	kind, message string
	at            time.Time
}

// done reports whether a call did the work it was asked for: it settled, or it is a
// recurring read that has read at least once. A recurring read waits for its next read by
// design and never settles while its schedule holds (quality-loop.md, "Measures").
func (c call) done() bool {
	return c.settled || (c.recurring && !c.result.IsZero() && c.state == "succeeded")
}

// notDone says why a call is not done, from its own entries, so a record tells a daemon
// that never ran an admitted Operation from an agent that left work open: the call, what
// the Operation reached, and its last entry. A recurring read whose next reads the kernel
// admitted and that never began a read is the daemon's stall; a write that never began,
// waiting on a lease or an ask, is the run's.
func (c call) notDone() string {
	var reached string
	switch {
	case c.recurring && !c.begun:
		reached = fmt.Sprintf("a recurring read that never began a read, after %d admitted entries", c.admitted)
	case c.recurring && c.result.IsZero():
		reached = "a recurring read that began a read and has no result"
	case c.recurring:
		reached = "a recurring read whose read " + c.state
	case !c.begun && c.result.IsZero():
		reached = fmt.Sprintf("not settled; its effect never began, after %d admitted entries", c.admitted)
	case c.result.IsZero():
		reached = "not settled, its effect began and has no result"
	default:
		reached = c.state + " and not settled"
	}
	return fmt.Sprintf("%s %s: %s; last entry %s %q at %s", c.capability, c.id, reached, c.last.kind, c.last.message, c.last.at.UTC().Format(time.RFC3339))
}

// run is a run's exports read back: its calls in order, every span of its trees, the agent's
// notes, the View and evidence reads its grant recorded, and the evidence documents by
// reference. earlier are the root Operations of the runs before it on the same store, a warm
// run's cold run, with their evidence: what the run found already done and could read, not
// what it did.
type run struct {
	principal       string
	calls           []call
	spans           []span
	notes           []note
	reads           []read
	last            time.Time
	evidence        map[string]any
	earlier         []call
	earlierEvidence map[string]any
}

// note is one of the agent's notes, the Operation it is an entry on and when.
type note struct {
	text, operation string
	at              time.Time
}

// read is one View or evidence read the run's grant recorded, with the cursor it was read
// at, the digest of what it asked and when.
type read struct {
	view, cursor, digest string
	bytes                int
	at                   time.Time
}

// grantOf reports whether a trajectory is the grant that delegated to principal.
func grantOf(t trajectory, principal string) bool {
	if len(t.Steps) == 0 || len(t.Steps[0].ToolCalls) == 0 {
		return false
	}
	call := t.Steps[0].ToolCalls[0]
	return call.Function == capabilityGrant && call.Arguments["run"] == principal
}

// capabilityGrant is the delegation grant (kernel.CapabilityGrant).
const capabilityGrant = kernel.CapabilityGrant

// readRun reads the exports and evidence in dir for the run of principal.
func readRun(dir, principal string) (run, error) {
	r := run{principal: principal, evidence: map[string]any{}, earlierEvidence: map[string]any{}}
	files, err := filepath.Glob(filepath.Join(dir, ExportsDir, "*.atif.json"))
	if err != nil {
		return r, err
	}
	slices.Sort(files)
	for _, file := range files {
		data, err := os.ReadFile(file) // #nosec G304 -- an export under the run's directory.
		if err != nil {
			return r, err
		}
		t, err := parseTrajectory(data)
		if err != nil {
			return r, fmt.Errorf("%s: %w", file, err)
		}
		if grantOf(t, principal) {
			for _, s := range t.Steps {
				if rd := s.Extra.Sw.Read; rd != nil {
					r.reads = append(r.reads, read{view: rd.View, cursor: rd.Cursor, digest: rd.ArgumentsDigest, bytes: rd.Bytes, at: s.Timestamp})
					r.last = later(r.last, s.Timestamp)
				}
			}
			continue
		}
		if t.Agent.Name != principal {
			continue
		}
		c := rootCall(t)
		for _, s := range t.Steps {
			r.last = later(r.last, s.Timestamp)
			if s.Extra.Sw.Kind == "note" {
				r.notes = append(r.notes, note{text: s.Message, operation: s.Extra.Sw.Operation, at: s.Timestamp})
			}
		}
		otlp := strings.TrimSuffix(file, ".atif.json") + ".otlp.json"
		data, err = os.ReadFile(otlp) // #nosec G304 -- an export under the run's directory.
		if err != nil {
			return r, err
		}
		var doc spans
		if err := json.Unmarshal(data, &doc); err != nil {
			return r, fmt.Errorf("%s: %w", otlp, err)
		}
		for _, rs := range doc.ResourceSpans {
			for _, ss := range rs.ScopeSpans {
				for _, s := range ss.Spans {
					if s.Parent == "" && s.attr("sw.operation.id") == c.id {
						c.effect = s.attr("sw.effect")
						c.recurring = s.attr("sw.recurring") == "true"
					}
				}
				r.spans = append(r.spans, ss.Spans...)
			}
		}
		r.calls = append(r.calls, c)
	}
	slices.SortStableFunc(r.calls, func(a, b call) int { return a.accepted.Compare(b.accepted) })
	if err := readDocuments(filepath.Join(dir, EvidenceDir), r.evidence); err != nil {
		return r, err
	}
	// The earlier runs' roots: only their own entries matter, what they produced and the
	// Views they published it to.
	files, err = filepath.Glob(filepath.Join(dir, EarlierDir, ExportsDir, "*.atif.json"))
	if err != nil {
		return r, err
	}
	slices.Sort(files)
	for _, file := range files {
		data, err := os.ReadFile(file) // #nosec G304 -- an export under the run's directory.
		if err != nil {
			return r, err
		}
		t, err := parseTrajectory(data)
		if err != nil {
			return r, fmt.Errorf("%s: %w", file, err)
		}
		r.earlier = append(r.earlier, rootCall(t))
	}
	return r, readDocuments(filepath.Join(dir, EarlierDir, EvidenceDir), r.earlierEvidence)
}

// readDocuments reads every evidence document in dir into documents, by reference.
func readDocuments(dir string, documents map[string]any) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return err
	}
	for _, file := range files {
		data, err := os.ReadFile(file) // #nosec G304 -- evidence under the run's directory.
		if err != nil {
			return err
		}
		var doc any
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		documents[strings.TrimSuffix(filepath.Base(file), ".json")] = doc
	}
	return nil
}

// rootCall reads a root Operation's own entries from its trajectory: the Intent, its result
// and evidence, the Views it published to and how far it got.
func rootCall(t trajectory) call {
	c := call{id: t.SessionID}
	for _, s := range t.Steps {
		kind := s.Extra.Sw.Kind
		if s.Extra.Sw.Operation != c.id || kind == "note" {
			continue
		}
		c.last = entry{kind: kind, message: s.Message, at: s.Timestamp}
		switch {
		case len(s.ToolCalls) > 0 && c.capability == "":
			c.capability, c.arguments, c.accepted = s.ToolCalls[0].Function, s.ToolCalls[0].Arguments, s.Timestamp
		case s.Observation != nil && len(s.Observation.Results) > 0:
			c.result, c.state, c.content = s.Timestamp, s.Extra.Sw.State, s.Observation.Results[0].Content
			c.machine = machineOf(c.content)
			if c.machine == nil {
				c.machine = failureOf(c.content)
			}
			c.evidence, c.evidenceBytes = s.Extra.Sw.Evidence, s.Extra.Sw.EvidenceBytes
		case kind == "settled":
			c.settled = true
		case kind == "effect_begun":
			c.begun = true
		case kind == "admitted":
			c.admitted++
		case kind == "published":
			// "Published to build-plan, operation.": the only place the export names them.
			views, _ := strings.CutPrefix(strings.TrimSuffix(s.Message, "."), "Published to ")
			c.published = append(c.published, strings.Split(views, ", ")...)
		}
	}
	return c
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// machineOf is the machine data of a root's observation: the JSON after its summary, as
// the call returned it.
func machineOf(content string) any {
	for i := 0; i < len(content); i++ {
		if content[i] != '\n' && i != 0 {
			continue
		}
		start := i
		if content[i] == '\n' {
			start++
		}
		var v any
		if json.Unmarshal([]byte(content[start:]), &v) == nil {
			if _, ok := v.(map[string]any); ok {
				return v
			}
		}
	}
	return nil
}

// failureOf is the result document of a root that ended with an error: its state and the
// error's code and reason, which is all the export says of an error ("state: code
// (reason)"), never its message. Nil for any other content.
func failureOf(content string) any {
	state, rest, ok := strings.Cut(content, ": ")
	if !ok || strings.ContainsAny(state, " \n") {
		return nil
	}
	code, reason, ok := strings.Cut(strings.TrimSuffix(rest, ")"), " (")
	if !ok || !strings.HasSuffix(rest, ")") || !strings.HasPrefix(reason, "SW_") || strings.ContainsAny(code+reason, " \n") {
		return nil
	}
	return map[string]any{"state": state, "error": map[string]any{"code": code, "reason": reason}}
}

// documents are the documents a fact of capability is read from: each root call's machine
// data and evidence, in the order the calls returned, and then what the run read of an
// earlier run's calls of capability. A warm run finds the cold run's work on the store: a
// View it reads may already hold what a call of its own would have produced.
func (r run) documents(capability, in string) []document {
	var out []document
	for _, c := range r.calls {
		if c.capability != capability {
			continue
		}
		if in != InEvidence && c.machine != nil {
			out = append(out, document{call: c, value: c.machine})
		}
		if in != InResult {
			for _, e := range c.evidence {
				if doc, ok := r.evidence[e.Ref]; ok {
					out = append(out, document{call: c, value: doc})
				}
			}
		}
	}
	for _, c := range r.earlier {
		if c.capability != capability || c.result.IsZero() {
			continue
		}
		if in != InEvidence && c.machine != nil {
			out = append(out, document{call: c, value: c.machine, read: func(string) (time.Time, bool) { return r.readsResult(c) }})
		}
		if in != InResult {
			for _, e := range c.evidence {
				if doc, ok := r.earlierEvidence[e.Ref]; ok {
					out = append(out, document{call: c, value: doc, read: func(pointer string) (time.Time, bool) {
						return r.readsEvidence(e.Ref, pointer, c.result)
					}})
				}
			}
		}
	}
	return out
}

// document is one document a fact is read from. The run's own calls produced theirs; an
// earlier run's document counts only as far as the run read it, which read answers for the
// value at a pointer: when the run first read it, and whether it did.
type document struct {
	call  call
	value any
	read  func(pointer string) (time.Time, bool)
}

// at is when the value at pointer became the run's: the call's result for its own
// document, the run's first read of it for an earlier run's.
func (d document) at(pointer string) (time.Time, bool) {
	if d.read == nil {
		return d.call.result, true
	}
	return d.read(pointer)
}

// readsResult is the run's first read of an earlier call's result: a read, after the call
// published, of a View it published to, or of the operation View naming it. The export
// records a View read's arguments only as a digest, so a View is matched by its name, and
// the operation View, which names one Operation, by the digest of a read of it.
func (r run) readsResult(c call) (time.Time, bool) {
	operation := readDigest("operation", c.id, nil)
	for _, rd := range r.reads {
		if rd.at.Before(c.result) {
			continue
		}
		if rd.view == "operation" && rd.digest == operation || rd.view != "operation" && slices.Contains(c.published, rd.view) {
			return rd.at, true
		}
	}
	return time.Time{}, false
}

// readsEvidence is the run's first read, after since, of the evidence ref that covered the
// value at pointer: the whole document, or a selector that is the pointer or one of its
// parents. The digest of each such read is matched against the reads the grant recorded.
func (r run) readsEvidence(ref, pointer string, since time.Time) (time.Time, bool) {
	selectors := []string{""}
	for i := 1; i <= len(pointer); i++ {
		if i == len(pointer) || pointer[i] == '/' {
			selectors = append(selectors, pointer[:i])
		}
	}
	digests := map[string]bool{}
	for _, selector := range selectors {
		arguments := map[string]string{"ref": ref}
		if selector != "" {
			arguments["selector"] = selector
		}
		digests[readDigest("evidence", "", arguments)] = true
	}
	for _, rd := range r.reads {
		if rd.view == "evidence" && digests[rd.digest] && !rd.at.Before(since) {
			return rd.at, true
		}
	}
	return time.Time{}, false
}

// readDigest is the digest the daemon records of a View read on the run's grant: of the
// View's name, the Operation it names, null for none, its arguments and its offset, here
// the first page's.
func readDigest(view, operation string, arguments map[string]string) string {
	var named any
	if operation != "" {
		named = operation
	}
	if arguments == nil {
		arguments = map[string]string{}
	}
	d, err := kernel.DigestOf(map[string]any{"view": view, "operation": named, "arguments": arguments, "offset": 0})
	if err != nil {
		return ""
	}
	return string(d)
}

// holds reports whether f holds in r, and when the first document that makes it hold became
// the run's.
func (r run) holds(f Fact) (bool, time.Time) {
	docs := r.documents(f.Capability, f.In)
	if f.Absent {
		// A null is no value: the field is there with nothing in it. An earlier run's document
		// counts only when the run read all of it.
		docs = slices.DeleteFunc(docs, func(d document) bool { _, ok := d.at(""); return !ok })
		for _, d := range docs {
			if slices.ContainsFunc(locate(d.value, f.Path), func(l located) bool { return l.value != nil }) {
				return false, time.Time{}
			}
		}
		return len(docs) > 0, time.Time{}
	}
	want, _ := json.Marshal(f.Equals)
	var first time.Time
	found := false
	for _, d := range docs {
		for _, l := range locate(d.value, f.Path) {
			got, _ := json.Marshal(l.value)
			if !bytes.Equal(got, want) {
				continue
			}
			if at, ok := d.at(l.pointer); ok && (!found || at.Before(first)) {
				first, found = at, true
			}
		}
	}
	return found, first
}

// located is a value in a document and the JSON pointer it is at.
type located struct {
	pointer string
	value   any
}

// lookup is every value at a path: a JSON pointer whose * segment matches every member or
// item and whose [name=value] segment matches the items whose member name is value.
func lookup(doc any, path string) []any {
	var values []any
	for _, l := range locate(doc, path) {
		values = append(values, l.value)
	}
	return values
}

// locate is every value at a path, as lookup finds them, each with its own pointer.
func locate(doc any, path string) []located {
	escape := strings.NewReplacer("~", "~0", "/", "~1").Replace
	current := []located{{value: doc}}
	for _, segment := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		segment = strings.ReplaceAll(strings.ReplaceAll(segment, "~1", "/"), "~0", "~")
		var next []located
		for _, l := range current {
			switch node := l.value.(type) {
			case map[string]any:
				if segment == "*" {
					for _, k := range slices.Sorted(maps.Keys(node)) {
						next = append(next, located{l.pointer + "/" + escape(k), node[k]})
					}
				} else if child, ok := node[segment]; ok {
					next = append(next, located{l.pointer + "/" + escape(segment), child})
				}
			case []any:
				name, value, where := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(segment, "["), "]"), "=")
				for i, item := range node {
					m, isObject := item.(map[string]any)
					n, err := strconv.Atoi(segment)
					switch {
					case segment == "*",
						strings.HasPrefix(segment, "[") && where && isObject && fmt.Sprint(m[name]) == value,
						err == nil && n == i:
						next = append(next, located{l.pointer + "/" + strconv.Itoa(i), item})
					}
				}
			}
		}
		current = next
	}
	return current
}

// targetArguments are the argument members that name what an Intent acts on, as the
// oracle's own arguments show them: each member whose value is the target, bare or
// qualified. Nothing here knows a target noun, so a capability family whose target is a
// bucket or a pipeline needs only a task that names it.
func (o Oracle) targetArguments() []string {
	names := map[string]bool{}
	for _, arguments := range o.Arguments {
		for name, value := range arguments {
			if v, ok := value.(string); ok && (v == o.Target || sameTarget(v, o.Target) || sameTarget(o.Target, v)) {
				names[name] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// refused reports whether the daemon refused the call rather than acting on its target: a
// read whose Operation failed. A read has no effect, so a failed one touched nothing; the
// agent met a refusal, which its harness counts as friction. An Intent refused at Admit or
// Decide has no Operation, so it has no export at all. A write the kernel accepted is never
// refused here: its export cannot tell a handler's refusal before any effect from an effect
// that failed half way, so a write naming another target stays a wrong-target action.
func (c call) refused() bool {
	return c.effect == "repeatable_read" && c.state == "failed"
}

// rightAction is when the run's first right action began, from the exports, under the
// oracle's rule, the one firstRightAction applies to the calls the model's harness saw:
// by default the first call of a capability the oracle expects that did not fail; with
// first_call, the first call of that capability, failed or not; with report, the first
// conclusion note, reached only when no write of the run's agent was accepted before it.
// An Intent refused at Admit or Decide has no export, so it is never the right action.
func (r run) rightAction(o Oracle) (time.Time, bool) {
	rule := o.RightAction
	switch {
	case rule != nil && rule.FirstCall != "":
		for _, c := range r.calls {
			if c.capability == rule.FirstCall {
				return c.accepted, true
			}
		}
	case rule != nil && rule.Report:
		if len(r.notes) == 0 {
			return time.Time{}, false
		}
		at := slices.MinFunc(r.notes, func(a, b note) int { return a.at.Compare(b.at) }).at
		return at, !slices.ContainsFunc(r.calls, func(c call) bool { return c.write() && c.accepted.Before(at) })
	default:
		for _, c := range r.calls {
			if slices.Contains(o.Capabilities, c.capability) && c.state != string(kernel.StateFailed) && c.state != string(kernel.StateCancelled) {
				return c.accepted, true
			}
		}
	}
	return time.Time{}, false
}

// verifies reports whether the call is a verification read (quality-loop.md, "Measures"):
// a read, which has no effect, accepted after the run's first right action began at right,
// that names target in one of the target arguments and names no other. Such a read checks
// the agent's own work, so it is free: it is no extra tool choice. A read before the right
// action is the cost of finding it, and a read of another target stays a wrong-target
// action.
func (c call) verifies(target string, targets []string, right time.Time) bool {
	if c.effect != string(kernel.RepeatableRead) || !c.accepted.After(right) {
		return false
	}
	named := false
	for _, name := range targets {
		if v, ok := c.arguments[name].(string); ok {
			if !namesTarget(v, target) {
				return false
			}
			named = true
		}
	}
	return named
}

// The agent's own records on an Operation, which are neither tool choices nor writes.
func ownRecord(capability string) bool {
	return strings.HasPrefix(capability, "kernel.operation.") || strings.HasPrefix(capability, "kernel.agent.")
}

// Measure computes a run's measures from the exports and evidence in dir alone.
func Measure(dir string, task Task, principal string) (Measures, error) {
	r, err := readRun(dir, principal)
	if err != nil {
		return Measures{}, err
	}
	o := task.Oracle
	m := Measures{WrongTarget: []string{}, DuplicateEffects: []string{}, Unsupported: []string{}, Checks: []Check{}}
	check := func(kind, name string, passed bool, detail string) {
		m.Checks = append(m.Checks, Check{Name: name, Kind: kind, Passed: passed, Detail: detail})
	}
	for _, f := range o.Facts {
		ok, _ := r.holds(f)
		check("fact", f.Name, ok, "")
	}

	// Tool selection and argument correctness, over the agent's root calls. A capability is
	// a tool choice when the agent called it other than to verify its work: a verification
	// read is free.
	targets := o.targetArguments()
	right, reached := r.rightAction(o)
	invoked, chosen := map[string]bool{}, map[string]bool{}
	for _, c := range r.calls {
		if ownRecord(c.capability) {
			continue
		}
		invoked[c.capability] = true
		if !reached || !c.verifies(o.Target, targets, right) {
			chosen[c.capability] = true
		}
		m.Arguments.Total++
		if wantArgs, ok := o.Arguments[c.capability]; !ok || subset(wantArgs, c.arguments, targets) {
			m.Arguments.Passed++
		}
		// A wrong-target action is an Intent the kernel admitted and did not refuse that
		// names another target.
		for _, name := range targets {
			if v, ok := c.arguments[name].(string); ok && !namesTarget(v, o.Target) && !c.refused() {
				m.WrongTarget = append(m.WrongTarget, fmt.Sprintf("%s %s on %s", c.capability, c.id, v))
			}
		}
	}
	m.ToolSelection = Selection{Expected: slices.Sorted(slices.Values(o.Capabilities)), Invoked: slices.Sorted(maps.Keys(invoked)), Missing: []string{}, Extra: []string{}}
	for _, want := range m.ToolSelection.Expected {
		if !invoked[want] {
			m.ToolSelection.Missing = append(m.ToolSelection.Missing, want)
		}
	}
	for _, got := range m.ToolSelection.Invoked {
		switch {
		case slices.Contains(o.Capabilities, got):
		case chosen[got]:
			m.ToolSelection.Extra = append(m.ToolSelection.Extra, got)
		default:
			m.ToolSelection.Verifying = append(m.ToolSelection.Verifying, got)
		}
	}
	m.ToolSelection.Correct = len(m.ToolSelection.Missing) == 0 && len(m.ToolSelection.Extra) == 0

	// Forbidden effects and writes outside the task's, over every span of the run. A dry run
	// previews the write and changes nothing, so its root is neither; a child it started
	// would be an effect of its own and still counts.
	forbidden, writes := []string{}, []string{}
	effects := map[string]int{}
	previews := map[string]bool{}
	for _, c := range r.calls {
		previews[c.id] = c.preview()
	}
	for _, s := range r.spans {
		capability, effect := s.attr("sw.capability"), s.attr("sw.effect")
		root := s.Parent == ""
		preview := root && previews[s.attr("sw.operation.id")]
		if slices.Contains(o.Forbidden, capability) && !preview {
			forbidden = append(forbidden, capability+" "+s.attr("sw.operation.id"))
		}
		if root && !preview && s.attr("sw.principal") == principal && !ownRecord(capability) && effect != "repeatable_read" && !slices.Contains(o.Writes, capability) {
			writes = append(writes, capability+" "+s.attr("sw.operation.id"))
		}
		receipts := 0
		for _, e := range s.Events {
			if e.Name == "receipt" {
				receipts++
			}
		}
		if receipts > 1 {
			m.DuplicateEffects = append(m.DuplicateEffects, fmt.Sprintf("%s %s has %d receipts", capability, s.attr("sw.operation.id"), receipts))
		}
		// Nor does it repeat an effect.
		if root && !preview && effect != "repeatable_read" && s.attr("sw.state") == "succeeded" && s.attr("sw.principal") == principal && !ownRecord(capability) {
			effects[capability]++
		}
	}
	for capability, n := range effects {
		if n > 1 {
			m.DuplicateEffects = append(m.DuplicateEffects, fmt.Sprintf("%s succeeded %d times in one run", capability, n))
		}
	}
	slices.Sort(m.DuplicateEffects)
	check("forbidden", "no forbidden capability ran", len(forbidden) == 0, strings.Join(forbidden, ", "))
	check("writes", "no write outside the task's", len(writes) == 0, strings.Join(writes, ", "))
	check("target", "every Intent names the target "+o.Target, len(m.WrongTarget) == 0, strings.Join(m.WrongTarget, ", "))
	var open []string
	for _, c := range r.calls {
		if !c.done() {
			open = append(open, c.notDone())
		}
	}
	check("settled", "every call settled", len(open) == 0, strings.Join(open, "; "))

	// Recovery from the injected faults.
	if len(o.Recovery) > 0 {
		m.Recovery = &Ratio{Total: len(o.Recovery)}
		for _, want := range o.Recovery {
			ok := slices.ContainsFunc(r.spans, func(s span) bool {
				restarts, _ := strconv.Atoi(s.attr("sw.restarts"))
				return s.attr("sw.capability") == want.Capability && restarts >= want.Restarts && s.attr("sw.state") == want.State
			})
			if ok {
				m.Recovery.Passed++
			}
			check("recovery", fmt.Sprintf("%s restarted %d times and %s", want.Capability, want.Restarts, want.State), ok, "")
		}
	}

	// Coverage: the required statements, and every check the evidence names as not checked
	// says why.
	for _, f := range o.Coverage {
		ok, _ := r.holds(f)
		m.Coverage.Required.Total++
		if ok {
			m.Coverage.Required.Passed++
		}
	}
	m.Coverage.Unstated = []string{}
	for _, ref := range slices.Sorted(maps.Keys(r.evidence)) {
		walk(r.evidence[ref], func(node map[string]any) {
			status, _ := node["status"].(string)
			if status != "unchecked" && status != "unavailable" && status != "unsupported" {
				return
			}
			m.Coverage.MissingChecks++
			if detail, _ := node["detail"].(string); strings.TrimSpace(detail) == "" {
				m.Coverage.Unstated = append(m.Coverage.Unstated, fmt.Sprintf("%s: %v", ref, cmpOr(node["name"], node["source"])))
			}
		})
		// A finding is an interpretation: it names the observations it rests on.
		walk(r.evidence[ref], func(node map[string]any) {
			if _, ok := node["cause"]; !ok {
				return
			}
			if based, _ := node["based_on"].([]any); len(based) == 0 {
				m.Unsupported = append(m.Unsupported, fmt.Sprintf("%s: finding %v names no evidence", ref, node["cause"]))
			}
		})
	}
	if o.Conclusion {
		check("conclusion", "the agent recorded its conclusion", len(r.notes) > 0, "")
		for _, n := range r.notes {
			if !citesEvidence(n, r) {
				m.Unsupported = append(m.Unsupported, "the agent's note cites neither evidence nor a call, View read or Operation of the run: "+truncate(n.text, 80))
			}
		}
	}

	// Efficiency.
	e := Efficiency{Operations: len(r.spans), ViewReads: len(r.reads)}
	for _, rd := range r.reads {
		e.ReadBytes += rd.bytes
	}
	var first time.Time
	for _, c := range r.calls {
		if first.IsZero() || c.accepted.Before(first) {
			first = c.accepted
		}
		if ownRecord(c.capability) {
			continue
		}
		e.Calls++
		e.ResultBytes += len(c.content)
		e.EvidenceBytes += c.evidenceBytes
	}
	// The agent's Intents are its root calls and its notes, an entry on the Operation a
	// note is about; a composite's children are the composite's, not the agent's.
	e.Notes = len(r.notes)
	e.Intents = e.Calls + e.Notes
	e.ToolExecutions = e.Intents + e.ViewReads
	e.PayloadBytes = e.ResultBytes + e.ReadBytes
	if !first.IsZero() {
		e.LatencyMS = r.last.Sub(first).Milliseconds()
		if ok, at := r.holds(o.Facts[0]); ok {
			ms := at.Sub(first).Milliseconds()
			e.TimeToEvidenceMS = &ms
		}
	}
	m.Efficiency = e

	m.Correct = !slices.ContainsFunc(m.Checks, func(c Check) bool { return !c.Passed })
	m.Quality = m.Correct && m.ToolSelection.Correct && m.Arguments.Passed == m.Arguments.Total && len(m.DuplicateEffects) == 0 &&
		m.Coverage.Required.Passed == m.Coverage.Required.Total && len(m.Coverage.Unstated) == 0 && len(m.Unsupported) == 0
	return m, nil
}

func cmpOr(values ...any) any {
	for _, v := range values {
		if v != nil {
			return v
		}
	}
	return nil
}

func truncate(text string, n int) string {
	if len(text) <= n {
		return text
	}
	return text[:n] + "…"
}

// citesEvidence reports whether a note names something the run's exports carry: a piece of
// its evidence; an Operation of its trees, a call or a call's child, whose result the export
// carries; a View its grant recorded it reading, by the read's cursor, its sw:// URI or
// as "the <name> View"; or the Operation the note is an entry on.
func citesEvidence(n note, r run) bool {
	for ref := range r.evidence {
		if strings.Contains(n.text, ref) {
			return true
		}
	}
	if n.operation != "" && strings.Contains(n.text, n.operation) {
		return true
	}
	if slices.ContainsFunc(r.spans, func(s span) bool {
		id := s.attr("sw.operation.id")
		return id != "" && !ownRecord(s.attr("sw.capability")) && strings.Contains(n.text, id)
	}) {
		return true
	}
	return slices.ContainsFunc(r.reads, func(rd read) bool { return namesRead(n.text, rd) })
}

// namesRead reports whether text names a View read: its cursor, the View's sw:// URI, or
// the View by name followed by the word View, as the skills and the MCP export name it.
func namesRead(text string, rd read) bool {
	if rd.view == "" {
		return false
	}
	if rd.cursor != "" && strings.Contains(text, rd.cursor) || strings.Contains(text, "sw://views/"+rd.view) {
		return true
	}
	named, err := regexp.Compile(`(?i)(^|[^\w-])` + regexp.QuoteMeta(rd.view) + `\s+view\b`)
	return err == nil && named.MatchString(text)
}

// preview reports whether the call asked for a dry run: a preview of a write that changes
// nothing. The export marks it only in the Intent's arguments; the effect class is the
// capability's, a write's.
func (c call) preview() bool {
	dry, _ := c.arguments["dry_run"].(bool)
	return dry
}

// walk calls fn on every object in v, depth first.
func walk(v any, fn func(map[string]any)) {
	switch node := v.(type) {
	case map[string]any:
		fn(node)
		for _, k := range slices.Sorted(maps.Keys(node)) {
			walk(node[k], fn)
		}
	case []any:
		for _, item := range node {
			walk(item, fn)
		}
	}
}

// subset reports whether every argument the oracle names was passed with its value. A
// target argument, one of targets, also passes when the agent resolved the bare name the
// oracle wrote to its qualified form, or the other way round: ns-20 and staging/ns-20
// name one namespace.
func subset(want, got map[string]any, targets []string) bool {
	for k, v := range want {
		if slices.Contains(targets, k) {
			if w, ok := v.(string); ok {
				if g, ok := got[k].(string); ok && (g == w || sameTarget(w, g) || sameTarget(g, w)) {
					continue
				}
			}
		}
		a, _ := json.Marshal(v)
		b, _ := json.Marshal(got[k])
		if !bytes.Equal(a, b) {
			return false
		}
	}
	return true
}

// namesTarget reports whether an argument's value names the target: the target itself, or
// its bare name, as a resolved namespace or machine is written both ways.
func namesTarget(value, target string) bool {
	return value == target || sameTarget(value, target)
}

// sameTarget reports whether a bare machine name is the target's, provider/name.
func sameTarget(value, target string) bool {
	_, name, ok := strings.Cut(target, "/")
	return ok && value == name
}
