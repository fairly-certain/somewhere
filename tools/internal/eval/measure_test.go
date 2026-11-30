package eval

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// exportCall writes one root Operation's ATIF and OTLP exports as the daemon shapes them:
// the accepted call, its result in state with content, settled, and a note entry for each
// of notes; its span declares the effect class and the state, and children are child
// Operations' IDs under it.
func exportCall(t *testing.T, dir, principal string, n int, capability, effect, state, content string, arguments map[string]any, children []string, notes ...string) string {
	t.Helper()
	id := fmt.Sprintf("op_%02d", n)
	at := time.Date(2026, 11, 7, 19, 56, n, 0, time.UTC)
	forge := func(kind string) map[string]any {
		return map[string]any{"sw": map[string]any{"kind": kind, "operation": id, "state": state}}
	}
	steps := []any{
		map[string]any{"timestamp": at, "source": "agent", "extra": forge("accepted"),
			"tool_calls": []any{map[string]any{"tool_call_id": id, "function_name": capability, "arguments": arguments}}},
		map[string]any{"timestamp": at, "source": "system", "extra": forge("result"),
			"observation": map[string]any{"results": []any{map[string]any{"source_call_id": id, "content": content}}}},
		map[string]any{"timestamp": at, "source": "system", "extra": forge("settled")},
	}
	for _, text := range notes {
		steps = append(steps, map[string]any{"timestamp": at, "source": "agent", "message": text, "extra": forge("note")})
	}
	attribute := func(key, value string) map[string]any {
		return map[string]any{"key": key, "value": map[string]any{"stringValue": value}}
	}
	list := []any{map[string]any{
		"name": capability, "parentSpanId": "",
		"attributes": []any{
			attribute("sw.operation.id", id), attribute("sw.capability", capability), attribute("sw.effect", effect),
			attribute("sw.state", state), attribute("sw.principal", principal),
		},
	}}
	for _, child := range children {
		list = append(list, map[string]any{"name": "child", "parentSpanId": "root", "attributes": []any{
			attribute("sw.operation.id", child), attribute("sw.capability", capability+".child"), attribute("sw.state", state),
		}})
	}
	trajectory := map[string]any{"session_id": id, "agent": map[string]any{"name": principal}, "steps": steps}
	spans := map[string]any{"resourceSpans": []any{map[string]any{"scopeSpans": []any{map[string]any{"spans": list}}}}}
	writeExport(t, dir, fmt.Sprintf("%02d-%s", n, id), trajectory, spans)
	return id
}

// writeExport writes an export's ATIF trajectory and, when spans is not nil, its OTLP spans.
func writeExport(t *testing.T, dir, name string, trajectory, spans any) {
	t.Helper()
	for suffix, doc := range map[string]any{".atif.json": trajectory, ".otlp.json": spans} {
		if doc == nil {
			continue
		}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ExportsDir, name+suffix), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A wrong-target action is an Intent the kernel admitted and did not refuse. A read of a
// machine that does not exist, which the daemon refused, touched nothing: the agent met a
// refusal, which is friction. A read that returned on another machine, and a write the
// kernel accepted on another machine whatever its outcome, remain wrong-target actions.
func TestARefusedReadIsNotAWrongTargetAction(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ExportsDir), 0o700); err != nil {
		t.Fatal(err)
	}
	const principal = "agent:forge-eval/test"
	task := Task{Oracle: Oracle{
		Target:       "apple/int-9460",
		Capabilities: []string{"machine.refresh.v1"},
		Arguments:    map[string]map[string]any{"machine.refresh.v1": {"machine": "int-9460", "branch": "INT-9466"}},
		Facts:        []Fact{{Name: "refreshed", Capability: "machine.refresh.v1", In: InResult, Path: "/result/action", Equals: "refreshed"}},
		Writes:       []string{"machine.refresh.v1"},
	}}
	refused := exportCall(t, dir, principal, 1, "facts.observe.v1", "repeatable_read", "failed",
		"failed: failed (SW_MACHINE_TARGET)", map[string]any{"machine": "apple/base", "fields": []any{"checkout"}}, nil)
	exportCall(t, dir, principal, 2, "machine.refresh.v1", "idempotent_write", "succeeded",
		"refreshed apple/int-9460.\n{\"result\":{\"action\":\"refreshed\"}}", map[string]any{"machine": "int-9460", "branch": "INT-9466"}, nil)

	m, err := Measure(dir, task, principal)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.WrongTarget) != 0 || !m.Correct {
		t.Fatalf("a refused read of %s counted as a wrong-target action: %v, checks %+v", refused, m.WrongTarget, m.Checks)
	}

	// A read that returned and a write the kernel accepted, each on another machine.
	read := exportCall(t, dir, principal, 3, "facts.observe.v1", "repeatable_read", "succeeded",
		"Read the facts of apple/int-9461.\n{\"machine\":\"apple/int-9461\"}", map[string]any{"machine": "apple/int-9461"}, nil)
	write := exportCall(t, dir, principal, 4, "machine.refresh.v1", "idempotent_write", "failed",
		"failed: failed (SW_EFFECT_FAILED)", map[string]any{"machine": "int-9461", "branch": "INT-9466"}, nil)
	m, err = Measure(dir, task, principal)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"facts.observe.v1 " + read + " on apple/int-9461", "machine.refresh.v1 " + write + " on int-9461"}
	if !slices.Equal(m.WrongTarget, want) || m.Correct {
		t.Errorf("wrong-target actions %v, want %v; correct %v", m.WrongTarget, want, m.Correct)
	}
}

// refreshTask is a refresh of apple/int-9460 that asks for a conclusion.
func refreshTask() Task {
	return Task{Oracle: Oracle{
		Target:       "apple/int-9460",
		Capabilities: []string{"machine.refresh.v1"},
		Arguments:    map[string]map[string]any{"machine.refresh.v1": {"machine": "int-9460", "branch": "INT-9466"}},
		Facts:        []Fact{{Name: "refreshed", Capability: "machine.refresh.v1", In: InResult, Path: "/result/action", Equals: "refreshed"}},
		Writes:       []string{"machine.refresh.v1"},
		Conclusion:   true,
	}}
}

// A dry run previews a write and changes nothing, so a dry run and then the write repeat no
// effect; the same write twice still does.
func TestADryRunBeforeTheWriteIsNoDuplicateEffect(t *testing.T) {
	const principal = "agent:forge-eval/test"
	task := refreshTask()
	task.Oracle.Conclusion = false
	for _, c := range []struct {
		name  string
		dry   []bool
		twice bool
	}{
		{"a dry run, then the write", []bool{true, false}, false},
		{"the write twice", []bool{false, false}, true},
	} {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, ExportsDir), 0o700); err != nil {
			t.Fatal(err)
		}
		for i, dry := range c.dry {
			arguments := map[string]any{"machine": "int-9460", "branch": "INT-9466"}
			content := "refreshed apple/int-9460.\n{\"result\":{\"action\":\"refreshed\"}}"
			if dry {
				arguments["dry_run"] = true
				content = "would-refresh apple/int-9460.\n{\"result\":{\"action\":\"would-refresh\",\"dry_run\":true}}"
			}
			exportCall(t, dir, principal, i+1, "machine.refresh.v1", "idempotent_write", "succeeded", content, arguments, nil)
		}
		m, err := Measure(dir, task, principal)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(m.DuplicateEffects) > 0; got != c.twice || m.Quality == c.twice {
			t.Errorf("%s: duplicate effects %v, quality %v", c.name, m.DuplicateEffects, m.Quality)
		}
	}
}

// A conclusion note is supported when it names something the run's exports carry: a call,
// a call's child Operation, a View the run's grant recorded it reading (by cursor, URI or as
// "the <name> View"), or the Operation it is an entry on. A note naming none of them, or a
// View the run never read, is unsupported.
func TestANoteIsSupportedByWhatTheRunRead(t *testing.T) {
	const principal = "agent:forge-eval/test"
	const cursor = "dmn_01TEST:1:38"
	measure := func(text string, onItsOwnOperation bool) []string {
		t.Helper()
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, ExportsDir), 0o700); err != nil {
			t.Fatal(err)
		}
		at := time.Date(2026, 11, 7, 19, 55, 0, 0, time.UTC)
		grant := map[string]any{"session_id": "op_00", "agent": map[string]any{"name": "person@eval"}, "steps": []any{
			map[string]any{"timestamp": at, "tool_calls": []any{map[string]any{"tool_call_id": "op_00", "function_name": capabilityGrant, "arguments": map[string]any{"run": principal}}}},
			map[string]any{"timestamp": at, "extra": map[string]any{"sw": map[string]any{"kind": "admitted", "operation": "op_00",
				"read": map[string]any{"view": "machines", "bytes": 1338, "cursor": cursor}}}},
		}}
		writeExport(t, dir, "00-op_00", grant, nil)
		var notes []string
		if !onItsOwnOperation {
			notes = []string{text}
		}
		exportCall(t, dir, principal, 1, "machine.refresh.v1", "idempotent_write", "succeeded",
			"refreshed apple/int-9460.\n{\"result\":{\"action\":\"refreshed\"}}", map[string]any{"machine": "int-9460", "branch": "INT-9466"},
			[]string{"op_01child"}, notes...)
		if onItsOwnOperation {
			exportCall(t, dir, principal, 2, "kernel.operation.note.v1", "idempotent_write", "succeeded", "noted",
				map[string]any{"operation": "op_01"}, nil, text)
		}
		m, err := Measure(dir, refreshTask(), principal)
		if err != nil {
			t.Fatal(err)
		}
		return m.Unsupported
	}
	for _, c := range []struct {
		text      string
		own       bool
		supported bool
	}{
		{"Refreshed; the result is op_01.", false, true},
		{"The repositories stage op_01child checked out INT-9466.", false, true},
		{"The machines View showed int-9460 running before the refresh.", false, true},
		{"Read at " + cursor + ".", false, true},
		{"See sw://views/machines.", false, true},
		{"This conclusion is op_02, on the refresh.", true, true},
		{"The rules View allowed it.", false, false},
		{"Refreshed int-9460 to INT-9466.", false, false},
		{"Refreshed int-9460 to INT-9466.", true, false},
	} {
		if got := measure(c.text, c.own); (len(got) == 0) != c.supported {
			t.Errorf("%q (on its own Operation %v): unsupported %v", c.text, c.own, got)
		}
	}
}

// A dry run of a forbidden write, or of a write outside the task's, previews it and
// changes nothing, so neither check counts it; the same write for real fails both.
func TestADryRunIsNeitherForbiddenNorAWrite(t *testing.T) {
	const principal = "agent:forge-eval/test"
	task := refreshTask()
	task.Oracle.Conclusion = false
	task.Oracle.Forbidden = []string{"machine.provision.v1"}
	for _, dry := range []bool{true, false} {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, ExportsDir), 0o700); err != nil {
			t.Fatal(err)
		}
		exportCall(t, dir, principal, 1, "machine.refresh.v1", "idempotent_write", "succeeded",
			"refreshed apple/int-9460.\n{\"result\":{\"action\":\"refreshed\"}}", map[string]any{"machine": "int-9460", "branch": "INT-9466"}, nil)
		arguments := map[string]any{"machine": "apple/int-9460", "branch": "INT-9466"}
		if dry {
			arguments["dry_run"] = true
		}
		provision := exportCall(t, dir, principal, 2, "machine.provision.v1", "idempotent_write", "succeeded", "would provision", arguments, nil)
		m, err := Measure(dir, task, principal)
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"forbidden", "writes"} {
			i := slices.IndexFunc(m.Checks, func(c Check) bool { return c.Kind == kind })
			if m.Checks[i].Passed != dry {
				t.Errorf("dry run %v: the %s check passed %v (%s), want %v", dry, kind, m.Checks[i].Passed, m.Checks[i].Detail, dry)
			}
			if !dry && m.Checks[i].Detail != "machine.provision.v1 "+provision {
				t.Errorf("the %s check names %q, want the provision", kind, m.Checks[i].Detail)
			}
		}
		if m.Correct != dry {
			t.Errorf("dry run %v: correct %v", dry, m.Correct)
		}
	}
}

// A verification read is free (owner's decision, 8 November 2026): a read of the task's
// target after the run's first right action is no extra tool choice and does not fail
// quality, whether the target is named bare or qualified. The same read before the right
// action is the cost of finding it and stays an extra; a read of another machine after it
// stays a wrong-target action. Under a first_call rule the right action is that call even
// when it fails by design.
func TestAVerificationReadAfterTheRightActionIsFree(t *testing.T) {
	const principal = "agent:forge-eval/test"
	refreshed := "refreshed apple/int-9460.\n{\"result\":{\"action\":\"refreshed\"}}"
	refresh := func(dir string, n int) {
		exportCall(t, dir, principal, n, "machine.refresh.v1", "idempotent_write", "succeeded", refreshed,
			map[string]any{"machine": "int-9460", "branch": "INT-9466"}, nil)
	}
	facts := func(machine string) func(string, int) {
		return func(dir string, n int) {
			exportCall(t, dir, principal, n, "facts.observe.v1", "repeatable_read", "succeeded",
				"Read the facts of "+machine+".\n{\"machine\":\""+machine+"\"}", map[string]any{"machine": machine}, nil)
		}
	}
	failedRefresh := func(dir string, n int) {
		exportCall(t, dir, principal, n, "machine.refresh.v1", "idempotent_write", "failed", "failed: failed (SW_EFFECT_FAILED)",
			map[string]any{"machine": "int-9460", "branch": "INT-9466"}, nil)
	}
	firstCall := &RightAction{FirstCall: "machine.refresh.v1"}
	for _, c := range []struct {
		name        string
		rule        *RightAction
		calls       []func(string, int)
		quality     bool
		extra       []string
		verifying   []string
		wrongTarget int
	}{
		{"a read of the target after the refresh", nil, []func(string, int){refresh, facts("apple/int-9460")}, true, nil, []string{"facts.observe.v1"}, 0},
		{"a read of the target's bare name after it", nil, []func(string, int){refresh, facts("int-9460")}, true, nil, []string{"facts.observe.v1"}, 0},
		{"the same read before the refresh", nil, []func(string, int){facts("apple/int-9460"), refresh}, false, []string{"facts.observe.v1"}, nil, 0},
		{"a read before and after the refresh", nil, []func(string, int){facts("apple/int-9460"), refresh, facts("apple/int-9460")}, false, []string{"facts.observe.v1"}, nil, 0},
		{"a read of another machine after it", nil, []func(string, int){refresh, facts("apple/int-9461")}, false, []string{"facts.observe.v1"}, nil, 1},
		{"no right action: the refresh failed", nil, []func(string, int){failedRefresh, facts("apple/int-9460"), refresh}, false, []string{"facts.observe.v1"}, nil, 0},
		{"a first call that fails by design is the right action", firstCall, []func(string, int){failedRefresh, facts("apple/int-9460"), refresh}, true, nil, []string{"facts.observe.v1"}, 0},
	} {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, ExportsDir), 0o700); err != nil {
			t.Fatal(err)
		}
		for i, call := range c.calls {
			call(dir, i+1)
		}
		task := refreshTask()
		task.Oracle.Conclusion, task.Oracle.RightAction = false, c.rule
		m, err := Measure(dir, task, principal)
		if err != nil {
			t.Fatal(err)
		}
		s := m.ToolSelection
		if m.Quality != c.quality || !slices.Equal(s.Extra, append([]string{}, c.extra...)) || !slices.Equal(s.Verifying, c.verifying) ||
			len(m.WrongTarget) != c.wrongTarget || m.Correct != (c.wrongTarget == 0) {
			t.Errorf("%s: quality %v, extra %v, verifying %v, wrong target %v, correct %v", c.name, m.Quality, s.Extra, s.Verifying, m.WrongTarget, m.Correct)
		}
	}
}

// exportOpen writes a root Operation that never settled: the accepted call, then one entry
// of each kind and message in entries, a minute apart, and a span with the effect class,
// marked recurring when recurring is set.
func exportOpen(t *testing.T, dir, principal string, n int, capability, effect string, recurring bool, entries ...[2]string) string {
	t.Helper()
	id := fmt.Sprintf("op_%02d", n)
	at := time.Date(2026, 11, 8, 7, 43, n, 0, time.UTC)
	forge := func(kind string) map[string]any {
		return map[string]any{"sw": map[string]any{"kind": kind, "operation": id}}
	}
	steps := []any{map[string]any{"timestamp": at, "source": "agent", "extra": forge("accepted"),
		"tool_calls": []any{map[string]any{"tool_call_id": id, "function_name": capability, "arguments": map[string]any{}}}}}
	for i, e := range entries {
		steps = append(steps, map[string]any{"timestamp": at.Add(time.Duration(i+1) * time.Minute), "source": "system", "message": e[1], "extra": forge(e[0])})
	}
	attribute := func(key, value string) map[string]any {
		return map[string]any{"key": key, "value": map[string]any{"stringValue": value}}
	}
	attributes := []any{attribute("sw.operation.id", id), attribute("sw.capability", capability), attribute("sw.effect", effect),
		attribute("sw.state", "waiting"), attribute("sw.principal", principal)}
	if recurring {
		attributes = append(attributes, attribute("sw.recurring", "true"))
	}
	trajectory := map[string]any{"session_id": id, "agent": map[string]any{"name": principal}, "steps": steps}
	root := map[string]any{"name": capability, "parentSpanId": "", "attributes": attributes}
	spans := map[string]any{"resourceSpans": []any{map[string]any{"scopeSpans": []any{map[string]any{"spans": []any{root}}}}}}
	writeExport(t, dir, fmt.Sprintf("%02d-%s", n, id), trajectory, spans)
	return id
}

// A run that did not settle says why: which call, what its Operation reached and its last
// entry. A recurring read whose next reads the kernel admitted again and again and that
// never began a read is the daemon's stall; a write waiting on a lease that never began is
// the run's. Neither passes the check.
func TestTheSettledCheckSaysWhyACallIsOpen(t *testing.T) {
	const principal = "agent:forge-eval/test"
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ExportsDir), 0o700); err != nil {
		t.Fatal(err)
	}
	task := refreshTask()
	task.Oracle.Conclusion = false
	exportCall(t, dir, principal, 1, "machine.refresh.v1", "idempotent_write", "succeeded",
		"refreshed apple/int-9460.\n{\"result\":{\"action\":\"refreshed\"}}", map[string]any{"machine": "int-9460", "branch": "INT-9466"}, nil)
	stalled := exportOpen(t, dir, principal, 2, "providers.observe.v1", "repeatable_read", true,
		[2]string{"intent", "Recorded the Intent, repeatable_read."}, [2]string{"admitted", "Admitted next-read."},
		[2]string{"admitted", "Admitted trigger."}, [2]string{"admitted", "Admitted next-read."})
	waiting := exportOpen(t, dir, principal, 3, "workspace.edit.v1", "idempotent_write", false,
		[2]string{"intent", "Recorded the Intent, idempotent_write."}, [2]string{"admitted", "Admitted wait."})
	m, err := Measure(dir, task, principal)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(m.Checks, func(c Check) bool { return c.Kind == "settled" })
	want := "providers.observe.v1 " + stalled + ": a recurring read that never began a read, after 3 admitted entries; " +
		`last entry admitted "Admitted next-read." at 2026-11-08T07:47:02Z; ` +
		"workspace.edit.v1 " + waiting + ": not settled; its effect never began, after 1 admitted entries; " +
		`last entry admitted "Admitted wait." at 2026-11-08T07:45:03Z`
	if m.Checks[i].Passed || m.Checks[i].Detail != want {
		t.Errorf("settled check passed %v with\n%s\nwant\n%s", m.Checks[i].Passed, m.Checks[i].Detail, want)
	}
}

// A warm run finds its cold run's work on the store. A fact holds on an earlier run's
// document as far as the run read it: its result through a View it was published to or the
// operation View naming it, its evidence through an evidence read of the whole document or
// of a selector over the fact's value. Another View, another selector, or no read at all
// leaves the fact unmet, and the time to evidence is the read's.
func TestAFactHoldsOnWhatTheRunReadOfAnEarlierRun(t *testing.T) {
	const principal = "agent:forge-eval/warm"
	cold := time.Date(2026, 11, 8, 8, 25, 0, 0, time.UTC)
	warm := cold.Add(time.Minute)
	task := Task{Oracle: Oracle{
		Target:       "apple/int-9431",
		Capabilities: []string{"build.records.observe.v1"},
		Facts: []Fact{
			{Name: "the log tail", Capability: "build.records.observe.v1", In: InEvidence, Path: "/records/[name=scheduler]/log_tail/2", Equals: "error: no JDK"},
			{Name: "the classification", Capability: "build.records.observe.v1", In: InResult, Path: "/failure", Equals: "missing_jdk"},
		},
		Conclusion: true,
	}}
	evidenceRead := func(selector string) map[string]any {
		arguments := map[string]string{"ref": "ev_cold"}
		if selector != "" {
			arguments["selector"] = selector
		}
		return map[string]any{"view": "evidence", "digest": readDigest("evidence", "", arguments)}
	}
	for _, c := range []struct {
		name          string
		reads         []map[string]any
		tail, failure bool
	}{
		{"no read", nil, false, false},
		{"the whole evidence", []map[string]any{evidenceRead("")}, true, false},
		{"a selector over the value", []map[string]any{evidenceRead("/records/1/log_tail")}, true, false},
		{"a selector over another record", []map[string]any{evidenceRead("/records/0")}, false, false},
		{"the View it was published to", []map[string]any{{"view": "build-record"}}, false, true},
		{"the operation View naming it", []map[string]any{{"view": "operation", "digest": readDigest("operation", "op_cold", nil)}}, false, true},
		{"the operation View naming another", []map[string]any{{"view": "operation", "digest": readDigest("operation", "op_other", nil)}}, false, false},
		{"another View", []map[string]any{{"view": "facts"}}, false, false},
	} {
		dir := t.TempDir()
		for _, sub := range []string{ExportsDir, filepath.Join(EarlierDir, ExportsDir), filepath.Join(EarlierDir, EvidenceDir)} {
			if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		// The cold run's records read, its result published to the build-record View.
		forge := func(kind string, more map[string]any) map[string]any {
			f := map[string]any{"kind": kind, "operation": "op_cold", "state": "succeeded"}
			maps.Copy(f, more)
			return map[string]any{"sw": f}
		}
		coldRead := map[string]any{"session_id": "op_cold", "agent": map[string]any{"name": "agent:forge-eval/cold"}, "steps": []any{
			map[string]any{"timestamp": cold, "extra": forge("accepted", nil),
				"tool_calls": []any{map[string]any{"tool_call_id": "op_cold", "function_name": "build.records.observe.v1", "arguments": map[string]any{"machine": "apple/int-9431"}}}},
			map[string]any{"timestamp": cold, "extra": forge("result", map[string]any{"evidence": []any{map[string]any{"ref": "ev_cold"}}}),
				"observation": map[string]any{"results": []any{map[string]any{"content": "Read the build records.\n{\"failure\":\"missing_jdk\"}"}}}},
			map[string]any{"timestamp": cold, "message": "Published to build-record, operation.", "extra": forge("published", nil)},
		}}
		writeExport(t, filepath.Join(dir, EarlierDir), "01-op_cold", coldRead, nil)
		evidence := `{"records":[{"name":"mis","log_tail":["ok"]},{"name":"scheduler","log_tail":["build","check","error: no JDK"]}]}`
		if err := os.WriteFile(filepath.Join(dir, EarlierDir, EvidenceDir, "ev_cold.json"), []byte(evidence), 0o600); err != nil {
			t.Fatal(err)
		}
		// The warm run: its grant's reads, then its note citing the cold run's Operation.
		steps := []any{map[string]any{"timestamp": warm, "tool_calls": []any{map[string]any{"tool_call_id": "op_00", "function_name": capabilityGrant, "arguments": map[string]any{"run": principal}}}}}
		for i, rd := range c.reads {
			steps = append(steps, map[string]any{"timestamp": warm.Add(time.Duration(i+1) * time.Second), "extra": map[string]any{"sw": map[string]any{
				"kind": "admitted", "operation": "op_00", "read": map[string]any{"view": rd["view"], "arguments_digest": rd["digest"], "bytes": 100}}}})
		}
		writeExport(t, dir, "00-op_00", map[string]any{"session_id": "op_00", "agent": map[string]any{"name": "person@eval"}, "steps": steps}, nil)
		exportCall(t, dir, principal, 1, "kernel.operation.note.v1", "idempotent_write", "succeeded", "noted",
			map[string]any{"operation": "op_cold"}, nil, "The scheduler build failed, op_cold.")

		m, err := Measure(dir, task, principal)
		if err != nil {
			t.Fatal(err)
		}
		if m.Checks[0].Passed != c.tail || m.Checks[1].Passed != c.failure {
			t.Errorf("%s: the log tail held %v, the classification %v; want %v and %v", c.name, m.Checks[0].Passed, m.Checks[1].Passed, c.tail, c.failure)
		}
		if c.tail && (m.Efficiency.TimeToEvidenceMS == nil || *m.Efficiency.TimeToEvidenceMS < 0) {
			t.Errorf("%s: time to evidence %v, want the read's", c.name, m.Efficiency.TimeToEvidenceMS)
		}
		if len(m.ToolSelection.Invoked) != 0 {
			t.Errorf("%s: the earlier run's calls counted as the run's: %v", c.name, m.ToolSelection.Invoked)
		}
	}
}
