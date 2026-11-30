package eval

import (
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// contextSource names where the context before the first call is counted from.
const contextSource = "grant registry reads before the first model step (tools/list), server/discover instructions, " +
	"grant reads before the first accepted Intent, skill tool output before the first Forge call"

// DeriveFriction completes a hook's friction with what only the harness can compute after
// the run (quality-loop.md, "Interface friction"). The context before the first call comes
// from the reads the run's grant recorded in the exports in dir, with instructions the
// size of the server/discover instructions the surface served (none for skills). The steps
// and time to the first right action come from the task's oracle (firstRightAction): by
// default the first successful Forge call the hook saw whose tool is a capability the
// oracle expects. A friction without a session start, from a hook that reported no steps,
// is left as it is.
func DeriveFriction(f *Friction, dir string, task Task, principal string, instructions int) error {
	if f == nil || f.SessionStartMS == nil {
		return nil
	}
	r, err := readRun(dir, principal)
	if err != nil {
		return err
	}
	start := time.UnixMilli(*f.SessionStartMS)
	var first time.Time
	for _, c := range r.calls {
		if first.IsZero() || c.accepted.Before(first) {
			first = c.accepted
		}
	}
	c := ContextBeforeFirstCall{Source: contextSource, Instructions: instructions, Skills: f.SkillBytesBeforeFirstForgeCall}
	for _, rd := range r.reads {
		switch {
		// The harness lists the tools when it connects, before the model's first step;
		// each tools/list page is one read of the registry View.
		case rd.view == kernel.ViewRegistry && rd.at.Before(start):
			c.ToolDefinitions += rd.bytes
			c.ToolListPages++
		case first.IsZero() || rd.at.Before(first):
			c.Reads += rd.bytes
		}
	}
	total := c.Total()
	f.Context, f.ContextBytesBeforeFirstCall = &c, &total

	steps, reached := f.Steps, false
	if right, ok := firstRightAction(f.ForgeCallSteps, task.Oracle, r.calls, start); ok {
		steps, reached = right.Step, true
		ms := right.MS
		f.TimeToFirstRightActionMS = &ms
	}
	f.StepsToFirstRightAction, f.RightActionReached = &steps, &reached
	return nil
}

// firstRightAction is the Forge call the hook saw that is the run's first right action
// under the oracle's rule. By default it is the first successful call of a capability the
// oracle expects. A rule's first call is the first call of its capability, refused or not,
// since the task fails or loses that call by design. A report is the first successful
// conclusion note, when no write the run's agent made was accepted before it started.
func firstRightAction(steps []ForgeCallStep, o Oracle, calls []call, start time.Time) (ForgeCallStep, bool) {
	rule := o.RightAction
	for _, step := range steps {
		switch {
		case rule != nil && rule.FirstCall != "":
			if toolIs(step.Tool, rule.FirstCall) {
				return step, true
			}
		case rule != nil && rule.Report:
			if step.Failed || !toolIs(step.Tool, kernel.CapabilityNote) {
				continue
			}
			at := start.Add(time.Duration(step.MS) * time.Millisecond)
			wrote := slices.ContainsFunc(calls, func(c call) bool { return c.write() && c.accepted.Before(at) })
			return step, !wrote
		case !step.Failed && slices.ContainsFunc(o.Capabilities, func(capability string) bool { return toolIs(step.Tool, capability) }):
			return step, true
		}
	}
	return ForgeCallStep{}, false
}

// write reports whether a call of the run's agent was a write that could change something:
// not a read, not its own record on an Operation and not a dry run.
func (c call) write() bool {
	return c.effect != "repeatable_read" && !ownRecord(c.capability) && !c.preview()
}

// toolIs reports whether a tool the harness named is capability: the capability itself, as
// a forge mcp call names it, or the capability as an MCP client spells a tool name, every
// character outside letters, digits, _ and - replaced by _ (machine.delete.v1 is
// machine_delete_v1 to opencode).
func toolIs(tool, capability string) bool {
	return tool == capability || tool == strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, capability)
}
