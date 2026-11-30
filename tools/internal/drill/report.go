package drill

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// AwayFor is how long the person must stay away so the drill's due wait falls due while
// they are: until its next read and two minutes more, and never less than ten minutes.
func AwayFor(s Snapshot) time.Duration {
	away := 10 * time.Minute
	if r, ok := s.Wait(); ok && r.NextAt != nil {
		if until := r.NextAt.Sub(s.DaemonNow) + 2*time.Minute; until > away {
			away = until
		}
	}
	return away.Round(time.Minute)
}

// Instructions are what the person does between the halves.
func Instructions(s Snapshot) string {
	away := AwayFor(s)
	var b strings.Builder
	fmt.Fprintf(&b, "Before %s: daemon %s at epoch %d, cursor %s.\n", s.Case, s.Daemon.ID, s.Daemon.Epoch, s.Cursor)
	if r, ok := s.Wait(); ok && r.NextAt != nil {
		fmt.Fprintf(&b, "The due wait %s (%s) next reads at %s, every %s.\n", r.ID, r.Key, stamp(*r.NextAt), r.Shortest())
	}
	fmt.Fprintf(&b, "%d recurring reads, %d pending lookups, %d event streams open.\n\n", len(s.Reads), len(s.Pending), s.Load.Streams)
	b.WriteString("Close every client first: the Forge app, and every terminal running forge, forge mcp or an agent.\n")
	switch s.Case {
	case Sleep:
		fmt.Fprintf(&b, "Then close the lid for at least %s. Do not open it early. Do not log out or restart.\n", away)
	case Logout:
		fmt.Fprintf(&b, "Then log out of the Mac, stay logged out for at least %s, and log in again. Do not restart.\n", away)
	case Restart:
		fmt.Fprintf(&b, "Then restart the Mac, wait until at least %s has passed from now, and log in.\n", away)
	}
	b.WriteString("Open no Forge client before the after half runs, and run no forge command over ssh: a connection to the socket starts forged on its own.\n")
	if s.Case.Stops() {
		b.WriteString("A launchd user agent runs from login to logout: forged stops at logout and starts again at the next login. Work that falls due while you are logged out runs once at that login.\n")
	}
	return b.String()
}

// Table is the verdict as a Markdown table.
func Table(rows []Row) string {
	var b strings.Builder
	b.WriteString("| Check | Verdict | Detail |\n| --- | --- | --- |\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", r.Check, r.Verdict, strings.ReplaceAll(r.Detail, "|", "/"))
	}
	return b.String()
}

// Evidence is the record of one drill, which a release record can link.
func Evidence(o Observation, rows []Row) string {
	b, a := o.Before, o.After
	var out strings.Builder
	verdict := "pass"
	if !Passed(rows) {
		verdict = "FAIL"
	}
	fmt.Fprintf(&out, "# Service-boundary drill: %s, %s\n\n", b.Case, verdict)
	fmt.Fprintf(&out, "- Daemon: %s, build %s, epoch %d before and %d after.\n", a.Daemon.ID, a.Daemon.Build, b.Daemon.Epoch, a.Daemon.Epoch)
	fmt.Fprintf(&out, "- Before: host %s, daemon %s, cursor %s.\n", stamp(b.Taken), stamp(b.DaemonNow), b.Cursor)
	fmt.Fprintf(&out, "- After: host %s, daemon %s, cursor %s.\n", stamp(a.Taken), stamp(a.DaemonNow), a.Cursor)
	fmt.Fprintf(&out, "- Host clocks: the wall clock moved %s and the awake clock %s.\n", a.Taken.Sub(b.Taken).Round(time.Second), (a.Awake - b.Awake).Round(time.Second))
	fmt.Fprintf(&out, "- Journal: %d entries between the halves.\n\n", len(o.Journal))
	out.WriteString(Table(rows))
	out.WriteString("\n## Recurring reads\n\n| Operation | Key | Every | Next before | Runs before | Runs after |\n| --- | --- | --- | --- | --- | --- |\n")
	after := map[string]Read{}
	for _, r := range a.Reads {
		after[r.ID] = r
	}
	for _, r := range b.Reads {
		next := "none"
		if r.NextAt != nil {
			next = stamp(*r.NextAt)
		}
		fmt.Fprintf(&out, "| %s | %s | %s | %s | %d | %d |\n", r.ID, r.Key, r.Shortest(), next, r.Runs, after[r.ID].Runs)
	}
	out.WriteString("\n## What the daemon logged\n\n")
	for _, l := range o.Log {
		fmt.Fprintf(&out, "- `%s`\n", strings.ReplaceAll(l.Text, "`", "'"))
	}
	if a.Launchd != nil {
		fmt.Fprintf(&out, "\n## launchd\n\n- Before: %+v\n- After: %+v\n", derefLaunchd(b.Launchd), *a.Launchd)
	}
	out.WriteString("\n## Readiness after\n\n")
	for _, s := range a.Readiness {
		mark := "✓"
		if !s.Holds {
			mark = "✗"
		}
		fmt.Fprintf(&out, "- %s %s: %s\n", mark, s.Step, s.Detail)
	}
	return out.String()
}

func derefLaunchd(l *Launchd) Launchd {
	if l == nil {
		return Launchd{}
	}
	return *l
}

// WriteEvidence writes the evidence beside the snapshot and answers its path.
func (p Paths) WriteEvidence(o Observation, rows []Row) (string, error) {
	if err := os.MkdirAll(p.Drill, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(p.Drill, fmt.Sprintf("service-boundary-%s-%s.md", o.Before.Case, o.After.Taken.UTC().Format("20060102T150405Z")))
	// The observation itself, so a verdict can be judged again without the run.
	if raw, err := json.MarshalIndent(o, "", "  "); err == nil {
		if err := os.WriteFile(strings.TrimSuffix(path, ".md")+".json", raw, 0o600); err != nil { //nolint:forbidigo // debt(files): writes the drill evidence JSON
			return "", err
		}
	}
	return path, os.WriteFile(path, []byte(Evidence(o, rows)), 0o600) //nolint:forbidigo // debt(files): writes the drill evidence document
}
