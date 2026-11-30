package drill

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// Before takes the before half: it makes sure the due wait runs, saves the snapshot and
// prints what the person must do.
func Before(ctx context.Context, p Paths, kase Case, out io.Writer) (Snapshot, error) {
	c := Dial(p.Socket)
	s, err := Take(ctx, c, p, kase, true)
	if err != nil {
		return s, err
	}
	if _, ok := s.Wait(); !ok {
		return s, errors.New("the drill's due wait did not start: read sw://views/operation for its key " + c.Key)
	}
	if err := p.Save(s); err != nil {
		return s, err
	}
	_, err = fmt.Fprintf(out, "%s\nSaved to %s.\n", Instructions(s), p.SnapshotFile(kase))
	return s, err
}

// After takes the after half: it reads the daemon again, judges, prints the table, writes
// the evidence and cancels the due wait. It answers whether every check passed.
func After(ctx context.Context, p Paths, kase Case, out io.Writer) (Observation, []Row, error) {
	before, err := p.Load(kase)
	if err != nil {
		return Observation{}, nil, err
	}
	// launchd first: connecting to the socket would start an agent the login did not.
	unconnected, err := p.launchd(ctx)
	if err != nil {
		return Observation{}, nil, err
	}
	c := Dial(p.Socket)
	if before.WaitKey != "" {
		c.Key = before.WaitKey
	}
	after, err := Take(ctx, c, p, kase, false)
	if err != nil {
		return Observation{}, nil, err
	}
	o := Observation{Before: before, After: after, Unconnected: unconnected}
	ids := make([]string, 0, len(before.Reads))
	for _, r := range before.Reads {
		ids = append(ids, r.ID)
	}
	journal, err := c.Journals(ctx, ids)
	if err != nil {
		o.JournalGap = err.Error()
	}
	from, err := ParseCursor(before.Cursor)
	if err != nil {
		return o, nil, err
	}
	for _, e := range journal {
		if e.Past(from) {
			o.Journal = append(o.Journal, e)
		}
	}
	if o.Log, err = LogSince(after.Daemon.Log, before.LogOffset); err != nil {
		return o, nil, fmt.Errorf("the daemon's log: %w", err)
	}
	rows := Judge(o)
	if wait, ok := after.Wait(); ok {
		if err := c.Cancel(ctx, after.Daemon.ID, wait.ID); err != nil {
			rows = append(rows, Row{"the due wait is cancelled", Fail, err.Error()})
		}
	}
	path, err := p.WriteEvidence(o, rows)
	if err != nil {
		return o, rows, err
	}
	verdict := "pass"
	if !Passed(rows) {
		verdict = "FAIL"
	}
	_, err = fmt.Fprintf(out, "%s\nVerdict: %s. Evidence: %s\n", Table(rows), verdict, path)
	return o, rows, err
}
