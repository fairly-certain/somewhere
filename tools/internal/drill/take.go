package drill

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// Take reads the daemon and the host now. With wait, it first makes sure the drill's own
// due wait runs, submitting it when it does not.
func Take(ctx context.Context, c *Client, p Paths, kase Case, wait bool) (Snapshot, error) {
	s := Snapshot{Case: kase, Taken: time.Now().UTC(), Awake: Awake(), Socket: p.Socket}
	// The load first, before the drill's own reads count among the daemon's clients.
	daemon, now, cursor, load, err := c.Daemon(ctx)
	if err != nil {
		return s, err
	}
	s.Daemon, s.DaemonNow, s.Cursor, s.Load = daemon, now, cursor, load
	if info, err := os.Stat(daemon.Log); err == nil {
		s.LogOffset = info.Size()
	}
	if wait {
		// A before half taken again reuses the wait its saved snapshot names while that
		// wait still runs. Otherwise it submits one under a key of its own.
		if saved, err := p.Load(kase); err == nil && saved.WaitKey != "" {
			c.Key = saved.WaitKey
		}
		if _, ok, err := c.Mine(ctx); err != nil {
			return s, err
		} else if !ok {
			c.Key = NewWaitKey(kase, s.Taken)
			if err := c.Submit(ctx, daemon.ID); err != nil {
				return s, err
			}
		}
	}
	s.WaitKey = c.Key
	if s.Reads, err = Recurring(ctx, c, daemon.ID, cursor); err != nil {
		return s, err
	}
	if s.Pending, err = c.Pending(ctx); err != nil {
		return s, err
	}
	if s.Readiness, err = c.Readiness(ctx); err != nil {
		return s, err
	}
	if s.Launchd, err = p.launchd(ctx); err != nil {
		return s, err
	}
	return s, nil
}

// Recurring lists the recurring reads the journal names, from its start up to cursor, with
// the drill's own due wait marked. A journal compacted below its start lists what remains.
func Recurring(ctx context.Context, c *Client, daemon, cursor string) ([]Read, error) {
	now, err := ParseCursor(cursor)
	if err != nil {
		return nil, err
	}
	// The feed keeps the newest 512 entries: look back as far as it reaches.
	var entries []Entry
	for _, back := range []int64{480, 240, 120, 60} {
		from := max(now.Seq-back, 0)
		entries, err = c.Journal(ctx, fmt.Sprintf("%s:%d:%d", daemon, now.Epoch, from), cursor)
		if err == nil {
			break
		}
		if !errors.Is(err, ErrNotRetained) {
			return nil, err
		}
	}
	seen := map[string]bool{}
	var reads []Read
	mine, haveMine, err := c.Mine(ctx)
	if err != nil {
		return nil, err
	}
	if haveMine {
		seen[mine.ID] = true
		reads = append(reads, mine)
	}
	for _, e := range entries {
		if e.Operation == "" || seen[e.Operation] {
			continue
		}
		seen[e.Operation] = true
		r, ok, err := c.Read(ctx, e.Operation)
		if err != nil || !ok || settled(r.State) {
			continue
		}
		reads = append(reads, r)
	}
	return reads, nil
}

// LogLine is one line the daemon logged: its event, such as daemon.woke, and its fields.
type LogLine struct {
	// At is the line's own timestamp, zero when it starts with none.
	At     time.Time         `json:"at,omitempty"`
	Text   string            `json:"text"`
	Event  string            `json:"event"`
	Fields map[string]string `json:"fields,omitempty"`
}

var (
	logEvent = regexp.MustCompile(`\b(daemon\.[a-z_]+)\b`)
	logField = regexp.MustCompile(`\b([a-z_]+)=("[^"]*"|\S+)`)
)

// ParseLog reads the daemon's log lines that name a daemon event.
func ParseLog(text string) []LogLine {
	var out []LogLine
	for _, line := range strings.Split(text, "\n") {
		event := logEvent.FindStringSubmatch(line)
		if event == nil {
			continue
		}
		l := LogLine{Text: strings.TrimSpace(line), Event: event[1], Fields: map[string]string{}}
		if first := strings.Fields(line); len(first) > 0 {
			if at, err := time.Parse(time.RFC3339Nano, first[0]); err == nil {
				l.At = at.UTC()
			}
		}
		for _, f := range logField.FindAllStringSubmatch(line, -1) {
			l.Fields[f[1]] = strings.Trim(f[2], `"`)
		}
		out = append(out, l)
	}
	return out
}

// LogSince reads the daemon's log from offset, or from its start when it is shorter.
func LogSince(path string, offset int64) ([]LogLine, error) {
	f, err := os.Open(path) // #nosec G304 -- the log the daemon View names.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err == nil && info.Size() < offset {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	return ParseLog(string(data)), nil
}
