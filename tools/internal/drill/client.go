package drill

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
)

// Client reads the daemon through its socket, as any local client does.
type Client struct {
	http *http.Client
	// Key is the Intent key of the drill's own due wait for this run.
	Key string
}

// Dial is a client of the daemon serving socket.
func Dial(socket string) *Client {
	return &Client{Key: WaitKey, http: &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}},
	}}
}

func (c *Client) request(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://forged"+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Sw-API", "1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.http.Do(req)
}

// do sends a request and decodes a 2xx answer into out, or answers the refusal.
func (c *Client) do(ctx context.Context, method, path string, body, out any) (int, error) {
	resp, err := c.request(ctx, method, path, body)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%s %s: %w", method, path, err)
		}
	}
	return resp.StatusCode, nil
}

// view is the part of a View page the drill reads.
type view struct {
	Cursor string            `json:"cursor"`
	Rows   []json.RawMessage `json:"rows"`
	Scope  json.RawMessage   `json:"scope"`
}

// Daemon reads the daemon View's own row: who it is, its clock, its log and its load.
func (c *Client) Daemon(ctx context.Context) (Identity, time.Time, string, Load, error) {
	var page view
	if _, err := c.do(ctx, http.MethodGet, "/v1/daemon", nil, &page); err != nil {
		return Identity{}, time.Time{}, "", Load{}, err
	}
	if len(page.Rows) != 1 {
		return Identity{}, time.Time{}, "", Load{}, fmt.Errorf("the daemon View has %d rows, not one: its first heartbeat has not been read", len(page.Rows))
	}
	var row struct {
		Current struct {
			Daemon string `json:"daemon"`
			Epoch  int64  `json:"epoch"`
			Build  string `json:"build"`
			Log    string `json:"log"`
		} `json:"current"`
		ObservedAt time.Time `json:"observed_at"`
		Load       struct {
			Streams   []json.RawMessage `json:"streams"`
			Exchanges int               `json:"exchanges"`
			Detached  int               `json:"detached"`
		} `json:"load"`
	}
	if err := json.Unmarshal(page.Rows[0], &row); err != nil {
		return Identity{}, time.Time{}, "", Load{}, err
	}
	id := Identity{ID: row.Current.Daemon, Epoch: row.Current.Epoch, Build: row.Current.Build, Log: row.Current.Log}
	load := Load{Streams: len(row.Load.Streams), Exchanges: row.Load.Exchanges, Detached: row.Load.Detached}
	return id, row.ObservedAt, page.Cursor, load, nil
}

// operation is the part of an Operation the drill reads.
type operation struct {
	ID         string `json:"id"`
	Capability string `json:"capability"`
	State      string `json:"state"`
	Restarts   int64  `json:"restarts"`
	Intent     struct {
		Key       string `json:"key"`
		Principal string `json:"principal"`
	} `json:"intent"`
	Retained *struct {
		Runs int64 `json:"runs"`
	} `json:"retained"`
	Schedule *struct {
		Interval     int64      `json:"interval_seconds"`
		Jitter       int64      `json:"jitter_seconds"`
		WhileFailing int64      `json:"while_failing_seconds"`
		NextAt       *time.Time `json:"next_at"`
	} `json:"schedule"`
}

func (o operation) read() (Read, bool) {
	if o.Schedule == nil {
		return Read{}, false
	}
	r := Read{
		ID: o.ID, Capability: o.Capability, Key: o.Intent.Key, Principal: o.Intent.Principal, State: o.State,
		Interval: o.Schedule.Interval, Jitter: o.Schedule.Jitter, WhileFailing: o.Schedule.WhileFailing,
		NextAt: o.Schedule.NextAt, Restarts: o.Restarts,
	}
	if o.Retained != nil {
		r.Runs = o.Retained.Runs
	}
	return r, true
}

// Read reads one Operation, answering false when it is not a recurring read.
func (c *Client) Read(ctx context.Context, id string) (Read, bool, error) {
	var op operation
	if _, err := c.do(ctx, http.MethodGet, "/v1/operations/"+url.PathEscape(id), nil, &op); err != nil {
		return Read{}, false, err
	}
	r, ok := op.read()
	return r, ok, nil
}

// Mine finds the drill's own due wait by its key, answering false when there is none.
func (c *Client) Mine(ctx context.Context) (Read, bool, error) {
	var op operation
	status, err := c.do(ctx, http.MethodGet, "/v1/intents/"+url.PathEscape(c.Key), nil, &op)
	if status == http.StatusNotFound {
		return Read{}, false, nil
	}
	if err != nil {
		return Read{}, false, err
	}
	r, ok := op.read()
	r.Mine = true
	return r, ok && !settled(op.State), nil
}

func settled(state string) bool {
	switch contract.OperationState(state) {
	case contract.OperationStateAccepted, contract.OperationStateRunning, contract.OperationStateWaiting, contract.OperationStateCompleting:
		return false
	case contract.OperationStateSucceeded, contract.OperationStateFailed, contract.OperationStateFaulted,
		contract.OperationStateCancelled, contract.OperationStateOutcomeUnknown:
		return true
	}
	return true
}

// schemaIn is a capability's input schema digest, from the registry View.
func (c *Client) schemaIn(ctx context.Context, capability string) (string, error) {
	var page view
	if _, err := c.do(ctx, http.MethodGet, "/v1/views/registry?capability="+url.QueryEscape(capability), nil, &page); err != nil {
		return "", err
	}
	for _, raw := range page.Rows {
		var row struct {
			Capability string `json:"capability"`
			SchemaIn   string `json:"schema_in"`
		}
		if json.Unmarshal(raw, &row) == nil && row.Capability == capability {
			return row.SchemaIn, nil
		}
	}
	return "", fmt.Errorf("the registry lists no %s", capability)
}

// Submit sends the drill's due wait, a readiness check of the daemon under this run's key.
// A retry of the key answers the same Operation, a cancelled one included.
func (c *Client) Submit(ctx context.Context, daemon string) error {
	schema, err := c.schemaIn(ctx, WaitCapability)
	if err != nil {
		return err
	}
	arguments := map[string]any{"subject": "daemon"}
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/v1/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "key": c.Key, "capability": WaitCapability,
		"schema": schema, "authority": daemon, "arguments": arguments, "payload_digest": digest,
	}, nil)
	return err
}

// Cancel ends the drill's due wait.
func (c *Client) Cancel(ctx context.Context, daemon, id string) error {
	arguments := map[string]any{}
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		return err
	}
	schema, _ := kernel.KernelSchema(kernel.CapabilityCancel)
	_, err = c.do(ctx, http.MethodPost, "/v1/operations/"+url.PathEscape(id)+"/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "capability": kernel.CapabilityCancel, "key": "cancel-" + id,
		"arguments": arguments, "authority": daemon, "payload_digest": digest, "schema": schema,
	}, nil)
	return err
}

// Pending reads the lookups of owned work a provider has not answered.
func (c *Client) Pending(ctx context.Context) ([]Pending, error) {
	var page view
	if _, err := c.do(ctx, http.MethodGet, "/v1/views/ownership", nil, &page); err != nil {
		return nil, err
	}
	var out []Pending
	for _, raw := range page.Rows {
		var row struct {
			Resource string `json:"resource"`
			InFlight []struct {
				Operation  string     `json:"operation"`
				Since      *time.Time `json:"since"`
				BudgetEnds *time.Time `json:"budget_ends"`
			} `json:"in_flight"`
		}
		if json.Unmarshal(raw, &row) != nil {
			continue
		}
		for _, w := range row.InFlight {
			if w.Since != nil && w.BudgetEnds != nil {
				out = append(out, Pending{Operation: w.Operation, Resource: row.Resource, Since: *w.Since, BudgetEnds: *w.BudgetEnds})
			}
		}
	}
	return out, nil
}

// Readiness reads the daemon's checklist.
func (c *Client) Readiness(ctx context.Context) ([]Step, error) {
	var page view
	if _, err := c.do(ctx, http.MethodGet, "/v1/views/readiness?subject=daemon", nil, &page); err != nil {
		return nil, err
	}
	steps := make([]Step, 0, len(page.Rows))
	for _, raw := range page.Rows {
		var s Step
		if json.Unmarshal(raw, &s) == nil {
			steps = append(steps, s)
		}
	}
	return steps, nil
}

// Entry is one journal entry as /v1/events frames it. For a next-read entry, At is when
// the next read is due.
type Entry struct {
	Epoch     int64     `json:"epoch"`
	Seq       int64     `json:"seq"`
	Kind      string    `json:"kind"`
	Intent    string    `json:"intent,omitempty"`
	Operation string    `json:"operation"`
	At        time.Time `json:"at"`
	State     string    `json:"state,omitempty"`
}

// Later says whether e comes after f in the log.
// The sequence runs on across epochs, and an Operation's stream labels every entry with the
// epoch that serves it, so the sequence alone orders entries.
func (e Entry) Later(f Entry) bool { return e.Seq > f.Seq }

// Past says whether e comes after the cursor p.
func (e Entry) Past(p Position) bool { return e.Later(Entry{Epoch: p.Epoch, Seq: p.Seq}) }

// NextRead says whether the entry schedules a recurring read's next read.
func (e Entry) NextRead() bool { return e.Kind == "admitted" && e.Intent == "next-read" }

// Result says whether the entry is a read's result.
func (e Entry) Result() bool { return e.Kind == "result" }

// Position is a cursor's epoch and sequence.
type Position struct {
	Daemon string
	Epoch  int64
	Seq    int64
}

// ParseCursor reads a cursor, daemon:epoch:seq.
func ParseCursor(cursor string) (Position, error) {
	parts := strings.Split(cursor, ":")
	if len(parts) != 3 {
		return Position{}, fmt.Errorf("%q is not a cursor", cursor)
	}
	epoch, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return Position{}, fmt.Errorf("%q is not a cursor: %w", cursor, err)
	}
	seq, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		return Position{}, fmt.Errorf("%q is not a cursor: %w", cursor, err)
	}
	return Position{Daemon: parts[0], Epoch: epoch, Seq: seq}, nil
}

// ErrNotRetained is the stream's resnapshot: the daemon's feed of recent entries no longer
// holds the cursor, or it is an earlier epoch's.
var ErrNotRetained = fmt.Errorf("the daemon's feed no longer holds the journal after that cursor")

// idle is how long an Operation's stream may stay quiet before its journal is read whole.
const idle = 1500 * time.Millisecond

// OperationJournal reads one Operation's whole journal, across epochs, from its event
// stream, which starts with every entry the store holds for it.
func (c *Client) OperationJournal(ctx context.Context, id string) ([]Entry, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := c.request(ctx, http.MethodGet, "/v1/operations/"+url.PathEscape(id)+"/events", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("GET /v1/operations/%s/events: %d %s", id, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	lines := make(chan string)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 1<<20), 16<<20)
		for scanner.Scan() {
			select {
			case lines <- scanner.Text():
			case <-ctx.Done():
				return
			}
		}
	}()
	var (
		entries []Entry
		cursor  string
	)
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				return entries, nil
			}
			switch {
			case strings.HasPrefix(line, ": keep-alive"):
				return entries, nil
			case strings.HasPrefix(line, "id: "):
				cursor = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "data: "):
				at, err := ParseCursor(cursor)
				if err != nil {
					continue
				}
				var e Entry
				if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &e) == nil {
					e.Epoch, e.Seq = at.Epoch, at.Seq
					entries = append(entries, e)
				}
			}
		case <-time.After(idle):
			return entries, nil
		case <-ctx.Done():
			return entries, ctx.Err()
		}
	}
}

// Journals reads the whole journals of the Operations ids, in log order.
func (c *Client) Journals(ctx context.Context, ids []string) ([]Entry, error) {
	var all []Entry
	for _, id := range ids {
		entries, err := c.OperationJournal(ctx, id)
		if err != nil {
			return all, err
		}
		all = append(all, entries...)
	}
	sort.SliceStable(all, func(i, j int) bool { return all[j].Later(all[i]) })
	return all, nil
}

// Journal reads every entry after the cursor after, until one at or past the cursor until.
func (c *Client) Journal(ctx context.Context, after, until string) ([]Entry, error) {
	end, err := ParseCursor(until)
	if err != nil {
		return nil, err
	}
	start, err := ParseCursor(after)
	if err != nil {
		return nil, err
	}
	if start.Seq >= end.Seq {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	resp, err := c.request(ctx, http.MethodGet, "/v1/events?after="+url.QueryEscape(after), nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("GET /v1/events: %d %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var (
		entries []Entry
		id      string
		event   string
	)
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 1<<20), 16<<20)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "id: "):
			id = strings.TrimPrefix(line, "id: ")
		case strings.HasPrefix(line, "event: "):
			event = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			if event == "resnapshot" {
				return entries, ErrNotRetained
			}
			at, err := ParseCursor(id)
			if err != nil {
				continue
			}
			var e Entry
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &e); err != nil {
				continue
			}
			e.Epoch, e.Seq = at.Epoch, at.Seq
			entries = append(entries, e)
			if at.Seq >= end.Seq {
				return entries, nil
			}
		}
	}
	if err := scanner.Err(); err != nil && ctx.Err() == nil {
		return entries, err
	}
	return entries, fmt.Errorf("the journal stream ended at %d entries before reaching %s", len(entries), until)
}
