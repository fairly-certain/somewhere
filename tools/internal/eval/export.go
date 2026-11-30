package eval

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// The run directory's layout: the record, each root Operation's trajectory and spans as the
// daemon exported them, numbered in the order the run started them, and each evidence
// document their results reference, as the evidence View served it. EarlierDir holds the
// trajectories and evidence of the runs before it on the same store, as their own records
// keep them: what a warm run found its cold run had done, which it may have read.
// HookReportFile is what a model hook reported. RescoredFile is the run's measures computed
// again under a later oracle (forge-eval rescore), beside the record, which keeps what the
// run scored when it ran.
const (
	RecordFile     = "record.json"
	RescoredFile   = "rescored.json"
	HookReportFile = "hook-report.json"
	ExportsDir     = "exports"
	EvidenceDir    = "evidence"
	EarlierDir     = "earlier"
)

// Daemon reads forged's Views over its socket as the person: Get decodes the JSON answer
// of a GET of path.
type Daemon interface {
	Get(ctx context.Context, path string, out any) error
}

// Collect exports each root's tree through the daemon's export View, in both formats,
// into dir, and every evidence document the exports reference through the evidence View,
// read page by page as any reader of it is. It writes nothing it did not read from the
// daemon.
func Collect(ctx context.Context, d Daemon, roots []string, dir string) error {
	for _, sub := range []string{ExportsDir, EvidenceDir} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return err
		}
	}
	refs := map[string]bool{}
	for i, root := range roots {
		for _, format := range []string{kernel.FormatATIF, kernel.FormatOTLPJSON} {
			var view viewPage
			if err := d.Get(ctx, "/v1/views/export?operation="+url.QueryEscape(root)+"&format="+format+"&bytes=1048576", &view); err != nil {
				return err
			}
			if len(view.Rows) != 1 {
				return fmt.Errorf("the %s export of %s has %d rows", format, root, len(view.Rows))
			}
			var row struct {
				Document json.RawMessage `json:"document"`
			}
			if err := json.Unmarshal(view.Rows[0], &row); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dir, ExportsDir, exportName(i, root, format)), row.Document, 0o600); err != nil { //nolint:forbidigo // debt(files): writes an eval export document
				return err
			}
			if format == kernel.FormatATIF {
				t, err := parseTrajectory(row.Document)
				if err != nil {
					return err
				}
				for _, s := range t.Steps {
					for _, e := range s.Extra.Sw.Evidence {
						refs[e.Ref] = true
					}
				}
			}
		}
	}
	for _, ref := range slices.Sorted(maps.Keys(refs)) {
		document, err := readEvidence(ctx, d, ref)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, EvidenceDir, ref+".json"), document, 0o600); err != nil { //nolint:forbidigo // debt(files): writes an eval evidence document
			return err
		}
	}
	return nil
}

// CollectEarlier copies into dir's EarlierDir the trajectories and evidence of the runs
// before this one on the same store, from their run directories in earlier, the order they
// ran: the files Collect wrote for them from the daemon, which a daemon started again on the
// store may no longer export. The measures read them only as far as this run's grant
// recorded it reading them.
func CollectEarlier(earlier []string, dir string) error {
	for i, from := range earlier {
		for _, sub := range []struct{ name, pattern string }{{ExportsDir, "*.atif.json"}, {EvidenceDir, "*.json"}} {
			files, err := filepath.Glob(filepath.Join(from, sub.name, sub.pattern))
			if err != nil {
				return err
			}
			to := filepath.Join(dir, EarlierDir, sub.name)
			if err := os.MkdirAll(to, 0o700); err != nil {
				return err
			}
			for _, file := range files {
				data, err := os.ReadFile(file) // #nosec G304 -- a file of an earlier run's directory.
				if err != nil {
					return err
				}
				name := filepath.Base(file)
				if sub.name == ExportsDir {
					// Each run numbers its own roots from one.
					name = fmt.Sprintf("%d-%s", i+1, name)
				}
				// #nosec G703 -- the base name of a file the earlier run's Collect wrote, under this run's directory.
				if err := os.WriteFile(filepath.Join(to, name), data, 0o600); err != nil { //nolint:forbidigo // debt(files): copies an earlier run's eval export
					return err
				}
			}
		}
	}
	return nil
}

// exportName is a root's export file: its place in the run, its ID and the format.
func exportName(i int, root, format string) string {
	extension := map[string]string{kernel.FormatATIF: ".atif.json", kernel.FormatOTLPJSON: ".otlp.json"}[format]
	return fmt.Sprintf("%02d-%s%s", i+1, root, extension)
}

// viewPage is what a collection reads of one page of a View: its rows and the cursor of the
// page after it, none on the last.
type viewPage struct {
	Rows      []json.RawMessage `json:"rows"`
	Omissions struct {
		Continuation *string `json:"continuation"`
	} `json:"omissions"`
}

// readEvidence is the whole document of one evidence reference, put together from the
// evidence View's pages: a JSON object from its members' rows, an array from its items',
// and text from its lines or chunks.
func readEvidence(ctx context.Context, d Daemon, ref string) (json.RawMessage, error) {
	var rows []kernel.EvidenceRow
	cursor := ""
	for {
		path := "/v1/views/evidence?ref=" + url.QueryEscape(ref) + "&rows=1000"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		var view viewPage
		if err := d.Get(ctx, path, &view); err != nil {
			return nil, err
		}
		for _, raw := range view.Rows {
			var row kernel.EvidenceRow
			if err := json.Unmarshal(raw, &row); err != nil {
				return nil, err
			}
			rows = append(rows, row)
		}
		if view.Omissions.Continuation == nil {
			break
		}
		if *view.Omissions.Continuation == cursor {
			return nil, fmt.Errorf("the evidence View of %s did not advance past %s", ref, cursor)
		}
		cursor = *view.Omissions.Continuation
	}
	return assemble(rows)
}

func assemble(rows []kernel.EvidenceRow) (json.RawMessage, error) {
	if len(rows) == 0 {
		return json.RawMessage(`null`), nil
	}
	if rows[0].Text != nil {
		var text strings.Builder
		for _, r := range rows {
			if r.Text != nil {
				text.WriteString(*r.Text)
			}
		}
		return json.Marshal(text.String())
	}
	array := true
	for i, r := range rows {
		if !strings.HasSuffix(r.Selector, "/"+strconv.Itoa(i)) {
			array = false
		}
	}
	if array {
		items := make([]json.RawMessage, 0, len(rows))
		for _, r := range rows {
			items = append(items, r.Value)
		}
		return json.Marshal(items)
	}
	members := map[string]json.RawMessage{}
	for _, r := range rows {
		name := r.Selector[strings.LastIndex(r.Selector, "/")+1:]
		members[strings.ReplaceAll(strings.ReplaceAll(name, "~1", "/"), "~0", "~")] = r.Value
	}
	return json.Marshal(members)
}

// HTTPDaemon is a Daemon over an HTTP client that reaches forged's socket.
type HTTPDaemon struct {
	Client *http.Client
}

// Get implements Daemon.
func (h HTTPDaemon) Get(ctx context.Context, path string, out any) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://forged"+path, http.NoBody)
	if err != nil {
		return err
	}
	response, err := h.Client.Do(r)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		var body [4096]byte
		n, _ := response.Body.Read(body[:])
		return fmt.Errorf("GET %s: %d %s", path, response.StatusCode, body[:n])
	}
	return json.NewDecoder(response.Body).Decode(out)
}
