package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// The CLI's client of forged (core-and-federation.md, "Structure and ownership" and
// "Clients"). Every normal command that reads machines, or wakes or sleeps one, sends
// Intents and reads Views over the daemon's socket; connecting to the socket the init
// system holds starts forged. The CLI holds no kernel: it speaks the wire types of
// internal/contract to the kernel paths forged serves. The client-runtime contract's other
// half, persisting root Intents before sending them, is in daemon_intents.go.
//
// The readings picked where the plan is open:
//
//   - A socket path that does not exist means forged is not installed under the init
//     system, SW_DAEMON_NOT_INSTALLED; one that refuses the connection is a daemon that
//     is not answering, SW_DAEMON_UNAVAILABLE.
//   - A View is read whole: every page from the continuation the last one returned, at the
//     largest budget the path takes. A page read at another log position than the first
//     starts the read again, so the rows are of one position.
//   - A follow reads the Operation's journal stream until its settled entry. A resnapshot
//     frame, or a stream the daemon closed, is answered by reading the Operation record:
//     a terminal one ends the follow, otherwise the stream resumes after the frame's
//     cursor, or the last entry's, once the daemon answers again at the same authority.

// daemonRetryWait bounds how long a client waits for a daemon that stopped answering to
// answer again before it gives up, since a socket-activated restart is a few seconds.
const daemonRetryWait = 60 * time.Second

// daemonClient reaches forged on its Unix socket. registry holds the registry View's input
// schema digests by capability once read, for the client's life; skew tracks the daemon's
// advertised API range so a version-skew sync notice is emitted at most once to stderr.
type daemonClient struct {
	socket      string
	http        *http.Client
	retry       time.Duration
	registry    *registryRows
	errOut      io.Writer
	skew        *daemonSkewState
	contextName string
}

type registryRows struct{ rows map[string]string }

type daemonSkewState struct {
	mu      sync.Mutex
	checked bool
	warned  bool
	last    contract.VersionSkew
}

func newDaemonClient(socket string) daemonClient {
	return daemonClient{
		socket:   socket,
		retry:    daemonRetryWait,
		registry: &registryRows{},
		errOut:   os.Stderr,
		skew:     &daemonSkewState{},
		http: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
		}},
	}
}

func (c daemonClient) withErrOut(w io.Writer) daemonClient {
	c.errOut = w
	return c
}

func (c daemonClient) withContext(name string) daemonClient {
	c.contextName = strings.TrimSpace(name)
	return c
}

func (c daemonClient) errorWriter() io.Writer {
	if c.errOut != nil {
		return c.errOut
	}
	return os.Stderr
}

func (c daemonClient) inspectDaemonView(data []byte) {
	var view struct {
		Arguments map[string]string `json:"arguments"`
		Rows      []json.RawMessage `json:"rows"`
	}
	if err := json.Unmarshal(data, &view); err != nil {
		return
	}
	daemonID := view.Arguments["daemon"]
	var api *contract.APIRange
	for _, raw := range view.Rows {
		var row struct {
			Current *struct {
				Daemon string             `json:"daemon"`
				API    *contract.APIRange `json:"api"`
			} `json:"current"`
		}
		if err := json.Unmarshal(raw, &row); err != nil || row.Current == nil {
			continue
		}
		if daemonID == "" || row.Current.Daemon == daemonID {
			api = row.Current.API
			break
		}
	}
	c.recordSkew(api)
}

func (c daemonClient) recordSkew(api *contract.APIRange) contract.VersionSkew {
	skew := contract.AssessCurrentDaemonSkew(api)
	if c.skew == nil {
		return skew
	}
	c.skew.mu.Lock()
	c.skew.checked = true
	c.skew.last = skew
	shouldWarn := !c.skew.warned && (skew.Direction == contract.SkewDaemonAhead || skew.Direction == contract.SkewDaemonBehind)
	if shouldWarn {
		c.skew.warned = true
	}
	c.skew.mu.Unlock()
	if shouldWarn {
		_, _ = fmt.Fprintf(c.errorWriter(), "sw: %s\n", skew.Detail)
	}
	return skew
}

func (c daemonClient) skewStatus() (contract.VersionSkew, bool) {
	if c.skew == nil {
		return contract.VersionSkew{}, false
	}
	c.skew.mu.Lock()
	defer c.skew.mu.Unlock()
	return c.skew.last, c.skew.checked
}

// daemonRefusal is an ErrorResponse the daemon answered with.
type daemonRefusal struct {
	status    int
	operation string
	detail    contract.ErrorDetail
}

func (e *daemonRefusal) Error() string { return e.detail.Message }

func (e *daemonRefusal) reason() string {
	if e.detail.Reason != nil {
		return *e.detail.Reason
	}
	return ""
}

// operationID returns the Forge Operation ID associated with this refusal: the explicit
// Operation ID when known, otherwise one carried in the refusal's typed details.
func (e *daemonRefusal) operationID() string {
	if e.operation != "" {
		return e.operation
	}
	return operationIDFromDetail(e.detail)
}

func operationIDFromDetail(detail contract.ErrorDetail) string {
	if detail.Undo != nil && detail.Undo.Operation != nil && *detail.Undo.Operation != "" {
		return *detail.Undo.Operation
	}
	if detail.WhenBusy != nil && detail.WhenBusy.Operation != "" {
		return detail.WhenBusy.Operation
	}
	if detail.Intent != nil && detail.Intent.ExistingOperation != nil && *detail.Intent.ExistingOperation != "" {
		return *detail.Intent.ExistingOperation
	}
	if detail.Actions != nil {
		for _, action := range *detail.Actions {
			if action.Operation != nil && *action.Operation != "" {
				return *action.Operation
			}
		}
	}
	return ""
}

// withRefusalOperation attaches operation to a *daemonRefusal error when it does not
// already carry one.
func withRefusalOperation(err error, operation string) error {
	if err == nil || operation == "" {
		return err
	}
	var refused *daemonRefusal
	if errors.As(err, &refused) && refused.operation == "" {
		refused.operation = operation
	}
	return err
}

// asCLIError is the refusal as forge reports it: the daemon's reason as the code, its
// message, Operation ID when known, and hint, with the refusal itself as the cause.
func (e *daemonRefusal) asCLIError() *clierror.Error {
	code := e.reason()
	if code == "" {
		if e.detail.Code != "" {
			code = "SW_DAEMON_" + strings.ToUpper(strings.ReplaceAll(string(e.detail.Code), "-", "_"))
		} else {
			code = "SW_OPERATION_FAILED"
		}
	}
	out := clierror.New(code, e.detail.Message).WithCause(e)
	if opID := e.operationID(); opID != "" {
		out = out.WithOperation(opID)
	}
	if e.detail.Hint != nil {
		out = out.WithHint(*e.detail.Hint)
	}
	return out
}

func errDaemonNotInstalled(socket string) error {
	return clierror.New("SW_DAEMON_NOT_INSTALLED", "swd is not installed: nothing listens on "+socket).
		WithHint("Run `sw daemon install`; the init system then starts swd on the first connection.")
}

// unreachable reports a request that did not reach the daemon.
func (c daemonClient) unreachable(err error) error {
	if _, statErr := os.Stat(c.socket); errors.Is(statErr, os.ErrNotExist) {
		return errDaemonNotInstalled(c.socket)
	}
	return clierror.New("SW_DAEMON_UNAVAILABLE", "swd is not answering on "+c.socket).WithCause(err).
		WithHint(daemonUnavailableHint)
}

// daemonUnavailableHint is the next action after a request swd did not answer: the
// next connection starts swd again, and the same call with the same Intent key reads
// the Operation it may already have accepted, so a retry is safe and comes first.
const daemonUnavailableHint = "Send the same call again with the same Intent key (the same --key, or the same tool arguments over MCP): " +
	"the next connection starts swd again, and the retry reads the Operation it may already have accepted instead of starting another. " +
	"Only if the retry fails the same way, run `sw daemon status`: it names the log that says why swd stopped."

// send is one request with the API header. A request that never reached the daemon is
// SW_DAEMON_NOT_INSTALLED or SW_DAEMON_UNAVAILABLE, wrapping the dial error.
func (c daemonClient) send(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	var reader io.Reader = http.NoBody
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://forged"+path, reader)
	if err != nil {
		return nil, err
	}
	request.Header.Set(contract.APIHeader, "1")
	if c.contextName != "" && c.contextName != "default" {
		request.Header.Set(contextHTTPHeader, c.contextName)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, c.unreachable(err)
	}
	return response, nil
}

// do is one request and its JSON answer decoded into out, and returns its status. Any
// status but 200 and 202 is the daemon's refusal.
func (c daemonClient) do(ctx context.Context, method, path string, body []byte, out any) (int, error) {
	response, err := c.send(ctx, method, path, body)
	if err != nil {
		return 0, err
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		return response.StatusCode, c.unreachable(err)
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusAccepted {
		var refused contract.ErrorResponse
		if json.Unmarshal(data, &refused) != nil || refused.Error.Message == "" {
			return response.StatusCode, fmt.Errorf("swd answered %s %s with %d: %s", method, path, response.StatusCode, bytes.TrimSpace(data))
		}
		return response.StatusCode, &daemonRefusal{status: response.StatusCode, detail: refused.Error}
	}
	if method == http.MethodGet && path == "/v1/daemon" {
		c.inspectDaemonView(data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return response.StatusCode, fmt.Errorf("swd answered %s %s with a document sw cannot read: %w", method, path, err)
		}
	}
	return response.StatusCode, nil
}

// authority is the ID of the daemon answering on the socket, from the daemon View.
func (c daemonClient) authority(ctx context.Context) (string, error) {
	var view struct {
		Arguments map[string]string `json:"arguments"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/v1/daemon", nil, &view); err != nil {
		return "", err
	}
	if view.Arguments["daemon"] == "" {
		return "", errors.New("the daemon View names no daemon")
	}
	return view.Arguments["daemon"], nil
}

// viewRead is a whole View: its log position, its coverage and every row.
type viewRead struct {
	Cursor   string
	Coverage []contract.CoverageEntry
	Rows     []json.RawMessage
}

// maxViewReads is how many times a View read starts again because the log moved between
// its pages.
const maxViewReads = 3

// view reads the named View whole, page after page.
func (c daemonClient) view(ctx context.Context, name string) (viewRead, error) {
	return c.viewWithArgs(ctx, name, nil)
}

// viewWithArgs reads the named View whole, passing extra View query arguments.
func (c daemonClient) viewWithArgs(ctx context.Context, name string, args map[string]string) (viewRead, error) {
	for range maxViewReads {
		read, moved, err := c.viewOnce(ctx, name, args)
		if err != nil || !moved {
			return read, err
		}
	}
	return viewRead{}, clierror.New("SW_VIEW_MOVING", "the "+name+" View changed under every read of its pages; try again")
}

func (c daemonClient) viewOnce(ctx context.Context, name string, args map[string]string) (viewRead, bool, error) {
	var read viewRead
	continuation := ""
	for {
		query := url.Values{"rows": {"1000"}, "bytes": {"1048576"}}
		for k, v := range args {
			if k == "" || v == "" {
				continue
			}
			// Freshness triggers apply only to the initial page; continuation pages read the
			// remaining rows at the same cursor without forcing another refresh.
			if continuation != "" && (k == "max_age" || k == "wait" || k == "freshness") {
				continue
			}
			query.Set(k, v)
		}
		if continuation != "" {
			query.Set("cursor", continuation)
		}
		var page struct {
			Cursor    string                   `json:"cursor"`
			Coverage  []contract.CoverageEntry `json:"coverage"`
			Rows      []json.RawMessage        `json:"rows"`
			Omissions struct {
				Continuation string `json:"continuation"`
			} `json:"omissions"`
		}
		if _, err := c.do(ctx, http.MethodGet, "/v1/views/"+url.PathEscape(name)+"?"+query.Encode(), nil, &page); err != nil {
			return viewRead{}, false, err
		}
		if continuation == "" {
			read.Cursor, read.Coverage = page.Cursor, page.Coverage
		} else if name != "evidence" && page.Cursor != read.Cursor {
			// Evidence artifacts are immutable once written, and forged intentionally appends an
			// audit Decision to the log on each evidence View page read, advancing page.Cursor.
			return viewRead{}, true, nil
		}
		read.Rows = append(read.Rows, page.Rows...)
		if page.Omissions.Continuation == "" || len(page.Rows) == 0 {
			return read, false, nil
		}
		continuation = page.Omissions.Continuation
	}
}

// submit posts a root Intent and returns the Operation it names and whether it is new.
func (c daemonClient) submit(ctx context.Context, in contract.Intent) (contract.Operation, bool, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return contract.Operation{}, false, err
	}
	var op contract.Operation
	status, err := c.do(ctx, http.MethodPost, "/v1/intents", body, &op)
	if err != nil {
		return contract.Operation{}, false, err
	}
	return op, status == http.StatusAccepted, nil
}

// lookup is the Operation a root Intent key names for the calling principal at this
// daemon, and false when the daemon knows no such key.
func (c daemonClient) lookup(ctx context.Context, key string) (contract.Operation, bool, error) {
	var op contract.Operation
	_, err := c.do(ctx, http.MethodGet, "/v1/intents/"+url.PathEscape(key), nil, &op)
	var refused *daemonRefusal
	if errors.As(err, &refused) && refused.status == http.StatusNotFound {
		return contract.Operation{}, false, nil
	}
	return op, err == nil, err
}

func (c daemonClient) operation(ctx context.Context, id string) (contract.Operation, error) {
	var op contract.Operation
	_, err := c.do(ctx, http.MethodGet, "/v1/operations/"+url.PathEscape(id), nil, &op)
	return op, withRefusalOperation(err, id)
}

// registryCursor fetches only the registry View's current cursor using a single
// 1-row read so warm registry caches avoid paginating the entire 8 KiB-capped registry.
func (c daemonClient) registryCursor(ctx context.Context) (string, bool) {
	var page struct {
		Cursor string `json:"cursor"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/v1/views/registry?rows=1", nil, &page); err != nil {
		return "", false
	}
	return page.Cursor, page.Cursor != ""
}

// schemaIn is a capability's input schema digest from the daemon's registry View, read
// on demand per capability (1 page) and cached for the life of the client. A capability
// the View does not list for this principal is unknown-capability.
func (c daemonClient) schemaIn(ctx context.Context, capability string) (string, error) {
	if c.registry.rows == nil {
		c.registry.rows = map[string]string{}
	}
	if digest, ok := c.registry.rows[capability]; ok {
		if digest == "" {
			return "", clierror.New("SW_CAPABILITY_UNKNOWN", "unknown-capability: the daemon's registry lists no "+capability).
				WithHint("Install a swd that serves it with `sw daemon install`.")
		}
		return digest, nil
	}
	read, err := c.viewWithArgs(ctx, "registry", map[string]string{"capability": capability})
	if err != nil {
		return "", err
	}
	for _, raw := range read.Rows {
		var row contract.CapabilityDescriptor
		if err := json.Unmarshal(raw, &row); err != nil {
			return "", fmt.Errorf("a registry View row sw cannot read: %w", err)
		}
		c.registry.rows[row.Capability] = row.SchemaIn
	}
	digest, ok := c.registry.rows[capability]
	if !ok || digest == "" {
		c.registry.rows[capability] = ""
		return "", clierror.New("SW_CAPABILITY_UNKNOWN", "unknown-capability: the daemon's registry lists no "+capability).
			WithHint("Install a swd that serves it with `sw daemon install`.")
	}
	return digest, nil
}

// schema is a capability's schema document by digest.
func (c daemonClient) schema(ctx context.Context, digest string) (contract.SchemaDocument, error) {
	var document contract.SchemaDocument
	_, err := c.do(ctx, http.MethodGet, "/v1/schemas/"+url.PathEscape(digest), nil, &document)
	return document, err
}
