package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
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

// Default HTTP client timeouts for local Unix-socket RPCs to swd.
// Non-streaming RPCs/views enforce daemonRequestTimeout per request (extended when
// a view query passes wait=<seconds>); SSE and raw-output streams omit the total
// request timeout and rely on daemonResponseHeaderTimeout for initial headers.
// Tests may shorten these package vars and restore them via t.Cleanup.
var (
	daemonDialTimeout           = 5 * time.Second
	daemonResponseHeaderTimeout = 20 * time.Second
	daemonRequestTimeout        = 15 * time.Second
)

// daemonClient reaches forged on its Unix socket. registry holds the registry View's input
// schema digests by capability once read, for the client's life; skew tracks the daemon's
// advertised API range so a version-skew sync notice is emitted at most once to stderr.
type daemonClient struct {
	socket         string
	http           *http.Client
	retry          time.Duration
	requestTimeout time.Duration
	writeIntent    bool
	registry       *registryRows
	auth           *daemonAuthorityCache
	schemaCache    *clientSchemaCacheState
	errOut         io.Writer
	skew           *daemonSkewState
	contextName    string
	// rawResults leaves a settled Result as the journal records it; see withRawResults.
	rawResults bool
	// headers are extra request headers every request carries; see withHeaders.
	headers http.Header
}

type registryRows struct {
	mu   sync.Mutex
	rows map[string]string
}

type daemonAuthorityCache struct {
	mu    sync.Mutex
	value string
}

type clientSchemaCacheFile struct {
	Socket    string                    `json:"socket"`
	Context   string                    `json:"context,omitempty"`
	Authority string                    `json:"authority"`
	Epoch     int64                     `json:"epoch"`
	Digests   map[string]string         `json:"digests"`
	Schemas   map[string]map[string]any `json:"schemas"`
}

type clientSchemaCacheState struct {
	mu        sync.Mutex
	dir       string
	authority string
	epoch     int64
	loadedKey string
	digests   map[string]string
	schemas   map[string]map[string]any
}

func clientSchemaCachePath(dir, socket, contextName string) string {
	dir = strings.TrimSpace(dir)
	socket = strings.TrimSpace(socket)
	if dir == "" || socket == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(socket + "\x00" + strings.TrimSpace(contextName)))
	return filepath.Join(dir, "schema-cache-"+hex.EncodeToString(sum[:8])+".json")
}

type daemonSkewState struct {
	mu      sync.Mutex
	checked bool
	warned  bool
	last    contract.VersionSkew
}

func newDaemonClient(socket string) daemonClient {
	dialTimeout := daemonDialTimeout
	headerTimeout := daemonResponseHeaderTimeout
	return daemonClient{
		socket:         socket,
		retry:          daemonRetryWait,
		requestTimeout: daemonRequestTimeout,
		registry:       &registryRows{},
		auth:           &daemonAuthorityCache{},
		schemaCache:    &clientSchemaCacheState{},
		errOut:         os.Stderr,
		skew:           &daemonSkewState{},
		http: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "unix", socket)
			},
			ResponseHeaderTimeout: headerTimeout,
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

func (c daemonClient) withSchemaCacheDir(dir string) daemonClient {
	if c.schemaCache != nil {
		c.schemaCache.mu.Lock()
		c.schemaCache.dir = strings.TrimSpace(dir)
		c.schemaCache.mu.Unlock()
	}
	return c
}

// withRequestTimeout returns a copy of the client whose request and response-header
// deadlines both honor d (while still respecting parent context cancellation).
func (c daemonClient) withRequestTimeout(d time.Duration) (daemonClient, func()) {
	if d <= 0 {
		return c, func() {}
	}
	c.requestTimeout = d
	if c.http != nil {
		if tr, ok := c.http.Transport.(*http.Transport); ok {
			cloned := tr.Clone()
			cloned.ResponseHeaderTimeout = d
			c.http = &http.Client{Transport: cloned}
			return c, cloned.CloseIdleConnections
		}
	}
	return c, func() {}
}

// withoutHeaderTimeout returns a copy of the client that waits for an answer as long as its
// context lets it, for a request swd holds on purpose.
func (c daemonClient) withoutHeaderTimeout() (daemonClient, func()) {
	if c.http != nil {
		if tr, ok := c.http.Transport.(*http.Transport); ok {
			cloned := tr.Clone()
			cloned.ResponseHeaderTimeout = 0
			c.http = &http.Client{Transport: cloned}
			return c, cloned.CloseIdleConnections
		}
	}
	return c, func() {}
}

// withHeaders returns a copy of the client whose every request also carries headers, such
// as a delegated run's Sw-Delegation and Sw-Device-Scope. The API and Context headers the
// client sets itself are not overridden.
func (c daemonClient) withHeaders(headers http.Header) daemonClient {
	merged := c.headers.Clone()
	if merged == nil {
		merged = http.Header{}
	}
	for key, values := range headers {
		for _, value := range values {
			merged.Add(key, value)
		}
	}
	c.headers = merged
	return c
}

// withWriteIntent returns a copy of the client that preserves write-safe
// daemon-unavailable hints even on pre-flight GET requests (authority, lookup,
// schema negotiation, or machine resolution) executed as part of a write command.
func (c daemonClient) withWriteIntent() daemonClient {
	c.writeIntent = true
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
	status       int
	operation    string
	detail       contract.ErrorDetail
	retryable    bool
	retryAfterMs int64
}

func decodeDaemonRefusal(status int, operation string, data []byte, header http.Header) (daemonRefusal, bool) {
	var refused contract.ErrorResponse
	if err := json.Unmarshal(data, &refused); err != nil || refused.Error.Message == "" {
		return daemonRefusal{}, false
	}
	r := daemonRefusal{
		status:    status,
		operation: operation,
		detail:    refused.Error,
	}
	var meta struct {
		Error struct {
			Retryable    *bool  `json:"retryable"`
			RetryAfterMs *int64 `json:"retry_after_ms"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &meta) == nil {
		if meta.Error.Retryable != nil {
			r.retryable = *meta.Error.Retryable
		}
		if meta.Error.RetryAfterMs != nil && *meta.Error.RetryAfterMs > 0 {
			r.retryAfterMs = *meta.Error.RetryAfterMs
		}
	}
	if r.retryAfterMs == 0 && header != nil {
		if raw := strings.TrimSpace(header.Get("Retry-After")); raw != "" {
			if secs, err := strconv.ParseInt(raw, 10, 64); err == nil && secs > 0 {
				r.retryAfterMs = secs * 1000
			}
		}
	}
	if !r.retryable && (status == http.StatusServiceUnavailable || status == http.StatusTooManyRequests ||
		refused.Error.Code == contract.ErrorCodeAuthorityUnavailable) {
		r.retryable = true
	}
	return r, true
}

// asKernelError converts the daemon refusal to a typed kernel.Error carrying retry metadata.
func (e *daemonRefusal) asKernelError() *kernel.Error {
	out := &kernel.Error{
		Code:         kernel.ErrorCode(e.detail.Code),
		Reason:       e.reason(),
		Message:      e.detail.Message,
		Retryable:    e.retryable,
		RetryAfterMs: e.retryAfterMs,
	}
	if e.detail.Hint != nil {
		out.Hint = *e.detail.Hint
	}
	return out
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

var (
	operationIDTokenPattern = regexp.MustCompile(`\bop_[0-9A-HJKMNP-TV-Z]{26}\b`)
	contextOwnerPattern     = regexp.MustCompile(`owned by context "([a-z][a-z0-9-]{0,62})"`)
)

func outcomeUnknownHint(opID string) string {
	if opID != "" {
		return fmt.Sprintf("Do not retry under a new key. Inspect the operation with 'sw operation follow %s', check pending ownership with 'sw ownership' (resolve with 'sw ownership resolve ...'), and refresh live machine state with 'sw machine list --fresh'.", opID)
	}
	return "Do not retry under a new key. Check pending ownership with 'sw ownership' (resolve with 'sw ownership resolve ...') and refresh live machine state with 'sw machine list --fresh'."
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
	isOutcomeUnknown := code == "SW_OUTCOME_UNKNOWN" || e.detail.Code == contract.ErrorCodeOutcomeUnknown
	opID := e.operationID()
	if opID == "" && isOutcomeUnknown {
		if match := operationIDTokenPattern.FindString(e.detail.Message); match != "" {
			opID = match
		}
	}
	if opID != "" {
		out = out.WithOperation(opID)
	}
	switch {
	case isOutcomeUnknown:
		out = out.WithHint(outcomeUnknownHint(opID))
		if opID != "" {
			out = out.WithNextCommand("sw operation follow " + opID)
		}
	case code == "SW_CONTEXT_BOUNDARY_VIOLATION":
		hint := ""
		if e.detail.Hint != nil {
			hint = *e.detail.Hint
		}
		if m := contextOwnerPattern.FindStringSubmatch(e.detail.Message); len(m) == 2 {
			out = out.WithNextCommand("sw context use " + m[1])
			if !strings.Contains(hint, "--context") {
				hint = fmt.Sprintf("Re-run with --context %s (or switch with 'sw context use %s').", m[1], m[1])
			}
		}
		if hint != "" {
			out = out.WithHint(hint)
		}
	default:
		if e.detail.Hint != nil {
			out = out.WithHint(*e.detail.Hint)
		}
	}
	return out
}

func errDaemonNotInstalled(socket string) error {
	return clierror.New("SW_DAEMON_NOT_INSTALLED", "swd is not installed: nothing listens on "+socket).
		WithHint("Run `sw daemon install`; the init system then starts swd on the first connection.")
}

// unreachable reports a request that did not reach the daemon (write-safe hint by default).
func (c daemonClient) unreachable(err error) error {
	return c.unreachableForMethod("", err)
}

// unreachableForMethod reports a request that did not reach the daemon, tailoring the hint
// for read-only GET calls versus write calls (or pre-flight GETs within a write command)
// that take an Intent key.
func (c daemonClient) unreachableForMethod(method string, err error) error {
	c.invalidateAuthority()
	if _, statErr := os.Stat(c.socket); errors.Is(statErr, os.ErrNotExist) {
		return errDaemonNotInstalled(c.socket)
	}
	hint := daemonUnavailableHint
	if method == http.MethodGet && !c.writeIntent {
		hint = daemonUnavailableReadHint
	}
	return clierror.New("SW_DAEMON_UNAVAILABLE", "swd is not answering on "+c.socket).WithCause(err).
		WithHint(hint)
}

// daemonUnavailableHint is the next action after a write request swd did not answer: the
// next connection starts swd again, and the same call with the same Intent key reads
// the Operation it may already have accepted, so a retry is safe and comes first.
const daemonUnavailableHint = "Send the same call again with the same Intent key (the same --key, or the same tool arguments over MCP): " +
	"the next connection starts swd again, and the retry reads the Operation it may already have accepted instead of starting another. " +
	"Only if the retry fails the same way, run `sw daemon status`: it names the log that says why swd stopped."

// daemonUnavailableReadHint is the next action after a read-only request swd did not answer.
const daemonUnavailableReadHint = "Run the command again: the next connection starts swd automatically. " +
	"Only if the retry fails the same way, run `sw daemon status`: it names the log that says why swd stopped."

// send is one request with the API header. A request that never reached the daemon is
// SW_DAEMON_NOT_INSTALLED or SW_DAEMON_UNAVAILABLE, wrapping the dial error.
func (c daemonClient) send(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	return c.sendWithParent(ctx, ctx, method, path, body)
}

func (c daemonClient) sendWithParent(parentCtx, reqCtx context.Context, method, path string, body []byte) (*http.Response, error) {
	if c.http == nil {
		return nil, clierror.New("SW_DAEMON_UNAVAILABLE", "swd client is not initialized")
	}
	var reader io.Reader = http.NoBody
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(reqCtx, method, "http://forged"+path, reader) // #nosec G704 -- Unix-socket client bound strictly to local swd socket.
	if err != nil {
		return nil, err
	}
	for key, values := range c.headers {
		for _, value := range values {
			request.Header.Add(key, value)
		}
	}
	request.Header.Set(contract.APIHeader, "1")
	if c.contextName != "" && c.contextName != "default" && !requestHasContextSelector(path) {
		request.Header.Set(contextHTTPHeader, c.contextName)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request) // #nosec G704 -- Unix-socket transport ignores host and dials c.socket exclusively.
	if err != nil {
		if ctxErr := parentCtx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, c.unreachableForMethod(method, err)
	}
	return response, nil
}

// requestHasContextSelector reports whether path already carries an explicit context or
// all_contexts query selector so sendWithParent never adds a conflicting X-Sw-Context header.
func requestHasContextSelector(path string) bool {
	_, rawQuery, ok := strings.Cut(path, "?")
	if !ok || rawQuery == "" {
		return false
	}
	for rawQuery != "" {
		var part string
		part, rawQuery, _ = strings.Cut(rawQuery, "&")
		key, _, _ := strings.Cut(part, "=")
		if key == "context" || key == "all_contexts" {
			return true
		}
	}
	return false
}

func requestTimeoutForPath(base time.Duration, path string) time.Duration {
	if base <= 0 {
		return 0
	}
	if _, rawQuery, ok := strings.Cut(path, "?"); ok {
		if values, err := url.ParseQuery(rawQuery); err == nil {
			if rawWait := strings.TrimSpace(values.Get("wait")); rawWait != "" {
				if secs, err := strconv.Atoi(rawWait); err == nil && secs > 0 {
					needed := time.Duration(secs)*time.Second + 10*time.Second
					if needed > base {
						return needed
					}
				}
			}
		}
	}
	return base
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

const (
	safeReadMaxRetries       = 2
	safeReadMaxRetryAfterCap = time.Second
)

// safeReadInitialBackoff is the first wait before a safe read retries, doubling after.
// Tests may shorten it and restore it via t.Cleanup.
var safeReadInitialBackoff = 100 * time.Millisecond

func isTransientSafeReadErr(err error) (bool, time.Duration) {
	if isTimeoutErr(err) {
		return false, 0
	}
	var typed *clierror.Error
	if errors.As(err, &typed) && typed.Code == "SW_DAEMON_UNAVAILABLE" {
		return true, 0
	}
	var refused *daemonRefusal
	if errors.As(err, &refused) && refused.retryable {
		var delay time.Duration
		if refused.retryAfterMs > 0 {
			delay = min(time.Duration(refused.retryAfterMs)*time.Millisecond, safeReadMaxRetryAfterCap)
		}
		return true, delay
	}
	return false, 0
}

// do is one request and its JSON answer decoded into out, and returns its status. Any
// status but 200 and 202 is the daemon's refusal. Safe read calls (GET) auto-retry briefly
// on transient daemon-unavailable/restart or retryable refusal errors.
func (c daemonClient) do(ctx context.Context, method, path string, body []byte, out any) (int, error) {
	maxAttempts := 1
	if method == http.MethodGet && c.retry > 0 {
		maxAttempts = 1 + safeReadMaxRetries
	}
	backoff := safeReadInitialBackoff
	for attempt := 0; attempt < maxAttempts; attempt++ {
		status, err := c.doOnce(ctx, method, path, body, out)
		if err == nil {
			return status, nil
		}
		if attempt+1 >= maxAttempts {
			return status, err
		}
		retryable, hintedDelay := isTransientSafeReadErr(err)
		if !retryable {
			return status, err
		}
		wait := backoff
		if hintedDelay > 0 {
			wait = hintedDelay
		}
		if c.retry > 0 && wait > c.retry {
			wait = c.retry
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(wait):
		}
		backoff = min(backoff*2, safeReadMaxRetryAfterCap)
	}
	return 0, nil
}

func (c daemonClient) doOnce(ctx context.Context, method, path string, body []byte, out any) (int, error) {
	reqCtx := ctx
	if timeout := requestTimeoutForPath(c.requestTimeout, path); timeout > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	response, err := c.sendWithParent(ctx, reqCtx, method, path, body)
	if err != nil {
		return 0, err
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return response.StatusCode, ctxErr
		}
		return response.StatusCode, c.unreachableForMethod(method, err)
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusAccepted {
		if refused, ok := decodeDaemonRefusal(response.StatusCode, "", data, response.Header); ok {
			return response.StatusCode, &refused
		}
		return response.StatusCode, fmt.Errorf("swd answered %s %s with %d: %s", method, path, response.StatusCode, bytes.TrimSpace(data))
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

func (c daemonClient) invalidateAuthority() {
	if c.auth == nil {
		return
	}
	c.auth.mu.Lock()
	c.auth.value = ""
	c.auth.mu.Unlock()
}

// authority is the ID of the daemon answering on the socket, cached on the client
// until invalidated by a transport error or explicit reconnect check.
func (c daemonClient) authority(ctx context.Context) (string, error) {
	if c.auth != nil {
		c.auth.mu.Lock()
		cached := c.auth.value
		c.auth.mu.Unlock()
		if cached != "" {
			return cached, nil
		}
	}
	return c.freshAuthority(ctx)
}

// freshAuthority always queries GET /v1/daemon and refreshes the cached authority
// and epoch-scoped on-disk schema cache.
func (c daemonClient) freshAuthority(ctx context.Context) (string, error) {
	c.invalidateAuthority()
	var view struct {
		Cursor    string             `json:"cursor"`
		Arguments map[string]string  `json:"arguments"`
		Rows      []kernel.LatestRow `json:"rows"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/v1/daemon", nil, &view); err != nil {
		return "", err
	}
	authority := view.Arguments["daemon"]
	if authority == "" {
		return "", errors.New("the daemon View names no daemon")
	}
	epoch := cursorEpoch(view.Cursor)
	if epoch == 0 {
		for _, latest := range view.Rows {
			var row kernel.DaemonRow
			if json.Unmarshal(latest.Current, &row) == nil && row.Epoch > 0 {
				epoch = row.Epoch
				break
			}
		}
	}
	if c.auth != nil {
		c.auth.mu.Lock()
		c.auth.value = authority
		c.auth.mu.Unlock()
	}
	c.syncSchemaCache(authority, epoch)
	return authority, nil
}

func (c daemonClient) syncSchemaCache(authority string, epoch int64) {
	if c.schemaCache == nil {
		return
	}
	c.schemaCache.mu.Lock()
	dir := c.schemaCache.dir
	prevAuthority := c.schemaCache.authority
	prevEpoch := c.schemaCache.epoch
	prevLoadedKey := c.schemaCache.loadedKey
	path := clientSchemaCachePath(dir, c.socket, c.contextName)
	c.schemaCache.authority = authority
	c.schemaCache.epoch = epoch
	if prevAuthority != "" && (prevAuthority != authority || prevEpoch != epoch) {
		c.schemaCache.digests = nil
	}
	c.schemaCache.mu.Unlock()

	if prevAuthority != "" && (prevAuthority != authority || prevEpoch != epoch) && c.registry != nil {
		c.registry.mu.Lock()
		clear(c.registry.rows)
		c.registry.mu.Unlock()
	}
	if path == "" || prevLoadedKey == path+"|"+authority+"|"+strconv.FormatInt(epoch, 10) {
		return
	}

	var file clientSchemaCacheFile
	if data, err := os.ReadFile(filepath.Clean(path)); err == nil {
		_ = json.Unmarshal(data, &file)
	}
	sameScope := file.Socket == c.socket && file.Context == c.contextName

	c.schemaCache.mu.Lock()
	c.schemaCache.loadedKey = path + "|" + authority + "|" + strconv.FormatInt(epoch, 10)
	if c.schemaCache.schemas == nil {
		c.schemaCache.schemas = map[string]map[string]any{}
	}
	if sameScope {
		for digest, schema := range file.Schemas {
			if digest == "" || schema == nil {
				continue
			}
			sum, err := kernel.DigestOf(schema)
			if err != nil || string(sum) != digest {
				continue
			}
			c.schemaCache.schemas[digest] = schema
		}
	}
	var warmDigests map[string]string
	if sameScope && epoch > 0 && file.Authority == authority && file.Epoch == epoch && len(file.Digests) > 0 {
		if c.schemaCache.digests == nil {
			c.schemaCache.digests = map[string]string{}
		}
		maps.Copy(c.schemaCache.digests, file.Digests)
		warmDigests = maps.Clone(c.schemaCache.digests)
	}
	c.schemaCache.mu.Unlock()

	if len(warmDigests) > 0 && c.registry != nil {
		c.registry.mu.Lock()
		if c.registry.rows == nil {
			c.registry.rows = map[string]string{}
		}
		for capName, digest := range warmDigests {
			if capName != "" && digest != "" {
				c.registry.rows[capName] = digest
			}
		}
		c.registry.mu.Unlock()
	}
}

func (c daemonClient) updateSchemaCacheFile(apply func(*clientSchemaCacheFile) bool) {
	if c.schemaCache == nil {
		return
	}
	c.schemaCache.mu.Lock()
	path := clientSchemaCachePath(c.schemaCache.dir, c.socket, c.contextName)
	authority := c.schemaCache.authority
	epoch := c.schemaCache.epoch
	c.schemaCache.mu.Unlock()
	if path == "" || authority == "" || epoch <= 0 {
		return
	}
	unlock, err := lockSchemaCacheFile(path + ".lock")
	if err != nil {
		return
	}
	defer unlock()

	var file clientSchemaCacheFile
	if data, err := os.ReadFile(filepath.Clean(path)); err == nil {
		_ = json.Unmarshal(data, &file)
	}
	sameScope := file.Socket == c.socket && file.Context == c.contextName
	sameEpoch := sameScope && file.Authority == authority && file.Epoch == epoch
	if !sameScope {
		file = clientSchemaCacheFile{
			Socket:    c.socket,
			Context:   c.contextName,
			Authority: authority,
			Epoch:     epoch,
			Digests:   map[string]string{},
			Schemas:   map[string]map[string]any{},
		}
	} else if !sameEpoch {
		if file.Authority == authority && file.Epoch > epoch {
			return
		}
		file.Authority = authority
		file.Epoch = epoch
		file.Digests = map[string]string{}
	}
	if file.Digests == nil {
		file.Digests = map[string]string{}
	}
	if file.Schemas == nil {
		file.Schemas = map[string]map[string]any{}
	}
	if !apply(&file) {
		return
	}
	if data, err := json.Marshal(file); err == nil {
		_ = atomicfile.Write(path, append(data, '\n'), 0o600, 0o700)
	}
}

func (c daemonClient) recordCapabilityDigest(capability, digest string) {
	if c.schemaCache == nil || capability == "" || digest == "" {
		return
	}
	c.schemaCache.mu.Lock()
	if c.schemaCache.digests == nil {
		c.schemaCache.digests = map[string]string{}
	}
	changed := c.schemaCache.digests[capability] != digest
	c.schemaCache.digests[capability] = digest
	c.schemaCache.mu.Unlock()
	if changed {
		c.updateSchemaCacheFile(func(file *clientSchemaCacheFile) bool {
			if file.Digests[capability] == digest {
				return false
			}
			file.Digests[capability] = digest
			return true
		})
	}
}

func (c daemonClient) invalidateCapabilitySchema(capability, rejectedDigest string) {
	if c.registry != nil {
		c.registry.mu.Lock()
		if rejectedDigest == "" || c.registry.rows[capability] == rejectedDigest {
			delete(c.registry.rows, capability)
		}
		c.registry.mu.Unlock()
	}
	if c.schemaCache != nil {
		c.schemaCache.mu.Lock()
		if rejectedDigest == "" || c.schemaCache.digests[capability] == rejectedDigest {
			delete(c.schemaCache.digests, capability)
		}
		c.schemaCache.mu.Unlock()
		c.updateSchemaCacheFile(func(file *clientSchemaCacheFile) bool {
			cur, ok := file.Digests[capability]
			if !ok {
				return false
			}
			if rejectedDigest != "" && cur != rejectedDigest {
				return false
			}
			delete(file.Digests, capability)
			return true
		})
	}
}

// viewRead is a whole View: its log position, its coverage and every row.
type viewRead struct {
	Cursor       string
	Coverage     []contract.CoverageEntry
	Rows         []json.RawMessage
	OmittedRows  int
	OmittedBytes int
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

// viewPageWithArgs reads at most one bounded page of the named View without following
// continuation cursors, so callers inspecting filtered slices never trigger unbounded
// multi-page scans.
func (c daemonClient) viewPageWithArgs(ctx context.Context, name string, args map[string]string, maxRows int) (viewRead, error) {
	if maxRows <= 0 {
		maxRows = 200
	}
	query := url.Values{"rows": {strconv.Itoa(maxRows)}, "bytes": {"262144"}}
	for k, v := range args {
		if k == "" || v == "" {
			continue
		}
		query.Set(k, v)
	}
	var page struct {
		Cursor    string                   `json:"cursor"`
		Coverage  []contract.CoverageEntry `json:"coverage"`
		Rows      []json.RawMessage        `json:"rows"`
		Omissions struct {
			Rows  int `json:"rows"`
			Bytes int `json:"bytes"`
		} `json:"omissions"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/v1/views/"+url.PathEscape(name)+"?"+query.Encode(), nil, &page); err != nil {
		return viewRead{}, err
	}
	return viewRead{
		Cursor:       page.Cursor,
		Coverage:     page.Coverage,
		Rows:         page.Rows,
		OmittedRows:  page.Omissions.Rows,
		OmittedBytes: page.Omissions.Bytes,
	}, nil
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
	status, err := c.do(ctx, http.MethodPost, c.withHydrateQuery("/v1/intents"), body, &op)
	if err != nil {
		return contract.Operation{}, false, err
	}
	return op, status == http.StatusAccepted, nil
}

// lookup is the Operation a root Intent key names for the calling principal at this
// daemon, and false when the daemon knows no such key.
func (c daemonClient) lookup(ctx context.Context, key string) (contract.Operation, bool, error) {
	var op contract.Operation
	_, err := c.do(ctx, http.MethodGet, c.withHydrateQuery("/v1/intents/"+url.PathEscape(key)), nil, &op)
	var refused *daemonRefusal
	if errors.As(err, &refused) && refused.status == http.StatusNotFound {
		return contract.Operation{}, false, nil
	}
	return op, err == nil, err
}

// defaultHydrateMaxBytes asks swd to inline retained verb outputs up to 4 MiB on the
// server, collapsing spilled-output fetches into one round-trip while staying well inside
// doOnce's 8 MiB response body cap.
const defaultHydrateMaxBytes = 4 << 20

func (c daemonClient) withHydrateQuery(path string) string {
	if c.rawResults {
		return path
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + "hydrate_max_bytes=" + strconv.Itoa(defaultHydrateMaxBytes)
}

func (c daemonClient) operation(ctx context.Context, id string) (contract.Operation, error) {
	var op contract.Operation
	_, err := c.do(ctx, http.MethodGet, c.withHydrateQuery("/v1/operations/"+url.PathEscape(id)), nil, &op)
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
	digest, _, err := c.schemaInSource(ctx, capability)
	return digest, err
}

// schemaInSource returns a capability's input schema digest and whether it came from
// the in-memory/on-disk cache rather than a fresh registry View fetch.
func (c daemonClient) schemaInSource(ctx context.Context, capability string) (string, bool, error) {
	c.registry.mu.Lock()
	if c.registry.rows == nil {
		c.registry.rows = map[string]string{}
	}
	digest, ok := c.registry.rows[capability]
	c.registry.mu.Unlock()
	if ok {
		if digest == "" {
			return "", true, clierror.New("SW_CAPABILITY_UNKNOWN", "unknown-capability: the daemon's registry lists no "+capability).
				WithHint("Install a swd that serves it with `sw daemon install`.")
		}
		return digest, true, nil
	}
	read, err := c.viewWithArgs(ctx, "registry", map[string]string{"capability": capability})
	if err != nil {
		return "", false, err
	}
	c.registry.mu.Lock()
	for _, raw := range read.Rows {
		var row contract.CapabilityDescriptor
		if err := json.Unmarshal(raw, &row); err != nil {
			c.registry.mu.Unlock()
			return "", false, fmt.Errorf("a registry View row sw cannot read: %w", err)
		}
		c.registry.rows[row.Capability] = row.SchemaIn
	}
	digest, ok = c.registry.rows[capability]
	if !ok || digest == "" {
		c.registry.rows[capability] = ""
		c.registry.mu.Unlock()
		return "", false, clierror.New("SW_CAPABILITY_UNKNOWN", "unknown-capability: the daemon's registry lists no "+capability).
			WithHint("Install a swd that serves it with `sw daemon install`.")
	}
	c.registry.mu.Unlock()
	c.recordCapabilityDigest(capability, digest)
	return digest, false, nil
}

// schema is a capability's schema document by digest.
func (c daemonClient) schema(ctx context.Context, digest string) (contract.SchemaDocument, error) {
	var document contract.SchemaDocument
	_, err := c.do(ctx, http.MethodGet, "/v1/schemas/"+url.PathEscape(digest), nil, &document)
	return document, err
}

// schemaVerified returns the content-addressed schema document for digest, reusing
// a previously SHA-256-verified entry from memory or the on-disk schema cache.
func (c daemonClient) schemaVerified(ctx context.Context, digest string) (contract.SchemaDocument, bool, error) {
	if c.schemaCache != nil && digest != "" {
		c.schemaCache.mu.Lock()
		cached, ok := c.schemaCache.schemas[digest]
		c.schemaCache.mu.Unlock()
		if ok && cached != nil {
			return contract.SchemaDocument{Digest: digest, Schema: cached}, true, nil
		}
	}
	document, err := c.schema(ctx, digest)
	if err != nil {
		return contract.SchemaDocument{}, false, err
	}
	sum, err := kernel.DigestOf(document.Schema)
	if err != nil {
		return contract.SchemaDocument{}, false, err
	}
	if document.Digest != digest || string(sum) != digest {
		return document, false, nil
	}
	if c.schemaCache != nil && digest != "" {
		c.schemaCache.mu.Lock()
		if c.schemaCache.schemas == nil {
			c.schemaCache.schemas = map[string]map[string]any{}
		}
		c.schemaCache.schemas[digest] = document.Schema
		c.schemaCache.mu.Unlock()
		c.updateSchemaCacheFile(func(file *clientSchemaCacheFile) bool {
			if _, ok := file.Schemas[digest]; ok {
				return false
			}
			file.Schemas[digest] = document.Schema
			return true
		})
	}
	return document, true, nil
}
