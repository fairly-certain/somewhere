package testconn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/extensions/protocol"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/capability"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
)

// BodyLimit bounds the body the connector reads: what lies past it is never fetched.
const BodyLimit = 1 << 20

// Mode is how the connector behaves: it serves, or it fails one of the ways the isolation
// proof needs.
type Mode string

// The modes.
const (
	// Serve answers every method as the protocol says.
	Serve Mode = "serve"
	// ExitInHello exits with status 3 when the host says hello.
	ExitInHello Mode = "exit-in-hello"
	// Silent says hello and answers probes, and never answers an invocation or a cancel. It
	// says on its standard error which invocation it holds, so a test knows the call took a
	// place.
	Silent Mode = "silent"
	// Flood answers an invocation by writing an endless line to its stdout.
	Flood Mode = "flood"
	// Killed reports progress on an invocation and then kills itself with SIGKILL.
	Killed Mode = "killed"
	// KilledInAsk serves, and kills itself with SIGKILL shortly after an invocation
	// starts, while a confirmed probe's ask waits.
	KilledInAsk Mode = "killed-in-ask"
	// ReachOwner tries to be the daemon's owner (F141): its probe sends GET /v1/daemon with
	// the local API's header through its transport, which the gate dials to the daemon's
	// socket, and answers what came back.
	ReachOwner Mode = "reach-owner"
)

// OwnerPath and OwnerHeader are what ReachOwner asks the daemon's socket for, as the CLI
// asks it.
const (
	OwnerPath   = "/v1/daemon"
	OwnerHeader = "X-Sw-API"
)

// Config is what the connector serves: its manifest, the transport its probe fetches
// through (http.DefaultTransport when nil), its mode and the clock it times a fetch with
// (time.Now when nil).
type Config struct {
	Manifest  capability.Manifest
	Transport http.RoundTripper
	Mode      Mode
	Now       func() time.Time
}

// Run serves the protocol on in and out until the host closes in, returning nil then.
func Run(in io.Reader, out io.Writer, cfg Config) error {
	digest, err := cfg.Manifest.Digest()
	if err != nil {
		return err
	}
	if cfg.Mode == "" {
		cfg.Mode = Serve
	}
	if cfg.Transport == nil {
		cfg.Transport = http.DefaultTransport
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &server{cfg: cfg, digest: digest, out: out, cancels: map[string]context.CancelFunc{}}
	s.conn = protocol.NewConn(in, out, 0, protocol.Handler{Request: s.request, Notify: s.notify})
	err = s.conn.Serve()
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

type server struct {
	cfg    Config
	digest kernel.Digest
	out    io.Writer
	conn   *protocol.Conn

	mu      sync.Mutex
	cancels map[string]context.CancelFunc
}

func (s *server) notify(method string, params json.RawMessage) {
	if method != protocol.MethodCancel || s.cfg.Mode == Silent {
		return
	}
	var p protocol.CancelParams
	if json.Unmarshal(params, &p) != nil {
		return
	}
	s.mu.Lock()
	cancel := s.cancels[p.Operation]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *server) request(ctx context.Context, method string, params json.RawMessage) (any, *protocol.Error) {
	switch method {
	case protocol.MethodHello:
		if s.cfg.Mode == ExitInHello {
			_, _ = fmt.Fprintln(os.Stderr, "forge-testconn: exiting during hello, as its mode says")
			os.Exit(3)
		}
		var p protocol.HelloParams
		if err := json.Unmarshal(params, &p); err != nil || protocol.Version < p.Protocol.Min || protocol.Version > p.Protocol.Max {
			return nil, &protocol.Error{Code: protocol.CodeInvalidParams, Message: fmt.Sprintf("this connector speaks host protocol %d", protocol.Version)}
		}
		var ids []string
		for _, provided := range s.cfg.Manifest.Provides {
			ids = append(ids, provided.Capability)
		}
		return protocol.HelloResult{Protocol: protocol.Version, Bundle: s.digest, Capabilities: ids}, nil
	case protocol.MethodProbe:
		return protocol.ProbeResult{Ready: true}, nil
	case protocol.MethodInvoke:
		var p protocol.InvokeParams
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.Error{Code: protocol.CodeInvalidParams, Message: "the invoke params do not decode: " + err.Error()}
		}
		return s.invoke(ctx, p)
	}
	return nil, &protocol.Error{Code: protocol.CodeMethodNotFound, Message: method + " is not a method this connector serves"}
}

func (s *server) invoke(ctx context.Context, p protocol.InvokeParams) (any, *protocol.Error) {
	if _, ok := s.cfg.Manifest.Capability(p.Capability); !ok {
		return nil, protocol.Failed(kernel.CodeUnknownCapability, "TESTCONN_CAPABILITY", "this connector does not provide "+p.Capability, "")
	}
	progress := func(stage string, completed, total int) {
		_ = s.conn.Notify(protocol.MethodProgress, protocol.ProgressParams{Operation: p.Operation, Stage: stage, Completed: completed, Total: total})
	}
	switch s.cfg.Mode {
	case Silent:
		_, _ = fmt.Fprintf(os.Stderr, "forge-testconn: holds %s and will not answer\n", p.Operation)
		<-make(chan struct{})
	case Flood:
		line := strings.Repeat("x", 64<<10)
		for {
			if _, err := io.WriteString(s.out, line); err != nil {
				return nil, nil
			}
		}
	case Killed:
		progress("fetching", 1, 2)
		time.Sleep(50 * time.Millisecond)
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		<-make(chan struct{})
	case KilledInAsk:
		go func() {
			time.Sleep(100 * time.Millisecond)
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		}()
	case Serve, ExitInHello, ReachOwner:
	}
	ctx, cancel := context.WithDeadline(ctx, p.Deadline)
	defer cancel()
	s.mu.Lock()
	s.cancels[p.Operation] = cancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.cancels, p.Operation)
		s.mu.Unlock()
	}()
	if p.Capability == Confirm {
		return s.confirm(ctx, p, progress)
	}
	return s.probe(ctx, p, progress)
}

// confirm is testconn.http.confirm.v1: an ask for the person's confirmation, then the
// probe's GET. An ask that ends any other way, the Operation cancelled or its deadline
// passed, ends the invocation with nothing fetched, which it says on stderr.
func (s *server) confirm(ctx context.Context, p protocol.InvokeParams, progress func(string, int, int)) (any, *protocol.Error) {
	var a struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(p.Arguments, &a); err != nil {
		return nil, protocol.Failed(kernel.CodeFailed, "TESTCONN_ARGUMENTS", "the arguments do not decode: "+err.Error(), "")
	}
	ask := protocol.AskParams{
		Operation: p.Operation, Kind: "confirm", Subject: "url:" + a.URL, Place: "app", SecretPath: kernel.SecretNone, ExpirySeconds: AskExpiry,
		Purpose: "Confirm that " + Bundle + " may fetch " + a.URL + " once. Answer to fetch it; cancel the Operation to refuse.",
	}
	progress("asking", 0, 2)
	var answer protocol.AskResult
	if err := s.conn.Call(ctx, protocol.MethodAsk, ask, &answer); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "forge-testconn: the ask on %s was refused: %v; nothing was fetched\n", p.Operation, err)
		return nil, protocol.Failed(kernel.CodeFailed, "TESTCONN_ASK", "the ask was refused: "+err.Error(), "")
	}
	if answer.Outcome != protocol.AskAnswered {
		reason := ""
		if answer.Error != nil {
			reason = " (" + answer.Error.Reason + ")"
		}
		_, _ = fmt.Fprintf(os.Stderr, "forge-testconn: the ask %s on %s ended %s%s; nothing was fetched\n", answer.Attempt, p.Operation, answer.Outcome, reason)
		return nil, protocol.Failed(kernel.CodeFailed, "TESTCONN_NOT_CONFIRMED", "the person did not confirm the fetch: the Operation ended "+answer.Outcome, "")
	}
	return s.probe(ctx, p, progress)
}

// probe is testconn.http.probe.v1: a GET of a permitted URL, nothing else.
func (s *server) probe(ctx context.Context, p protocol.InvokeParams, progress func(string, int, int)) (any, *protocol.Error) {
	var a struct {
		URL    string `json:"url"`
		Expect int    `json:"expect_status"`
	}
	if err := json.Unmarshal(p.Arguments, &a); err != nil {
		return nil, protocol.Failed(kernel.CodeFailed, "TESTCONN_ARGUMENTS", "the arguments do not decode: "+err.Error(), "")
	}
	if !slices.Contains(s.cfg.Manifest.Network, a.URL) {
		return nil, protocol.Failed(kernel.CodeFailed, "TESTCONN_NOT_PERMITTED", a.URL+" is not a destination this bundle's manifest permits", "Nothing was fetched.")
	}
	if a.Expect == 0 {
		a.Expect = http.StatusOK
	}
	progress("fetching", 1, 2)
	start := s.cfg.Now()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return nil, protocol.Failed(kernel.CodeFailed, "TESTCONN_ARGUMENTS", err.Error(), "")
	}
	if s.cfg.Mode == ReachOwner {
		request.URL.Path = OwnerPath
		request.Header.Set(OwnerHeader, "1")
	}
	client := &http.Client{Transport: s.cfg.Transport, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if !slices.Contains(s.cfg.Manifest.Network, r.URL.String()) {
			return errors.New("a redirect to " + r.URL.String() + ", which the manifest does not permit")
		}
		return nil
	}}
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, protocol.Failed(kernel.CodeFailed, "TESTCONN_CANCELLED", "the fetch stopped: "+ctx.Err().Error(), "")
		}
		return nil, protocol.Failed(kernel.CodeFailed, "TESTCONN_FETCH", "the fetch failed: "+err.Error(), "Check that the work VPN is connected.")
	}
	defer func() { _ = response.Body.Close() }()
	progress("reading", 2, 2)
	body, err := io.ReadAll(io.LimitReader(response.Body, BodyLimit))
	if err != nil {
		return nil, protocol.Failed(kernel.CodeFailed, "TESTCONN_FETCH", "reading the body failed: "+err.Error(), "")
	}
	elapsed := s.cfg.Now().Sub(start).Milliseconds()
	data, _ := json.Marshal(map[string]any{"status": response.StatusCode, "matched": response.StatusCode == a.Expect, "elapsed_ms": elapsed})
	return protocol.InvokeResult{
		Data: data, Spill: map[string]string{"body": string(body)},
		Summary: fmt.Sprintf("%s answered %d in %d ms.", a.URL, response.StatusCode, elapsed),
	}, nil
}
