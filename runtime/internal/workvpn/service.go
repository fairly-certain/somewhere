package workvpn

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

// Status separates a connected tunnel from client-side proof of a work operation.
type Status struct {
	Protocol   int    `json:"protocol"`
	Desired    bool   `json:"desired_connected"`
	State      string `json:"state"`
	AttemptID  string `json:"attempt_id,omitempty"`
	Problem    string `json:"problem,omitempty"`
	WorkAccess string `json:"work_access"`
}

// Connected reports whether the tunnel is up.
func (s Status) Connected() bool { return s.State == "connected" }

// StateOff is the state of a gateway the person turned off: the tunnel is stopped, it
// does not reconnect, and a native gateway answers work names as public DNS does.
const StateOff = "off"

// Off reports whether the person turned the gateway off.
func (s Status) Off() bool { return s.State == StateOff }

// NeedsLogin reports whether the tunnel waits on the person: a code to enter, a code the
// server refused, or a session that must be renewed by hand. Nothing but the person's
// sign-in moves it on.
func (s Status) NeedsLogin() bool {
	switch s.State {
	case "needs-code", "authentication-failed", "manual-renewal-required":
		return true
	}
	return false
}

// StaleAttempt is the gateway's answer to a code for a request that is no longer current.
// It crosses the control protocol as text, so callers match it exactly.
const StaleAttempt = "authentication request is stale; refresh status before entering a fresh code"

// ErrControlServiceUnavailable is returned when the local gateway control socket cannot be reached.
var ErrControlServiceUnavailable = errors.New("gateway control service unavailable")

// Request is the transport-independent service command. Codes are transient request data.
type Request struct {
	Protocol  int    `json:"protocol"`
	Action    string `json:"action"`
	AttemptID string `json:"attempt_id,omitempty"`
	Code      string `json:"code,omitempty"`
}

// Engine starts OpenVPN for a Service, which then owns the management connection.
type Engine interface {
	// Open starts OpenVPN, held with --management-hold and --management-query-passwords,
	// and returns its management connection. exited closes once OpenVPN has stopped,
	// whether it exited by itself or because ctx ended.
	Open(ctx context.Context) (management net.Conn, exited <-chan struct{}, err error)
	// Connected runs each time the tunnel connects, before the status says so. An error
	// ends the session.
	Connected(ctx context.Context) error
}

// Disconnector is an optional Engine extension invoked whenever the tunnel leaves the
// connected state (restart, reconnecting, needs-code, exit, or auth failure), so the
// engine can clear any bound tunnel interface immediately.
type Disconnector interface {
	Disconnected()
}

// Service is the only owner of the OpenVPN management connection and connection intent.
type Service struct {
	mu         sync.Mutex
	op         sync.Mutex
	config     Config
	engine     Engine
	intent     string
	status     Status
	off        bool
	management net.Conn
	cancel     context.CancelFunc
	done       chan struct{}
}

// NewService returns a disconnected service that runs OpenVPN through engine and keeps
// the connection intent in the intent file.
func NewService(c Config, engine Engine, intent string) *Service {
	return &Service{config: c, engine: engine, intent: intent, status: Status{Protocol: Protocol, State: "disconnected", WorkAccess: "not-verified"}}
}

func newService(c Config) *Service {
	return NewService(c, processEngine{runner: runner.ExecRunner{}}, StateDirectory+"/intent.json")
}

func (s *Service) snapshot() Status { s.mu.Lock(); defer s.mu.Unlock(); return s.status }

// Snapshot returns the current status.
func (s *Service) Snapshot() Status { return s.snapshot() }

// Off reports whether the person turned the gateway off.
func (s *Service) Off() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.off }

// savedIntent is the intent file: whether to connect, and whether the person turned the
// gateway off, which keeps it from connecting until they turn it on.
type savedIntent struct {
	Connect bool `json:"connect"`
	Off     bool `json:"off,omitempty"`
}

func (s *Service) saveIntent(connect bool) error {
	data, err := json.Marshal(savedIntent{Connect: connect, Off: s.off})
	if err != nil {
		return err
	}
	return atomicfile.Write(s.intent, data, 0o600, 0o700)
}

func (s *Service) start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		return nil
	}
	if err := s.saveIntent(true); err != nil {
		return fmt.Errorf("cannot persist VPN connection intent: %w", err)
	}
	s.status.Desired = true
	s.status.State = "connecting"
	s.status.Problem = ""
	s.status.AttemptID = ""
	child, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s.cancel = cancel
	s.done = make(chan struct{})
	go s.run(child)
	return nil
}

func (s *Service) notifyDisconnected() {
	if d, ok := s.engine.(Disconnector); ok {
		d.Disconnected()
	}
}

// Restart asks a running OpenVPN to start its session again, which needs a fresh code.
// A gateway on a laptop uses it on wake, because the work VPN drops every session
// across a sleep, so the code is asked for at once rather than after the keepalive.
func (s *Service) Restart() error {
	s.mu.Lock()
	if s.management == nil || !s.status.Desired {
		s.mu.Unlock()
		return errors.New("the work VPN is not running")
	}
	if err := s.management.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		s.mu.Unlock()
		return err
	}
	_, err := fmt.Fprint(s.management, "signal SIGUSR1\n")
	s.mu.Unlock()
	if err == nil {
		s.notifyDisconnected()
	}
	return err
}

func (s *Service) stop() error {
	s.mu.Lock()
	if err := s.saveIntent(false); err != nil {
		s.mu.Unlock()
		return fmt.Errorf("cannot persist VPN disconnection intent: %w", err)
	}
	s.status.Desired = false
	s.status.AttemptID = ""
	done := s.done
	if s.management != nil {
		_ = s.management.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, _ = fmt.Fprint(s.management, "signal SIGTERM\n")
	}
	cancel := s.cancel
	s.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			if cancel != nil {
				cancel()
			}
			<-done
		}
	}
	s.mu.Lock()
	s.status.State = "disconnected"
	if s.off {
		s.status.State = StateOff
	}
	s.status.Problem = ""
	s.mu.Unlock()
	return nil
}

// turnOff stops the tunnel and keeps the gateway off, across restarts, until turnOn.
func (s *Service) turnOff() error {
	s.mu.Lock()
	was := s.off
	s.off = true
	s.mu.Unlock()
	if err := s.stop(); err != nil {
		s.mu.Lock()
		s.off = was
		s.mu.Unlock()
		return err
	}
	return nil
}

// turnOn clears off and starts the tunnel, which then asks for a fresh code.
func (s *Service) turnOn(ctx context.Context) error {
	s.mu.Lock()
	s.off = false
	s.mu.Unlock()
	return s.start(ctx)
}

// ValidCode accepts a one-time code that is safe to quote on OpenVPN's management socket.
func ValidCode(code string) error {
	if len(code) < 4 || len(code) > 128 || strings.ContainsAny(code, "\r\n\x00\"\\") {
		return errors.New("code contains unsupported characters or length")
	}
	return nil
}

func (s *Service) submit(request Request) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.management == nil || s.status.State != "needs-code" || request.AttemptID == "" || request.AttemptID != s.status.AttemptID {
		return errors.New(StaleAttempt)
	}
	if err := ValidCode(request.Code); err != nil {
		return err
	}
	if err := s.management.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return fmt.Errorf("VPN control channel unavailable: %w", err)
	}
	if _, err := fmt.Fprintf(s.management, "username \"Auth\" \"%s\"\npassword \"Auth\" \"%s\"\n", s.config.Username, request.Code); err != nil {
		return fmt.Errorf("code delivery outcome unknown; refresh VPN state before retrying: %w", err)
	}
	s.status.AttemptID = ""
	s.status.State = "authenticating"
	return nil
}

func (s *Service) run(ctx context.Context) {
	defer func() {
		s.mu.Lock()
		if s.management != nil {
			_ = s.management.Close()
		}
		s.management = nil
		s.cancel = nil
		s.status.AttemptID = ""
		if s.status.State != "authentication-failed" && s.status.State != "manual-renewal-required" {
			s.status.State = "disconnected"
			if s.status.Desired && s.status.Problem == "" {
				s.status.Problem = "vpn-process-exited"
			}
		}
		close(s.done)
		s.mu.Unlock()
		s.notifyDisconnected()
	}()
	conn, exited, err := s.engine.Open(ctx)
	if err != nil {
		s.mu.Lock()
		s.status.Problem = "vpn-start-failed"
		s.mu.Unlock()
		return
	}
	// A lost management connection must not leave a detached OpenVPN process running.
	defer func() {
		s.mu.Lock()
		cancel := s.cancel
		s.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		<-exited
	}()
	s.mu.Lock()
	s.management = conn
	s.mu.Unlock()
	go func() { <-exited; _ = conn.Close() }()
	if s.write("state on\nhold release\n") != nil {
		return
	}
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, ">HOLD:"):
			// OpenVPN holds again after a restart that follows a lost management client.
			if s.write("hold release\n") != nil {
				return
			}
			continue
		case strings.HasPrefix(line, ">STATE:") && strings.Contains(line, ",CONNECTED,"):
			if err := s.engine.Connected(ctx); err != nil {
				s.mu.Lock()
				s.status.State = "manual-renewal-required"
				s.status.Problem = "tunnel-routes-failed"
				s.mu.Unlock()
				return
			}
		}
		s.event(line)
	}
}

func (s *Service) write(command string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := fmt.Fprint(s.management, command)
	return err
}

// processEngine runs OpenVPN as a child of the gateway daemon.
type processEngine struct{ runner runner.Runner }

func (e processEngine) Open(ctx context.Context) (net.Conn, <-chan struct{}, error) {
	_ = os.Remove(ManagementSocket)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		_, _ = e.runner.Run(ctx, runner.Command{Name: "openvpn", Args: []string{"--config", Directory + "/client.conf", "--management", ManagementSocket, "unix", "--management-query-passwords", "--management-hold", "--management-signal"}, DiscardOutput: true})
	}()
	for {
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", ManagementSocket)
		if err == nil {
			return conn, exited, nil
		}
		select {
		case <-ctx.Done():
			<-exited
			return nil, nil, ctx.Err()
		case <-exited:
			return nil, nil, errors.New("OpenVPN exited before opening its management socket")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (processEngine) Connected(context.Context) error { return nil }

func (s *Service) event(line string) {
	disconnected := false
	s.mu.Lock()
	switch {
	case strings.HasPrefix(line, ">PASSWORD:Need 'Auth'"):
		disconnected = true
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			s.status.State = "manual-renewal-required"
			s.status.Problem = "authentication-id-unavailable"
			if s.cancel != nil {
				s.cancel()
			}
			s.mu.Unlock()
			s.notifyDisconnected()
			return
		}
		s.status.State = "needs-code"
		s.status.AttemptID = hex.EncodeToString(id[:])
		s.status.Problem = ""
	case strings.HasPrefix(line, ">PASSWORD:Verification Failed:"):
		disconnected = true
		s.status.State = "authentication-failed"
		s.status.AttemptID = ""
		s.status.Problem = "fresh-code-required"
		if s.cancel != nil {
			s.cancel()
		}
	case strings.HasPrefix(line, ">PASSWORD:Need "):
		disconnected = true
		s.status.State = "manual-renewal-required"
		s.status.Problem = "certificate-or-unsupported-authentication"
		s.status.AttemptID = ""
		if s.cancel != nil {
			s.cancel()
		}
	case strings.HasPrefix(line, ">STATE:"):
		fields := strings.Split(strings.TrimPrefix(line, ">STATE:"), ",")
		if len(fields) < 2 {
			s.mu.Unlock()
			return
		}
		switch fields[1] {
		case "CONNECTED":
			s.status.State = "connected"
			s.status.AttemptID = ""
			s.status.Problem = ""
		case "RECONNECTING":
			disconnected = true
			s.status.State = "reconnecting"
			s.status.AttemptID = ""
		case "EXITING":
			disconnected = true
			if s.status.State != "authentication-failed" && s.status.State != "manual-renewal-required" {
				s.status.State = "disconnected"
				s.status.AttemptID = ""
			}
		}
	}
	s.mu.Unlock()
	if disconnected {
		s.notifyDisconnected()
	}
}

func (s *Service) handle(ctx context.Context, request Request) (Status, error) {
	s.op.Lock()
	defer s.op.Unlock()
	if request.Protocol != Protocol {
		return s.snapshot(), errors.New("VPN protocol mismatch")
	}
	var err error
	switch request.Action {
	case "status":
	case "connect":
		if s.Off() {
			err = errors.New("the work VPN is off; sw vpn on turns it on")
			break
		}
		err = s.start(ctx)
	case "disconnect":
		err = s.stop()
	case "off":
		err = s.turnOff()
	case "on":
		err = s.turnOn(ctx)
	case "code":
		err = s.submit(request)
	default:
		err = errors.New("unknown VPN operation")
	}
	return s.snapshot(), err
}

// Serve runs a root-only local API and an automatically started OpenVPN session.
func Serve(ctx context.Context, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll("/run/sw-vpn", 0o700); err != nil {
		return err
	}
	if err := os.Chmod("/run/sw-vpn", 0o700); err != nil {
		return err
	}
	_ = os.Remove(Socket)
	listener, err := (&net.ListenConfig{}).Listen(ctx, "unix", Socket)
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close() }()
	if err := os.Chmod(Socket, 0o600); err != nil {
		return err
	}
	return newService(c).ServeControl(ctx, listener, nil)
}

// ServeControl restores the saved connection intent, then answers the control API on
// listener until ctx ends. It stops OpenVPN on return without changing the intent.
// extra, when set, answers every other request without an Origin header, for a gateway
// that checks its own health or keeps its own rules.
func (s *Service) ServeControl(ctx context.Context, listener net.Listener, extra http.Handler) error {
	defer s.shutdownEngine()
	serving := BuildContract(version.CurrentBuild())
	// No saved intent means first installation should wait for a fresh login code.
	desired := true
	if data, readErr := os.ReadFile(s.intent); readErr == nil {
		var intent savedIntent
		if err := json.Unmarshal(data, &intent); err != nil {
			return fmt.Errorf("invalid saved VPN intent: %w", err)
		}
		desired = intent.Connect && !intent.Off
		if intent.Off {
			s.mu.Lock()
			s.off, s.status.State = true, StateOff
			s.mu.Unlock()
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	if desired {
		if err := s.start(ctx); err != nil {
			return err
		}
	}
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/events" && r.Header.Get("Origin") == "" {
			s.events(r.Context(), w)
			return
		}
		if extra != nil && r.URL.Path != "/v1/control" && r.Header.Get("Origin") == "" {
			extra.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/control" || r.Header.Get("Origin") != "" {
			http.Error(w, "local control required", http.StatusForbidden)
			return
		}
		var request Request
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			http.Error(w, "invalid VPN request", http.StatusBadRequest)
			return
		}
		status, err := s.handle(ctx, request)
		response := Response{Status: status, Build: &serving}
		if err != nil {
			response.Error = err.Error()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	})}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	err := server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Response contains only sanitised status and errors, never credentials or raw OpenVPN messages.
type Response struct {
	Status Status `json:"status"`
	Error  string `json:"error,omitempty"`
	// Build is the serving process's own build. An upgrade replaces the binary at once
	// but this process only at its next restart; services from before it send none.
	Build *contract.BuildInfo `json:"build,omitempty"`
}

// events streams the status as JSON lines: once at once, then whenever it changes, and
// every keepAlive so a reader can tell a quiet VPN from a dead stream. The status is
// read from memory every quarter second, which costs nothing and touches no engine.
func (s *Service) events(ctx context.Context, w http.ResponseWriter) {
	control := http.NewResponseController(w)
	w.Header().Set("Content-Type", "application/x-ndjson")
	encoder := json.NewEncoder(w)
	var last Status
	sent := time.Time{}
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		if current := s.snapshot(); current != last || time.Since(sent) >= eventKeepAlive {
			_ = control.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if encoder.Encode(current) != nil || control.Flush() != nil {
				return
			}
			last, sent = current, time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// eventKeepAlive is how often events repeats an unchanged status.
const eventKeepAlive = 30 * time.Second

// Events copies the local service's status stream to out until ctx ends or the
// service closes it.
func Events(ctx context.Context, out io.Writer) error { return EventsAt(ctx, Socket, out) }

// EventsAt is Events for the service listening on socket.
func EventsAt(ctx context.Context, socket string, out io.Writer) error {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/v1/events", nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrControlServiceUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return errors.New("gateway does not stream events; upgrade the gateway daemon")
	}
	_, err = io.Copy(out, resp.Body)
	return err
}

// HealthAt reads the health report of the service listening on socket.
func HealthAt(ctx context.Context, socket string) (Health, error) {
	var health Health
	err := requestAt(ctx, socket, http.MethodGet, "/v1/health", nil, &health)
	return health, err
}

// RulesAt reads the hostname rules of the gateway listening on socket, or applies one
// change such as add NAME.
func RulesAt(ctx context.Context, socket string, args ...string) (Rules, error) {
	var rules Rules
	if len(args) == 0 {
		return rules, requestAt(ctx, socket, http.MethodGet, "/v1/rules", nil, &rules)
	}
	return rules, requestAt(ctx, socket, http.MethodPost, "/v1/rules", map[string][]string{"args": args}, &rules)
}

// ReplaceRulesAt replaces every hostname rule of the gateway listening on socket.
func ReplaceRulesAt(ctx context.Context, socket string, desired DesiredRules) (Rules, error) {
	var rules Rules
	return rules, requestAt(ctx, socket, http.MethodPost, "/v1/rules/replace", desired, &rules)
}

// AddressSnapshot is the JSON payload returned by GET /v1/addresses.
type AddressSnapshot struct {
	Stats   AddressPoolStats `json:"stats"`
	Entries []AddressEntry   `json:"entries"`
}

// PruneAddressesRequest is the JSON payload accepted by POST /v1/addresses/prune.
type PruneAddressesRequest struct {
	OlderThan string `json:"older_than,omitempty"`
	Match     string `json:"match,omitempty"`
}

// PruneAddressesResponse is the JSON payload returned by POST /v1/addresses/prune.
type PruneAddressesResponse struct {
	Removed int              `json:"removed"`
	Stats   AddressPoolStats `json:"stats"`
}

// AddressesAt reads the synthetic address pool snapshot of the gateway on socket.
func AddressesAt(ctx context.Context, socket string) (AddressSnapshot, error) {
	var snap AddressSnapshot
	return snap, requestAt(ctx, socket, http.MethodGet, "/v1/addresses", nil, &snap)
}

// PruneAddressesAt prunes idle synthetic addresses on the gateway listening on socket.
func PruneAddressesAt(ctx context.Context, socket string, req PruneAddressesRequest) (PruneAddressesResponse, error) {
	var resp PruneAddressesResponse
	return resp, requestAt(ctx, socket, http.MethodPost, "/v1/addresses/prune", req, &resp)
}

// requestAt sends one JSON request to the service on socket. A refusal's text, which
// the service writes as plain text, becomes the error.
func requestAt(ctx context.Context, socket, method, path string, body, out any) error {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, reader)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Transport: transport, Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrControlServiceUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden {
		return errors.New("the gateway does not offer " + path + "; restart it from this build")
	}
	if resp.StatusCode != http.StatusOK {
		message, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return errors.New(strings.TrimSpace(string(message)))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Call is shared by the SSH command adapter and future API adapters.
func Call(ctx context.Context, request Request) (Response, error) {
	return CallAt(ctx, Socket, request)
}

// CallAt is Call for the service listening on socket.
func CallAt(ctx context.Context, socket string, request Request) (Response, error) {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	data, err := json.Marshal(request)
	if err != nil {
		return Response{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/v1/control", strings.NewReader(string(data)))
	if err != nil {
		return Response{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return Response{}, fmt.Errorf("%w: %w", ErrControlServiceUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Response{}, errors.New("gateway rejected local control request")
	}
	var response Response
	if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
		return response, err
	}
	return response, nil
}

// shutdownEngine terminates the process without changing the owner's saved intent.
func (s *Service) shutdownEngine() {
	s.mu.Lock()
	done, cancel := s.done, s.cancel
	if s.management != nil {
		_ = s.management.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = fmt.Fprint(s.management, "signal SIGTERM\n")
	}
	s.mu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		if cancel != nil {
			cancel()
		}
		<-done
	}
}
