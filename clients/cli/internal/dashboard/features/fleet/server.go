// Package dashboard serves the fleet as a small read-only web page and a JSON
// API. It renders server-side with html/template; a few lines of embedded
// JavaScript swap the fleet fragment on an interval so the page needs no
// front-end build and works from a phone over a tailnet.
package fleetview

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard/httpui"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// Defaults for the server.
const (
	DefaultListen  = "127.0.0.1:7070"
	DefaultRefresh = 10 * time.Second
)

// Actor performs wake, sleep and kill for the dashboard via forged intents.
type Actor interface {
	ActOn(ctx context.Context, host, machine, action string, pid int) (ActionResult, error)
}

type actionContextKey struct{}

// WithActionContext attaches a target Somewhere workspace Context name to ctx for Actor calls.
func WithActionContext(ctx context.Context, name string) context.Context {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return ctx
	}
	return context.WithValue(ctx, actionContextKey{}, trimmed)
}

// ActionContextFrom returns the target Somewhere workspace Context name carried on ctx, if any.
func ActionContextFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(actionContextKey{}).(string); ok {
		return v
	}
	return ""
}

// Options configure a Server.
type Options struct {
	Context      context.Context // lifetime of background collections
	Fleet        Snapshotter
	Actions      Actor         // nil renders the page without action buttons
	Refresh      time.Duration // browser poll interval and snapshot cache TTL; zero selects DefaultRefresh
	Version      string        // Forge version shown in the footer
	Now          func() time.Time
	AllowedHosts []string // extra non-loopback Host values permitted (configured listen/tailnet hosts)
	Demo         bool     // serve read-only demo data banner and refuse mutations with 409 demo_mode
}

// Server is an http.Handler for the dashboard.
type Server struct {
	mux          *http.ServeMux
	cache        *cache
	templates    *template.Template
	refresh      time.Duration
	version      string
	actions      Actor
	demo         bool
	mu           sync.RWMutex
	allowedHosts []string
}

// New builds the handler. It fails only when the embedded templates do not parse.
func New(options Options) (*Server, error) {
	if options.Fleet == nil {
		return nil, errors.New("dashboard: a fleet source is required")
	}
	refresh := options.Refresh
	if refresh <= 0 {
		refresh = DefaultRefresh
	}
	templates, err := parseTemplates()
	if err != nil {
		return nil, fmt.Errorf("dashboard: templates: %w", err)
	}
	static, err := staticFiles()
	if err != nil {
		return nil, fmt.Errorf("dashboard: static assets: %w", err)
	}
	actions := options.Actions
	if options.Demo {
		actions = nil
	}
	server := &Server{
		mux:          http.NewServeMux(),
		cache:        newCache(options.Fleet, refresh, options.Now, options.Demo),
		templates:    templates,
		refresh:      refresh,
		version:      options.Version,
		actions:      actions,
		demo:         options.Demo,
		allowedHosts: append([]string(nil), options.AllowedHosts...),
	}
	server.cache.ctx = options.Context
	httpui.RegisterStatic(server.mux)
	server.mux.HandleFunc("POST /api/hosts/{host}/machines/{machine}/{action}", server.handleAction)
	server.mux.HandleFunc("POST /api/hosts/{host}/machines/{machine}/kill/{pid}", server.handleAction)
	server.mux.HandleFunc("GET /{$}", server.handlePage)
	server.mux.HandleFunc("GET /fragment/fleet", server.handleFragment)
	server.mux.HandleFunc("GET /api/fleet", server.handleAPI)
	server.mux.HandleFunc("GET /healthz", server.handleHealth)
	server.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	return server, nil
}

// AllowHosts appends explicitly allowed non-loopback hostnames.
func (s *Server) AllowHosts(hosts ...string) {
	s.mu.Lock()
	s.allowedHosts = append(s.allowedHosts, hosts...)
	s.mu.Unlock()
}

func (s *Server) extraAllowedHosts() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.allowedHosts) == 0 {
		return nil
	}
	return append([]string(nil), s.allowedHosts...)
}

// Refresh is the effective poll interval and cache TTL.
func (s *Server) Refresh() time.Duration { return s.refresh }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	httpui.SetSecurityHeaders(w)
	extra := s.extraAllowedHosts()
	if !httpui.CheckHost(w, r, extra) {
		return
	}
	s.mux.ServeHTTP(w, httpui.WithAllowedHosts(r, extra))
}

const fragmentConditionalRefreshGrace = 250 * time.Millisecond

func (s *Server) data(r *http.Request) pageData {
	var snapshot Snapshot
	var err error
	var refreshing bool
	if r.URL.Path != "/" && r.URL.Query().Get("refresh") == "1" {
		snapshot, err = s.cache.get(r.Context(), true)
	} else if r.URL.Path == "/fragment/fleet" && len(r.Header.Values("If-None-Match")) > 0 {
		snapshot, err, refreshing = s.cache.peekOrWait(r.Context(), fragmentConditionalRefreshGrace)
	} else {
		snapshot, err, refreshing = s.cache.peek()
	}
	data := pageData{
		Refreshing: refreshing,
		Loading:    snapshot.GeneratedAt.IsZero() && err == nil,
		Demo:       s.demo || snapshot.Source == SourceDemo,
		Title:      "Somewhere fleet",
		Snapshot:   snapshot,
		RefreshMS:  int(s.refresh / time.Millisecond),
		Version:    s.version,
		Actions:    s.actions != nil && !s.demo,
	}
	if err != nil {
		data.Error = err.Error()
	}
	if !snapshot.GeneratedAt.IsZero() {
		data.GeneratedAt = clock(snapshot.GeneratedAt)
	}
	var timeBucket uint64
	if snapshotHasRelativeVerifiedAt(snapshot) {
		if unix := s.cache.now().Unix(); unix > 0 {
			timeBucket = uint64(unix) / 60
		}
	}
	data.ETag = FragmentETag(snapshot.Revision, data.Refreshing, data.Loading, data.Demo, data.Actions, data.Error, timeBucket)
	return data
}

func (s *Server) handlePage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.renderPage(w, s.data(r)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleFragment(w http.ResponseWriter, r *http.Request) {
	data := s.data(r)
	setSnapshotHeaders(w, data.Snapshot, data.ETag, data.GeneratedAt, data.Demo)
	if ETagMatches(r.Header.Values("If-None-Match"), data.ETag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.renderFragment(w, data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request) {
	snapshot, err := s.cache.get(r.Context(), r.URL.Query().Get("refresh") == "1")
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	if snapshot.Hosts == nil {
		snapshot.Hosts = []Host{}
	}
	etag := APIETag(snapshot.Revision)
	setSnapshotHeaders(w, snapshot, etag, clock(snapshot.GeneratedAt), s.demo || snapshot.Source == SourceDemo)
	if ETagMatches(r.Header.Values("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(snapshot)
}

func setSnapshotHeaders(w http.ResponseWriter, snapshot Snapshot, etag, generatedAt string, demo bool) {
	source := snapshot.Source
	if source == "" {
		if demo {
			source = SourceDemo
		} else {
			source = SourceLive
		}
	}
	w.Header().Set("X-Data-Source", source)
	if snapshot.Revision != "" {
		w.Header().Set("X-Fleet-Revision", snapshot.Revision)
	}
	if etag != "" {
		w.Header().Set("ETag", etag)
	}
	if generatedAt != "" {
		w.Header().Set("X-Fleet-Generated-At", generatedAt)
	}
}

// handleAction performs wake or sleep. It requires the X-Sw-Action header,
// which browsers only send from same-origin scripts (a cross-site form or
// image cannot set it), so no other page on the tailnet can trigger actions.
func (s *Server) handleAction(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.demo {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"code":  "demo_mode",
			"error": "demo mode is read-only; restart without --demo to perform machine actions",
		})
		return
	}
	if s.actions == nil {
		writeJSONError(w, http.StatusNotImplemented, "machine actions are disabled")
		return
	}
	if !httpui.Action(w, r) {
		return
	}
	action, pid := r.PathValue("action"), 0
	if raw := r.PathValue("pid"); raw != "" {
		action = ActionKill
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 1 {
			writeJSONError(w, http.StatusBadRequest, "pid must be an integer greater than 1")
			return
		}
		pid = parsed
	}
	actionCtx := r.Context()
	if targetCtx := strings.TrimSpace(r.Header.Get("X-Sw-Context")); targetCtx != "" {
		actionCtx = WithActionContext(actionCtx, targetCtx)
	} else if targetCtx := strings.TrimSpace(r.URL.Query().Get("context")); targetCtx != "" {
		actionCtx = WithActionContext(actionCtx, targetCtx)
	}
	result, err := s.actions.ActOn(actionCtx, r.PathValue("host"), r.PathValue("machine"), action, pid)
	if err != nil {
		status := http.StatusBadGateway
		var typed *clierror.Error
		if errors.As(err, &typed) && (strings.HasSuffix(typed.Code, "_INVALID") || strings.HasSuffix(typed.Code, "_REFUSED")) {
			status = http.StatusBadRequest
		}
		writeJSONError(w, status, err.Error())
		return
	}
	// The next read must see the new state rather than the cached snapshot.
	s.cache.invalidate()
	_ = json.NewEncoder(w).Encode(result)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintln(w, "ok")
}
