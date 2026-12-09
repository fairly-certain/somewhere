// Package dashboard composes independent feature handlers and shared security.
package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	fleetview "github.com/fairly-certain/somewhere/clients/cli/internal/dashboard/features/fleet"
	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard/features/logs"
	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard/features/machines"
	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard/features/setup"
	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard/httpui"
)

const (
	DefaultListen           = fleetview.DefaultListen
	DefaultRefresh          = fleetview.DefaultRefresh
	StatusOK                = fleetview.StatusOK
	StatusUnreachable       = fleetview.StatusUnreachable
	StatusProvider          = fleetview.StatusProvider
	StatusEmpty             = fleetview.StatusEmpty
	ActionWake              = fleetview.ActionWake
	ActionSleep             = fleetview.ActionSleep
	ActionKill              = fleetview.ActionKill
	ActionAdopt             = fleetview.ActionAdopt
	SourceLive              = fleetview.SourceLive
	SourceDemo              = fleetview.SourceDemo
	IssueCategoryAlert      = fleetview.IssueCategoryAlert
	IssueCategoryHost       = fleetview.IssueCategoryHost
	IssueCategoryMachine    = fleetview.IssueCategoryMachine
	IssueCategoryDrift      = fleetview.IssueCategoryDrift
	IssueCategoryResource   = fleetview.IssueCategoryResource
	IssueCategoryProvider   = fleetview.IssueCategoryProvider
	IssueCategoryModule     = fleetview.IssueCategoryModule
	IssueCategoryDiagnostic = fleetview.IssueCategoryDiagnostic
	SeverityCritical        = fleetview.SeverityCritical
	SeverityWarn            = fleetview.SeverityWarn
	SeverityInfo            = fleetview.SeverityInfo
)

type (
	Actor              = fleetview.Actor
	FleetSnapshot      = fleetview.Snapshot
	FleetHost          = fleetview.Host
	FleetMachine       = fleetview.Machine
	FleetIssue         = fleetview.Issue
	FleetIssueCategory = fleetview.IssueCategory
	FleetAlertInput    = fleetview.AlertInput
	ActionResult       = fleetview.ActionResult
	MachineRecord      = machines.Machine
	MachineDetail      = machines.Detail
	WakeResult         = machines.WakeResult
	SetupPlan          = setup.Plan
	SetupStep          = setup.Step
	LogOptions         = logs.Options
	LogBatch           = logs.Batch
	LogEvent           = logs.Event
	LogCursor          = logs.Cursor
)

var (
	ValidateLogOptions = logs.Validate
	DeriveFleetIssues  = fleetview.DeriveIssues
	MergeFleetIssues   = fleetview.MergeIssues
	NewDemoSnapshotter = fleetview.NewDemoSnapshotter
	WithActionContext  = fleetview.WithActionContext
	ActionContextFrom  = fleetview.ActionContextFrom
)

type Workbench interface {
	machines.Source
	logs.Source
	setup.Source
}
type Options struct {
	Context      context.Context
	Fleet        fleetview.Snapshotter
	Actions      Actor
	Refresh      time.Duration
	Version      string
	Now          func() time.Time
	Workbench    Workbench
	AllowedHosts []string
	Demo         bool
}
type Server struct {
	mux          *http.ServeMux
	fleet        *fleetview.Server
	demo         bool
	mu           sync.RWMutex
	allowedHosts []string
}

func New(options Options) (*Server, error) {
	overview, err := fleetview.New(fleetview.Options{Context: options.Context, Fleet: options.Fleet, Actions: options.Actions, Refresh: options.Refresh, Version: options.Version, Now: options.Now, AllowedHosts: options.AllowedHosts, Demo: options.Demo})
	if err != nil {
		return nil, err
	}
	server := &Server{
		mux:          http.NewServeMux(),
		fleet:        overview,
		demo:         options.Demo,
		allowedHosts: append([]string(nil), options.AllowedHosts...),
	}
	// Demo mode is strictly read-only and never mounts live workbench handlers.
	if options.Workbench != nil && !options.Demo {
		if err = machines.Register(server.mux, options.Workbench); err != nil {
			return nil, err
		}
		logs.Handler{Source: options.Workbench, Lifetime: options.Context}.Register(server.mux)
		if err = setup.Register(server.mux, options.Workbench); err != nil {
			return nil, err
		}
	}
	server.mux.Handle("/", overview)
	return server, nil
}
func (s *Server) AllowHosts(hosts ...string) {
	s.mu.Lock()
	s.allowedHosts = append(s.allowedHosts, hosts...)
	s.mu.Unlock()
	s.fleet.AllowHosts(hosts...)
}
func (s *Server) extraAllowedHosts() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.allowedHosts) == 0 {
		return nil
	}
	return append([]string(nil), s.allowedHosts...)
}
func (s *Server) Refresh() time.Duration { return s.fleet.Refresh() }
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	httpui.SetSecurityHeaders(w)
	extra := s.extraAllowedHosts()
	if !httpui.CheckHost(w, r, extra) {
		return
	}
	if s.demo && r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"code":  "demo_mode",
			"error": "demo mode is read-only; restart without --demo to perform machine actions",
		})
		return
	}
	s.mux.ServeHTTP(w, httpui.WithAllowedHosts(r, extra))
}
