// Package dashboard composes independent feature handlers and shared security.
package dashboard

import (
	"context"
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
	DefaultListen     = fleetview.DefaultListen
	DefaultRefresh    = fleetview.DefaultRefresh
	StatusOK          = fleetview.StatusOK
	StatusUnreachable = fleetview.StatusUnreachable
	StatusNoSomewhere = fleetview.StatusNoSomewhere
	StatusProvider    = fleetview.StatusProvider
	StatusEmpty       = fleetview.StatusEmpty
	ActionWake        = fleetview.ActionWake
	ActionSleep       = fleetview.ActionSleep
	ActionKill        = fleetview.ActionKill
	ActionAdopt       = fleetview.ActionAdopt
)

type (
	Snapshotter   = fleetview.Snapshotter
	Actor         = fleetview.Actor
	FleetSnapshot = fleetview.Snapshot
	FleetHost     = fleetview.Host
	FleetMachine  = fleetview.Machine
	FleetHealth   = fleetview.Health
	FleetTopProc  = fleetview.TopProcess
	ActionResult  = fleetview.ActionResult
	MachineRecord = machines.Machine
	MachineDetail = machines.Detail
	WakeResult    = machines.WakeResult
	SetupPlan     = setup.Plan
	SetupStep     = setup.Step
	LogOptions    = logs.Options
	LogBatch      = logs.Batch
	LogEvent      = logs.Event
	LogCursor     = logs.Cursor
)

var ValidateLogOptions = logs.Validate

type Workbench interface {
	machines.Source
	logs.Source
	setup.Source
}
type Options struct {
	Context      context.Context
	Fleet        Snapshotter
	Actions      Actor
	Refresh      time.Duration
	Version      string
	Now          func() time.Time
	Workbench    Workbench
	AllowedHosts []string
}
type Server struct {
	mux          *http.ServeMux
	fleet        *fleetview.Server
	mu           sync.RWMutex
	allowedHosts []string
}

func New(options Options) (*Server, error) {
	overview, err := fleetview.New(fleetview.Options{Context: options.Context, Fleet: options.Fleet, Actions: options.Actions, Refresh: options.Refresh, Version: options.Version, Now: options.Now, AllowedHosts: options.AllowedHosts})
	if err != nil {
		return nil, err
	}
	server := &Server{
		mux:          http.NewServeMux(),
		fleet:        overview,
		allowedHosts: append([]string(nil), options.AllowedHosts...),
	}
	if options.Workbench != nil {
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
	s.mux.ServeHTTP(w, httpui.WithAllowedHosts(r, extra))
}
