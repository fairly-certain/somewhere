// Package dashboard composes independent feature handlers and shared security.
package dashboard

import (
	"context"
	"net/http"
	"time"

	fleetview "github.com/fairly-certain/somewhere/clients/cli/internal/dashboard/features/fleet"
	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard/features/logs"
	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard/features/machines"
	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard/features/setup"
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
	Context   context.Context
	Fleet     Snapshotter
	Actions   Actor
	Refresh   time.Duration
	Version   string
	Now       func() time.Time
	Workbench Workbench
}
type Server struct {
	mux   *http.ServeMux
	fleet *fleetview.Server
}

func New(options Options) (*Server, error) {
	overview, err := fleetview.New(fleetview.Options{Context: options.Context, Fleet: options.Fleet, Actions: options.Actions, Refresh: options.Refresh, Version: options.Version, Now: options.Now})
	if err != nil {
		return nil, err
	}
	server := &Server{mux: http.NewServeMux(), fleet: overview}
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
func (s *Server) Refresh() time.Duration { return s.fleet.Refresh() }
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Frame-Options", "DENY")
	s.mux.ServeHTTP(w, r)
}
