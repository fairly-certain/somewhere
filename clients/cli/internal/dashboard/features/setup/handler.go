// Package setup exposes the passive onboarding checklist, never privileged actions.
package setup

import (
	"context"
	_ "embed"
	"html/template"
	"net/http"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard/httpui"
)

// Step describes one host readiness check step shown on the setup page.
type Step struct {
	Applied string `json:"applied,omitempty"`
	ID      string `json:"id"`
	Title   string `json:"title"`
	Ready   bool   `json:"ready"`
	Detail  string `json:"detail"`
	Command string `json:"command"`
}

// Plan describes the host readiness checklist returned by forged's host.setup.check.v1.
type Plan struct {
	Backend      string          `json:"backend,omitempty"`
	AdminGroup   string          `json:"admin_group,omitempty"`
	Steps        []Step          `json:"steps"`
	FreshLogin   bool            `json:"fresh_login"`
	Guest        string          `json:"guest,omitempty"`
	Connectivity map[string]bool `json:"connectivity"`
}

type Source interface {
	Setup(context.Context, string) (Plan, error)
}

//go:embed page.html
var page string

func Register(mux *http.ServeMux, source Source) error {
	view, err := template.New("setup").Parse(page)
	if err != nil {
		return err
	}
	mux.HandleFunc("GET /setup", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		plan, err := source.Setup(ctx, r.URL.Query().Get("host"))
		if err != nil {
			httpui.Error(w, http.StatusBadGateway, err)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err = view.Execute(w, plan); err != nil {
			http.Error(w, "cannot render setup", http.StatusInternalServerError)
		}
	})
	return nil
}
