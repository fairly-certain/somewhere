// Package machines owns the per-machine workbench, not fleet collection.
package machines

import (
	"context"
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard/httpui"
	"github.com/fairly-certain/somewhere/clients/cli/internal/forward"
	"github.com/fairly-certain/somewhere/clients/cli/internal/progress"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capacity"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
)

// Machine describes one machine record rendered by the workbench UI.
type Machine struct {
	BaseSummary     *guestinfo.BaseSummary      `json:"base_summary,omitempty" yaml:"base_summary,omitempty"`
	Resources       *guestinfo.MachineResources `json:"resources,omitempty" yaml:"resources,omitempty"`
	CloneSource     *guestinfo.CloneSource      `json:"clone_source,omitempty" yaml:"clone_source,omitempty"`
	ID              string                      `json:"id" yaml:"id"`
	Name            string                      `json:"name" yaml:"name"`
	Provider        string                      `json:"provider,omitempty" yaml:"provider,omitempty"`
	State           string                      `json:"state" yaml:"state"`
	Distro          string                      `json:"distro" yaml:"distro"`
	Version         string                      `json:"version" yaml:"version"`
	Arch            string                      `json:"arch" yaml:"arch"`
	Username        string                      `json:"username" yaml:"username"`
	Mount           string                      `json:"mount" yaml:"mount"`
	Address         string                      `json:"address,omitempty" yaml:"address,omitempty"`
	Title           string                      `json:"title,omitempty" yaml:"title,omitempty"`
	SwVersion       string                      `json:"sw_version,omitempty" yaml:"sw_version,omitempty"`
	ForgeOS         string                      `json:"forge_os,omitempty" yaml:"forge_os,omitempty"`
	ForgeArch       string                      `json:"forge_arch,omitempty" yaml:"forge_arch,omitempty"`
	TransitionSince time.Time                   `json:"transition_since,omitzero" yaml:"transition_since,omitempty"`
	Stuck           bool                        `json:"stuck,omitempty" yaml:"stuck,omitempty"`
	Purpose         string                      `json:"purpose,omitempty" yaml:"purpose,omitempty"`
	Host            string                      `json:"host,omitempty" yaml:"host,omitempty"`
	Unmanaged       bool                        `json:"unmanaged,omitempty" yaml:"unmanaged,omitempty"`
}

// Detail combines a machine record with optional guest status and lifecycle progress.
type Detail struct {
	Local       bool              `json:"local"`
	Machine     Machine           `json:"machine"`
	Guest       *guestinfo.Detail `json:"guest,omitempty"`
	Progress    *progress.State   `json:"progress,omitempty"`
	SSH         string            `json:"ssh,omitempty"`
	Source      string            `json:"source,omitempty"`
	CPULimit    string            `json:"cpu_limit,omitempty"`
	MemoryLimit string            `json:"memory_limit,omitempty"`
	Error       string            `json:"error,omitempty"`
}

// WakeResult reports the outcome of waking a machine from the workbench.
type WakeResult struct {
	Machine string `json:"machine" yaml:"machine"`
	State   string `json:"state" yaml:"state"`
	Started bool   `json:"started" yaml:"started"`
}

type Source interface {
	Detail(context.Context, string, string) (Detail, error)
	Component(context.Context, string, string, string, string) error
	Connect(context.Context, string, string, string, []forward.Port) (forward.Session, error)
	Resources(context.Context, string) (capacity.Report, error)
	Wake(context.Context, string, string) (WakeResult, error)
}

//go:embed assets
var assets embed.FS

type Handler struct {
	source Source
	page   *template.Template
}

func Register(mux *http.ServeMux, source Source) error {
	page, err := template.ParseFS(assets, "assets/page.html")
	if err != nil {
		return err
	}
	static, err := fs.Sub(assets, "assets")
	if err != nil {
		return err
	}
	handler := Handler{source: source, page: page}
	mux.HandleFunc("GET /hosts/{host}/machines/{machine}", handler.view)
	mux.HandleFunc("GET /api/workbench/{host}/{machine}", handler.detail)
	mux.HandleFunc("GET /api/workbench/{host}/{machine}/resources", handler.resources)
	mux.HandleFunc("POST /api/workbench/{host}/{machine}/components/{component}/{action}", handler.component)
	mux.HandleFunc("POST /api/workbench/{host}/{machine}/connect/{action}", handler.connect)
	mux.HandleFunc("GET /api/workbench/{host}/{machine}/connect", handler.connection)
	mux.HandleFunc("POST /api/workbench/{host}/{machine}/wake", handler.wake)
	mux.Handle("GET /static/machines/", http.StripPrefix("/static/machines/", http.FileServerFS(static)))
	return nil
}
func (h Handler) view(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.page.ExecuteTemplate(w, "page.html", struct{ Host, Machine string }{r.PathValue("host"), r.PathValue("machine")}); err != nil {
		http.Error(w, "cannot render workbench", http.StatusInternalServerError)
	}
}
func (h Handler) detail(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	detail, err := h.source.Detail(ctx, r.PathValue("host"), r.PathValue("machine"))
	if err != nil {
		httpui.Error(w, http.StatusBadGateway, err)
		return
	}
	httpui.JSON(w, detail)
}
func (h Handler) resources(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	report, err := h.source.Resources(ctx, r.PathValue("host"))
	if err != nil {
		httpui.Error(w, http.StatusBadGateway, err)
		return
	}
	httpui.JSON(w, report)
}
