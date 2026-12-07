package fleetview

import (
	"embed"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capacity"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
)

//go:embed assets/templates/*.html
var templateFS embed.FS

//go:embed assets/static/*
var staticFS embed.FS

// pageData is everything the layout and the fleet fragment render.
type pageData struct {
	Loading     bool
	Refreshing  bool
	Demo        bool
	Title       string
	Snapshot    Snapshot
	Error       string
	RefreshMS   int
	GeneratedAt string
	ETag        string
	Version     string
	Actions     bool
}

func parseTemplates() (*template.Template, error) {
	funcs := template.FuncMap{
		"stateClass":     stateClass,
		"versionClass":   versionClass,
		"sleepClass":     sleepClass,
		"shortTitle":     shortTitle,
		"clock":          clock,
		"healthClass":    healthClass,
		"statusLabel":    statusLabel,
		"statusClass":    statusClass,
		"memory":         memory,
		"hostResources":  hostResources,
		"runtimeMachine": runtimeMachine,
		"forgeLabel":     forgeLabel,
		"issueClass":     issueClass,
		"attentionClass": attentionClass,
		"workspaces":     snapshotWorkspaces,
		"contextLabel":   contextLabel,
	}
	return template.New("dashboard").Funcs(funcs).ParseFS(templateFS, "assets/templates/*.html")
}

// staticFiles exposes the embedded static directory at its root.
func staticFiles() (fs.FS, error) { return fs.Sub(staticFS, "assets/static") }

func (s *Server) renderPage(w io.Writer, data pageData) error {
	return s.templates.ExecuteTemplate(w, "layout.html", data)
}

func (s *Server) renderFragment(w io.Writer, data pageData) error {
	return s.templates.ExecuteTemplate(w, "fleet.html", data)
}

// stateClass maps a provider state onto a CSS badge.
func stateClass(state string) string {
	switch state {
	case "running":
		return "ok"
	case "stopped", "suspended", "snapshot":
		return "muted"
	default:
		return "warn" // stopping, starting, unknown
	}
}

func versionClass(status string) string {
	switch status {
	case "current":
		return "ok"
	case "drift":
		return "warn"
	default:
		return "muted"
	}
}

func sleepClass(action string) string {
	switch action {
	case "would-stop", "would-suspend":
		return "warn"
	case "kept":
		return "ok"
	default:
		return "muted"
	}
}

// shortTitle drops the ticket key prefix the cached ticket title repeats.
func shortTitle(m Machine) string {
	title := strings.TrimSpace(m.Title)
	if m.Ticket != "" {
		title = strings.TrimSpace(strings.TrimPrefix(title, m.Ticket))
		title = strings.TrimSpace(strings.TrimLeft(title, "—-–: "))
	}
	return title
}

// statusLabel names a host status for the header, and is empty for a healthy
// host: a badge on every host would say nothing.
func statusLabel(status string) string {
	switch status {
	case StatusUnreachable:
		return "unreachable"
	case StatusNoSomewhere:
		return "no sw"
	case StatusProvider:
		return "provider failed"
	case StatusEmpty:
		return "no machines"
	default:
		return ""
	}
}

func statusClass(status string) string {
	switch status {
	case StatusUnreachable, StatusNoSomewhere, StatusProvider:
		return "warn"
	default:
		return "muted"
	}
}

func healthClass(state string) string {
	switch state {
	case "up":
		return "ok"
	case "down":
		return "warn"
	default:
		return "muted"
	}
}

func attentionClass(issues []Issue) string {
	for _, issue := range issues {
		if issue.Severity == SeverityCritical {
			return "error-badge"
		}
	}
	return "warn"
}

func issueClass(severity string) string {
	switch severity {
	case SeverityCritical:
		return "error-badge"
	case SeverityWarn:
		return "warn"
	default:
		return "muted"
	}
}

func contextLabel(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "default"
	}
	return trimmed
}

// snapshotWorkspaces returns sorted unique workspace context names across machines and issues.
func snapshotWorkspaces(s Snapshot) []string {
	seen := map[string]struct{}{}
	for _, host := range s.Hosts {
		for _, m := range host.Machines {
			seen[contextLabel(m.Context)] = struct{}{}
		}
	}
	for _, issue := range s.Issues {
		if ctx := strings.TrimSpace(issue.Context); ctx != "" {
			seen[ctx] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for ws := range seen {
		out = append(out, ws)
	}
	sort.Strings(out)
	return out
}

// forgeLabel shows a machine's Forge version, marking one remembered from the
// last sync of a stopped machine ("v0.21.0 (synced 2h ago)").
func forgeLabel(item Machine) string {
	return guestinfo.RememberedVersion(item.SwVersion, item.ForgeVerifiedAt, item.SwDrift, time.Now())
}

// hostResources renders host memory and storage as used / total GiB, the same
// form as each machine's memory, leaving out a figure the host did not report.
func hostResources(report *capacity.Report) string {
	if report == nil {
		return ""
	}
	parts := make([]string, 0, 2)
	if report.TotalMiB > 0 {
		used := report.TotalMiB - report.AvailableMiB
		parts = append(parts, fmt.Sprintf("memory %.1f / %.1f GiB used", float64(used)/1024, float64(report.TotalMiB)/1024))
	}
	if report.StorageTotal > 0 {
		const gib = 1 << 30
		parts = append(parts, fmt.Sprintf("storage %.1f / %.1f GiB used", float64(report.StorageUsed)/gib, float64(report.StorageTotal)/gib))
	}
	if r := report.Runtime; r != nil {
		parts = append(parts, fmt.Sprintf("runtime %d machines including builders/test guests · %s configured · %s measured subtotal (%d unknown) · %s reserved · saved %s logical / %s physical (%d unknown)", r.MachineCount, gib(r.ConfiguredMemoryBytes), gib(r.MeasuredMemoryBytes), r.UnknownMemoryCount, gib(r.ReservationBytes), gib(r.SavedStateBytes), gib(r.SavedStatePhysicalBytes), r.UnknownSavedStateCount))
	}
	if report.RuntimeError != "" {
		parts = append(parts, "runtime observations unavailable: "+report.RuntimeError)
	}
	return strings.Join(parts, " · ")
}

// memory renders used/total in GiB with one decimal, or "" when unknown.
func memory(health *Health) string {
	if health == nil || health.MemoryTotalMB <= 0 {
		return ""
	}
	return fmt.Sprintf("%.1f / %.1f GiB", float64(health.MemoryUsedMB)/1024, float64(health.MemoryTotalMB)/1024)
}

func clock(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.Local().Format("15:04:05")
}

func gib(bytes uint64) string { return fmt.Sprintf("%.1f GiB", float64(bytes)/(1<<30)) }
func runtimeMachine(r *guestinfo.MachineResources) string {
	if r == nil {
		return ""
	}
	usage := "host use unknown"
	if r.MeasuredMemoryBytes != nil {
		usage = "host use " + gib(*r.MeasuredMemoryBytes)
	}
	parts := []string{fmt.Sprintf("%d CPUs", r.ConfiguredCPUs), gib(r.ConfiguredMemoryBytes) + " configured", usage, gib(r.LimitBytes) + " limit", gib(r.ReservationBytes) + " reserved", gib(r.SnapshotReservationBytes) + " snapshot reservation"}
	if r.SavedStateBytes != nil {
		parts = append(parts, "saved "+gib(*r.SavedStateBytes)+" logical")
	} else {
		parts = append(parts, "saved logical not reported")
	}
	if r.SavedStatePhysicalBytes != nil {
		parts = append(parts, "saved "+gib(*r.SavedStatePhysicalBytes)+" physical")
	} else {
		parts = append(parts, "saved physical not reported")
	}
	if r.ErrorCode != "" {
		parts = append(parts, r.ErrorCode)
	}
	if r.Reason != "" {
		parts = append(parts, r.Reason)
	}
	return strings.Join(parts, " · ")
}
