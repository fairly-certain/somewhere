package fleetview

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// IssueCategory classifies a deduplicated attention finding across CLI and dashboard views.
type IssueCategory string

const (
	IssueCategoryAlert      IssueCategory = "alert"
	IssueCategoryHost       IssueCategory = "host"
	IssueCategoryMachine    IssueCategory = "machine"
	IssueCategoryDrift      IssueCategory = "drift"
	IssueCategoryResource   IssueCategory = "resource"
	IssueCategoryProvider   IssueCategory = "provider"
	IssueCategoryModule     IssueCategory = "module"
	IssueCategoryDiagnostic IssueCategory = "diagnostic"
)

// Issue severities in descending priority order.
const (
	SeverityCritical = "critical"
	SeverityWarn     = "warn"
	SeverityInfo     = "info"
)

// AlertInput carries an active daemon notification alert into shared issue derivation.
type AlertInput struct {
	Code     string
	Severity string
	Subject  string
	Message  string
	Hint     string
}

// Issue is a single deduplicated attention item shared by sw status, sw fleet, and sw dashboard.
type Issue struct {
	ID       string        `json:"id" yaml:"id"`
	Category IssueCategory `json:"category" yaml:"category"`
	Severity string        `json:"severity" yaml:"severity"`
	Host     string        `json:"host,omitempty" yaml:"host,omitempty"`
	Machine  string        `json:"machine,omitempty" yaml:"machine,omitempty"`
	Context  string        `json:"context,omitempty" yaml:"context,omitempty"`
	Title    string        `json:"title" yaml:"title"`
	Detail   string        `json:"detail" yaml:"detail"`
	Hint     string        `json:"hint,omitempty" yaml:"hint,omitempty"`
	Stale    bool          `json:"stale,omitempty" yaml:"stale,omitempty"`
}

// DeriveIssues projects a Snapshot and active daemon alerts into a deduplicated,
// deterministically sorted attention list without performing I/O.
//
// Suppression rules avoid alert fatigue:
//   - An unreachable or errored host suppresses redundant per-machine warnings beneath it.
//   - Per-machine stuck issues suppress duplicate auto-generated host stuck banners.
//   - An untracked-resource alert covering a machine suppresses a duplicate unaccounted row.
//   - Version drift is suppressed on a stuck machine until the stuck state is resolved.
func DeriveIssues(snapshot Snapshot, alerts []AlertInput) []Issue {
	var issues []Issue
	var alertUntrackedSubjects map[string]struct{}
	var seenMessages map[string]struct{}
	var alertKeyCount map[string]int
	if len(alerts) > 0 {
		issues = make([]Issue, 0, len(alerts)+4)
		alertUntrackedSubjects = make(map[string]struct{}, len(alerts))
		seenMessages = make(map[string]struct{}, len(alerts))
		if len(alerts) > 1 {
			alertKeyCount = make(map[string]int, len(alerts))
			for _, alert := range alerts {
				baseKey := cmpStr(strings.TrimSpace(alert.Code), "alert") + ":" + cmpStr(strings.TrimSpace(alert.Subject), "fleet")
				alertKeyCount[baseKey]++
			}
		}
	}

	for _, alert := range alerts {
		sev := normalizeSeverity(alert.Severity, SeverityCritical)
		code := strings.TrimSpace(alert.Code)
		subj := strings.TrimSpace(alert.Subject)
		msg := strings.TrimSpace(alert.Message)
		baseKey := cmpStr(code, "alert") + ":" + cmpStr(subj, "fleet")
		id := "alert:" + baseKey
		if alertKeyCount[baseKey] > 1 && msg != "" {
			// Disambiguate distinct messages sharing code+subject deterministically,
			// independent of input list ordering.
			sum := sha256.Sum256([]byte(strings.ToLower(msg)))
			id += ":" + hex.EncodeToString(sum[:4])
		}
		title := cmpStr(code, "alert")
		if subj != "" {
			title = fmt.Sprintf("%s (%s)", title, subj)
		}
		issues = append(issues, Issue{
			ID:       id,
			Category: IssueCategoryAlert,
			Severity: sev,
			Title:    title,
			Detail:   msg,
			Hint:     strings.TrimSpace(alert.Hint),
		})
		if msg != "" {
			seenMessages[strings.ToLower(msg)] = struct{}{}
		}
		if strings.Contains(strings.ToUpper(code), "UNTRACKED") && subj != "" {
			alertUntrackedSubjects[strings.ToLower(subj)] = struct{}{}
		}
	}

	for _, host := range snapshot.Hosts {
		hostName := strings.TrimSpace(host.Name)
		if hostHasFailure(host) {
			hostKey := hostIdentityKey(host)
			hostLabel := hostDisplayLabel(host)
			detail := strings.TrimSpace(host.Error)
			if detail == "" {
				detail = cmpStr(statusLabel(host.Status), "host unavailable")
			}
			issues = append(issues, Issue{
				ID:       "host:" + hostKey + ":error",
				Category: IssueCategoryHost,
				Severity: SeverityWarn,
				Host:     hostName,
				Title:    hostLabel + ": " + cmpStr(statusLabel(host.Status), "error"),
				Detail:   detail,
				Hint:     strings.TrimSpace(host.Hint),
				Stale:    host.Status == StatusUnreachable,
			})
			// Suppress per-machine noise beneath an unreachable or errored host.
			continue
		}

		var hostKey, hostLabel string
		var hostKeyReady, hostLabelReady bool

		if warn := strings.TrimSpace(host.Warning); warn != "" {
			hasStuckMachine := false
			for _, m := range host.Machines {
				if m.Stuck {
					hasStuckMachine = true
					break
				}
			}
			lower := strings.ToLower(warn)
			_, dupAlert := seenMessages[lower]
			dupStuck := hasStuckMachine && strings.Contains(lower, "stuck in a transitional state")
			if !dupAlert && !dupStuck {
				if !hostKeyReady {
					hostKey = hostIdentityKey(host)
					hostKeyReady = true
				}
				if !hostLabelReady {
					hostLabel = hostDisplayLabel(host)
					hostLabelReady = true
				}
				issues = append(issues, Issue{
					ID:       "host:" + hostKey + ":warning",
					Category: IssueCategoryHost,
					Severity: SeverityWarn,
					Host:     hostName,
					Title:    hostLabel + ": host warning",
					Detail:   warn,
					Hint:     strings.TrimSpace(host.Hint),
				})
			}
		}

		if host.Resources != nil {
			if warn := strings.TrimSpace(host.Resources.Warning); warn != "" {
				if !hostKeyReady {
					hostKey = hostIdentityKey(host)
					hostKeyReady = true
				}
				if !hostLabelReady {
					hostLabel = hostDisplayLabel(host)
					hostLabelReady = true
				}
				issues = append(issues, Issue{
					ID:       "host:" + hostKey + ":resources",
					Category: IssueCategoryResource,
					Severity: SeverityWarn,
					Host:     hostName,
					Title:    hostLabel + ": resource pressure",
					Detail:   warn,
				})
			}
			if rtErr := strings.TrimSpace(host.Resources.RuntimeError); rtErr != "" {
				if !hostKeyReady {
					hostKey = hostIdentityKey(host)
					hostKeyReady = true
				}
				if !hostLabelReady {
					hostLabel = hostDisplayLabel(host)
					hostLabelReady = true
				}
				issues = append(issues, Issue{
					ID:       "host:" + hostKey + ":runtime",
					Category: IssueCategoryResource,
					Severity: SeverityWarn,
					Host:     hostName,
					Title:    hostLabel + ": runtime metrics unavailable",
					Detail:   rtErr,
				})
			}
		}

		for _, m := range host.Machines {
			hasHealthErr := m.State == "running" && m.Health != nil && strings.TrimSpace(m.Health.Error) != ""
			hasGuestUpdate := m.GuestUpdateAvailable && !m.Stuck
			hasCLIDrift := (m.VersionStatus == "drift" || m.SwDrift) && !m.Stuck
			if !m.Stuck && !m.Unaccounted && !hasHealthErr && !hasGuestUpdate && !hasCLIDrift {
				continue
			}
			if !hostKeyReady {
				hostKey = hostIdentityKey(host)
				hostKeyReady = true
			}
			target := m.Target()
			if m.Stuck {
				detail := fmt.Sprintf("stuck in %s state", m.State)
				if m.StuckFor != "" {
					detail += " for " + m.StuckFor
				}
				issues = append(issues, Issue{
					ID:       fmt.Sprintf("machine:%s:%s:stuck", hostKey, target),
					Category: IssueCategoryMachine,
					Severity: SeverityWarn,
					Host:     hostName,
					Machine:  target,
					Context:  m.Context,
					Title:    target + ": stuck",
					Detail:   detail,
					Hint:     fmt.Sprintf("Restart the machine provider on %s", hostName),
				})
			}

			if m.Unaccounted {
				var coveredByTarget, coveredByName bool
				if len(alertUntrackedSubjects) > 0 {
					_, coveredByTarget = alertUntrackedSubjects[strings.ToLower(target)]
					_, coveredByName = alertUntrackedSubjects[strings.ToLower(m.Name)]
				}
				if !coveredByTarget && !coveredByName {
					issues = append(issues, Issue{
						ID:       fmt.Sprintf("machine:%s:%s:unaccounted", hostKey, target),
						Category: IssueCategoryMachine,
						Severity: SeverityWarn,
						Host:     hostName,
						Machine:  target,
						Context:  m.Context,
						Title:    target + ": unaccounted",
						Detail:   "running outside daemon ownership",
						Hint:     "sw fleet adopt " + target,
					})
				}
			}

			if hasHealthErr {
				issues = append(issues, Issue{
					ID:       fmt.Sprintf("machine:%s:%s:health", hostKey, target),
					Category: IssueCategoryMachine,
					Severity: SeverityWarn,
					Host:     hostName,
					Machine:  target,
					Context:  m.Context,
					Title:    target + ": stack health unavailable",
					Detail:   strings.TrimSpace(m.Health.Error),
				})
			}

			if hasGuestUpdate {
				sev := SeverityInfo
				if m.State == "running" {
					sev = SeverityWarn
				}
				detail := "guest daemon update available"
				if m.SwVersion != "" {
					detail = fmt.Sprintf("guest daemon %s is behind target release", m.SwVersion)
				}
				issues = append(issues, Issue{
					ID:       fmt.Sprintf("machine:%s:%s:guest-update", hostKey, target),
					Category: IssueCategoryDrift,
					Severity: sev,
					Host:     hostName,
					Machine:  target,
					Context:  m.Context,
					Title:    target + ": guest daemon update available",
					Detail:   detail,
					Hint:     "sw fleet converge",
				})
			}

			if hasCLIDrift {
				sev := SeverityInfo
				if m.State == "running" {
					sev = SeverityWarn
				}
				detail := "guest CLI companion version differs from host"
				if m.SwVersion != "" {
					detail = fmt.Sprintf("guest running %s (differs from host)", m.SwVersion)
				}
				issues = append(issues, Issue{
					ID:       fmt.Sprintf("machine:%s:%s:drift", hostKey, target),
					Category: IssueCategoryDrift,
					Severity: sev,
					Host:     hostName,
					Machine:  target,
					Context:  m.Context,
					Title:    target + ": version drift",
					Detail:   detail,
					Hint:     "sw machine sync-cli " + target,
				})
			}
		}
	}

	return MergeIssues(issues)
}

// MergeIssues deduplicates issues by ID (keeping the higher-severity entry when IDs collide)
// and sorts deterministically by severity, category, host, machine, and ID.
func MergeIssues(base []Issue, extra ...Issue) []Issue {
	total := len(base) + len(extra)
	if total == 0 {
		return nil
	}
	byID := make(map[string]Issue, total)
	insert := func(item Issue) {
		item.ID = strings.TrimSpace(item.ID)
		if item.ID == "" {
			item.ID = fmt.Sprintf("%s:%s:%s", item.Category, item.Host, item.Title)
		}
		item.Severity = normalizeSeverity(item.Severity, SeverityWarn)
		if existing, ok := byID[item.ID]; ok {
			if severityRank(item.Severity) < severityRank(existing.Severity) {
				byID[item.ID] = item
			}
			return
		}
		byID[item.ID] = item
	}
	for _, item := range base {
		insert(item)
	}
	for _, item := range extra {
		insert(item)
	}
	out := make([]Issue, 0, len(byID))
	for _, item := range byID {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity); ri != rj {
			return ri < rj
		}
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		if out[i].Machine != out[j].Machine {
			return out[i].Machine < out[j].Machine
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func hostHasFailure(h Host) bool {
	if strings.TrimSpace(h.Error) != "" {
		return true
	}
	switch h.Status {
	case StatusUnreachable, StatusProvider, StatusNoSomewhere:
		return true
	default:
		return false
	}
}

func normalizeSeverity(sev, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case SeverityCritical:
		return SeverityCritical
	case SeverityWarn, "warning":
		return SeverityWarn
	case SeverityInfo:
		return SeverityInfo
	default:
		return fallback
	}
}

func severityRank(sev string) int {
	switch sev {
	case SeverityCritical:
		return 0
	case SeverityWarn:
		return 1
	default:
		return 2
	}
}

func hostIdentityKey(h Host) string {
	name := strings.TrimSpace(h.Name)
	if src := strings.TrimSpace(h.Source); src != "" && src != name {
		return name + "@" + src
	}
	if backend := strings.TrimSpace(h.Backend); backend != "" {
		return name + "@" + backend
	}
	return name
}

func hostDisplayLabel(h Host) string {
	name := strings.TrimSpace(h.Name)
	src := strings.TrimSpace(h.Source)
	if _, after, ok := strings.Cut(src, "/"); ok {
		// Replicated sources take the form "<daemon-id>/<instance>"; never surface raw daemon IDs in UI titles.
		src = strings.TrimSpace(after)
	}
	if src != "" && src != name && src != "local" {
		return name + " [" + src + "]"
	}
	return name
}

func cmpStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
