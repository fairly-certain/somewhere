package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

const (
	viewComputeBrief = "compute-brief"
	strategySync     = "sync"
	strategyOverlay  = "overlay"
	strategyNone     = "none"
)

type hostPressure struct {
	Band            string  `json:"band" yaml:"band"`
	CPULoadRatio    float64 `json:"cpu_load_ratio" yaml:"cpu_load_ratio"`
	MemAvailableMiB int64   `json:"mem_available_mib" yaml:"mem_available_mib"`
	MemTotalMiB     int64   `json:"mem_total_mib,omitempty" yaml:"mem_total_mib,omitempty"`
	ActiveHeavyJobs int     `json:"active_heavy_jobs" yaml:"active_heavy_jobs"`
}

type briefPolicy struct {
	AutoOffloadTiers    []string `json:"auto_offload_tiers" yaml:"auto_offload_tiers"`
	PaygRequiresApprove bool     `json:"payg_requires_approval" yaml:"payg_requires_approval"`
}

type briefProfile struct {
	ID     string   `json:"id" yaml:"id"`
	MemMiB int64    `json:"mem_mib,omitempty" yaml:"mem_mib,omitempty"`
	UsdH   float64  `json:"usd_h,omitempty" yaml:"usd_h,omitempty"`
	Tags   []string `json:"tags,omitempty" yaml:"tags,omitempty"`
}

type briefPool struct {
	Pool                  string         `json:"pool" yaml:"pool"`
	AccountScope          string         `json:"account_scope,omitempty" yaml:"account_scope,omitempty"`
	OwnerContext          string         `json:"owner_context,omitempty" yaml:"owner_context,omitempty"`
	Accessible            *bool          `json:"accessible,omitempty" yaml:"accessible,omitempty"`
	Kind                  string         `json:"kind" yaml:"kind"`
	BillingModel          string         `json:"billing_model" yaml:"billing_model"`
	Residency             string         `json:"residency,omitempty" yaml:"residency,omitempty"`
	AvailableMiB          int64          `json:"available_mib,omitempty" yaml:"available_mib,omitempty"`
	AllowanceRemainingUSD *float64       `json:"allowance_remaining_usd,omitempty" yaml:"allowance_remaining_usd,omitempty"`
	AllowanceLimitUSD     *float64       `json:"allowance_limit_usd,omitempty" yaml:"allowance_limit_usd,omitempty"`
	Running               string         `json:"running,omitempty" yaml:"running,omitempty"`
	Starts24h             string         `json:"starts_24h,omitempty" yaml:"starts_24h,omitempty"`
	PausedUsdH            *float64       `json:"paused_usd_h,omitempty" yaml:"paused_usd_h,omitempty"`
	Profiles              []briefProfile `json:"profiles,omitempty" yaml:"profiles,omitempty"`
}

type briefPaygSummary struct {
	Count     int      `json:"count" yaml:"count"`
	Instances []string `json:"instances,omitempty" yaml:"instances,omitempty"`
	Note      string   `json:"note,omitempty" yaml:"note,omitempty"`
}

type briefAction struct {
	Capability string `json:"capability" yaml:"capability"`
	When       string `json:"when,omitempty" yaml:"when,omitempty"`
}

type computeBrief struct {
	Cursor         string            `json:"cursor,omitempty" yaml:"cursor,omitempty"`
	Host           hostPressure      `json:"host" yaml:"host"`
	Policy         briefPolicy       `json:"policy" yaml:"policy"`
	ActivePools    []briefPool       `json:"active_pools" yaml:"active_pools"`
	Alerts         []string          `json:"alerts,omitempty" yaml:"alerts,omitempty"`
	PaygSummary    *briefPaygSummary `json:"payg_summary,omitempty" yaml:"payg_summary,omitempty"`
	CatalogOmitted int               `json:"catalog_omitted,omitempty" yaml:"catalog_omitted,omitempty"`
	NextActions    []briefAction     `json:"next_actions,omitempty" yaml:"next_actions,omitempty"`
}

type workloadOverlay struct {
	Local string `json:"local" yaml:"local"`
	Guest string `json:"guest" yaml:"guest"`
}

type workloadSpec struct {
	Description           string            `json:"description,omitempty" yaml:"description,omitempty"`
	Command               string            `json:"command" yaml:"command"`
	Strategy              string            `json:"strategy,omitempty" yaml:"strategy,omitempty"`
	MemoryMiB             int64             `json:"memory_mib,omitempty" yaml:"memory_mib,omitempty"`
	Tags                  []string          `json:"tags,omitempty" yaml:"tags,omitempty"`
	Shape                 string            `json:"shape,omitempty" yaml:"shape,omitempty"`
	Residency             string            `json:"residency,omitempty" yaml:"residency,omitempty"`
	NeedsVPN              bool              `json:"needs_vpn,omitempty" yaml:"needs_vpn,omitempty"`
	Shards                int               `json:"shards,omitempty" yaml:"shards,omitempty"`
	EstimatedDurationSecs int               `json:"estimated_duration_secs,omitempty" yaml:"estimated_duration_secs,omitempty"`
	LeaseMinutes          int               `json:"lease_minutes,omitempty" yaml:"lease_minutes,omitempty"`
	RepoDir               string            `json:"repo_dir,omitempty" yaml:"repo_dir,omitempty"`
	PreservePaths         []string          `json:"preserve_paths,omitempty" yaml:"preserve_paths,omitempty"`
	Overlays              []workloadOverlay `json:"overlays,omitempty" yaml:"overlays,omitempty"`
	Artifacts             []string          `json:"artifacts,omitempty" yaml:"artifacts,omitempty"`
	PullDest              string            `json:"pull_dest,omitempty" yaml:"pull_dest,omitempty"`
}

type workloadManifest struct {
	Version       int                     `json:"version" yaml:"version"`
	RepoDir       string                  `json:"repo_dir,omitempty" yaml:"repo_dir,omitempty"`
	PreservePaths []string                `json:"preserve_paths,omitempty" yaml:"preserve_paths,omitempty"`
	Workloads     map[string]workloadSpec `json:"workloads" yaml:"workloads"`
}

func newComputeCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{
		Use:   "compute",
		Short: "Inspect live host pressure, active compute pools, and offload readiness",
		Long:  "Reads compact compute telemetry from swd (compute-brief) alongside any repository .somewhere/workloads.yaml manifest.",
		Args:  cobra.NoArgs,
	}
	command.AddCommand(newComputeBriefCommand(options, daemon))
	return command
}

func newComputeBriefCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var refresh bool
	command := &cobra.Command{
		Use:   "brief",
		Short: "Show compact host pressure, active compute pools, alerts, and local workloads",
		Long: "Reads the compute-brief View from swd (<= 2 KiB even with 150+ providers), " +
			"summarizing local host pressure, deduplicated active pools, active billing/quota alerts, " +
			"PAYG counts, and any discovered local .somewhere/workloads.yaml tasks.",
		Args: cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := observe(cmd, daemon, viewComputeBrief, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			briefs, err := decodeComputeBriefRows(view)
			if err != nil {
				return err
			}
			manifestPath, manifest, manifestErr := discoverLocalManifestSummary("")
			ctxName, unboundNonDefault := activeContextNoteFor(cmd, daemon, "")
			return printObserved(cmd, options.format, view, func(w io.Writer) error {
				return renderComputeBriefTable(w, view.Cursor, briefs, manifestPath, manifest, manifestErr, ctxName, unboundNonDefault)
			})
		},
	}
	command.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to refresh provider telemetry before reading compute-brief")
	return command
}

func discoverWorkloadManifest(startDir string) (string, bool, error) {
	dir := strings.TrimSpace(startDir)
	if dir == "" {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			return "", false, err
		}
	}
	for cur := dir; ; cur = filepath.Dir(cur) {
		candidate := filepath.Join(cur, ".somewhere", "workloads.yaml")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, true, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", false, nil
		}
	}
}

func loadWorkloadManifest(path string) (*workloadManifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m workloadManifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func discoverLocalManifestSummary(startDir string) (string, *workloadManifest, error) {
	manifestPath, found, err := discoverWorkloadManifest(startDir)
	if err != nil || !found {
		return "", nil, err
	}
	manifest, err := loadWorkloadManifest(manifestPath)
	if err != nil {
		return manifestPath, nil, err
	}
	return manifestPath, manifest, nil
}

func renderComputeBriefTable(
	w io.Writer,
	cursor string,
	briefs []computeBrief,
	manifestPath string,
	manifest *workloadManifest,
	manifestErr error,
	ctxName string,
	unboundNonDefault bool,
) error {
	if ctxLabel := strings.TrimSpace(ctxName); ctxLabel != "" {
		if unboundNonDefault {
			if _, err := fmt.Fprintf(w, "CONTEXT: %s (non-default context active in unbound repo; switch with 'sw context use default' if unintended)\n", ctxLabel); err != nil {
				return err
			}
		} else {
			if _, err := fmt.Fprintf(w, "CONTEXT: %s\n", ctxLabel); err != nil {
				return err
			}
		}
	}
	if len(briefs) == 0 {
		if _, err := fmt.Fprintln(w, "no compute-brief telemetry available"); err != nil {
			return err
		}
	} else {
		brief := briefs[0]
		memTotal := ""
		if brief.Host.MemTotalMiB > 0 {
			memTotal = fmt.Sprintf("/%dMiB", brief.Host.MemTotalMiB)
		}
		if _, err := fmt.Fprintf(
			w,
			"HOST: band=%s cpu_load=%.2f mem_available=%dMiB%s heavy_jobs=%d\n",
			brief.Host.Band,
			brief.Host.CPULoadRatio,
			brief.Host.MemAvailableMiB,
			memTotal,
			brief.Host.ActiveHeavyJobs,
		); err != nil {
			return err
		}
		tiers := "-"
		if len(brief.Policy.AutoOffloadTiers) > 0 {
			tiers = strings.Join(brief.Policy.AutoOffloadTiers, ",")
		}
		cursorNote := ""
		if cursor != "" {
			cursorNote = " cursor=" + cursor
		}
		if _, err := fmt.Fprintf(
			w,
			"POLICY: auto_offload=[%s] payg_requires_approval=%t%s\n",
			tiers,
			brief.Policy.PaygRequiresApprove,
			cursorNote,
		); err != nil {
			return err
		}
		if len(brief.ActivePools) > 0 {
			hasOwner := false
			for _, pool := range brief.ActivePools {
				if strings.TrimSpace(pool.OwnerContext) != "" {
					hasOwner = true
					break
				}
			}
			table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
			if hasOwner {
				_, _ = fmt.Fprintln(table, "POOL\tOWNER\tKIND\tBILLING\tRESIDENCY\tCAPACITY/QUOTA\tALLOWANCE\tPROFILES")
			} else {
				_, _ = fmt.Fprintln(table, "POOL\tKIND\tBILLING\tRESIDENCY\tCAPACITY/QUOTA\tALLOWANCE\tPROFILES")
			}
			for _, pool := range brief.ActivePools {
				residency := pool.Residency
				if residency == "" {
					residency = "-"
				}
				if hasOwner {
					owner := strings.TrimSpace(pool.OwnerContext)
					if owner == "" {
						owner = "-"
					} else if pool.Accessible != nil && !*pool.Accessible {
						owner += " (inaccessible)"
					}
					_, _ = fmt.Fprintf(
						table,
						"%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
						pool.Pool,
						owner,
						pool.Kind,
						pool.BillingModel,
						residency,
						formatBriefPoolCapacity(pool),
						formatBriefPoolAllowance(pool),
						formatBriefProfiles(pool.Profiles),
					)
				} else {
					_, _ = fmt.Fprintf(
						table,
						"%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
						pool.Pool,
						pool.Kind,
						pool.BillingModel,
						residency,
						formatBriefPoolCapacity(pool),
						formatBriefPoolAllowance(pool),
						formatBriefProfiles(pool.Profiles),
					)
				}
			}
			if err := table.Flush(); err != nil {
				return err
			}
		}
		for _, alert := range brief.Alerts {
			if _, err := fmt.Fprintf(w, "ALERT: %s\n", alert); err != nil {
				return err
			}
		}
		if brief.PaygSummary != nil && brief.PaygSummary.Count > 0 {
			instList := strings.Join(brief.PaygSummary.Instances, ", ")
			if instList == "" {
				instList = "none listed"
			}
			note := ""
			if brief.PaygSummary.Note != "" {
				note = " — " + brief.PaygSummary.Note
			}
			if _, err := fmt.Fprintf(w, "PAYG: %d (%s)%s\n", brief.PaygSummary.Count, instList, note); err != nil {
				return err
			}
		}
		if brief.CatalogOmitted > 0 {
			if _, err := fmt.Fprintf(w, "CATALOG OMITTED: %d\n", brief.CatalogOmitted); err != nil {
				return err
			}
		}
		allRemoteInaccessible, crossCtxOwners, targetPool, targetOwner := computeBriefCrossContextOwners(brief, ctxName, unboundNonDefault)
		for _, owner := range crossCtxOwners {
			if _, err := fmt.Fprintf(w, "NOTE: pools owned by '%s' require --context %s (or 'sw context use %s')\n", owner, owner, owner); err != nil {
				return err
			}
		}
		if len(brief.NextActions) > 0 {
			var parts []string
			for _, action := range brief.NextActions {
				label := formatBriefNextAction(action.Capability, allRemoteInaccessible, crossCtxOwners, targetPool, targetOwner)
				parts = append(parts, label)
			}
			if _, err := fmt.Fprintf(w, "NEXT ACTIONS: %s\n", strings.Join(parts, ", ")); err != nil {
				return err
			}
		}
	}
	if manifestErr != nil {
		_, err := fmt.Fprintf(w, "WORKLOADS: error reading %s: %v\n", manifestPath, manifestErr)
		return err
	}
	if manifest != nil && len(manifest.Workloads) > 0 {
		if _, err := fmt.Fprintf(w, "LOCAL WORKLOADS (%s):\n", manifestPath); err != nil {
			return err
		}
		names := make([]string, 0, len(manifest.Workloads))
		for name := range manifest.Workloads {
			names = append(names, name)
		}
		sort.Strings(names)
		table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(table, "WORKLOAD\tSTRATEGY\tMEMORY\tTAGS\tCOMMAND")
		for _, name := range names {
			wl := manifest.Workloads[name]
			strategy := wl.Strategy
			if strategy == "" {
				strategy = strategySync
			}
			mem := "-"
			if wl.MemoryMiB > 0 {
				mem = fmt.Sprintf("%dMiB", wl.MemoryMiB)
			}
			tags := "-"
			if len(wl.Tags) > 0 {
				tags = strings.Join(wl.Tags, ",")
			}
			_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\n", name, strategy, mem, tags, wl.Command)
		}
		return table.Flush()
	}
	return nil
}

func computeBriefCrossContextOwners(brief computeBrief, ctxName string, unboundNonDefault bool) (allRemoteInaccessible bool, owners []string, targetPool, targetOwner string) {
	ctxName = strings.TrimSpace(ctxName)
	remoteCount := 0
	inaccessibleCount := 0
	seen := make(map[string]struct{})
	addOwner := func(owner string) {
		owner = strings.TrimSpace(owner)
		if owner == "" {
			return
		}
		if _, ok := seen[owner]; ok {
			return
		}
		seen[owner] = struct{}{}
		owners = append(owners, owner)
	}
	for _, pool := range brief.ActivePools {
		if pool.BillingModel == "local_free" {
			continue
		}
		remoteCount++
		owner := strings.TrimSpace(pool.OwnerContext)
		inaccessible := (pool.Accessible != nil && !*pool.Accessible) ||
			(pool.Accessible == nil && unboundNonDefault && owner != "" && owner != ctxName)
		if inaccessible {
			inaccessibleCount++
			addOwner(owner)
			if targetOwner == "" && owner != "" {
				targetOwner = owner
				targetPool = strings.TrimSpace(pool.Pool)
			}
		} else if unboundNonDefault && owner != "" && owner != ctxName {
			addOwner(owner)
		}
	}
	sort.Strings(owners)
	return remoteCount > 0 && inaccessibleCount == remoteCount, owners, targetPool, targetOwner
}

func formatBriefNextAction(action string, allRemoteInaccessible bool, crossCtxOwners []string, targetPool, targetOwner string) string {
	if !allRemoteInaccessible || len(crossCtxOwners) == 0 {
		return action
	}
	owner := strings.TrimSpace(targetOwner)
	if owner == "" {
		owner = crossCtxOwners[0]
	}
	if strings.HasPrefix(strings.TrimSpace(action), "sw ") {
		segments := strings.Split(action, " && ")
		for i, seg := range segments {
			segments[i] = prependSwContext(seg, owner, targetPool)
		}
		return strings.Join(segments, " && ")
	}
	if strings.Contains(action, "--context") {
		return action
	}
	return fmt.Sprintf("%s (requires --context %s)", action, owner)
}

func prependSwContext(seg, owner, targetPool string) string {
	seg = strings.TrimSpace(seg)
	if !strings.HasPrefix(seg, "sw ") {
		return seg
	}
	head, tail, hasTail := strings.Cut(seg, " -- ")
	if strings.HasPrefix(head, "sw --context ") || strings.HasPrefix(head, "sw --context=") {
		return seg
	}
	if targetPool != "" {
		head = strings.Replace(head, "--provider <instance>", "--provider "+targetPool, 1)
	}
	if fields := strings.Fields(head); len(fields) >= 2 {
		for i := 1; i < len(fields); i++ {
			if fields[i] == "--context" && i+1 < len(fields) {
				ctxVal := fields[i+1]
				cleaned := make([]string, 0, len(fields)-2)
				cleaned = append(cleaned, fields[1:i]...)
				cleaned = append(cleaned, fields[i+2:]...)
				rebuilt := "sw --context " + ctxVal + " " + strings.Join(cleaned, " ")
				if hasTail {
					return rebuilt + " -- " + tail
				}
				return rebuilt
			}
			if ctxVal, ok := strings.CutPrefix(fields[i], "--context="); ok && ctxVal != "" {
				cleaned := make([]string, 0, len(fields)-1)
				cleaned = append(cleaned, fields[1:i]...)
				cleaned = append(cleaned, fields[i+1:]...)
				rebuilt := "sw --context " + ctxVal + " " + strings.Join(cleaned, " ")
				if hasTail {
					return rebuilt + " -- " + tail
				}
				return rebuilt
			}
		}
	}
	rebuilt := "sw --context " + owner + " " + strings.TrimPrefix(head, "sw ")
	if hasTail {
		return rebuilt + " -- " + tail
	}
	return rebuilt
}

func formatBriefPoolCapacity(pool briefPool) string {
	var parts []string
	if pool.AvailableMiB > 0 {
		parts = append(parts, fmt.Sprintf("%dMiB avail", pool.AvailableMiB))
	}
	if pool.Running != "" {
		parts = append(parts, "running="+pool.Running)
	}
	if pool.Starts24h != "" {
		parts = append(parts, "starts_24h="+pool.Starts24h)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

func formatBriefPoolAllowance(pool briefPool) string {
	var parts []string
	if pool.AllowanceRemainingUSD != nil && pool.AllowanceLimitUSD != nil {
		parts = append(parts, fmt.Sprintf("$%.2f/$%.2f", *pool.AllowanceRemainingUSD, *pool.AllowanceLimitUSD))
	} else if pool.AllowanceRemainingUSD != nil {
		parts = append(parts, fmt.Sprintf("$%.2f left", *pool.AllowanceRemainingUSD))
	}
	if pool.PausedUsdH != nil {
		parts = append(parts, fmt.Sprintf("paused=$%.3f/h", *pool.PausedUsdH))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

func formatBriefProfiles(profiles []briefProfile) string {
	if len(profiles) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(profiles))
	for _, p := range profiles {
		label := p.ID
		var meta []string
		if p.MemMiB > 0 {
			meta = append(meta, fmt.Sprintf("%dMiB", p.MemMiB))
		}
		if p.UsdH > 0 {
			meta = append(meta, fmt.Sprintf("$%.3f/h", p.UsdH))
		}
		if len(p.Tags) > 0 {
			meta = append(meta, "["+strings.Join(p.Tags, ",")+"]")
		}
		if len(meta) > 0 {
			label += " (" + strings.Join(meta, " ") + ")"
		}
		parts = append(parts, label)
	}
	return strings.Join(parts, ", ")
}

// decodeComputeBriefRows decodes compiled PacketRow objects from compute-brief
// directly into computeBrief, falling back to {"current": ...} when wrapped.
func decodeComputeBriefRows(v observedView) ([]computeBrief, error) {
	out := make([]computeBrief, 0, len(v.Rows))
	for _, raw := range v.Rows {
		var envelope struct {
			Current json.RawMessage `json:"current"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			return nil, err
		}
		target := raw
		if trimmed := bytes.TrimSpace(envelope.Current); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			target = envelope.Current
		}
		var brief computeBrief
		if err := json.Unmarshal(target, &brief); err != nil {
			return nil, err
		}
		out = append(out, brief)
	}
	return out, nil
}
