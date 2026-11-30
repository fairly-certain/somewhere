package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type statusWorkspaceRow struct {
	Machine   string  `json:"machine" yaml:"machine"`
	Provider  string  `json:"provider" yaml:"provider"`
	State     string  `json:"state" yaml:"state"`
	RatePerHr float64 `json:"rate_usd_per_hour" yaml:"rate_usd_per_hour"`
}

type statusServiceRow struct {
	Machine   string `json:"machine" yaml:"machine"`
	Service   string `json:"service" yaml:"service"`
	Readiness string `json:"readiness" yaml:"readiness"`
	Owner     string `json:"owner,omitempty" yaml:"owner,omitempty"`
}

type statusReport struct {
	Context       string               `json:"context" yaml:"context"`
	BurnRatePerHr float64              `json:"burn_rate_usd_per_hour" yaml:"burn_rate_usd_per_hour"`
	HostPressure  *hostPressure        `json:"host_pressure,omitempty" yaml:"host_pressure,omitempty"`
	Workspaces    []statusWorkspaceRow `json:"workspaces" yaml:"workspaces"`
	Services      []statusServiceRow   `json:"services,omitempty" yaml:"services,omitempty"`
	Peers         []string             `json:"peers,omitempty" yaml:"peers,omitempty"`
}

func newStatusCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var refresh bool
	cmd := &cobra.Command{
		Use:     "status",
		Aliases: []string{"ps"},
		Short:   "Show active workspace, service readiness (listening vs ready), Context, peers, burn rate, and HostPressure",
		Args:    cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			report, err := collectStatusReport(cmd.Context(), access, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, report)
			}
			if options.format == output.Quiet {
				return nil
			}
			return renderStatusReport(cmd, report)
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to refresh inventory before reading status")
	return cmd
}

func collectStatusReport(ctx context.Context, access daemonAccess, refresh bool) (statusReport, error) {
	report := statusReport{
		Context:    cmpOr(access.contextName, "default"),
		Workspaces: []statusWorkspaceRow{},
	}

	var opts fleetReadOptions
	if refresh {
		zero := 0
		wait := defaultFleetRefreshWaitSeconds
		opts = fleetReadOptions{MaxAge: &zero, Wait: &wait}
	}
	machines, err := access.machinesWithOptions(ctx, opts)
	if err != nil {
		return statusReport{}, err
	}
	providers, _ := readProviderRows(ctx, access)

	for _, row := range machines.rows {
		provRow, found := matchProviderRow(providers, row)
		rate := 0.0
		if row.Observed == "running" && found {
			rate = providerHourlyRate(provRow)
		}
		report.BurnRatePerHr += rate
		report.Workspaces = append(report.Workspaces, statusWorkspaceRow{
			Machine:   row.Machine,
			Provider:  cmpOr(row.ProviderInstance, row.Fleet.Provider),
			State:     row.Observed,
			RatePerHr: rate,
		})
	}
	sort.Slice(report.Workspaces, func(i, j int) bool {
		return report.Workspaces[i].Machine < report.Workspaces[j].Machine
	})

	report.Services = collectServiceReadiness(ctx, access)
	report.HostPressure = readStatusHostPressure(ctx, access, providers)
	if _, peers, pErr := readPeers(ctx, access.client); pErr == nil {
		for _, p := range peers {
			label := cmpOr(deref(p.DisplayName), p.Node)
			if label == "" {
				label = p.Daemon
			}
			report.Peers = append(report.Peers, label)
		}
		sort.Strings(report.Peers)
	}
	return report, nil
}

func collectServiceReadiness(ctx context.Context, access daemonAccess) []statusServiceRow {
	readyMap := map[string]bool{}
	if condView, err := access.client.view(ctx, "conditions"); err == nil {
		for _, raw := range condView.Rows {
			var row struct {
				Key     string `json:"key"`
				Subject string `json:"subject"`
				Kind    string `json:"kind"`
				Holds   bool   `json:"holds"`
				Current *struct {
					Subject string `json:"subject"`
					Kind    string `json:"kind"`
					Holds   bool   `json:"holds"`
				} `json:"current"`
			}
			if json.Unmarshal(raw, &row) != nil {
				continue
			}
			subj, kind, holds := row.Subject, row.Kind, row.Holds
			if row.Current != nil {
				subj = cmpOr(row.Current.Subject, subj)
				kind = cmpOr(row.Current.Kind, kind)
				holds = row.Current.Holds
			}
			if kind == "ready.v1" || strings.Contains(row.Key, "ready.v1") {
				if holds {
					readyMap[cmpOr(subj, row.Key)] = true
				}
			}
		}
	}

	var services []statusServiceRow
	seen := map[string]bool{}
	if claimsView, err := access.client.view(ctx, viewClaims); err == nil {
		for _, raw := range claimsView.Rows {
			var row struct {
				Subject string         `json:"subject"`
				Type    string         `json:"type"`
				Owner   string         `json:"owner"`
				Object  map[string]any `json:"object"`
				Current *struct {
					Subject string         `json:"subject"`
					Type    string         `json:"type"`
					Owner   string         `json:"owner"`
					Object  map[string]any `json:"object"`
				} `json:"current"`
			}
			if json.Unmarshal(raw, &row) != nil {
				continue
			}
			subj, typ, owner, obj := row.Subject, row.Type, row.Owner, row.Object
			if row.Current != nil {
				subj = cmpOr(row.Current.Subject, subj)
				typ = cmpOr(row.Current.Type, typ)
				owner = cmpOr(row.Current.Owner, owner)
				if row.Current.Object != nil {
					obj = row.Current.Object
				}
			}
			if !strings.Contains(typ, "service") {
				continue
			}
			svcName := ""
			if val, ok := obj["slot"].(string); ok {
				svcName = val
			} else if val, ok := obj["service"].(string); ok {
				svcName = val
			} else if val, ok := obj["value"].(string); ok {
				svcName = val
			}
			if svcName == "" {
				continue
			}
			key := subj + "#" + svcName
			if seen[key] {
				continue
			}
			seen[key] = true
			readiness := "listening"
			if readyMap[key] || readyMap[subj] || readyMap[svcName] {
				readiness = "ready"
			}
			services = append(services, statusServiceRow{
				Machine:   subj,
				Service:   svcName,
				Readiness: readiness,
				Owner:     owner,
			})
		}
	}
	sort.Slice(services, func(i, j int) bool {
		if services[i].Machine != services[j].Machine {
			return services[i].Machine < services[j].Machine
		}
		return services[i].Service < services[j].Service
	})
	return services
}

func readStatusHostPressure(ctx context.Context, access daemonAccess, providers []contract.ProviderRow) *hostPressure {
	if view, err := access.client.view(ctx, viewComputeBrief); err == nil {
		obs := observedView{Rows: view.Rows}
		if briefs, decErr := decodeComputeBriefRows(obs); decErr == nil && len(briefs) > 0 {
			hp := briefs[0].Host
			return &hp
		}
	}
	for _, p := range providers {
		if p.HostPressure != nil {
			return &hostPressure{
				Band:            string(p.HostPressure.Band),
				CPULoadRatio:    p.HostPressure.CPULoadRatio,
				MemAvailableMiB: int64(p.HostPressure.MemAvailableMib),
				ActiveHeavyJobs: p.HostPressure.ActiveHeavyJobs,
			}
		}
	}
	return nil
}

func renderStatusReport(cmd *cobra.Command, r statusReport) error {
	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Context: %s  Burn rate: $%.2f/hr\n", r.Context, r.BurnRatePerHr)
	if r.HostPressure != nil {
		_, _ = fmt.Fprintf(out, "HostPressure: band=%s cpu_load=%.2f mem_available=%dMiB heavy_jobs=%d\n",
			r.HostPressure.Band, r.HostPressure.CPULoadRatio, r.HostPressure.MemAvailableMiB, r.HostPressure.ActiveHeavyJobs)
	}
	if len(r.Peers) > 0 {
		_, _ = fmt.Fprintf(out, "Peers: %s\n", strings.Join(r.Peers, ", "))
	}
	if len(r.Workspaces) == 0 {
		_, _ = fmt.Fprintln(out, "Workspaces: none")
	} else {
		w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "WORKSPACE\tPROVIDER\tSTATE\tRATE/HR")
		for _, ws := range r.Workspaces {
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t$%.2f/hr\n", ws.Machine, ws.Provider, ws.State, ws.RatePerHr)
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	if len(r.Services) > 0 {
		w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "SERVICE\tWORKSPACE\tREADINESS\tOWNER")
		for _, svc := range r.Services {
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", svc.Service, svc.Machine, svc.Readiness, orDash(svc.Owner))
		}
		return w.Flush()
	}
	return nil
}
