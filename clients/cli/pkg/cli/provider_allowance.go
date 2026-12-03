package cli

import (
	"fmt"
	"sort"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type providerAllowanceRow struct {
	Instance             string   `json:"instance" yaml:"instance"`
	Kind                 string   `json:"kind" yaml:"kind"`
	BillingModel         string   `json:"billing_model" yaml:"billing_model"`
	RateUSDPerHour       float64  `json:"rate_usd_per_hour" yaml:"rate_usd_per_hour"`
	RateUnknown          bool     `json:"rate_unknown,omitempty" yaml:"rate_unknown,omitempty"`
	MaxLeaseHours        float64  `json:"max_lease_hours" yaml:"max_lease_hours"`
	Shards               int      `json:"shards" yaml:"shards"`
	EstimatedRunCostUSD  float64  `json:"estimated_run_cost_usd" yaml:"estimated_run_cost_usd"`
	ActiveReservations   int      `json:"active_reservations" yaml:"active_reservations"`
	AllowanceRemainingUS *float64 `json:"allowance_remaining_usd,omitempty" yaml:"allowance_remaining_usd,omitempty"`
	AllowanceLimitUSD    *float64 `json:"allowance_limit_usd,omitempty" yaml:"allowance_limit_usd,omitempty"`
	DailySpendCapUSD     *float64 `json:"daily_spend_cap_usd,omitempty" yaml:"daily_spend_cap_usd,omitempty"`
}

func newProviderAllowanceCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		shards        int
		maxLeaseHours float64
		refresh       bool
	)
	cmd := &cobra.Command{
		Use:   "allowance",
		Short: "Inspect ComputeAllowance (rate x max_lease_hours x shards), active reservations, and daily spend caps",
		Args:  cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if shards < 1 || shards > 64 {
				return printRefusal(cmd, options.format, clierror.New("SW_USAGE", "--shards must be between 1 and 64"))
			}
			if maxLeaseHours <= 0 {
				return printRefusal(cmd, options.format, clierror.New("SW_USAGE", "--max-lease-hours must be positive"))
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if refresh {
				_, _ = observe(cmd, daemon, viewProviders, true)
			}
			providers, err := readProviderRows(cmd.Context(), access)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			sort.Slice(providers, func(i, j int) bool {
				return providers[i].Instance < providers[j].Instance
			})
			rows := make([]providerAllowanceRow, 0, len(providers))
			for _, p := range providers {
				rate, known := providerHourlyRateKnown(p)
				billing := "-"
				if p.Economics != nil && p.Economics.BillingModel != "" {
					billing = string(p.Economics.BillingModel)
				}
				active := p.Resources
				if p.Economics != nil && p.Economics.Quotas != nil && p.Economics.Quotas.ActiveSandboxes != nil {
					active = p.Economics.Quotas.ActiveSandboxes.Used
				}
				row := providerAllowanceRow{
					Instance:            p.Instance,
					Kind:                p.Kind,
					BillingModel:        billing,
					RateUSDPerHour:      rate,
					RateUnknown:         !known,
					MaxLeaseHours:       maxLeaseHours,
					Shards:              shards,
					EstimatedRunCostUSD: rate * maxLeaseHours * float64(shards),
					ActiveReservations:  active,
				}
				if p.Economics != nil && p.Economics.Allowance != nil {
					row.AllowanceRemainingUS = p.Economics.Allowance.IncludedRemainingUsd
					row.AllowanceLimitUSD = p.Economics.Allowance.IncludedTotalUsd
				}
				rows = append(rows, row)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, rows)
			}
			if options.format == output.Quiet {
				return nil
			}
			return renderProviderAllowanceTable(cmd, rows)
		},
	}
	cmd.Flags().IntVar(&shards, "shards", 1, "Shard count used for rate x max_lease_hours x shards estimate")
	cmd.Flags().Float64Var(&maxLeaseHours, "max-lease-hours", 0.25, "Maximum lease duration in hours (default: 0.25 = 15m)")
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to refresh provider economics first")
	return cmd
}

func renderProviderAllowanceTable(cmd *cobra.Command, rows []providerAllowanceRow) error {
	if len(rows) == 0 {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), "no providers configured")
		return err
	}
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "INSTANCE\tBILLING\tRATE/HR\tEST_RUN(rate*lease*shards)\tACTIVE\tALLOWANCE")
	for _, r := range rows {
		allow := "-"
		if r.AllowanceRemainingUS != nil && r.AllowanceLimitUSD != nil {
			allow = fmt.Sprintf("$%.2f/$%.2f", *r.AllowanceRemainingUS, *r.AllowanceLimitUSD)
		} else if r.AllowanceRemainingUS != nil {
			allow = fmt.Sprintf("$%.2f left", *r.AllowanceRemainingUS)
		} else if r.BillingModel == string(contract.ProviderEconomicsBillingModelLocalFree) {
			allow = "unlimited (local_free)"
		}
		rateCell := fmt.Sprintf("$%.3f/hr", r.RateUSDPerHour)
		estCell := fmt.Sprintf("$%.3f (%.2fh x %d)", r.EstimatedRunCostUSD, r.MaxLeaseHours, r.Shards)
		if r.RateUnknown {
			rateCell = "unknown"
			estCell = "unknown"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n",
			r.Instance, r.BillingModel, rateCell, estCell, r.ActiveReservations, allow)
	}
	return w.Flush()
}
