package cli

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

const (
	mobileMinSlot             = 0
	mobileMaxSlot             = 63
	mobileStandardSlotLimit   = 15
	mobileBaseConsolePort     = 5554
	mobileExtendedConsolePort = 5586
	mobileBaseBridgePort      = 27183
	mobileDefaultReserveMiB   = 768
	mobileDefaultEmuRAMMiB    = 1024
	mobileMaxRAMMiB           = 1048576
	mobileDefaultMaxParallel  = 4
	mobileStormThreshold      = 8
	mobileStormMaxParallel    = 2
	mobileMaxExplicitParallel = 8
	mobileDefaultStateBaseDir = "~/.local/state/sw-android"
)

// PoolAdmission captures host RAM admission math for one or more Android emulator slots.
type PoolAdmission struct {
	AvailableMiB      int    `json:"available_mib" yaml:"available_mib"`
	ReserveMiB        int    `json:"reserve_mib" yaml:"reserve_mib"`
	PerEmuMiB         int    `json:"per_emu_mib" yaml:"per_emu_mib"`
	Requested         int    `json:"requested" yaml:"requested"`
	RequiredMiB       int    `json:"required_mib" yaml:"required_mib"`
	MaxFit            int    `json:"max_fit" yaml:"max_fit"`
	FitsNow           bool   `json:"fits_now" yaml:"fits_now"`
	FitsGroup         bool   `json:"fits_group" yaml:"fits_group"`
	RemainingAfterMiB int    `json:"remaining_after_mib" yaml:"remaining_after_mib"`
	Valid             bool   `json:"valid" yaml:"valid"`
	Reason            string `json:"reason,omitempty" yaml:"reason,omitempty"`
}

// PoolSlotPlan describes one isolated Android emulator slot within a planned pool.
type PoolSlotPlan struct {
	Slot              int    `json:"slot" yaml:"slot"`
	ID                string `json:"id" yaml:"id"`
	Serial            string `json:"serial" yaml:"serial"`
	ConsolePort       int    `json:"console_port" yaml:"console_port"`
	ADBPort           int    `json:"adb_port" yaml:"adb_port"`
	BridgePort        int    `json:"bridge_port" yaml:"bridge_port"`
	StateDir          string `json:"state_dir" yaml:"state_dir"`
	ReadOnlyQuickBoot bool   `json:"read_only_quick_boot" yaml:"read_only_quick_boot"`
	FreshBootID       bool   `json:"fresh_boot_id" yaml:"fresh_boot_id"`
	IsolatedRoutes    bool   `json:"isolated_routes" yaml:"isolated_routes"`
	IsolatedFence     bool   `json:"isolated_fence" yaml:"isolated_fence"`
}

// PoolPlanOptions configures PlanAndroidPool.
type PoolPlanOptions struct {
	Count            int
	StartSlot        int
	AvailableMiB     int
	ReserveMiB       int
	PerEmuMiB        int
	Disposable       bool
	ParallelLaunches int
}

// PoolPlan is the deterministic plan returned by PlanAndroidPool and `sw mobile pool plan`.
type PoolPlan struct {
	Count                 int            `json:"count" yaml:"count"`
	Disposable            bool           `json:"disposable" yaml:"disposable"`
	ParallelLaunches      int            `json:"parallel_launches" yaml:"parallel_launches"`
	ThrottledForBootStorm bool           `json:"throttled_for_boot_storm" yaml:"throttled_for_boot_storm"`
	LaunchBatches         int            `json:"launch_batches" yaml:"launch_batches"`
	Admission             PoolAdmission  `json:"admission" yaml:"admission"`
	Slots                 []PoolSlotPlan `json:"slots" yaml:"slots"`
	Warnings              []string       `json:"warnings,omitempty" yaml:"warnings,omitempty"`
}

// AllocateEmulatorSlotPort maps slot 0..15 to standard Android ports 5554..5584
// and slot 16..63 to extended ports 5586..5680, returning (consolePort, adbPort).
func AllocateEmulatorSlotPort(slot int) (consolePort, adbPort int, err error) {
	if slot < mobileMinSlot || slot > mobileMaxSlot {
		return 0, 0, clierror.New("SW_USAGE", fmt.Sprintf("emulator slot must be between %d and %d, got %d", mobileMinSlot, mobileMaxSlot, slot))
	}
	if slot <= mobileStandardSlotLimit {
		consolePort = mobileBaseConsolePort + 2*slot
	} else {
		consolePort = mobileExtendedConsolePort + 2*(slot-16)
	}
	return consolePort, consolePort + 1, nil
}

// EvaluatePoolAdmission evaluates whether requested Android emulator slots fit in
// availableMiB while preserving reserveMiB for the host.
func EvaluatePoolAdmission(availableMiB, reserveMiB, perEmuMiB, requested int) PoolAdmission {
	adm := PoolAdmission{
		AvailableMiB: availableMiB,
		ReserveMiB:   reserveMiB,
		PerEmuMiB:    perEmuMiB,
		Requested:    requested,
	}
	switch {
	case availableMiB < 0:
		adm.Reason = "available_mib must be non-negative"
		return adm
	case reserveMiB <= 0 || reserveMiB > mobileMaxRAMMiB:
		adm.Reason = fmt.Sprintf("reserve_mib must be between 1 and %d", mobileMaxRAMMiB)
		return adm
	case perEmuMiB <= 0 || perEmuMiB > mobileMaxRAMMiB:
		adm.Reason = fmt.Sprintf("per_emu_mib must be between 1 and %d", mobileMaxRAMMiB)
		return adm
	case requested <= 0:
		adm.Reason = "requested must be a positive integer"
		return adm
	case requested > (math.MaxInt-reserveMiB)/perEmuMiB:
		adm.Reason = "requested memory overflows integer range"
		return adm
	}
	adm.Valid = true
	adm.RequiredMiB = requested*perEmuMiB + reserveMiB
	adm.RemainingAfterMiB = availableMiB - adm.RequiredMiB
	if availableMiB >= reserveMiB {
		adm.MaxFit = (availableMiB - reserveMiB) / perEmuMiB
	}
	adm.FitsNow = adm.MaxFit >= 1
	adm.FitsGroup = adm.MaxFit >= requested
	return adm
}

// EffectiveLaunchParallelism caps concurrent emulator launches to avoid boot storms.
// Defaults to min(requestedCount, 4) for up to 8 emulators and throttles to 2 when
// launching more than 8 concurrently, unless explicitLimit is in 1..8.
func EffectiveLaunchParallelism(requestedCount, explicitLimit int) int {
	if requestedCount <= 0 {
		return 0
	}
	if explicitLimit >= 1 && explicitLimit <= mobileMaxExplicitParallel {
		return min(explicitLimit, requestedCount)
	}
	if requestedCount > mobileStormThreshold {
		return mobileStormMaxParallel
	}
	return min(requestedCount, mobileDefaultMaxParallel)
}

func mobileSlotStateDir(slot int) string {
	if slot == 0 {
		return mobileDefaultStateBaseDir
	}
	return fmt.Sprintf("%s/slot-%d", mobileDefaultStateBaseDir, slot)
}

// PlanAndroidPool builds and validates an isolated Android emulator slot plan.
func PlanAndroidPool(opts PoolPlanOptions) (PoolPlan, error) {
	maxSlots := mobileMaxSlot - mobileMinSlot + 1
	if opts.Count < 1 || opts.Count > maxSlots {
		return PoolPlan{}, clierror.New("SW_USAGE", fmt.Sprintf("--count must be between 1 and %d", maxSlots))
	}
	if opts.StartSlot < mobileMinSlot || opts.StartSlot > mobileMaxSlot || opts.StartSlot+opts.Count > maxSlots {
		return PoolPlan{}, clierror.New("SW_USAGE", fmt.Sprintf("slot range %d..%d exceeds supported range %d..%d", opts.StartSlot, opts.StartSlot+opts.Count-1, mobileMinSlot, mobileMaxSlot))
	}
	if opts.ParallelLaunches < 0 || opts.ParallelLaunches > mobileMaxExplicitParallel {
		return PoolPlan{}, clierror.New("SW_USAGE", fmt.Sprintf("--parallel-launches must be between 1 and %d (or 0 for auto)", mobileMaxExplicitParallel))
	}
	adm := EvaluatePoolAdmission(opts.AvailableMiB, opts.ReserveMiB, opts.PerEmuMiB, opts.Count)
	if !adm.Valid {
		return PoolPlan{}, clierror.New("SW_USAGE", adm.Reason)
	}
	parallel := EffectiveLaunchParallelism(opts.Count, opts.ParallelLaunches)
	batches := (opts.Count + parallel - 1) / parallel
	throttled := opts.ParallelLaunches == 0 && opts.Count > mobileStormThreshold

	slots := make([]PoolSlotPlan, 0, opts.Count)
	seenSlots := make(map[int]bool, opts.Count)
	seenConsole := make(map[int]bool, opts.Count)
	seenADB := make(map[int]bool, opts.Count)
	seenBridge := make(map[int]bool, opts.Count)
	seenDirs := make(map[string]bool, opts.Count)

	for offset := range opts.Count {
		slot := opts.StartSlot + offset
		consolePort, adbPort, err := AllocateEmulatorSlotPort(slot)
		if err != nil {
			return PoolPlan{}, err
		}
		bridgePort := mobileBaseBridgePort + slot
		stateDir := mobileSlotStateDir(slot)
		if seenSlots[slot] || seenConsole[consolePort] || seenADB[adbPort] || seenBridge[bridgePort] || seenDirs[stateDir] {
			return PoolPlan{}, clierror.New("SW_MOBILE_POOL", fmt.Sprintf("slot isolation collision detected for slot %d", slot))
		}
		seenSlots[slot] = true
		seenConsole[consolePort] = true
		seenADB[adbPort] = true
		seenBridge[bridgePort] = true
		seenDirs[stateDir] = true
		slots = append(slots, PoolSlotPlan{
			Slot:              slot,
			ID:                fmt.Sprintf("emu-%d", consolePort),
			Serial:            fmt.Sprintf("emulator-%d", consolePort),
			ConsolePort:       consolePort,
			ADBPort:           adbPort,
			BridgePort:        bridgePort,
			StateDir:          stateDir,
			ReadOnlyQuickBoot: opts.Disposable,
			FreshBootID:       true,
			IsolatedRoutes:    true,
			IsolatedFence:     true,
		})
	}

	var warnings []string
	if !adm.FitsGroup {
		warnings = append(warnings, fmt.Sprintf("insufficient host RAM for %d slot(s): available %d MiB < required %d MiB (max_fit=%d)", opts.Count, adm.AvailableMiB, adm.RequiredMiB, adm.MaxFit))
	}
	if opts.Count > 1 && !opts.Disposable {
		warnings = append(warnings, "disposable=false: slots will not pass -read-only, so Quick Boot ram.img pages cannot be safely shared across concurrent clones")
	}
	if throttled {
		warnings = append(warnings, fmt.Sprintf("auto-throttling parallel launches to %d for %d emulators to avoid boot storms", parallel, opts.Count))
	}
	return PoolPlan{
		Count:                 opts.Count,
		Disposable:            opts.Disposable,
		ParallelLaunches:      parallel,
		ThrottledForBootStorm: throttled,
		LaunchBatches:         batches,
		Admission:             adm,
		Slots:                 slots,
		Warnings:              warnings,
	}, nil
}

func parseMemAvailableMiB(data []byte) (int, error) {
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "MemAvailable:" {
			continue
		}
		if len(fields) >= 3 && fields[2] != "kB" && fields[2] != "KB" {
			return 0, clierror.New("SW_USAGE", "unexpected MemAvailable unit: "+fields[2])
		}
		kib, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || kib < 0 {
			return 0, clierror.New("SW_USAGE", "invalid MemAvailable value: "+fields[1])
		}
		mib := kib / 1024
		if mib > math.MaxInt {
			return 0, clierror.New("SW_USAGE", "MemAvailable overflows integer range")
		}
		return int(mib), nil
	}
	return 0, clierror.New("SW_USAGE", "MemAvailable not found in /proc/meminfo")
}

func readLocalMemAvailableMiB() (int, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, clierror.New("SW_USAGE", "cannot read /proc/meminfo; pass --available-mib explicitly").WithCause(err)
	}
	return parseMemAvailableMiB(data)
}

func (m mobileCLI) addPoolCommands(parent *cobra.Command) {
	pool := &cobra.Command{
		Use:         "pool",
		Short:       "Plan RAM-gated shared Quick Boot Android emulator pools",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
	}
	var opts PoolPlanOptions
	opts.AvailableMiB = -1
	planCmd := &cobra.Command{
		Use:         "plan",
		Short:       "Validate slot isolation, RAM admission and launch throttling without starting emulators",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			availableSet := cmd.Flags().Changed("available-mib")
			if availableSet {
				if opts.AvailableMiB < 0 {
					return clierror.New("SW_USAGE", "--available-mib must be non-negative")
				}
			} else {
				available, err := readLocalMemAvailableMiB()
				if err != nil {
					return err
				}
				opts.AvailableMiB = available
			}
			plan, err := PlanAndroidPool(opts)
			if err != nil {
				return err
			}
			if structured(m.options.format) {
				return encodeOutput(cmd.OutOrStdout(), m.options.format, plan)
			}
			if m.options.format == output.Quiet {
				return nil
			}
			return plan.table(cmd)
		},
	}
	flags := planCmd.Flags()
	flags.IntVar(&opts.Count, "count", 1, "Number of emulator slots to plan (1..64)")
	flags.IntVar(&opts.StartSlot, "start-slot", 0, "First slot index (0..63)")
	flags.IntVar(&opts.AvailableMiB, "available-mib", -1, "Host MemAvailable in MiB (default: read /proc/meminfo)")
	flags.IntVar(&opts.PerEmuMiB, "ram-mib", mobileDefaultEmuRAMMiB, "Memory budget per emulator in MiB")
	flags.IntVar(&opts.ReserveMiB, "reserve-mib", mobileDefaultReserveMiB, "Host memory reserve in MiB")
	flags.BoolVar(&opts.Disposable, "disposable", false, "Plan read-only disposable Quick Boot clones (-read-only)")
	flags.IntVar(&opts.ParallelLaunches, "parallel-launches", 0, "Max concurrent launches (1..8; 0 selects auto-throttle)")
	pool.AddCommand(planCmd)
	parent.AddCommand(pool)
}

func (p PoolPlan) table(cmd *cobra.Command) error {
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "AVAILABLE\t%d MiB\nRESERVE\t%d MiB\nPER EMULATOR\t%d MiB\nREQUESTED\t%d (required %d MiB, max_fit=%d, fits_now=%t, fits_group=%t, remaining=%d MiB)\nDISPOSABLE\t%t\nPARALLEL\t%d (batches=%d, storm_throttled=%t)\n\n",
		p.Admission.AvailableMiB,
		p.Admission.ReserveMiB,
		p.Admission.PerEmuMiB,
		p.Admission.Requested,
		p.Admission.RequiredMiB,
		p.Admission.MaxFit,
		p.Admission.FitsNow,
		p.Admission.FitsGroup,
		p.Admission.RemainingAfterMiB,
		p.Disposable,
		p.ParallelLaunches,
		p.LaunchBatches,
		p.ThrottledForBootStorm,
	)
	fmt.Fprintln(tw, "SLOT\tID\tSERIAL\tCONSOLE\tADB\tBRIDGE\tREAD_ONLY\tSTATE_DIR")
	for _, s := range p.Slots {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%d\t%d\t%d\t%t\t%s\n",
			s.Slot, s.ID, s.Serial, s.ConsolePort, s.ADBPort, s.BridgePort, s.ReadOnlyQuickBoot, s.StateDir)
	}
	for _, w := range p.Warnings {
		fmt.Fprintf(tw, "\nWARNING\t%s\n", w)
	}
	return tw.Flush()
}
