package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/fairly-certain/somewhere/clients/cli/internal/fanout"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

const (
	defaultFanoutMachines = 4
	// maxFanoutMachines is how many calls swd runs at once on one cloud provider, and each
	// machine holds one for as long as its job runs.
	maxFanoutMachines = 64
	// Under nine minutes a provider answers when the command ends. Some poll for longer ones.
	defaultFanoutJobSeconds   = 480
	defaultFanoutSetupSeconds = 900
)

var fanoutPrefix = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

type fanoutFlags struct {
	machines, retries, memoryMiB      int
	provider, sync, setup, jobs       string
	out, logs, name, reuse            string
	include, collect                  []string
	keep, allowPayg, noCopies, noWait bool
	timeout, setupTimeout             *durationSecondsFlag
	prefix, root, workdir             string
	names                             []string
	command                           []string
	reused                            map[string]bool
	taken                             map[int]bool
	staging, scratch, outAbs, logsAbs string
}

func newFanoutCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner) *cobra.Command {
	if commandRunner == nil {
		commandRunner = runner.ExecRunner{}
	}
	f := fanoutFlags{
		timeout: newDurationSecondsFlag(defaultFanoutJobSeconds, ""), setupTimeout: newDurationSecondsFlag(defaultFanoutSetupSeconds, ""),
	}
	cmd := &cobra.Command{
		Use:   "fanout --jobs <list> [flags] -- <command with {n}>",
		Short: "Split a job over many machines and collect the files",
		Long: "Runs one command once per job over a set of new machines, with {n} standing for the job.\n\n" +
			"Each machine is created without credentials, is sent the --sync folder, runs the --setup command and then takes " +
			"jobs until none are left. A job runs again on another machine when its machine fails, or up to --retries times when " +
			"its command does. Once machines are idle, the slowest jobs get a second copy and the first to finish is kept, so a " +
			"job must be safe to run twice (--no-copies turns this off). The machines are destroyed at the end, after an error " +
			"and on Ctrl-C, unless --keep is given. The results are printed first, and then the command waits for the machines " +
			"to go, tries again when a provider is busy, and fails when one is left. With --no-wait it ends once swd has begun " +
			"to destroy them, and nothing tries again: sw operation list --state failed shows what swd could not destroy.\n\n" +
			"The command runs in the folder that was sent, with SW_JOB set to the job. A command given as one argument with a " +
			"space in it runs in a shell. Files that --collect matches are written under --out by their path below the last " +
			"folder the pattern names in full: 'out/{n}.*' writes out/3.mp4 to <out>/3.mp4. Links are followed, but not out of " +
			"the folder. What --collect matches is deleted before each job, unless --sync sent it.\n\n" +
			"--keep leaves the machines running, and costing money, for --reuse <name>. Machines that were there before the run " +
			"are then never destroyed, also not after a failure. A machine used again is sent only the " +
			"files that changed, and runs --setup again only when the command or a file did.",
		Example: "  sw fanout --machines 16 --provider boat --sync . --setup 'npm ci' --jobs 0-33 \\\n" +
			"    --collect 'out/{n}.*' --out frames -- node render.js --part '{n}'\n" +
			"  sw fanout --reuse film --keep --machines 8 --sync . --jobs 0-33 --collect 'out/{n}.*' --out frames -- 'node render.js {n} | tee out/{n}.txt'",
		Args:        cobra.MinimumNArgs(1),
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, args []string) error {
			f.command = args
			return runFanout(cmd, options, daemon, commandRunner, f)
		},
	}
	disableInterspersedFlags(cmd)
	flags := cmd.Flags()
	flags.IntVar(&f.machines, "machines", defaultFanoutMachines, fmt.Sprintf("Most machines to use, 1 to %d; never more than there are jobs", maxFanoutMachines))
	flags.StringVar(&f.provider, "provider", "", "Provider instance (default: the cheapest healthy one with an included allowance)")
	flags.IntVar(&f.memoryMiB, "memory-mib", 0, "Memory of each new machine in MiB (default: the provider's; kept machines stay as they are)")
	flags.StringVar(&f.jobs, "jobs", "", "Jobs to run, such as 0-33, 001-120 or 1,4,intro (required)")
	flags.StringVar(&f.sync, "sync", "", "Folder to send to each machine, without what .gitignore names")
	flags.StringArrayVar(&f.include, "include", nil, "Ignored file, folder or pattern in the --sync folder to send as well (repeatable)")
	flags.StringVar(&f.setup, "setup", "", "Shell command to run once on each machine before its first job")
	flags.StringArrayVar(&f.collect, "collect", nil, "Files each job leaves, as a pattern holding {n} (repeatable; needs --out)")
	flags.StringVar(&f.out, "out", "", "Local folder for the collected files")
	flags.StringVar(&f.logs, "logs", "", "Local folder for what each job printed, as <job>.log (the last 64 KiB)")
	flags.IntVar(&f.retries, "retries", 1, "Times to run a job again after its command fails")
	flags.Var(f.timeout, "timeout", "Limit for one job in seconds or a Go duration (e.g. 15m; default: 8m)")
	flags.Var(f.setupTimeout, "setup-timeout", "Limit for --setup in seconds or a Go duration (default: 15m)")
	flags.StringVar(&f.name, "name", "", "Start of the machines' names (default: fan- and four random characters)")
	flags.BoolVar(&f.keep, "keep", false, "Leave the machines running at the end, for --reuse")
	flags.BoolVar(&f.noWait, "no-wait", false, "Leave destroying the machines to swd, which tries once, and end at once (still waits if swd is a different build)")
	flags.StringVar(&f.reuse, "reuse", "", "Use the machines an earlier run kept under this name, and make any that are missing")
	flags.BoolVar(&f.noCopies, "no-copies", false, "Never run a second copy of a slow job")
	flags.BoolVar(&f.allowPayg, "allow-payg", false, "Approve pay-as-you-go cloud spend")
	cmd.MarkFlagsMutuallyExclusive("name", "reuse")
	return cmd
}

func (f *fanoutFlags) check() ([]string, error) {
	usage := func(format string, args ...any) ([]string, error) {
		return nil, clierror.New("SW_USAGE", fmt.Sprintf(format, args...))
	}
	if f.jobs == "" {
		return usage("--jobs is required, for example --jobs 0-33")
	}
	jobs, err := fanout.ParseJobs(f.jobs)
	if err != nil {
		return usage("--jobs: %v", err)
	}
	if f.machines < 1 || f.machines > maxFanoutMachines {
		return usage("--machines must be between 1 and %d", maxFanoutMachines)
	}
	if f.memoryMiB < 0 {
		return usage("--memory-mib must not be negative")
	}
	if f.retries < 0 {
		return usage("--retries must not be negative")
	}
	for name, limit := range map[string]int{"--timeout": f.timeout.seconds(), "--setup-timeout": f.setupTimeout.seconds()} {
		if limit < 1 || limit > maxMachineCPTimeoutSeconds-fanoutLimitGrace {
			return usage("%s must be between 1 second and a little under a day", name)
		}
	}
	if (len(f.collect) > 0) != (f.out != "") {
		return usage("--collect and --out go together")
	}
	for _, pattern := range f.collect {
		if !validFSSyncRel(strings.ReplaceAll(pattern, "{n}", "0")) {
			return usage("--collect %q must be a path inside the folder on the machine", pattern)
		}
		if len(jobs) > 1 && !strings.Contains(pattern, "{n}") {
			return usage("--collect %q must hold {n}, or each job would overwrite the files of the last", pattern)
		}
	}
	if spoken := strings.Join(f.command, " "); len(jobs) > 1 && !strings.Contains(spoken, "{n}") && !strings.Contains(spoken, "SW_JOB") {
		// zsh reads a bare {n} before a redirection as its own and removes it.
		return usage("the command holds neither {n} nor $SW_JOB, so every job would do the same; write '{n}' in quotes in case your shell took it")
	}
	if len(f.include) > 0 && f.sync == "" {
		return usage("--include adds to --sync, which is not given")
	}
	f.prefix = cmpOr(f.reuse, f.name)
	if f.prefix == "" {
		var random [2]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, err
		}
		f.prefix = "fan-" + hex.EncodeToString(random[:])
	}
	if !fanoutPrefix.MatchString(f.prefix) {
		return usage("machine names start with a small letter and hold small letters, digits and dashes, up to 40")
	}
	if len(f.command) == 1 && strings.ContainsAny(f.command[0], " \t\n") {
		f.command = []string{"sh", "-c", f.command[0]}
	}
	return jobs, nil
}

// folders makes the output folder, and the private ones sw fills beside it, and names the
// folder to send.
func (f *fanoutFlags) folders() (cleanup func(), err error) {
	cleanup = func() {
		_ = os.RemoveAll(f.scratch)
		_ = os.RemoveAll(f.staging)
	}
	f.workdir = "fanout/work"
	if f.sync != "" {
		if f.root, err = filepath.Abs(f.sync); err != nil {
			return cleanup, err
		}
		if info, err := os.Stat(f.root); err != nil || !info.IsDir() {
			return cleanup, clierror.New("SW_USAGE", "--sync "+f.sync+" is not a folder")
		}
		f.workdir = "fanout/" + strings.TrimPrefix(defaultDevRepoDir(f.root), "~/workspace/")
	}
	if f.scratch, err = os.MkdirTemp("", "sw-fanout-"); err != nil {
		return cleanup, err
	}
	if f.logs != "" {
		if f.logsAbs, err = filepath.Abs(f.logs); err != nil {
			return cleanup, err
		}
	}
	if f.out == "" {
		f.staging, err = os.MkdirTemp(f.scratch, "staging-")
		return cleanup, err
	}
	if f.outAbs, err = filepath.Abs(f.out); err != nil {
		return cleanup, err
	}
	if err = os.MkdirAll(f.outAbs, 0o755); err != nil {
		return cleanup, clierror.New("SW_FANOUT_COLLECT", "cannot make --out "+f.out).WithCause(err)
	}
	// On the output's own disk, so that moving a file there is one rename.
	if f.staging, err = os.MkdirTemp(f.outAbs, ".sw-fanout-"); err != nil {
		return cleanup, clierror.New("SW_FANOUT_COLLECT", "cannot write in --out "+f.out).WithCause(err)
	}
	return cleanup, nil
}

// admitFanoutProvider names the provider to use, or refuses one that would cost money nobody
// agreed to.
func admitFanoutProvider(rows []contract.ProviderRow, requested string, allowPayg bool) (string, error) {
	instance := requested
	if instance == "" {
		instance = selectDevDefaultProvider(rows)
	}
	for _, row := range rows {
		if row.Instance != instance {
			continue
		}
		if !isStartableProviderRow(row) {
			return "", clierror.New("SW_FANOUT_PROVIDER", "provider "+instance+" cannot start machines now").
				WithHint("sw provider list shows its health and what is left of its allowance.")
		}
		free := row.Economics != nil && (row.Economics.BillingModel == contract.ProviderEconomicsBillingModelLocalFree ||
			row.Economics.BillingModel == contract.ProviderEconomicsBillingModelIncludedPool)
		if !allowPayg && !free {
			return "", clierror.New("SW_FANOUT_PAYG", "provider "+instance+" bills for each machine, or names no price").
				WithHint("Pass --allow-payg to approve the spend, or choose another with --provider.")
		}
		if !allowPayg && isIncludedPoolExhausted(row) {
			return "", clierror.New("SW_FANOUT_PAYG", "the allowance of provider "+instance+" is used up").
				WithHint("Pass --allow-payg to approve spend beyond it, or choose another with --provider.")
		}
		return instance, nil
	}
	return "", clierror.New("SW_FANOUT_PROVIDER", "no provider instance is named "+cmpOr(requested, instance)).
		WithHint("sw provider list names them.")
}

// chooseMachines picks the kept machines to use and names the new ones around every machine
// that is already there, so that a run never takes or destroys one it was not given.
func (f *fanoutFlags) chooseMachines(view machinesView, instance string, jobs int) {
	f.reused, f.taken = map[string]bool{}, map[int]bool{}
	rows, _ := view.localRows()
	want := min(f.machines, jobs)
	var kept []viewMachine
	for _, row := range rows {
		suffix, ours := strings.CutPrefix(row.Fleet.Name, f.prefix+"-")
		n, err := strconv.Atoi(suffix)
		if !ours || err != nil || row.ProviderInstance != instance {
			continue
		}
		f.taken[n] = true
		kept = append(kept, row)
	}
	if f.reuse != "" {
		// Running ones first, then by number.
		slices.SortStableFunc(kept, func(a, b viewMachine) int {
			if up := a.Observed == "running"; up != (b.Observed == "running") {
				if up {
					return -1
				}
				return 1
			}
			return strings.Compare(a.Fleet.Name, b.Fleet.Name)
		})
		for _, row := range kept[:min(want, len(kept))] {
			f.names = append(f.names, row.Fleet.Name)
			f.reused[row.Fleet.Name] = row.Observed == "running"
		}
	}
	for len(f.names) < want {
		f.names = append(f.names, f.spare())
	}
}

// spare is the next name no machine has. The scheduler calls it for a replacement too.
func (f *fanoutFlags) spare() string {
	n := 1
	for f.taken[n] {
		n++
	}
	f.taken[n] = true
	return fmt.Sprintf("%s-%02d", f.prefix, n)
}

func runFanout(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, commandRunner runner.Runner, f fanoutFlags) error {
	jobs, err := f.check()
	if err != nil {
		return err
	}
	// A closed terminal must not leave machines running either.
	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGHUP)
	defer stop()
	access, err := daemon.open(cmd)
	if err != nil {
		return err
	}
	rows, err := readProviderRows(ctx, access)
	if err != nil {
		return err
	}
	instance, err := admitFanoutProvider(rows, f.provider, f.allowPayg)
	if err != nil {
		return err
	}
	view, err := access.machines(ctx)
	if err != nil {
		return err
	}
	f.chooseMachines(view, instance, len(jobs))
	cleanup, err := f.folders()
	defer cleanup()
	if err != nil {
		return err
	}

	progress := cmd.ErrOrStderr()
	if options.quiet || options.format == output.Quiet {
		progress = io.Discard
	}
	_, _ = fmt.Fprintf(progress, "%s on %s of %s, named %s-…\n", counted(len(jobs), "job"), counted(len(f.names), "machine"), instance, f.prefix)
	access.transfers = make(chan struct{}, fanoutTransfers)
	existing := map[string]bool{}
	for name := range f.reused {
		existing[name] = true
	}
	fleet := &fanoutFleet{
		access: access, localHost: localHostName(options.config), instance: instance, workdir: f.workdir,
		existing: f.reused, setup: f.setup, setupLimit: f.setupTimeout.seconds(), jobLimit: f.timeout.seconds(),
		command: f.command, collect: f.collect, outDir: f.outAbs, logDir: f.logsAbs, staging: f.staging,
		absent: map[string]bool{}, memoryMiB: f.memoryMiB, waitDestroyed: !f.noWait || !daemonIsThisBuild(ctx, access),
		tree: sync.OnceValues(func() (*fanoutTree, error) { return f.readTree(ctx, commandRunner, progress) }),
	}
	// Read before any machine starts, so that a folder sw cannot send costs none, and packed
	// while they do.
	tree, err := fleet.tree()
	if err != nil {
		return err
	}
	var prewarm sync.WaitGroup
	defer prewarm.Wait()
	prewarm.Go(func() { tree.archiveFor("") })
	text, results := !structured(options.format), false
	summary, runErr := fanout.Run(ctx, fleet, fanout.Config{
		Jobs: jobs, Machines: f.names, Spare: f.spare, Retries: f.retries, NoCopies: f.noCopies, Keep: f.keep, Existing: existing,
		Report: func(e fanout.Event) { reportFanout(progress, e) },
		// The results are there before the machines are gone, so nobody waits for that to read them.
		Finished: func(s fanout.Summary) {
			if text {
				renderFanoutJobs(cmd.OutOrStdout(), newFanoutRecord(s, instance, f))
				results = true
			}
		},
	})
	record := newFanoutRecord(summary, instance, f)
	if !text {
		if err := encodeOutput(cmd.OutOrStdout(), options.format, record); err != nil {
			return err
		}
	} else {
		if !results {
			renderFanoutJobs(cmd.OutOrStdout(), record)
		}
		renderFanoutMachines(cmd.OutOrStdout(), record)
	}
	return fanoutVerdict(ctx, record, runErr)
}

func (f *fanoutFlags) readTree(ctx context.Context, r runner.Runner, warn io.Writer) (*fanoutTree, error) {
	var entries []fsSyncEntry
	if f.root != "" {
		files, nested, err := listFanoutFiles(ctx, r, f.root, f.include)
		if err != nil {
			return nil, err
		}
		entries = files
		for _, dir := range nested {
			_, _ = fmt.Fprintf(warn, "warning: %s is a Git repository of its own and is not sent; name it with --include to send it\n", dir)
		}
	}
	return newFanoutTree(ctx, entries, f.scratch)
}

func fanoutVerdict(ctx context.Context, record fanoutRecord, runErr error) error {
	switch {
	case len(record.LeftRunning) > 0:
		return clierror.New("SW_FANOUT_MACHINES_LEFT", "could not destroy "+strings.Join(record.LeftRunning, ", ")).
			WithHint("They may still cost money. Run sw machine destroy --yes --force on each.")
	case ctx.Err() != nil:
		return clierror.New("SW_FANOUT_CANCELLED", fmt.Sprintf("cancelled with %d of %d jobs done", record.Done, record.Total)).
			WithExitCode(exitOperationCancelled)
	case runErr != nil:
		return runErr
	case record.Done < record.Total:
		return clierror.New("SW_FANOUT_FAILED", fmt.Sprintf("%d of %d jobs never succeeded", record.Total-record.Done, record.Total))
	}
	return nil
}
