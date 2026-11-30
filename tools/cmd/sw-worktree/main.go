// Command forge-worktree makes, lists and removes the agent worktrees of the development loop
// (development-loop-plan.md, phase 4 item 1). make worktree-add, worktree-remove,
// worktree-list and worktree-prune call it.
//
//	forge-worktree add --lane LANE --name NAME [--adopt BRANCH] [--remote] [--min-free-gb N] [--reserve-gb N]
//	forge-worktree remove [--force] LANE-NAME
//	forge-worktree list [--json]
//	forge-worktree prune [--dry-run] [--legacy --older-than DAYS] [--target-budget-gb N]
//	    [--primary-target-budget-gb N] [--total-target-budget-gb N] [--incremental-days N]
//	    [--go-cache-budget-gb N] [--go-mod-cache-budget-gb N] [--docker-volumes=false]
//	forge-worktree sccache-setup [--dry-run] | sccache-unset [--dry-run] | sccache-check
//
// sccache-setup makes sccache the rustc wrapper of every Cargo build of the user, through the
// user's Cargo configuration; sccache-unset undoes it; sccache-check says whether it is set up
// and usable, and exits 1 when it is not (docs/contributing/README.md, "sccache").
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/tools/internal/lane"
	"github.com/fairly-certain/somewhere/tools/internal/worktree"
)

// errSccacheNotSetUp is sccache-check's failure, after its line says why.
var errSccacheNotSetUp = errors.New("sccache is not the usable rustc wrapper of every build")

const usage = "usage: sw-worktree add --lane LANE --name NAME [--adopt BRANCH] [--remote] [--min-free-gb N] [--reserve-gb N] | remove [--force] LANE-NAME | list [--json] | prune [--dry-run] [--legacy --older-than DAYS] [--target-budget-gb N] [--primary-target-budget-gb N] [--total-target-budget-gb N] [--incremental-days N] [--go-cache-budget-gb N] [--go-mod-cache-budget-gb N] [--docker-volumes=false] | sccache-setup [--dry-run] | sccache-unset [--dry-run] | sccache-check"

func main() {
	dir, err := os.Getwd()
	if err == nil {
		err = run(context.Background(), os.Args[1:], worktree.HostEnv(dir), os.Stdout, time.Now())
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "sw-worktree:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, env worktree.Env, out io.Writer, now time.Time) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	env.Out = out
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	switch args[0] {
	case "add":
		lane := flags.String("lane", "", "the lane: "+strings.Join(worktree.Lanes, ", "))
		name := flags.String("name", "", "the worktree's name within its lane")
		adopt := flags.String("adopt", "", "check out this existing branch instead of making lane/LANE/NAME")
		remote := flags.Bool("remote", false, "worktree builds in a remote sandbox; default --reserve-gb to 0")
		minFree := flags.Uint64("min-free-gb", worktree.DefaultMinFreeGiB, "the free GiB to keep after the new target directory")
		reserve := flags.Uint64("reserve-gb", worktree.DefaultReserveGiB, "the GiB to set aside for the new target directory")
		if err := parse(flags, args[1:], 0); err != nil {
			return err
		}
		var minFreePtr, reservePtr *uint64
		flags.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "min-free-gb":
				minFreePtr = minFree
			case "reserve-gb":
				reservePtr = reserve
			}
		})
		added, err := worktree.Add(ctx, env, worktree.AddRequest{Lane: *lane, Name: *name, Adopt: *adopt, Remote: *remote, MinFreeGiB: minFreePtr, ReserveGiB: reservePtr})
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(out, "path:   %s\nbranch: %s\nfrom:   %s\nlane:   %s\n", added.Path, added.Branch, added.Commit, added.Lane)
		if added.Adopted {
			_, _ = fmt.Fprintln(out, "adopted: remove keeps this branch unless --force")
		}
		if added.Remote && (reservePtr == nil || *reservePtr == 0) {
			_, _ = fmt.Fprintln(out, "cargo:  remote sandbox builds (--remote; 0 GiB local target reserve)")
		} else {
			_, _ = fmt.Fprintf(out, "cargo:  the worktree builds into its own %s/target\n", added.Path)
		}
		_, _ = fmt.Fprintln(out, added.Sccache)
		return nil
	case "sccache-setup", "sccache-unset":
		dryRun := flags.Bool("dry-run", false, "print the change and write nothing")
		if err := parse(flags, args[1:], 0); err != nil {
			return err
		}
		req := worktree.SccacheSetupRequest{DryRun: *dryRun, CargoHome: env.CargoHome, Now: now}
		if args[0] == "sccache-unset" {
			return worktree.UnsetSccache(env, req)
		}
		return worktree.SetupSccache(ctx, env, req)
	case "sccache-check":
		if err := parse(flags, args[1:], 0); err != nil {
			return err
		}
		line, ok, err := worktree.SccacheStatus(ctx, env, env.CargoHome)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(out, line)
		if !ok {
			return errSccacheNotSetUp
		}
		if state := worktree.SccacheServerState(ctx, env); state != "" {
			_, _ = fmt.Fprintln(out, state)
		}
		return nil
	case "remove":
		force := flags.Bool("force", false, "remove a dirty tree or an unmerged tip, and delete an adopted branch")
		if err := parse(flags, args[1:], 1); err != nil {
			return err
		}
		return worktree.Remove(ctx, env, flags.Arg(0), *force)
	case "list":
		asJSON := flags.Bool("json", false, "print JSON")
		if err := parse(flags, args[1:], 0); err != nil {
			return err
		}
		rows, err := worktree.List(ctx, env)
		if err != nil {
			return err
		}
		// The configuration keys the merge queue refuses to run with, said before the table.
		if res, terr := (runner.ExecRunner{}).Run(ctx, runner.Command{Name: "git", Args: []string{"rev-parse", "--path-format=absolute", "--git-common-dir"}}); terr == nil {
			common := strings.TrimSpace(string(res.Stdout))
			if bad, cerr := lane.UnsafeConfig(ctx, filepath.Dir(common), lane.PrimaryHooks(common), runner.ExecRunner{}); cerr == nil {
				for _, b := range bad {
					_, _ = fmt.Fprintln(os.Stderr, "worktree-list: warning: the merge queue refuses to run with", b)
				}
			}
		}
		if *asJSON {
			encoder := json.NewEncoder(out)
			encoder.SetIndent("", "  ")
			return encoder.Encode(rows)
		}
		table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(table, "NAME\tBRANCH\tLANE\tAHEAD\tBEHIND\tSTATE\tDISK\tTARGET\tHOOK CACHE")
		for _, r := range rows {
			state := "clean"
			switch {
			case r.Missing:
				state = "missing"
			case r.Dirty:
				state = "dirty"
			}
			_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\n",
				r.Name, dash(r.Branch), dash(r.Lane), r.Ahead, r.Behind, state, size(r.Bytes), size(r.TargetBytes), size(r.HookBytes))
		}
		if err := table.Flush(); err != nil {
			return err
		}
		warning, err := worktree.SccacheWarning(ctx, env)
		if warning != "" {
			_, _ = fmt.Fprintln(out, warning)
		}
		return err
	case "prune":
		dryRun := flags.Bool("dry-run", false, "print what would be removed and remove nothing")
		legacy := flags.Bool("legacy", false, "also remove cache entries with no owner file, older than --older-than")
		olderThan := flags.Int("older-than", 0, "with --legacy, the age in days past which an entry with no owner file is removed")
		budget := flags.Uint64("target-budget-gb", worktree.DefaultTargetBudgetGiB, "the GiB a linked worktree's target may hold before it is trimmed; 0 trims none")
		primaryBudget := flags.Uint64("primary-target-budget-gb", worktree.DefaultPrimaryTargetBudgetGiB, "the GiB the primary checkout's target may hold before its debug profile is trimmed; 0 trims none")
		totalBudget := flags.Uint64("total-target-budget-gb", worktree.DefaultTotalTargetBudgetGiB, "the GiB all linked worktrees' targets may hold together before oldest unlocked ones are trimmed; 0 trims none")
		days := flags.Uint64("incremental-days", worktree.DefaultIncrementalDays, "the days past which an unused incremental crate folder is removed; 0 removes none")
		goBudget := flags.Uint64("go-cache-budget-gb", worktree.DefaultGoCacheBudgetGiB, "the GiB the Go build cache may hold before go clean -cache; 0 leaves it")
		goModBudget := flags.Uint64("go-mod-cache-budget-gb", worktree.DefaultGoModCacheBudgetGiB, "the GiB the Go module cache may hold before go clean -modcache; 0 leaves it")
		docker := flags.Bool("docker-volumes", true, "remove Docker's anonymous volumes that no container uses")
		if err := parse(flags, args[1:], 0); err != nil {
			return err
		}
		if *legacy != (*olderThan != 0) || *olderThan < 0 || *olderThan > 3650 {
			return fmt.Errorf("--legacy and --older-than DAYS, from 1 to 3650, go together; %s", usage)
		}
		for name, gb := range map[string]uint64{
			"--target-budget-gb":         *budget,
			"--primary-target-budget-gb": *primaryBudget,
			"--total-target-budget-gb":   *totalBudget,
			"--go-cache-budget-gb":       *goBudget,
			"--go-mod-cache-budget-gb":   *goModBudget,
		} {
			if gb > 1<<20 {
				return fmt.Errorf("%s %d is past any disk; %s", name, gb, usage)
			}
		}
		if *days > 3650 {
			return fmt.Errorf("--incremental-days %d is past ten years; %s", *days, usage)
		}
		opts := worktree.PruneOptions{
			DryRun: *dryRun, Now: now, LegacyOlderThan: time.Duration(*olderThan) * 24 * time.Hour,
			TargetBudget:        int64(*budget) * int64(worktree.GiB),        // #nosec G115 -- bounded above.
			PrimaryTargetBudget: int64(*primaryBudget) * int64(worktree.GiB), // #nosec G115 -- bounded above.
			TotalTargetBudget:   int64(*totalBudget) * int64(worktree.GiB),   // #nosec G115 -- bounded above.
			GoCacheBudget:       int64(*goBudget) * int64(worktree.GiB),      // #nosec G115 -- bounded above.
			GoModCacheBudget:    int64(*goModBudget) * int64(worktree.GiB),   // #nosec G115 -- bounded above.
			IncrementalAge:      time.Duration(*days) * 24 * time.Hour,       // #nosec G115 -- bounded above.
			DockerVolumes:       *docker,
		}
		result, err := worktree.Prune(ctx, env, opts)
		verb := "removed"
		if *dryRun {
			verb = "would remove"
		}
		for _, p := range result.Removed {
			_, _ = fmt.Fprintf(out, "%s %s\n", verb, p)
		}
		_, _ = fmt.Fprintf(out, "%s %d entries, %s\n", verb, len(result.Removed), size(result.Bytes))
		if result.LegacyKept > 0 {
			_, _ = fmt.Fprintf(out, "kept %d hook cache entries with no owner file, %s, which may belong to another clone; --legacy --older-than DAYS removes the old ones\n",
				result.LegacyKept, size(result.LegacyBytes))
		}
		for _, p := range result.PushTreesKept {
			_, _ = fmt.Fprintf(out, "kept pre-push worktree %s: a pre-push hook is running\n", p)
		}
		for _, a := range result.Aged {
			if a.Locked {
				_, _ = fmt.Fprintf(out, "kept %d incremental crate folders of %s unused for %d days: a Cargo holds its lock\n", a.Folders, a.Target, *days)
				continue
			}
			_, _ = fmt.Fprintf(out, "%s %d incremental crate folders of %s unused for %d days, %s\n", verb, a.Folders, a.Target, *days, gib(a.Freed))
		}
		if t := result.Primary; t != nil {
			switch t.Action {
			case "locked":
				_, _ = fmt.Fprintf(out, "kept the primary checkout's %s, %s, over its budget of %d GiB: a Cargo holds its lock\n", t.Target, gib(t.Bytes), *primaryBudget)
			case "incremental":
				_, _ = fmt.Fprintf(out, "%s %s/debug/incremental, %s of %s, over the primary checkout's budget of %d GiB\n", verb, t.Target, gib(t.Freed), gib(t.Bytes), *primaryBudget)
			default:
				_, _ = fmt.Fprintf(out, "%s %s/debug, %s of %s, over the primary checkout's budget of %d GiB with its incremental folder gone\n", verb, t.Target, gib(t.Freed), gib(t.Bytes), *primaryBudget)
			}
		}
		for _, t := range result.Targets {
			switch t.Action {
			case "locked":
				_, _ = fmt.Fprintf(out, "kept %s, %s, over the budget of %d GiB: a Cargo holds its lock\n", t.Target, size(t.Bytes), *budget)
			case "incremental":
				_, _ = fmt.Fprintf(out, "%s %s/debug/incremental, %s of %s, over the budget of %d GiB\n", verb, t.Target, size(t.Freed), size(t.Bytes), *budget)
			default:
				_, _ = fmt.Fprintf(out, "%s %s, %s, over the budget of %d GiB with its incremental folder gone\n", verb, t.Target, size(t.Bytes), *budget)
			}
		}
		if g := result.GoCache; g != nil {
			switch {
			case !g.Cleaned:
				_, _ = fmt.Fprintf(out, "go build cache %s: %s, under the budget of %d GiB\n", g.Dir, gib(g.Bytes), *goBudget)
			case *dryRun:
				_, _ = fmt.Fprintf(out, "would run go clean -cache: %s holds %s, over the budget of %d GiB\n", g.Dir, gib(g.Bytes), *goBudget)
			default:
				_, _ = fmt.Fprintf(out, "ran go clean -cache: %s held %s, over the budget of %d GiB; freed %s\n", g.Dir, gib(g.Bytes), *goBudget, gib(g.Freed))
			}
		}
		if m := result.GoModCache; m != nil {
			switch {
			case !m.Cleaned:
				_, _ = fmt.Fprintf(out, "go module cache %s: %s, under the budget of %d GiB\n", m.Dir, gib(m.Bytes), *goModBudget)
			case *dryRun:
				_, _ = fmt.Fprintf(out, "would run go clean -modcache: %s holds %s, over the budget of %d GiB\n", m.Dir, gib(m.Bytes), *goModBudget)
			default:
				_, _ = fmt.Fprintf(out, "ran go clean -modcache: %s held %s, over the budget of %d GiB; freed %s\n", m.Dir, gib(m.Bytes), *goModBudget, gib(m.Freed))
			}
		}
		if d := result.Docker; d != nil {
			switch {
			case d.Skipped != "":
				_, _ = fmt.Fprintf(out, "docker volumes: left alone: %s\n", d.Skipped)
			case d.Reclaimed != "":
				_, _ = fmt.Fprintf(out, "%s %d anonymous Docker volumes that no container uses, %s\n", verb, d.Volumes, d.Reclaimed)
			default:
				_, _ = fmt.Fprintf(out, "%s %d anonymous Docker volumes that no container uses\n", verb, d.Volumes)
			}
		}
		if result.SccacheRemoved != "" {
			_, _ = fmt.Fprintf(out, "%s %s: %s\n", verb, result.SccacheRemoved, result.SccacheWhy)
		}
		for _, b := range result.LaneBranches {
			_, _ = fmt.Fprintf(out, "lane branch %s has no worktree; not deleted\n", b)
		}
		return err
	}
	return errors.New(usage)
}

// parse reads the flags and requires exactly positional arguments after them.
func parse(flags *flag.FlagSet, args []string, positional int) error {
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: %w; %s", flags.Name(), err, usage)
	}
	if flags.NArg() != positional {
		return fmt.Errorf("%s takes %d arguments after its flags; %s", flags.Name(), positional, usage)
	}
	return nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// gib prints a byte count in GiB.
func gib(n int64) string {
	return fmt.Sprintf("%.1f GiB", float64(n)/float64(worktree.GiB))
}

// size prints a byte count in the largest binary unit that keeps it at or over one.
func size(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	value, suffix := float64(n), ""
	for _, s := range []string{"KiB", "MiB", "GiB", "TiB"} {
		if value < unit {
			break
		}
		value, suffix = value/unit, s
	}
	return fmt.Sprintf("%.1f %s", value, suffix)
}
