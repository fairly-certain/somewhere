// Command forge-land is the local merge queue of the development loop plan
// (docs/contributing/gates.md, "Phase 4", items 2 and 7).
//
//	forge-land land [--tier smoke|targeted] [--no-harness] BRANCH
//	forge-land check [--tier smoke|targeted] BRANCH
//	forge-land harness -- COMMAND [ARG...]
//	forge-land harness-key
//	forge-land harness-populate [REV]
//
// land takes the queue's lock, rebases BRANCH on the local main in the branch's own worktree,
// checks the static-debt ratchet against cli/testdata/scorecard/thresholds.json (unless
// SOMEWHERE_LAND_SKIP_RATCHET=1), runs make smoke BASE=main there, or targeted, fast-forwards
// main and records the land in forge/lands.jsonl of the common git directory. It never pushes. Then, off the lock, it
// builds the new main's prebuilt harness into the cache unless the cache has its key, or
// --no-harness is given; a failed build leaves the land landed. Before that build it prunes, as
// make worktree-prune does with its default budgets, unless SOMEWHERE_LAND_PRUNE=0; a failed
// prune leaves the land landed too. check does the same as land without the lock, without
// moving main, without the prune and without the harness, and leaves the branch rebased
// when the checks pass. A failure, SIGINT, SIGTERM or SIGHUP stops the checks and puts the
// branch back at its original tip.
//
// harness runs COMMAND with the harness binaries of the checkout as it is now in
// SOMEWHERE_SWD_BINARY, SOMEWHERE_SWD_HARNESS and SOMEWHERE_DOCKER_BUNDLE, holding the cache's key
// for it while it runs; make swd-rust runs the gates so. A clean checkout's key the
// cache lacks is built and stored; a dirty checkout's is built and not stored.
// harness-key prints the binary and tests keys of the checkout as it is and of its HEAD,
// building nothing.
// harness-populate builds REV's harness, HEAD by default, as a land does.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/landqueue"
	"github.com/fairly-certain/somewhere/tools/internal/worktree"
)

const usage = "usage: sw-land land|check [--tier smoke|targeted] [--no-harness] BRANCH | harness -- COMMAND [ARG...] | harness-key | harness-populate [REV]"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	dir, err := os.Getwd()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sw-land:", err)
		return 1
	}
	switch args[0] {
	case "land", "check":
		return queue(ctx, dir, args, stdout, stderr)
	case "harness":
		if len(args) < 3 || args[1] != "--" {
			break
		}
		if err := landqueue.HarnessRun(ctx, dir, args[2:], stdout, stderr); err != nil {
			_, _ = fmt.Fprintln(stderr, "sw-land:", err)
			return 1
		}
		return 0
	case "harness-key":
		if len(args) != 1 {
			break
		}
		working, head, err := landqueue.CheckoutKeys(ctx, dir)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "sw-land:", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "working tree binary %s tests %s\nHEAD         binary %s tests %s\n", working.Binary.Hex, working.Tests.Hex, head.Binary.Hex, head.Tests.Hex)
		return 0
	case "harness-populate":
		if len(args) > 2 {
			break
		}
		rev := "HEAD"
		if len(args) == 2 {
			rev = args[1]
		}
		if _, err := landqueue.PopulateHarness(ctx, dir, rev, stdout); err != nil {
			_, _ = fmt.Fprintln(stderr, "sw-land:", err)
			return 1
		}
		return 0
	}
	_, _ = fmt.Fprintln(stderr, usage)
	return 2
}

func queue(ctx context.Context, dir string, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	tierName := flags.String("tier", string(landqueue.Smoke), "The checks to run: smoke, or targeted for a finished feature")
	noHarness := false
	if args[0] == "land" {
		flags.BoolVar(&noHarness, "no-harness", false, "Build no prebuilt harness after the land")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	tier, err := landqueue.ParseTier(*tierName)
	if err != nil || flags.NArg() != 1 || flags.Arg(0) == "" {
		_, _ = fmt.Fprintln(stderr, errors.Join(err, errors.New(usage)))
		return 2
	}
	q := landqueue.New(dir, stdout)
	if noHarness {
		q.Harness = nil
	}
	if args[0] == "land" {
		q.Prune = landPrune()
	}
	if args[0] == "land" {
		_, err = q.Land(ctx, flags.Arg(0), tier)
	} else {
		_, err = q.Check(ctx, flags.Arg(0), tier)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sw-land:", err)
		return 1
	}
	return 0
}

// landPrune is the prune a land runs: prune, or nil when SOMEWHERE_LAND_PRUNE is 0.
func landPrune() landqueue.PruneFunc {
	if os.Getenv("SOMEWHERE_LAND_PRUNE") == "0" {
		return nil
	}
	return prune
}

// prune bounds the host's build caches with worktree-prune's default budgets.
func prune(ctx context.Context, dir string) (string, error) {
	result, err := worktree.Prune(ctx, worktree.HostEnv(dir), worktree.DefaultPruneOptions(time.Now()))
	return result.Summary(), err
}
