package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/version"
)

type buildInfoPayload struct {
	Commit     string     `json:"commit"`
	CommitTime *time.Time `json:"commit_time,omitempty"`
	Modified   bool       `json:"modified"`
	Version    *string    `json:"version,omitempty"`
}

func main() { os.Exit(runMain()) }

func runMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func buildInfo(b version.Build) buildInfoPayload {
	out := buildInfoPayload{Commit: b.Commit, Modified: b.Modified}
	if b.Version != "" {
		out.Version = &b.Version
	}
	if !b.Date.IsZero() {
		out.CommitTime = &b.Date
	}
	return out
}

func run(ctx context.Context, args []string) error {
	usage := errors.New("usage: sw-vpnd version|multi [FLAGS]|netns-bridge [FLAGS]")
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "multi":
		return runMulti(ctx, args[1:])
	case "netns-bridge":
		return runNetnsBridge(ctx, args[1:])
	case "version", "-version", "--version":
		if len(args) != 1 {
			return usage
		}
		return json.NewEncoder(os.Stdout).Encode(buildInfo(version.CurrentBuild()))
	default:
		return usage
	}
}
