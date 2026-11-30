// Command boundary-drill is the service-boundary drill (F52): run "before <case>", do what
// it prints with every client closed, then run "after <case>". The cases are sleep, logout
// and restart. It reads the installed forged under $HOME through its socket and writes only
// its own due wait, which the after half cancels. It is not part of forge's release.
//
//	go run ./cmd/boundary-drill before sleep
//	go run ./cmd/boundary-drill after sleep
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/fairly-certain/somewhere/tools/internal/drill"
)

func main() {
	os.Exit(run())
}

func run() int {
	home := flag.String("home", os.Getenv("HOME"), "the home whose installed forged the drill reads")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: boundary-drill [-home DIR] before|after sleep|logout|restart\n       boundary-drill judge OBSERVATION.json")
	}
	flag.Parse()
	if flag.NArg() != 2 {
		flag.Usage()
		return 2
	}
	if flag.Arg(0) == "judge" {
		// Judge a saved observation again, without the daemon.
		data, err := os.ReadFile(flag.Arg(1))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		var o drill.Observation
		if err := json.Unmarshal(data, &o); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		rows := drill.Judge(o)
		_, _ = fmt.Fprintln(os.Stdout, drill.Table(rows))
		if !drill.Passed(rows) {
			_, _ = fmt.Fprintln(os.Stdout, "Verdict: FAIL.")
			return 1
		}
		_, _ = fmt.Fprintln(os.Stdout, "Verdict: pass.")
		return 0
	}
	kase, err := drill.ParseCase(flag.Arg(1))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	paths := drill.PathsOf(*home)
	switch flag.Arg(0) {
	case "before":
		if _, err := drill.Before(ctx, paths, kase, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	case "after":
		_, rows, err := drill.After(ctx, paths, kase, os.Stdout)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if !drill.Passed(rows) {
			return 1
		}
		return 0
	}
	flag.Usage()
	return 2
}
