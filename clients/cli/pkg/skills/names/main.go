// Command names writes the capability-name constants for Rust and Go from the Rust
// daemon's registry (development-loop-plan.md, "Phase 5: the verb standard", the Names
// bullet). It reads what forged --print-registry prints, every registry row and every
// Operation Intent of the kernel's, and writes one file a language under ROOT:
//
//	go run ./internal/skills/names --registry FILE --root ROOT
//
// The files are core/names/src/generated.rs, the forge-names crate's constants such as
// MACHINE_START_V1; and cli/internal/capability/names.gen.go, such as capability.MachineStartV1.
//
// The naming rule, for every character the contract's pattern allows: a name splits into
// words at its dots and hyphens, and lower-case letters and digits stay where they are. Rust
// joins the words in upper case with underscores; Go capitalises each word's first letter and
// joins them. So machine.idle-sweep.v1 is MACHINE_IDLE_SWEEP_V1 and MachineIdleSweepV1. Two
// names that would give one identifier, such as a.b-c.v1 and a.b.c.v1, fail the generation.
//
// Each constant carries the capability's one-line summary as its doc comment. The output is
// sorted by name and has no date or Generation in it, so the same registry always gives the
// same bytes. make names writes the repository's files; make names-check
// writes them under a temporary root and fails on any difference, a hand edit included.
// Only the built-in registry is covered: a provider bundle's capabilities are known only at
// run time.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "names:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("names", flag.ContinueOnError)
	registry := flags.String("registry", "", "the file forged --print-registry wrote")
	root := flags.String("root", "", "the repository root, or a folder to write the same paths under")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *registry == "" || *root == "" {
		return errors.New("--registry and --root are required")
	}
	file, err := os.Open(*registry) // #nosec G304 -- the registry file the make target names.
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	caps, err := Parse(file)
	if err != nil {
		return err
	}
	files, err := Render(caps)
	if err != nil {
		return err
	}
	for _, path := range Files {
		if err := atomicfile.Write(filepath.Join(*root, path), files[path], 0o644, 0o755); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(out, "%d capability names written to %d files under %s\n", len(caps), len(Files), *root)
	return err
}
