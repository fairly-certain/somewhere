package checktier

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The mold linker (development-loop-plan.md, phase 3; docs/contributing/README.md, "The mold
// linker"). The committed .cargo/config.toml links every build for x86_64-unknown-linux-gnu
// with mold, so every way a build starts, a make target, a bare cargo, the pre-commit hook's
// snapshot, the merge queue, the harness build and nextest, passes the same flags and none
// thrashes another's artefacts. A Linux host without mold would fail deep in a build with a
// linker error; LinkerPreflight says so first, with the install command.

// CargoConfig is the committed Cargo configuration, relative to the repository root.
const CargoConfig = ".cargo/config.toml"

// DistConfig is the Cargo configuration every dist build passes with --config, relative to
// the repository root: it puts -fuse-ld=bfd after the mold flag, and gcc takes the last
// -fuse-ld, so the shipped binaries keep the default GNU linker.
const DistConfig = ".cargo/dist.toml"

// MoldFlag is the flag of CargoConfig that makes gcc link with mold.
const MoldFlag = "link-arg=-fuse-ld=mold"

// moldLinker is the program gcc runs for -fuse-ld=mold.
const moldLinker = "ld.mold"

// MoldInstall is the command that installs mold on the Ubuntu hosts.
const MoldInstall = "sudo apt install mold"

// LinkerPreflight answers an error that names the install command when the Cargo
// configuration at root links this host's builds with mold and no ld.mold is on PATH. It
// answers nil on any host but Linux x86_64, whose builds the configuration does not touch,
// and for a checkout whose configuration names no mold, such as a branch from before it.
func LinkerPreflight(root, goos, goarch string, lookPath func(string) (string, error)) error {
	if goos != "linux" || goarch != "amd64" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(root, CargoConfig)) // #nosec G304 -- the checkout's own Cargo configuration.
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !strings.Contains(string(data), MoldFlag) {
		return nil
	}
	if _, err := lookPath(moldLinker); err != nil {
		return fmt.Errorf("%s links Linux x86_64 builds with mold, and no %s is on PATH (%w): install it with `%s` (docs/contributing/README.md, \"The mold linker\")", CargoConfig, moldLinker, err, MoldInstall)
	}
	return nil
}
