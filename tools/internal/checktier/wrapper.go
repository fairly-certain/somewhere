package checktier

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/BurntSushi/toml"
)

// sccache for every build (docs/contributing/README.md, "sccache for every build"): make -C
// cli sccache-setup makes sccache the rustc wrapper in the user's Cargo configuration. If
// sccache is later removed, every Cargo build fails with "could not execute process `sccache
// ...` (never executed)". WrapperPreflight says so first, with the two ways out, where builds
// start with no one watching: forge-checks, the merge queue's harness build and, in shell,
// the pre-commit hook.

// WrapperRecovery is the advice of a failed WrapperPreflight.
const WrapperRecovery = "run make sccache-unset, which needs no cargo, or prefix one build with RUSTC_WRAPPER= (docs/contributing/README.md, \"sccache for every build\")"

// WrapperPreflight answers an error when the rustc wrapper Cargo will use does not run: the
// one RUSTC_WRAPPER or CARGO_BUILD_RUSTC_WRAPPER names, else the [build] rustc-wrapper of the
// user's Cargo configuration in cargoHome. An empty RUSTC_WRAPPER turns the wrapper off, so
// nothing is checked. It reads one small file and, when a wrapper is named, runs its
// --version once through run, bounded to five seconds.
func WrapperPreflight(ctx context.Context, cargoHome string, lookupEnv func(string) (string, bool), run func(ctx context.Context, name string, args ...string) error) error {
	wrapper, source := "", ""
	for _, name := range []string{"RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER"} {
		if v, set := lookupEnv(name); set {
			if v == "" {
				return nil
			}
			wrapper, source = v, name
			break
		}
	}
	if wrapper == "" && cargoHome != "" {
		path := filepath.Join(cargoHome, "config.toml")
		data, err := os.ReadFile(path) // #nosec G304 -- the user's own Cargo configuration.
		if err != nil {
			return nil
		}
		var cfg struct {
			Build struct {
				Wrapper string `toml:"rustc-wrapper"`
			} `toml:"build"`
		}
		if _, err := toml.Decode(string(data), &cfg); err != nil || cfg.Build.Wrapper == "" {
			return nil
		}
		wrapper, source = cfg.Build.Wrapper, path
	}
	if wrapper == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := run(ctx, wrapper, "--version"); err != nil {
		return fmt.Errorf("%s makes %s the rustc wrapper, and it does not run (%w), so every Cargo build would fail: %s", source, wrapper, err, WrapperRecovery)
	}
	return nil
}

// CargoHome is CARGO_HOME, else ~/.cargo, or "" when neither is known.
func CargoHome(lookupEnv func(string) (string, bool)) string {
	if h, ok := lookupEnv("CARGO_HOME"); ok && h != "" {
		return h
	}
	if h, ok := lookupEnv("HOME"); ok && h != "" {
		return filepath.Join(h, ".cargo")
	}
	return ""
}
