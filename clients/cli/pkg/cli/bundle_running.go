package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// What swd runs and what is installed part ways when a bundle is installed while swd runs,
// since swd keeps a bundle's process until it restarts. This compares the two: the Generation
// each running module names in the modules View, and the one the bundle store's .current names.

// runningBundle is a bundle swd has a process for in one Context.
type runningBundle struct {
	Bundle  string `json:"bundle"`
	Context string `json:"context"`
	State   string `json:"state"`
	Digest  string `json:"digest"`
}

func (r runningBundle) where() string {
	if r.Context == "default" {
		return ""
	}
	return " in context " + r.Context
}

// bundlePins is swd's record of the Generation it last started of each bundle in each Context.
// "@current" is the one that was installed when the record was made.
type bundlePins map[string]map[string]string

const pinRecordedUnder = "@current"

// readBundlePins reads the record beside the bundle store. swd starts without one, so a
// missing or unreadable record pins nothing.
func readBundlePins(bundlesRoot string) bundlePins {
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(bundlesRoot), "extensions-context-generations.json")) // #nosec G304 -- swd's own state file.
	if err != nil {
		return nil
	}
	var pins bundlePins
	if json.Unmarshal(raw, &pins) != nil {
		return nil
	}
	return pins
}

// held reports whether a restart keeps the bundle's Generation in the Context rather than take
// the installed one. swd's rule (daemon/extensions/src/generation_pins.rs): a pin made while its
// Generation was the installed one follows the next install, and any other pin stays. A record
// from before swd kept "@current" follows in the default Context only.
func (p bundlePins) held(bundle, contextName string) bool {
	pin, ok := p[bundle][contextName]
	if !ok {
		return false
	}
	under, ok := p[bundle][pinRecordedUnder]
	if !ok {
		return contextName != "default"
	}
	return pin != under
}

// contexts are the Contexts swd has started a bundle in, and the default one.
func (p bundlePins) contexts() []string {
	names := map[string]struct{}{"default": {}}
	for _, byContext := range p {
		for name := range byContext {
			if name != pinRecordedUnder {
				names[name] = struct{}{}
			}
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// readRunningBundles reads the modules View of each Context, since a person's read shows one
// Context at a time.
func readRunningBundles(ctx context.Context, client daemonClient, contexts []string) ([]runningBundle, error) {
	var running []runningBundle
	for _, name := range contexts {
		read, err := client.viewWithArgs(ctx, "modules", map[string]string{"context": name})
		if err != nil {
			// A Context deleted from the configuration since runs nothing.
			if name != "default" && isRequestContextRefusal(err) {
				continue
			}
			return nil, err
		}
		for _, raw := range read.Rows {
			var row runningBundle
			if json.Unmarshal(raw, &row) != nil || row.State != "ready" {
				continue
			}
			row.Context = name
			running = append(running, row)
		}
	}
	return running, nil
}

// installedBundle is the active Generation of a bundle in one bundle root.
type installedBundle struct {
	dir        string
	generation string
	provider   bool
}

// readInstalledBundle reads bundleDir's active Generation without hashing the executable, which
// swd checks against install.json before it runs it.
func readInstalledBundle(bundleDir string) (installedBundle, bool) {
	active, ok := resolveActiveBundleDir(bundleDir)
	if !ok {
		return installedBundle{}, false
	}
	manifestText, err := os.ReadFile(filepath.Join(active, "manifest.json")) // #nosec G304 -- installed bundle manifest.
	if err != nil {
		return installedBundle{}, false
	}
	var manifest struct {
		Provider *json.RawMessage `json:"provider"`
	}
	if json.Unmarshal(manifestText, &manifest) != nil {
		return installedBundle{}, false
	}
	found := installedBundle{dir: bundleDir, provider: manifest.Provider != nil}
	if name := filepath.Base(active); active != bundleDir && isDigestDirName(name) {
		found.generation = "sha256:" + strings.TrimPrefix(name, "sha256-")
		return found, true
	}
	installText, err := os.ReadFile(filepath.Join(active, "install.json")) // #nosec G304 -- installed bundle record.
	if err != nil {
		return installedBundle{}, false
	}
	var record bundleInstallRecord
	if json.Unmarshal(installText, &record) != nil {
		return installedBundle{}, false
	}
	manifestDigest, err := kernel.DigestOf(json.RawMessage(manifestText))
	if err != nil {
		return installedBundle{}, false
	}
	found.generation, err = computeBundleGeneration(string(manifestDigest), record.ExecutableSHA256)
	return found, err == nil
}

func readInstalledBundles(root string) map[string]installedBundle {
	found := map[string]installedBundle{}
	entries, err := os.ReadDir(root)
	if err != nil {
		return found
	}
	for _, entry := range entries {
		dir, err := safeBundleDir(root, entry.Name())
		if err != nil || !entry.IsDir() {
			continue
		}
		if bundle, ok := readInstalledBundle(dir); ok {
			found[entry.Name()] = bundle
		}
	}
	return found
}

// bundleNotice is one thing to put right about the bundles swd runs.
type bundleNotice struct {
	Name    string
	Message string
	Fix     string
}

// bundleNotices compares what swd runs with what is installed: a running Generation that is not
// the installed one, and a copy in the older bundle root that the bundle store hides. With
// providersOnly it leaves other bundles out.
func bundleNotices(ctx context.Context, options *globalOptions, daemon daemonPaths, client daemonClient, providersOnly bool) ([]bundleNotice, error) {
	roots, err := bundleReadRoots(options, daemon)
	if err != nil {
		return nil, err
	}
	pins := readBundlePins(roots[0])
	running, err := readRunningBundles(ctx, client, pins.contexts())
	if err != nil {
		return nil, err
	}
	store, older := readInstalledBundles(roots[0]), map[string]installedBundle{}
	if len(roots) > 1 {
		older = readInstalledBundles(roots[1])
	}

	var notices []bundleNotice
	var stale []string
	inUse := map[string]bool{}
	for _, row := range running {
		inUse[row.Digest] = true
		installed, ok := store[row.Bundle]
		if !ok {
			installed, ok = older[row.Bundle]
		}
		if !ok || installed.generation == row.Digest || providersOnly && !installed.provider {
			continue
		}
		difference := fmt.Sprintf("%s %s%s (installed: %s)", row.Bundle, shortDigest(row.Digest), row.where(), shortDigest(installed.generation))
		if pins.held(row.Bundle, row.Context) {
			notices = append(notices, bundleNotice{
				Name:    "held",
				Message: "swd is held on " + difference + ", and a restart keeps it",
				Fix:     holdRelease(row),
			})
			continue
		}
		stale = append(stale, difference)
	}
	if len(stale) > 0 {
		notices = append(notices, bundleNotice{
			Name:    "running",
			Message: "swd still runs " + strings.Join(stale, ", "),
			Fix:     swdRestartCommand(runtime.GOOS, os.Getuid()),
		})
	}

	for _, byContext := range pins {
		for _, digest := range byContext {
			inUse[digest] = true
		}
	}
	var hidden []string
	for _, id := range slices.Sorted(maps.Keys(older)) {
		copied, current := older[id], store[id]
		if current.generation == "" || current.generation == copied.generation || inUse[copied.generation] || providersOnly && !copied.provider {
			continue
		}
		hidden = append(hidden, id)
	}
	if len(hidden) > 0 {
		// -f since an installed payload is read-only.
		remove := "rm -rf"
		for _, id := range hidden {
			remove += " " + shellQuoteArg(older[id].dir)
		}
		notices = append(notices, bundleNotice{
			Name:    "hidden",
			Message: fmt.Sprintf("%s holds unused copies of %s, behind the installed ones", roots[1], strings.Join(hidden, ", ")),
			Fix:     remove,
		})
	}
	return notices, nil
}

// holdRelease is the command that moves one Context onto the installed Generation. A stop makes
// swd forget what the Context was held on, so the next start takes the installed one.
func holdRelease(row runningBundle) string {
	arguments, err := json.Marshal(map[string]string{"bundle": row.Bundle})
	if err != nil {
		arguments = []byte("{}") // A map of strings always encodes.
	}
	command := "sw mcp call kernel.module.stop.v1 " + shellQuoteArg(string(arguments))
	if row.Context != "default" {
		command += " --context " + shellQuoteArg(row.Context)
	}
	return command + " && " + swdRestartCommand(runtime.GOOS, os.Getuid())
}

// swdRestartCommand restarts the swd that `sw daemon install` set up: the service manager's own
// restart, on which swd gives way and the next one takes up the work in flight.
func swdRestartCommand(goos string, uid int) string {
	if goos == "darwin" {
		return "launchctl kickstart -k gui/" + strconv.Itoa(uid) + "/" + DaemonAgentLabel
	}
	return "systemctl --user restart " + daemonServiceUnit
}

// reportInstalledGeneration says, after an install, which Generation was installed, which one
// swd runs now, and how to switch. It restarts nothing.
func reportInstalledGeneration(ctx context.Context, out io.Writer, daemon daemonPaths, bundlesRoot, bundle, generation string) {
	restart := swdRestartCommand(runtime.GOOS, os.Getuid())
	_, _ = fmt.Fprintf(out, "  installed: %s\n", generation)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pins := readBundlePins(bundlesRoot)
	running, err := readInstallState(ctx, daemon, pins)
	if err != nil {
		// The first line is the reason, and a hint follows it.
		why, _, _ := strings.Cut(err.Error(), "\n")
		_, _ = fmt.Fprintf(out, "  running:   unknown, since swd could not be reached: %s\n", why)
		_, _ = fmt.Fprintf(out, "swd runs the installed one once it restarts: %s\n", restart)
		return
	}
	running = slices.DeleteFunc(running, func(r runningBundle) bool { return r.Bundle != bundle })
	if len(running) == 0 {
		_, _ = fmt.Fprintln(out, "  running:   none")
		_, _ = fmt.Fprintf(out, "swd loads it when it restarts: %s\n", restart)
		return
	}
	behind := false
	for _, row := range running {
		note := ""
		switch {
		case row.Digest == generation:
			note = " (the installed one)"
		case pins.held(row.Bundle, row.Context):
			note = " (held there: a restart keeps it. To move it: " + holdRelease(row) + ")"
		default:
			behind = true
		}
		_, _ = fmt.Fprintf(out, "  running:   %s%s%s\n", row.Digest, row.where(), note)
	}
	if behind {
		_, _ = fmt.Fprintf(out, "swd keeps running the old one until it restarts. To switch: %s\n", restart)
	}
}

func readInstallState(ctx context.Context, daemon daemonPaths, pins bundlePins) ([]runningBundle, error) {
	if daemon.socket == "" {
		return nil, clierror.New("SW_DAEMON_UNAVAILABLE", "no socket is configured")
	}
	// Each read names its Context, so the client needs none of its own.
	return readRunningBundles(ctx, daemon.clientForCmd(nil), pins.contexts())
}
