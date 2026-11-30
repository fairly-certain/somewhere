package baseinputs

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type versionProbe struct {
	name, wanted, path, node string
	args                     []string
}

// resolvedToolchain is the configuration's toolchain selections resolved to
// the exact versions toolchains.json pins for them. A selection without a pin
// resolves to itself, which the build plan check has already refused unless
// the version is exact.
type resolvedToolchain struct {
	nodeDefault, pnpm, yarn string
	nodeExtra               []string
}

func resolveToolchain(cfg config.Config) (resolvedToolchain, error) {
	pins, err := assets.ReadToolchainPins()
	if err != nil {
		return resolvedToolchain{}, err
	}
	node := func(selected string) string {
		if pin, ok := pins.Node[selected]; ok {
			return strings.TrimPrefix(pin.Version, "v")
		}
		return selected
	}
	npm := func(name, selected string) string {
		if pins.SelectsNPM(name, selected) {
			return pins.NPM[name]
		}
		return selected
	}
	resolved := resolvedToolchain{nodeDefault: node(cfg.Toolchain.NodeDefault), pnpm: npm("pnpm", cfg.Toolchain.PNPM), yarn: npm("yarn", cfg.Toolchain.Yarn)}
	for _, selected := range cfg.Toolchain.NodeExtra {
		resolved.nodeExtra = append(resolved.nodeExtra, node(selected))
	}
	return resolved, nil
}

func buildVersionProbes(cfg config.Config, home string) ([]versionProbe, error) {
	toolchain, err := resolveToolchain(cfg)
	if err != nil {
		return nil, err
	}
	var probes []versionProbe
	add := func(name, wanted, path, node string, args ...string) {
		probes = append(probes, versionProbe{name, wanted, path, node, args})
	}
	for _, version := range append([]string{toolchain.nodeDefault}, toolchain.nodeExtra...) {
		path := filepath.Join(home, ".local", "share", "mise", "installs", "node", version, "bin", "node")
		add("node:"+version, "v"+version, path, version, "--version")
	}
	for _, tool := range []struct{ name, version, node string }{
		{"pnpm", toolchain.pnpm, toolchain.nodeDefault},
		{"yarn", toolchain.yarn, toolchain.nodeDefault},
		{"corepack", cfg.Toolchain.Corepack, toolchain.nodeDefault},
	} {
		path := filepath.Join(home, ".local", "share", "mise", "installs", "node", tool.node, "bin", tool.name)
		add(tool.name+":"+tool.version, tool.version, path, tool.node, "--version")
	}
	for _, version := range append([]string{cfg.Toolchain.JavaServices}, cfg.Toolchain.JavaServicesExtra...) {
		parts := strings.Split(strings.SplitN(version, "-", 2)[0], ".")
		wanted := strings.Join(parts[:3], ".")
		if parts[0] == "8" {
			wanted = "1.8.0_" + parts[2]
		}
		path := filepath.Join(home, ".sdkman", "candidates", "java", version, "bin", "java")
		add("java:"+version, wanted, path, "", "-version")
	}
	path := filepath.Join(home, ".sdkman", "candidates", "maven", cfg.Toolchain.Maven, "bin", "mvn")
	add("maven", "Apache Maven "+cfg.Toolchain.Maven, path, "", "-version")
	return probes, nil
}

func probeBuildToolchain(ctx context.Context, cfg config.Config, home string, env map[string]string) (map[string]string, error) {
	return probeBuildToolchainUsing(ctx, cfg, home, env, (runner.ExecRunner{}).Run)
}

func probeBuildToolchainUsing(ctx context.Context, cfg config.Config, home string, env map[string]string, run func(context.Context, runner.Command) (runner.Result, error)) (map[string]string, error) {
	versions := map[string]string{}
	probe := func(item versionProbe) error {
		name, wanted, path, node, args := item.name, item.wanted, item.path, item.node, item.args
		selected := make(map[string]string, len(env))
		for key, value := range env {
			selected[key] = value
		}
		if node != "" {
			selected["PATH"] = filepath.Join(home, ".local", "share", "mise", "installs", "node", node, "bin") + ":" + env["PATH"]
		}
		selected["JAVA_HOME"] = filepath.Join(home, ".sdkman", "candidates", "java", cfg.Toolchain.JavaServices)
		work, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		result, err := run(work, runner.Command{Name: path, Args: args, Dir: home, Env: selected, UnsetEnv: buildUnsetEnvironment(selected)})
		if err != nil {
			return fmt.Errorf("read installed tool version %s: %w", name, err)
		}
		text := strings.TrimSpace(string(result.Stdout) + string(result.Stderr))
		matches := strings.TrimSpace(string(result.Stdout)) == wanted
		if strings.HasPrefix(name, "java:") {
			matches = javaVersionMatches(text, wanted)
		} else if name == "maven" {
			matches = regexp.MustCompile(regexp.QuoteMeta(wanted) + `(?:\s|\x1b|$)`).MatchString(text)
		}
		if !matches {
			return errors.New("installed tool does not match the approved version: " + name)
		}
		versions[name] = text
		return nil
	}
	probes, err := buildVersionProbes(cfg, home)
	if err != nil {
		return nil, err
	}
	for _, item := range probes {
		if err := probe(item); err != nil {
			return nil, err
		}
	}
	return versions, nil
}

func checkRecordedBuildVersions(cfg config.Config, versions map[string]string) error {
	probes, err := buildVersionProbes(cfg, "")
	if err != nil {
		return err
	}
	selected := make(map[string]bool, len(probes))
	for _, probe := range probes {
		selected[probe.name] = true
	}
	if len(versions) != len(selected) {
		return errors.New("completed build has an incomplete tool-version inventory")
	}
	for _, probe := range probes {
		text, ok := versions[probe.name]
		matches := regexp.MustCompile(`^` + regexp.QuoteMeta(probe.wanted) + `(?:\s|\x1b|$)`).MatchString(strings.TrimSpace(text))
		if strings.HasPrefix(probe.name, "java:") {
			matches = javaVersionMatches(text, probe.wanted)
		}
		if !ok || !matches {
			return fmt.Errorf("completed build does not retain the selected tool version: %s", probe.name)
		}
	}
	return nil
}

// javaVersionMatches accepts the selected feature.interim.update version and
// a vendor's fourth component for a security update, as Corretto 21.0.12.9.1
// reports `openjdk version "21.0.12.1"`.
func javaVersionMatches(text, wanted string) bool {
	return strings.Contains(text, "version \""+wanted+"\"") || strings.Contains(text, "version \""+wanted+".")
}
