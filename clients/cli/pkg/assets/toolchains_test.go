package assets

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type toolchainPins = ToolchainPins

func readToolchainPins(t *testing.T) toolchainPins {
	t.Helper()
	pins, err := ReadToolchainPins()
	if err != nil {
		t.Fatal(err)
	}
	return pins
}

// Every pinned download names an HTTPS URL and its SHA-256, per architecture
// where the artefact differs, so provision.sh can refuse what it cannot check.
func TestToolchainPinsAreDigestChecked(t *testing.T) {
	pins := readToolchainPins(t)
	digest := regexp.MustCompile(`^[0-9a-f]{64}$`)
	version := regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	check := func(section, name string, entry PinnedEntry, architectures bool) {
		if len(entry.Files) == 0 {
			t.Errorf("%s %s has no files", section, name)
		}
		for arch, file := range entry.Files {
			if arch != "any" && arch != "amd64" && arch != "arm64" {
				t.Errorf("%s %s: unknown architecture %q", section, name, arch)
			}
			if !strings.HasPrefix(file.URL, "https://") || !digest.MatchString(file.SHA256) || strings.Contains(file.URL, "latest") {
				t.Errorf("%s %s %s: %q %q is not a pinned HTTPS download", section, name, arch, file.URL, file.SHA256)
			}
		}
		if architectures && (entry.Files["amd64"].URL == "" || entry.Files["arm64"].URL == "") {
			t.Errorf("%s %s must pin both amd64 and arm64", section, name)
		}
	}
	for name, entry := range pins.Downloads {
		if entry.Version == "" {
			t.Errorf("download %s has no version", name)
		}
		check("download", name, entry, false)
	}
	for name, entry := range pins.Maven {
		check("maven", name, entry, false)
	}
	for name, entry := range pins.Java {
		check("java", name, entry, true)
	}
	for name, entry := range pins.Node {
		if !strings.HasPrefix(entry.Version, "v"+name+".") {
			t.Errorf("node %s pins %s", name, entry.Version)
		}
		check("node", name, entry, true)
	}
	for name, pinned := range pins.NPM {
		if !version.MatchString(pinned) {
			t.Errorf("npm %s pins %q, not an exact version", name, pinned)
		}
	}
	for _, required := range []string{"sdkman", "sdkman-native", "mise", "starship", "atuin", "bun", "claude", "herdr", "maestro", "oh-my-zsh", "zsh-syntax-highlighting", "pgdg-key"} {
		if _, ok := pins.Downloads[required]; !ok {
			t.Errorf("download %s is not pinned", required)
		}
	}
	for _, required := range []string{"pnpm", "yarn", "@ast-grep/cli", "@openai/codex", "opencode-ai", "@earendil-works/pi-coding-agent", "@oh-my-pi/pi-coding-agent", "@playwright/mcp"} {
		if _, ok := pins.NPM[required]; !ok {
			t.Errorf("npm %s is not pinned", required)
		}
	}
}

// The shipped configuration selects only what toolchains.json pins.
func TestDefaultToolchainSelectionsArePinned(t *testing.T) {
	pins := readToolchainPins(t)
	var cfg struct {
		Toolchain struct {
			JavaServices      string   `yaml:"java_services"`
			JavaServicesExtra []string `yaml:"java_services_extra"`
			Maven             string   `yaml:"maven"`
			NodeDefault       string   `yaml:"node_default"`
			NodeExtra         []string `yaml:"node_extra"`
			PNPM              string   `yaml:"pnpm"`
			Yarn              string   `yaml:"yarn"`
		} `yaml:"toolchain"`
	}
	if err := yaml.Unmarshal(DefaultConfig, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, java := range append([]string{cfg.Toolchain.JavaServices}, cfg.Toolchain.JavaServicesExtra...) {
		if _, ok := pins.Java[java]; !ok {
			t.Errorf("configured JDK %s has no pin", java)
		}
	}
	if _, ok := pins.Maven[cfg.Toolchain.Maven]; !ok {
		t.Errorf("configured Maven %s has no pin", cfg.Toolchain.Maven)
	}
	for _, node := range append([]string{cfg.Toolchain.NodeDefault}, cfg.Toolchain.NodeExtra...) {
		if _, ok := pins.Node[node]; !ok {
			t.Errorf("configured Node %s has no pin", node)
		}
	}
	for name, selected := range map[string]string{"pnpm": cfg.Toolchain.PNPM, "yarn": cfg.Toolchain.Yarn} {
		if pinned := pins.NPM[name]; pinned != selected && !strings.HasPrefix(pinned, selected+".") {
			t.Errorf("configured %s %s does not select the pinned %s", name, selected, pinned)
		}
	}
}

// No guest script installs from a moving installer or an unpinned registry tag.
func TestProvisioningHasNoMovingInstallers(t *testing.T) {
	moving := regexp.MustCompile(`curl[^\n|]*\|\s*(ba|z)?sh|@latest|/master/install|get\.sdkman\.io|setup\.atuin\.sh|bun\.sh/install|claude\.ai/install|herdr\.dev/install|get\.maestro`)
	err := fs.WalkDir(ProvisionBundle, "provision/guest", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := ProvisionBundle.ReadFile(path)
		if err != nil {
			return err
		}
		for number, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if match := moving.FindString(line); match != "" {
				t.Errorf("%s:%d installs from a moving source: %s", path, number+1, match)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
