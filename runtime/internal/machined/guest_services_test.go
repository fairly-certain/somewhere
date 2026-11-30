package machined

import (
	"encoding/json"
	"io/fs"
	"os/exec"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
)

// This is an artifact/consumer contract, separate from native systemd proof.
// Derive supplied application units from provisioning artifacts, not a second
// handwritten inventory. The control agent must remain available for shutdown.
func TestProvidedLinuxServicesHaveSharedIdentityAndSealingCoverage(t *testing.T) {
	t.Parallel()
	type policy struct {
		Identity []string `json:"Identity"`
		Early    []string `json:"Early"`
		Late     []string `json:"Late"`
	}
	read := func(program string) policy {
		t.Helper()
		script := "import json,sys\nnamespace={'__name__':'policy_contract'}\nexec(compile(sys.stdin.read(),'composed_guest_recipe','exec'),namespace)\nprint(json.dumps({'Identity':namespace.get('UNITS',namespace['FORGE_IDENTITY_UNITS']),'Early':namespace['FORGE_SEAL_EARLY_UNITS'],'Late':namespace['FORGE_SEAL_LATE_UNITS']}))\n"
		command := exec.CommandContext(t.Context(), "python3", "-I", "-c", script)
		command.Stdin = strings.NewReader(program)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatal("composed guest policy did not load", string(output), err)
		}
		var result policy
		if err := json.Unmarshal(output, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	identity, builder := read(guestIdentityProgram), read(builderPreparationProgram)
	if !reflect.DeepEqual(identity, builder) {
		t.Fatal("guest recipes loaded different declared-service policies")
	}
	all := append(slices.Clone(builder.Early), builder.Late...)
	seen := map[string]bool{}
	for _, unit := range all {
		if seen[unit] {
			t.Fatal("unit has multiple sealing roles", unit)
		}
		seen[unit] = true
	}
	for _, unit := range identity.Identity {
		if !seen[unit] {
			t.Fatal("identity service has no sealing owner", unit)
		}
	}
	expected := map[string]bool{}
	controlSeen := false
	if err := fs.WalkDir(assets.ProvisionBundle, "provision/guest", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if !strings.HasSuffix(name, ".service") {
			return nil
		}
		if name == "provision/guest/sw-guestd.service" {
			controlSeen = true
			return nil
		}
		expected[path.Base(name)] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	installed := installedLinuxUnitPaths(t)
	if !controlSeen || len(expected) == 0 || len(installed) == 0 {
		t.Fatal("provided-service inventory is incomplete; inspect changed provisioning producers")
	}
	for _, unit := range installed {
		expected[unit] = true
	}
	for unit := range expected {
		if !seen[unit] || !slices.Contains(identity.Identity, unit) {
			t.Error("provided application unit lacks sealing or identity coverage", unit)
		}
	}
	if seen["sw-guestd.service"] || slices.Contains(identity.Identity, "sw-guestd.service") {
		t.Fatal("guest control is blocked by its own preparation or identity policy")
	}
}

// Follow provided shell references from the Linux entry point. The Apple
// producer has a separate identity unit and is not a Linux sealing input.
func installedLinuxUnitPaths(t *testing.T) []string {
	t.Helper()
	units := regexp.MustCompile(`/etc/systemd/system/([a-zA-Z0-9@_.-]+\.service)`)
	scripts := regexp.MustCompile(`[A-Za-z0-9_.-]+\.sh`)
	pending := []string{"provision.sh"}
	visited := map[string]bool{}
	var result []string
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		if visited[name] {
			continue
		}
		visited[name] = true
		program, err := fs.ReadFile(assets.ProvisionBundle, path.Join("provision/guest", name))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(program), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, match := range units.FindAllStringSubmatch(line, -1) {
				result = append(result, match[1])
			}
			for _, script := range scripts.FindAllString(line, -1) {
				if info, err := fs.Stat(assets.ProvisionBundle, path.Join("provision/guest", script)); err == nil && !info.IsDir() {
					pending = append(pending, script)
				}
			}
		}
	}
	return result
}
