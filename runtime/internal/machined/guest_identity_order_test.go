package machined

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// identityGate is what install_gate writes, captured without touching a guest.
type identityGate struct {
	Unit    string            `json:"unit"`
	Guarded []string          `json:"guarded"`
	Files   map[string]string `json:"files"`
}

// generatedIdentityGate runs the composed recipe's own install_gate with its
// file writes and systemctl calls captured, for every declared unit plus one
// PostgreSQL cluster instance, as activation adds for each cluster.
func generatedIdentityGate(t *testing.T) identityGate {
	t.Helper()
	script := `import json,sys
namespace={'__name__':'identity_order_contract'}
exec(compile(sys.stdin.read(),'composed_guest_recipe','exec'),namespace)
files={}
def write(path,data,mode,replace=False):
    files[path]=data.decode()
def run(argv):
    if '--property=LoadState,Requires,After' in argv and '--' in argv:
        shown=argv[argv.index('--')+1:]
        return '\n\n'.join('LoadState=not-found\nRequires=\nAfter=' for _ in shown)
    return 'not-found' if '--property=LoadState' in argv else ''
namespace['write'],namespace['run']=write,run
units=list(namespace['UNITS'])+['postgresql@16-main.service']
namespace['install_gate']('program',units)
del files[namespace['SCRIPT']]
print(json.dumps({'unit':namespace['UNIT'],'guarded':units,'files':files}))
`
	command := exec.CommandContext(t.Context(), "python3", "-I", "-c", script)
	command.Stdin = strings.NewReader(guestIdentityProgram)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatal("identity gate did not generate", string(output), err)
	}
	var gate identityGate
	if err := json.Unmarshal(output, &gate); err != nil {
		t.Fatal(err)
	}
	if len(gate.Files) != len(gate.Guarded)+1 {
		t.Fatal("identity gate wrote an unexpected set of files", len(gate.Files))
	}
	return gate
}

func unitKeys(content string) map[string][]string {
	result := map[string][]string{}
	section := ""
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section != "[Unit]" {
			continue
		}
		result[key] = append(result[key], strings.Fields(value)...)
		if value == "" {
			result[key] = append(result[key], "")
		}
	}
	return result
}

// A regression of 18 November 2026: the identity check kept the default
// After=basic.target while guarded sockets start before sockets.target, so
// systemd deleted start jobs to break the cycle and guest services never ran.
// This models the start order systemd builds from the generated unit and
// drop-ins plus its default dependencies, and refuses any cycle.
func TestGuestIdentityGateFormsNoOrderingCycle(t *testing.T) {
	t.Parallel()
	gate := generatedIdentityGate(t)
	before := map[string]map[string]bool{}
	order := func(first, second string) {
		if before[first] == nil {
			before[first] = map[string]bool{}
		}
		before[first][second] = true
	}
	defaults := func(unit string) {
		order("sysinit.target", unit)
		order(unit, "shutdown.target")
		if strings.HasSuffix(unit, ".socket") {
			order(unit, "sockets.target")
			return
		}
		order("basic.target", unit)
	}
	order("local-fs.target", "sysinit.target")
	order("sysinit.target", "basic.target")
	order("sockets.target", "basic.target")
	order("basic.target", "multi-user.target")
	declared := func(unit string, keys map[string][]string) {
		for _, other := range keys["After"] {
			order(other, unit)
		}
		for _, other := range keys["Before"] {
			order(unit, other)
		}
	}
	identity := unitKeys(gate.Files["/etc/systemd/system/"+gate.Unit])
	declared(gate.Unit, identity)
	if !slices.Equal(identity["DefaultDependencies"], []string{"no"}) {
		defaults(gate.Unit)
	} else if !slices.Contains(identity["Conflicts"], "shutdown.target") || !slices.Contains(identity["Before"], "shutdown.target") {
		t.Error("identity check without default dependencies does not stop for shutdown")
	}
	sockets := 0
	for _, unit := range gate.Guarded {
		keys := unitKeys(gate.Files["/etc/systemd/system/"+unit+".d/30-forge-identity.conf"])
		if !slices.Equal(keys["Requires"], []string{gate.Unit}) || !slices.Equal(keys["After"], []string{gate.Unit}) {
			t.Error("guarded unit does not require and follow the identity check", unit)
		}
		// Vendor units keep default dependencies; a socket precedes its service.
		defaults(unit)
		declared(unit, keys)
		if service, ok := strings.CutSuffix(unit, ".socket"); ok {
			sockets++
			order(unit, service+".service")
		}
		order(unit, "multi-user.target")
	}
	if sockets < 2 {
		t.Fatal("the guarded units no longer include both container sockets; the model is stale")
	}
	reaches := func(from, to string) bool {
		seen := map[string]bool{}
		pending := []string{from}
		for len(pending) > 0 {
			current := pending[0]
			pending = pending[1:]
			for next := range before[current] {
				if next == to {
					return true
				}
				if !seen[next] {
					seen[next] = true
					pending = append(pending, next)
				}
			}
		}
		return false
	}
	for unit := range before {
		if reaches(unit, unit) {
			t.Error("ordering cycle through", unit)
		}
	}
	if !reaches("local-fs.target", gate.Unit) || !reaches("sysinit.target", gate.Unit) {
		t.Error("identity check may run before local filesystems and system initialisation")
	}
}

// The same generated files, checked by systemd's own loader where it exists.
// The search path holds only a temporary directory and the vendor units, so
// nothing of the host's configuration is read or changed.
func TestGuestIdentityGatePassesSystemdVerify(t *testing.T) {
	t.Parallel()
	analyze, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze is not installed")
	}
	vendor := "/usr/lib/systemd/system"
	if _, err := os.Stat(filepath.Join(vendor, "multi-user.target")); err != nil {
		t.Skip("systemd vendor units are not installed")
	}
	gate := generatedIdentityGate(t)
	root := t.TempDir()
	put := func(name, content string) {
		t.Helper()
		target := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for path, content := range gate.Files {
		put(strings.TrimPrefix(path, "/etc/systemd/system/"), content)
	}
	for index, unit := range gate.Guarded {
		body := "[Service]\nExecStart=/bin/true\n"
		if strings.HasSuffix(unit, ".socket") {
			body = "[Socket]\nListenStream=" + filepath.Join(root, fmt.Sprintf("socket-%d", index)) + "\n"
		}
		put(unit, "[Unit]\nDescription=Stand-in for "+unit+"\n"+body)
	}
	put("multi-user.target.d/forge.conf", "[Unit]\nWants="+strings.Join(gate.Guarded, " ")+"\n")
	command := exec.CommandContext(t.Context(), analyze, "verify", "--man=no", "multi-user.target")
	command.Env = append(os.Environ(), "SYSTEMD_UNIT_PATH="+root+":"+vendor, "SYSTEMD_LOG_LEVEL=info")
	output, err := command.CombinedOutput()
	if err != nil || strings.Contains(string(output), "ordering cycle") {
		t.Fatal("systemd refused the identity gate\n"+string(output), err)
	}
}
