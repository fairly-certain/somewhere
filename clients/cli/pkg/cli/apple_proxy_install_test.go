package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestAppleProxyCommandsRouteThroughForged(t *testing.T) {
	f := startExecFakeDaemon(t)
	stdout, _, err := f.run("", "machine", "proxy", "status")
	if err != nil {
		t.Fatalf("status err=%v", err)
	}
	for _, line := range []string{
		"installed=true running=true ports=8080,30000\n",
		"conflict 127.0.0.1:9999: Address already in use; stop the process that holds it\n",
		"int-9327 running: frontend 30000, mis 8080; line 4: port \"80\" must be 1024-65535\n",
	} {
		if !strings.Contains(stdout, line) {
			t.Fatalf("status stdout=%q lacks %q", stdout, line)
		}
	}
	stdout, _, err = f.run("", "machine", "proxy", "install")
	if err != nil || !strings.Contains(stdout, "127.0.0.1 ports 8080, 30000") {
		t.Fatalf("install stdout=%q err=%v", stdout, err)
	}
	stdout, _, err = f.run("", "machine", "proxy", "uninstall")
	if err != nil || !strings.Contains(stdout, "Apple web proxy removed") {
		t.Fatalf("uninstall stdout=%q err=%v", stdout, err)
	}
	if len(f.proxyCalls) != 3 || f.proxyCalls[0] != capability.MachineProxyStatusV1 || f.proxyCalls[1] != capability.MachineProxyInstallV1 || f.proxyCalls[2] != capability.MachineProxyUninstallV1 {
		t.Fatalf("proxyCalls=%v", f.proxyCalls)
	}
	// status asks forged to read every running machine's routes file again.
	if !reflect.DeepEqual(f.proxyArgs[0], map[string]any{"reread": true}) || len(f.proxyArgs[1]) != 0 || len(f.proxyArgs[2]) != 0 {
		t.Fatalf("proxyArgs=%v", f.proxyArgs)
	}
}

// write-routes runs plain shell in the machine: here the fake daemon runs it in
// a temporary home. The person's route survives, the selected gateway is
// declared, and forged is asked to read the routes again.
func TestProxyWriteRoutesWritesTheDefaultRoutesIntoTheMachine(t *testing.T) {
	f := startExecFakeDaemon(t)
	home := t.TempDir()
	routes := filepath.Join(home, ".config", "somewhere", "routes")
	if err := os.MkdirAll(filepath.Dir(routes), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(routes, []byte("storybook 6006\nfrontend 3000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	selected := filepath.Join(home, "stack", "config", "services", "selected", "api-gateway")
	if err := os.MkdirAll(filepath.Dir(selected), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(selected, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		words := make([]string, 0, len(argv))
		for _, word := range argv {
			words = append(words, word.(string))
		}
		command := exec.Command(words[0], words[1:]...)
		command.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
		stdin, _ := args["stdin"].(string)
		command.Stdin = strings.NewReader(stdin)
		var stdout, stderr strings.Builder
		command.Stdout, command.Stderr = &stdout, &stderr
		status := 0
		if err := command.Run(); err != nil {
			status = 1
		}
		return status, stdout.String(), stderr.String(), nil
	}
	stdout, _, err := f.run("", "machine", "proxy", "write-routes", "9054")
	if err != nil || !strings.Contains(stdout, "wrote frontend 30000, api 8080, api-gateway 9999 to firecracker/int-9054's routes file\n") {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
	neutral := filepath.Join(home, ".config", "somewhere", "routes")
	data, err := os.ReadFile(neutral)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"storybook 6006\n", "frontend 30000\n", "api 8080\n", "api-gateway 9999\n"} {
		if !strings.Contains(string(data), line) {
			t.Fatalf("routes file %q lacks %q", data, line)
		}
	}
	if strings.Contains(string(data), "frontend 3000\n") {
		t.Fatalf("the managed frontend route was declared twice: %q", data)
	}
	if info, err := os.Stat(neutral); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("routes mode=%v err=%v", info, err)
	}
	last := len(f.proxyArgs) - 1
	if last < 0 || f.proxyCalls[last] != capability.MachineProxyStatusV1 || !reflect.DeepEqual(f.proxyArgs[last], map[string]any{"reread": true}) {
		t.Fatalf("proxy calls=%v args=%v", f.proxyCalls, f.proxyArgs)
	}
}
