package baseinputs

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
)

func exactBuildRequest(t *testing.T) BuildRequest {
	t.Helper()
	cfg, err := config.Load(config.Options{GlobalPath: os.DevNull, Guest: true, LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	// The shipped selections: majors that toolchains.json resolves to exact pins.
	cfg.Toolchain.NodeDefault = "26"
	cfg.Toolchain.NodeExtra = []string{"14", "18", "22", "23"}
	cfg.Toolchain.PNPM = "12"
	cfg.Toolchain.Yarn = "4"
	return BuildRequest{
		Target:   BuildTarget{MachineID: strings.Repeat("1", 32), RootID: strings.Repeat("2", 32), RootGUID: "12345", GuestUser: "user", GuestMachineID: strings.Repeat("3", 32), KernelRelease: "6.18.56-forge", URLHost: "builder.forge.test", HostAlias: "172.31.240.1"},
		Platform: "linux-" + runtime.GOARCH, CompanionSHA256: strings.Repeat("4", 64), GuestSettings: cfg.Guest().Applied(), Network: &BuildNetwork{Mode: "forward", SocksPort: 1080, RegistryAddress: "192.0.2.75"},
	}
}

// This owns the durable approval contract: exact replay is harmless, altered
// settings need a new approval, and the consumer rejects modified documents.
func TestBuildPlanFreezesPublicSettingsAndRequiresExactApproval(t *testing.T) {
	sources, _, _ := inputSources(t)
	inputs := filepath.Join(t.TempDir(), "inputs")
	checked, err := Capture(t.Context(), sources, inputs, fixtureBase)
	if err != nil {
		t.Fatal(err)
	}
	request := exactBuildRequest(t)
	directory := filepath.Join(t.TempDir(), "plan")
	prepared, err := PrepareBuild(t.Context(), inputs, checked.ManifestSHA256, directory, request)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, buildPlanName))
	if err != nil {
		t.Fatal(err)
	}
	if sum(data) != prepared.SHA256 {
		t.Fatal("approval does not describe the written bytes")
	}
	for _, private := range []string{"database.local_password", "paths.env_file", "paths.stack_dir", "backend"} {
		if _, ok := prepared.Plan.Spec.GuestSettings[private]; ok {
			t.Fatalf("build exported %s", private)
		}
	}
	again, err := PrepareBuild(t.Context(), inputs, checked.ManifestSHA256, directory, request)
	if err != nil || !reflect.DeepEqual(prepared, again) {
		t.Fatal("identical replay changed approval", err)
	}
	loaded, err := LoadBuild(t.Context(), directory, prepared.SHA256)
	if err != nil || !reflect.DeepEqual(loaded, prepared) {
		t.Fatal("consumer did not retain frozen settings", err)
	}
	request.Target.RootGUID = "67890"
	if _, err := PrepareBuild(t.Context(), inputs, checked.ManifestSHA256, directory, request); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatal("producer replaced a retained approval", err)
	}
	after, err := os.ReadFile(filepath.Join(directory, buildPlanName))
	if err != nil || !bytes.Equal(after, data) {
		t.Fatal("refused replay changed plan", err)
	}
	if _, err := LoadBuild(t.Context(), directory, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "approved bytes") {
		t.Fatal("consumer accepted another digest", err)
	}
	changed := append([]byte(" \n"), data...)
	if err := os.Chmod(filepath.Join(directory, buildPlanName), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, buildPlanName), changed, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(directory, buildPlanName), 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBuild(t.Context(), directory, sum(changed)); err == nil || !strings.Contains(err.Error(), "canonical producer") {
		t.Fatal("consumer accepted noncanonical approval", err)
	}
}

func TestBuildApprovalRejectsIncompletePrivateAndMovingInputsBeforeWriting(t *testing.T) {
	for _, tc := range []struct{ name, key, value, wanted string }{
		{"unpinned node", "toolchain.node_default", "27", "toolchains.json pins"},
		{"unpinned jdk", "toolchain.java_services", "21.0.99-amzn", "toolchains.json pins"},
		{"unpinned pnpm", "toolchain.pnpm", "11", "toolchains.json pins"},
		{"package alias", "toolchain.corepack", "latest", "exact"},
		{"missing", "toolchain.maven", "", "freeze every"},
		{"private", "database.local_password", "never-export", "sensitive"},
		{"host", "paths.env_file", "/private-host", "host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := exactBuildRequest(t)
			if tc.value == "" {
				delete(request.GuestSettings, tc.key)
			} else {
				request.GuestSettings[tc.key] = tc.value
			}
			directory := filepath.Join(t.TempDir(), "plan")
			_, err := PrepareBuild(t.Context(), "unused", strings.Repeat("a", 64), directory, request)
			if err == nil || !strings.Contains(err.Error(), tc.wanted) {
				t.Fatal("wrong rejection", err)
			}
			if _, err := os.Lstat(directory); !os.IsNotExist(err) {
				t.Fatal("invalid approval wrote a directory", err)
			}
		})
	}
}

func TestProvisionBuildRefusesAnotherGuestBeforeReadingInputs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux guest executor")
	}
	t.Setenv("SOMEWHERE_ROLE", "guest")
	plan := BuildPlan{Schema: 1, InputsSHA256: strings.Repeat("a", 64), Spec: exactBuildRequest(t)}
	data, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, buildPlanName), data, 0o400); err != nil {
		t.Fatal(err)
	}
	_, err = ProvisionBuild(t.Context(), "absent-inputs", directory, sum(data), nil)
	if err == nil || !strings.Contains(err.Error(), "another guest identity") {
		t.Fatal("executor reached inputs for the wrong guest", err)
	}
}

func TestBuildApprovalRejectsUnusableNetworkBeforeReadingInputs(t *testing.T) {
	for _, route := range []BuildNetwork{
		{Mode: "forward", RegistryAddress: "192.0.2.75"},
		{Mode: "forward", SocksPort: 1080, RegistryAddress: "127.0.0.1"},
		{Mode: "direct", SocksPort: 1080},
		{Mode: "down"},
	} {
		request := exactBuildRequest(t)
		request.Network = &route
		directory := filepath.Join(t.TempDir(), "plan")
		_, err := PrepareBuild(t.Context(), "unused", strings.Repeat("a", 64), directory, request)
		if err == nil || !strings.Contains(err.Error(), "invalid approved base build network route") {
			t.Fatal("wrong network approval rejection", route, err)
		}
		if _, err := os.Lstat(directory); !os.IsNotExist(err) {
			t.Fatal("invalid network approval created state", err)
		}
	}
}
