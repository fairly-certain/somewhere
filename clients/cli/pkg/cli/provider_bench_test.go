package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestBuildProviderBenchArgs(t *testing.T) {
	got := buildProviderBenchArgs("run", "boat-app-core", true, providerBenchFlags{
		mode:         "fullstack",
		tiers:        "small,default,large",
		parallel:     3,
		history:      "/tmp/boat.jsonl",
		coreSnapshot: "fullstack-core",
		fullSnapshot: "fullstack-extended",
		noRecord:     true,
	})
	want := []string{
		"run", "--instance", "boat-app-core",
		"--mode", "fullstack",
		"--tiers", "small,default,large",
		"--parallel", "3",
		"--core-snapshot", "fullstack-core",
		"--full-snapshot", "fullstack-extended",
		"--no-record",
		"--history", "/tmp/boat.jsonl",
		"--json",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("args mismatch:\n got: %v\nwant: %v", got, want)
	}

	hist := buildProviderBenchArgs("history", "boat", false, providerBenchFlags{limit: 10})
	wantHist := []string{"history", "--instance", "boat", "--limit", "10"}
	if !reflect.DeepEqual(hist, wantHist) {
		t.Fatalf("history args mismatch:\n got: %v\nwant: %v", hist, wantHist)
	}
}

func TestLocateBenchEntryFindsCheckoutHarness(t *testing.T) {
	root := fakeCheckout(t)
	entry := filepath.Join(root, "testing", "bench", "src", "cli.ts")
	if err := os.MkdirAll(filepath.Dir(entry), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entry, []byte("export {};\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := locateBenchEntry(root)
	if err != nil {
		t.Fatalf("locateBenchEntry(%s): %v", root, err)
	}
	if got != entry {
		t.Fatalf("got %q, want %q", got, entry)
	}
}
