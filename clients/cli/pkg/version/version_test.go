package version

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsStableRelease(t *testing.T) {
	for _, value := range []string{"v0.0.0", "v1.2.3", "v10.20.30"} {
		if !IsStableRelease(value) {
			t.Fatalf("stable release %q rejected", value)
		}
	}
	for _, value := range []string{"", "1.2.3", "v1", "v1.2", "v1.2.3.4", "v01.2.3", "v1.02.3", "v1.2.03", "v1.2.x", "v1.2.3-rc.1", "v1.2.3+build"} {
		if IsStableRelease(value) {
			t.Fatalf("unstable release %q accepted", value)
		}
	}
}

func TestVerifyCommandPathRequiresForgeEntryPoint(t *testing.T) {
	if err := verifyCommandPath(CommandPackage); err != nil {
		t.Fatalf("Forge command path rejected: %v", err)
	}
	err := verifyCommandPath("example.com/unrelated/cmd/forge")
	if err == nil || !strings.Contains(err.Error(), "unexpected Go command path") {
		t.Fatalf("unrelated command path accepted: %v", err)
	}
}

func TestVerifyCommandFileRejectsNonGoBinary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forge")
	if err := os.WriteFile(path, []byte("not a Go executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCommandFile(path); err == nil || !strings.Contains(err.Error(), "cannot read Go build identity") {
		t.Fatalf("non-Go executable accepted: %v", err)
	}
}

func TestIsLocalBuild(t *testing.T) {
	for value, want := range map[string]bool{
		"dev-20261008T212116Z-99e13f0":                                  true,
		"dev-20261011T120000Z-2ca1af98296c6f359b852e480ec5afa325afd846": true,
		"dev-20261005T083222Z-linux-workbench":                          false,
		"dev-20261008T212116Z-99e13f0-dirty":                            false,
		"v0.21.0":                                                       false,
		"dev":                                                           false,
		"../dev-20261008T212116Z-99e13f0":                               false,
	} {
		if got := IsLocalBuild(value); got != want {
			t.Fatalf("%q: got %t", value, got)
		}
	}
}
