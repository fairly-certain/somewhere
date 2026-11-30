package runtimecli

import (
	"testing"

	"github.com/spf13/cobra"
)

func TestRuntimeRootMountsMachinedAndRuntimeCommands(t *testing.T) {
	root := NewRootCommand(Dependencies{})
	var paths []string
	var walk func(cmd *cobra.Command, prefix string)
	walk = func(cmd *cobra.Command, prefix string) {
		for _, child := range cmd.Commands() {
			if child.Name() == "help" {
				continue
			}
			full := child.Name()
			if prefix != "" {
				full = prefix + " " + full
			}
			if child.Runnable() {
				paths = append(paths, full)
			}
			walk(child, full)
		}
	}
	walk(root, "")
	if len(paths) < 190 {
		t.Fatalf("expected >=190 runtime commands in sw-machined, got %d", len(paths))
	}
	set := make(map[string]bool, len(paths))
	for _, p := range paths {
		set[p] = true
	}
	for _, required := range []string{
		"internal machined",
		"internal vmm-launch",
		"internal vmm-console",
		"internal vmm-exit",
		"internal guest-exec",
		"internal host-role",
		"internal verify-release-binary",
		"host runtime status",
		"host runtime release-info",
		"host runtime install",
		"machine conversion ledger",
		"machine conversion copy-backup",
	} {
		if !set[required] {
			t.Errorf("sw-machined is missing required command %q", required)
		}
	}
}
