package runtimecli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
)

func TestArtifactAndDefinitionCommandsDoNotRequireProviderConfiguration(t *testing.T) {
	t.Parallel()
	for _, subcommand := range []string{"verify-image", "verify-kernel", "verify-vmm", "persistent-storage", "portable-exports", "review-checkpoint-export", "export-checkpoint", "download-portable-export", "pack-portable-backup", "verify-portable-backup", "unpack-portable-backup", "import-image", "import-kernel", "import-vmm", "artifacts", "imports", "vmm-status", "prepare-vmm", "machines", "define", "storage status", "storage init", "network status", "network init", "network services", "network firewall", "network resolver", "prepare-network", "prepare-disk", "disks", "push-file", "push-directory", "create", "start", "stop", "boot-log"} {
		t.Run(subcommand, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			loaded := false
			command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stderr,
				LoadConfig: func(config.Options) (config.Config, error) {
					loaded = true
					return config.Config{}, errors.New("provider configuration is unavailable")
				}})
			directory := t.TempDir()
			if err := os.Chmod(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			missing := filepath.Join(directory, "missing")
			args := append([]string{"host", "runtime"}, strings.Fields(subcommand)...)
			args = append(args, "--output", "json")
			switch subcommand {
			case "artifacts", "imports", "vmm-status", "machines", "storage status", "storage init", "network status", "network init", "network services", "network firewall", "network resolver", "disks":
				args = append(args, "--socket", missing)
			case "push-file", "push-directory":
				args = append(args, strings.Repeat("a", 32), missing, "/home/developer/target", "--socket", missing)
			case "prepare-disk", "prepare-network":
				args = append(args, strings.Repeat("a", 32), "--socket", missing)
			case "start":
				args = append(args, strings.Repeat("a", 32), "--request-id", strings.Repeat("b", 32), "--socket", missing)
			case "stop", "boot-log":
				args = append(args, strings.Repeat("a", 32), "--socket", missing)
			case "define", "create":
				args = append(args, "canary", "--socket", missing, "--request-id", strings.Repeat("a", 32), "--cpus", "8", "--memory-mib", "12288", "--disk-gib", "50", "--image-sha256", strings.Repeat("b", 64), "--kernel-sha256", strings.Repeat("c", 64), "--vmm-sha256", strings.Repeat("d", 64))
			case "portable-exports":
				args = append(args, "--socket", missing)
			case "persistent-storage", "review-checkpoint-export":
				args = append(args, strings.Repeat("a", 32), "--socket", missing)
			case "export-checkpoint":
				args = append(args, strings.Repeat("a", 32), "--request-id", strings.Repeat("b", 32), "--socket", missing)
			case "download-portable-export":
				args = append(args, strings.Repeat("a", 32), filepath.Join(t.TempDir(), "download.forge"), "--socket", missing)
			case "pack-portable-backup":
				args = append(args, missing, filepath.Join(t.TempDir(), "backup.forge"))
			case "verify-portable-backup":
				args = append(args, missing, "--sha256", strings.Repeat("a", 64))
			case "unpack-portable-backup":
				args = append(args, missing, filepath.Join(t.TempDir(), "restore"), "--sha256", strings.Repeat("a", 64))
			case "prepare-vmm":
				args = append(args, "--archive", missing, "--directory", filepath.Join(t.TempDir(), "prepared"))
			default:
				args = append(args, missing)
				if strings.HasPrefix(subcommand, "import-") {
					args = append(args, "--sha256", strings.Repeat("a", 64))
				}
			}
			command.SetArgs(args)
			err := command.ExecuteContext(t.Context())
			if loaded || err == nil || !strings.Contains(err.Error(), "missing") || stdout.Len() != 0 {
				t.Fatalf("verification required provider config or reported success: loaded=%v output=%q err=%v", loaded, stdout.String(), err)
			}
		})
	}
}
