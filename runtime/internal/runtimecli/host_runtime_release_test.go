package runtimecli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

func TestPackagedRuntimeDescriptorDoesNotLoadHostConfiguration(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	loaded := false
	command := NewRootCommand(Dependencies{Out: &out, ErrOut: &out, LoadConfig: func(config.Options) (config.Config, error) {
		loaded = true
		return config.Config{}, errors.New("host configuration must remain unopened")
	}})
	command.SetArgs([]string{"host", "runtime", "release-info", "--output", "json"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Runtime       machined.Status `json:"runtime"`
		Installer     string          `json:"installer_sha256"`
		Prerequisites string          `json:"prerequisites_sha256"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if loaded || result.Runtime.Protocol != machined.ProtocolVersion || result.Runtime.RegistrySchema < 1 || len(result.Runtime.Capabilities) == 0 {
		t.Fatalf("descriptor required host access or omitted its contract: %s", out.String())
	}
	for file, got := range map[string]string{"install-runtime-linux.sh": result.Installer, "prerequisites-linux.sh": result.Prerequisites} {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "clients", "cli", "pkg", "assets", "host", file))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if got != hex.EncodeToString(sum[:]) {
			t.Fatalf("packaged %s differs from checked source", file)
		}
	}
}
