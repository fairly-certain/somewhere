package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
)

// configExampleDocs are the current documents whose toml/yaml blocks are
// config.toml examples. Each block must load through the strict loader, so
// the docs never show a file Somewhere would reject.
var configExampleDocs = []string{"docs/cli/open.md", "docs/cli/dashboard.md", "docs/machines/linux-host.md", "docs/cli/config.md"}

var configBlock = regexp.MustCompile("(?s)```(toml|yaml)\n(.*?)```")

func TestDocumentedConfigurationExamplesLoad(t *testing.T) {
	repository := filepath.Join("..", "..", "..", "..")
	blocks := 0
	for _, document := range configExampleDocs {
		content, err := os.ReadFile(filepath.Join(repository, document))
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range configBlock.FindAllStringSubmatch(string(content), -1) {
			blocks++
			ext := match[1]
			path := filepath.Join(t.TempDir(), "config."+ext)
			if err := os.WriteFile(path, []byte(match[2]), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := config.Resolve(config.Options{ExplicitPath: path, GlobalPath: filepath.Join(t.TempDir(), "absent.toml"),
				HomeDir: t.TempDir(), Username: "dev", LookupEnv: func(string) (string, bool) { return "", false }})
			if err != nil {
				t.Errorf("%s example does not load: %v\n%s", document, err, strings.TrimSpace(match[2]))
			}
		}
	}
	if blocks < 2 {
		t.Fatalf("found only %d config examples", blocks)
	}
}
