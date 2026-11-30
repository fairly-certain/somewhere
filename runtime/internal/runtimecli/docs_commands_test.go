package runtimecli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/cli"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills/generate"
)

// currentDocs are the documents that describe Forge as it is. Dated plans,
// reviews and validation reports under docs/ are history and are not checked.
var currentDocs = []string{
	"README.md",
	"clients/cli/README.md",
	"clients/cli/pkg/assets/provision/guest/guest-AGENTS.md",
	"docs/cli/config.md",
	"docs/cli/dashboard.md",
	"docs/cli/exec.md",
	"docs/cli/open.md",
	"docs/cli/run.md",
	"docs/machines/linux-dev-experience.md",
	"docs/machines/linux-host.md",
	"docs/somewhere-development-reference.md",
	"docs/development/mailpit.md",
	"docs/machines/operations.md",
	"docs/runtime/README.md",
}

// TestCurrentDocsOnlyMentionRealCommands resolves every `forge ...` command in
// code spans and fenced blocks of the current docs against the host and runtime
// command trees, the same check forge skills lint applies to the skills.
func TestCurrentDocsOnlyMentionRealCommands(t *testing.T) {
	host := cli.CobraResolver(cli.NewRootCommand(cli.Dependencies{Role: role.Host}))
	runtime := cli.CobraResolver(NewRootCommand(Dependencies{}))
	repository := filepath.Join("..", "..", "..")
	var documents []skills.Skill
	paths := append([]string(nil), currentDocs...)
	for _, pattern := range []string{"docs/contributing/*.md", "clients/cli/pkg/assets/provision/docs/somewhere/*.md"} {
		matches, err := filepath.Glob(filepath.Join(repository, pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range matches {
			relative, err := filepath.Rel(repository, match)
			if err != nil {
				t.Fatal(err)
			}
			paths = append(paths, relative)
		}
	}
	for _, path := range paths {
		content, err := os.ReadFile(filepath.Join(repository, path))
		if err != nil {
			t.Fatal(err)
		}
		documents = append(documents, skills.Skill{Dir: path, Body: string(content)})
	}
	for _, invocation := range skills.Invocations(documents) {
		hostErr := host(invocation.Args)
		if hostErr == nil || runtime(invocation.Args) == nil {
			continue
		}
		t.Errorf("%s:%d: `forge %s`: %v", invocation.Skill, invocation.Line, strings.Join(invocation.Args, " "), hostErr)
	}
}

// The procedures in docs/ the skill groups name use only commands this build has, as the
// hand-written skills they replaced were linted: a renamed command or flag fails here.
func TestTheNamedProceduresNameRealCommands(t *testing.T) {
	var set []skills.Skill
	for _, g := range generate.Groups {
		for _, d := range g.Docs {
			data, err := os.ReadFile(filepath.Join("..", "..", "..", filepath.FromSlash(d.Path)))
			if err != nil {
				t.Fatal(err)
			}
			set = append(set, skills.Skill{Dir: d.Path, Body: string(data)})
		}
	}
	runtime := cli.CobraResolver(NewRootCommand(Dependencies{}))
	for _, p := range cli.LintCommands(set, runtime) {
		t.Error(p)
	}
}
