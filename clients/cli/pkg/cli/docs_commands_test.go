package cli

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestResolverUnderstandsShorthandGlobalsSummariesAndHelp(t *testing.T) {
	resolve := CobraResolver(NewRootCommand(Dependencies{}))
	for _, valid := range []string{
		"8920 frontend dev", "--backend apple machine ssh-config --write", "machine list|inspect|wake",
		"machine help", "machine open --help", "machine wake # a comment",
	} {
		if err := resolve(strings.Fields(valid)); err != nil {
			t.Fatalf("%q: %v", valid, err)
		}
	}
	for _, invalid := range []string{"machine list|sync-toolchain", "--bogus machine list", "machine lsit"} {
		if err := resolve(strings.Fields(invalid)); err == nil {
			t.Fatalf("%q resolved", invalid)
		}
	}
}

var markdownLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)

// TestDocsHaveNoBrokenRelativeLinks fails on a relative Markdown link, outside
// fenced blocks, whose target does not exist, so moving a document cannot
// silently strand the links that point at it.
func TestDocsHaveNoBrokenRelativeLinks(t *testing.T) {
	repository := filepath.Join("..", "..", "..", "..")
	documents := []string{"README.md", "clients/cli/README.md"}
	for _, pattern := range []string{"docs/*.md", "docs/*/*.md"} {
		matches, err := filepath.Glob(filepath.Join(repository, pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range matches {
			relative, err := filepath.Rel(repository, match)
			if err != nil {
				t.Fatal(err)
			}
			documents = append(documents, relative)
		}
	}
	if len(documents) < 10 {
		t.Fatalf("expected the docs tree, found %v", documents)
	}
	for _, document := range documents {
		content, err := os.ReadFile(filepath.Join(repository, document))
		if err != nil {
			t.Fatal(err)
		}
		fenced := false
		for number, line := range strings.Split(string(content), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				fenced = !fenced
				continue
			}
			if fenced {
				continue
			}
			for _, match := range markdownLink.FindAllStringSubmatch(line, -1) {
				target := match[1]
				if strings.HasPrefix(target, "#") || strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
					continue
				}
				target, _, _ = strings.Cut(target, "#")
				if decoded, err := url.PathUnescape(target); err == nil {
					target = decoded
				}
				resolved := filepath.Join(repository, filepath.Dir(document), target)
				if _, err := os.Stat(resolved); err != nil {
					t.Errorf("%s:%d: broken link %q", document, number+1, match[1])
				}
			}
		}
	}
}
