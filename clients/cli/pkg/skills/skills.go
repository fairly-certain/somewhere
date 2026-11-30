// Package skills loads, validates, lints, and installs the agent skills that
// ship inside the Forge binary. A skill is a directory with a SKILL.md whose
// YAML frontmatter follows the Agent Skills specification
// (https://agentskills.io/specification); the body is free Markdown.
package skills

import (
	"bytes"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
)

// EmbeddedRoot is the directory inside assets.Skills that holds one
// sub-directory per skill.
const EmbeddedRoot = "skills"

// Frontmatter is the YAML header of a SKILL.md.
type Frontmatter struct {
	Name          string            `yaml:"name"`
	Description   string            `yaml:"description"`
	License       string            `yaml:"license"`
	Compatibility string            `yaml:"compatibility"`
	Metadata      map[string]string `yaml:"metadata"`
	AllowedTools  ToolList          `yaml:"allowed-tools"`
}

// ToolList is allowed-tools: the specification's space-delimited string, or
// the YAML list Claude Code also accepts (some upstream skills use it).
type ToolList []string

// UnmarshalYAML accepts either form.
func (t *ToolList) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		*t = strings.Fields(node.Value)
		return nil
	}
	var list []string
	if err := node.Decode(&list); err != nil {
		return err
	}
	*t = list
	return nil
}

// Skill is one loaded skill directory.
type Skill struct {
	// Dir is the directory name, which the specification requires to equal Name.
	Dir string
	Frontmatter
	// Body is the Markdown after the frontmatter.
	Body string
	// Files maps every file in the skill directory (relative path) to its content.
	Files map[string][]byte
}

// Problem is one validation or lint finding.
type Problem struct {
	Skill   string `json:"skill" yaml:"skill"`
	File    string `json:"file" yaml:"file"`
	Message string `json:"message" yaml:"message"`
}

func (p Problem) String() string {
	return fmt.Sprintf("%s/%s: %s", p.Skill, p.File, p.Message)
}

// Embedded loads every skill shipped in the binary, sorted by name.
func Embedded() ([]Skill, error) {
	return Load(assets.Skills, EmbeddedRoot)
}

// Load reads every skill directory below root in fsys.
func Load(fsys fs.FS, root string) ([]Skill, error) {
	entries, err := fs.ReadDir(fsys, root)
	if err != nil {
		return nil, fmt.Errorf("read skills directory %s: %w", root, err)
	}
	var result []Skill
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		skill, err := loadOne(fsys, path.Join(root, entry.Name()))
		if err != nil {
			return nil, err
		}
		result = append(result, skill)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Dir < result[j].Dir })
	return result, nil
}

func loadOne(fsys fs.FS, dir string) (Skill, error) {
	skill := Skill{Dir: path.Base(dir), Files: map[string][]byte{}}
	err := fs.WalkDir(fsys, dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		skill.Files[strings.TrimPrefix(p, dir+"/")] = data
		return nil
	})
	if err != nil {
		return skill, fmt.Errorf("read skill %s: %w", dir, err)
	}
	manifest, ok := skill.Files["SKILL.md"]
	if !ok {
		return skill, fmt.Errorf("skill %s has no SKILL.md", skill.Dir)
	}
	front, body, err := splitFrontmatter(manifest)
	if err != nil {
		return skill, fmt.Errorf("skill %s: %w", skill.Dir, err)
	}
	if err := yaml.Unmarshal(front, &skill.Frontmatter); err != nil {
		return skill, fmt.Errorf("skill %s: parse frontmatter: %w", skill.Dir, err)
	}
	skill.Body = body
	return skill, nil
}

// splitFrontmatter separates the leading `---` YAML block from the body.
func splitFrontmatter(data []byte) ([]byte, string, error) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if !strings.HasPrefix(text, "---\n") {
		return nil, "", fmt.Errorf("SKILL.md must start with a --- frontmatter block")
	}
	rest := text[len("---\n"):]
	end := strings.Index(rest, "\n---\n")
	if end < 0 {
		if strings.HasSuffix(rest, "\n---") {
			return []byte(rest[:len(rest)-len("\n---")]), "", nil
		}
		return nil, "", fmt.Errorf("SKILL.md frontmatter is not closed with ---")
	}
	return []byte(rest[:end]), rest[end+len("\n---\n"):], nil
}

var namePattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// Validate applies the Agent Skills specification rules to every skill.
func Validate(skills []Skill) []Problem {
	var problems []Problem
	add := func(skill Skill, message string) {
		problems = append(problems, Problem{Skill: skill.Dir, File: "SKILL.md", Message: message})
	}
	seen := map[string]bool{}
	for _, skill := range skills {
		switch {
		case skill.Name == "":
			add(skill, "frontmatter needs a name")
		case len(skill.Name) > 64:
			add(skill, "name is longer than 64 characters")
		case !namePattern.MatchString(skill.Name):
			add(skill, "name must be lowercase letters, digits, and single hyphens, not starting or ending with a hyphen")
		case skill.Name != skill.Dir:
			add(skill, fmt.Sprintf("name %q must equal the directory name %q", skill.Name, skill.Dir))
		}
		if seen[skill.Name] {
			add(skill, "duplicate skill name")
		}
		seen[skill.Name] = true
		switch {
		case strings.TrimSpace(skill.Description) == "":
			add(skill, "frontmatter needs a description")
		case len(skill.Description) > 1024:
			add(skill, "description is longer than 1024 characters")
		}
		if len(skill.Compatibility) > 500 {
			add(skill, "compatibility is longer than 500 characters")
		}
		if strings.TrimSpace(skill.Body) == "" {
			add(skill, "SKILL.md has no instructions after the frontmatter")
		}
		if lines := bytes.Count(skill.Files["SKILL.md"], []byte("\n")); lines > 500 {
			add(skill, fmt.Sprintf("SKILL.md has %d lines; the specification recommends at most 500", lines))
		}
		for name := range skill.Files {
			if strings.HasPrefix(path.Base(name), ".") {
				problems = append(problems, Problem{Skill: skill.Dir, File: name, Message: "hidden files are not embedded and would be missing from installs"})
			}
		}
	}
	return problems
}
