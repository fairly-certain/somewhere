package repositorypicker

import (
	"fmt"
	"strings"
)

// Repository describes one selectable repository item in the picker UI.
type Repository struct {
	Repository string `json:"repository" yaml:"repository"`
	Path       string `json:"path" yaml:"path"`
	Category   string `json:"category" yaml:"category"`
	Branch     string `json:"branch,omitempty" yaml:"branch,omitempty"`
	Dirty      bool   `json:"dirty" yaml:"dirty"`
	ServiceURL string `json:"service_url,omitempty" yaml:"service_url,omitempty"`
	Remote     string `json:"remote,omitempty" yaml:"remote,omitempty"`
}

// ActionNames returns the supported picker actions in cycle order.
func ActionNames() []string { return []string{"editor", "terminal", "copy"} }

type repositoryItem struct {
	target Repository
	all    bool
}

func (i repositoryItem) Title() string {
	if i.all {
		return "Entire stack"
	}
	return i.target.Repository
}

func (i repositoryItem) Description() string {
	if i.all {
		return "Open the complete machine workspace"
	}
	branch := i.target.Branch
	if branch == "" {
		branch = "loading branch…"
	}
	state := "clean"
	if i.target.Dirty {
		state = "modified"
	}
	parts := []string{i.target.Category, branch, state}
	if i.target.ServiceURL != "" {
		parts = append(parts, i.target.ServiceURL)
	}
	return strings.Join(parts, " • ")
}

func (i repositoryItem) FilterValue() string {
	if i.all {
		return "entire stack all workspace"
	}
	return fmt.Sprintf("%s %s %s", i.target.Repository, i.target.Category, i.target.Branch)
}

func makeItems(targets []Repository) []repositoryItem {
	items := make([]repositoryItem, 0, len(targets)+1)
	items = append(items, repositoryItem{all: true})
	for _, target := range targets {
		items = append(items, repositoryItem{target: target})
	}
	return items
}
