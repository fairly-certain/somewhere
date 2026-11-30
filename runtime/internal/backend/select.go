package backend

import "strings"

// Factory constructs a backend from its name. It is a variable so the machine
// package can register implementations without an import cycle.
type Factory func(name string) (Backend, error)

// Selection describes where the active backend name came from.
type Selection struct {
	Name   string `json:"name" yaml:"name"`
	Source string `json:"source" yaml:"source"` // flag, env, config, default
}

// Explicit reports whether the user selected a provider rather than accepting
// the host default. An explicit selection must not inventory other providers.
func (s Selection) Explicit() bool {
	return s.Source == "flag" || s.Source == "env" || s.Source == "config"
}

// Resolve applies the precedence flag > SOMEWHERE_BACKEND > configuration > host default.
func Resolve(flag, configured, goos string, lookupEnv func(string) (string, bool), lookPath func(string) (string, error)) Selection {
	if value := strings.TrimSpace(flag); value != "" {
		return Selection{Name: value, Source: "flag"}
	}
	if lookupEnv != nil {
		if value, ok := lookupEnv("SOMEWHERE_BACKEND"); ok && strings.TrimSpace(value) != "" {
			return Selection{Name: strings.TrimSpace(value), Source: "env"}
		}
	}
	if value := strings.TrimSpace(configured); value != "" {
		return Selection{Name: value, Source: "config"}
	}
	return Selection{Name: DefaultName(goos, lookPath), Source: "default"}
}
