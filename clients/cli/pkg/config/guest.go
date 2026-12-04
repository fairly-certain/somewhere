package config

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
)

// GuestSettings is the projection of the resolved configuration a guest
// receives: every field whose scope is guest or both. Provisioning derives
// the FORGE_* environment, the guest's own forge.yaml and the applied-state
// record from it, so one place decides what reaches a machine.
type GuestSettings struct {
	// Settings maps each guest-scoped key to its value; sensitive values are
	// left out, the guest keeps its embedded default for them.
	Settings map[string]any
	cfg      Config
}

// Guest returns the guest projection of cfg.
func (cfg Config) Guest() GuestSettings {
	settings := make(map[string]any)
	for _, field := range fieldTable {
		if field.Scope == ScopeHost || field.Sensitive {
			continue
		}
		settings[field.Key] = field.Value(&cfg)
	}
	return GuestSettings{Settings: settings, cfg: cfg}
}

// Environment is the FORGE_* environment the provisioning scripts read. The
// variable names are the fields' own overrides, so a script that sources
// them agrees with host and guest Forge about what each one means.
func (g GuestSettings) Environment() map[string]string {
	env := map[string]string{"SOMEWHERE_HOST_HOME": ""}
	for _, field := range fieldTable {
		if field.Env == "" {
			continue
		}
		if _, ok := g.Settings[field.Key]; !ok {
			continue
		}
		env[field.Env] = field.text(&g.cfg)
	}
	return env
}

// Document renders the guest's config.toml: the guest-scoped settings in the
// embedded file's order, so guest Somewhere loads the host's values directly
// instead of depending on a shell having sourced machine.env.
func (g GuestSettings) Document() []byte {
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, field := range fieldTable {
		if _, ok := g.Settings[field.Key]; !ok {
			continue
		}
		parent := root
		segments := strings.Split(field.Key, ".")
		for _, segment := range segments[:len(segments)-1] {
			parent = mappingValue(parent, segment)
		}
		var value yaml.Node
		_ = value.Encode(field.Value(&g.cfg))
		setMappingValue(parent, segments[len(segments)-1], &value)
	}
	var mapped map[string]any
	_ = root.Decode(&mapped)
	var buffer bytes.Buffer
	buffer.WriteString("# Written by sw machine provision from the host's configuration; guest Somewhere\n# reads it directly. Edit the host configuration and provision again to change it.\n")
	_ = toml.NewEncoder(&buffer).Encode(mapped)
	return buffer.Bytes()
}

// Applied renders the settings as text for the applied-state record.
func (g GuestSettings) Applied() map[string]string {
	applied := make(map[string]string, len(g.Settings))
	for _, field := range fieldTable {
		if _, ok := g.Settings[field.Key]; ok {
			applied[field.Key] = field.text(&g.cfg)
		}
	}
	return applied
}

// text renders the field for environment files and the applied record.
func (f Field) text(cfg *Config) string {
	switch value := f.Value(cfg).(type) {
	case []string:
		return strings.Join(value, " ")
	case bool:
		return strconv.FormatBool(value)
	default:
		return fmt.Sprint(value)
	}
}
