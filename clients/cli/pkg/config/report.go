package config

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"gopkg.in/yaml.v3"
)

// Setting is one resolved field as discovery reports it. It is the single
// redaction point: a sensitive value is dropped here, so every output format
// built from a Setting shows only whether it is set and where it came from.
type Setting struct {
	Key   string `json:"key" yaml:"key"`
	Kind  string `json:"type" yaml:"type"`
	Value any    `json:"value,omitempty" yaml:"value,omitempty"`
	// Set reports whether a sensitive value is present, since its value is omitted.
	Set       *bool   `json:"set,omitempty" yaml:"set,omitempty"`
	Sensitive bool    `json:"sensitive,omitempty" yaml:"sensitive,omitempty"`
	Source    Source  `json:"source" yaml:"source"`
	Default   string  `json:"default" yaml:"default"`
	Env       string  `json:"environment,omitempty" yaml:"environment,omitempty"`
	Scope     Scope   `json:"scope" yaml:"scope"`
	Applies   Applies `json:"applies" yaml:"applies"`
	// Description is included by explain; show leaves it out to stay readable.
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// Display renders the value for a table, hiding sensitive values.
func (s Setting) Display() string {
	if s.Sensitive {
		if s.Set != nil && *s.Set {
			return "(set, hidden)"
		}
		return "(unset)"
	}
	switch value := s.Value.(type) {
	case []string:
		return "[" + strings.Join(value, ", ") + "]"
	case nil:
		return ""
	default:
		return fmt.Sprint(value)
	}
}

// Describe reports every field of a resolved configuration.
func Describe(resolved Resolved) []Setting {
	defaults := defaultConfig()
	settings := make([]Setting, 0, len(fieldTable))
	for _, field := range fieldTable {
		settings = append(settings, describe(field, resolved, defaults, false))
	}
	return settings
}

// Explain reports one field with its description, or an error naming the
// closest known keys.
func Explain(resolved Resolved, key string) (Setting, error) {
	field, ok := Lookup(key)
	if !ok {
		return Setting{}, UnknownKey(key)
	}
	return describe(field, resolved, defaultConfig(), true), nil
}

// UnknownKey is the error for a key no field carries, with the nearest keys
// as suggestions.
func UnknownKey(key string) error {
	err := clierror.New("SW_CONFIG_KEY_UNKNOWN", fmt.Sprintf("unknown configuration key %q", key))
	if nearest := Nearest(key, 3); len(nearest) > 0 {
		err = err.WithHint("Did you mean: " + strings.Join(nearest, ", ")).WithSuggestions("sw config show")
	}
	return err
}

func describe(field Field, resolved Resolved, defaults *Config, withDescription bool) Setting {
	setting := Setting{Key: field.Key, Kind: field.Kind(), Sensitive: field.Sensitive, Source: resolved.Sources[field.Key],
		Default: field.Format(defaults), Env: field.Env, Scope: field.Scope, Applies: field.Applies}
	if field.Sensitive {
		set := field.isSet(&resolved.Config)
		setting.Set = &set
		setting.Default = "(hidden)"
	} else {
		setting.Value = field.Value(&resolved.Config)
	}
	if withDescription {
		setting.Description = field.Description
	}
	return setting
}

func defaultConfig() *Config {
	var cfg Config
	// The embedded file is checked by the completeness test and by every Load.
	_ = yaml.Unmarshal(assets.DefaultConfig, &cfg)
	return &cfg
}

// Keys lists every configuration key in table order, for completion.
func Keys() []string {
	keys := make([]string, 0, len(fieldTable))
	for _, field := range fieldTable {
		keys = append(keys, field.Key)
	}
	return keys
}

// Nearest returns up to limit keys closest to key by edit distance, nearest
// first, leaving out keys that share nothing with it.
func Nearest(key string, limit int) []string {
	type candidate struct {
		key      string
		distance int
	}
	key = strings.ToLower(key)
	var candidates []candidate
	for _, field := range fieldTable {
		distance := editDistance(key, field.Key)
		if distance <= len(field.Key)/2 || strings.Contains(field.Key, key) || strings.Contains(key, lastSegment(field.Key)) {
			candidates = append(candidates, candidate{field.Key, distance})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].distance < candidates[j].distance })
	nearest := make([]string, 0, limit)
	for _, item := range candidates {
		if len(nearest) == limit {
			break
		}
		nearest = append(nearest, item.key)
	}
	return nearest
}

func lastSegment(key string) string {
	return key[strings.LastIndex(key, ".")+1:]
}

func editDistance(a, b string) int {
	previous := make([]int, len(b)+1)
	current := make([]int, len(b)+1)
	for j := range previous {
		previous[j] = j
	}
	for i := 1; i <= len(a); i++ {
		current[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			current[j] = min(previous[j]+1, current[j-1]+1, previous[j-1]+cost)
		}
		previous, current = current, previous
	}
	return previous[len(b)]
}

// Schema returns the JSON Schema of the configuration file, generated from
// the field table and the embedded defaults. The default annotations
// describe the shipped values; the resolver, not the schema, applies them.
func Schema() ([]byte, error) {
	defaults := defaultConfig()
	root := map[string]any{
		"$schema":              "https://json-schema.org/draft/2020-12/schema",
		"$id":                  "https://fairlycertain.dev/schemas/somewhere-config.json",
		"title":                "Somewhere configuration",
		"description":          "Settings Somewhere reads from ~/.config/somewhere/config.toml, an explicit --config file and SOMEWHERE_* variables, in that order of precedence. Only keys listed here are accepted.",
		"type":                 "object",
		"additionalProperties": false,
		"properties":           map[string]any{},
	}
	for _, field := range fieldTable {
		parent := root
		segments := strings.Split(field.Key, ".")
		for _, segment := range segments[:len(segments)-1] {
			properties := parent["properties"].(map[string]any)
			child, ok := properties[segment].(map[string]any)
			if !ok {
				child = map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{}}
				properties[segment] = child
			}
			parent = child
		}
		property := map[string]any{"description": field.Description}
		switch field.Kind() {
		case "list":
			property["type"] = "array"
			property["items"] = map[string]any{"type": "string"}
		default:
			property["type"] = field.Kind()
		}
		if !field.Sensitive {
			property["default"] = field.Value(defaults)
		} else {
			property["writeOnly"] = true
		}
		if field.Env != "" {
			property["x-sw-environment"] = field.Env
		}
		property["x-sw-scope"] = string(field.Scope)
		property["x-sw-applies"] = string(field.Applies)
		parent["properties"].(map[string]any)[segments[len(segments)-1]] = property
	}
	rootProps := root["properties"].(map[string]any)
	rootProps["bundle_registries"] = map[string]any{
		"description": "Named bundle registries (OCI Distribution v2, HTTPS mirror, ProGet, or local file://).",
		"type":        "object",
		"additionalProperties": map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"url"},
			"properties": map[string]any{
				"kind":               map[string]any{"type": "string", "enum": []string{"oci", "https", "proget", "local"}, "default": "oci"},
				"url":                map[string]any{"type": "string"},
				"broker_destination": map[string]any{"type": "string"},
				"trusted_signers":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			},
		},
	}
	rootProps["bundles"] = map[string]any{
		"description": "Desired extension bundles and their source registry, reference, version, and trust tier.",
		"type":        "object",
		"additionalProperties": map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"registry":    map[string]any{"type": "string"},
				"reference":   map[string]any{"type": "string"},
				"version":     map[string]any{"type": "string"},
				"trust":       map[string]any{"type": "string", "enum": []string{"trusted", "untrusted"}, "default": "untrusted"},
				"auto_update": map[string]any{"type": "boolean", "default": false},
			},
		},
	}
	rootProps["destinations"] = map[string]any{
		"description": "Named broker destination HTTPS base URL overrides.",
		"type":        "object",
		"additionalProperties": map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"base"},
			"properties": map[string]any{
				"base": map[string]any{"type": "string"},
			},
		},
	}
	rootProps["default_context"] = map[string]any{
		"description": "Default workspace context name when no flag, environment variable, directory match, or active-context file selects one.",
		"type":        "string",
	}
	rootProps["contexts"] = map[string]any{
		"description": "Named multi-context workspace configurations.",
		"type":        "object",
		"additionalProperties": map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"blueprint": map[string]any{"type": "string"},
				"directory": map[string]any{"type": "string"},
				"vpn": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"mode":    map[string]any{"type": "string", "enum": []string{"none", "external", "managed"}, "default": "none"},
						"profile": map[string]any{"type": "string"},
					},
				},
				"providers":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"bundles_lock":       map[string]any{"type": "string"},
				"bundles":            rootProps["bundles"],
				"accounts_namespace": map[string]any{"type": "string"},
				"destinations":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"integrations": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"gitlab_ssh_base_url": map[string]any{"type": "string"},
						"gitlab_url":          map[string]any{"type": "string"},
						"youtrack_base_url":   map[string]any{"type": "string"},
						"youtrack_server":     map[string]any{"type": "string"},
						"jenkins_url":         map[string]any{"type": "string"},
						"registry_url":        map[string]any{"type": "string"},
						"aws_profile":         map[string]any{"type": "string"},
						"aws_source_profile":  map[string]any{"type": "string"},
						"aws_region":          map[string]any{"type": "string"},
						"gcp_account":         map[string]any{"type": "string"},
						"gcp_config_dir":      map[string]any{"type": "string"},
					},
				},
				"workspace_dir":    map[string]any{"type": "string"},
				"idle_probe_ports": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			},
		},
	}
	return json.MarshalIndent(root, "", "  ")
}

// ReferenceMarkdown renders the settings table of docs/cli/config.md from
// the field table, so the reference cannot drift from the binary.
func ReferenceMarkdown() string {
	defaults := defaultConfig()
	var b strings.Builder
	b.WriteString("| Key | Type | Default | Override | Scope | Change applies | Description |\n")
	b.WriteString("|---|---|---|---|---|---|---|\n")
	for _, field := range fieldTable {
		value := field.Format(defaults)
		if field.Sensitive {
			value = "(hidden)"
		}
		env := field.Env
		if env == "" {
			env = "none"
		}
		fmt.Fprintf(&b, "| `%s` | %s | `%s` | %s | %s | %s | %s |\n", field.Key, field.Kind(), value, code(env), field.Scope, field.Applies, field.Description)
	}
	return b.String()
}

func code(env string) string {
	if env == "none" {
		return env
	}
	return "`" + strings.ReplaceAll(env, ", ", "`, `") + "`"
}
