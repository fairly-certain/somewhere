// Package config loads and validates non-secret Forge configuration.
package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"gopkg.in/yaml.v3"
)

// Options supplies paths, process context and host/guest environment scope.
type Options struct {
	ExplicitPath string
	GlobalPath   string
	HomeDir      string
	Username     string
	LookupEnv    func(string) (string, bool)
	// Guest excludes host-only environment overrides, such as provider selection.
	Guest bool
}

// Source kinds, in precedence order.
const (
	SourceDefault     = "default"
	SourceFile        = "file"
	SourceEnvironment = "environment"
	// SourceDerived marks a value Forge filled in because the configured one
	// was empty, such as the Mac home derived from the user name.
	SourceDerived = "derived"
)

// Source says where a resolved value came from.
type Source struct {
	Kind string `json:"kind" yaml:"kind"`
	// Location is the file path, the variable name, or what the value was
	// derived from; empty for the embedded defaults.
	Location string `json:"location,omitempty" yaml:"location,omitempty"`
}

func (s Source) String() string {
	switch s.Kind {
	case SourceFile, SourceEnvironment:
		return s.Location
	case SourceDerived:
		return "derived from " + s.Location
	default:
		return "embedded default"
	}
}

// Resolved is a validated configuration with the provenance of every field.
type Resolved struct {
	Config Config
	// Sources maps each field key to the layer that supplied its value. A
	// value a file sets equal to its default is still reported as set by
	// that file: provenance follows the key's presence, not the value.
	Sources map[string]Source
	// Files are the configuration files that were read, lowest precedence first.
	Files []string
	// Unknown are the keys the files set that this build skipped because another build
	// wrote them (writer.go), each reported as SW_CONFIG_KEY_UNKNOWN.
	Unknown []SkippedKey
}

// Load applies embedded defaults, global file, explicit file, then environment.
func Load(options Options) (Config, error) {
	resolved, err := Resolve(options)
	return resolved.Config, err
}

// Resolve is Load with provenance: the same layers in the same order, plus
// which one supplied each field.
func Resolve(options Options) (Resolved, error) {
	var cfg Config
	if err := yaml.Unmarshal(assets.DefaultConfig, &cfg); err != nil {
		return Resolved{}, clierror.New("SW_CONFIG_DEFAULT_INVALID", "embedded configuration is invalid").WithCause(err)
	}
	sources := make(map[string]Source, len(fieldTable))
	for _, field := range fieldTable {
		sources[field.Key] = Source{Kind: SourceDefault}
	}
	resolved := Resolved{Sources: sources, Files: []string{}}

	home, _, lookupEnv, err := processContext(options)
	if err != nil {
		return Resolved{}, err
	}
	expand := func(path string) string { return expandPath(path, home, lookupEnv) }
	globalPath := options.GlobalPath
	if globalPath == "" {
		globalPath = GlobalPath(home)
	}
	layers := []struct {
		path     string
		required bool
	}{{globalPath, false}}
	if options.ExplicitPath != "" {
		layers = append(layers, struct {
			path     string
			required bool
		}{expand(options.ExplicitPath), true})
	}
	for _, layer := range layers {
		read, err := mergeFile(&cfg, layer.path, layer.required, sources, &resolved.Unknown)
		if err != nil {
			return Resolved{}, err
		}
		if read {
			resolved.Files = append(resolved.Files, layer.path)
		}
	}
	if err := applyEnvironment(&cfg, lookupEnv, sources, options.Guest); err != nil {
		return Resolved{}, err
	}

	cfg.Paths.StackDir = expand(cfg.Paths.StackDir)
	if cfg.Paths.EnvFile == "" {
		cfg.Paths.EnvFile = "~/Development/somewhere/.env"
		sources["paths.env_file"] = Source{Kind: SourceDerived, Location: "the built-in location"}
	}
	cfg.Paths.EnvFile = expand(cfg.Paths.EnvFile)
	if err := cfg.Validate(); err != nil {
		return Resolved{}, err
	}
	resolved.Config = cfg
	return resolved, nil
}

func processContext(options Options) (string, string, func(string) (string, bool), error) {
	home := options.HomeDir
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return "", "", nil, clierror.New("SW_HOME_UNAVAILABLE", "cannot determine user home").WithCause(err)
		}
	}
	username := options.Username
	if username == "" {
		if current, err := user.Current(); err == nil {
			username = current.Username
		}
	}
	if username == "" {
		username = filepath.Base(home)
	}
	lookupEnv := options.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	return home, username, lookupEnv, nil
}

// mergeFile layers the file at path over cfg and records every key it sets.
// It reports whether the file existed. Parsing is strict: an unknown key, a
// duplicate key, a second YAML document or a null value is an error naming
// the file and the key, so a misspelling cannot be silently ignored and a
// value cannot be ambiguously "unset". The exception is a key the file's
// writer record says another build set (writer.go): it is skipped and listed
// in unknown, and the rest of the file applies. A mapping merges key by key over the
// lower layers; a list replaces the lower layer's list wholesale.
func mergeFile(cfg *Config, path string, required bool, sources map[string]Source, unknown *[]SkippedKey) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if !required && os.IsNotExist(err) {
			return false, nil
		}
		return false, clierror.New("SW_CONFIG_READ_FAILED", fmt.Sprintf("cannot read configuration %s", path)).WithCause(err)
	}
	data, err = normalizeConfigDocument(path, data)
	if err != nil {
		return false, err
	}
	var document yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&document); err != nil && !errors.Is(err, io.EOF) {
		return false, clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("cannot parse configuration %s", path)).WithCause(err)
	}
	if err := decoder.Decode(&yaml.Node{}); !errors.Is(err, io.EOF) {
		return false, clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s holds more than one YAML document; keep a single document", path))
	}
	if len(document.Content) > 0 && document.Content[0].Tag == "!!null" {
		// "---" alone, or a comment-only document, sets nothing.
		document.Content = nil
	}
	if len(document.Content) > 0 && document.Content[0].Kind != yaml.MappingNode {
		return false, clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s must be a mapping of settings", path))
	}
	if err := decodeDynamicSections(cfg, &document, path); err != nil {
		return false, err
	}
	skipped, stripped, err := checkDocument(&document, path, readWriter(path), thisBuild())
	if err != nil {
		return false, err
	}
	if len(skipped) > 0 || stripped {
		*unknown = append(*unknown, skipped...)
		if data, err = yaml.Marshal(&document); err != nil {
			return false, clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("cannot parse configuration %s", path)).WithCause(err)
		}
	}
	strict := yaml.NewDecoder(bytes.NewReader(data))
	strict.KnownFields(true)
	if err := strict.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return false, clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("cannot parse configuration %s", path)).WithCause(err)
	}
	for _, key := range documentKeys(&document) {
		sources[key] = Source{Kind: SourceFile, Location: path}
	}
	return true, nil
}

// daemonSections are top-level forge.yaml sections owned and validated by forged's
// Rust config loader (core/config/src/lib.rs) rather than the Go CLI's flat field table.
var daemonSections = map[string]yaml.Kind{
	"instances":         yaml.SequenceNode,
	"vpns":              yaml.MappingNode,
	"bundle_registries": yaml.MappingNode,
	"bundles":           yaml.MappingNode,
	"destinations":      yaml.MappingNode,
	"default_context":   yaml.ScalarNode,
	"contexts":          yaml.MappingNode,
}

func decodeDynamicSections(cfg *Config, document *yaml.Node, path string) error {
	if document == nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	root := document.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		section := root.Content[i].Value
		value := root.Content[i+1]
		switch section {
		case "bundle_registries":
			if err := decodeDynamicMapSection(value, path, section, func(name string, entry *yaml.Node) error {
				if err := checkStrictSubMapping(entry, path, section+"."+name); err != nil {
					return err
				}
				var reg BundleRegistryConfig
				if err := decodeStrictNode(entry, &reg, path, section+"."+name); err != nil {
					return err
				}
				if cfg.BundleRegistries == nil {
					cfg.BundleRegistries = make(map[string]BundleRegistryConfig)
				}
				cfg.BundleRegistries[name] = reg
				return nil
			}); err != nil {
				return err
			}
		case "bundles":
			if err := decodeDynamicMapSection(value, path, section, func(id string, entry *yaml.Node) error {
				if err := checkStrictSubMapping(entry, path, section+"."+id); err != nil {
					return err
				}
				for j := 0; j+1 < len(entry.Content); j += 2 {
					if entry.Content[j].Value == "registry" && strings.TrimSpace(entry.Content[j+1].Value) == "" {
						return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("bundles.%s.registry must not be empty", id))
					}
				}
				var desired BundleDesiredConfig
				if err := decodeStrictNode(entry, &desired, path, section+"."+id); err != nil {
					return err
				}
				if cfg.Bundles == nil {
					cfg.Bundles = make(map[string]BundleDesiredConfig)
				}
				cfg.Bundles[id] = desired
				return nil
			}); err != nil {
				return err
			}
		case "destinations":
			if err := decodeDynamicMapSection(value, path, section, func(name string, entry *yaml.Node) error {
				if err := checkStrictSubMapping(entry, path, section+"."+name); err != nil {
					return err
				}
				var dest DestinationOverride
				if err := decodeStrictNode(entry, &dest, path, section+"."+name); err != nil {
					return err
				}
				if cfg.Destinations == nil {
					cfg.Destinations = make(map[string]DestinationOverride)
				}
				cfg.Destinations[name] = dest
				return nil
			}); err != nil {
				return err
			}
		case "default_context":
			if value.Tag == "!!null" {
				return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s: default_context is null (line %d); remove the key to keep the lower layer's value or set one", path, value.Line))
			}
			if value.Kind != yaml.ScalarNode {
				return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s: default_context has the wrong YAML shape (line %d)", path, value.Line))
			}
			if value.Tag != "!!str" {
				return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: default_context must be a string", path))
			}
			cfg.DefaultContext = strings.TrimSpace(value.Value)
		case "contexts":
			if err := decodeDynamicMapSection(value, path, section, func(name string, entry *yaml.Node) error {
				if !ValidContextName(name) {
					return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: contexts.%s: invalid context name (must match ^[a-z][a-z0-9-]{0,62}$)", path, name))
				}
				if err := checkStrictMappingTree(entry, path, section+"."+name); err != nil {
					return err
				}
				var ctxCfg ContextConfig
				if existing, ok := cfg.Contexts[name]; ok {
					ctxCfg = existing
				}
				if err := decodeStrictNode(entry, &ctxCfg, path, section+"."+name); err != nil {
					return err
				}
				if cfg.Contexts == nil {
					cfg.Contexts = make(map[string]ContextConfig)
				}
				cfg.Contexts[name] = ctxCfg
				return nil
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkStrictMappingTree(node *yaml.Node, path, prefix string) error {
	if err := checkStrictSubMapping(node, path, prefix); err != nil {
		return err
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		name := node.Content[i].Value
		child := node.Content[i+1]
		key := prefix + "." + name
		if child.Kind == yaml.MappingNode {
			if err := checkStrictMappingTree(child, path, key); err != nil {
				return err
			}
		}
	}
	return nil
}

func decodeDynamicMapSection(node *yaml.Node, path, section string, onEntry func(name string, entry *yaml.Node) error) error {
	if node.Tag == "!!null" {
		return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s: %s is null (line %d); remove the key to keep the lower layer's value or set one", path, section, node.Line))
	}
	if node.Kind != yaml.MappingNode {
		return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s: %s has the wrong YAML shape (line %d)", path, section, node.Line))
	}
	seen := make(map[string]bool, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		name := node.Content[i].Value
		if seen[name] {
			return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s sets %s.%s twice (line %d); keep one", path, section, name, node.Content[i].Line))
		}
		seen[name] = true
		if err := onEntry(name, node.Content[i+1]); err != nil {
			return err
		}
	}
	return nil
}

func checkStrictSubMapping(node *yaml.Node, path, prefix string) error {
	if node.Tag == "!!null" {
		return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s: %s is null (line %d); remove the key to keep the lower layer's value or set one", path, prefix, node.Line))
	}
	if node.Kind != yaml.MappingNode {
		return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s: %s must be a mapping (line %d)", path, prefix, node.Line))
	}
	seen := make(map[string]bool, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		name := node.Content[i].Value
		key := prefix + "." + name
		if seen[name] {
			return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s sets %s twice (line %d); keep one", path, key, node.Content[i].Line))
		}
		seen[name] = true
		if node.Content[i+1].Tag == "!!null" {
			return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s: %s is null (line %d); remove the key to keep the lower layer's value or set one", path, key, node.Content[i+1].Line))
		}
	}
	return nil
}

func decodeStrictNode(node *yaml.Node, target any, path, prefix string) error {
	encoded, err := yaml.Marshal(node)
	if err != nil {
		return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("cannot parse configuration %s (%s)", path, prefix)).WithCause(err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(encoded))
	dec.KnownFields(true)
	if err := dec.Decode(target); err != nil && !errors.Is(err, io.EOF) {
		return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("cannot parse configuration %s (%s)", path, prefix)).WithCause(err)
	}
	return nil
}

// checkDocument rejects what the struct decoder would accept silently or
// report without the key: unknown keys, duplicate keys and null values. An
// unknown key the writer record says a build other than build set is removed
// from the document and returned instead (writer.go).
func checkDocument(document *yaml.Node, path string, writer writerRecord, build string) ([]SkippedKey, bool, error) {
	if document == nil || len(document.Content) == 0 {
		return nil, false, nil
	}
	var skipped []SkippedKey
	stripped := false
	var check func(node *yaml.Node, prefix string) error
	check = func(node *yaml.Node, prefix string) error {
		switch node.Kind {
		case yaml.MappingNode:
			seen := map[string]bool{}
			kept := node.Content[:0:0]
			for index := 0; index+1 < len(node.Content); index += 2 {
				name := node.Content[index].Value
				key := name
				if prefix != "" {
					key = prefix + "." + key
				}
				if seen[name] {
					return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s sets %s twice (line %d); keep one", path, key, node.Content[index].Line))
				}
				seen[name] = true
				if wantKind, ok := daemonSections[key]; ok {
					value := node.Content[index+1]
					if value.Tag == "!!null" {
						return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s: %s is null (line %d); remove the key to keep the lower layer's value or set one", path, key, value.Line))
					}
					if value.Kind != wantKind {
						return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s: %s has the wrong YAML shape (line %d)", path, key, value.Line))
					}
					stripped = true
					continue
				}
				if reason, retired := retiredKeys[key]; retired {
					skipped = append(skipped, SkippedKey{Key: key, File: path, Line: node.Content[index].Line, WrittenBy: "an earlier build", Retired: reason})
					continue
				}
				if _, known := Lookup(key); !known && !isSection(key) {
					if by, needed := writer.writerOf(key); by != "" && by != build {
						skipped = append(skipped, SkippedKey{Key: key, File: path, Line: node.Content[index].Line, WrittenBy: by, Needed: needed})
						continue
					}
					err := clierror.New("SW_CONFIG_KEY_UNKNOWN", fmt.Sprintf("configuration %s: unknown key %s (line %d)", path, key, node.Content[index].Line))
					if nearest := Nearest(key, 3); len(nearest) > 0 {
						err = err.WithHint("Did you mean: " + strings.Join(nearest, ", "))
					}
					return err.WithSuggestions("sw config schema")
				}
				if err := check(node.Content[index+1], key); err != nil {
					return err
				}
				kept = append(kept, node.Content[index], node.Content[index+1])
			}
			node.Content = kept
		case yaml.ScalarNode:
			if node.Tag == "!!null" {
				return clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("configuration %s: %s is null (line %d); remove the key to keep the lower layer's value or set one", path, prefix, node.Line))
			}
		case yaml.SequenceNode, yaml.DocumentNode, yaml.AliasNode:
			// Sequences replace the lower layer and are typed by the struct decoder.
		}
		return nil
	}
	return skipped, stripped, check(document.Content[0], "")
}

// isSection reports whether key is a prefix of some field key, such as
// "machines" or "database".
func isSection(key string) bool {
	for _, field := range fieldTable {
		if strings.HasPrefix(field.Key, key+".") {
			return true
		}
	}
	return false
}

// documentKeys lists the dotted keys of every leaf (scalar or sequence) in a
// YAML document, so provenance follows exactly the keys a file mentions.
func documentKeys(document *yaml.Node) []string {
	if document == nil || len(document.Content) == 0 {
		return nil
	}
	var keys []string
	var walk func(node *yaml.Node, prefix string)
	walk = func(node *yaml.Node, prefix string) {
		if node.Kind != yaml.MappingNode {
			keys = append(keys, prefix)
			return
		}
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index].Value
			if prefix != "" {
				key = prefix + "." + key
			}
			walk(node.Content[index+1], key)
		}
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil
	}
	walk(root, "")
	return keys
}

// expandPath resolves $VAR through lookupEnv (unset expands to nothing, as in
// a shell) and a leading ~ to home.
func expandPath(path, home string, lookupEnv func(string) (string, bool)) string {
	path = os.Expand(path, func(key string) string {
		value, _ := lookupEnv(key)
		return value
	})
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, strings.TrimPrefix(path, "~/"))
	}
	return filepath.Clean(path)
}

// Default returns the embedded default value of a key as text, for discovery
// output; ok is false for an unknown key.
func Default(key string) (string, bool) {
	field, ok := Lookup(key)
	if !ok {
		return "", false
	}
	var cfg Config
	if err := yaml.Unmarshal(assets.DefaultConfig, &cfg); err != nil {
		return "", false
	}
	return cmp.Or(field.Format(&cfg), ""), true
}
