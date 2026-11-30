package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"gopkg.in/yaml.v3"
)

// Version coexistence for configuration (kernel.md, Generation: "Unknown configuration keys
// name the build that wrote them and the build needed, and do not stop unrelated
// features"; scenarios.md S10). Two builds share forge.yaml: the forge on PATH and the one
// a Mac app bundles. Every Forge edit records, in a sidecar beside the file,
// <file>.writer.json, the build that wrote the file and, for each key the edit set, the
// build that set it. The record is a sidecar, not a member of the file, so a build that
// predates it reads the file unchanged.
//
// A key this build does not know is skipped, and reported as SW_CONFIG_KEY_UNKNOWN
// naming the key, the build that wrote it and the build needed, when the writer record
// names another build for it: that build knows the key, and nothing else in the file
// depends on this build understanding it. A key no other build is recorded as writing is a
// mistake in a hand edit, and is refused as before, naming the file, the key and the
// nearest known keys.

// SkippedKey is one configuration key this build skipped: where it is, the build that
// wrote it, and the build that set that key, which is the one needed, when the record
// names one.
type SkippedKey struct {
	Key       string `json:"key" yaml:"key"`
	File      string `json:"file" yaml:"file"`
	Line      int    `json:"line" yaml:"line"`
	WrittenBy string `json:"written_by" yaml:"written_by"`
	Needed    string `json:"needed,omitempty" yaml:"needed,omitempty"`
	// Retired, for a key this build retired, says what replaced it.
	Retired string `json:"retired,omitempty" yaml:"retired,omitempty"`
}

// retiredKeys are keys an earlier build read and this one no longer does, each with what
// replaced it. A file that still sets one loads, and the key is reported and skipped, so
// an update never stops on a file the earlier build wrote.
var retiredKeys = map[string]string{
	"fleet.hosts":            "the SSH fleet collection is deleted; enroll each host's daemon with forge daemon enroll, and forge fleet lists the enrolled daemons' machines",
	"fleet.tailnet":          "forged reaches the tailnet through the host's tailscaled only; the Go daemon's embedded tsnet node is deleted",
	"fleet.memory_limit_mib": "it tuned the Go daemon's runtime, which is deleted; the Rust forged has no Go runtime to limit",
	"fleet.gc_percent":       "it tuned the Go daemon's collector, which is deleted; the Rust forged has no Go runtime to tune",
}

// Err is the report as a typed error: SW_CONFIG_KEY_UNKNOWN, naming the key, the
// build that wrote it and the build needed, or SW_CONFIG_KEY_RETIRED, naming what
// replaced a retired key.
func (u SkippedKey) Err() *clierror.Error {
	if u.Retired != "" {
		return clierror.New("SW_CONFIG_KEY_RETIRED", fmt.Sprintf("configuration %s: key %s (line %d) is retired and skipped: %s", u.File, u.Key, u.Line, u.Retired)).
			WithHint("Remove it from the file; the rest of the configuration applies.")
	}
	needed := "the build that wrote it"
	if u.Needed != "" {
		needed = u.Needed
	}
	return clierror.New("SW_CONFIG_KEY_UNKNOWN", fmt.Sprintf("configuration %s: key %s (line %d) was written by %s, which this build (%s) does not know; it is skipped", u.File, u.Key, u.Line, u.WrittenBy, thisBuild())).
		WithHint("The rest of the configuration applies. Use " + needed + " or newer to use this key.")
}

// writerRecord is the sidecar's content.
type writerRecord struct {
	WrittenBy string            `json:"written_by"`
	Keys      map[string]string `json:"keys,omitempty"`
}

// writerPath is the writer record of the configuration file at path.
func writerPath(path string) string { return path + ".writer.json" }

// thisBuild is this build as a writer record names it: its version and commit.
func thisBuild() string {
	info := version.Current()
	return strings.TrimSpace(info.Version + " " + info.Commit)
}

// readWriter is the writer record beside path; none when it is missing or unreadable.
func readWriter(path string) writerRecord {
	var record writerRecord
	data, err := os.ReadFile(writerPath(path)) // #nosec G304 -- the sidecar of a configuration file Forge reads.
	if err != nil || json.Unmarshal(data, &record) != nil {
		return writerRecord{}
	}
	return record
}

// writerOf is the build the record says set key, or one of the sections holding it, and
// the build that wrote the file when it names none.
func (r writerRecord) writerOf(key string) (by, needed string) {
	for prefix := key; prefix != ""; {
		if build, ok := r.Keys[prefix]; ok {
			return build, build
		}
		cut := strings.LastIndex(prefix, ".")
		if cut < 0 {
			break
		}
		prefix = prefix[:cut]
	}
	return r.WrittenBy, ""
}

// leaves is every leaf of a document, scalar or sequence, by dotted key, encoded.
func leaves(document *yaml.Node) map[string]string {
	out := map[string]string{}
	if document == nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return out
	}
	var walk func(node *yaml.Node, prefix string)
	walk = func(node *yaml.Node, prefix string) {
		if node.Kind != yaml.MappingNode {
			text, _ := yaml.Marshal(node)
			out[prefix] = string(text)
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
	walk(document.Content[0], "")
	return out
}

// recordWriter updates the writer record beside path after an edit: this build wrote the
// file, and set every leaf whose value the edit changed or added.
func recordWriter(path string, before, after map[string]string) error {
	record := readWriter(path)
	build := thisBuild()
	record.WrittenBy = build
	if record.Keys == nil {
		record.Keys = map[string]string{}
	}
	for key, value := range after {
		if before[key] != value {
			record.Keys[key] = build
		}
	}
	for key := range record.Keys {
		if _, ok := after[key]; !ok {
			delete(record.Keys, key)
		}
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFile(writerPath(path), append(data, '\n')); err != nil {
		return errors.Join(clierror.New("SW_CONFIG_WRITE_FAILED", "configuration "+path+" was written and its writer record was not"), err)
	}
	return nil
}
