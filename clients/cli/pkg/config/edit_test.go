package config

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

func setScalar(key, value string) func(*yaml.Node) error {
	return func(root *yaml.Node) error {
		setMappingValue(mappingValue(root, "fleet"), key, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
		return nil
	}
}

// TestConcurrentEditsKeepEveryUpdate reproduces two Forge processes editing
// different keys of the same document at once: each read-modify-write must
// see the other's result, so no update is lost.
func TestConcurrentEditsKeepEveryUpdate(t *testing.T) {
	path := GlobalPath(t.TempDir())
	const writers = 8
	var wg sync.WaitGroup
	errs := make([]error, writers)
	for i := range writers {
		wg.Go(func() { errs[i] = Edit(path, setScalar("key"+strconv.Itoa(i), "value"+strconv.Itoa(i))) })
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("writer %d: %v", i, err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range writers {
		if !strings.Contains(string(data), "key"+strconv.Itoa(i)+" = \"value"+strconv.Itoa(i)+"\"") {
			t.Fatalf("update %d lost:\n%s", i, data)
		}
	}
	entries, _ := os.ReadDir(strings.TrimSuffix(path, "/config.toml"))
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if strings.Join(names, " ") != "config.toml config.toml.lock config.toml.writer.json" {
		t.Fatalf("directory holds %v, want the file, its lock and its writer record", names)
	}
	record := readWriter(path)
	for i := range writers {
		if record.Keys["fleet.key"+strconv.Itoa(i)] != thisBuild() {
			t.Fatalf("the writer record lost update %d: %+v", i, record)
		}
	}
}

// TestEditRefusesToReplaceAnExternallyChangedFile: an editor that is not
// Forge saves the file during the edit; Forge must not overwrite that save.
func TestEditRefusesToReplaceAnExternallyChangedFile(t *testing.T) {
	path := GlobalPath(t.TempDir())
	if err := Edit(path, setScalar("local_name", "laptop")); err != nil {
		t.Fatal(err)
	}
	err := Edit(path, func(root *yaml.Node) error {
		if err := os.WriteFile(path, []byte("editor = \"vim\"\n"), 0o600); err != nil {
			return err
		}
		return setScalar("local_name", "desk")(root)
	})
	if err == nil || !strings.Contains(err.Error(), "SW_CONFIG_CHANGED") {
		t.Fatalf("err = %v", err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "editor = \"vim\"\n" {
		t.Fatalf("the external save was overwritten:\n%s", data)
	}
}
