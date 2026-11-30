package runtimecli

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/conversion"
)

func TestConversionCopyCommandUsesExactProjectAndNoProvider(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	const uuid = "e7b243af-26a4-4b71-b1ba-6785f801c6bc"
	source := conversion.Inventory{Schema: 2, Source: "incus-local", CapturedAt: time.Now().UTC(), Server: conversion.Server{Name: "local-source"}, Projects: []conversion.Project{
		{Name: "other-project", Machines: []conversion.Machine{{Name: "same-name", UUID: "different-source"}}},
		{Name: "selected-project", Machines: []conversion.Machine{{Name: "same-name", UUID: uuid, Type: "virtual-machine", State: "stopped", CPU: "2", Memory: "4GiB", Devices: []conversion.Device{{Name: "root", Type: "disk", Path: "/", Pool: "source-pool"}}}}},
	}}
	inventory := filepath.Join(parent, "inventory.json")
	data, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inventory, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	index := "name: same-name\ntype: virtual-machine\noptimized: false\nconfig:\n  container:\n    name: same-name\n    config:\n      volatile.uuid: " + uuid + "\n      limits.cpu: '2'\n      limits.memory: 4GiB\n"
	for _, e := range []struct {
		name string
		data []byte
	}{{"backup/index.yaml", []byte(index)}, {"backup/virtual-machine.img", bytes.Repeat([]byte("r"), 512)}} {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(parent, "source.backup")
	if err := os.WriteFile(filename, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(archive.Bytes())
	var stdout bytes.Buffer
	command := newMachineConversion(&globalOptions{format: output.JSON})
	command.SetOut(&stdout)
	command.SetErr(&stdout)
	command.SetArgs([]string{"copy-backup", filename, "--inventory", inventory, "--project", "selected-project", "--name", "same-name", "--sha256", hex.EncodeToString(sum[:]), "--directory", filepath.Join(parent, "copy"), "--budget-bytes", strconv.Itoa(32 << 20)})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	var result conversion.BackupCopy
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Source.UUID != uuid || result.Project != "selected-project" || result.Stage != "copied" {
		t.Fatalf("wrong source or copy result: %+v", result)
	}
}
