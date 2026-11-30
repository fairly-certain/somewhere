package assets

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// writeTarGz writes a release-style archive: one top directory holding files.
func writeTarGz(t *testing.T, path string, files map[string]string) string {
	t.Helper()
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzip.NewWriter(out)
	archive := tar.NewWriter(compressed)
	for name, body := range files {
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	for _, closer := range []interface{ Close() error }{archive, compressed, out} {
		if err := closer.Close(); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// The pinned installers check every digest before anything is installed,
// install once, and refuse a selection toolchains.json does not pin.
func TestPinnedInstallersCheckDigestsAndStayIdempotent(t *testing.T) {
	script := stageProvision(t)
	pinned := filepath.Join(filepath.Dir(script), "pinned.sh")
	root := t.TempDir()
	tool := filepath.Join(root, "tool.tar.gz")
	toolSHA := writeTarGz(t, tool, map[string]string{"tool-1.0/tool": "#!/bin/sh\necho tool 1.0\n"})
	tree := filepath.Join(root, "tree.tar.gz")
	treeSHA := writeTarGz(t, tree, map[string]string{"tree-2.0/bin/run": "run\n", "tree-2.0/lib/x": "x\n"})
	node := filepath.Join(root, "node.tar.gz")
	nodeSHA := writeTarGz(t, node, map[string]string{"node-v26.13.0/bin/node": "#!/bin/sh\necho v26.13.0\n"})
	file := func(path, sha string) map[string]any {
		return map[string]any{"any": map[string]string{"url": "file://" + path, "sha256": sha}}
	}
	pins := map[string]any{
		"schema": 1,
		"downloads": map[string]any{
			"tool":     map[string]any{"version": "1.0", "files": file(tool, toolSHA)},
			"tree":     map[string]any{"version": "2.0", "files": file(tree, treeSHA)},
			"tampered": map[string]any{"version": "1.0", "files": file(tool, strings.Repeat("0", 64))},
		},
		"npm":  map[string]string{"pnpm": "12.18.0"},
		"node": map[string]any{"26": map[string]any{"version": "v26.13.0", "files": file(node, nodeSHA)}},
	}
	data, err := json.Marshal(pins)
	if err != nil {
		t.Fatal(err)
	}
	pinsFile := filepath.Join(root, "toolchains.json")
	writeTestAsset(t, pinsFile, string(data))
	home := filepath.Join(root, "home")
	run := func(body string) (string, error) {
		command := exec.Command("bash", "-c", "set -euo pipefail\nsource \"$1\"\n"+body, "test", pinned)
		command.Env = append(os.Environ(), "HOME="+home, "MISE_DATA_DIR="+filepath.Join(home, "mise-data"), "PINS_FILE="+pinsFile, "SOMEWHERE_ARTIFACT_CACHE=off")
		output, err := command.CombinedOutput()
		return string(output), err
	}
	if output, err := run(`pin_install_binary tool "$HOME/bin/tool" && "$HOME/bin/tool"`); err != nil || !strings.Contains(output, "tool 1.0") {
		t.Fatalf("binary install: %v %s", err, output)
	}
	// Installed once: a second run with the download gone does nothing.
	if err := os.Rename(tool, tool+".gone"); err != nil {
		t.Fatal(err)
	}
	if output, err := run(`pin_install_binary tool "$HOME/bin/tool"`); err != nil {
		t.Fatalf("idempotent install fetched again: %v %s", err, output)
	}
	if err := os.Rename(tool+".gone", tool); err != nil {
		t.Fatal(err)
	}
	if output, err := run(`pin_install_tree tree "$HOME/tree" && cat "$HOME/tree/bin/run"`); err != nil || !strings.Contains(output, "run") {
		t.Fatalf("tree install: %v %s", err, output)
	}
	if output, err := run(`pin_install_binary tampered "$HOME/bin/tampered"`); err == nil || !strings.Contains(output, "digest mismatch") {
		t.Fatalf("a digest mismatch was installed: %v %s", err, output)
	}
	if _, err := os.Stat(filepath.Join(home, "bin", "tampered")); !os.IsNotExist(err) {
		t.Fatal("tampered download left behind", err)
	}
	if output, err := run(`pin_file downloads missing`); err == nil || !strings.Contains(output, "no downloads pin for missing") {
		t.Fatalf("an unpinned download was accepted: %v %s", err, output)
	}
	if output, err := run(`pin_matches 12 12.18.0 && pin_matches 12.18.0 12.18.0 && ! pin_matches 1 12.18.0 && ! pin_matches 12.1 12.18.0 && echo ok`); err != nil || !strings.Contains(output, "ok") {
		t.Fatalf("selector matching: %v %s", err, output)
	}
	if output, err := run(`pin_value npm pnpm`); err != nil || strings.TrimSpace(output) != "12.18.0" {
		t.Fatalf("npm pin: %v %s", err, output)
	}
	for selector, want := range map[string]string{"26": "26", "26.13.0": "26", "v26.13.0": "26"} {
		if output, err := run(`pin_node_key ` + selector); err != nil || strings.TrimSpace(output) != want {
			t.Fatalf("node selector %s: %v %s", selector, err, output)
		}
	}
	if output, err := run(`pin_node_key 26.1.0`); err == nil {
		t.Fatalf("an unpinned exact Node version was selected: %s", output)
	}
	if output, err := run(`version=$(pin_install_node 26); "$MISE_DATA_DIR/installs/node/${version#v}/bin/node"`); err != nil || !strings.Contains(output, "v26.13.0") {
		t.Fatalf("mise cannot execute the pinned Node installation: %v %s", err, output)
	}
	if _, err := os.Stat(filepath.Join(home, ".nvm")); !os.IsNotExist(err) {
		t.Fatal("Node installation created an obsolete manager directory", err)
	}
	if err := os.Rename(node, node+".gone"); err != nil {
		t.Fatal(err)
	}
	if output, err := run(`pin_install_node 26`); err != nil || strings.TrimSpace(output) != "v26.13.0" {
		t.Fatalf("installed Node fetched its archive again: %v %s", err, output)
	}
	if output, err := run(`pin_value downloads tree version`); err != nil || strings.TrimSpace(output) != "2.0" {
		t.Fatalf("version pin: %v %s", err, output)
	}
}

// pin_fetch asks the host's artefact cache first and falls back to the pinned
// URL on any failure: an absent file, other bytes, or a cache that does not
// answer. Both sources must match the pin, and the log names the one that served.
func TestPinFetchTriesTheHostArtifactCacheFirst(t *testing.T) {
	script := stageProvision(t)
	pinned := filepath.Join(filepath.Dir(script), "pinned.sh")
	root := t.TempDir()
	digest := func(body string) string {
		sum := sha256.Sum256([]byte(body))
		return hex.EncodeToString(sum[:])
	}
	origin := filepath.Join(root, "origin")
	writeTestAsset(t, origin, "the pinned bytes")
	uncached := filepath.Join(root, "uncached")
	writeTestAsset(t, uncached, "only the internet has these")
	served := map[string]string{digest("the pinned bytes"): "the pinned bytes", digest("only the cache has these"): "only the cache has these"}
	var tampered atomic.Bool
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, ok := served[strings.TrimPrefix(r.URL.Path, "/sha256/")]
		switch {
		case r.Method != http.MethodGet || !ok:
			http.NotFound(w, r)
		case tampered.Load():
			_, _ = w.Write([]byte("tampered bytes"))
		default:
			_, _ = w.Write([]byte(body))
		}
	}))
	defer server.Close()
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	down := "http://" + closed.Addr().String()
	_ = closed.Close()
	file := func(path, sha string) map[string]any {
		return map[string]any{"version": "1", "files": map[string]any{"any": map[string]string{"url": "file://" + path, "sha256": sha}}}
	}
	pins := map[string]any{"schema": 1, "downloads": map[string]any{
		"good":     file(origin, digest("the pinned bytes")),
		"cached":   file(filepath.Join(root, "nowhere"), digest("only the cache has these")),
		"uncached": file(uncached, digest("only the internet has these")),
		"wrong":    file(origin, digest("bytes nobody has")),
	}}
	data, err := json.Marshal(pins)
	if err != nil {
		t.Fatal(err)
	}
	pinsFile := filepath.Join(root, "toolchains.json")
	writeTestAsset(t, pinsFile, string(data))
	home := filepath.Join(root, "home")
	run := func(cache, body string) (string, error) {
		command := exec.Command("bash", "-c", "set -euo pipefail\nsource \"$1\"\n"+body, "test", pinned)
		command.Env = append(os.Environ(), "HOME="+home, "PINS_FILE="+pinsFile, "SOMEWHERE_HOST_ALIAS=", "SOMEWHERE_ARTIFACT_CACHE="+cache)
		output, err := command.CombinedOutput()
		return string(output), err
	}
	out := filepath.Join(root, "out")
	read := func() string {
		data, _ := os.ReadFile(out)
		return string(data)
	}
	target := ` "` + out + `"`

	// Only the cache has this file: the pinned URL would fail.
	if output, err := run(server.URL, `pin_fetch downloads cached`+target); err != nil || read() != "only the cache has these" || !strings.Contains(output, "downloads cached: host artefact cache") {
		t.Fatalf("cache hit: %v %s", err, output)
	}
	// The cache lacks it: the pinned URL serves it.
	if output, err := run(server.URL, `pin_fetch downloads uncached`+target); err != nil || read() != "only the internet has these" ||
		!strings.Contains(output, "not in the host artefact cache (curl 22)") || !strings.Contains(output, "downloads uncached: file://"+uncached) {
		t.Fatalf("cache miss: %v %s", err, output)
	}
	// The cache serves other bytes: they are discarded and the pinned URL serves the file.
	tampered.Store(true)
	if output, err := run(server.URL, `pin_fetch downloads good`+target); err != nil || read() != "the pinned bytes" ||
		!strings.Contains(output, "served other bytes than the pin") || !strings.Contains(output, "downloads good: file://"+origin) {
		t.Fatalf("tampered cache: %v %s", err, output)
	}
	// Neither source matches the pin: nothing is kept and the fetch fails.
	if output, err := run(server.URL, `pin_fetch downloads wrong`+target); err == nil || !strings.Contains(output, "digest mismatch") {
		t.Fatalf("a mismatch from both sources was accepted: %v %s", err, output)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("a mismatched download was left behind", err)
	}
	tampered.Store(false)
	// A cache that does not answer is tried once per run.
	if output, err := run(down, `pin_fetch downloads good`+target+` && pin_fetch downloads good`+target); err != nil || read() != "the pinned bytes" ||
		strings.Count(output, "does not answer") != 1 || strings.Count(output, "downloads good: file://") != 2 {
		t.Fatalf("cache down: %v %s", err, output)
	}
	// Off: the cache is not asked.
	before := requests.Load()
	if output, err := run("off", `pin_fetch downloads good`+target); err != nil || requests.Load() != before || strings.Contains(output, "artefact cache") {
		t.Fatalf("cache off: %v %s", err, output)
	}
	// A Forge guest's default is its host alias on port 9419; without an alias there is no cache.
	command := exec.Command("bash", "-c", "source \"$1\"; SOMEWHERE_HOST_ALIAS=host.forge.internal pin_cache_url; SOMEWHERE_HOST_ALIAS= pin_cache_url || echo none", "test", pinned)
	command.Env = append(os.Environ(), "HOME="+home, "PINS_FILE="+pinsFile, "SOMEWHERE_ARTIFACT_CACHE=")
	if output, err := command.CombinedOutput(); err != nil || string(output) != "http://host.forge.internal:9419\nnone\n" {
		t.Fatalf("default cache URL: %v %q", err, output)
	}
}
