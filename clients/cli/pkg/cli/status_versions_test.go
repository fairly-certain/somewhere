package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
)

func TestStatusVersionsOfflineAndShadowDetection(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	localBin := filepath.Join(home, ".local", "bin")
	shadowBin := filepath.Join(t.TempDir(), "shadow")
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(shadowBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localBin, "sw"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shadowBin, "sw"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shadowBin+string(os.PathListSeparator)+localBin)

	if err := updater.WriteComponentReceipt(home, updater.ComponentReceipt{
		Component:     "somewhere",
		Version:       "dev-20261227-abcdef12",
		Commit:        "abcdef1234567890",
		Channel:       updater.ChannelLocal,
		DevOverride:   true,
		InstalledPath: filepath.Join(localBin, "sw"),
		BinarySHA256:  "sha256:1234",
		InstalledAt:   "2026-12-27T12:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	cmd := NewRootCommand(Dependencies{Out: &out, ErrOut: &out, DaemonSocket: filepath.Join(home, "missing.sock")})
	cmd.SetArgs([]string{"status", "--versions"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("status --versions offline failed: %v", err)
	}
	text := out.String()
	for _, want := range []string{"somewhere", "dev-20261227-abcdef12", "path_shadow", "shadowed by " + filepath.Join(shadowBin, "sw"), "swd offline"} {
		if !strings.Contains(text, want) {
			t.Fatalf("output missing %q:\n%s", want, text)
		}
	}

	out.Reset()
	cmd = NewRootCommand(Dependencies{Out: &out, ErrOut: &out, DaemonSocket: filepath.Join(home, "missing.sock")})
	cmd.SetArgs([]string{"status", "--versions", "-o", "json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("status --versions -o json failed: %v", err)
	}
	var report statusVersionsReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out.String())
	}
	if report.DaemonReachable || len(report.Components) != 1 || report.Components[0].State != updater.VersionStatePathShadow {
		t.Fatalf("unexpected report: %+v", report)
	}

	out.Reset()
	cmd = NewRootCommand(Dependencies{Out: &out, ErrOut: &out, DaemonSocket: filepath.Join(home, "missing.sock")})
	cmd.SetArgs([]string{"status", "--versions", "-o", "yaml"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("status --versions -o yaml failed: %v", err)
	}
	if !strings.Contains(out.String(), "path_shadow") {
		t.Fatalf("yaml missing path_shadow:\n%s", out.String())
	}

	out.Reset()
	cmd = NewRootCommand(Dependencies{Out: &out, ErrOut: &out, DaemonSocket: filepath.Join(home, "missing.sock")})
	cmd.SetArgs([]string{"status", "--versions", "-o", "quiet"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("status --versions -o quiet failed: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty quiet output, got %q", out.String())
	}
}

func TestStatusVersionsMergesPeerAndClientRowsFromUpdatesView(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", "")

	// Local receipts for somewhere and swd.
	if err := updater.WriteComponentReceipt(home, updater.ComponentReceipt{
		Component:     "somewhere",
		Version:       "v0.9.0",
		Commit:        "aaaaaaa",
		Channel:       updater.ChannelCanary,
		DevOverride:   true,
		InstalledPath: filepath.Join(home, ".local", "bin", "sw"),
		BinarySHA256:  "sha256:aaa",
		InstalledAt:   "2026-12-27T12:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	if err := updater.WriteComponentReceipt(home, updater.ComponentReceipt{
		Component:     "swd",
		Version:       "v0.9.0",
		Commit:        "aaaaaaa",
		Channel:       updater.ChannelCanary,
		DevOverride:   false,
		InstalledPath: filepath.Join(home, ".local", "bin", "swd"),
		BinarySHA256:  "sha256:aaa",
		InstalledAt:   "2026-12-27T12:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}

	f := startTwelveVerbFakeDaemon(t)
	f.views["peers"] = []map[string]any{
		{"current": map[string]any{
			"daemon":       "dmn_peer",
			"node":         "node-peer",
			"display_name": "actuallymaybe-linux",
			"epoch":        1,
			"enrolled_at":  "2026-12-27T12:00:00Z",
		}},
		{"current": map[string]any{
			"daemon":      "dmn_mac",
			"node":        "node-mac",
			"address":     "macbook.tail.ts.net",
			"epoch":       1,
			"enrolled_at": "2026-12-27T12:00:00Z",
		}},
	}
	// Real federated View envelope shape: owner, origin, source sit on OUTER envelope.
	// Real host/release dev_override shape: object with active, version, commit, dirty, return_channel.
	f.views["updates"] = []map[string]any{
		{
			"key":    "host",
			"owner":  f.authority,
			"origin": f.authority,
			"source": f.authority + "/updates",
			"current": map[string]any{
				"kind":            "release",
				"key":             "host",
				"current_version": "v0.9.0",
				"channel":         "canary",
				"state":           "up_to_date",
			},
		},
		{
			"key":    "host",
			"owner":  "dmn_peer",
			"origin": "dmn_peer",
			"source": "dmn_peer/updates",
			"current": map[string]any{
				"kind":            "release",
				"key":             "host",
				"current_version": "v0.9.1",
				"channel":         "canary",
				"state":           "up_to_date",
				"dev_override": map[string]any{
					"active":         true,
					"version":        "dev-20261227-bbbbbbb",
					"commit":         "bbbbbbb",
					"dirty":          false,
					"return_channel": "canary",
				},
			},
		},
		{
			"key":    "component:swd",
			"owner":  "dmn_peer",
			"origin": "dmn_peer",
			"source": "dmn_peer/updates",
			"current": map[string]any{
				"kind":      "component",
				"component": "swd",
				"version":   "v0.9.1",
				"channel":   "canary",
				"state":     "ok",
			},
		},
		{
			"key":    "client:desktop-1",
			"owner":  "dmn_mac",
			"origin": "dmn_mac",
			"source": "dmn_mac/updates",
			"current": map[string]any{
				"kind":             "client",
				"client_id":        "desktop-1",
				"client_kind":      "somewhere-desktop",
				"version":          "0.2.0",
				"reload_requested": true,
			},
		},
	}

	jsonOut, _, err := f.run(nil, "status", "--versions", "-o", "json")
	if err != nil {
		t.Fatalf("status --versions -o json failed: %v", err)
	}
	var report statusVersionsReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, jsonOut)
	}
	if !report.DaemonReachable {
		t.Fatalf("expected daemon_reachable=true")
	}
	if len(report.Components) != 5 {
		t.Fatalf("expected 5 merged components (local somewhere, local swd, peer somewhere, peer swd, mac client), got %d: %+v", len(report.Components), report.Components)
	}

	foundPeer := false
	foundPeerSwd := false
	foundClient := false
	foundLocalSwd := false
	for _, c := range report.Components {
		switch {
		case c.Host == "actuallymaybe-linux" && c.Component == "somewhere" && c.State == updater.VersionStateDevOverride && c.DevOverride && c.ReturnChannel == "canary" && c.Commit == "bbbbbbb":
			foundPeer = true
		case c.Host == "actuallymaybe-linux" && c.Component == "swd" && c.Version == "v0.9.1" && c.State == updater.VersionStateOK:
			foundPeerSwd = true
		case c.Host == "macbook.tail.ts.net" && c.Component == "somewhere-desktop" && c.State == updater.VersionStateRestartPending:
			foundClient = true
		case c.Component == "swd" && c.Version == "v0.9.0" && c.Host != "actuallymaybe-linux":
			foundLocalSwd = true
		}
	}
	if !foundPeer || !foundPeerSwd || !foundClient || !foundLocalSwd {
		t.Fatalf("missing expected merged rows: peer=%v peerSwd=%v client=%v localSwd=%v rows=%+v", foundPeer, foundPeerSwd, foundClient, foundLocalSwd, report.Components)
	}
}

func TestDecodeDevOverrideFieldAcceptsObjectAndLegacyBool(t *testing.T) {
	t.Parallel()
	obj := decodeDevOverrideField(json.RawMessage(`{"active":true,"version":"dev-1","commit":"abc123","dirty":true,"return_channel":"beta"}`))
	if !obj.Active || obj.Version != "dev-1" || obj.Commit != "abc123" || !obj.Dirty || obj.ReturnChannel != "beta" {
		t.Fatalf("unexpected object decode: %+v", obj)
	}
	bTrue := decodeDevOverrideField(json.RawMessage(`true`))
	if !bTrue.Active {
		t.Fatalf("expected legacy true to decode active=true: %+v", bTrue)
	}
	bFalse := decodeDevOverrideField(json.RawMessage(`false`))
	if bFalse.Active {
		t.Fatalf("expected legacy false to decode active=false: %+v", bFalse)
	}
	empty := decodeDevOverrideField(nil)
	if empty.Active {
		t.Fatalf("expected nil to decode active=false: %+v", empty)
	}
}

func TestMergeStatusVersionRowsPrecedenceBothOrdersAndDisambiguatesPeers(t *testing.T) {
	t.Parallel()
	mustRaw := func(v any) json.RawMessage {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	releaseRow := mustRaw(map[string]any{
		"key":    "host",
		"owner":  "dmn_peer_a",
		"origin": "dmn_peer_a",
		"current": map[string]any{
			"kind":            "release",
			"key":             "host",
			"current_version": "v1.2.3",
			"commit":          "abc1234",
			"channel":         "beta",
			"state":           "up_to_date",
			"dev_override": map[string]any{
				"active":         true,
				"return_channel": "beta",
				"age":            "3h",
			},
		},
	})
	shadowRow := mustRaw(map[string]any{
		"key":    "component:somewhere",
		"owner":  "dmn_peer_a",
		"origin": "dmn_peer_a",
		"current": map[string]any{
			"kind":        "component",
			"component":   "somewhere",
			"state":       updater.VersionStatePathShadow,
			"shadow_path": "/usr/local/bin/sw",
		},
	})
	errorRow := mustRaw(map[string]any{
		"key":    "component:somewhere",
		"owner":  "dmn_peer_a",
		"origin": "dmn_peer_a",
		"current": map[string]any{
			"kind":      "component",
			"component": "somewhere",
			"state":     updater.VersionStateError,
			"detail":    "corrupt receipt",
		},
	})
	peerNames := map[string]string{
		"dmn_peer_a": "shared-box",
		"dmn_peer_b": "shared-box",
	}

	for name, tc := range map[string]struct {
		rows      []json.RawMessage
		wantState string
		wantField string
	}{
		"release then path_shadow": {rows: []json.RawMessage{releaseRow, shadowRow}, wantState: updater.VersionStatePathShadow, wantField: "/usr/local/bin/sw"},
		"path_shadow then release": {rows: []json.RawMessage{shadowRow, releaseRow}, wantState: updater.VersionStatePathShadow, wantField: "/usr/local/bin/sw"},
		"release then error":       {rows: []json.RawMessage{releaseRow, errorRow}, wantState: updater.VersionStateError, wantField: "corrupt receipt"},
		"error then release":       {rows: []json.RawMessage{errorRow, releaseRow}, wantState: updater.VersionStateError, wantField: "corrupt receipt"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			peerBRow := mustRaw(map[string]any{
				"key":    "component:somewhere",
				"owner":  "dmn_peer_b",
				"origin": "dmn_peer_b",
				"current": map[string]any{
					"kind":      "component",
					"component": "somewhere",
					"version":   "v1.2.4",
					"state":     updater.VersionStateOK,
				},
			})
			all := append(append([]json.RawMessage(nil), tc.rows...), peerBRow)
			merged := mergeStatusVersionRowsWithPeers("local-mac", "dmn_local", peerNames, nil, viewRead{Rows: all})
			if len(merged) != 2 {
				t.Fatalf("expected 2 distinct peer rows, got %d: %+v", len(merged), merged)
			}
			byHost := make(map[string]updater.ComponentVersionRow, len(merged))
			for _, r := range merged {
				byHost[r.Host] = r
			}
			a, okA := byHost["shared-box (dmn_peer_a)"]
			b, okB := byHost["shared-box (dmn_peer_b)"]
			if !okA || !okB {
				t.Fatalf("expected disambiguated peer labels, got %+v", merged)
			}
			if a.State != tc.wantState || a.Version != "v1.2.3" || a.Commit != "abc1234" || a.Channel != "beta" || a.ReturnChannel != "beta" || a.Age != "3h" || !a.DevOverride {
				t.Fatalf("unexpected merged row A: %+v", a)
			}
			if tc.wantState == updater.VersionStatePathShadow && a.ShadowPath != tc.wantField {
				t.Fatalf("expected ShadowPath=%q, got %+v", tc.wantField, a)
			}
			if tc.wantState == updater.VersionStateError && a.Detail != tc.wantField {
				t.Fatalf("expected Detail=%q, got %+v", tc.wantField, a)
			}
			if b.Version != "v1.2.4" || b.State != updater.VersionStateOK {
				t.Fatalf("unexpected merged row B: %+v", b)
			}
		})
	}
}

func TestMergeStatusVersionRowsDisambiguatesPeerMatchingLocalHostname(t *testing.T) {
	t.Parallel()
	mustRaw := func(v any) json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	localRows := []updater.ComponentVersionRow{
		{Host: "workstation", Component: "somewhere", Kind: "core", Version: "v1.0.0", State: updater.VersionStateOK},
	}
	peerNames := map[string]string{
		"dmn_remote_box": "workstation",
	}
	rows := []json.RawMessage{
		mustRaw(map[string]any{
			"key":    "host",
			"owner":  "dmn_local_box",
			"origin": "dmn_local_box",
			"current": map[string]any{
				"kind":            "release",
				"current_version": "v1.0.0",
				"channel":         "stable",
				"state":           "up_to_date",
			},
		}),
		mustRaw(map[string]any{
			"key":    "host",
			"owner":  "dmn_remote_box",
			"origin": "dmn_remote_box",
			"current": map[string]any{
				"kind":            "release",
				"current_version": "v1.2.0",
				"channel":         "canary",
				"state":           "available",
			},
		}),
	}
	merged := mergeStatusVersionRowsWithPeers("workstation", "dmn_local_box", peerNames, localRows, viewRead{Rows: rows})
	if len(merged) != 2 {
		t.Fatalf("expected local + disambiguated remote release rows, got %d: %+v", len(merged), merged)
	}
	byHost := make(map[string]updater.ComponentVersionRow, len(merged))
	for _, r := range merged {
		byHost[r.Host] = r
	}
	localRow, okLocal := byHost["workstation"]
	remoteRow, okRemote := byHost["workstation (dmn_remote_b)"]
	if !okLocal || !okRemote {
		t.Fatalf("expected local 'workstation' and remote 'workstation (dmn_remote_b)', got %+v", merged)
	}
	if localRow.Version != "v1.0.0" || remoteRow.Version != "v1.2.0" || remoteRow.Channel != "canary" {
		t.Fatalf("unexpected row contents: local=%+v remote=%+v", localRow, remoteRow)
	}
}
