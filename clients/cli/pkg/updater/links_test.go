package updater

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestActivateReleaseLinksSomewhereAndSwShim(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	signer := newTestSigner(t, "release@example.com")
	roots, src := fullManifestSource(t, "v1.0.0", signer)
	mgr := fixtureManager(home, "v1.0.0")
	mgr.Source = src
	mgr.TrustRoots = roots
	var errOut bytes.Buffer
	mgr.ErrOut = &errOut
	mgr.PathEnv = func() string { return filepath.Join(home, ".local", "bin") }

	if _, err := mgr.Install(context.Background(), "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	assertLink(t, mgr.binPath("somewhere"), filepath.Join(currentLink(mgr.installRoot()), "darwin-arm64", "somewhere"))
	assertLink(t, mgr.binPath("sw"), filepath.Join(currentLink(mgr.installRoot()), "darwin-arm64", "sw"))
	if errOut.Len() != 0 {
		t.Fatalf("unexpected notice on clean PATH: %q", errOut.String())
	}
}

func TestActivateReleasePreservesUnrelatedSwAndEmitsNotice(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, home, swLink string)
	}{
		{
			name: "regular file",
			setup: func(t *testing.T, _, swLink string) {
				t.Helper()
				if err := os.WriteFile(swLink, []byte("#!/bin/sh\necho foreign\n"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "foreign symlink",
			setup: func(t *testing.T, home, swLink string) {
				t.Helper()
				target := filepath.Join(home, "other-sw")
				if err := os.WriteFile(target, []byte("foreign"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, swLink); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			binDir := filepath.Join(home, ".local", "bin")
			if err := os.MkdirAll(binDir, 0o755); err != nil {
				t.Fatal(err)
			}
			swLink := filepath.Join(binDir, "sw")
			tc.setup(t, home, swLink)

			signer := newTestSigner(t, "release@example.com")
			roots, src := fullManifestSource(t, "v1.0.0", signer)
			mgr := fixtureManager(home, "v1.0.0")
			mgr.Source = src
			mgr.TrustRoots = roots
			var errOut bytes.Buffer
			mgr.ErrOut = &errOut
			mgr.PathEnv = func() string { return binDir }

			if _, err := mgr.Install(context.Background(), "v1.0.0"); err != nil {
				t.Fatalf("install must stay non-fatal on sw collision: %v", err)
			}
			assertLink(t, mgr.binPath("somewhere"), filepath.Join(currentLink(mgr.installRoot()), "darwin-arm64", "somewhere"))
			if tc.name == "regular file" {
				data, err := os.ReadFile(swLink)
				if err != nil || !strings.Contains(string(data), "foreign") {
					t.Fatalf("unrelated sw file was modified: %q err=%v", data, err)
				}
			} else {
				assertLink(t, swLink, filepath.Join(home, "other-sw"))
			}
			notice := errOut.String()
			if !strings.Contains(notice, "alias sw=somewhere") || !strings.Contains(notice, swLink) {
				t.Fatalf("expected non-fatal sw collision notice with alias sw=somewhere, got %q", notice)
			}
		})
	}
}

func TestActivateReleaseWarnsWhenAnotherSwPrecedesOnPath(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	earlier := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(earlier, 0o755); err != nil {
		t.Fatal(err)
	}
	shadowSw := filepath.Join(earlier, "sw")
	if err := os.WriteFile(shadowSw, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	signer := newTestSigner(t, "release@example.com")
	roots, src := fullManifestSource(t, "v1.0.0", signer)
	mgr := fixtureManager(home, "v1.0.0")
	mgr.Source = src
	mgr.TrustRoots = roots
	var errOut bytes.Buffer
	mgr.ErrOut = &errOut
	mgr.PathEnv = func() string { return earlier + string(os.PathListSeparator) + filepath.Join(home, ".local", "bin") }

	if _, err := mgr.Install(context.Background(), "v1.0.0"); err != nil {
		t.Fatalf("install must succeed when sw is shadowed on PATH: %v", err)
	}
	assertLink(t, mgr.binPath("sw"), filepath.Join(currentLink(mgr.installRoot()), "darwin-arm64", "sw"))
	notice := errOut.String()
	if !strings.Contains(notice, shadowSw) || !strings.Contains(notice, "alias sw=somewhere") {
		t.Fatalf("expected PATH shadowing notice naming %s and alias sw=somewhere, got %q", shadowSw, notice)
	}
}

func TestActivateReleaseLinksAndRollsBackSwNetd(t *testing.T) {
	t.Parallel()

	if !IsGoComponent("sw-netd") {
		t.Fatal("IsGoComponent(sw-netd) = false, want true")
	}

	home := t.TempDir()
	mgr := fixtureManager(home, "v1.1.0")
	platform := mgr.platform()
	root := mgr.installRoot()

	releaseDir := filepath.Join(releasesDir(root), "v1.1.0-abc123456789")
	platDir := filepath.Join(releaseDir, platform)
	if err := os.MkdirAll(platDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, bin := range []string{"somewhere", "sw", "sw-netd", "sw-vpnd"} {
		if err := os.WriteFile(filepath.Join(platDir, bin), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	manifest := ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       "v1.1.0",
		Channel:       ChannelStable,
		Platforms: map[string]PlatformRelease{
			platform: {
				Components: map[string]ComponentRelease{
					"somewhere": {Binary: "somewhere"},
					"sw":        {Binary: "sw"},
					"sw-netd":   {Binary: "sw-netd"},
					"sw-vpnd":   {Binary: "sw-vpnd"},
				},
			},
		},
	}

	// 1. Rollback: fail switching sw-vpnd AFTER sw-netd was linked; sw-netd link must be removed.
	mgr.SwitchLink = func(target, link string) error {
		if filepath.Base(link) == "sw-vpnd" {
			return errors.New("injected companion failure")
		}
		return AtomicSymlink(target, link)
	}
	if _, _, err := mgr.activateRelease(releaseDir, "v1.1.0", manifest, false, false); err == nil {
		t.Fatal("expected activateRelease failure when sw-vpnd symlink fails")
	}
	if _, statErr := os.Lstat(mgr.binPath("sw-netd")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected sw-netd symlink to be rolled back on companion failure, statErr=%v", statErr)
	}

	// 2. Normal activation: sw-netd symlink is created pointing into current/<platform>/sw-netd.
	mgr.SwitchLink = nil
	if _, _, err := mgr.activateRelease(releaseDir, "v1.1.0", manifest, false, false); err != nil {
		t.Fatalf("activateRelease with sw-netd: %v", err)
	}
	assertLink(t, mgr.binPath("sw-netd"), filepath.Join(currentLink(root), platform, "sw-netd"))
}
