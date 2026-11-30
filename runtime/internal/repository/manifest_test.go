package repository

import (
	"context"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
)

func TestEmbeddedManifestIsStableAndEmptyByDefault(t *testing.T) {
	manifest, err := EmbeddedManifest()
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Len() != 0 {
		t.Fatalf("stock Forge ships an empty template manifest, got %d entries", manifest.Len())
	}
}

func TestManifestRejectsMalformedDuplicateAndEscapingPaths(t *testing.T) {
	for _, data := range []string{
		"only two\n", "repo group/repo seed\nrepo other/repo seed\n", "../repo group/repo seed\n", "repo group/repo ../../escape\n",
	} {
		if _, err := ParseManifest([]byte(data)); err == nil {
			t.Fatalf("invalid manifest accepted: %q", data)
		}
	}
}

func TestRunBoundedLimitsConcurrencyAndPreservesOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entries := []Entry{{Path: "one"}, {Path: "two"}, {Path: "three"}, {Path: "four"}}
		var mu sync.Mutex
		active, maximum := 0, 0
		// Each task holds its slot until release closes, so the bound fills.
		release := make(chan struct{})
		var results []Result
		var err error
		done := make(chan struct{})
		go func() {
			defer close(done)
			results, err = RunBounded(context.Background(), entries, 2, func(_ context.Context, _ Entry) error {
				mu.Lock()
				active++
				maximum = max(maximum, active)
				mu.Unlock()
				<-release
				mu.Lock()
				active--
				mu.Unlock()
				return nil
			})
		}()
		synctest.Wait()
		mu.Lock()
		held := active
		mu.Unlock()
		if held != 2 {
			t.Fatalf("%d tasks ran at once while all were held, want the bound of 2", held)
		}
		close(release)
		<-done
		if err != nil {
			t.Fatal(err)
		}
		if maximum != 2 {
			t.Fatalf("maximum concurrency = %d", maximum)
		}
		for index, result := range results {
			if result.Entry.Path != entries[index].Path {
				t.Fatalf("result %d = %q", index, result.Entry.Path)
			}
		}
	})
}

func TestRunBoundedReturnsImmediatelyForNoEntries(t *testing.T) {
	results, err := RunBounded(context.Background(), nil, 6, func(context.Context, Entry) error {
		t.Fatal("operation called for an empty manifest")
		return nil
	})
	if err != nil || len(results) != 0 {
		t.Fatalf("results=%v err=%v", results, err)
	}
}

// TestResolveAcceptsPathsAndUniqueNames pins that manifest resolution accepts
// full paths and unique directory basenames while rejecting guessed paths.
func TestResolveAcceptsPathsAndUniqueNames(t *testing.T) {
	manifest, err := ParseManifest([]byte("backends/core-api group/core-api api\nfrontends/web-app group/web-app web\nbackends/services/api-service group/api-service svc\n"))
	if err != nil {
		t.Fatal(err)
	}
	for value, want := range map[string]string{
		"core-api": "backends/core-api", "CORE-API": "backends/core-api", "web-app": "frontends/web-app",
		"backends/services/api-service": "backends/services/api-service", "api-service": "backends/services/api-service",
	} {
		if entry, err := manifest.Resolve(value); err != nil || entry.Path != want {
			t.Errorf("%q: entry=%+v err=%v", value, entry, err)
		}
	}
	if entry, err := manifest.Resolve("  web-app\n"); err != nil || entry.Path != "frontends/web-app" {
		t.Errorf("surrounding space: entry=%+v err=%v", entry, err)
	}
	if _, err := manifest.Resolve("backends/web-app"); err == nil || !strings.Contains(err.Error(), "SW_REPOSITORY_REFERENCE_INVALID") {
		t.Fatalf("a guessed path must be rejected: %v", err)
	}
}
