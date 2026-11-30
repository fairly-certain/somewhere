package baserefresh

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
)

func TestManifestKeepsUnknownDataAgeAndRejectsChangedEvidence(t *testing.T) {
	home := t.TempDir()
	m := Manifest{Schema: 1, GenerationID: strings.Repeat("1", 32), Parent: strings.Repeat("2", 32), RefreshedAt: time.Now().UTC(), Repositories: []baseinputs.RemoteRevision{{Revision: baseinputs.Revision{Path: "repo", Branch: "master", Commit: strings.Repeat("a", 40)}}}, Database: DatabaseProvenance{Policy: "reuse", CapturedAt: time.Now().UTC()}}
	if err := SaveManifest(home, m); err != nil {
		t.Fatal(err)
	}
	if err := SaveManifest(home, m); err != nil {
		t.Fatal("lost-reply replay failed", err)
	}
	changed := m
	changed.Database.Policy = "refresh"
	if err := SaveManifest(home, changed); err == nil {
		t.Fatal("immutable evidence was overwritten")
	}
	s, err := ReadSummary(home, m.GenerationID, "imported", time.Hour)
	if err != nil || s.Manifest.Database.LoadedAt != nil || s.State != "not checked" {
		t.Fatal(s, err)
	}
	directory := metadataPath(home, "observations")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := privateRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for _, test := range []struct {
		age                  time.Duration
		changed, unavailable int
		want                 string
	}{{0, 0, 0, "current"}, {0, 1, 0, "changes available"}, {0, 0, 1, "unavailable"}, {2 * time.Hour, 0, 0, "not checked"}} {
		o := Observation{GenerationID: m.GenerationID, ManifestSHA256: manifestDigest(m), CheckedAt: time.Now().UTC().Add(-test.age), Repositories: m.Repositories, Changed: test.changed, Unavailable: test.unavailable}
		if err := writeJSON(root, m.GenerationID+".json", 0o600, o, true); err != nil {
			t.Fatal(err)
		}
		s, err := ReadSummary(home, m.GenerationID, "imported", time.Hour)
		if err != nil || s.State != test.want || s.Compact().DataLoadedAt != nil {
			t.Fatal(test, s, err)
		}
	}
}
