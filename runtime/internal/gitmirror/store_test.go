package gitmirror

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/repository"
)

func run(t *testing.T, directory string, args ...string) string {
	t.Helper()
	command := exec.CommandContext(t.Context(), "git", args...)
	command.Dir = directory
	command.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return strings.TrimSpace(string(output))
}

// source makes a GitLab stand-in: a bare repository at base/<gitlab>.git whose
// default branch is master, with one commit pushed from a work tree it returns.
func source(t *testing.T, base, gitlab string) string {
	t.Helper()
	bare := filepath.Join(base, gitlab+".git")
	run(t, "", "init", "--quiet", "--bare", "--initial-branch=master", bare)
	work := filepath.Join(t.TempDir(), "work")
	run(t, "", "clone", "--quiet", bare, work)
	commit(t, work, "first")
	run(t, work, "push", "--quiet", "origin", "HEAD:master")
	return work
}

func commit(t *testing.T, work, name string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(work, name), []byte(name+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, work, "add", name)
	run(t, work, "commit", "--quiet", "-m", name)
	return run(t, work, "rev-parse", "HEAD")
}

func testStore(t *testing.T) (Store, []repository.Entry, string, *time.Time) {
	t.Helper()
	base := t.TempDir()
	home := t.TempDir()
	now := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	store := DefaultStore(home, "file://"+base)
	store.Parallel = 2
	store.Now = func() time.Time { return now }
	entries := []repository.Entry{{Path: "backends/one", GitLabPath: "group/one"}, {Path: "frontends/two", GitLabPath: "group/sub/two"}}
	return store, entries, base, &now
}

func TestStateMachineRefusesTransitionsItDoesNotName(t *testing.T) {
	allowed := map[State]map[Event]State{
		Absent:  {CloneStarted: Cloning, AttemptFailed: Failed},
		Cloning: {CloneStarted: Cloning, Fetched: Current, AttemptFailed: Failed},
		Current: {Fetched: Current, AttemptFailed: Failed, Aged: Stale, Lost: Absent},
		Stale:   {Fetched: Current, AttemptFailed: Failed, Aged: Stale, Lost: Absent},
		Failed:  {CloneStarted: Cloning, Fetched: Current, AttemptFailed: Failed},
	}
	for from, events := range allowed {
		for _, event := range []Event{CloneStarted, Fetched, AttemptFailed, Aged, Lost} {
			to, err := Next(from, event)
			want, ok := events[event]
			if ok && (err != nil || to != want) || !ok && err == nil {
				t.Errorf("%s on %s: got %s, %v", from, event, to, err)
			}
		}
	}
}

func TestRefreshClonesFetchesAndNamesWhatMoved(t *testing.T) {
	store, entries, base, now := testStore(t)
	one := source(t, base, entries[0].GitLabPath)
	two := source(t, base, entries[1].GitLabPath)
	run(t, two, "push", "--quiet", "origin", "HEAD:refs/merge-requests/1/head")

	first, err := store.Refresh(t.Context(), entries)
	if err != nil {
		t.Fatal(err)
	}
	for i, outcome := range first.Repositories {
		if outcome.Previous != Absent || outcome.State != Current || !outcome.Moved || outcome.DefaultBranch != "master" || outcome.Error != "" {
			t.Fatalf("first clone of %s: %+v", entries[i].Path, outcome)
		}
	}
	mirror := store.Path(entries[1])
	if run(t, mirror, "rev-parse", "--is-bare-repository") != "true" || run(t, mirror, "symbolic-ref", "HEAD") != "refs/heads/master" {
		t.Fatal("mirror is not a bare repository on its default branch")
	}
	if refs := run(t, mirror, "for-each-ref", "--format=%(refname)", "refs/merge-requests"); refs != "" {
		t.Fatal("mirror fetched merge-request refs:", refs)
	}
	if _, err := os.Stat(mirror + ".partial"); !os.IsNotExist(err) {
		t.Fatal("a completed clone left its partial directory", err)
	}

	*now = now.Add(15 * time.Minute)
	quiet, err := store.Refresh(t.Context(), entries)
	if err != nil || len(quiet.Moved) != 0 || len(quiet.Failed) != 0 {
		t.Fatal("a refresh with nothing new reported movement", quiet, err)
	}

	advanced := commit(t, one, "second")
	run(t, one, "push", "--quiet", "origin", "HEAD:master", "HEAD:refs/heads/feature")
	moved, err := store.Refresh(t.Context(), entries)
	if err != nil || !slices.Equal(moved.Moved, []string{entries[0].Path}) || moved.Repositories[0].ChangedRefs != 2 || moved.Repositories[0].Head != advanced {
		t.Fatalf("advance not reported: %+v %v", moved, err)
	}
	record, err := store.Read(entries[0])
	if err != nil || record.Heads["feature"] != advanced || record.Heads["master"] != advanced || record.FetchedAt == nil || !record.FetchedAt.Equal(*now) {
		t.Fatalf("record after fetch: %+v %v", record, err)
	}

	// GitLab's default branch moves to main and feature is deleted: the mirror
	// follows both, and the record says so.
	run(t, one, "push", "--quiet", "origin", "HEAD:refs/heads/main", ":refs/heads/feature")
	run(t, filepath.Join(base, entries[0].GitLabPath+".git"), "symbolic-ref", "HEAD", "refs/heads/main")
	switched, err := store.Refresh(t.Context(), entries)
	if err != nil || switched.Repositories[0].DefaultBranch != "main" || run(t, store.Path(entries[0]), "symbolic-ref", "HEAD") != "refs/heads/main" {
		t.Fatalf("default branch change not followed: %+v %v", switched.Repositories[0], err)
	}
	if record, _ := store.Read(entries[0]); record.Heads["feature"] != "" {
		t.Fatal("a deleted branch survived the prune")
	}
}

func TestRefreshFailureKeepsTheLastFetchedMirror(t *testing.T) {
	store, entries, base, now := testStore(t)
	source(t, base, entries[0].GitLabPath)
	source(t, base, entries[1].GitLabPath)
	if _, err := store.Refresh(t.Context(), entries); err != nil {
		t.Fatal(err)
	}
	before, _ := store.Read(entries[0])
	if err := os.RemoveAll(filepath.Join(base, entries[0].GitLabPath+".git")); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	result, err := store.Refresh(t.Context(), entries)
	if err != nil || !slices.Equal(result.Failed, []string{entries[0].Path}) || result.Repositories[0].Previous != Current || result.Repositories[1].State != Current {
		t.Fatalf("failure not isolated: %+v %v", result, err)
	}
	after, err := store.Read(entries[0])
	if err != nil || after.State != Failed || after.Error == "" || after.Head != before.Head || !after.FetchedAt.Equal(*before.FetchedAt) {
		t.Fatalf("failed record lost its last fetch: %+v %v", after, err)
	}
	if run(t, store.Path(entries[0]), "rev-parse", "HEAD") != before.Head {
		t.Fatal("a failed fetch changed the served mirror")
	}
}

func TestReadSeesStaleAndCloneSeesLostMirror(t *testing.T) {
	store, entries, base, now := testStore(t)
	source(t, base, entries[0].GitLabPath)
	source(t, base, entries[1].GitLabPath)
	if _, err := store.Refresh(t.Context(), entries); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(DefaultStaleAfter + time.Second)
	records, err := store.Status(entries)
	if err != nil || records[0].State != Stale || records[1].State != Stale {
		t.Fatal("an old fetch read as current", records, err)
	}
	if err := os.RemoveAll(store.Path(entries[1])); err != nil {
		t.Fatal(err)
	}
	result, err := store.Refresh(t.Context(), entries)
	if err != nil || result.Repositories[1].Previous != Stale || result.Repositories[1].State != Current {
		t.Fatalf("lost mirror not cloned again: %+v %v", result.Repositories[1], err)
	}
}

func TestServeUnitAndAccessHook(t *testing.T) {
	serve := Serve{Git: "/usr/bin/git", Forge: "/home/u/.local/bin/forge", Root: "/home/u/.local/share/somewhere/mirrors", Address: "172.31.240.1"}
	text, err := serve.UnitText()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--listen=172.31.240.1", "--base-path=/home/u/.local/share/somewhere/mirrors", "--disable=receive-pack", "--forbid-override=receive-pack",
		`"--access-hook=/home/u/.local/bin/forge host mirror admit --network 172.31.240.0/24"`} {
		if !strings.Contains(text, want) {
			t.Errorf("unit lacks %s:\n%s", want, text)
		}
	}
	if strings.Contains(text, "--enable") {
		t.Error("unit enables a service")
	}
	serve.Root = "/home/u/my mirrors"
	if _, err := serve.UnitText(); err == nil {
		t.Error("a path with a space was rendered")
	}
	serve.Address = ""
	if _, err := serve.UnitText(); err == nil {
		t.Error("an empty bridge address was rendered")
	}
	for args, admitted := range map[string]bool{
		"upload-pack /m/a.git host host 172.31.240.7 40000":    true,
		"receive-pack /m/a.git host host 172.31.240.7 40000":   false,
		"upload-archive /m/a.git host host 172.31.240.7 40000": false,
		"upload-pack /m/a.git host host 192.168.1.20 40000":    false,
		"upload-pack /m/a.git host host 127.0.0.1 40000":       false,
		"upload-pack /m/a.git":                                 false,
	} {
		if err := Admit("172.31.240.0/24", strings.Fields(args)); (err == nil) != admitted {
			t.Errorf("%s: admitted %v, error %v", args, err == nil, err)
		}
	}
}
