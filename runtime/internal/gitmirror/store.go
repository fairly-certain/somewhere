// Package gitmirror keeps a bare mirror of every repository in the provisioning
// manifest on the host, fetched incrementally from GitLab, so base construction
// and ticket machines read Git history from the host instead of GitLab.
//
// A mirror holds the branches and tags of its GitLab project and HEAD names the
// project's default branch. It is created the way git clone --mirror creates
// one, with the refspecs narrowed to refs/heads and refs/tags: GitLab also
// advertises hundreds of refs/merge-requests refs per project, whose synthetic
// merge commits nothing in Forge reads.
package gitmirror

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/runtime/internal/repository"
	"golang.org/x/sys/unix"
)

// DefaultParallel is how many repositories a refresh fetches at once, as
// provisioning clones six at a time.
const DefaultParallel = 6

// DefaultStaleAfter is how long a mirror stays current after its last fetch:
// four missed scheduled refreshes at the default 15 minutes.
const DefaultStaleAfter = time.Hour

const (
	cloneTimeout   = time.Hour
	fetchTimeout   = 30 * time.Minute
	commandTimeout = 2 * time.Minute
)

// Record is what the host knows about one mirror. Heads holds every branch's
// commit after the last successful fetch, so a refresh can say what moved.
type Record struct {
	Path          string            `json:"path" yaml:"path"`
	GitLabPath    string            `json:"gitlab_path" yaml:"gitlab_path"`
	State         State             `json:"state" yaml:"state"`
	DefaultBranch string            `json:"default_branch,omitempty" yaml:"default_branch,omitempty"`
	Head          string            `json:"head,omitempty" yaml:"head,omitempty"`
	Heads         map[string]string `json:"heads,omitempty" yaml:"heads,omitempty"`
	FetchedAt     *time.Time        `json:"fetched_at,omitempty" yaml:"fetched_at,omitempty"`
	AttemptedAt   *time.Time        `json:"attempted_at,omitempty" yaml:"attempted_at,omitempty"`
	Error         string            `json:"error,omitempty" yaml:"error,omitempty"`
}

// Outcome is one repository's part of a refresh.
type Outcome struct {
	Path          string     `json:"path" yaml:"path"`
	GitLabPath    string     `json:"gitlab_path" yaml:"gitlab_path"`
	Previous      State      `json:"previous" yaml:"previous"`
	State         State      `json:"state" yaml:"state"`
	DefaultBranch string     `json:"default_branch,omitempty" yaml:"default_branch,omitempty"`
	Head          string     `json:"head,omitempty" yaml:"head,omitempty"`
	Moved         bool       `json:"moved" yaml:"moved"`
	ChangedRefs   int        `json:"changed_refs" yaml:"changed_refs"`
	FetchedAt     *time.Time `json:"fetched_at,omitempty" yaml:"fetched_at,omitempty"`
	Seconds       float64    `json:"seconds" yaml:"seconds"`
	Error         string     `json:"error,omitempty" yaml:"error,omitempty"`
}

// Result is a whole refresh: every repository in manifest order, and the paths
// that moved or failed.
type Result struct {
	Root         string    `json:"root" yaml:"root"`
	StartedAt    time.Time `json:"started_at" yaml:"started_at"`
	Seconds      float64   `json:"seconds" yaml:"seconds"`
	Repositories []Outcome `json:"repositories" yaml:"repositories"`
	Moved        []string  `json:"moved" yaml:"moved"`
	Failed       []string  `json:"failed" yaml:"failed"`
}

// Store is the mirrors under Root, served to guests, and their records under
// Records, which are not.
type Store struct {
	Root       string
	Records    string
	Base       string
	Parallel   int
	StaleAfter time.Duration
	Now        func() time.Time
}

// DefaultRoot is where the mirrors live under a home directory.
func DefaultRoot(home string) string {
	return filepath.Join(home, ".local", "share", "somewhere", "mirrors")
}

// DefaultStore is the host's store for the GitLab SSH base URL.
func DefaultStore(home, base string) Store {
	return Store{
		Root:    DefaultRoot(home),
		Records: filepath.Join(home, ".local", "share", "somewhere", "mirror-records"),
		Base:    strings.TrimRight(base, "/"),
	}
}

func (s Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Path is the bare mirror of entry: Root/<GitLab path>.git, the path a guest
// asks for as git://host.forge.internal/<GitLab path>.git.
func (s Store) Path(entry repository.Entry) string {
	return filepath.Join(s.Root, filepath.FromSlash(entry.GitLabPath)+".git")
}

func (s Store) recordPath(entry repository.Entry) string {
	return filepath.Join(s.Records, filepath.FromSlash(entry.GitLabPath)+".json")
}

// URL is entry's GitLab source.
func (s Store) URL(entry repository.Entry) string { return s.Base + "/" + entry.GitLabPath + ".git" }

func (s Store) check() error {
	if !filepath.IsAbs(s.Root) || filepath.Clean(s.Root) != s.Root || !filepath.IsAbs(s.Records) || filepath.Clean(s.Records) != s.Records {
		return errors.New("mirror root and records must be clean absolute paths")
	}
	if s.Base == "" || strings.ContainsAny(s.Base, "\x00\r\n\t ") {
		return errors.New("mirror source must be a GitLab base URL")
	}
	return nil
}

// Read is entry's record as stored, absent when there is none, with a current
// mirror past its freshness window read as stale.
func (s Store) Read(entry repository.Entry) (Record, error) {
	record := Record{Path: entry.Path, GitLabPath: entry.GitLabPath, State: Absent}
	data, err := os.ReadFile(s.recordPath(entry)) // #nosec G304 -- the store's own record path.
	if errors.Is(err, os.ErrNotExist) {
		return record, nil
	}
	if err != nil {
		return record, err
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return record, fmt.Errorf("mirror record %s: %w", entry.GitLabPath, err)
	}
	if record.Path != entry.Path || record.GitLabPath != entry.GitLabPath {
		return record, fmt.Errorf("mirror record %s names another repository", entry.GitLabPath)
	}
	stale := s.StaleAfter
	if stale <= 0 {
		stale = DefaultStaleAfter
	}
	if record.State == Current && record.FetchedAt != nil && s.now().Sub(*record.FetchedAt) > stale {
		if record.State, err = Next(record.State, Aged); err != nil {
			return record, err
		}
	}
	return record, nil
}

// Status reads every entry's record.
func (s Store) Status(entries []repository.Entry) ([]Record, error) {
	records := make([]Record, 0, len(entries))
	for _, entry := range entries {
		record, err := s.Read(entry)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func (s Store) write(entry repository.Entry, record Record) error {
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(s.recordPath(entry), append(data, '\n'), 0o600, 0o700)
}

// Refresh clones every absent mirror and fetches every other one, Parallel at a
// time, under the store's lock: a second refresh waits for the first. One
// repository's failure is its outcome; the error is for the store itself.
func (s Store) Refresh(ctx context.Context, entries []repository.Entry) (Result, error) {
	if err := s.check(); err != nil {
		return Result{}, err
	}
	parallel := s.Parallel
	if parallel <= 0 {
		parallel = DefaultParallel
	}
	started := s.now()
	result := Result{Root: s.Root, StartedAt: started, Repositories: make([]Outcome, len(entries)), Moved: []string{}, Failed: []string{}}
	for _, directory := range []string{s.Root, s.Records} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return result, err
		}
	}
	lease, err := s.lock(ctx, unix.LOCK_EX)
	if err != nil {
		return result, err
	}
	defer func() { _ = lease.Close() }()
	var mutex sync.Mutex
	_, err = repository.RunBounded(ctx, entries, parallel, func(ctx context.Context, entry repository.Entry) error {
		outcome := s.refreshOne(ctx, entry)
		index := slices.IndexFunc(entries, func(e repository.Entry) bool { return e.Path == entry.Path })
		mutex.Lock()
		result.Repositories[index] = outcome
		mutex.Unlock()
		return nil
	})
	for i, outcome := range result.Repositories {
		if outcome.Path == "" {
			// Cancelled before its turn: the mirror and its record are as they were.
			outcome = Outcome{Path: entries[i].Path, GitLabPath: entries[i].GitLabPath, Error: "not refreshed: the refresh was cancelled"}
			if record, readErr := s.Read(entries[i]); readErr == nil {
				outcome.Previous, outcome.State, outcome.DefaultBranch, outcome.Head, outcome.FetchedAt = record.State, record.State, record.DefaultBranch, record.Head, record.FetchedAt
			}
			result.Repositories[i] = outcome
		}
		if outcome.Moved {
			result.Moved = append(result.Moved, outcome.Path)
		}
		if outcome.State == Failed {
			result.Failed = append(result.Failed, outcome.Path)
		}
	}
	result.Seconds = s.now().Sub(started).Seconds()
	return result, err
}

func (s Store) refreshOne(ctx context.Context, entry repository.Entry) Outcome {
	started := s.now()
	outcome := Outcome{Path: entry.Path, GitLabPath: entry.GitLabPath, Previous: Absent, State: Failed}
	record, err := s.Read(entry)
	if err != nil {
		// An unreadable record is replaced; its history is lost, not its mirror.
		record = Record{Path: entry.Path, GitLabPath: entry.GitLabPath, State: Failed, Error: err.Error()}
	}
	outcome.Previous = record.State
	before, beforeHead := record.Heads, record.Head
	err = s.fetch(ctx, entry, &record)
	attempted := s.now()
	record.AttemptedAt = &attempted
	if err != nil {
		record.State, _ = Next(record.State, AttemptFailed)
		record.Error = err.Error()
		outcome.Error = record.Error
	}
	if writeErr := s.write(entry, record); writeErr != nil && outcome.Error == "" {
		outcome.Error = writeErr.Error()
	}
	outcome.State, outcome.DefaultBranch, outcome.Head, outcome.FetchedAt = record.State, record.DefaultBranch, record.Head, record.FetchedAt
	if err == nil {
		outcome.ChangedRefs = changedRefs(before, record.Heads)
		outcome.Moved = outcome.ChangedRefs > 0 || beforeHead != record.Head
	}
	outcome.Seconds = s.now().Sub(started).Seconds()
	return outcome
}

// fetch brings the mirror up to date, cloning it first when it is absent, and
// records the result in record.
func (s Store) fetch(ctx context.Context, entry repository.Entry, record *Record) error {
	final := s.Path(entry)
	directory := final
	exists, err := bareRepository(final)
	if err != nil {
		return err
	}
	timeout := fetchTimeout
	if !exists {
		if record.State == Current || record.State == Stale {
			if record.State, err = Next(record.State, Lost); err != nil {
				return err
			}
		}
		if record.State, err = Next(record.State, CloneStarted); err != nil {
			return err
		}
		record.Heads, record.Head, record.DefaultBranch, record.FetchedAt = nil, "", "", nil
		if err := s.write(entry, *record); err != nil {
			return err
		}
		directory = final + ".partial"
		if err := os.RemoveAll(directory); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(directory), 0o700); err != nil {
			return err
		}
		if _, err := git(ctx, commandTimeout, "", "init", "--quiet", "--bare", "--template=", directory); err != nil {
			return err
		}
		for _, setting := range [][]string{
			{"remote.origin.url", s.URL(entry)},
			{"remote.origin.fetch", "+refs/heads/*:refs/heads/*"},
			{"--add", "remote.origin.fetch", "+refs/tags/*:refs/tags/*"},
			{"remote.origin.mirror", "true"},
			// Guests may ask for a pinned commit or a blobless clone.
			{"uploadpack.allowReachableSHA1InWant", "true"},
			{"uploadpack.allowFilter", "true"},
		} {
			if _, err := git(ctx, commandTimeout, directory, append([]string{"config"}, setting...)...); err != nil {
				return err
			}
		}
		timeout = cloneTimeout
	}
	branch, err := defaultBranch(ctx, directory)
	if err != nil {
		return err
	}
	if _, err := git(ctx, timeout, directory, "fetch", "--quiet", "--prune", "--no-write-fetch-head", "--no-recurse-submodules", "origin"); err != nil {
		return err
	}
	ref := "refs/heads/" + branch
	head, err := git(ctx, commandTimeout, directory, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil {
		return fmt.Errorf("default branch %s is missing after the fetch", branch) //nolint:gocritic // debt(cause): drops the git rev-parse error of the default branch
	}
	if _, err := git(ctx, commandTimeout, directory, "symbolic-ref", "HEAD", ref); err != nil {
		return err
	}
	heads, err := branchHeads(ctx, directory)
	if err != nil {
		return err
	}
	if !exists {
		if err := os.Rename(directory, final); err != nil { //nolint:forbidigo // debt(files): renames a fetched mirror directory into place with no fsync
			return err
		}
	}
	fetched := s.now()
	if record.State, err = Next(record.State, Fetched); err != nil {
		return err
	}
	record.DefaultBranch, record.Head, record.Heads, record.FetchedAt, record.Error = branch, head, heads, &fetched, ""
	return nil
}

// defaultBranch asks GitLab which branch HEAD names. A fetch does not move a
// mirror's HEAD, so a changed default would otherwise go unseen.
func defaultBranch(ctx context.Context, directory string) (string, error) {
	advertisement, err := git(ctx, commandTimeout, directory, "ls-remote", "--symref", "origin", "HEAD")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(advertisement, "\n") {
		target, ok := strings.CutPrefix(line, "ref: refs/heads/")
		if branch, found := strings.CutSuffix(target, "\tHEAD"); ok && found && branch != "" {
			if _, err := git(ctx, commandTimeout, directory, "check-ref-format", "refs/heads/"+branch); err != nil {
				return "", fmt.Errorf("GitLab advertised an invalid default branch") //nolint:gocritic // debt(cause): drops the git check-ref-format error
			}
			return branch, nil
		}
	}
	return "", errors.New("GitLab advertised no default branch")
}

func branchHeads(ctx context.Context, directory string) (map[string]string, error) {
	listing, err := git(ctx, commandTimeout, directory, "for-each-ref", "--format=%(objectname) %(refname:strip=2)", "refs/heads")
	if err != nil {
		return nil, err
	}
	heads := map[string]string{}
	for _, line := range strings.Split(listing, "\n") {
		if commit, name, ok := strings.Cut(line, " "); ok {
			heads[name] = commit
		}
	}
	return heads, nil
}

func changedRefs(before, after map[string]string) int {
	changed := 0
	for name, commit := range after {
		if before[name] != commit {
			changed++
		}
	}
	for name := range before {
		if _, ok := after[name]; !ok {
			changed++
		}
	}
	return changed
}

func bareRepository(directory string) (bool, error) {
	info, err := os.Stat(filepath.Join(directory, "HEAD"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return info.Mode().IsRegular(), nil
}

// Hold keeps refreshes out while the caller reads mirror objects directly, as
// bundling does through Git alternates; release it by closing the result.
func (s Store) Hold(ctx context.Context) (io.Closer, error) {
	if err := os.MkdirAll(s.Records, 0o700); err != nil {
		return nil, err
	}
	return s.lock(ctx, unix.LOCK_SH)
}

func (s Store) lock(ctx context.Context, how int) (*os.File, error) {
	file, err := os.OpenFile(filepath.Join(s.Records, "refresh.lock"), os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600) // #nosec G304 -- the store's own lock.
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(file.Fd()), how|unix.LOCK_NB)
		if err == nil {
			return file, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = file.Close()
			return nil, err
		}
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = file.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
