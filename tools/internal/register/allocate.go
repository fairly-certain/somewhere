package register

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

// The shared files of finding numbers, in the forge folder of the clone's common Git
// directory, which every worktree of the clone shares.
const (
	lockFile    = "findings.lock"
	counterFile = "findings.next"
)

// NewFinding allocates the next finding number and writes the finding's skeleton, in the
// given section, into root's findings folder. Under an exclusive lock on the clone's
// findings.lock it takes 1 + the highest of: every finding file ever added on any ref of the
// clone, every finding in the index on main, every finding in this worktree's folder, and
// the counter findings.next less one; then it writes the counter. Two worktrees of one clone
// therefore never take one number. Another clone, such as the Mac's, shares no counter and
// can take the same number: that shows as an add/add conflict on one file when the later
// branch rebases, never as a lost finding.
func NewFinding(ctx context.Context, root, section string) (id, path string, err error) {
	k := Findings
	template, _, err := k.readFolder(root)
	if err != nil {
		return "", "", err
	}
	if sections := markers(string(template)); !contains(sections, section) {
		return "", "", fmt.Errorf("no section %q; the sections are %s", section, strings.Join(sections, ", "))
	}
	r, err := openRepo(ctx, root)
	if err != nil {
		return "", "", err
	}
	shared, err := r.shared()
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(shared, 0o750); err != nil {
		return "", "", err
	}
	lock, err := os.OpenFile(filepath.Join(shared, lockFile), os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- the clone's own lock file.
	if err != nil {
		return "", "", err
	}
	defer func() { _ = lock.Close() }()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil { // #nosec G115 -- a file descriptor fits an int.
		return "", "", fmt.Errorf("lock %s: %w", lock.Name(), err)
	}
	defer func() { _ = unix.Flock(int(lock.Fd()), unix.LOCK_UN) }() // #nosec G115 -- a file descriptor fits an int.

	// The history is read under the lock, so a stuck read must not hold every other worktree.
	bounded, cancel := context.WithTimeout(ctx, historyTimeout)
	defer cancel()
	r.ctx = bounded
	highest, err := highestFinding(r)
	if err != nil {
		if bounded.Err() != nil {
			return "", "", fmt.Errorf("reading the clone's history for the highest finding took over %s while holding %s; nothing was allocated. Look for a stuck git process, then run it again: %w", historyTimeout, lock.Name(), err)
		}
		return "", "", err
	}
	id = "F" + strconv.Itoa(highest+1)
	path = filepath.Join(root, k.Folder, id+".md")
	skeleton := k.format(Entry{ID: id, Text: map[string]string{"Section": section, "State": "open"}})
	if err := writeNew(path, skeleton); err != nil {
		return "", "", err
	}
	counter := filepath.Join(shared, counterFile)
	if err := atomicfile.Write(counter, []byte(strconv.Itoa(highest+2)+"\n"), 0o600, 0o750); err != nil {
		return "", "", err
	}
	return id, path, nil
}

// historyTimeout bounds the reads of the clone's history new-finding makes under the lock.
var historyTimeout = 30 * time.Second

// highestFinding is the highest finding number the clone knows of: every finding file ever
// added on any ref, every finding in the index on main, every finding file in the folder of
// every worktree of the clone, committed or not, and the counter less one.
func highestFinding(r repo) (int, error) {
	k := Findings
	highest := 0
	added, err := r.git("log", "--all", "--diff-filter=A", "--name-only", "--format=", "--", r.path(k.Folder))
	if err != nil {
		return 0, err
	}
	for _, p := range lines(added) {
		highest = max(highest, number(strings.TrimSuffix(filepath.Base(p), ".md")))
	}
	if _, err := r.git("rev-parse", "--verify", "--quiet", "main"); err == nil && r.exists("main", r.path(k.Index)) {
		index, err := r.git("show", "main:"+r.path(k.Index))
		if err != nil {
			return 0, err
		}
		for _, m := range findingRow.FindAllStringSubmatch(index, -1) {
			highest = max(highest, number(m[1]))
		}
	}
	trees, err := r.git("worktree", "list", "--porcelain")
	if err != nil {
		return 0, err
	}
	for _, line := range lines(trees) {
		tree, ok := strings.CutPrefix(line, "worktree ")
		if !ok {
			continue
		}
		local, err := os.ReadDir(filepath.Join(tree, filepath.FromSlash(r.path(k.Folder))))
		if errors.Is(err, fs.ErrNotExist) {
			continue // a worktree of a branch before the migration, or one that is gone
		}
		if err != nil {
			return 0, err
		}
		for _, d := range local {
			highest = max(highest, number(strings.TrimSuffix(d.Name(), ".md")))
		}
	}
	next, counted, err := counter(r)
	if err != nil {
		return 0, err
	}
	if counted {
		highest = max(highest, next-1)
	}
	return highest, nil
}

// NewLog writes a log entry's skeleton for the slice, dated now in UTC. Its number in the
// day is the time, HHMM, or the next number no entry of that day has.
func NewLog(root, slice string, now time.Time) (id, path string, err error) {
	k := Log
	if _, _, err := k.readFolder(root); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(slice) == "" {
		return "", "", errors.New("a log entry needs its slice")
	}
	if barePipe(slice) {
		return "", "", errors.New("a slice cannot hold a bare |")
	}
	now = now.UTC()
	date := now.Format("2006-01-02")
	names, err := os.ReadDir(filepath.Join(root, k.Folder))
	if err != nil {
		return "", "", err
	}
	for n := now.Hour()*100 + now.Minute(); n <= 9999; n++ {
		prefix := fmt.Sprintf("%s-%04d-", date, n)
		taken := false
		for _, d := range names {
			taken = taken || strings.HasPrefix(d.Name(), prefix)
		}
		if taken {
			continue
		}
		id = prefix + slug(slice, maxSlug)
		path = filepath.Join(root, k.Folder, id+".md")
		skeleton := k.format(Entry{ID: id, Text: map[string]string{"Date": date, "Slice": slice}})
		return id, path, writeNew(path, skeleton)
	}
	return "", "", fmt.Errorf("no free number left on %s", date)
}

// writeNew writes a file that must not exist yet.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644) // #nosec G302 G304 -- a new document in the register's folder.
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
