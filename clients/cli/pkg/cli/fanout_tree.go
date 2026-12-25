package cli

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"golang.org/x/sync/errgroup"
)

// fanoutControlDir holds sw fanout's own files inside the folder on the machine: the script
// that runs jobs, and what the machine was last sent.
const fanoutControlDir = ".sw-fanout"

//go:embed fanout_guest.sh
var fanoutGuestScript string

// fanoutTree is the folder a run sends, with a hash of each file, so that a machine that was
// kept is sent only what changed.
type fanoutTree struct {
	entries  []fsSyncEntry
	hash     string
	manifest string
	scratch  string

	mu       sync.Mutex
	archives map[string]*fanoutArchive
	inFlight map[string]*fanoutPackCall
	// packHook runs during pack when set (tests only).
	packHook func(have string)
}

type fanoutPackCall struct {
	done    chan struct{}
	archive *fanoutArchive
}

// fanoutArchive is a packed archive in a file, so that a run holds no more of it in memory than
// the parts on their way.
type fanoutArchive struct {
	path   string
	bytes  int64
	sha256 string
	files  int
	err    error
}

// listFanoutFiles lists what --sync sends from root: every file Git does not ignore, whether
// or not root is in a repository, and whatever include names besides. Nested repositories
// that are not part of root's are returned apart, since Git lists only their folder.
func listFanoutFiles(ctx context.Context, r runner.Runner, root string, include []string) (entries []fsSyncEntry, nested []string, err error) {
	var rels []string
	list := func(args ...string) error {
		out, err := r.Run(ctx, runner.Command{Name: "git", Dir: root, Args: args})
		if err != nil {
			return clierror.New("SW_FANOUT_SYNC", "cannot list the files of "+root+" with git").WithCause(err)
		}
		for rel := range strings.SplitSeq(string(out.Stdout), "\x00") {
			switch {
			case rel == "":
			case strings.HasSuffix(rel, "/"):
				nested = append(nested, strings.TrimSuffix(rel, "/"))
			default:
				rels = append(rels, rel)
			}
		}
		return nil
	}
	if _, inside := r.Run(ctx, runner.Command{Name: "git", Dir: root, Args: []string{"rev-parse", "--is-inside-work-tree"}}); inside == nil {
		err = list("ls-files", "-z", "--cached", "--recurse-submodules")
		if err == nil {
			err = list("ls-files", "-z", "--others", "--exclude-standard")
		}
	} else {
		// An empty repository elsewhere lets Git read this folder's .gitignore files.
		var scratch string
		if scratch, err = os.MkdirTemp("", "sw-fanout-git-"); err != nil {
			return nil, nil, err
		}
		defer func() { _ = os.RemoveAll(scratch) }()
		if _, err = r.Run(ctx, runner.Command{Name: "git", Args: []string{"init", "-q", "--bare", scratch}}); err != nil {
			return nil, nil, clierror.New("SW_FANOUT_SYNC", "sw fanout reads .gitignore through git, which failed to start").WithCause(err)
		}
		err = list("--git-dir="+scratch, "--work-tree=.", "ls-files", "-z", "--others", "--exclude-standard")
	}
	if err != nil {
		return nil, nil, err
	}
	for _, pattern := range include {
		found, err := expandFanoutInclude(root, pattern)
		if err != nil {
			return nil, nil, err
		}
		rels = append(rels, found...)
	}
	slices.Sort(rels)
	for _, rel := range slices.Compact(rels) {
		entry, ok, err := fanoutEntry(root, rel)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			entries = append(entries, entry)
		}
	}
	return entries, nested, nil
}

// fanoutEntry reads one file's facts. A file Git tracks may be gone from the folder, and a
// submodule that is not checked out is an empty folder: neither has anything to send.
func fanoutEntry(root, rel string) (fsSyncEntry, bool, error) {
	source := filepath.Join(root, filepath.FromSlash(rel))
	info, err := os.Lstat(source)
	if os.IsNotExist(err) || (err == nil && info.IsDir()) {
		return fsSyncEntry{}, false, nil
	}
	if err != nil {
		return fsSyncEntry{}, false, clierror.New("SW_FANOUT_SYNC", "cannot read "+source).WithCause(err)
	}
	if strings.ContainsAny(rel, "\n\r") || !validFSSyncRel(rel) {
		return fsSyncEntry{}, false, clierror.New("SW_FANOUT_SYNC", fmt.Sprintf("cannot send %q: its name holds a line break", rel))
	}
	entry := fsSyncEntry{Rel: rel, Source: source, Origin: root, Mode: info.Mode(), ModTime: info.ModTime()}
	switch {
	case info.Mode().IsRegular():
		entry.Size = info.Size()
	case info.Mode()&fs.ModeSymlink != 0:
		if entry.Link, err = os.Readlink(source); err != nil {
			return fsSyncEntry{}, false, clierror.New("SW_FANOUT_SYNC", "cannot read "+source).WithCause(err)
		}
	default:
		// A socket or a pipe has no content to send.
		return fsSyncEntry{}, false, nil
	}
	return entry, true, nil
}

// expandFanoutInclude lists the files under what one --include names, ignored or not.
func expandFanoutInclude(root, pattern string) ([]string, error) {
	clean := path.Clean(filepath.ToSlash(pattern))
	if !validFSSyncRel(clean) {
		return nil, clierror.New("SW_USAGE", fmt.Sprintf("--include %q must be a path or pattern inside the --sync folder", pattern))
	}
	found, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(clean)))
	if err != nil {
		return nil, clierror.New("SW_USAGE", fmt.Sprintf("--include %q is not a pattern", pattern)).WithCause(err)
	}
	if len(found) == 0 {
		return nil, clierror.New("SW_USAGE", fmt.Sprintf("--include %q matches nothing in %s", pattern, root))
	}
	var rels []string
	for _, top := range found {
		err := filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			rel, err := filepath.Rel(root, p)
			rels = append(rels, filepath.ToSlash(rel))
			return err
		})
		if err != nil {
			return nil, clierror.New("SW_FANOUT_SYNC", "cannot read "+top).WithCause(err)
		}
	}
	return rels, nil
}

// newFanoutTree hashes every file. scratch is a private folder for the files it adds.
func newFanoutTree(ctx context.Context, entries []fsSyncEntry, scratch string) (*fanoutTree, error) {
	sums := make([]string, len(entries))
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(min(8, runtime.NumCPU()))
	for i, e := range entries {
		group.Go(func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if e.kind() == "symlink" {
				sums[i] = sha256HexBytes([]byte(e.Link))
				return nil
			}
			f, err := os.Open(e.Source) // #nosec G304 -- a file of the folder the user asked to send
			if err != nil {
				return clierror.New("SW_FANOUT_SYNC", "cannot read "+e.Source).WithCause(err)
			}
			defer func() { _ = f.Close() }()
			h := sha256.New()
			if _, err := io.Copy(h, f); err != nil {
				return clierror.New("SW_FANOUT_SYNC", "cannot read "+e.Source).WithCause(err)
			}
			sums[i] = hex.EncodeToString(h.Sum(nil))
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}
	var manifest strings.Builder
	for i, e := range entries {
		kind := "f"
		if e.kind() == "symlink" {
			kind = "l"
		}
		// The time a file changed is left out: a fresh checkout has the same files.
		fmt.Fprintf(&manifest, "%s %s%04o %s\n", sums[i], kind, e.Mode.Perm(), e.Rel)
	}
	t := &fanoutTree{entries: entries, manifest: manifest.String(), scratch: scratch, archives: map[string]*fanoutArchive{}}
	// The script is part of the hash, so a machine kept by an older sw gets the new one.
	t.hash = sha256HexBytes([]byte(fanoutGuestScript + "\x00" + t.manifest))
	return t, nil
}

func parseFanoutManifest(manifest string) map[string]string {
	files := map[string]string{}
	for line := range strings.Lines(manifest) {
		parts := strings.SplitN(strings.TrimSuffix(line, "\n"), " ", 3)
		if len(parts) == 3 {
			files[parts[2]] = parts[0] + " " + parts[1]
		}
	}
	return files
}

// archiveFor packs what a machine holding have needs. Machines with the same content share
// one archive, so a run with many new machines packs once, while disjoint deltas pack in parallel.
func (t *fanoutTree) archiveFor(have string) *fanoutArchive {
	t.mu.Lock()
	if a, ok := t.archives[have]; ok {
		t.mu.Unlock()
		return a
	}
	if call, ok := t.inFlight[have]; ok {
		t.mu.Unlock()
		<-call.done
		return call.archive
	}
	call := &fanoutPackCall{done: make(chan struct{}), archive: &fanoutArchive{}}
	if t.inFlight == nil {
		t.inFlight = map[string]*fanoutPackCall{}
	}
	t.inFlight[have] = call
	t.mu.Unlock()

	call.archive.err = t.pack(have, call.archive)

	t.mu.Lock()
	if t.archives == nil {
		t.archives = map[string]*fanoutArchive{}
	}
	t.archives[have] = call.archive
	delete(t.inFlight, have)
	close(call.done)
	t.mu.Unlock()
	return call.archive
}

func (t *fanoutTree) pack(have string, a *fanoutArchive) error {
	if t.packHook != nil {
		t.packHook(have)
	}
	held, wanted := parseFanoutManifest(have), parseFanoutManifest(t.manifest)
	var send []fsSyncEntry
	for _, e := range t.entries {
		if held[e.Rel] != wanted[e.Rel] {
			send = append(send, e)
		}
	}
	a.files = len(send)
	var gone strings.Builder
	for _, rel := range slices.Sorted(maps.Keys(held)) {
		if _, still := wanted[rel]; !still {
			gone.WriteString(rel + "\n")
		}
	}
	dir, err := os.MkdirTemp(t.scratch, "control-")
	if err != nil {
		return err
	}
	for name, content := range map[string]string{
		"run.sh": fanoutGuestScript, "manifest.new": t.manifest, "tree.new": t.hash + "\n", "gone": gone.String(),
	} {
		source := filepath.Join(dir, name)
		if err := atomicfile.Write(source, []byte(content), 0o600, 0o700); err != nil {
			return err
		}
		send = append(send, fsSyncEntry{
			Rel: fanoutControlDir + "/" + name, Source: source, Origin: "sw fanout", Mode: 0o600,
			Size: int64(len(content)), ModTime: time.Unix(0, 0),
		})
	}
	if send, err = withFanoutFolders(send); err != nil {
		return err
	}
	slices.SortFunc(send, func(a, b fsSyncEntry) int { return strings.Compare(a.Rel, b.Rel) })
	file, err := os.CreateTemp(t.scratch, "archive-")
	if err != nil {
		return err
	}
	sum := sha256.New()
	a.bytes, err = writeFanoutArchive(io.MultiWriter(file, sum), send)
	if closeErr := file.Close(); err == nil && closeErr != nil {
		err = clierror.New("SW_FANOUT_SYNC", "cannot write the packed folder").WithCause(closeErr)
	}
	a.path, a.sha256 = file.Name(), hex.EncodeToString(sum.Sum(nil))
	return err
}

// writeFanoutArchive writes the tar+gzip archive of entries using gzip.BestSpeed (matching
// fanout_guest.sh's gzip -1) and returns its compressed size.
func writeFanoutArchive(w io.Writer, entries []fsSyncEntry) (int64, error) {
	out := &countingWriter{w: w}
	zw, err := gzip.NewWriterLevel(out, gzip.BestSpeed)
	if err != nil {
		return 0, err
	}
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:    e.Rel,
			Mode:    int64(e.Mode.Perm()),
			ModTime: e.ModTime.Truncate(time.Second),
		}
		switch e.kind() {
		case "dir":
			hdr.Typeflag = tar.TypeDir
			hdr.Name += "/"
		case "symlink":
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = e.Link
		default:
			hdr.Typeflag = tar.TypeReg
			hdr.Size = e.Size
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return 0, clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot archive %q", e.Source)).WithCause(err)
		}
		if hdr.Typeflag == tar.TypeReg {
			if err := copyFSSyncFile(tw, e); err != nil {
				return 0, err
			}
		}
		if out.n > fsSyncMaxRawBytes {
			return 0, clierror.New("SW_FS_SYNC_TOO_LARGE", fmt.Sprintf("archive exceeds the %d-byte sync limit", fsSyncMaxRawBytes))
		}
	}
	if err := tw.Close(); err != nil {
		return 0, clierror.New("SW_FS_SYNC_FAILED", "cannot finish archive").WithCause(err)
	}
	if err := zw.Close(); err != nil {
		return 0, clierror.New("SW_FS_SYNC_FAILED", "cannot finish archive").WithCause(err)
	}
	if out.n > fsSyncMaxRawBytes {
		return 0, clierror.New("SW_FS_SYNC_TOO_LARGE", fmt.Sprintf("archive exceeds the %d-byte sync limit", fsSyncMaxRawBytes))
	}
	return out.n, nil
}

// withFanoutFolders adds the folders the files are in. The machine unpacks with no umask, so a
// folder the archive leaves out would be writable by everyone.
func withFanoutFolders(files []fsSyncEntry) ([]fsSyncEntry, error) {
	seen := map[string]bool{".": true}
	all := slices.Clone(files)
	for _, e := range files {
		source := filepath.Dir(e.Source)
		for dir := path.Dir(e.Rel); !seen[dir]; dir, source = path.Dir(dir), filepath.Dir(source) {
			seen[dir] = true
			info, err := os.Lstat(source)
			if err != nil {
				return nil, clierror.New("SW_FANOUT_SYNC", "cannot read "+source).WithCause(err)
			}
			if !info.IsDir() {
				return nil, clierror.New("SW_FANOUT_SYNC", source+" is a link to a folder; send the folder itself")
			}
			all = append(all, fsSyncEntry{Rel: dir, Source: source, Origin: e.Origin, Mode: info.Mode() | 0o700, ModTime: info.ModTime()})
		}
	}
	return all, nil
}
