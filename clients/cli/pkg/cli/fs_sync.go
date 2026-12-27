package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// fsSyncMaxRawBytes caps the summed size of the regular files one `sw fs sync`
// call reads and the size of the .tar.gz it holds in memory. A tree above the
// cap fails with SW_FS_SYNC_TOO_LARGE before anything is sent. It is a var
// only so tests can lower it.
var fsSyncMaxRawBytes int64 = 256 << 20

// fsSyncGuestTempDir is the guest directory that holds the uploaded archive on
// the large (chunked) path. The path is passed to the guest literally, so it
// must be absolute. It is a var only so tests can point it at a temp dir.
var fsSyncGuestTempDir = "/tmp"

const (
	// guestSyncToolMissingExitCode is returned by the guest sync script when
	// `tar` or `gzip` is missing from the guest PATH.
	guestSyncToolMissingExitCode = 68

	// guestSyncPartialExitCode is returned when installing the staged tree
	// over an existing guest directory failed part way, so the target may be
	// partially updated.
	guestSyncPartialExitCode = 69

	fsSyncArg0 = "forge-fs-sync"
)

// fsSyncOverlayScript defines sw_overlay SRC DST, which moves every entry of
// the staged tree SRC into the existing directory DST.
//
// Guarantee: every regular file and symlink is installed with one rename(2)
// from a staging directory inside DST, so a reader sees either the old or the
// new version of a file, never a half-written one, as long as DST and its
// subdirectories are one filesystem (mv falls back to a copy across mount
// points). The tree as a whole is NOT replaced atomically: readers can see a
// mix of old and new files while the overlay runs, and a failure part way
// leaves that mix behind. A staged directory whose guest counterpart is missing
// is renamed into place whole. Existing guest directories keep their own mode,
// so a staged directory that merges into one is only a carrier: it is made
// writable first, since moving its entries out needs that and a read-only
// source directory (0555, as a Go module cache has) would otherwise stop here.
// A read-only directory is written through all the same, as its owner may: a
// guest directory the owner cannot write is opened for the merge and closed
// again after it, and a staged one is opened for its own rename (which rewrites
// its "..") and closed again in place, so a tree that was synced once can be
// synced again and a read-only directory arrives read-only. That merge runs in
// a subshell: sh has no local variables, and the directory to close again must
// still be named by $sw_d once the nested calls have reused it.
// A real guest directory in the place of a staged file or symlink is an error;
// a guest file or symlink in the place of a staged directory is replaced.
// mv onto a symlink that resolves to a directory would move into that
// directory, so such a symlink is removed first.
const fsSyncOverlayScript = `sw_overlay() {
  for sw_e in "$1"/* "$1"/.[!.]* "$1"/..?*; do
    if [ ! -e "$sw_e" ] && [ ! -L "$sw_e" ]; then continue; fi
    sw_d="$2/${sw_e##*/}"
    if [ -d "$sw_e" ] && [ ! -L "$sw_e" ]; then
      if [ -d "$sw_d" ] && [ ! -L "$sw_d" ]; then
        chmod u+w "$sw_e" || return 1
        if [ -w "$sw_d" ]; then
          sw_overlay "$sw_e" "$sw_d" || return 1
        elif chmod u+w "$sw_d" && (sw_overlay "$sw_e" "$sw_d"); then
          chmod u-w "$sw_d" || return 1
        else
          chmod u-w "$sw_d" 2>/dev/null || :
          return 1
        fi
      else
        if [ -e "$sw_d" ] || [ -L "$sw_d" ]; then rm -f "$sw_d" || return 1; fi
        if [ -w "$sw_e" ]; then
          mv "$sw_e" "$sw_d" || return 1
        else
          chmod u+w "$sw_e" || return 1
          mv "$sw_e" "$sw_d" || return 1
          chmod u-w "$sw_d" || return 1
        fi
      fi
    elif [ -d "$sw_d" ] && [ ! -L "$sw_d" ]; then
      echo "sw fs sync: cannot replace directory $sw_d with a non-directory" >&2
      return 1
    else
      if [ -L "$sw_d" ] && [ -d "$sw_d" ]; then rm -f "$sw_d" || return 1; fi
      mv -f "$sw_e" "$sw_d" || return 1
    fi
  done
}
`

// fsSyncGuestScript returns the POSIX sh script that verifies, extracts and
// installs a sync archive. Every host value arrives as a positional argument:
//
//	$1 guest dir as given (~ and ~/ expand to $HOME; relative paths resolve
//	   against the exec dir)
//	$2 nonce
//	$3 "-" to read the base64 archive from stdin and verify it, or the path of
//	   an archive already uploaded and verified by uploadVerifiedFileViaDaemonExec
//	$4 expected archive byte count (stdin mode)
//	$5 expected archive SHA-256 (stdin mode)
//	$6.. optional implicit parent directory paths that must not replace an
//	   existing non-directory in the guest target
//
// Nothing that exists under the target changes until the archive is verified
// and fully extracted into staging. The script works with GNU tar, busybox tar
// and bsdtar: gzip runs as a separate process, `-o` skips restoring ownership
// in all three, and extraction runs under umask 0 so GNU tar and bsdtar keep
// the archived permission bits without `-p`, which busybox does not accept.
func fsSyncGuestScript() string {
	return "set -e\n" +
		guestTargetPrefix(false) + "\n" +
		`nonce="$2"
case "$target" in -*) target="./$target" ;; esac
if [ "$3" = - ]; then archive="${TMPDIR:-/tmp}/.sw-sync-$nonce.tar.gz"; else archive="$3"; fi
stage=""
sw_cleanup() {
  rm -f "$archive" "$archive.ok" || :
  if [ -n "$stage" ]; then
    chmod -R u+w "$stage" 2>/dev/null || :
    rm -rf "$stage" || echo "sw fs sync: warning: could not remove staging $stage" >&2
  fi
}
trap sw_cleanup EXIT
trap 'exit 1' HUP INT TERM
for sw_tool in tar gzip; do
  if ! command -v "$sw_tool" >/dev/null 2>&1; then
    if [ "$3" = - ]; then cat >/dev/null; fi
    echo "sw fs sync: $sw_tool is not installed in the guest; $target was not modified" >&2
    exit 68
  fi
done
if [ "$3" = - ]; then
  if ! (umask 077 && base64 -d > "$archive"); then echo "sw fs sync: archive mismatch: base64 decode failed; $target was not modified" >&2; exit 65; fi
  got_bytes=$(wc -c < "$archive" | tr -d '[:space:]')
  if [ "$got_bytes" != "$4" ]; then echo "sw fs sync: archive byte count mismatch: got $got_bytes want $4; $target was not modified" >&2; exit 65; fi
  tmp="$archive"
  ` + guestSHA256Snippet + `
  if [ "$got_sha" != "$5" ]; then echo "sw fs sync: archive sha256 mismatch: got $got_sha want $5; $target was not modified" >&2; exit 65; fi
fi
` + fsSyncOverlayScript + `if [ -d "$target" ]; then
  merge=1
  shift 5 2>/dev/null || shift "$#"
  for sw_ip in "$@"; do
    [ -n "$sw_ip" ] || continue
    if { [ -e "$target/$sw_ip" ] || [ -L "$target/$sw_ip" ]; } && { [ ! -d "$target/$sw_ip" ] || [ -L "$target/$sw_ip" ]; }; then
      echo "sw fs sync: implicit parent $target/$sw_ip exists and is not a directory; $target was not modified" >&2
      exit 1
    fi
  done
  sw_s="$target/.sw-sync.$nonce"
else
  if [ -e "$target" ] || [ -L "$target" ]; then echo "sw fs sync: $target exists and is not a directory; it was not modified" >&2; exit 1; fi
  merge=0
  mkdir -p "$(dirname "$target")"
  sw_s="$target.sw-sync.$nonce"
fi
mkdir "$sw_s"
stage="$sw_s"
if ! { gzip -dc < "$archive" && : > "$archive.ok"; } | (umask 0 && exec tar -x -o -f - -C "$stage"); then
  echo "sw fs sync: extracting into staging failed; existing files under $target were not modified" >&2
  exit 1
fi
if [ ! -f "$archive.ok" ]; then echo "sw fs sync: gzip decompression failed; existing files under $target were not modified" >&2; exit 1; fi
if [ "$merge" = 0 ]; then
  if [ -e "$target" ] || [ -L "$target" ]; then echo "sw fs sync: $target appeared during the sync; it was not modified" >&2; exit 1; fi
  mv "$stage" "$target"
  stage=""
elif ! sw_overlay "$stage" "$target"; then
  echo "sw fs sync: overlay into $target failed; the target may be partially updated" >&2
  exit 69
fi
exit 0
`
}

// fsSyncCleanupScript removes the archive and any staging directory left by a
// sync whose guest script did not get to run its own EXIT trap. $1 guest dir,
// $2 archive path, or "-" for the single-call path's own temp file, $3 nonce.
// Staging may hold read-only directories, which are made writable to remove.
func fsSyncCleanupScript() string {
	return guestTargetPrefix(false) +
		`case "$target" in -*) target="./$target" ;; esac; ` +
		`if [ "$2" = - ]; then archive="${TMPDIR:-/tmp}/.sw-sync-$3.tar.gz"; else archive="$2"; fi; ` +
		`rm -f "$archive" "$archive.ok"; ` +
		`for sw_s in "$target/.sw-sync.$3" "$target.sw-sync.$3"; do ` +
		`if [ -d "$sw_s" ]; then chmod -R u+w "$sw_s" 2>/dev/null || :; rm -rf "$sw_s"; fi; done`
}

// fsSyncGuestShellDied reports whether a guest exit status says the sync script
// never ran its EXIT trap: the shell was killed by a signal (128+n, as an OOM
// kill is, or a negative status where the provider reports the signal that
// way), or could not be started (126, 127). The host then cleans up.
func fsSyncGuestShellDied(status int) bool {
	return status < 0 || status > 128 || status == 126 || status == 127
}

type fsSyncEntry struct {
	Rel         string // slash-separated path inside the guest dir
	Source      string // host path
	Origin      string // CLI source argument that contributed the entry
	Mode        fs.FileMode
	Size        int64
	ModTime     time.Time
	Link        string
	ImplicitDir bool
}

func (e fsSyncEntry) kind() string {
	switch {
	case e.Mode.IsDir():
		return "dir"
	case e.Mode&fs.ModeSymlink != 0:
		return "symlink"
	default:
		return "file"
	}
}

type fsSyncDryRunEntry struct {
	Path string `json:"path" yaml:"path"`
	Type string `json:"type" yaml:"type"`
	Size int64  `json:"size" yaml:"size"`
}

type fsSyncRecord struct {
	Machine      string              `json:"machine" yaml:"machine"`
	Path         string              `json:"path" yaml:"path"`
	Repo         string              `json:"repo,omitempty" yaml:"repo,omitempty"`
	Files        int                 `json:"files" yaml:"files"`
	Dirs         int                 `json:"dirs" yaml:"dirs"`
	Symlinks     int                 `json:"symlinks,omitempty" yaml:"symlinks,omitempty"`
	Bytes        int64               `json:"bytes" yaml:"bytes"`
	ArchiveBytes int                 `json:"archive_bytes" yaml:"archive_bytes"`
	SHA256       string              `json:"sha256" yaml:"sha256"`
	Chunks       int                 `json:"chunks" yaml:"chunks"`
	GuestCalls   int                 `json:"guest_calls" yaml:"guest_calls"`
	ElapsedMS    int64               `json:"elapsed_ms" yaml:"elapsed_ms"`
	DryRun       bool                `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
	Entries      []fsSyncDryRunEntry `json:"entries,omitempty" yaml:"entries,omitempty"`
}

func newFSSyncCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var repoName, rootDir string
	var excludes []string
	var scopedPathsRaw []string
	timeoutFlag := newDurationSecondsFlag(0, "")
	var dryRun bool
	var planOnly bool
	var incremental bool
	var pullMode bool
	var twoWay bool
	var conflictPolicy string
	var allowDelete bool
	command := &cobra.Command{
		Use:   "sync <machine> <local-path>... <guest-dir>",
		Short: "Upload, pull, or bidirectionally sync files and directories with a running machine",
		Long: "Packs the local sources into one verified tar.gz and installs it into <guest-dir> on a running machine, " +
			"usually in a single machine.exec.v1 call instead of one sw fs write per file.\n\n" +
			"With --incremental, --pull, or --two-way, sync uses content-addressed 3-way diffing against the last " +
			"committed baseline, refuses silent overwrites on conflicts (--conflict=fail|overwrite|keep_both), and " +
			"supports --plan to inspect planned writes, pulls, deletes, and conflicts without modifying either side.\n\n" +
			"<guest-dir> may be absolute, ~ or ~/..., or relative to --repo/--root (as with sw fs write); it is " +
			"created if missing. Archives over 512 KiB are uploaded in verified chunks first.",
		Example: "  sw fs sync my-vm ./src ./package.json ~/app\n" +
			"  sw fs sync my-vm ./fixtures tests/fixtures --repo api --exclude '*.log'\n" +
			"  sw fs sync my-vm ./out ~/out --pull\n" +
			"  sw fs sync my-vm ./src ~/src --two-way --plan",
		Args: cobra.MinimumNArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			start := time.Now()
			timeoutSeconds := timeoutFlag.seconds()
			if cmd.Flags().Changed("timeout") && (timeoutSeconds < 1 || timeoutSeconds > maxMachineCPTimeoutSeconds) {
				return clierror.New("SW_FS_SYNC_INVALID",
					fmt.Sprintf("--timeout %d must be between 1 and %d seconds", timeoutSeconds, maxMachineCPTimeoutSeconds))
			}
			if pullMode && twoWay {
				return clierror.New("SW_FS_SYNC_INVALID", "specify either --pull or --two-way, not both")
			}
			dir, resolvedRepo, _, err := resolveFSScope(repoName, rootDir)
			if err != nil {
				return err
			}
			machineArg := args[0]
			sources := args[1 : len(args)-1]
			guestDir, err := normalizeFSSyncGuestDir(args[len(args)-1])
			if err != nil {
				return err
			}
			for _, pattern := range excludes {
				if _, matchErr := path.Match(pattern, "x"); matchErr != nil {
					return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("invalid --exclude pattern %q", pattern)).WithCause(matchErr)
				}
			}
			var scopedPaths []string
			if cmd.Flags().Changed("paths") {
				if pullMode || twoWay {
					return clierror.New("SW_FS_SYNC_INVALID", "--paths is supported for push and --incremental sync only")
				}
				if len(sources) != 1 {
					return clierror.New("SW_FS_SYNC_INVALID", "--paths requires a single <local-dir> argument")
				}
				scopedPaths, err = normalizeFSSyncScopedPaths(sources[0], scopedPathsRaw)
				if err != nil {
					return err
				}
			}
			if pullMode || twoWay {
				if len(sources) != 1 {
					return clierror.New("SW_FS_SYNC_INVALID", "--pull and --two-way require a single <local-dir> argument")
				}
				mode := bidiModePull
				if twoWay {
					mode = bidiModeTwoWay
				}
				return runBidiCASSync(cmd.Context(), cmd, options, daemon, bidiSyncRequest{
					Machine:        machineArg,
					Dir:            dir,
					LocalHost:      localHostName(options.config),
					LocalDir:       sources[0],
					GuestDir:       guestDir,
					RawGuestPath:   args[len(args)-1],
					Repo:           resolvedRepo,
					Excludes:       excludes,
					Mode:           mode,
					ConflictPolicy: conflictPolicy,
					AllowDelete:    allowDelete,
					PlanOnly:       planOnly || dryRun,
					TimeoutSeconds: resolveMachineCPTimeout(timeoutSeconds),
					Start:          start,
				})
			}
			if planOnly && !incremental {
				return clierror.New("SW_FS_SYNC_INVALID", "--plan requires --incremental, --pull, or --two-way (use --dry-run for an offline archive preview)")
			}
			maxRawBytes := fsSyncMaxRawBytes
			if incremental {
				maxRawBytes = 0
			}
			var entries []fsSyncEntry
			if len(scopedPaths) > 0 {
				entries, err = collectFSSyncEntriesScoped(sources[0], scopedPaths, excludes, maxRawBytes)
			} else {
				entries, err = collectFSSyncEntriesWithLimit(sources, excludes, maxRawBytes)
			}
			if err != nil {
				return err
			}
			if incremental {
				return runIncrementalCASSync(cmd.Context(), cmd, options, daemon, casSyncRequest{
					Machine:        machineArg,
					Dir:            dir,
					LocalHost:      localHostName(options.config),
					GuestDir:       guestDir,
					RawGuestPath:   args[len(args)-1],
					Repo:           resolvedRepo,
					Sources:        sources,
					ScopedPaths:    scopedPaths,
					Excludes:       excludes,
					Entries:        entries,
					ConflictPolicy: conflictPolicy,
					AllowDelete:    allowDelete,
					DryRun:         dryRun,
					PlanOnly:       planOnly,
					TimeoutSeconds: resolveMachineCPTimeout(timeoutSeconds),
					Start:          start,
				})
			}
			archive, err := buildFSSyncArchive(entries)
			if err != nil {
				return err
			}
			rec := fsSyncRecord{
				Machine:      machineArg,
				Path:         args[len(args)-1],
				Repo:         resolvedRepo,
				ArchiveBytes: len(archive),
				SHA256:       sha256HexBytes(archive),
			}
			for _, e := range entries {
				switch e.kind() {
				case "dir":
					rec.Dirs++
				case "symlink":
					rec.Symlinks++
				default:
					rec.Files++
					rec.Bytes += e.Size
				}
			}
			if dryRun {
				rec.DryRun = true
				rec.Entries = make([]fsSyncDryRunEntry, 0, len(entries))
				for _, e := range entries {
					rec.Entries = append(rec.Entries, fsSyncDryRunEntry{Path: e.Rel, Type: e.kind(), Size: e.Size})
				}
				rec.ElapsedMS = time.Since(start).Milliseconds()
				return writeFSSync(cmd, options, rec)
			}

			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			res, err := sendFSSyncArchive(cmd.Context(), access, fsSyncSend{
				Machine:         machineArg,
				Dir:             dir,
				LocalHost:       localHostName(options.config),
				GuestDir:        guestDir,
				Archive:         archive,
				SHA256:          rec.SHA256,
				TimeoutSeconds:  resolveMachineCPTimeout(timeoutSeconds),
				ImplicitParents: implicitParentDirs(entries, scopedPaths),
			})
			if err != nil {
				return err
			}
			rec.Machine = cmpOr(res.Machine, machineArg)
			rec.Chunks = res.Chunks
			rec.GuestCalls = res.GuestCalls
			rec.ElapsedMS = time.Since(start).Milliseconds()
			return writeFSSync(cmd, options, rec)
		},
	}
	command.Flags().StringVar(&repoName, "repo", "", "Resolve a relative <guest-dir> inside a manifest repository or a relative path under ~/stack")
	command.Flags().StringVar(&rootDir, "root", "", "Resolve a relative <guest-dir> inside a directory under ~ (e.g. ~/work or eval-bench/turn8)")
	command.Flags().StringArrayVar(&excludes, "exclude", nil, "Skip entries whose relative path or basename matches this glob (repeatable)")
	command.Flags().StringSliceVar(&scopedPathsRaw, "paths", nil, "Sync only these comma-separated relative paths under <local-dir>, preserving relative directory structure (push and --incremental only)")
	command.Flags().Var(timeoutFlag, "timeout", fmt.Sprintf("Per-call guest timeout in seconds or a Go duration (e.g. 10m; 1..=%d; defaults to %d)", maxMachineCPTimeoutSeconds, defaultMachineCPTimeoutSeconds))
	command.Flags().BoolVar(&dryRun, "dry-run", false, "Print the files and sizes that would be sent without contacting the machine")
	command.Flags().BoolVar(&planOnly, "plan", false, "Compute and print a live sync plan against the machine without modifying any files")
	command.Flags().BoolVar(&incremental, "incremental", false, "Use content-addressed incremental tree sync (skip unchanged files, transfer only changed chunks, detect 3-way conflicts)")
	command.Flags().BoolVar(&pullMode, "pull", false, "Pull verified incremental changes from <guest-dir> into <local-dir>")
	command.Flags().BoolVar(&twoWay, "two-way", false, "Bidirectional 3-way sync between <local-dir> and <guest-dir> with explicit conflict detection")
	command.Flags().StringVar(&conflictPolicy, "conflict", "fail", "Conflict policy for --incremental, --pull, or --two-way (fail, overwrite, keep_both)")
	command.Flags().BoolVar(&allowDelete, "delete", false, "Safely delete files that matched the previous baseline and were removed on the source side")
	return command
}

// normalizeFSSyncGuestDir rejects empty or control-character guest dirs and
// strips trailing slashes (keeping "/"), so the staging sibling
// "<dir>.sw-sync.<nonce>" never lands inside the target by accident.
func normalizeFSSyncGuestDir(raw string) (string, error) {
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("invalid <guest-dir> %q: control characters are not allowed", raw))
		}
	}
	if strings.TrimSpace(raw) == "" {
		return "", clierror.New("SW_FS_SYNC_INVALID", "<guest-dir> must not be empty")
	}
	trimmed := strings.TrimRight(raw, "/")
	if trimmed == "" {
		return "/", nil
	}
	return trimmed, nil
}

func fsSyncExcluded(rel string, excludes []string) bool {
	base := path.Base(rel)
	for _, pattern := range excludes {
		if ok, _ := path.Match(pattern, rel); ok {
			return true
		}
		if ok, _ := path.Match(pattern, base); ok {
			return true
		}
	}
	return false
}

func validFSSyncRel(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, 0) {
		return false
	}
	for part := range strings.SplitSeq(rel, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// collectFSSyncEntries walks the sources without following symlinks and returns
// the entries sorted by relative path. A directory source contributes its
// contents; a file or symlink source contributes its basename.
func collectFSSyncEntries(sources, excludes []string) ([]fsSyncEntry, error) {
	return collectFSSyncEntriesWithLimit(sources, excludes, fsSyncMaxRawBytes)
}

func collectFSSyncEntriesWithLimit(sources, excludes []string, maxRawBytes int64) ([]fsSyncEntry, error) {
	byRel := map[string]fsSyncEntry{}
	var total int64
	add := func(origin, source, rel string, info fs.FileInfo) error {
		if !validFSSyncRel(rel) {
			return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot sync %q: invalid relative path %q", source, rel))
		}
		mode := info.Mode()
		entry := fsSyncEntry{Rel: rel, Source: source, Origin: origin, Mode: mode, ModTime: info.ModTime()}
		switch {
		case mode.IsDir():
		case mode.IsRegular():
			entry.Size = info.Size()
		case mode&fs.ModeSymlink != 0:
			link, err := os.Readlink(source)
			if err != nil {
				return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read symlink %q", source)).WithCause(err)
			}
			entry.Link = link
		default:
			return clierror.New("SW_FS_SYNC_INVALID",
				fmt.Sprintf("cannot sync %q: unsupported file type %s (only files, directories and symlinks)", source, mode.Type()))
		}
		if prev, ok := byRel[rel]; ok {
			if prev.Mode.IsDir() && mode.IsDir() {
				return nil
			}
			return clierror.New("SW_FS_SYNC_INVALID",
				fmt.Sprintf("sources %q and %q both produce %q in the guest dir", prev.Origin, origin, rel)).
				WithHint("Sync them to different guest dirs or exclude one with --exclude.")
		}
		total += entry.Size
		if maxRawBytes > 0 && total > maxRawBytes {
			return clierror.New("SW_FS_SYNC_TOO_LARGE",
				fmt.Sprintf("sources exceed the %d-byte sync limit", maxRawBytes)).
				WithHint("Exclude large files with --exclude, use --incremental, or copy them with sw machine cp.")
		}
		byRel[rel] = entry
		return nil
	}
	for _, src := range sources {
		info, err := os.Lstat(src)
		if err != nil {
			return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read source %q", src)).WithCause(err)
		}
		if !info.IsDir() {
			rel := filepath.Base(src)
			if fsSyncExcluded(rel, excludes) {
				continue
			}
			if err := add(src, src, rel, info); err != nil {
				return nil, err
			}
			continue
		}
		walkErr := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read %q", p)).WithCause(err)
			}
			if p == src {
				return nil
			}
			rel, relErr := filepath.Rel(src, p)
			if relErr != nil {
				return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot sync %q", p)).WithCause(relErr)
			}
			rel = filepath.ToSlash(rel)
			if fsSyncExcluded(rel, excludes) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			entryInfo, infoErr := d.Info()
			if infoErr != nil {
				return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read %q", p)).WithCause(infoErr)
			}
			return add(src, p, rel, entryInfo)
		})
		if walkErr != nil {
			return nil, walkErr
		}
	}
	// A guest filesystem that folds case (APFS, a macOS bind mount) would resolve
	// "sub/file" through a symlink named "Sub", and tar would then write outside
	// the guest dir. The exact-name collision above cannot see that pair.
	return finalizeFSSyncEntries(byRel)
}

func isPathWithinRoot(root, candidate string) bool {
	cleanRoot := filepath.Clean(root)
	cleanCandidate := filepath.Clean(candidate)
	if cleanCandidate == cleanRoot {
		return true
	}
	return strings.HasPrefix(cleanCandidate, cleanRoot+string(filepath.Separator))
}

func checkFSSyncSymlinkWithinRoot(rootReal, fullPath, rawEntry string) error {
	info, err := os.Lstat(fullPath)
	if err != nil {
		return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read --paths entry %q", rawEntry)).WithCause(err)
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		return nil
	}
	resolved, err := filepath.EvalSymlinks(fullPath)
	if err != nil {
		return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("--paths entry %q traverses an unresolvable symlink", rawEntry)).WithCause(err)
	}
	if !isPathWithinRoot(rootReal, resolved) {
		return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("--paths entry %q resolves outside <local-dir>", rawEntry))
	}
	return nil
}

// normalizeFSSyncScopedPaths validates and normalises comma-separated --paths entries
// against rootDir, rejecting empty/blank entries, absolute paths, NUL bytes, ".." segments,
// missing paths, and any symlink component escaping rootDir.
func normalizeFSSyncScopedPaths(rootDir string, rawPaths []string) ([]string, error) {
	if len(rawPaths) == 0 {
		return nil, clierror.New("SW_FS_SYNC_INVALID", "--paths must name at least one relative path under <local-dir>")
	}
	rootInfo, err := os.Lstat(rootDir)
	if err != nil {
		return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read <local-dir> %q", rootDir)).WithCause(err)
	}
	if !rootInfo.IsDir() {
		return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("--paths requires <local-dir> %q to be a directory", rootDir))
	}
	rootReal, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot resolve <local-dir> %q", rootDir)).WithCause(err)
	}
	rootAbs, err := filepath.Abs(rootReal)
	if err != nil {
		return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot resolve <local-dir> %q", rootDir)).WithCause(err)
	}
	seen := make(map[string]struct{}, len(rawPaths))
	out := make([]string, 0, len(rawPaths))
	for _, raw := range rawPaths {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			return nil, clierror.New("SW_FS_SYNC_INVALID", "--paths contains a blank entry")
		}
		if strings.ContainsRune(entry, 0) {
			return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("invalid --paths entry %q: NUL bytes are not allowed", raw))
		}
		slashed := filepath.ToSlash(entry)
		if filepath.IsAbs(entry) || strings.HasPrefix(slashed, "/") || strings.HasPrefix(entry, `\`) {
			return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("invalid --paths entry %q: must be relative to <local-dir>", raw))
		}
		for seg := range strings.SplitSeq(slashed, "/") {
			if seg == ".." {
				return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("invalid --paths entry %q: '..' segments are not allowed", raw))
			}
		}
		cleaned := path.Clean(slashed)
		if !validFSSyncRel(cleaned) {
			return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("invalid --paths entry %q: must name a relative path inside <local-dir>", raw))
		}
		parts := strings.Split(cleaned, "/")
		cur := rootAbs
		for _, part := range parts {
			cur = filepath.Join(cur, part)
			if err := checkFSSyncSymlinkWithinRoot(rootAbs, cur, raw); err != nil {
				return nil, err
			}
		}
		parentReal, err := filepath.EvalSymlinks(filepath.Dir(cur))
		if err != nil || !isPathWithinRoot(rootAbs, parentReal) {
			return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("--paths entry %q resolves outside <local-dir>", raw))
		}
		if _, dup := seen[cleaned]; !dup {
			seen[cleaned] = struct{}{}
			out = append(out, cleaned)
		}
	}
	sort.Strings(out)
	return out, nil
}

func fsSyncAncestorExcluded(rel string, excludes []string) bool {
	if len(excludes) == 0 {
		return false
	}
	parts := strings.Split(rel, "/")
	for i := 1; i <= len(parts); i++ {
		if fsSyncExcluded(strings.Join(parts[:i], "/"), excludes) {
			return true
		}
	}
	return false
}

// collectFSSyncEntriesScoped collects only the specified relative paths under rootDir,
// preserving their full slash-separated relative path from rootDir (including parent
// directory entries) and deduplicating overlapping scopes cleanly.
func collectFSSyncEntriesScoped(rootDir string, scopedPaths, excludes []string, maxRawBytes int64) ([]fsSyncEntry, error) {
	normalised, err := normalizeFSSyncScopedPaths(rootDir, scopedPaths)
	if err != nil {
		return nil, err
	}
	byRel := map[string]fsSyncEntry{}
	var total int64
	add := func(origin, source, rel string, info fs.FileInfo, implicitDir bool) error {
		if !validFSSyncRel(rel) {
			return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot sync %q: invalid relative path %q", source, rel))
		}
		if prev, ok := byRel[rel]; ok {
			if prev.Mode.IsDir() && info.Mode().IsDir() {
				if !implicitDir && prev.ImplicitDir {
					prev.ImplicitDir = false
					byRel[rel] = prev
				}
				return nil
			}
			if prev.Mode.Type() == info.Mode().Type() && filepath.Clean(prev.Source) == filepath.Clean(source) {
				return nil
			}
			return clierror.New("SW_FS_SYNC_INVALID",
				fmt.Sprintf("sources %q and %q both produce %q in the guest dir", prev.Origin, origin, rel)).
				WithHint("Sync them to different guest dirs or exclude one with --exclude.")
		}
		mode := info.Mode()
		entry := fsSyncEntry{Rel: rel, Source: source, Origin: origin, Mode: mode, ModTime: info.ModTime(), ImplicitDir: implicitDir}
		switch {
		case mode.IsDir():
		case mode.IsRegular():
			entry.Size = info.Size()
		case mode&fs.ModeSymlink != 0:
			link, linkErr := os.Readlink(source)
			if linkErr != nil {
				return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read symlink %q", source)).WithCause(linkErr)
			}
			entry.Link = link
		default:
			return clierror.New("SW_FS_SYNC_INVALID",
				fmt.Sprintf("cannot sync %q: unsupported file type %s (only files, directories and symlinks)", source, mode.Type()))
		}
		total += entry.Size
		if maxRawBytes > 0 && total > maxRawBytes {
			return clierror.New("SW_FS_SYNC_TOO_LARGE",
				fmt.Sprintf("sources exceed the %d-byte sync limit", maxRawBytes)).
				WithHint("Exclude large files with --exclude, use --incremental, or copy them with sw machine cp.")
		}
		byRel[rel] = entry
		return nil
	}

	for _, rel := range normalised {
		if fsSyncAncestorExcluded(rel, excludes) {
			continue
		}
		parts := strings.Split(rel, "/")
		for i := 1; i < len(parts); i++ {
			parentRel := strings.Join(parts[:i], "/")
			parentSrc := filepath.Join(rootDir, filepath.FromSlash(parentRel))
			parentInfo, statErr := os.Lstat(parentSrc)
			if statErr != nil {
				return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read %q", parentSrc)).WithCause(statErr)
			}
			if parentInfo.Mode()&fs.ModeSymlink != 0 {
				resolvedInfo, resolveErr := os.Stat(parentSrc)
				if resolveErr != nil {
					return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read parent directory %q", parentSrc)).WithCause(resolveErr)
				}
				if !resolvedInfo.IsDir() {
					return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("parent %q is not a directory", parentRel))
				}
				parentInfo = resolvedInfo
			}
			if !parentInfo.IsDir() {
				return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("parent %q is not a directory", parentRel))
			}
			if err := add(rootDir, parentSrc, parentRel, parentInfo, true); err != nil {
				return nil, err
			}
		}
		fullPath := filepath.Join(rootDir, filepath.FromSlash(rel))
		info, statErr := os.Lstat(fullPath)
		if statErr != nil {
			return nil, clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read source %q", fullPath)).WithCause(statErr)
		}
		if !info.IsDir() {
			if err := add(rootDir, fullPath, rel, info, false); err != nil {
				return nil, err
			}
			continue
		}
		if err := add(rootDir, fullPath, rel, info, false); err != nil {
			return nil, err
		}
		walkErr := filepath.WalkDir(fullPath, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read %q", p)).WithCause(err)
			}
			if p == fullPath {
				return nil
			}
			entryRel, relErr := filepath.Rel(rootDir, p)
			if relErr != nil {
				return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot sync %q", p)).WithCause(relErr)
			}
			entryRel = filepath.ToSlash(entryRel)
			if fsSyncExcluded(entryRel, excludes) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			entryInfo, infoErr := d.Info()
			if infoErr != nil {
				return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read %q", p)).WithCause(infoErr)
			}
			return add(rootDir, p, entryRel, entryInfo, false)
		})
		if walkErr != nil {
			return nil, walkErr
		}
	}
	return finalizeFSSyncEntries(byRel)
}

func finalizeFSSyncEntries(byRel map[string]fsSyncEntry) ([]fsSyncEntry, error) {
	symlinks := map[string]string{}
	for rel, e := range byRel {
		if e.Mode&fs.ModeSymlink != 0 {
			symlinks[strings.ToLower(rel)] = rel
		}
	}
	entries := make([]fsSyncEntry, 0, len(byRel))
	for rel, e := range byRel {
		for dir := path.Dir(rel); len(symlinks) > 0 && dir != "."; dir = path.Dir(dir) {
			if link, ok := symlinks[strings.ToLower(dir)]; ok {
				return nil, clierror.New("SW_FS_SYNC_INVALID",
					fmt.Sprintf("%q lies under %q, which differs only by case from the symlink %q", rel, dir, link)).
					WithHint("A guest filesystem that ignores case would write through the symlink. Rename one, or exclude it with --exclude.")
			}
		}
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Rel < entries[j].Rel })
	return entries, nil
}

// buildFSSyncArchive writes a deterministic tar.gz: entries in the given
// (sorted) order, permission bits and whole-second mtimes kept, ownership
// zeroed, no gzip name or timestamp.
func buildFSSyncArchive(entries []fsSyncEntry) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := writeFSSyncArchive(&buf, entries); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// countingWriter counts what goes through it.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// writeFSSyncArchive writes the archive of entries to w and returns its size.
func writeFSSyncArchive(w io.Writer, entries []fsSyncEntry) (int64, error) {
	out := &countingWriter{w: w}
	zw, err := gzip.NewWriterLevel(out, gzip.DefaultCompression)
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

func copyFSSyncFile(w io.Writer, e fsSyncEntry) error {
	f, err := os.Open(e.Source) // #nosec G304 -- user-selected local sync source
	if err != nil {
		return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read %q", e.Source)).WithCause(err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read %q", e.Source)).WithCause(err)
	}
	if !info.Mode().IsRegular() || info.Size() != e.Size {
		return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("%q changed while it was being read; run sw fs sync again", e.Source))
	}
	if _, err := io.CopyN(w, f, e.Size); err != nil {
		return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("cannot read %q", e.Source)).WithCause(err)
	}
	return nil
}

// fsSyncFailureNeedsCleanup reports whether a guest call that returned an error should
// be followed by a cleanup call. A call that swd holds for an approval has not failed:
// its Operation waits for the person's answer, and a cleanup would raise a second ask
// beside it and, on the chunked path, remove the archive the waiting extract will read.
func fsSyncFailureNeedsCleanup(err error) bool {
	return err != nil && !isApprovalRequiredError(err)
}

type fsSyncSend struct {
	Machine   string
	Dir       string
	LocalHost string
	GuestDir  string
	Archive   []byte
	// ArchivePath names a file that holds the archive instead, of ArchiveBytes. Only the
	// chunks on their way are then in memory.
	ArchivePath     string
	ArchiveBytes    int64
	SHA256          string
	TimeoutSeconds  int
	ImplicitParents []string
}

func implicitParentDirs(entries []fsSyncEntry, scopedPaths []string) []string {
	seen := map[string]struct{}{}
	var parents []string
	addParent := func(rel string) {
		if !validFSSyncRel(rel) {
			return
		}
		if _, ok := seen[rel]; ok {
			return
		}
		seen[rel] = struct{}{}
		parents = append(parents, rel)
	}
	for _, e := range entries {
		if e.ImplicitDir && e.Mode.IsDir() {
			addParent(e.Rel)
		}
	}
	if len(scopedPaths) > 0 {
		for _, e := range entries {
			for dir := path.Dir(e.Rel); dir != "." && dir != "/"; dir = path.Dir(dir) {
				if !pathInFSSyncScope(dir, scopedPaths) {
					addParent(dir)
				}
			}
		}
	}
	sort.Strings(parents)
	return parents
}

type fsSyncSendResult struct {
	Machine    string
	Chunks     int
	GuestCalls int
}

// readFSSyncArchive reads a packed archive of a known, small size.
func readFSSyncArchive(name string, size int64) ([]byte, error) {
	f, err := os.Open(name) // #nosec G304 -- the caller's own packed archive
	if err != nil {
		return nil, clierror.New("SW_FS_SYNC_FAILED", "cannot read the packed files").WithCause(err)
	}
	defer func() { _ = f.Close() }()
	data := make([]byte, size)
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, clierror.New("SW_FS_SYNC_FAILED", "cannot read the packed files").WithCause(err)
	}
	return data, nil
}

// sendFSSyncArchive installs the archive in one guest call when it fits a
// single exec payload, or uploads it with uploadVerifiedFileViaDaemonExec and
// then extracts it in one more call.
//
// Installing the same archive twice leaves the same tree, so a call whose answer was lost is made
// again, each time under a name of its own, since the one before it may still be running.
func sendFSSyncArchive(ctx context.Context, access daemonAccess, req fsSyncSend) (fsSyncSendResult, error) {
	script := fsSyncGuestScript()
	chunkSize := fsWriteChunkBytes
	if chunkSize <= 0 {
		chunkSize = 2 * 1024 * 1024
	}

	cleanup := func(machine, guestArchive, nonce string) {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = runDaemonExec(cleanCtx, access, daemonExecRequest{
			Machine:        machine,
			Argv:           []string{"sh", "-c", fsSyncCleanupScript(), fsSyncArg0, req.GuestDir, guestArchive, nonce},
			Dir:            req.Dir,
			TimeoutSeconds: 10,
			LocalHost:      req.LocalHost,
		})
	}

	initialChunkBytes := 0
	size := int64(len(req.Archive))
	if req.ArchivePath != "" {
		size = req.ArchiveBytes
	}
	if size <= int64(chunkSize) {
		sent, err := sendFSSyncInOneCall(ctx, access, req, script, size, cleanup)
		var tooLarge *uploadChunkTooLargeError
		if !errors.As(err, &tooLarge) {
			return sent, err
		}
		// What the way to the guest cannot carry in one call goes in chunks below,
		// starting at half the oversized payload instead of re-sending it whole.
		minChunk := fsWriteMinChunkBytes
		if minChunk <= 0 {
			minChunk = 64 * 1024
		}
		initialChunkBytes = max(min(chunkSize, int(size))/2, minChunk)
	}

	type syncLeftover struct {
		machine      string
		guestArchive string
		nonce        string
	}
	var leftovers []syncLeftover
	cleanLeftovers := func() {
		for _, item := range leftovers {
			cleanup(item.machine, item.guestArchive, item.nonce)
		}
		leftovers = nil
	}
	for attempt := 0; ; attempt++ {
		sent, extracting, guestArchive, nonce, err := sendFSSyncInChunks(ctx, access, req, script, initialChunkBytes, cleanup)
		if err == nil {
			cleanLeftovers()
			return sent, nil
		}
		// Keep a retryable failed extract's archive until the retry settles so we do not
		// race with an earlier extract that may still be running under "outcome unknown".
		retryableExtract := extracting && isRetryableTransferError(err)
		if retryableExtract {
			leftovers = append(leftovers, syncLeftover{
				machine:      cmpOr(sent.Machine, req.Machine),
				guestArchive: guestArchive,
				nonce:        nonce,
			})
		}
		if !retryableExtract || attempt >= fsReadMaxChunkRetries || ctx.Err() != nil {
			if fsSyncFailureNeedsCleanup(err) {
				cleanLeftovers()
			}
			return sent, err
		}
		if sleepErr := sleepContext(ctx, fsReadRetryBaseDelay<<min(attempt, 4)); sleepErr != nil {
			cleanLeftovers()
			return sent, cmpErr(err, sleepErr)
		}
	}
}

func sendFSSyncInOneCall(ctx context.Context, access daemonAccess, req fsSyncSend, script string, size int64, cleanup func(machine, guestArchive, nonce string)) (fsSyncSendResult, error) {
	var err error
	archive := req.Archive
	if req.ArchivePath != "" {
		if archive, err = readFSSyncArchive(req.ArchivePath, size); err != nil {
			return fsSyncSendResult{}, err
		}
	}
	encoded := base64.StdEncoding.EncodeToString(archive)
	var nonces []string
	clean := func(machine string) {
		for _, nonce := range nonces {
			cleanup(machine, "-", nonce)
		}
	}
	res, err := runUploadExec(ctx, ctx, access, true, func() daemonExecRequest {
		nonce := randomUploadNonce()
		nonces = append(nonces, nonce)
		argv := []string{"sh", "-c", script, fsSyncArg0, req.GuestDir, nonce, "-", strconv.Itoa(len(archive)), req.SHA256}
		argv = append(argv, req.ImplicitParents...)
		execReq := daemonExecRequest{
			Machine:        req.Machine,
			Argv:           argv,
			Dir:            req.Dir,
			TimeoutSeconds: req.TimeoutSeconds,
			LocalHost:      req.LocalHost,
		}
		if len(encoded) > maxInlineIntentPayload {
			execReq.Stream = true
			execReq.StdinReader = strings.NewReader(encoded)
		} else {
			execReq.Stdin = encoded
		}
		return execReq
	})
	if err != nil {
		// A call that was cut off (a timeout, Ctrl-C, a dropped connection) may have
		// left the guest script's files behind, as on the chunked path.
		if fsSyncFailureNeedsCleanup(err) {
			clean(req.Machine)
		}
		return fsSyncSendResult{}, err
	}
	if res.Status != 0 {
		if fsSyncGuestShellDied(res.Status) {
			clean(cmpOr(res.Machine, req.Machine))
		}
		return fsSyncSendResult{}, classifyFSSyncError(req.GuestDir, res.Status, res.Stderr)
	}
	return fsSyncSendResult{Machine: res.Machine, Chunks: 1, GuestCalls: len(nonces)}, nil
}

// sendFSSyncInChunks uploads the archive and then extracts it in one more call. extracting says
// that the upload was done, so an error is the last call's.
func sendFSSyncInChunks(ctx context.Context, access daemonAccess, req fsSyncSend, script string, initialChunkBytes int, cleanup func(machine, guestArchive, nonce string)) (sent fsSyncSendResult, extracting bool, guestArchive, nonce string, err error) {
	nonce = randomUploadNonce()
	guestArchive = path.Join(fsSyncGuestTempDir, ".sw-sync-"+nonce+".tar.gz")
	up, err := uploadVerifiedFileFromDiskViaDaemonExec(ctx, access, verifiedUploadRequest{
		Machine:           req.Machine,
		Dir:               req.Dir,
		LocalHost:         req.LocalHost,
		TargetPath:        guestArchive,
		Mode:              "0600",
		Data:              req.Archive,
		DataPath:          req.ArchivePath,
		InitialChunkBytes: initialChunkBytes,
		TimeoutSeconds:    req.TimeoutSeconds,
		Arg0:              fsSyncArg0,
		FailCode:          "SW_FS_SYNC_FAILED",
		MismatchCode:      "SW_FS_SYNC_MISMATCH",
	})
	if err != nil {
		if fsSyncFailureNeedsCleanup(err) {
			cleanup(req.Machine, guestArchive, nonce)
		}
		return fsSyncSendResult{}, false, guestArchive, nonce, err
	}
	machine := cmpOr(up.Machine, req.Machine)
	uploadCalls := up.Chunks
	if up.Chunks > 1 {
		uploadCalls++ // finalize
	}
	argv := []string{"sh", "-c", script, fsSyncArg0, req.GuestDir, nonce, guestArchive, "", ""}
	argv = append(argv, req.ImplicitParents...)
	res, err := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:        machine,
		Argv:           argv,
		Dir:            req.Dir,
		TimeoutSeconds: req.TimeoutSeconds,
		LocalHost:      req.LocalHost,
	})
	if err != nil {
		if fsSyncFailureNeedsCleanup(err) && !isRetryableTransferError(err) {
			cleanup(machine, guestArchive, nonce)
		}
		return fsSyncSendResult{Machine: machine}, true, guestArchive, nonce, err
	}
	if res.Status != 0 {
		// The guest script's EXIT trap removed the archive and staging, unless the shell
		// died before it could run.
		if fsSyncGuestShellDied(res.Status) {
			cleanup(cmpOr(res.Machine, machine), guestArchive, nonce)
		}
		return fsSyncSendResult{Machine: cmpOr(res.Machine, machine)}, true, guestArchive, nonce, classifyFSSyncError(req.GuestDir, res.Status, res.Stderr)
	}
	return fsSyncSendResult{Machine: cmpOr(res.Machine, machine), Chunks: up.Chunks, GuestCalls: uploadCalls + 1}, true, guestArchive, nonce, nil
}

func classifyFSSyncError(guestDir string, status int, stderr string) error {
	exitCode := status
	if exitCode <= 0 {
		exitCode = 1
	}
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		msg = fmt.Sprintf("cannot sync into %q (exit %d)", guestDir, exitCode)
	}
	switch status {
	case guestUploadMismatchExitCode:
		return clierror.New("SW_FS_SYNC_MISMATCH", msg).WithExitCode(exitCode).
			WithHint("The archive was corrupted in transit; nothing under the guest dir changed. Run sw fs sync again.")
	case guestSyncToolMissingExitCode:
		return clierror.New("SW_FS_SYNC_FAILED", msg).WithExitCode(exitCode).
			WithHint("Install tar and gzip in the machine, or copy files one at a time with sw fs write.")
	case guestSyncPartialExitCode:
		return clierror.New("SW_FS_SYNC_FAILED", msg).WithExitCode(exitCode).
			WithHint("The guest dir may be partially updated. Fix the conflict and run sw fs sync again to converge.")
	}
	return clierror.New("SW_FS_SYNC_FAILED", msg).WithExitCode(exitCode)
}

func writeFSSync(cmd *cobra.Command, options *globalOptions, rec fsSyncRecord) error {
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, rec)
	}
	if options.quiet || options.format == output.Quiet {
		return nil
	}
	out := cmd.OutOrStdout()
	summary := fmt.Sprintf("%d files, %d dirs", rec.Files, rec.Dirs)
	if rec.Symlinks > 0 {
		summary += fmt.Sprintf(", %d symlinks", rec.Symlinks)
	}
	if rec.DryRun {
		for _, e := range rec.Entries {
			size := "-"
			if e.Type == "file" {
				size = strconv.FormatInt(e.Size, 10)
			}
			_, _ = fmt.Fprintf(out, "%12s  %-7s  %s\n", size, e.Type, e.Path)
		}
		_, _ = fmt.Fprintf(out, "dry run: would sync %s (%d bytes, archive %d bytes) to %s:%s; nothing sent\n",
			summary, rec.Bytes, rec.ArchiveBytes, rec.Machine, rec.Path)
		return nil
	}
	calls := "guest calls"
	if rec.GuestCalls == 1 {
		calls = "guest call"
	}
	_, _ = fmt.Fprintf(out, "synced %s (%d bytes, archive %d bytes) to %s:%s in %d %s, %dms\n",
		summary, rec.Bytes, rec.ArchiveBytes, rec.Machine, rec.Path, rec.GuestCalls, calls, rec.ElapsedMS)
	return nil
}
