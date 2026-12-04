package worktree

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

// sccache for every Cargo build of the user (docs/contributing/README.md, "sccache"):
// make sccache-setup writes the rustc wrapper and the cache's [env] settings into the
// user's Cargo configuration, $CARGO_HOME/config.toml, which Cargo reads for every build on
// the host: the primary checkout, the agent worktrees, the hooks' snapshots, the harness
// build, cargo-mutants' copies and the CI runner, which is this user. Every line it writes ends
// with sccacheMarker, and sccache-unset removes exactly those lines. Everything else in the
// file is kept: the setup refuses a file it cannot merge without changing another setting.

// sccacheMarker ends every line the setup writes.
const sccacheMarker = "# forge sccache-setup"

// sccacheSetting is one setting the setup writes: Key in Table.
type sccacheSetting struct{ Table, Key, Value string }

// sccacheSettings are the settings of every build's sccache, caching in dir.
func sccacheSettings(dir string) []sccacheSetting {
	return []sccacheSetting{
		{"build", "rustc-wrapper", "sccache"},
		{"env", "SCCACHE_DIR", dir},
		{"env", "SCCACHE_CACHE_SIZE", SccacheCacheSize},
		// A cache that cannot be read or written makes sccache run rustc itself, not fail.
		{"env", "SCCACHE_IGNORE_SERVER_IO_ERROR", "1"},
	}
}

// userCargoConfig is the user's Cargo configuration file: config.toml in CARGO_HOME, else in
// ~/.cargo.
func userCargoConfig(cargoHome string) string {
	return filepath.Join(cargoHome, "config.toml")
}

// CargoHome is CARGO_HOME, else ~/.cargo.
func CargoHome() string {
	if h := os.Getenv("CARGO_HOME"); h != "" {
		return h
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".cargo")
}

var tableHeader = regexp.MustCompile(`^\s*\[\s*([A-Za-z0-9_-]+)\s*\]\s*(#.*)?$`)

// tomlString quotes s as a TOML basic string; it refuses a control character.
func tomlString(s string) (string, error) {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%q holds a control character", s)
		}
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`, nil
}

func decodeTOML(data []byte) (map[string]any, error) {
	m := map[string]any{}
	if _, err := toml.Decode(string(data), &m); err != nil {
		return nil, err
	}
	return m, nil
}

// without is m with the settings' keys removed, and a table removed when that leaves it empty
// and drop says the table is the setup's own.
func without(m map[string]any, settings []sccacheSetting, drop map[string]bool) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	for _, s := range settings {
		t, ok := out[s.Table].(map[string]any)
		if !ok {
			continue
		}
		c := map[string]any{}
		for k, v := range t {
			if k != s.Key {
				c[k] = v
			}
		}
		out[s.Table] = c
	}
	for table := range drop {
		if t, ok := out[table].(map[string]any); ok && len(t) == 0 {
			delete(out, table)
		}
	}
	return out
}

// physicalLines splits data into lines that keep their own line ending, so that joining them
// gives data back byte for byte.
func physicalLines(data []byte) []string {
	var out []string
	text := string(data)
	for text != "" {
		i := strings.IndexByte(text, '\n')
		if i < 0 {
			out = append(out, text)
			break
		}
		out = append(out, text[:i+1])
		text = text[i+1:]
	}
	return out
}

// lineBody is a physical line without its ending.
func lineBody(l string) string { return strings.TrimRight(l, "\r\n") }

// eolOf is the file's line ending: CRLF when its first line ends so, else LF.
func eolOf(data []byte) string {
	if i := bytes.IndexByte(data, '\n'); i > 0 && data[i-1] == '\r' {
		return "\r\n"
	}
	return "\n"
}

// marked says whether a line ends with the setup's marker.
func marked(l string) bool { return strings.HasSuffix(strings.TrimRight(l, " \t\r\n"), sccacheMarker) }

// isHeader says whether a physical line is a table header.
func isHeader(l string) bool { return tableHeader.MatchString(strings.TrimSpace(lineBody(l))) }

// insertLines puts the bodies add after physical line at, or at the end when at is -1,
// touching no other byte. When that line has no ending, as a file's last line may lack one,
// it gets the file's ending and the new lines end without one, so the file still ends as it
// did; planSccacheUnset undoes exactly that.
func insertLines(lines []string, at int, add []string, eol string) []string {
	if at < 0 {
		at = len(lines) - 1
	}
	open := at >= 0 && !strings.HasSuffix(lines[at], "\n")
	var block []string
	for i, l := range add {
		if open && i == len(add)-1 {
			block = append(block, l)
		} else {
			block = append(block, l+eol)
		}
	}
	out := append([]string{}, lines[:at+1]...)
	if open {
		out[at] += eol
	}
	out = append(out, block...)
	return append(out, lines[at+1:]...)
}

// planSccacheSetup answers the configuration with the settings merged into old, which may be
// empty, and whether anything changed. It adds lines and changes no byte of old: keys go after
// their table's header, or in new tables at the end, in old's line ending. It refuses old when
// it is not TOML, when it sets one of the keys to another value, or when it defines [build] or
// [env] in a form other than a table header, such as dotted keys or an inline table, which no
// line can be added to. It checks that the result parses, holds the settings and changes
// nothing else.
func planSccacheSetup(old []byte, settings []sccacheSetting) ([]byte, bool, error) {
	m, err := decodeTOML(old)
	if err != nil {
		return nil, false, fmt.Errorf("it is not valid TOML: %w", err)
	}
	missing := map[string][]sccacheSetting{}
	var order []string
	for _, s := range settings {
		table, present := m[s.Table]
		if present {
			t, ok := table.(map[string]any)
			if !ok {
				return nil, false, fmt.Errorf("%s is not a table", s.Table)
			}
			if v, set := t[s.Key]; set {
				if v != s.Value {
					return nil, false, fmt.Errorf("[%s] %s is %v, not %q: change or remove it by hand, then run the setup again", s.Table, s.Key, v, s.Value)
				}
				continue
			}
		}
		if _, seen := missing[s.Table]; !seen {
			order = append(order, s.Table)
		}
		missing[s.Table] = append(missing[s.Table], s)
	}
	if len(order) == 0 {
		return old, false, nil
	}
	eol := eolOf(old)
	lines := physicalLines(old)
	headers := map[string]int{}
	for i, l := range lines {
		if g := tableHeader.FindStringSubmatch(lineBody(l)); g != nil {
			if _, dup := headers[g[1]]; !dup {
				headers[g[1]] = i
			}
		}
	}
	type insertion struct {
		at    int
		lines []string
	}
	var inserts []insertion
	var appended []string
	created := map[string]bool{}
	for _, table := range order {
		var add []string
		for _, s := range missing[table] {
			v, err := tomlString(s.Value)
			if err != nil {
				return nil, false, err
			}
			add = append(add, fmt.Sprintf("%s = %s %s", s.Key, v, sccacheMarker))
		}
		if at, ok := headers[table]; ok {
			inserts = append(inserts, insertion{at, add})
			continue
		}
		if _, defined := m[table]; defined {
			return nil, false, fmt.Errorf("it defines %s without a [%s] header, with dotted keys or an inline table: add the settings by hand", table, table)
		}
		created[table] = true
		appended = append(appended, fmt.Sprintf("[%s] %s", table, sccacheMarker))
		appended = append(appended, add...)
	}
	// From the last header up, so the earlier positions stay valid.
	slices.SortFunc(inserts, func(a, b insertion) int { return b.at - a.at })
	for _, in := range inserts {
		lines = insertLines(lines, in.at, in.lines, eol)
	}
	if len(appended) > 0 {
		head := "# sccache for every Cargo build: make sccache-setup of somewhere wrote the lines that end " + sccacheMarker + ", and sccache-unset removes them. " + sccacheMarker
		lines = insertLines(lines, -1, append([]string{head}, appended...), eol)
	}
	data := []byte(strings.Join(lines, ""))
	if err := checkMerge(m, data, settings, created); err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// checkMerge checks that merged parses, sets every setting and, the settings aside, holds what
// old held.
func checkMerge(old map[string]any, merged []byte, settings []sccacheSetting, created map[string]bool) error {
	m, err := decodeTOML(merged)
	if err != nil {
		return fmt.Errorf("the merged configuration does not parse: %w", err)
	}
	for _, s := range settings {
		if t, _ := m[s.Table].(map[string]any); t == nil || t[s.Key] != s.Value {
			return fmt.Errorf("the merged configuration does not set [%s] %s", s.Table, s.Key)
		}
	}
	if !reflect.DeepEqual(without(m, settings, created), without(old, settings, created)) {
		return errors.New("the merge would change another setting")
	}
	return nil
}

// planSccacheUnset answers old without the lines the setup wrote, and whether anything
// changed; no other byte changes. A marked line goes with its ending; a marked last line with
// no ending goes with the ending before it, which the setup added. A header the setup wrote
// whose table someone has since added keys to stays, without its marker. It refuses a marked
// key line that is not one of the setup's keys.
func planSccacheUnset(old []byte, settings []sccacheSetting) ([]byte, bool, error) {
	m, err := decodeTOML(old)
	if err != nil {
		return nil, false, fmt.Errorf("it is not valid TOML: %w", err)
	}
	ours := map[string]bool{}
	for _, s := range settings {
		ours[s.Key] = true
	}
	lines := physicalLines(old)
	drop := make([]bool, len(lines))
	changed := false
	for i, l := range lines {
		if !marked(l) || isHeader(l) {
			continue
		}
		changed = true
		body := strings.TrimSpace(lineBody(l))
		if !strings.HasPrefix(body, "#") {
			key, _, _ := strings.Cut(body, "=")
			if !ours[strings.TrimSpace(key)] {
				return nil, false, fmt.Errorf("line %d ends %q but sets %s, which the setup never writes: remove it by hand", i+1, sccacheMarker, strings.TrimSpace(key))
			}
		}
		drop[i] = true
	}
	created := map[string]bool{}
	for i, l := range lines {
		if !marked(l) || !isHeader(l) {
			continue
		}
		changed = true
		body := lineBody(l)
		name := tableHeader.FindStringSubmatch(strings.TrimSpace(body))[1]
		empty := true
		for j := i + 1; j < len(lines) && !isHeader(lines[j]); j++ {
			t := strings.TrimSpace(lineBody(lines[j]))
			if !drop[j] && t != "" && !strings.HasPrefix(t, "#") {
				empty = false
				break
			}
		}
		if empty {
			drop[i] = true
			created[name] = true
			continue
		}
		lines[i] = strings.TrimRight(strings.TrimSuffix(strings.TrimRight(body, " \t"), sccacheMarker), " \t") + l[len(body):]
	}
	if !changed {
		return old, false, nil
	}
	var out []string
	for i, l := range lines {
		if !drop[i] {
			out = append(out, l)
		}
	}
	// The setup's last line had no ending when the file had none: the ending it added to the
	// line before goes too.
	if last := len(lines) - 1; drop[last] && !strings.HasSuffix(lines[last], "\n") && len(out) > 0 {
		k := len(out) - 1
		out[k] = strings.TrimSuffix(strings.TrimSuffix(out[k], "\n"), "\r")
	}
	data := []byte(strings.Join(out, ""))
	n, err := decodeTOML(data)
	if err != nil {
		return nil, false, fmt.Errorf("the configuration without the setup's lines does not parse: %w", err)
	}
	if !reflect.DeepEqual(without(n, settings, created), without(m, settings, created)) {
		return nil, false, errors.New("removing the setup's lines would change another setting")
	}
	return data, true, nil
}

// lineDiff is a unified-style listing of the lines old and new differ by, from their longest
// common subsequence; the configuration files are small.
func lineDiff(before, after []byte) string {
	a := splitLines(before)
	b := splitLines(after)
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out strings.Builder
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			i, j = i+1, j+1
		case j < len(b) && (i == len(a) || lcs[i][j+1] >= lcs[i+1][j]):
			fmt.Fprintf(&out, "+%s\n", b[j])
			j++
		default:
			fmt.Fprintf(&out, "-%s\n", a[i])
			i++
		}
	}
	return out.String()
}

func splitLines(data []byte) []string {
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

// SccacheSetupRequest is what sccache-setup and sccache-unset do.
type SccacheSetupRequest struct {
	// DryRun prints the change and writes nothing.
	DryRun bool
	// CargoHome holds the user's config.toml.
	CargoHome string
	// Now names the backup.
	Now time.Time
}

// userConfigFile is the user's Cargo configuration as the setup reads and writes it.
type userConfigFile struct {
	// Path is CARGO_HOME/config.toml; Target is the file it names, itself or, when it is a
	// symbolic link, the file the link resolves to, which the setup edits in place.
	Path, Target string
	Data         []byte
	Existed      bool
	Mode         os.FileMode
}

// name is the file for a message: its path, and where a link points.
func (f userConfigFile) name() string {
	if f.Target != f.Path {
		return f.Path + " (a link to " + f.Target + ")"
	}
	return f.Path
}

// readUserConfig reads the user's Cargo configuration, empty when there is none. A symbolic
// link is followed: the setup edits the file it names and keeps the link. It refuses a file
// the user cannot write, a link that names nothing, and a legacy config file beside it, which
// Cargo would read in its place, unless that is a link to the same file.
func readUserConfig(home string) (userConfigFile, error) {
	f := userConfigFile{Mode: 0o644}
	if home == "" {
		return f, errors.New("no Cargo home: set CARGO_HOME or HOME")
	}
	f.Path = userCargoConfig(home)
	f.Target = f.Path
	if _, err := os.Lstat(f.Path); err == nil {
		target, err := filepath.EvalSymlinks(f.Path)
		if err != nil {
			return f, fmt.Errorf("%s is a link that names no file (%w): fix or remove it first", f.Path, err)
		}
		f.Target = target
	}
	legacy := filepath.Join(home, "config")
	if _, err := os.Lstat(legacy); err == nil {
		same, err := filepath.EvalSymlinks(legacy)
		if err != nil || same != f.Target {
			return f, fmt.Errorf("%s exists, which Cargo reads before config.toml: merge it into config.toml by hand first, or make it a link to config.toml", legacy)
		}
	}
	data, err := os.ReadFile(f.Target) // #nosec G304 -- the user's own Cargo configuration.
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	info, err := os.Stat(f.Target)
	if err != nil {
		return f, err
	}
	if info.Mode().Perm()&0o200 == 0 {
		return f, fmt.Errorf("%s is read-only (mode %v): the setup changes nothing in it; make it writable first if you want it changed", f.name(), info.Mode().Perm())
	}
	f.Data, f.Existed, f.Mode = data, true, info.Mode().Perm()
	return f, nil
}

// backupPath is a new backup's path in the Cargo home, beside the configuration's path:
// config.toml.bak-<UTC time>, with -2, -3 and on when that name is taken. It creates the file,
// so a second backup in the same second never overwrites the first.
func backupPath(dir string, now time.Time, data []byte, mode os.FileMode) (string, error) {
	base := filepath.Join(dir, "config.toml.bak-"+now.UTC().Format("20060102T150405Z"))
	for n := 1; n < 1000; n++ {
		path := base
		if n > 1 {
			path = fmt.Sprintf("%s-%d", base, n)
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) // #nosec G304 -- a new backup in the user's Cargo home.
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, werr := file.Write(data)
		return path, errors.Join(werr, file.Sync(), file.Close())
	}
	return "", fmt.Errorf("999 backups named %s already exist", base)
}

// writeUserConfig backs the old file up in the Cargo home, then writes data into the file the
// configuration names, through a link, keeping its mode. An empty data removes a regular file
// and empties a linked one. It answers the backup's path, or "".
func writeUserConfig(f userConfigFile, data []byte, now time.Time) (string, error) {
	backup := ""
	if f.Existed {
		var err error
		if backup, err = backupPath(filepath.Dir(f.Path), now, f.Data, f.Mode); err != nil {
			return "", err
		}
	}
	if len(data) == 0 && f.Target == f.Path {
		if err := os.Remove(f.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return backup, err
		}
		return backup, nil
	}
	return backup, atomicfile.Write(f.Target, data, f.Mode, 0o755)
}

// SetupSccache makes sccache the rustc wrapper of every Cargo build of the user: it checks the
// pinned sccache runs, merges the settings into the user's Cargo configuration and prints the
// change. Then the worktrees' own configuration, which forge-worktree add wrote before, is
// redundant and removed when it is the file add wrote.
func SetupSccache(ctx context.Context, env Env, req SccacheSetupRequest) error {
	r, err := open(ctx, env)
	if err != nil {
		return err
	}
	pin, err := r.sccachePinned()
	if err != nil {
		return err
	}
	if pin == "" {
		return errors.New("cli/Makefile pins no SCCACHE_VERSION")
	}
	have, why := r.sccacheOnPath(ctx, pin)
	if why != "" {
		return fmt.Errorf("%s: install it with `"+SccacheInstall+"`; nothing was written, and Cargo builds without sccache as before", why, pin)
	}
	if env.SccacheStart != nil {
		if err := env.SccacheStart(ctx, env.SccacheDir); err != nil {
			return fmt.Errorf("sccache %s is on PATH but its server does not start: %w; nothing was written", have, err)
		}
	}
	f, err := readUserConfig(req.CargoHome)
	if err != nil {
		return err
	}
	path, old := f.name(), f.Data
	data, changed, err := planSccacheSetup(old, sccacheSettings(env.SccacheDir))
	if err != nil {
		return fmt.Errorf("%s is left as it is: %w", path, err)
	}
	legacy := filepath.Join(r.primary, SccacheConfig)
	legacyOurs := r.legacySccacheConfigIsOurs()
	if !changed {
		env.say("sccache: %s already makes sccache %s the rustc wrapper of every Cargo build, caching in %s", path, have, env.SccacheDir)
	} else {
		env.say("sccache: the change to %s:\n%s", path, strings.TrimRight(lineDiff(old, data), "\n"))
	}
	if req.DryRun {
		if legacyOurs {
			env.say("sccache: would remove %s, which the user's configuration makes redundant", legacy)
		}
		env.say("sccache: a dry run; nothing was written")
		return nil
	}
	if changed {
		backup, err := writeUserConfig(f, data, req.Now)
		if err != nil {
			return err
		}
		if backup != "" {
			env.say("sccache: the old file is backed up at %s", backup)
		}
		env.say("sccache: wrote %s: sccache %s is the rustc wrapper of every Cargo build of this user, caching in %s, at most %s; make sccache-unset undoes it", path, have, env.SccacheDir, SccacheCacheSize)
	}
	if legacyOurs {
		if err := r.removeSccacheConfig(); err != nil {
			return err
		}
		env.say("sccache: removed %s, which the user's configuration makes redundant", legacy)
	}
	return nil
}

// UnsetSccache removes the lines the setup wrote from the user's Cargo configuration.
func UnsetSccache(env Env, req SccacheSetupRequest) error {
	f, err := readUserConfig(req.CargoHome)
	if err != nil {
		return err
	}
	path, old := f.name(), f.Data
	if !f.Existed {
		env.say("sccache: there is no %s; nothing to undo", path)
		return nil
	}
	data, changed, err := planSccacheUnset(old, sccacheSettings(env.SccacheDir))
	if err != nil {
		return fmt.Errorf("%s is left as it is: %w", path, err)
	}
	if !changed {
		env.say("sccache: %s holds no line the setup wrote; nothing to undo", path)
		return nil
	}
	env.say("sccache: the change to %s:\n%s", path, strings.TrimRight(lineDiff(old, data), "\n"))
	if req.DryRun {
		env.say("sccache: a dry run; nothing was written")
		return nil
	}
	backup, err := writeUserConfig(f, data, req.Now)
	if err != nil {
		return err
	}
	verb := "wrote"
	if len(data) == 0 && f.Target == f.Path {
		verb = "removed, as nothing else was in it,"
	}
	env.say("sccache: %s %s; the old file is backed up at %s. Cargo builds without sccache", verb, path, backup)
	return nil
}

// userWrapper returns the user's Cargo config path and the configured [build] rustc-wrapper value.
func userWrapper(cargoHome string) (string, string) {
	if cargoHome == "" {
		return "", ""
	}
	path := userCargoConfig(cargoHome)
	data, err := os.ReadFile(path) // #nosec G304 -- the user's own Cargo configuration.
	if err != nil {
		return path, ""
	}
	m, err := decodeTOML(data)
	if err != nil {
		return path, ""
	}
	b, _ := m["build"].(map[string]any)
	if b == nil {
		return path, ""
	}
	w, _ := b["rustc-wrapper"].(string)
	return path, strings.TrimSpace(w)
}

// userSccache says whether the user's Cargo configuration makes sccache the rustc wrapper.
func userSccache(cargoHome string) (string, bool) {
	path, wrapper := userWrapper(cargoHome)
	return path, wrapper != "" && filepath.Base(wrapper) == "sccache"
}

// userKache says whether the user's Cargo configuration makes kache the rustc wrapper.
func userKache(cargoHome string) (string, string, bool) {
	path, wrapper := userWrapper(cargoHome)
	return path, wrapper, wrapper != "" && filepath.Base(wrapper) == "kache"
}

// SccacheStatus is one line on the user's sccache setup, for sccache-setup-check, and whether
// it is set up and usable.
func SccacheStatus(ctx context.Context, env Env, cargoHome string) (string, bool, error) {
	r, err := open(ctx, env)
	if err != nil {
		return "", false, err
	}
	pin, err := r.sccachePinned()
	if err != nil {
		return "", false, err
	}
	path, set := userSccache(cargoHome)
	have, why := r.sccacheOnPath(ctx, pin)
	switch {
	case set && why != "":
		return fmt.Sprintf("WARNING: %s makes sccache the rustc wrapper, but %s, so every Cargo build of this user fails; install it, or run make sccache-unset", path, why), false, nil
	case set:
		return fmt.Sprintf("sccache: %s makes sccache %s the rustc wrapper of every Cargo build of this user", path, have), true, nil
	}
	return fmt.Sprintf("sccache: not set up: %s makes no sccache the rustc wrapper; make sccache-setup does", path), false, nil
}

// legacySccacheConfigIsOurs says whether the worktrees' Cargo configuration exists and is
// exactly what forge-worktree add wrote: its settings and nothing else.
func (r repo) legacySccacheConfigIsOurs() bool {
	data, err := os.ReadFile(filepath.Join(r.primary, SccacheConfig)) // #nosec G304 -- the worktrees' own Cargo configuration.
	if err != nil || !bytes.HasPrefix(data, []byte("# Written once by forge-worktree add")) {
		return false
	}
	m, err := decodeTOML(data)
	if err != nil {
		return false
	}
	b, _ := m["build"].(map[string]any)
	e, _ := m["env"].(map[string]any)
	return len(m) == 2 && len(b) == 1 && b["rustc-wrapper"] == "sccache" && len(e) == 3 &&
		e["SCCACHE_CACHE_SIZE"] != nil && e["SCCACHE_DIR"] != nil && e["SCCACHE_IGNORE_SERVER_IO_ERROR"] == strconv.Itoa(1)
}
